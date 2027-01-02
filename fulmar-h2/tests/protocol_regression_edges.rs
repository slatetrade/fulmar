//! Integration regression tests for `fulmar-h2` engine and driver protocol edge cases.

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason,
  engine::{BodyRule, Client, Engine, Inbound, RequestSettings, SendRefused, Server, Stage},
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Phase, Request, ResponseHead, StatusCode, Timeouts, Wait,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, DEFAULT_MAX_FRAME_SIZE, DecodeStatus, FRAME_HEADER_LEN, FrameHeader,
  FrameType, H2Error, Limits as CoreLimits, RawFrame, Role, Setting, StreamId,
  frame::{Flags, SETTING_MAX_HEADER_LIST_SIZE, decode_frame, decode_header},
  hpack::Decoder,
};
use peer::{
  ClientPeer, Peer, minimal_get_block, raw_headers_frame, raw_ping, raw_settings,
  raw_settings_empty,
};
use std::{
  io::IoSlice,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

fn sid(raw: u32) -> StreamId {
  StreamId::new(raw).expect("valid 31-bit stream id")
}

fn read_out<R: Role, B: AsRef<[u8]>>(engine: &Engine<R, B>) -> Vec<u8> {
  let mut buf = Vec::with_capacity(engine.outbound().len());
  let mut slices = [IoSlice::new(&[]); 64];
  let n = engine.outbound().slices(&mut slices);
  for s in &slices[..n] {
    buf.extend_from_slice(s);
  }
  buf
}

fn take_all<R: Role, B: AsRef<[u8]>>(
  engine: &mut Engine<R, B>,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let mut out = Vec::new();
  loop {
    engine.fill(now);
    let bytes = read_out(engine);
    if bytes.is_empty() {
      break;
    }
    engine.taken(bytes.len()).expect("taken");
    *exposed += bytes.len() as u64;
    engine.written(now, *exposed, *exposed);
    out.extend_from_slice(&bytes);
  }
  out
}

fn flush_client_to_peer<B: AsRef<[u8]>>(
  engine: &mut Engine<Client, B>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  let bytes = take_all(engine, now, exposed);
  if !bytes.is_empty() {
    peer.feed(&bytes).expect("peer feed");
  }
}

fn client_handshake<B: AsRef<[u8]>>(
  engine: &mut Engine<Client, B>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  flush_client_to_peer(engine, peer, now, exposed);
  let srv = peer.take_tx();
  engine.receive(now, &srv, |_| {}).expect("client hs recv");
  flush_client_to_peer(engine, peer, now, exposed);
  let srv2 = peer.take_tx();
  if !srv2.is_empty() {
    engine
      .receive(now, &srv2, |_| {})
      .expect("client hs recv 2");
  }
  assert_eq!(engine.stage(), Stage::Open);
}

fn flush_server_to_client<B: AsRef<[u8]>>(
  engine: &mut Engine<Server, B>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let bytes = take_all(engine, now, exposed);
  if !bytes.is_empty() {
    client.feed(&bytes).expect("client feed");
  }
}

fn server_handshake<B: AsRef<[u8]>>(
  engine: &mut Engine<Server, B>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let cli = client.take_tx();
  engine.receive(now, &cli, |_| {}).expect("server hs recv");
  flush_server_to_client(engine, client, now, exposed);
  let cli_ack = client.take_tx();
  if !cli_ack.is_empty() {
    engine
      .receive(now, &cli_ack, |_| {})
      .expect("server hs ack");
  }
  flush_server_to_client(engine, client, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn server_raw_handshake(
  engine: &mut Engine<Server, Bytes>,
  now: Instant,
  exposed: &mut u64,
  client_params: &[Setting],
) {
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  if client_params.is_empty() {
    hs.extend_from_slice(&raw_settings_empty(false));
  } else {
    hs.extend_from_slice(&raw_settings(client_params));
  }
  hs.extend_from_slice(&raw_settings_empty(true));
  engine.receive(now, &hs, |_| {}).expect("raw hs");
  let _ = take_all(engine, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn parse_wire_frames(mut bytes: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
  let mut frames = Vec::new();
  while bytes.len() >= FRAME_HEADER_LEN {
    let hdr = decode_header(&bytes[..FRAME_HEADER_LEN]).expect("decode frame header");
    let len = hdr.length() as usize;
    assert!(
      bytes.len() >= FRAME_HEADER_LEN + len,
      "truncated wire frame"
    );
    frames.push((
      hdr,
      bytes[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec(),
    ));
    bytes = &bytes[FRAME_HEADER_LEN + len..];
  }
  assert!(bytes.is_empty(), "trailing partial bytes");
  frames
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WireHeader {
  name: Vec<u8>,
  value: Vec<u8>,
  never_index: bool,
}

fn decode_wire_header_blocks(
  wire: &[u8],
  dec: &mut Decoder<'_>,
) -> Vec<(StreamId, Vec<WireHeader>)> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  let mut active_sid: Option<StreamId> = None;
  let mut active_block = Vec::new();

  while pos < wire.len() {
    let (consumed, frame) =
      decode_frame(&wire[pos..], DEFAULT_MAX_FRAME_SIZE).expect("decode_frame");
    pos += consumed;
    match frame {
      RawFrame::Headers(h) => {
        active_sid = Some(h.stream_id());
        active_block.clear();
        active_block.extend_from_slice(h.fragment());
        if h.end_headers() {
          let mut fields = Vec::new();
          let status = dec
            .decode(&active_block, |f| {
              fields.push(WireHeader {
                name: f.name().to_vec(),
                value: f.value().to_vec(),
                never_index: f.never_index(),
              });
            })
            .expect("decode HPACK block");
          assert_eq!(status, DecodeStatus::Complete);
          out.push((h.stream_id(), fields));
          active_sid = None;
          active_block.clear();
        }
      }
      RawFrame::Continuation(c) => {
        assert_eq!(active_sid, Some(c.stream_id()));
        active_block.extend_from_slice(c.fragment());
        if c.end_headers() {
          let mut fields = Vec::new();
          let status = dec
            .decode(&active_block, |f| {
              fields.push(WireHeader {
                name: f.name().to_vec(),
                value: f.value().to_vec(),
                never_index: f.never_index(),
              });
            })
            .expect("decode HPACK block");
          assert_eq!(status, DecodeStatus::Complete);
          out.push((c.stream_id(), fields));
          active_sid = None;
          active_block.clear();
        }
      }
      _ => {}
    }
  }
  assert!(active_sid.is_none(), "incomplete header block on wire");
  out
}

/// Chunk wrapper that counts live instances so tests can assert immediate drops of empty writes.
struct TrackedChunk {
  bytes: Bytes,
  live: Arc<AtomicUsize>,
}

impl TrackedChunk {
  fn new(bytes: Bytes, live: &Arc<AtomicUsize>) -> Self {
    live.fetch_add(1, Ordering::SeqCst);
    Self {
      bytes,
      live: Arc::clone(live),
    }
  }

  fn empty(live: &Arc<AtomicUsize>) -> Self {
    Self::new(Bytes::new(), live)
  }
}

impl AsRef<[u8]> for TrackedChunk {
  fn as_ref(&self) -> &[u8] {
    self.bytes.as_ref()
  }
}

impl Drop for TrackedChunk {
  fn drop(&mut self) {
    self.live.fetch_sub(1, Ordering::SeqCst);
  }
}

#[test]
fn server_engine_caps_streams_and_resets_unencodable_responses_under_zero_max_header_list_size() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut exposed = 0u64;
  server_raw_handshake(
    &mut engine,
    t0,
    &mut exposed,
    &[Setting::new(SETTING_MAX_HEADER_LIST_SIZE, 0)],
  );

  // Flood 1,000 requests while holding every admitted request key unreleased.
  const TOTAL: u32 = 1_000;
  let block = minimal_get_block();
  let mut held = Vec::new();
  let mut refused_wire = 0usize;

  for start in (0..TOTAL).step_by(16) {
    let end = (start + 16).min(TOTAL);
    let mut batch = Vec::new();
    for i in start..end {
      let stream_id = sid(1 + i * 2);
      batch.extend_from_slice(&raw_headers_frame(stream_id, &block, true, true));
    }
    engine
      .receive(t0, &batch, |item| {
        if let Inbound::Request(req) = item {
          held.push(req.key());
        }
      })
      .expect("request flood must keep server engine open");
    for (hdr, payload) in parse_wire_frames(&take_all(&mut engine, t0, &mut exposed)) {
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      if hdr.frame_type() == FrameType::RstStream {
        let code = H2Error::from_code(u32::from_be_bytes([
          payload[0], payload[1], payload[2], payload[3],
        ]));
        assert_eq!(code, H2Error::RefusedStream);
        refused_wire += 1;
      }
    }
  }

  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(held.len(), 128, "admitted requests must be capped at 128");
  assert_eq!(engine.stats().open(), 128);
  assert_eq!(refused_wire, 872);

  // Attempting to answer each held stream fails with SendRefused::Invalid; releasing resets each.
  let mut reset_internal = 0usize;
  for key in held {
    assert_eq!(
      engine.respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true
      ),
      Err(SendRefused::Invalid)
    );
    assert_eq!(
      engine.respond(
        t0,
        key,
        ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
        BodyLength::Exact(0),
        true
      ),
      Err(SendRefused::Invalid)
    );
    engine.release(t0, key);
    for (hdr, payload) in parse_wire_frames(&take_all(&mut engine, t0, &mut exposed)) {
      assert_ne!(hdr.frame_type(), FrameType::Headers);
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      if hdr.frame_type() == FrameType::RstStream {
        let code = H2Error::from_code(u32::from_be_bytes([
          payload[0], payload[1], payload[2], payload[3],
        ]));
        assert_eq!(code, H2Error::InternalError);
        reset_internal += 1;
      }
    }
  }

  assert_eq!(refused_wire + reset_internal, TOTAL as usize);
  assert_eq!(engine.stats().open(), 0);
  assert_eq!(engine.stage(), Stage::Open);

  // Restoring peer SETTINGS_MAX_HEADER_LIST_SIZE lets a fresh request succeed on the same engine.
  let next_sid = sid(1 + TOTAL * 2);
  let mut recover = raw_settings(&[Setting::new(SETTING_MAX_HEADER_LIST_SIZE, 65_536)]);
  recover.extend_from_slice(&raw_headers_frame(next_sid, &block, true, true));
  let mut recovered_key = None;
  engine
    .receive(t0, &recover, |item| {
      if let Inbound::Request(req) = item {
        recovered_key = Some(req.key());
      }
    })
    .expect("recovery request");
  let key = recovered_key.expect("recovered stream admitted");
  assert_eq!(
    engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true
      )
      .expect("200 OK after restoring peer cap"),
    BodyRule::Send
  );
  engine.release(t0, key);
  let out_frames = parse_wire_frames(&take_all(&mut engine, t0, &mut exposed));
  assert!(
    out_frames
      .iter()
      .any(|(hdr, _)| hdr.frame_type() == FrameType::Headers && hdr.stream_id() == next_sid)
  );
  assert_eq!(engine.stage(), Stage::Open);
}

#[test]
fn idle_timeout_is_not_reset_by_peer_settings_or_ping_frames() {
  let idle_limit = Duration::from_secs(10);
  let opts = Options::server()
    .with_handshake(None)
    .with_timeouts(
      Timeouts::server()
        .with_idle(Some(idle_limit))
        .with_write(None),
    )
    .with_keep_alive(None);

  // 1. Continuous peer SETTINGS frames during an idle interval do not extend the idle deadline.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
    let mut exposed = 0u64;
    server_raw_handshake(&mut engine, t0, &mut exposed, &[]);
    assert_eq!(engine.deadline(), Some(t0 + idle_limit));

    for sec in 1..10u64 {
      let t = t0 + Duration::from_secs(sec);
      engine
        .receive(t, &raw_settings_empty(false), |_| {})
        .expect("idle SETTINGS");
      let wire = parse_wire_frames(&take_all(&mut engine, t, &mut exposed));
      assert!(wire.iter().any(
        |(hdr, _)| hdr.frame_type() == FrameType::Settings && hdr.flags().contains(Flags::ACK)
      ));
      engine.handle_deadline(t, |_| {}).expect("before idle end");
      assert_eq!(engine.stage(), Stage::Open);
      assert_eq!(
        engine.deadline(),
        Some(t0 + idle_limit),
        "SETTINGS at +{sec}s must not extend idle deadline"
      );
    }

    let t_end = t0 + idle_limit;
    engine
      .handle_deadline(t_end, |_| {})
      .expect("idle expiry enters graceful shutdown");
    assert_eq!(engine.stage(), Stage::Draining);
    let goaways = parse_wire_frames(&take_all(&mut engine, t_end, &mut exposed));
    assert!(
      goaways
        .iter()
        .any(|(hdr, _)| hdr.frame_type() == FrameType::GoAway),
      "idle timeout must emit graceful GOAWAY"
    );
  }

  // 2. After completing a stream, continuous peer PING and SETTINGS frames still expire on time.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    server_handshake(&mut engine, &mut client, t0, &mut exposed);

    let t_req = t0 + Duration::from_secs(2);
    let _s1 = client.send_get("/done", &[]);
    let cli_bytes = client.take_tx();
    let mut k1 = None;
    engine
      .receive(t_req, &cli_bytes, |item| {
        if let Inbound::Request(req) = item {
          k1 = Some(req.key());
        }
      })
      .expect("recv req");
    let k1 = k1.expect("request key");

    let t_idle_start = t0 + Duration::from_secs(3);
    engine
      .respond(
        t_idle_start,
        k1,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("respond");
    engine.release(t_idle_start, k1);
    flush_server_to_client(&mut engine, &mut client, t_idle_start, &mut exposed);
    assert_eq!(engine.stats().open(), 0);

    for offset in [2u64, 4, 6, 8, 9] {
      let t = t_idle_start + Duration::from_secs(offset);
      let mut frames = raw_ping([offset as u8; 8], false);
      frames.extend_from_slice(&raw_settings_empty(false));
      engine
        .receive(t, &frames, |_| {})
        .expect("idle PING+SETTINGS");
      let _ = take_all(&mut engine, t, &mut exposed);
      engine.handle_deadline(t, |_| {}).expect("before idle end");
      assert_eq!(engine.stage(), Stage::Open);
    }

    let t_expire = t_idle_start + idle_limit;
    engine
      .handle_deadline(t_expire, |_| {})
      .expect("idle expiry after completed stream");
    assert_eq!(engine.stage(), Stage::Draining);
  }
}

#[test]
fn empty_outbound_body_chunks_dropped_immediately_when_window_stalled() {
  // 1. Client outbound body stalled at zero stream window drops empty chunks immediately.
  {
    let t0 = Instant::now();
    let mut engine =
      Engine::<Client, TrackedChunk>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(
      CoreLimits::for_server()
        .with_initial_window_size(16_384)
        .expect("16 KiB stream win"),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let head = Request::post("https://a.example/upload")
      .expect("post")
      .into_parts()
      .0;
    let key = engine
      .request(
        t0,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("request");
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    let live = Arc::new(AtomicUsize::new(0));
    // Fill the entire 16 KiB peer stream window to stall outbound DATA.
    assert!(
      engine
        .send(
          t0,
          key,
          TrackedChunk::new(Bytes::from(vec![b'A'; 16_384]), &live)
        )
        .expect("fill window")
    );
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(peer.streams[&sid(1)].data.len(), 16_384);

    // Queue one real chunk that stays buffered while window == 0.
    assert!(
      engine
        .send(
          t0,
          key,
          TrackedChunk::new(Bytes::from(vec![b'B'; 4_096]), &live)
        )
        .expect("queue stalled chunk")
    );
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(peer.streams[&sid(1)].data.len(), 16_384);
    let live_before = live.load(Ordering::SeqCst);
    assert_eq!(
      live_before, 1,
      "only the one stalled non-empty chunk is live"
    );

    // Repeated zero-length writes must drop immediately without allocating queue places.
    for _ in 0..10_000 {
      assert!(
        engine
          .send(t0, key, TrackedChunk::empty(&live))
          .expect("empty chunk accepted")
      );
      assert_eq!(
        live.load(Ordering::SeqCst),
        live_before,
        "empty chunk must be dropped immediately inside Outbound::push"
      );
    }

    // Reopening the window delivers the exact queued non-empty payload cleanly.
    peer.conn.release_data(sid(1), 16_384).expect("release");
    peer.conn.flush_window_updates().expect("flush wu");
    let wu = peer.take_tx();
    engine.receive(t0, &wu, |_| {}).expect("recv wu");
    engine.finish(t0, key, None).expect("finish");
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(peer.streams[&sid(1)].data.len(), 16_384 + 4_096);
    assert!(peer.streams[&sid(1)].end_stream);
  }

  // 2. Server outbound response body stalled at zero stream window also drops empty chunks.
  {
    let t0 = Instant::now();
    let mut engine =
      Engine::<Server, TrackedChunk>::new(&Options::server(), t0).expect("server engine");
    let mut client = ClientPeer::with_limits(
      CoreLimits::for_client()
        .with_initial_window_size(16_384)
        .expect("16 KiB client win"),
    );
    client.auto_release = false;
    let mut exposed = 0u64;
    server_handshake(&mut engine, &mut client, t0, &mut exposed);

    let s1 = client.send_get("/stream", &[]);
    let cli_wire = client.take_tx();
    let mut req_key = None;
    engine
      .receive(t0, &cli_wire, |item| {
        if let Inbound::Request(r) = item {
          req_key = Some(r.key());
        }
      })
      .expect("recv get");
    let key = req_key.expect("req key");

    engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .expect("respond");

    let live = Arc::new(AtomicUsize::new(0));
    assert!(
      engine
        .send(
          t0,
          key,
          TrackedChunk::new(Bytes::from(vec![b'C'; 16_384]), &live)
        )
        .expect("fill client window")
    );
    flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(client.streams[&s1].data.len(), 16_384);

    assert!(
      engine
        .send(
          t0,
          key,
          TrackedChunk::new(Bytes::from(vec![b'D'; 2_048]), &live)
        )
        .expect("stalled server chunk")
    );
    flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(live.load(Ordering::SeqCst), 1);

    for _ in 0..10_000 {
      assert!(
        engine
          .send(t0, key, TrackedChunk::empty(&live))
          .expect("empty server chunk")
      );
      assert_eq!(live.load(Ordering::SeqCst), 1);
    }

    client.conn.release_data(s1, 16_384).expect("release");
    client.conn.flush_window_updates().expect("flush wu");
    let wu = client.take_tx();
    engine.receive(t0, &wu, |_| {}).expect("recv wu");
    engine.finish(t0, key, None).expect("finish");
    engine.release(t0, key);
    flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(client.streams[&s1].data.len(), 16_384 + 2_048);
    assert!(client.streams[&s1].end_stream);
  }
}

#[test]
fn server_engine_buffers_truncated_ping_and_bounds_stall_with_request_head_timeout() {
  let req_head_limit = Duration::from_secs(5);
  let idle_limit = Duration::from_secs(60);
  let opts = Options::server()
    .with_handshake(None)
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(req_head_limit))
        .with_idle(Some(idle_limit))
        .with_write(None),
    )
    .with_keep_alive(None);

  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut exposed = 0u64;
  server_raw_handshake(&mut engine, t0, &mut exposed, &[]);
  assert_eq!(engine.deadline(), Some(t0 + idle_limit));

  // Part A: partial PING buffers across multiple reads and completes cleanly.
  let ping1 = raw_ping(*b"p1ng2345", false);
  let t1 = t0 + Duration::from_secs(1);
  engine
    .receive(t1, &ping1[..12], |_| {})
    .expect("partial PING header + 3 payload bytes");
  assert_eq!(engine.stage(), Stage::Open);
  assert!(take_all(&mut engine, t1, &mut exposed).is_empty());
  assert_eq!(
    engine.deadline(),
    Some(t1 + req_head_limit),
    "stalled partial frame must arm request_head clock"
  );

  let t2 = t0 + Duration::from_secs(2);
  engine
    .receive(t2, &ping1[12..14], |_| {})
    .expect("more partial PING bytes");
  assert!(take_all(&mut engine, t2, &mut exposed).is_empty());
  assert_eq!(
    engine.deadline(),
    Some(t1 + req_head_limit),
    "additional partial bytes must not reset request_head clock"
  );

  let t3 = t0 + Duration::from_secs(3);
  engine
    .receive(t3, &ping1[14..17], |_| {})
    .expect("final PING bytes");
  let ack_frames = parse_wire_frames(&take_all(&mut engine, t3, &mut exposed));
  assert_eq!(ack_frames.len(), 1);
  assert_eq!(ack_frames[0].0.frame_type(), FrameType::Ping);
  assert!(ack_frames[0].0.flags().contains(Flags::ACK));
  assert_eq!(ack_frames[0].1.as_slice(), b"p1ng2345");

  // Once completed, request_head is stopped; reaching t1 + req_head_limit does not fail.
  let t_after_old_deadline = t1 + req_head_limit;
  engine
    .handle_deadline(t_after_old_deadline, |_| {})
    .expect("stopped request_head must not fire after PING completed");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(engine.deadline(), Some(t0 + idle_limit));

  // Part B: permanently stalled truncated PING is terminated by request_head timeout.
  let ping2 = raw_ping(*b"stalled!", false);
  let t4 = t_after_old_deadline + Duration::from_secs(1);
  engine
    .receive(t4, &ping2[..12], |_| {})
    .expect("second truncated PING");
  assert_eq!(engine.deadline(), Some(t4 + req_head_limit));

  engine
    .handle_deadline(t4 + Duration::from_secs(4), |_| {})
    .expect("still open before request_head expiry");
  assert_eq!(engine.stage(), Stage::Open);

  let fault = engine
    .handle_deadline(t4 + req_head_limit, |_| {})
    .expect_err("stalled truncated PING must time out with RequestHead");
  assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::RequestHead));
  assert_eq!(engine.stage(), Stage::Closing);

  let out = parse_wire_frames(&take_all(&mut engine, t4 + req_head_limit, &mut exposed));
  assert!(out.iter().any(|(hdr, payload)| {
    hdr.frame_type() == FrameType::GoAway
      && payload.len() >= 8
      && H2Error::from_code(u32::from_be_bytes([
        payload[4], payload[5], payload[6], payload[7],
      ]))
        == H2Error::EnhanceYourCalm
  }));
  assert_eq!(engine.stage(), Stage::Closed);
}

#[test]
fn expect_100_continue_ignored_on_bodiless_end_stream_requests() {
  // 1. Server engine suppresses expects_continue when HEADERS has END_STREAM.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    server_handshake(&mut engine, &mut client, t0, &mut exposed);

    let s1 = client
      .send_request_head(
        &[
          (b":method".to_vec(), b"POST".to_vec()),
          (b":scheme".to_vec(), b"https".to_vec()),
          (b":authority".to_vec(), b"a.example".to_vec()),
          (b":path".to_vec(), b"/bodiless-post".to_vec()),
          (b"content-length".to_vec(), b"0".to_vec()),
          (b"expect".to_vec(), b"100-continue".to_vec()),
        ],
        true,
      )
      .expect("send bodiless POST with expect");
    let s3 = client.send_get("/bodiless-get", &[("expect", "100-continue")]);
    let cli_wire = client.take_tx();

    let mut received = Vec::new();
    engine
      .receive(t0, &cli_wire, |item| {
        if let Inbound::Request(req) = item {
          received.push((req.key(), req.is_end(), req.expects_continue()));
        }
      })
      .expect("server recv bodiless expect requests");
    assert_eq!(received.len(), 2);
    for &(key, is_end, expects_continue) in &received {
      assert!(is_end);
      assert!(
        !expects_continue,
        "bodiless END_STREAM request must never report expects_continue"
      );
      engine
        .respond(
          t0,
          key,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("200 OK");
      engine.release(t0, key);
    }
    flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);

    for stream_id in [s1, s3] {
      let st = &client.streams[&stream_id];
      assert!(
        st.interims.is_empty(),
        "no 100 Continue may be sent on bodiless stream {stream_id}"
      );
      assert!(
        st.headers
          .iter()
          .any(|f| f.name == b":status" && f.value == b"200")
      );
      assert!(st.end_stream);
    }
  }

  // 2. Client engine omits expect: 100-continue on bodiless/END_STREAM requests.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let get_head = Request::get("https://a.example/no-body")
      .expect("get")
      .into_parts()
      .0;
    let post_head = Request::post("https://a.example/empty-post")
      .expect("post")
      .into_parts()
      .0;
    let settings = RequestSettings::default().with_expects_continue(true);

    let _k1 = engine
      .request(t0, get_head, BodyLength::Exact(0), true, settings.clone())
      .expect("get");
    let _k2 = engine
      .request(t0, post_head, BodyLength::Exact(0), true, settings)
      .expect("empty post");
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    for stream_id in [sid(1), sid(3)] {
      let st = &peer.streams[&stream_id];
      assert!(st.headers_end_stream);
      assert!(
        !st.headers.iter().any(|f| f.name == b"expect"),
        "client must omit expect header on bodiless END_STREAM stream {stream_id}"
      );
    }
  }
}

#[test]
fn client_reports_reset_error_on_mid_body_rst_stream_no_error() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Case A: HEADERS(END_STREAM=false), zero DATA, then RST_STREAM(NO_ERROR) -> Reset error.
  let k1 = engine
    .request(
      t0,
      Request::get("https://a.example/no-data-rst")
        .expect("get")
        .into_parts()
        .0,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  peer.send_response_head(sid(1), "200", &[]);
  peer.reset(sid(1), H2Error::NoError);
  let wire1 = peer.take_tx();

  let mut saw_resp1 = false;
  let mut saw_stopped1 = false;
  let mut failed1 = None;
  engine
    .receive(t0, &wire1, |item| match item {
      Inbound::Response(r) if r.key() == k1 => {
        assert!(!r.is_end());
        saw_resp1 = true;
      }
      Inbound::Stopped(k) if k == k1 => saw_stopped1 = true,
      Inbound::Failed(f) if f.key() == k1 => failed1 = Some(f.fault()),
      Inbound::Data(d) if d.key() == k1 => {
        assert!(!d.is_end(), "must not deliver EOF before reset");
      }
      _ => {}
    })
    .expect("stream-scoped reset");
  assert!(saw_resp1);
  assert!(
    !saw_stopped1,
    "premature RST_STREAM(NO_ERROR) is not Stopped"
  );
  let f1 = failed1.expect("premature RST_STREAM(NO_ERROR) must report Failed");
  assert_eq!(f1.kind(), ErrorKind::Reset);
  assert_eq!(f1.code(), Some(Reason::NoError));
  engine.release(t0, k1);

  // Case B: HEADERS(END_STREAM=false), partial DATA(END_STREAM=false), then RST_STREAM(NO_ERROR).
  let k2 = engine
    .request(
      t0,
      Request::get("https://a.example/partial-data-rst")
        .expect("get")
        .into_parts()
        .0,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  peer.send_response_head(sid(3), "200", &[]);
  peer
    .send_data_chunk(sid(3), b"partial-body", false)
    .expect("partial data");
  peer.reset(sid(3), H2Error::NoError);
  let wire2 = peer.take_tx();

  let mut got_data2 = Vec::new();
  let mut saw_end2 = false;
  let mut saw_stopped2 = false;
  let mut failed2 = None;
  engine
    .receive(t0, &wire2, |item| match item {
      Inbound::Data(d) if d.key() == k2 => {
        got_data2.extend_from_slice(d.payload());
        if d.is_end() {
          saw_end2 = true;
        }
      }
      Inbound::Stopped(k) if k == k2 => saw_stopped2 = true,
      Inbound::Failed(f) if f.key() == k2 => failed2 = Some(f.fault()),
      _ => {}
    })
    .expect("mid-body reset");
  assert_eq!(got_data2, b"partial-body");
  assert!(!saw_end2, "mid-body reset must never synthesize END_STREAM");
  assert!(!saw_stopped2);
  let f2 = failed2.expect("mid-body RST_STREAM(NO_ERROR) must report Failed");
  assert_eq!(f2.kind(), ErrorKind::Reset);
  assert_eq!(f2.code(), Some(Reason::NoError));
  engine.release(t0, k2);

  // Case C (contrast): server sends complete response (END_STREAM=true) on an open-upload POST
  // and THEN sends RST_STREAM(NO_ERROR) -> clean Inbound::Stopped, not a failure.
  let k3 = engine
    .request(
      t0,
      Request::post("https://a.example/early-answer")
        .expect("post")
        .into_parts()
        .0,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k3");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  peer.send_response(sid(5), "200", &[], b"complete", None);
  peer.reset(sid(5), H2Error::NoError);
  let wire3 = peer.take_tx();

  let mut saw_stopped3 = false;
  let mut failed3 = None;
  engine
    .receive(t0, &wire3, |item| match item {
      Inbound::Stopped(k) if k == k3 => saw_stopped3 = true,
      Inbound::Failed(f) if f.key() == k3 => failed3 = Some(f.fault()),
      _ => {}
    })
    .expect("post-END_STREAM NO_ERROR reset");
  assert!(saw_stopped3);
  assert_eq!(failed3, None);
  engine.release(t0, k3);
  assert_eq!(engine.stage(), Stage::Open);
}

#[test]
fn idle_streams_do_not_starve_active_upload_under_tight_connection_window() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::with_limits(
    CoreLimits::for_server()
      .with_connection_window_size(65_535)
      .expect("65535 conn window")
      .with_initial_window_size(131_072)
      .expect("128 KiB stream window"),
  );
  peer.auto_release = false;
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Open 10 idle streams that remain open with no queued outbound data.
  let mut idle_keys = Vec::new();
  for i in 0..10u32 {
    let head = Request::post(&format!("https://a.example/idle/{i}"))
      .expect("post")
      .into_parts()
      .0;
    let key = engine
      .request(
        t0,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("open idle stream");
    idle_keys.push(key);
  }

  // Open one active upload stream and queue the full 65,535-byte connection window.
  let active_head = Request::post("https://a.example/active")
    .expect("post")
    .into_parts()
    .0;
  let active_key = engine
    .request(
      t0,
      active_head,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("open active stream");
  let active_sid = sid(21);
  let _ = engine
    .send(t0, active_key, Bytes::from(vec![b'X'; 65_535]))
    .expect("queue 65535 bytes");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Active stream must receive the ENTIRE 65,535-byte connection window with zero withheld for
  // the 10 open idle streams.
  assert_eq!(peer.streams[&active_sid].data.len(), 65_535);
  for i in 0..10u32 {
    assert!(
      peer.streams[&sid(1 + i * 2)].data.is_empty(),
      "idle stream {} should have sent zero DATA",
      1 + i * 2
    );
  }

  // Granting 16 KiB more connection window goes straight to the active stream too.
  peer
    .conn
    .grant_connection_window(16_384)
    .expect("grant conn window");
  let wu = peer.take_tx();
  engine.receive(t0, &wu, |_| {}).expect("recv conn wu");
  let _ = engine
    .send(t0, active_key, Bytes::from(vec![b'Y'; 16_384]))
    .expect("queue 16 KiB more");
  engine.finish(t0, active_key, None).expect("finish active");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(peer.streams[&active_sid].data.len(), 65_535 + 16_384);
  assert!(peer.streams[&active_sid].end_stream);

  for key in idle_keys {
    engine.release(t0, key);
  }
  engine.release(t0, active_key);
}

#[test]
fn sensitive_credential_and_cookie_headers_wire_encode_never_indexed() {
  // 1. Client outbound HEADERS decoded directly from raw wire frames via h2-proto HPACK Decoder.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let mut wire_dec = Decoder::new(4_096);

    // Send two identical requests carrying authorization, proxy-authorization, cookie, and a
    // non-sensitive header; both streams must encode all sensitive fields as never_index == true.
    for expected_sid in [sid(1), sid(3)] {
      let req = Request::get("https://a.example/auth")
        .expect("get")
        .with_field("authorization", "Bearer secret-access-token")
        .expect("authorization")
        .with_field("proxy-authorization", "Basic cHJveHk6c2VjcmV0")
        .expect("proxy-authorization")
        .with_field("cookie", "session=top-secret-cookie")
        .expect("cookie")
        .with_field("x-public", "visible-value")
        .expect("x-public");
      let _key = engine
        .request(
          t0,
          req.into_parts().0,
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("submit request");
      let raw_wire = take_all(&mut engine, t0, &mut exposed);
      peer.feed(&raw_wire).expect("peer feed");

      let decoded = decode_wire_header_blocks(&raw_wire, &mut wire_dec);
      assert_eq!(decoded.len(), 1);
      assert_eq!(decoded[0].0, expected_sid);

      let find = |name: &[u8]| -> &WireHeader {
        decoded[0]
          .1
          .iter()
          .find(|f| f.name == name)
          .unwrap_or_else(|| {
            panic!(
              "missing header {} on stream {expected_sid}",
              String::from_utf8_lossy(name)
            )
          })
      };

      let auth = find(b"authorization");
      assert_eq!(auth.value, b"Bearer secret-access-token");
      assert!(
        auth.never_index,
        "authorization must be HPACK never-indexed"
      );

      let proxy_auth = find(b"proxy-authorization");
      assert_eq!(proxy_auth.value, b"Basic cHJveHk6c2VjcmV0");
      assert!(
        proxy_auth.never_index,
        "proxy-authorization must be HPACK never-indexed"
      );

      let cookie = find(b"cookie");
      assert_eq!(cookie.value, b"session=top-secret-cookie");
      assert!(cookie.never_index, "cookie must be HPACK never-indexed");

      let public = find(b"x-public");
      assert_eq!(public.value, b"visible-value");
      assert!(!public.never_index, "non-sensitive header stays indexable");
    }
  }

  // 2. Server outbound response HEADERS (and trailers) decoded from raw wire frames via HPACK.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    server_handshake(&mut engine, &mut client, t0, &mut exposed);

    let mut wire_dec = Decoder::new(4_096);

    for expected_sid in [sid(1), sid(3)] {
      let req_sid = client.send_get("/login", &[]);
      assert_eq!(req_sid, expected_sid);
      let cli_wire = client.take_tx();
      let mut key = None;
      engine
        .receive(t0, &cli_wire, |item| {
          if let Inbound::Request(r) = item {
            key = Some(r.key());
          }
        })
        .expect("server recv get");
      let key = key.expect("request key");

      let mut head = ResponseHead::new(StatusCode::OK);
      head
        .fields_mut()
        .append("set-cookie", "sid=secret-session; HttpOnly; Secure")
        .expect("set-cookie");
      head
        .fields_mut()
        .append("cookie", "echoed=secret")
        .expect("cookie");
      head
        .fields_mut()
        .append("authorization", "Bearer resp-secret")
        .expect("authorization");
      head
        .fields_mut()
        .append("proxy-authorization", "Basic cmVzcDpzZWNyZXQ=")
        .expect("proxy-authorization");
      head
        .fields_mut()
        .append("x-public", "cacheable")
        .expect("x-public");

      engine
        .respond(t0, key, head, BodyLength::Unknown, false)
        .expect("respond");

      let mut trailers = Fields::new();
      trailers
        .append("set-cookie", "tr=secret-trailer-cookie")
        .expect("trailer set-cookie");
      trailers
        .append("x-trailer-public", "ok")
        .expect("trailer public");
      engine
        .finish(t0, key, Some(trailers))
        .expect("finish with trailers");
      engine.release(t0, key);

      let raw_wire = take_all(&mut engine, t0, &mut exposed);
      client.feed(&raw_wire).expect("client feed");

      let decoded = decode_wire_header_blocks(&raw_wire, &mut wire_dec);
      assert_eq!(decoded.len(), 2, "expected response HEADERS and trailers");
      assert_eq!(decoded[0].0, expected_sid);
      assert_eq!(decoded[1].0, expected_sid);

      for (name, expected_val) in [
        (
          b"set-cookie" as &[u8],
          b"sid=secret-session; HttpOnly; Secure" as &[u8],
        ),
        (b"cookie", b"echoed=secret"),
        (b"authorization", b"Bearer resp-secret"),
        (b"proxy-authorization", b"Basic cmVzcDpzZWNyZXQ="),
      ] {
        let field = decoded[0]
          .1
          .iter()
          .find(|f| f.name == name)
          .unwrap_or_else(|| {
            panic!(
              "missing response header {} on stream {expected_sid}",
              String::from_utf8_lossy(name)
            )
          });
        assert_eq!(field.value, expected_val);
        assert!(
          field.never_index,
          "response {} must be HPACK never-indexed",
          String::from_utf8_lossy(name)
        );
      }
      let resp_public = decoded[0]
        .1
        .iter()
        .find(|f| f.name == b"x-public")
        .expect("x-public");
      assert!(!resp_public.never_index);

      let tr_cookie = decoded[1]
        .1
        .iter()
        .find(|f| f.name == b"set-cookie")
        .expect("trailer set-cookie");
      assert_eq!(tr_cookie.value, b"tr=secret-trailer-cookie");
      assert!(tr_cookie.never_index);
      let tr_pub = decoded[1]
        .1
        .iter()
        .find(|f| f.name == b"x-trailer-public")
        .expect("trailer x-trailer-public");
      assert!(!tr_pub.never_index);
    }
  }
}

#[test]
fn outbound_h2_translation_strips_connection_options_with_non_utf8_and_preserves_end_to_end_fields()
{
  // 1. Client outbound request and request trailers.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let mut req_head = Request::post("https://a.example/forward")
      .expect("post")
      .into_parts()
      .0;
    let f = req_head.fields_mut();
    f.append("connection", "keep-alive, x-hop-1")
      .expect("conn1");
    f.append("connection", &b"\x80\xff, x-hop-2, te"[..])
      .expect("non-utf8 conn2");
    f.append("keep-alive", "timeout=5").expect("keep-alive");
    f.append("proxy-connection", "keep-alive")
      .expect("proxy-connection");
    f.append("x-hop-1", "drop-me-1").expect("x-hop-1");
    f.append("x-hop-2", "drop-me-2").expect("x-hop-2");
    f.append("te", "gzip").expect("te gzip");
    f.append("te", "trailers").expect("te trailers");
    f.append("trailer", "x-checksum").expect("trailer");
    f.append("proxy-authorization", "Basic dXNlcjpwYXNz")
      .expect("proxy-authorization");
    f.append("x-keep", "end-to-end").expect("x-keep");

    let key = engine
      .request(
        t0,
        req_head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("request");

    let mut req_trailers = Fields::new();
    req_trailers
      .append("connection", "x-tr-hop-a")
      .expect("tr conn1");
    req_trailers
      .append("connection", &b"\xff\xfe, x-tr-hop-b"[..])
      .expect("tr non-utf8 conn2");
    req_trailers
      .append("keep-alive", "timeout=5")
      .expect("tr keep-alive");
    req_trailers
      .append("transfer-encoding", "chunked")
      .expect("tr te-enc");
    req_trailers.append("upgrade", "h2c").expect("tr upgrade");
    req_trailers.append("te", "trailers").expect("tr te");
    req_trailers.append("x-tr-hop-a", "drop").expect("tr hop a");
    req_trailers.append("x-tr-hop-b", "drop").expect("tr hop b");
    req_trailers
      .append("x-checksum", "sha256=ok")
      .expect("tr checksum");

    engine
      .finish(t0, key, Some(req_trailers))
      .expect("finish with trailers");
    flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    let st = &peer.streams[&sid(1)];
    assert!(st.headers_complete);
    for stripped in [
      b"connection" as &[u8],
      b"keep-alive",
      b"proxy-connection",
      b"x-hop-1",
      b"x-hop-2",
    ] {
      assert!(
        !st.headers.iter().any(|h| h.name == stripped),
        "request header {} must be stripped",
        String::from_utf8_lossy(stripped)
      );
    }

    let te_vals: Vec<&[u8]> = st
      .headers
      .iter()
      .filter(|h| h.name == b"te")
      .map(|h| h.value.as_slice())
      .collect();
    assert_eq!(
      te_vals,
      vec![b"trailers".as_slice()],
      "only TE: trailers must survive request translation"
    );
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"trailer" && h.value == b"x-checksum")
    );
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"proxy-authorization" && h.value == b"Basic dXNlcjpwYXNz")
    );
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"x-keep" && h.value == b"end-to-end")
    );

    assert!(st.trailers_complete);
    for stripped in [
      b"connection" as &[u8],
      b"keep-alive",
      b"transfer-encoding",
      b"upgrade",
      b"te",
      b"x-tr-hop-a",
      b"x-tr-hop-b",
    ] {
      assert!(
        !st.trailers.iter().any(|h| h.name == stripped),
        "request trailer {} must be stripped",
        String::from_utf8_lossy(stripped)
      );
    }
    assert!(
      st.trailers
        .iter()
        .any(|h| h.name == b"x-checksum" && h.value == b"sha256=ok")
    );
  }

  // 2. Server outbound response and response trailers.
  {
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    server_handshake(&mut engine, &mut client, t0, &mut exposed);

    let s1 = client.send_get("/proxy-check", &[]);
    let cli_wire = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &cli_wire, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("server recv");
    let key = key.expect("key");

    let mut resp_head = ResponseHead::new(StatusCode::OK);
    let rf = resp_head.fields_mut();
    rf.append("connection", "x-resp-hop-1").expect("rconn1");
    rf.append("connection", &b"\xfe\x80, x-resp-hop-2"[..])
      .expect("non-utf8 rconn2");
    rf.append("keep-alive", "timeout=10").expect("rka");
    rf.append("proxy-connection", "keep-alive").expect("rpc");
    rf.append("transfer-encoding", "chunked").expect("rte");
    rf.append("upgrade", "websocket").expect("rup");
    rf.append("te", "trailers").expect("resp te");
    rf.append("x-resp-hop-1", "drop").expect("rhop1");
    rf.append("x-resp-hop-2", "drop").expect("rhop2");
    rf.append("trailer", "x-sig").expect("rtrailer");
    rf.append("proxy-authenticate", "Basic realm=\"edge\"")
      .expect("proxy-authenticate");
    rf.append("x-resp-keep", "ok").expect("rkeep");

    engine
      .respond(t0, key, resp_head, BodyLength::Unknown, false)
      .expect("respond");

    let mut resp_trailers = Fields::new();
    resp_trailers
      .append("connection", &b"\x80\x81, x-rtr-hop"[..])
      .expect("rtr conn");
    resp_trailers.append("x-rtr-hop", "drop").expect("rtr hop");
    resp_trailers.append("te", "trailers").expect("rtr te");
    resp_trailers.append("x-sig", "sig-1").expect("rtr sig");
    engine.finish(t0, key, Some(resp_trailers)).expect("finish");
    engine.release(t0, key);
    flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);

    let st = &client.streams[&s1];
    assert!(st.headers_complete);
    for stripped in [
      b"connection" as &[u8],
      b"keep-alive",
      b"proxy-connection",
      b"transfer-encoding",
      b"upgrade",
      b"te",
      b"x-resp-hop-1",
      b"x-resp-hop-2",
    ] {
      assert!(
        !st.headers.iter().any(|h| h.name == stripped),
        "response header {} must be stripped",
        String::from_utf8_lossy(stripped)
      );
    }
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"trailer" && h.value == b"x-sig")
    );
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"proxy-authenticate" && h.value == b"Basic realm=\"edge\"")
    );
    assert!(
      st.headers
        .iter()
        .any(|h| h.name == b"x-resp-keep" && h.value == b"ok")
    );

    assert!(st.trailers_complete);
    for stripped in [b"connection" as &[u8], b"te", b"x-rtr-hop"] {
      assert!(
        !st.trailers.iter().any(|h| h.name == stripped),
        "response trailer {} must be stripped",
        String::from_utf8_lossy(stripped)
      );
    }
    assert!(
      st.trailers
        .iter()
        .any(|h| h.name == b"x-sig" && h.value == b"sig-1")
    );
  }
}

#[test]
fn extreme_duration_max_timeouts_never_panic_on_client_or_server_engine() {
  let max_timeouts = Timeouts::server()
    .with_pool_wait(Some(Duration::MAX))
    .with_request_head(Some(Duration::MAX))
    .with_continue_wait(Some(Duration::MAX))
    .with_response_head(Some(Duration::MAX))
    .with_body(Some(Duration::MAX))
    .with_write(Some(Duration::MAX))
    .with_idle(Some(Duration::MAX))
    .with_linger(Some(Duration::MAX))
    .with_drain(Some(Duration::MAX))
    .with_total(Some(Duration::MAX));

  // 1. Server engine with Duration::MAX across handshake, idle, max_age, request_head, body,
  //    write, drain, and keepalive.
  {
    let srv_opts = Options::server()
      .with_timeouts(max_timeouts)
      .with_handshake(Some(Duration::MAX))
      .with_max_age(Some(Duration::MAX))
      .with_keep_alive(Some(
        KeepAlive::new(Duration::MAX)
          .with_timeout(Duration::MAX)
          .with_while_idle(true),
      ));
    let t0 = Instant::now();
    let mut engine = Engine::<Server, Bytes>::new(&srv_opts, t0).expect("server engine");
    assert_eq!(engine.deadline(), None);

    let mut exposed = 0u64;
    server_raw_handshake(&mut engine, t0, &mut exposed, &[]);

    // Arm request_head clock on a partial PING frame with Duration::MAX.
    let ping = raw_ping(*b"maxclock", false);
    let t1 = t0 + Duration::from_secs(60);
    engine
      .receive(t1, &ping[..11], |_| {})
      .expect("partial ping");
    engine
      .handle_deadline(t1 + Duration::from_secs(3_600), |_| {})
      .expect("request_head Duration::MAX never panics or fires");
    engine
      .receive(t1 + Duration::from_secs(3_600), &ping[11..], |_| {})
      .expect("complete ping");
    let _ = take_all(&mut engine, t1 + Duration::from_secs(3_600), &mut exposed);

    // Arm per-stream body + write clocks and graceful shutdown drain clock with Duration::MAX.
    let t_req = t1 + Duration::from_secs(3_600);
    let req_wire = raw_headers_frame(sid(1), &minimal_get_block(), false, true);
    let mut req_key = None;
    engine
      .receive(t_req, &req_wire, |item| {
        if let Inbound::Request(r) = item {
          req_key = Some(r.key());
        }
      })
      .expect("open stream");
    let key = req_key.expect("req key");
    engine.set_limit_for(t_req, key, Wait::Body, Some(Duration::MAX));
    engine.set_limit_for(t_req, key, Wait::Write, Some(Duration::MAX));
    engine.shutdown(t_req);
    engine
      .handle_deadline(t1 + Duration::from_secs(10_000), |_| {})
      .expect("drain Duration::MAX never panics");
    assert_eq!(engine.stage(), Stage::Draining);
    engine.release(t1 + Duration::from_secs(10_000), key);
  }

  // 2. Client engine with Duration::MAX timeouts plus finite keepalive interval & Duration::MAX
  //    keepalive timeout (exercises KeepAliveState::Waiting checked_add overflow path).
  {
    let cli_opts = Options::client()
      .with_timeouts(max_timeouts)
      .with_handshake(Some(Duration::MAX))
      .with_max_concurrent_streams(1)
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_secs(1))
          .with_timeout(Duration::MAX)
          .with_while_idle(true),
      ));
    let t0 = Instant::now();
    let mut engine = Engine::<Client, Bytes>::new(&cli_opts, t0).expect("client engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    // Advance past 1s keepalive interval -> enters Waiting with timeout Duration::MAX.
    let t1 = t0 + Duration::from_secs(2);
    engine
      .handle_deadline(t1, |_| {})
      .expect("keepalive ping enters Waiting without panic");
    let _ = take_all(&mut engine, t1, &mut exposed);
    engine
      .handle_deadline(t1 + Duration::from_secs(3_600), |_| {})
      .expect("keepalive Duration::MAX timeout never panics or fires");
    assert_eq!(engine.stage(), Stage::Open);

    // Arm continue_wait, response_head, write, and pool_wait clocks with Duration::MAX.
    let req1 = Request::post("https://a.example/one")
      .expect("post")
      .into_parts()
      .0;
    let req2 = Request::get("https://a.example/queued")
      .expect("get")
      .into_parts()
      .0;
    let k1 = engine
      .request(
        t1,
        req1,
        BodyLength::Unknown,
        false,
        RequestSettings::default()
          .with_expects_continue(true)
          .with_limit_for(Wait::ResponseHead, Some(Duration::MAX))
          .with_limit_for(Wait::Body, Some(Duration::MAX))
          .with_limit_for(Wait::Write, Some(Duration::MAX)),
      )
      .expect("k1");
    let k2 = engine
      .request(
        t1,
        req2,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k2 queued for pool_wait");
    flush_client_to_peer(&mut engine, &mut peer, t1, &mut exposed);

    let t2 = t1 + Duration::from_secs(7_200);
    engine
      .handle_deadline(t2, |_| {})
      .expect("all Duration::MAX stream clocks stay safe");
    engine.shutdown(t2);
    engine
      .handle_deadline(t2 + Duration::from_secs(7_200), |_| {})
      .expect("client drain Duration::MAX stays safe");
    engine.release(t2, k1);
    engine.release(t2, k2);
  }
}

#[cfg(feature = "tokio")]
mod driver_tests {
  use super::{minimal_get_block, raw_headers_frame, raw_settings, raw_settings_empty, sid};
  use fulmar_h2::{ClientConnection, KeepAlive, Options, Reason, ServerConnection, Switch, Tunnel};
  use fulmar_net::NetStream;
  use fulmar_proto::{
    Body, BodyLength, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Request, Response,
    StatusCode, Timeouts,
  };
  use futures_util::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
  use h2_proto::{
    CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, FrameType, H2Error, Limits as CoreLimits, Setting,
    StreamId,
    frame::{Flags, SETTING_MAX_HEADER_LIST_SIZE, decode_header},
  };
  use http_sim::{
    Plan,
    h2::{H2Client, H2Server, ScriptControl},
    link,
  };
  use std::{
    future::Future,
    pin::{Pin, pin},
    sync::{
      Arc,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;

  struct FlagWaker(AtomicBool);

  impl FlagWaker {
    fn new() -> (Waker, Arc<Self>) {
      let flag = Arc::new(Self(AtomicBool::new(false)));
      (Waker::from(Arc::clone(&flag)), flag)
    }

    fn is_set(&self) -> bool {
      self.0.load(Ordering::SeqCst)
    }
  }

  impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
      self.0.store(true, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
      self.0.store(true, Ordering::SeqCst);
    }
  }

  fn step_server(srv: &mut H2Server) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(srv.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  fn step_client(cli: &mut H2Client) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(cli.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  async fn yield_rounds(n: usize) {
    for _ in 0..n {
      tokio::task::yield_now().await;
    }
  }

  async fn read_one_frame<R: futures_util::AsyncRead + Unpin>(
    reader: &mut R,
  ) -> (h2_proto::FrameHeader, Vec<u8>) {
    let mut hdr_bytes = [0u8; FRAME_HEADER_LEN];
    reader
      .read_exact(&mut hdr_bytes)
      .await
      .expect("read frame header");
    let hdr = decode_header(&hdr_bytes).expect("decode header");
    let mut payload = vec![0u8; hdr.length() as usize];
    if !payload.is_empty() {
      reader
        .read_exact(&mut payload)
        .await
        .expect("read frame payload");
    }
    (hdr, payload)
  }

  async fn open_sim_tunnel(
    srv: &mut H2Server,
    conn: &ClientConnection,
    path: &str,
  ) -> (StreamId, Tunnel) {
    let req = Request::get(&format!("http://sim.test{path}"))
      .expect("uri")
      .with_upgrade("echo")
      .expect("upgrade");
    let task = tokio::spawn({
      let conn = conn.clone();
      async move { conn.open_tunnel(req).await }
    });
    let mut opened_sid = None;
    for _ in 0..40 {
      yield_rounds(3).await;
      step_server(srv);
      if let Some((&stream_id, _)) = srv.streams().iter().find(|(_, st)| st.path() == Some(path)) {
        opened_sid = Some(stream_id);
        break;
      }
    }
    let stream_id = opened_sid.expect("server must receive Extended CONNECT");
    srv
      .send_response_head(stream_id, 200, &[], false)
      .expect("200 OK");
    for _ in 0..40 {
      step_server(srv);
      yield_rounds(3).await;
      if task.is_finished() {
        break;
      }
    }
    let Switch::Switched(head, tunnel) = task.await.expect("join").expect("open_tunnel") else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);
    (stream_id, tunnel)
  }

  #[tokio::test(start_paused = true)]
  async fn server_driver_caps_live_handlers_and_resets_streams_under_zero_max_header_list_size() {
    const TOTAL_REQUESTS: u32 = 1_000;
    const MAX_LIVE: usize = 128;

    let (c_end, s_end) = link(2002, Plan::new());
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server()).expect("server connection");
    assert_eq!(server.max_concurrent_streams(), MAX_LIVE as u32);

    let live_handlers = Arc::new(AtomicUsize::new(0));
    let peak_handlers = Arc::new(AtomicUsize::new(0));
    let (release_tx, mut release_rx) = tokio::sync::oneshot::channel::<()>();

    let srv_live = Arc::clone(&live_handlers);
    let srv_peak = Arc::clone(&peak_handlers);
    let srv_task = tokio::spawn(async move {
      let mut held = Vec::new();
      // Phase 1: hold every admitted Exchange unreleased during the 1,000-request flood.
      loop {
        tokio::select! {
          next = server.next_request() => {
            let ex = next.expect("server must stay open during flood").expect("exchange");
            let cur = srv_live.fetch_add(1, Ordering::SeqCst) + 1;
            srv_peak.fetch_max(cur, Ordering::SeqCst);
            held.push(ex);
          }
          _ = &mut release_rx => {
            break;
          }
        }
      }

      assert_eq!(
        held.len(),
        MAX_LIVE,
        "server must admit at most 128 concurrent handlers"
      );
      assert_eq!(server.stats().open(), MAX_LIVE);

      // Now answer each of the 128 held handlers while peer still advertises 0: each response
      // fails encoding, attempts fallback 500 (also unencodable), and resets its stream.
      for ex in held {
        let (_req, responder) = ex.into_parts();
        server
          .respond(responder, Response::new(StatusCode::OK))
          .expect("respond accepted on open server");
        srv_live.fetch_sub(1, Ordering::SeqCst);
      }

      // Phase 2: serve recovery request after peer raises SETTINGS_MAX_HEADER_LIST_SIZE.
      while let Some(ex) = server
        .next_request()
        .await
        .expect("server remains open after resets")
      {
        let (_req, responder) = ex.into_parts();
        server
          .respond(
            responder,
            Response::new(StatusCode::OK).with_body("still-open"),
          )
          .expect("respond to recovery request");
      }
      assert_eq!(server.stats().open(), 0);
    });

    let (mut c_read, mut c_write) = c_end.split();

    // Handshake: client advertises SETTINGS_MAX_HEADER_LIST_SIZE = 0.
    let mut init = Vec::from(CLIENT_CONNECTION_PREFACE);
    init.extend_from_slice(&raw_settings(&[Setting::new(
      SETTING_MAX_HEADER_LIST_SIZE,
      0,
    )]));
    c_write.write_all(&init).await.expect("write preface");
    c_write.flush().await.expect("flush preface");

    let mut saw_server_settings = false;
    let mut saw_settings_ack = false;
    while !saw_server_settings || !saw_settings_ack {
      let (hdr, _payload) = read_one_frame(&mut c_read).await;
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      if hdr.frame_type() == FrameType::Settings {
        if hdr.flags().contains(Flags::ACK) {
          saw_settings_ack = true;
        } else {
          saw_server_settings = true;
          c_write
            .write_all(&raw_settings_empty(true))
            .await
            .expect("write settings ack");
          c_write.flush().await.expect("flush settings ack");
        }
      }
    }

    // Flood 1,000 GET requests while reading server RST_STREAM frames concurrently.
    let req_block = minimal_get_block();
    let flood_write = async {
      for chunk_start in (0..TOTAL_REQUESTS).step_by(32) {
        let chunk_end = (chunk_start + 32).min(TOTAL_REQUESTS);
        let mut batch = Vec::new();
        for i in chunk_start..chunk_end {
          batch.extend_from_slice(&raw_headers_frame(sid(1 + i * 2), &req_block, true, true));
        }
        c_write.write_all(&batch).await.expect("write flood batch");
      }
      c_write.flush().await.expect("flush flood");
    };

    let read_refusals = async {
      let mut refused = 0usize;
      while refused < (TOTAL_REQUESTS as usize - MAX_LIVE) {
        let (hdr, payload) = read_one_frame(&mut c_read).await;
        assert_ne!(
          hdr.frame_type(),
          FrameType::GoAway,
          "flood must not close connection"
        );
        assert_ne!(
          hdr.frame_type(),
          FrameType::Headers,
          "no response HEADERS allowed when peer cap is 0"
        );
        if hdr.frame_type() == FrameType::RstStream {
          let code = H2Error::from_code(u32::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3],
          ]));
          assert_eq!(code, H2Error::RefusedStream);
          refused += 1;
        }
      }
      refused
    };

    let (_, refused_count) = tokio::join!(flood_write, read_refusals);
    assert_eq!(refused_count, 872);
    yield_rounds(10).await;
    assert_eq!(live_handlers.load(Ordering::SeqCst), MAX_LIVE);
    assert_eq!(peak_handlers.load(Ordering::SeqCst), MAX_LIVE);

    // Let the 128 held handlers answer while peer cap is still 0 -> every stream is reset.
    release_tx.send(()).expect("release held handlers");
    let mut unencodable_resets = 0usize;
    while unencodable_resets < MAX_LIVE {
      let (hdr, payload) = read_one_frame(&mut c_read).await;
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      assert_ne!(hdr.frame_type(), FrameType::Headers);
      if hdr.frame_type() == FrameType::RstStream {
        let code = H2Error::from_code(u32::from_be_bytes([
          payload[0], payload[1], payload[2], payload[3],
        ]));
        assert_eq!(code, H2Error::InternalError);
        unencodable_resets += 1;
      }
    }
    assert_eq!(refused_count + unencodable_resets, TOTAL_REQUESTS as usize);
    assert!(peak_handlers.load(Ordering::SeqCst) <= MAX_LIVE);

    // Connection stayed open: raise SETTINGS_MAX_HEADER_LIST_SIZE and verify a normal 200 OK.
    let ok_sid = sid(1 + TOTAL_REQUESTS * 2);
    let mut recover = raw_settings(&[Setting::new(SETTING_MAX_HEADER_LIST_SIZE, 65_536)]);
    recover.extend_from_slice(&raw_headers_frame(ok_sid, &req_block, true, true));
    c_write.write_all(&recover).await.expect("write recovery");
    c_write.flush().await.expect("flush recovery");

    let mut saw_ok_headers = false;
    let mut ok_body = Vec::new();
    let mut saw_ok_end = false;
    while !saw_ok_end {
      let (hdr, payload) = read_one_frame(&mut c_read).await;
      assert_ne!(hdr.frame_type(), FrameType::GoAway);
      match hdr.frame_type() {
        FrameType::Headers if hdr.stream_id() == ok_sid => {
          saw_ok_headers = true;
          if hdr.flags().contains(Flags::END_STREAM) {
            saw_ok_end = true;
          }
        }
        FrameType::Data if hdr.stream_id() == ok_sid => {
          ok_body.extend_from_slice(&payload);
          if hdr.flags().contains(Flags::END_STREAM) {
            saw_ok_end = true;
          }
        }
        _ => {}
      }
    }
    assert!(saw_ok_headers);
    assert_eq!(ok_body, b"still-open");

    c_write.close().await.expect("close client");
    srv_task.await.expect("server task clean exit");
  }

  /// Streaming `BodySource` that stalls flow control, yields a burst of empty chunks, then ends.
  struct EmptyBurstSource {
    initial_chunks_left: usize,
    empty_left: usize,
    empty_yielded: Arc<AtomicUsize>,
    tail_sent: bool,
  }

  impl BodySource for EmptyBurstSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.initial_chunks_left > 0 {
        self.initial_chunks_left -= 1;
        return Poll::Ready(Some(Ok(Bytes::from(vec![b'M'; 16 * 1024]))));
      }
      if self.empty_left > 0 {
        self.empty_left -= 1;
        self.empty_yielded.fetch_add(1, Ordering::SeqCst);
        return Poll::Ready(Some(Ok(Bytes::new())));
      }
      if !self.tail_sent {
        self.tail_sent = true;
        return Poll::Ready(Some(Ok(Bytes::copy_from_slice(b"source-tail"))));
      }
      Poll::Ready(None)
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_body_pumps_skip_empty_chunks_against_stalled_window() {
    let (c_end, s_end) = link(2021, Plan::new());
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server()).expect("server connection");

    let client_limits = CoreLimits::for_client()
      .with_initial_window_size(16_384)
      .expect("16 KiB stream win")
      .with_connection_window_size(65_535)
      .expect("65535 conn win")
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1);
    let mut client = H2Client::with_limits(c_end, client_limits);
    client.set_auto_release(false);

    let source_empties = Arc::new(AtomicUsize::new(0));
    let channel_empties = Arc::new(AtomicUsize::new(0));
    let src_cnt = Arc::clone(&source_empties);
    let ch_cnt = Arc::clone(&channel_empties);

    let srv_task = tokio::spawn(async move {
      let mut handlers = Vec::new();
      while let Some(ex) = server.next_request().await.expect("next_request") {
        let src_cnt = Arc::clone(&src_cnt);
        let ch_cnt = Arc::clone(&ch_cnt);
        handlers.push(tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          if req.head().path() == "/empty-source" {
            let src = EmptyBurstSource {
              initial_chunks_left: 4,
              empty_left: 1_000,
              empty_yielded: src_cnt,
              tail_sent: false,
            };
            responder
              .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
              .await
              .expect("source respond");
          } else {
            let mut writer = responder
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .expect("start writer");
            for _ in 0..4 {
              writer
                .send(Bytes::from(vec![b'N'; 16 * 1024]))
                .await
                .expect("send initial");
            }
            for _ in 0..1_000 {
              writer.send(Bytes::new()).await.expect("send empty");
              ch_cnt.fetch_add(1, Ordering::SeqCst);
            }
            writer
              .send(Bytes::copy_from_slice(b"channel-tail"))
              .await
              .expect("send tail");
            writer.finish(None).await.expect("finish writer");
          }
        }));
      }
      for h in handlers {
        h.await.expect("handler join");
      }
    });

    // Complete handshake.
    for _ in 0..10 {
      step_client(&mut client);
      yield_rounds(3).await;
    }

    // 1. BodySource pump skips 1,000 empty chunks while stream window is stalled.
    let s1 = client
      .send_request_head("GET", "http", "sim.test", "/empty-source", &[], true)
      .expect("req 1");
    for _ in 0..120 {
      step_client(&mut client);
      yield_rounds(4).await;
      if source_empties.load(Ordering::SeqCst) == 1_000
        && client.stream(s1).is_some_and(|st| st.data.len() == 16_384)
      {
        break;
      }
    }
    assert_eq!(source_empties.load(Ordering::SeqCst), 1_000);
    assert_eq!(client.stream(s1).expect("s1").data.len(), 16_384);

    let mut released1 = 0usize;
    for _ in 0..100 {
      step_client(&mut client);
      let got = client.stream(s1).map_or(0, |st| st.data.len());
      if got > released1 {
        client
          .release_data(s1, (got - released1) as u32)
          .expect("release s1");
        released1 = got;
      }
      step_client(&mut client);
      yield_rounds(3).await;
      if client.stream(s1).is_some_and(|st| st.end_stream) {
        break;
      }
    }
    let st1 = client.stream(s1).expect("s1 complete");
    assert!(st1.end_stream);
    assert_eq!(st1.data.len(), 4 * 16 * 1024 + b"source-tail".len());
    assert!(st1.data.ends_with(b"source-tail"));

    // 2. Streaming BodyWriter/channel skips 1,000 empty chunks while stream window is stalled.
    let s3 = client
      .send_request_head("GET", "http", "sim.test", "/empty-channel", &[], true)
      .expect("req 2");
    for _ in 0..120 {
      step_client(&mut client);
      yield_rounds(4).await;
      if channel_empties.load(Ordering::SeqCst) == 1_000
        && client.stream(s3).is_some_and(|st| st.data.len() == 16_384)
      {
        break;
      }
    }
    assert_eq!(channel_empties.load(Ordering::SeqCst), 1_000);
    assert_eq!(client.stream(s3).expect("s3").data.len(), 16_384);

    let mut released3 = 0usize;
    for _ in 0..100 {
      step_client(&mut client);
      let got = client.stream(s3).map_or(0, |st| st.data.len());
      if got > released3 {
        client
          .release_data(s3, (got - released3) as u32)
          .expect("release s3");
        released3 = got;
      }
      step_client(&mut client);
      yield_rounds(3).await;
      if client.stream(s3).is_some_and(|st| st.end_stream) {
        break;
      }
    }
    let st3 = client.stream(s3).expect("s3 complete");
    assert!(st3.end_stream);
    assert_eq!(st3.data.len(), 4 * 16 * 1024 + b"channel-tail".len());
    assert!(st3.data.ends_with(b"channel-tail"));

    client.close().await.expect("close client");
    srv_task.await.expect("server exit");
  }

  #[tokio::test(start_paused = true)]
  async fn server_driver_ignores_expect_100_continue_on_bodiless_request() {
    let (c_end, s_end) = link(2039, Plan::new());
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server()).expect("server connection");
    let mut client = H2Client::new(c_end);

    let srv_task = tokio::spawn(async move {
      let ex = server
        .next_request()
        .await
        .expect("next_request")
        .expect("exchange");
      let (req, responder) = ex.into_parts();
      // Explicitly reading the body must still not emit 100 Continue on an END_STREAM request.
      let body = req.into_body().collect(4_096).await.expect("empty body");
      assert!(body.is_empty());
      server
        .respond(responder, Response::new(StatusCode::OK).with_body("done"))
        .expect("respond");
      while server.next_request().await.expect("drain").is_some() {}
    });

    for _ in 0..8 {
      step_client(&mut client);
      yield_rounds(3).await;
    }

    let s1 = client
      .send_request_head(
        "POST",
        "http",
        "sim.test",
        "/bodiless-100",
        &[("expect", "100-continue"), ("content-length", "0")],
        true,
      )
      .expect("send bodiless expect request");

    for _ in 0..30 {
      step_client(&mut client);
      yield_rounds(3).await;
      if client.stream(s1).is_some_and(|st| st.end_stream) {
        break;
      }
    }

    let st = client.stream(s1).expect("stream 1");
    assert!(
      st.interims.is_empty(),
      "bodiless request with Expect: 100-continue must not emit 100 Continue"
    );
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"done");

    client.close().await.expect("close client");
    srv_task.await.expect("server exit");
  }

  #[tokio::test(start_paused = true)]
  async fn client_driver_body_read_fails_with_reset_on_premature_rst_stream_no_error() {
    let (c_end, s_end) = link(2075, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).expect("client connection");
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::new(s_end);
    for _ in 0..10 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }

    let req_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        let resp = conn
          .send_request(Request::get("http://sim.test/cut-no-error").expect("uri"))
          .await
          .expect("response head arrives");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect(4_096).await
      }
    });

    let mut target_sid = None;
    for _ in 0..30 {
      yield_rounds(3).await;
      step_server(&mut srv);
      if let Some((&stream_id, _)) = srv.streams().iter().next() {
        target_sid = Some(stream_id);
        break;
      }
    }
    let stream_id = target_sid.expect("server received request");

    // Server sends 200 (END_STREAM=false), partial DATA (END_STREAM=false), then RST_STREAM(NO_ERROR).
    srv
      .send_response_head(stream_id, 200, &[], false)
      .expect("200 head");
    srv.push_data(stream_id, b"half-body".to_vec(), false);
    for _ in 0..10 {
      step_server(&mut srv);
      yield_rounds(3).await;
    }
    srv
      .reset_stream(stream_id, H2Error::NoError)
      .expect("reset NO_ERROR");
    for _ in 0..20 {
      step_server(&mut srv);
      yield_rounds(3).await;
      if req_task.is_finished() {
        break;
      }
    }

    let err = req_task
      .await
      .expect("join")
      .expect_err("premature RST_STREAM(NO_ERROR) must fail body read, never silent EOF");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(u64::from(Reason::NoError.code())));

    conn.shutdown();
    drop(conn);
    for _ in 0..15 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    let _ = srv.close().await;
    drv.await.expect("driver join").expect("driver ok");
  }

  #[tokio::test(start_paused = true)]
  async fn tunnel_write_applies_bounded_backpressure_and_idle_tunnels_do_not_starve_window() {
    // Part A: flow-control-blocked tunnel writer hits Poll::Pending within bounded OUTBOUND_CAP
    //         and resumes cleanly when flow-control credit is released.
    {
      let (c_end, s_end) = link(2076, Plan::new());
      let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let cli_opts = Options::client()
        .with_stream_window(64 * 1024)
        .with_max_stream_window(64 * 1024);
      let (conn, driver) =
        ClientConnection::new::<TokioNet>(c_stream, &cli_opts).expect("client connection");
      let drv = tokio::spawn(driver);

      let srv_limits = CoreLimits::for_server()
        .with_enable_connect_protocol(true)
        .with_initial_window_size(16_384)
        .expect("16 KiB stream win")
        .with_connection_window_size(65_535)
        .expect("65535 conn win")
        .with_stream_update_threshold(1)
        .with_connection_update_threshold(1);
      let mut srv = H2Server::with_limits(s_end, srv_limits);
      srv.set_auto_release(false);

      let (bp_sid, mut tun) = open_sim_tunnel(&mut srv, &conn, "/bp").await;

      let chunk = vec![b'T'; 8 * 1024];
      let mut accepted = 0usize;
      let mut saw_pending = false;

      for _ in 0..64 {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut tun).poll_write(&mut cx, &chunk) {
          Poll::Ready(Ok(n)) => {
            assert!(n > 0);
            accepted += n;
            yield_rounds(3).await;
            step_server(&mut srv);
          }
          Poll::Pending => {
            saw_pending = true;
            break;
          }
          Poll::Ready(Err(err)) => panic!("unexpected tunnel write error: {err}"),
        }
      }

      assert!(
        saw_pending,
        "flow-control-blocked tunnel writer must return Poll::Pending instead of buffering unboundedly"
      );
      assert!(
        (64 * 1024..=160 * 1024).contains(&accepted),
        "accepted bytes before backpressure ({accepted}) must stay bounded near window + queue + 64 KiB cap"
      );

      // Polling again while window remains shut stays Pending without spinning its waker.
      let (waker2, flag2) = FlagWaker::new();
      let mut cx2 = Context::from_waker(&waker2);
      assert!(matches!(
        Pin::new(&mut tun).poll_write(&mut cx2, &chunk),
        Poll::Pending
      ));
      yield_rounds(5).await;
      step_server(&mut srv);
      assert!(
        !flag2.is_set(),
        "stalled writer waker must stay parked until flow-control credit frees room"
      );

      // Releasing flow-control credit drains all buffered bytes and unblocks the trailing write.
      let tail = vec![b'Z'; 8 * 1024];
      let tail_len = tail.len();
      let writer_task = tokio::spawn(async move {
        tun
          .write_all(&tail)
          .await
          .expect("write tail after unblock");
        tun.close().await.expect("close tunnel");
      });

      let mut released = 0usize;
      for _ in 0..200 {
        step_server(&mut srv);
        let got = srv.stream(bp_sid).map_or(0, |st| st.data.len());
        if got > released {
          srv
            .release_data(bp_sid, (got - released) as u32)
            .expect("release bp_sid");
          released = got;
        }
        step_server(&mut srv);
        yield_rounds(3).await;
        if writer_task.is_finished() && srv.stream(bp_sid).is_some_and(|st| st.end_stream) {
          break;
        }
      }
      writer_task.await.expect("writer task");
      let st = srv.stream(bp_sid).expect("bp stream");
      assert!(st.end_stream);
      assert_eq!(st.data.len(), accepted + tail_len);
      assert!(st.data[..accepted].iter().all(|&b| b == b'T'));
      assert!(st.data[accepted..].iter().all(|&b| b == b'Z'));
      srv.push_data(bp_sid, Vec::new(), true);
      step_server(&mut srv);

      // Part B: upgraded tunnel releases drained read buffers so unread count returns to 0.
      let (rd_sid, mut rd_tun) = open_sim_tunnel(&mut srv, &conn, "/read-drain").await;
      srv.push_data(rd_sid, vec![b'R'; 32 * 1024], false);
      for _ in 0..15 {
        step_server(&mut srv);
        yield_rounds(3).await;
      }
      let mut got_read = vec![0u8; 32 * 1024];
      rd_tun
        .read_exact(&mut got_read)
        .await
        .expect("read tunnel frame");
      assert!(got_read.iter().all(|&b| b == b'R'));
      for _ in 0..15 {
        yield_rounds(3).await;
        step_server(&mut srv);
      }
      assert_eq!(
        conn.stats().unread(),
        0,
        "drained tunnel read buffers must be released promptly"
      );
      rd_tun.close().await.expect("close read tunnel");
      srv.push_data(rd_sid, Vec::new(), true);
      for _ in 0..15 {
        yield_rounds(3).await;
        step_server(&mut srv);
      }

      conn.shutdown();
      drop(conn);
      for _ in 0..15 {
        yield_rounds(3).await;
        step_server(&mut srv);
      }
      let _ = srv.close().await;
      drv.await.expect("driver join").expect("driver ok");
    }

    // Part C: idle tunnels held open alongside an active tunnel under a tight 65,535-byte
    //         connection send window never pre-reserve or starve the active upload.
    {
      let (c_end, s_end) = link(2077, Plan::new());
      let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) =
        ClientConnection::new::<TokioNet>(c_stream, &Options::client()).expect("client connection");
      let drv = tokio::spawn(driver);

      let srv_limits = CoreLimits::for_server()
        .with_enable_connect_protocol(true)
        .with_connection_window_size(65_535)
        .expect("65535 conn win")
        .with_initial_window_size(65_535)
        .expect("65535 stream win");
      let mut srv = H2Server::with_limits(s_end, srv_limits);
      srv.set_auto_release(false);

      let (idle1_sid, mut idle1) = open_sim_tunnel(&mut srv, &conn, "/idle-1").await;
      let (idle2_sid, mut idle2) = open_sim_tunnel(&mut srv, &conn, "/idle-2").await;
      let (idle3_sid, mut idle3) = open_sim_tunnel(&mut srv, &conn, "/idle-3").await;
      let (act_sid, mut active) = open_sim_tunnel(&mut srv, &conn, "/active").await;

      let upload = vec![b'U'; 65_535];
      let upload_task = tokio::spawn(async move {
        active.write_all(&upload).await.expect("write 65535");
        active.flush().await.expect("flush active");
        active
      });

      for _ in 0..50 {
        yield_rounds(3).await;
        step_server(&mut srv);
        if upload_task.is_finished()
          && srv
            .stream(act_sid)
            .is_some_and(|st| st.data.len() == 65_535)
        {
          break;
        }
      }

      let mut active = upload_task.await.expect("upload task");
      assert_eq!(
        srv.stream(act_sid).expect("active stream").data.len(),
        65_535,
        "active tunnel must receive the full 65,535-byte connection window"
      );
      for idle_sid in [idle1_sid, idle2_sid, idle3_sid] {
        assert!(srv.stream(idle_sid).expect("idle stream").data.is_empty());
      }

      active.close().await.expect("close active");
      idle1.close().await.expect("close idle1");
      idle2.close().await.expect("close idle2");
      idle3.close().await.expect("close idle3");
      for s in [act_sid, idle1_sid, idle2_sid, idle3_sid] {
        srv.push_data(s, Vec::new(), true);
      }
      for _ in 0..25 {
        step_server(&mut srv);
        yield_rounds(3).await;
      }
      drop((idle1, idle2, idle3, active));
      conn.shutdown();
      drop(conn);
      for _ in 0..25 {
        yield_rounds(3).await;
        step_server(&mut srv);
      }
      let _ = srv.close().await;
      drv.await.expect("driver join").expect("driver ok");
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_handles_duration_max_timeouts_and_max_age_without_panic() {
    let max_timeouts = Timeouts::server()
      .with_pool_wait(Some(Duration::MAX))
      .with_request_head(Some(Duration::MAX))
      .with_continue_wait(Some(Duration::MAX))
      .with_response_head(Some(Duration::MAX))
      .with_body(Some(Duration::MAX))
      .with_write(Some(Duration::MAX))
      .with_idle(Some(Duration::MAX))
      .with_linger(Some(Duration::MAX))
      .with_drain(Some(Duration::MAX))
      .with_total(Some(Duration::MAX));

    let srv_opts = Options::server()
      .with_timeouts(max_timeouts)
      .with_handshake(Some(Duration::MAX))
      .with_max_age(Some(Duration::MAX))
      .with_keep_alive(Some(
        KeepAlive::new(Duration::MAX)
          .with_timeout(Duration::MAX)
          .with_while_idle(true),
      ));
    let cli_opts = Options::client()
      .with_timeouts(max_timeouts)
      .with_handshake(Some(Duration::MAX))
      .with_keep_alive(Some(
        KeepAlive::new(Duration::MAX)
          .with_timeout(Duration::MAX)
          .with_while_idle(true),
      ));

    let (c_end, s_end) = link(2093, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let (conn, driver) =
      ClientConnection::new::<TokioNet>(c_stream, &cli_opts).expect("client connection");
    let drv = tokio::spawn(driver);
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &srv_opts).expect("server connection");

    let srv_task = tokio::spawn(async move {
      while let Some(ex) = server.next_request().await.expect("next_request") {
        let (_req, responder) = ex.into_parts();
        server
          .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
          .expect("respond");
      }
    });

    let resp = conn
      .send_request(Request::get("http://sim.test/max-timeout").expect("uri"))
      .await
      .expect("request succeeds under Duration::MAX timeouts");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(1_024).await.expect("body");
    assert_eq!(body, b"ok");

    conn.shutdown();
    drop(conn);
    drv.await.expect("driver join").expect("driver ok");
    srv_task.await.expect("server join");
  }
}
