//! Clean-room integration tests covering HTTP/2 edge cases across `fulmar-h2`
//! (RFC 9113, RFC 7541, RFC 8297, RFC 8441, RFC 9110, RFC 9218).

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason, Scheduling,
  engine::{BodyRule, Client, Engine, Inbound, InvalidHead, RequestSettings, Server, Stage},
};
use fulmar_proto::{
  Body, BodyLength, Bytes, ErrorKind, Fields, HeadBuilder, Limits, Method, Request, RequestHead,
  RequestOptions, ResponseHead, RetryClass, StatusCode, Timeouts, Version,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, Limits as CoreLimits,
  Priority as H2Priority, Role, Setting, SettingsUpdate, StreamId, ValidationError,
  frame::{
    Flags, FrameHeader, FrameType, SETTING_MAX_CONCURRENT_STREAMS, SETTING_MAX_HEADER_LIST_SIZE,
    decode_header, encode_header,
  },
  hpack::Decoder,
};
use peer::{
  ClientPeer, Peer, hpack_literal_new, minimal_get_block, raw_goaway, raw_headers_frame, raw_ping,
  raw_priority_update, raw_rst_stream, raw_settings, raw_settings_empty, raw_window_update,
};
use std::{
  io::IoSlice,
  time::{Duration, Instant},
};

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

fn read_out<R: Role, B: AsRef<[u8]>>(engine: &Engine<R, B>) -> Vec<u8> {
  let mut buf = Vec::with_capacity(engine.outbound().len());
  let mut slices = [IoSlice::new(&[]); 64];
  let n = engine.outbound().slices(&mut slices);
  for slice in &slices[..n] {
    buf.extend_from_slice(slice);
  }
  buf
}

fn take_and_write<R: Role, B: AsRef<[u8]>>(
  engine: &mut Engine<R, B>,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let bytes = read_out(engine);
  if !bytes.is_empty() {
    engine.taken(bytes.len()).expect("taken");
    *exposed += bytes.len() as u64;
    engine.written(now, *exposed, *exposed);
  }
  bytes
}

fn flush_client_to_peer(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let mut sent = Vec::new();
  loop {
    engine.fill(now);
    let bytes = take_and_write(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    peer.feed(&bytes).expect("peer feed");
    sent.extend_from_slice(&bytes);
  }
  sent
}

fn client_handshake(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  let _ = flush_client_to_peer(engine, peer, now, exposed);
  let srv = peer.take_tx();
  engine.receive(now, &srv, |_| {}).expect("hs recv 1");
  let _ = flush_client_to_peer(engine, peer, now, exposed);
  let srv2 = peer.take_tx();
  if !srv2.is_empty() {
    engine.receive(now, &srv2, |_| {}).expect("hs recv 2");
  }
  assert_eq!(engine.stage(), Stage::Open);
}

fn flush_server_to_client(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let mut sent = Vec::new();
  loop {
    engine.fill(now);
    let bytes = take_and_write(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    client.feed(&bytes).expect("client feed");
    sent.extend_from_slice(&bytes);
  }
  sent
}

fn server_handshake(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let cli = client.take_tx();
  engine.receive(now, &cli, |_| {}).expect("srv hs recv");
  let _ = flush_server_to_client(engine, client, now, exposed);
  let cli_ack = client.take_tx();
  if !cli_ack.is_empty() {
    engine
      .receive(now, &cli_ack, |_| {})
      .expect("srv hs ack recv");
  }
  let _ = flush_server_to_client(engine, client, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn decode_wire_frames(mut wire: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
  let mut frames = Vec::new();
  while wire.len() >= FRAME_HEADER_LEN {
    let hdr = decode_header(&wire[..FRAME_HEADER_LEN]).expect("decode frame header");
    let len = hdr.length() as usize;
    assert!(
      wire.len() >= FRAME_HEADER_LEN + len,
      "truncated frame payload: need {}, have {}",
      FRAME_HEADER_LEN + len,
      wire.len()
    );
    let payload = wire[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
    frames.push((hdr, payload));
    wire = &wire[FRAME_HEADER_LEN + len..];
  }
  assert!(wire.is_empty(), "trailing partial frame bytes on wire");
  frames
}

fn raw_data_frame(stream_id: StreamId, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream {
    Flags::EMPTY.with(Flags::END_STREAM)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(payload.len() as u32, FrameType::Data, flags, stream_id).expect("hdr");
  let mut out = vec![0u8; FRAME_HEADER_LEN + payload.len()];
  encode_header(hdr, &mut out[..FRAME_HEADER_LEN]).expect("encode");
  out[FRAME_HEADER_LEN..].copy_from_slice(payload);
  out
}

fn get_head(uri: &str) -> RequestHead {
  Request::get(uri).expect("valid GET uri").into_parts().0
}

fn post_head(uri: &str) -> RequestHead {
  Request::post(uri).expect("valid POST uri").into_parts().0
}

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
  let mut out = Vec::with_capacity(len);
  let mut state = u32::from(seed).wrapping_mul(0x9e37_79b9).wrapping_add(1);
  for _ in 0..len {
    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    out.push((state >> 24) as u8);
  }
  out
}

fn find_decoded_header<'a>(headers: &'a [peer::DecodedField], name: &[u8]) -> Option<&'a [u8]> {
  headers
    .iter()
    .find(|f| f.name.as_slice() == name)
    .map(|f| f.value.as_slice())
}

fn measure_server_data_order(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
  streams: &[(fulmar_h2::engine::StreamKey, usize)],
) -> Vec<StreamId> {
  for &(key, body_len) in streams {
    let rule = engine
      .respond(
        now,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(body_len as u64),
        false,
      )
      .expect("respond");
    assert_eq!(rule, BodyRule::Send);
    let _ = engine
      .send(now, key, Bytes::from(vec![b'x'; body_len]))
      .expect("send");
    engine.finish(now, key, None).expect("finish");
  }

  let mut order = Vec::new();
  loop {
    engine.fill(now);
    let wire = take_and_write(engine, now, exposed);
    if wire.is_empty() {
      break;
    }
    for (hdr, _) in decode_wire_frames(&wire) {
      if hdr.frame_type() == FrameType::Data && hdr.length() > 0 {
        order.push(hdr.stream_id());
      }
    }
    client.feed(&wire).expect("client feed");
    let back = client.take_tx();
    if !back.is_empty() {
      engine.receive(now, &back, |_| {}).expect("server recv wu");
    }
  }
  order
}

fn hpack_literal_incremental_new(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
  assert!(name.len() < 127 && value.len() < 127);
  out.push(0x40);
  out.push(name.len() as u8);
  out.extend_from_slice(name);
  out.push(value.len() as u8);
  out.extend_from_slice(value);
}

// =========================================================================
// RFC 9113 §6.7: Outbound PING preempts queued outbound DATA
// =========================================================================

#[test]
fn outbound_ping_preempts_queued_data_without_disrupting_stream() {
  let t0 = Instant::now();
  let opts = Options::client()
    .with_write_burst(16_384)
    .with_keep_alive(Some(KeepAlive::new(Duration::from_secs(5))));
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("client engine");
  let mut peer = Peer::with_limits(
    CoreLimits::for_server()
      .with_initial_window_size(256 * 1024)
      .expect("iw")
      .with_connection_window_size(256 * 1024)
      .expect("cw"),
  );
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let payload = deterministic_bytes(7, 80 * 1024);
  let key = engine
    .request(
      t0,
      post_head("https://ping.example/upload"),
      BodyLength::Exact(payload.len() as u64),
      false,
      RequestSettings::default(),
    )
    .expect("request");
  let _ = engine
    .send(t0, key, Bytes::from(payload.clone()))
    .expect("send body");
  engine.finish(t0, key, None).expect("finish");

  // Send the opening HEADERS + first DATA frame only, leaving >60 KiB queued.
  engine.fill(t0);
  let first_batch = take_and_write(&mut engine, t0, &mut exposed);
  assert!(!first_batch.is_empty());
  peer.feed(&first_batch).expect("peer feed batch 1");
  let s1 = sid(1);
  assert!(
    !peer.streams[&s1].end_stream && peer.streams[&s1].data.len() < payload.len(),
    "stream 1 must still have queued DATA remaining"
  );

  // Trigger a local keepalive PING while multi-frame DATA is waiting in the scheduler.
  let t1 = t0 + Duration::from_secs(5);
  engine.handle_deadline(t1, |_| {}).expect("keepalive tick");
  engine.fill(t1);
  let ka_batch = take_and_write(&mut engine, t1, &mut exposed);
  let ka_frames = decode_wire_frames(&ka_batch);
  assert!(
    ka_frames.len() >= 2,
    "expected PING followed by queued DATA in batch, got {ka_frames:?}"
  );
  assert_eq!(
    ka_frames[0].0.frame_type(),
    FrameType::Ping,
    "outbound keepalive PING must preempt queued DATA"
  );
  assert!(!ka_frames[0].0.flags().contains(Flags::ACK));
  assert_eq!(ka_frames[1].0.frame_type(), FrameType::Data);
  peer.feed(&ka_batch).expect("peer feed keepalive batch");

  // Also inject a peer-initiated PING mid-upload; PING ACK must preempt remaining DATA.
  let peer_opaque = *b"preeempt";
  let ping_wire = raw_ping(peer_opaque, false);
  engine.receive(t1, &ping_wire, |_| {}).expect("recv ping");
  engine.fill(t1);
  let ack_batch = take_and_write(&mut engine, t1, &mut exposed);
  let ack_frames = decode_wire_frames(&ack_batch);
  assert!(ack_frames.len() >= 2);
  assert_eq!(
    ack_frames[0].0.frame_type(),
    FrameType::Ping,
    "outbound PING ACK must preempt remaining DATA"
  );
  assert!(ack_frames[0].0.flags().contains(Flags::ACK));
  assert_eq!(ack_frames[0].1.as_slice(), &peer_opaque);
  assert_eq!(ack_frames[1].0.frame_type(), FrameType::Data);
  peer.feed(&ack_batch).expect("peer feed ack batch");

  // Drain the rest of the stream and verify byte-exact completion.
  let _ = flush_client_to_peer(&mut engine, &mut peer, t1, &mut exposed);
  let st = &peer.streams[&s1];
  assert!(st.end_stream, "stream 1 must complete cleanly");
  assert_eq!(st.data, payload);
  assert!(
    peer.pings_received.iter().any(|(_, ack)| !ack),
    "peer must have received outbound keepalive PING"
  );
  assert!(
    peer
      .pings_received
      .iter()
      .any(|(opaque, ack)| *ack && opaque == &peer_opaque),
    "peer must have received PING ACK"
  );
  assert_eq!(engine.stage(), Stage::Open);
}

// =========================================================================
// RFC 9218 §§4.2, 7.1, 9: Server Auto scheduling switches on PRIORITY_UPDATE
// =========================================================================

#[test]
fn server_auto_scheduling_switches_to_sequential_on_priority_update() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_scheduling(Scheduling::Auto)
    .with_write_burst(16_384);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut client = ClientPeer::with_limits(
    CoreLimits::for_client()
      .with_initial_window_size(512 * 1024)
      .expect("iw")
      .with_connection_window_size(1024 * 1024)
      .expect("cw"),
  );
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  // Phase 1: before any priority signal, Auto scheduling shares round-robin.
  let _s1 = client.send_get("/rr-1", &[]);
  let _s3 = client.send_get("/rr-2", &[]);
  let w1 = client.take_tx();
  let mut keys1 = Vec::new();
  engine
    .receive(t0, &w1, |item| {
      if let Inbound::Request(r) = item {
        keys1.push(r.key());
      }
    })
    .expect("recv phase 1");
  let order_before = measure_server_data_order(
    &mut engine,
    &mut client,
    t0,
    &mut exposed,
    &[(keys1[0], 128 * 1024), (keys1[1], 128 * 1024)],
  );
  for k in keys1 {
    engine.release(t0, k);
  }
  let tail_before = &order_before[order_before.len().min(4)..];
  let alts_before = tail_before.windows(2).filter(|w| w[0] != w[1]).count();
  assert!(
    alts_before >= 2,
    "Auto before signal must interleave round-robin: {order_before:?}"
  );

  // Phase 2: open streams 5 and 7 WITHOUT any `priority` HTTP header, then signal RFC 9218
  // awareness solely via a `PRIORITY_UPDATE` frame on open stream 5.
  let s5 = client.send_get("/seq-a", &[]);
  let s7 = client.send_get("/seq-b", &[]);
  let w2 = client.take_tx();
  let mut keys2 = Vec::new();
  engine
    .receive(t0, &w2, |item| {
      if let Inbound::Request(r) = item {
        keys2.push(r.key());
      }
    })
    .expect("recv phase 2 heads");
  assert_eq!(keys2.len(), 2);

  client
    .send_priority_update(s5, H2Priority::DEFAULT)
    .expect("send PRIORITY_UPDATE on open stream");
  let pu_wire = client.take_tx();
  engine
    .receive(t0, &pu_wire, |_| {})
    .expect("recv PRIORITY_UPDATE");

  let order_after = measure_server_data_order(
    &mut engine,
    &mut client,
    t0,
    &mut exposed,
    &[(keys2[0], 128 * 1024), (keys2[1], 128 * 1024)],
  );
  for k in keys2 {
    engine.release(t0, k);
  }
  let tail_after = &order_after[order_after.len().min(4)..];
  let last_s5 = tail_after
    .iter()
    .rposition(|&id| id == s5)
    .expect("s5 in tail");
  let first_s7 = tail_after
    .iter()
    .position(|&id| id == s7)
    .expect("s7 in tail");
  assert!(
    last_s5 < first_s7,
    "after PRIORITY_UPDATE signal, Auto must serve non-incremental streams sequentially: {order_after:?}"
  );
}

// =========================================================================
// RFC 9218 §7.1: Early PRIORITY_UPDATE buffering, overwrite & bounded cap
// =========================================================================

#[test]
fn server_buffers_early_priority_updates_retaining_latest_within_cap() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_concurrent_streams(4)
    .with_scheduling(Scheduling::Rfc9218)
    .with_write_burst(16_384);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut exposed = 0u64;

  // Send client preface + initial SETTINGS (without SETTINGS ACK yet so over-cap early
  // PRIORITY_UPDATE frames are dropped rather than triggering post-ACK PROTOCOL_ERROR).
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings(&[Setting::new(
    h2_proto::frame::SETTING_INITIAL_WINDOW_SIZE,
    512 * 1024,
  )]));
  hs.extend_from_slice(&raw_window_update(StreamId::ZERO, 1024 * 1024));
  engine.receive(t0, &hs, |_| {}).expect("pre-ack hs");
  let _ = take_and_write(&mut engine, t0, &mut exposed);

  let (s1, s3, s5, s7, s9) = (sid(1), sid(3), sid(5), sid(7), sid(9));

  // Send two early PRIORITY_UPDATE frames for idle stream 3 (u=6 then u=0: latest must win),
  // fill the cap of 4 entries (streams 1, 3, 5, 7), then send an over-cap update for stream 9.
  let mut early = Vec::new();
  early.extend_from_slice(&raw_priority_update(s3, b"u=6"));
  early.extend_from_slice(&raw_priority_update(s3, b"u=0"));
  early.extend_from_slice(&raw_priority_update(s1, b"u=5"));
  early.extend_from_slice(&raw_priority_update(s5, b"u=4"));
  early.extend_from_slice(&raw_priority_update(s7, b"u=2"));
  early.extend_from_slice(&raw_priority_update(s9, b"u=0"));
  // Now acknowledge the server's initial SETTINGS.
  early.extend_from_slice(&raw_settings_empty(true));
  engine
    .receive(t0, &early, |_| {})
    .expect("recv early priority updates");
  assert_eq!(engine.stage(), Stage::Open);

  // Open streams 1 and 3: stream 3's latest early update (u=0) must beat stream 1 (u=5).
  let mut open_1_3 = raw_headers_frame(s1, &minimal_get_block(), true, true);
  open_1_3.extend_from_slice(&raw_headers_frame(s3, &minimal_get_block(), true, true));
  let mut keys_a = Vec::new();
  engine
    .receive(t0, &open_1_3, |item| {
      if let Inbound::Request(r) = item {
        keys_a.push(r.key());
      }
    })
    .expect("open s1 and s3");
  assert_eq!(keys_a.len(), 2);

  for &k in &keys_a {
    let _ = engine
      .respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(48 * 1024),
        false,
      )
      .expect("respond");
    let _ = engine
      .send(t0, k, Bytes::from(vec![b'a'; 48 * 1024]))
      .expect("send");
    engine.finish(t0, k, None).expect("finish");
  }
  let mut order_a = Vec::new();
  loop {
    engine.fill(t0);
    let wire = take_and_write(&mut engine, t0, &mut exposed);
    if wire.is_empty() {
      break;
    }
    for (hdr, _) in decode_wire_frames(&wire) {
      if hdr.frame_type() == FrameType::Data && hdr.length() > 0 {
        order_a.push(hdr.stream_id());
      }
    }
  }
  for k in keys_a {
    engine.release(t0, k);
  }
  let last_s3 = order_a.iter().rposition(|&id| id == s3).expect("s3 data");
  let first_s1 = order_a.iter().position(|&id| id == s1).expect("s1 data");
  assert!(
    last_s3 < first_s1,
    "latest early PRIORITY_UPDATE (u=0) must overwrite u=6 on stream 3: {order_a:?}"
  );

  // Open streams 5 (u=4), 7 (u=2), and 9 (over-cap early u=0 was dropped -> default u=3).
  // Expected strict urgency order: s7 (u=2) -> s9 (default u=3) -> s5 (u=4).
  let mut open_5_7_9 = raw_headers_frame(s5, &minimal_get_block(), true, true);
  open_5_7_9.extend_from_slice(&raw_headers_frame(s7, &minimal_get_block(), true, true));
  open_5_7_9.extend_from_slice(&raw_headers_frame(s9, &minimal_get_block(), true, true));
  let mut keys_b = Vec::new();
  engine
    .receive(t0, &open_5_7_9, |item| {
      if let Inbound::Request(r) = item {
        keys_b.push(r.key());
      }
    })
    .expect("open s5, s7, s9");
  assert_eq!(keys_b.len(), 3);

  for &k in &keys_b {
    let _ = engine
      .respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(48 * 1024),
        false,
      )
      .expect("respond");
    let _ = engine
      .send(t0, k, Bytes::from(vec![b'b'; 48 * 1024]))
      .expect("send");
    engine.finish(t0, k, None).expect("finish");
  }
  let mut order_b = Vec::new();
  loop {
    engine.fill(t0);
    let wire = take_and_write(&mut engine, t0, &mut exposed);
    if wire.is_empty() {
      break;
    }
    for (hdr, _) in decode_wire_frames(&wire) {
      if hdr.frame_type() == FrameType::Data && hdr.length() > 0 {
        order_b.push(hdr.stream_id());
      }
    }
  }
  for k in keys_b {
    engine.release(t0, k);
  }
  let last_s7 = order_b.iter().rposition(|&id| id == s7).expect("s7 data");
  let first_s9 = order_b.iter().position(|&id| id == s9).expect("s9 data");
  let last_s9 = order_b.iter().rposition(|&id| id == s9).expect("s9 data");
  let first_s5 = order_b.iter().position(|&id| id == s5).expect("s5 data");
  assert!(
    last_s7 < first_s9 && last_s9 < first_s5,
    "retained cap entries (s7 u=2, s5 u=4) and dropped over-cap entry (s9 default u=3) must order 7 -> 9 -> 5: {order_b:?}"
  );
}

// =========================================================================
// RFC 9218 §§7, 9; RFC 9113 §5.2: Fair sharing under constrained window
// =========================================================================

#[test]
fn equal_priority_client_streams_share_constrained_window_without_starvation() {
  let t0 = Instant::now();
  let opts = Options::client().with_write_burst(16_384);

  // Part A: three equal-priority client uploads share a constrained connection window fairly.
  {
    let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("client engine");
    let mut peer = Peer::with_limits(
      CoreLimits::for_server()
        .with_initial_window_size(256 * 1024)
        .expect("iw")
        .with_connection_window_size(65_535)
        .expect("cw")
        .with_stream_update_threshold(1)
        .with_connection_update_threshold(1),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let per_stream = 128 * 1024;
    let mut keys = Vec::new();
    for i in 0..3u8 {
      let k = engine
        .request(
          t0,
          post_head(&format!("https://share.example/s{i}")),
          BodyLength::Exact(per_stream as u64),
          false,
          RequestSettings::default(),
        )
        .expect("req");
      let _ = engine
        .send(t0, k, Bytes::from(vec![b'a' + i; per_stream]))
        .expect("send");
      engine.finish(t0, k, None).expect("finish");
      keys.push(k);
    }

    let mut data_order = Vec::new();
    let sids = [sid(1), sid(3), sid(5)];
    for _ in 0..40 {
      let wire = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      for (hdr, _) in decode_wire_frames(&wire) {
        if hdr.frame_type() == FrameType::Data && hdr.length() > 0 {
          data_order.push(hdr.stream_id());
        }
      }
      if sids
        .iter()
        .all(|id| peer.streams.get(id).is_some_and(|st| st.end_stream))
      {
        break;
      }
      // Grant 16 KiB of connection window per round to force contention across all 3 streams.
      peer
        .conn
        .grant_connection_window(16_384)
        .expect("grant conn window");
      let wu = peer.take_tx();
      engine.receive(t0, &wu, |_| {}).expect("conn wu");
    }

    for (i, id) in sids.iter().enumerate() {
      let st = &peer.streams[id];
      assert!(st.end_stream, "stream {id:?} must finish");
      assert_eq!(st.data.len(), per_stream);
      assert!(st.data.iter().all(|&b| b == b'a' + i as u8));
    }

    // Past the initial 32 KiB per-stream first share (6 frames of 16 KiB), equal-priority
    // streams must interleave rather than draining one stream to completion first.
    let tail = &data_order[data_order.len().min(6)..];
    let alternations = tail.windows(2).filter(|w| w[0] != w[1]).count();
    assert!(
      alternations >= 6,
      "equal-priority streams must share constrained connection window fairly: {data_order:?}"
    );
    for k in keys {
      engine.release(t0, k);
    }
  }

  // Part B: continuously opening new streams must not indefinitely starve an existing active stream.
  {
    let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("client engine");
    let mut peer = Peer::with_limits(
      CoreLimits::for_server()
        .with_initial_window_size(512 * 1024)
        .expect("iw")
        .with_connection_window_size(65_535)
        .expect("cw"),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let existing_len = 160 * 1024;
    let existing = engine
      .request(
        t0,
        post_head("https://share.example/existing"),
        BodyLength::Exact(existing_len as u64),
        false,
        RequestSettings::default(),
      )
      .expect("existing req");
    let _ = engine
      .send(t0, existing, Bytes::from(vec![b'E'; existing_len]))
      .expect("send existing");
    engine.finish(t0, existing, None).expect("finish existing");

    // Push stream 1 past its 32,000-octet initial share so it moves into the sharing ring.
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let existing_after_initial = peer.streams[&sid(1)].data.len();
    assert!(
      existing_after_initial >= 32_000 && existing_after_initial < existing_len,
      "existing stream must be past initial share and still active: {existing_after_initial}"
    );

    // Keep opening new 32 KiB streams under constrained connection window grants (16 KiB/round).
    let mut newcomer_keys = Vec::new();
    let mut existing_progressed_while_newcomers_waiting = false;
    for wave in 0..12u32 {
      let k = engine
        .request(
          t0,
          post_head(&format!("https://share.example/new-{wave}")),
          BodyLength::Exact(32 * 1024),
          false,
          RequestSettings::default(),
        )
        .expect("newcomer req");
      let _ = engine
        .send(t0, k, Bytes::from(vec![b'N'; 32 * 1024]))
        .expect("send newcomer");
      engine.finish(t0, k, None).expect("finish newcomer");
      newcomer_keys.push(k);

      // Grant two 16 KiB windows per wave while newcomers remain queued/active.
      for _ in 0..2 {
        peer
          .conn
          .grant_connection_window(16_384)
          .expect("grant conn window");
        let wu = peer.take_tx();
        engine.receive(t0, &wu, |_| {}).expect("conn wu");
        let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      }
      if peer.streams[&sid(1)].data.len() > existing_after_initial && wave < 11 {
        existing_progressed_while_newcomers_waiting = true;
      }
    }
    assert!(
      existing_progressed_while_newcomers_waiting,
      "existing stream must advance via starvation floor while new streams keep arriving"
    );

    // Grant enough window to finish every stream cleanly.
    peer
      .conn
      .grant_connection_window(512 * 1024)
      .expect("final grant conn window");
    let wu = peer.take_tx();
    engine.receive(t0, &wu, |_| {}).expect("final conn wu");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert!(peer.streams[&sid(1)].end_stream);
    assert_eq!(peer.streams[&sid(1)].data.len(), existing_len);

    engine.release(t0, existing);
    for k in newcomer_keys {
      engine.release(t0, k);
    }
  }
}

// =========================================================================
// RFC 9113 §6.5.2: Client pre-SETTINGS concurrent stream limit
// =========================================================================

#[test]
fn client_enforces_pre_settings_stream_limit_until_initial_settings() {
  let t0 = Instant::now();

  // Case 1: initial SETTINGS omits SETTINGS_MAX_CONCURRENT_STREAMS -> lifts pre-SETTINGS cap of 100.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(CoreLimits::for_server().with_max_concurrent_streams(256));
    let mut exposed = 0u64;

    // Do NOT feed server's initial SETTINGS yet.
    assert_eq!(engine.stage(), Stage::Handshake);
    let mut keys = Vec::new();
    for i in 0..120usize {
      let k = engine
        .request(
          t0,
          get_head(&format!("https://pre.example/r/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("queue request");
      keys.push(k);
    }
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(
      engine.stats().open(),
      100,
      "pre-SETTINGS cap must limit open streams to 100"
    );
    assert_eq!(engine.stats().queued(), 20);
    assert_eq!(peer.streams.len(), 100);

    // Deliver server's empty initial SETTINGS (no MAX_CONCURRENT_STREAMS) + ACK.
    let mut srv_hs = raw_settings_empty(false);
    srv_hs.extend_from_slice(&raw_settings_empty(true));
    engine
      .receive(t0, &srv_hs, |_| {})
      .expect("recv empty settings");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    assert_eq!(engine.stage(), Stage::Open);
    assert_eq!(
      engine.stats().open(),
      120,
      "omitting MAX_CONCURRENT_STREAMS must lift cap above 100"
    );
    assert_eq!(engine.stats().queued(), 0);
    assert_eq!(peer.streams.len(), 120);
    for k in keys {
      engine.release(t0, k);
    }
  }

  // Case 2: initial SETTINGS advertises MAX_CONCURRENT_STREAMS = 110 -> replaces cap with 110.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(CoreLimits::for_server().with_max_concurrent_streams(256));
    let mut exposed = 0u64;

    let mut keys = Vec::new();
    for i in 0..120usize {
      let k = engine
        .request(
          t0,
          get_head(&format!("https://cap110.example/r/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("queue request");
      keys.push(k);
    }
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(engine.stats().open(), 100);
    assert_eq!(engine.stats().queued(), 20);

    let mut srv_hs = raw_settings(&[Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 110)]);
    srv_hs.extend_from_slice(&raw_settings_empty(true));
    engine
      .receive(t0, &srv_hs, |_| {})
      .expect("recv settings 110");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    assert_eq!(engine.stats().open(), 110);
    assert_eq!(engine.stats().queued(), 10);
    assert_eq!(peer.streams.len(), 110);
    for k in keys {
      engine.release(t0, k);
    }
  }

  // Case 3: initial SETTINGS advertises lower MAX_CONCURRENT_STREAMS = 50 -> queued stays held.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(CoreLimits::for_server().with_max_concurrent_streams(256));
    let mut exposed = 0u64;

    let mut keys = Vec::new();
    for i in 0..105usize {
      let k = engine
        .request(
          t0,
          get_head(&format!("https://cap50.example/r/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("queue request");
      keys.push(k);
    }
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(engine.stats().open(), 100);
    assert_eq!(engine.stats().queued(), 5);

    let mut srv_hs = raw_settings(&[Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 50)]);
    srv_hs.extend_from_slice(&raw_settings_empty(true));
    engine
      .receive(t0, &srv_hs, |_| {})
      .expect("recv settings 50");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    assert_eq!(
      engine.stats().open(),
      100,
      "already-open streams remain open while no queued stream opens above 50"
    );
    assert_eq!(engine.stats().queued(), 5);
    assert_eq!(peer.streams.len(), 100);
    for k in keys {
      engine.release(t0, k);
    }
  }
}

// =========================================================================
// RFC 9113 §8.3.1: Client empty-path normalization to `:path: /`
// =========================================================================

#[test]
fn client_normalizes_empty_origin_path_to_root_slash() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let cases = [
    (
      get_head("https://origin.example"),
      b"GET".as_slice(),
      b"https".as_slice(),
      b"origin.example".as_slice(),
      b"/".as_slice(),
    ),
    (
      post_head("http://origin.example:8080"),
      b"POST".as_slice(),
      b"http".as_slice(),
      b"origin.example:8080".as_slice(),
      b"/".as_slice(),
    ),
    (
      get_head("https://origin.example?k=v"),
      b"GET".as_slice(),
      b"https".as_slice(),
      b"origin.example".as_slice(),
      b"/?k=v".as_slice(),
    ),
  ];

  let mut keys = Vec::new();
  for (head, _, _, _, _) in &cases {
    let k = engine
      .request(
        t0,
        head.clone(),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("request");
    keys.push(k);
  }
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  for (idx, (_, method, scheme, authority, expected_path)) in cases.iter().enumerate() {
    let stream_id = sid(1 + (idx as u32) * 2);
    let st = peer.streams.get(&stream_id).expect("peer stream");
    assert!(st.headers_complete);
    assert_eq!(find_decoded_header(&st.headers, b":method"), Some(*method));
    assert_eq!(find_decoded_header(&st.headers, b":scheme"), Some(*scheme));
    assert_eq!(
      find_decoded_header(&st.headers, b":authority"),
      Some(*authority)
    );
    assert_eq!(
      find_decoded_header(&st.headers, b":path"),
      Some(*expected_path)
    );
  }

  for k in keys {
    engine.release(t0, k);
  }
}

// =========================================================================
// RFC 9113 §8.3.1: Server preserves percent-encoded slashes verbatim
// =========================================================================

#[test]
fn server_preserves_percent_encoded_slashes_verbatim_in_path() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  let _s1 = client.send_get("/%2f/", &[]);
  let _s3 = client.send_get("/a%2Fb/%2f/tail?q=%2f", &[]);
  let wire = client.take_tx();

  let mut received = Vec::new();
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Request(mut req) = item {
        let head = req.take_head().expect("request head");
        received.push((req.key(), head));
      }
    })
    .expect("recv requests");

  assert_eq!(received.len(), 2);
  assert_eq!(received[0].1.path(), "/%2f/");
  assert_eq!(received[0].1.path_and_query(), "/%2f/");
  assert_eq!(received[0].1.query(), None);

  assert_eq!(received[1].1.path(), "/a%2Fb/%2f/tail");
  assert_eq!(received[1].1.path_and_query(), "/a%2Fb/%2f/tail?q=%2f");
  assert_eq!(received[1].1.query(), Some("q=%2f"));

  for (k, _) in received {
    engine.release(t0, k);
  }
}

// =========================================================================
// RFC 9113 §§8.3.1, 8.5: Double-slash paths, opaque rejection, CONNECT :path
// =========================================================================

#[test]
fn client_preserves_double_slash_rejects_opaque_and_omits_connect_path() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  // 1. Preserve leading double-slash path (`//foo`) on the wire.
  let k_double = engine
    .request(
      t0,
      get_head("https://double.example//foo"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("double-slash request");

  // 2. Reject invalid opaque URIs at Request construction and HeadBuilder.
  assert!(Request::get("https:opaque/target").is_err());
  assert!(Request::get("http:foo/bar").is_err());
  let mut bad_opaque = HeadBuilder::new(Version::H2);
  bad_opaque.method(b"GET");
  bad_opaque.scheme(b"https");
  bad_opaque.authority(b"double.example");
  bad_opaque.path(b"opaque/no-leading-slash");
  assert!(
    bad_opaque.take_request().is_err(),
    "relative opaque path must be rejected"
  );

  // Also reject a RequestHead carrying an invalid origin-form path containing whitespace
  // inside the outbound HTTP/2 validator without transmitting any HEADERS frame.
  let mut bad_path_builder = HeadBuilder::new(Version::H2);
  bad_path_builder.method(b"GET");
  bad_path_builder.scheme(b"https");
  bad_path_builder.authority(b"double.example");
  bad_path_builder.path(b"/bad path");
  let bad_path_head = bad_path_builder.take_request().expect("built raw head");
  let k_invalid = engine
    .request(
      t0,
      bad_path_head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("queued before outbound core validation");

  // 3. Plain CONNECT request omits `:path` and `:scheme` on the wire.
  let mut connect_builder = HeadBuilder::new(Version::H2);
  connect_builder.method(b"CONNECT");
  connect_builder.scheme(b"https");
  connect_builder.authority(b"tunnel.example:443");
  let connect_head = connect_builder.take_request().expect("connect head");
  let k_connect = engine
    .request(
      t0,
      connect_head,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("connect request");

  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Verify the invalid path failed locally with InvalidMessage(Core(InvalidHeaders(InvalidPath))).
  let mut invalid_err = None;
  engine
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k_invalid
      {
        invalid_err = Some((f.fault().kind(), f.cause().cloned()));
      }
    })
    .expect("handle_deadline");
  assert_eq!(
    invalid_err,
    Some((
      ErrorKind::InvalidMessage,
      Some(InvalidHead::Core(h2_proto::Error::InvalidHeaders(
        ValidationError::InvalidPath
      )))
    ))
  );

  // Only two streams (double-slash GET on stream 1 and CONNECT on stream 3) reached the wire.
  assert_eq!(peer.streams.len(), 2);

  let st_double = peer.streams.get(&sid(1)).expect("double-slash stream");
  assert_eq!(
    find_decoded_header(&st_double.headers, b":path"),
    Some(b"//foo".as_slice())
  );
  assert_eq!(
    find_decoded_header(&st_double.headers, b":authority"),
    Some(b"double.example".as_slice())
  );

  let st_connect = peer.streams.get(&sid(3)).expect("connect stream");
  assert_eq!(
    find_decoded_header(&st_connect.headers, b":method"),
    Some(b"CONNECT".as_slice())
  );
  assert_eq!(
    find_decoded_header(&st_connect.headers, b":authority"),
    Some(b"tunnel.example:443".as_slice())
  );
  assert_eq!(
    find_decoded_header(&st_connect.headers, b":path"),
    None,
    "plain CONNECT must omit :path"
  );
  assert_eq!(
    find_decoded_header(&st_connect.headers, b":scheme"),
    None,
    "plain CONNECT must omit :scheme"
  );

  engine.release(t0, k_double);
  engine.release(t0, k_invalid);
  engine.release(t0, k_connect);
}

// =========================================================================
// RFC 9113 §8.1.1: Abort when initial or subsequent writes exceed Content-Length
// =========================================================================

#[test]
fn client_aborts_when_initial_or_subsequent_writes_exceed_content_length() {
  let t0 = Instant::now();

  // Case A: initial write exceeds declared Content-Length (6 > 5).
  // Case B: first write transmitted (3 bytes), second write exceeds declared Content-Length (3+3 > 5).
  // Case C: first two writes fill declared Content-Length (3+2 == 5), third write overflows (+1 > 5).
  type OverWriteCase<'a> = (&'a str, &'a [&'a [u8]], &'a [u8]);
  let scenarios: &[OverWriteCase<'_>] = &[
    ("initial-over", &[b"123456"], b""),
    ("second-over", &[b"123", b"456"], b"123"),
    ("third-over", &[b"123", b"45", b"6"], b"12345"),
  ];

  for &(label, writes, expected_sent) in scenarios {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let key = engine
      .request(
        t0,
        post_head("https://cl.example/upload"),
        BodyLength::Exact(5),
        false,
        RequestSettings::default(),
      )
      .expect("request");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    for chunk in writes {
      let _ = engine
        .send(t0, key, Bytes::from(chunk.to_vec()))
        .expect("queue chunk");
      let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    }

    let mut failure = None;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == key
        {
          failure = Some(f.fault());
        }
      })
      .expect("handle_deadline");
    let fault = failure.unwrap_or_else(|| panic!("{label}: expected BodySource failure"));
    assert_eq!(fault.kind(), ErrorKind::BodySource, "{label}");
    assert_eq!(fault.retry_class(), RetryClass::Unknown, "{label}");

    let st = &peer.streams[&sid(1)];
    assert_eq!(
      st.reset_code,
      Some(H2Error::Cancel),
      "{label}: peer must observe RST_STREAM(CANCEL)"
    );
    assert_eq!(
      st.data.as_slice(),
      expected_sent,
      "{label}: overflowing chunk must not be transmitted"
    );
    engine.release(t0, key);
  }
}

// =========================================================================
// RFC 9113 §8.1; RFC 8297 §2: Multiple 103 Early Hints omit Content-Length
// =========================================================================

#[test]
fn multiple_103_early_hints_omit_content_length_before_final_200_and_body() {
  let t0 = Instant::now();
  let mut server = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut client = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut c_exp = 0u64;
  let mut s_exp = 0u64;

  // Complete handshake directly between Engine<Client> and Engine<Server>.
  let c1 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c1, |_| {}).expect("srv hs 1");
  let s1 = take_and_write(&mut server, t0, &mut s_exp);
  client.receive(t0, &s1, |_| {}).expect("cli hs 1");
  let c2 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c2, |_| {}).expect("srv hs 2");
  let s2 = take_and_write(&mut server, t0, &mut s_exp);
  if !s2.is_empty() {
    client.receive(t0, &s2, |_| {}).expect("cli hs 2");
  }
  assert_eq!(client.stage(), Stage::Open);
  assert_eq!(server.stage(), Stage::Open);

  let c_key = client
    .request(
      t0,
      get_head("https://hints.example/index"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("client request");
  client.fill(t0);
  let req_wire = take_and_write(&mut client, t0, &mut c_exp);

  let mut s_key = None;
  server
    .receive(t0, &req_wire, |item| {
      if let Inbound::Request(r) = item {
        s_key = Some(r.key());
      }
    })
    .expect("server recv req");
  let s_key = s_key.expect("server stream key");

  // Send two 103 Early Hints responses, deliberately attaching `content-length` to prove
  // the server strips it on the wire while preserving `link` headers and END_STREAM=false.
  let mut hint1 = ResponseHead::new(StatusCode::EARLY_HINTS);
  hint1
    .fields_mut()
    .append("link", "</styles.css>; rel=preload; as=style")
    .unwrap();
  hint1.fields_mut().append("content-length", "999").unwrap();
  server.inform(s_key, &hint1).expect("inform 103 #1");

  let mut hint2 = ResponseHead::new(StatusCode::EARLY_HINTS);
  hint2
    .fields_mut()
    .append("link", "</bundle.js>; rel=preload; as=script")
    .unwrap();
  hint2.fields_mut().append("content-length", "0").unwrap();
  server.inform(s_key, &hint2).expect("inform 103 #2");

  // Send final 200 OK with body.
  let body = b"early-hints-final-body";
  let rule = server
    .respond(
      t0,
      s_key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(body.len() as u64),
      false,
    )
    .expect("respond 200");
  assert_eq!(rule, BodyRule::Send);
  let _ = server
    .send(t0, s_key, Bytes::from(body.to_vec()))
    .expect("send body");
  server.finish(t0, s_key, None).expect("finish");

  let mut wire = Vec::new();
  loop {
    server.fill(t0);
    let chunk = take_and_write(&mut server, t0, &mut s_exp);
    if chunk.is_empty() {
      break;
    }
    wire.extend_from_slice(&chunk);
  }

  // Verify wire frame flags: the first two HEADERS frames (103s) have END_STREAM=false.
  let headers_frames: Vec<FrameHeader> = decode_wire_frames(&wire)
    .into_iter()
    .map(|(hdr, _)| hdr)
    .filter(|hdr| hdr.frame_type() == FrameType::Headers)
    .collect();
  assert_eq!(
    headers_frames.len(),
    3,
    "expected two 103 HEADERS plus one 200 HEADERS"
  );
  assert!(
    !headers_frames[0].flags().contains(Flags::END_STREAM),
    "first 103 must have END_STREAM=false"
  );
  assert!(
    !headers_frames[1].flags().contains(Flags::END_STREAM),
    "second 103 must have END_STREAM=false"
  );

  // Feed server wire bytes into Engine<Client> and verify exact delivery order and fields.
  let mut events: Vec<String> = Vec::new();
  let mut interims: Vec<ResponseHead> = Vec::new();
  let mut final_head: Option<ResponseHead> = None;
  let mut recv_body = Vec::new();
  let mut body_ended = false;
  client
    .receive(t0, &wire, |item| match item {
      Inbound::Interim(mut r) if r.key() == c_key => {
        assert!(!r.is_end(), "103 interim must not end stream");
        let h = r.take_head().expect("interim head");
        events.push(format!("interim:{}", h.status().code()));
        interims.push(h);
      }
      Inbound::Response(mut r) if r.key() == c_key => {
        let h = r.take_head().expect("final head");
        events.push(format!("final:{}", h.status().code()));
        final_head = Some(h);
      }
      Inbound::Data(d) if d.key() == c_key => {
        recv_body.extend_from_slice(d.payload());
        if d.is_end() {
          body_ended = true;
          events.push("data:end".to_owned());
        }
      }
      other => panic!("unexpected inbound item: {other:?}"),
    })
    .expect("client recv");

  assert_eq!(
    events,
    ["interim:103", "interim:103", "final:200", "data:end"]
  );
  assert_eq!(interims.len(), 2);
  assert_eq!(
    interims[0].fields().get("link"),
    Some(b"</styles.css>; rel=preload; as=style".as_slice())
  );
  assert_eq!(
    interims[0].fields().get("content-length"),
    None,
    "103 interim #1 must omit content-length on the wire"
  );
  assert_eq!(
    interims[1].fields().get("link"),
    Some(b"</bundle.js>; rel=preload; as=script".as_slice())
  );
  assert_eq!(
    interims[1].fields().get("content-length"),
    None,
    "103 interim #2 must omit content-length on the wire"
  );
  assert_eq!(final_head.expect("final").status(), StatusCode::OK);
  assert!(body_ended);
  assert_eq!(recv_body, body);

  client.release(t0, c_key);
  server.release(t0, s_key);
}

// =========================================================================
// RFC 9113 §8.1: Receive 1xx and final HEADERS while still streaming request
// =========================================================================

#[test]
fn client_receives_1xx_and_final_response_while_still_streaming_request() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let key = engine
    .request(
      t0,
      post_head("https://duplex.example/stream"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("request");
  let _ = engine
    .send(t0, key, Bytes::from(b"req-chunk-1|".to_vec()))
    .expect("send chunk 1");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let s1 = sid(1);
  assert_eq!(peer.streams[&s1].data, b"req-chunk-1|");
  assert!(
    !peer.streams[&s1].end_stream,
    "request must still be open (no END_STREAM yet)"
  );

  // Server sends 103 Early Hints while client's request stream is still open.
  peer.send_interim(s1, "103", &[("link", "</early>; rel=preload")]);
  let w_interim = peer.take_tx();
  let mut saw_interim = None;
  engine
    .receive(t0, &w_interim, |item| {
      if let Inbound::Interim(mut r) = item
        && r.key() == key
      {
        saw_interim = r.take_head();
      }
    })
    .expect("recv 103 while streaming");
  let interim = saw_interim.expect("103 interim");
  assert_eq!(interim.status(), StatusCode::EARLY_HINTS);
  assert_eq!(
    interim.fields().get("link"),
    Some(b"</early>; rel=preload".as_slice())
  );

  // Client sends another request chunk (still no END_STREAM).
  let _ = engine
    .send(t0, key, Bytes::from(b"req-chunk-2|".to_vec()))
    .expect("send chunk 2");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert!(!peer.streams[&s1].end_stream);

  // Server sends final 200 OK HEADERS + first response DATA while request is still open.
  peer.send_response_head(s1, "200", &[("x-duplex", "yes")]);
  let _ = peer.send_data_chunk(s1, b"resp-1|", false).expect("resp 1");
  let w_final = peer.take_tx();
  let mut resp_head = None;
  let mut resp_body = Vec::new();
  engine
    .receive(t0, &w_final, |item| match item {
      Inbound::Response(mut r) if r.key() == key => resp_head = r.take_head(),
      Inbound::Data(d) if d.key() == key => resp_body.extend_from_slice(d.payload()),
      other => panic!("unexpected item: {other:?}"),
    })
    .expect("recv final while streaming");
  let resp_head = resp_head.expect("final 200 head");
  assert_eq!(resp_head.status(), StatusCode::OK);
  assert_eq!(resp_head.fields().get("x-duplex"), Some(b"yes".as_slice()));
  assert_eq!(resp_body, b"resp-1|");

  // Client finishes its request stream AFTER receiving both 103 and 200.
  let _ = engine
    .send(t0, key, Bytes::from(b"req-chunk-3".to_vec()))
    .expect("send chunk 3");
  engine.finish(t0, key, None).expect("finish req");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(
    peer.streams[&s1].data,
    b"req-chunk-1|req-chunk-2|req-chunk-3"
  );
  assert!(peer.streams[&s1].end_stream);

  // Server finishes response stream.
  let _ = peer.send_data_chunk(s1, b"resp-2", true).expect("resp 2");
  let w_end = peer.take_tx();
  let mut resp_ended = false;
  engine
    .receive(t0, &w_end, |item| {
      if let Inbound::Data(d) = item
        && d.key() == key
      {
        resp_body.extend_from_slice(d.payload());
        resp_ended = d.is_end();
      }
    })
    .expect("recv resp end");
  assert!(resp_ended);
  assert_eq!(resp_body, b"resp-1|resp-2");
  assert_eq!(engine.stats().open(), 0);
  engine.release(t0, key);
}

// =========================================================================
// RFC 9110 §10.1.1; RFC 9113 §8.1: 100 Continue releases held body immediately
// =========================================================================

#[test]
fn client_expect_100_continue_releases_held_body_immediately_on_100() {
  let t0 = Instant::now();
  let opts = Options::client()
    .with_timeouts(Timeouts::client().with_continue_wait(Some(Duration::from_secs(10))));
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let body = b"held-until-100-continue";
  let key = engine
    .request(
      t0,
      post_head("https://expect.example/upload"),
      BodyLength::Exact(body.len() as u64),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .expect("request");
  let _ = engine
    .send(t0, key, Bytes::from(body.to_vec()))
    .expect("queue body");
  engine.finish(t0, key, None).expect("finish");

  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let s1 = sid(1);
  assert_eq!(
    find_decoded_header(&peer.streams[&s1].headers, b"expect"),
    Some(b"100-continue".as_slice())
  );
  assert!(
    peer.streams[&s1].data.is_empty(),
    "body must remain held before 100 Continue arrives"
  );

  // Advance well short of the 10-second continue_wait timeout: body must still be held.
  let t1 = t0 + Duration::from_millis(100);
  engine.handle_deadline(t1, |_| {}).expect("tick t1");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t1, &mut exposed);
  assert!(
    peer.streams[&s1].data.is_empty(),
    "body must still be held at 100ms before continue_wait expires"
  );

  // Server sends 100 Continue -> client must NOT surface 100 as Interim and must release
  // the held body immediately at t1 (9.9s before continue_wait).
  peer.send_interim(s1, "100", &[]);
  let w_100 = peer.take_tx();
  let mut saw_any_item = false;
  engine
    .receive(t1, &w_100, |_| saw_any_item = true)
    .expect("recv 100");
  assert!(
    !saw_any_item,
    "100 Continue must be consumed internally rather than emitted as Inbound::Interim"
  );

  let _ = flush_client_to_peer(&mut engine, &mut peer, t1, &mut exposed);
  assert_eq!(peer.streams[&s1].data, body);
  assert!(peer.streams[&s1].end_stream);

  peer.send_response(s1, "200", &[], b"stored", None);
  let w_200 = peer.take_tx();
  let mut got_status = None;
  engine
    .receive(t1, &w_200, |item| {
      if let Inbound::Response(mut r) = item
        && r.key() == key
      {
        got_status = r.take_head().map(|h| h.status());
      }
    })
    .expect("recv 200");
  assert_eq!(got_status, Some(StatusCode::OK));
  engine.release(t1, key);
}

// =========================================================================
// RFC 9113 §§6.2, 8.1, 8.3.1: Bodyless GET/POST set END_STREAM on HEADERS
// =========================================================================

#[test]
fn bodyless_get_and_post_set_end_stream_on_headers_with_zero_data_frames() {
  let t0 = Instant::now();
  let mut client = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut server = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut c_exp = 0u64;
  let mut s_exp = 0u64;

  // Handshake.
  let c1 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c1, |_| {}).expect("srv hs 1");
  let s1 = take_and_write(&mut server, t0, &mut s_exp);
  client.receive(t0, &s1, |_| {}).expect("cli hs 1");
  let c2 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c2, |_| {}).expect("srv hs 2");
  let s2 = take_and_write(&mut server, t0, &mut s_exp);
  if !s2.is_empty() {
    client.receive(t0, &s2, |_| {}).expect("cli hs 2");
  }

  let k_get = client
    .request(
      t0,
      get_head("https://bodyless.example/get"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("GET");
  let k_post = client
    .request(
      t0,
      post_head("https://bodyless.example/post"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("bodyless POST");

  let mut wire = Vec::new();
  loop {
    client.fill(t0);
    let bytes = take_and_write(&mut client, t0, &mut c_exp);
    if bytes.is_empty() {
      break;
    }
    wire.extend_from_slice(&bytes);
  }

  // Inspect raw client wire frames: both streams emit HEADERS(END_STREAM) and zero DATA frames.
  let frames = decode_wire_frames(&wire);
  for stream_id in [sid(1), sid(3)] {
    let stream_frames: Vec<&FrameHeader> = frames
      .iter()
      .map(|(h, _)| h)
      .filter(|h| h.stream_id() == stream_id)
      .collect();
    assert_eq!(
      stream_frames.len(),
      1,
      "stream {stream_id:?} must send only one HEADERS frame"
    );
    assert_eq!(stream_frames[0].frame_type(), FrameType::Headers);
    assert!(
      stream_frames[0].flags().contains(Flags::END_STREAM),
      "stream {stream_id:?} must set END_STREAM directly on HEADERS"
    );
    assert!(
      !stream_frames
        .iter()
        .any(|h| h.frame_type() == FrameType::Data),
      "stream {stream_id:?} must emit zero DATA frames"
    );
  }

  // Feed to Engine<Server> and confirm immediate EOF (`is_end() == true`) on both requests.
  let mut server_reqs = Vec::new();
  let mut saw_data = false;
  server
    .receive(t0, &wire, |item| match item {
      Inbound::Request(mut r) => {
        let head = r.take_head().expect("head");
        server_reqs.push((r.key(), r.is_end(), head));
      }
      Inbound::Data(_) => saw_data = true,
      _ => {}
    })
    .expect("server recv");

  assert!(!saw_data);
  assert_eq!(server_reqs.len(), 2);
  assert!(server_reqs[0].1, "GET must deliver immediate EOF on server");
  assert_eq!(server_reqs[0].2.method(), &Method::GET);
  assert!(
    server_reqs[1].1,
    "bodyless POST must deliver immediate EOF on server"
  );
  assert_eq!(server_reqs[1].2.method(), &Method::POST);
  assert_eq!(
    server_reqs[1].2.fields().get("content-length"),
    Some(b"0".as_slice())
  );

  client.release(t0, k_get);
  client.release(t0, k_post);
  for (k, _, _) in server_reqs {
    server.release(t0, k);
  }
}

// =========================================================================
// RFC 9113 §8.1: Non-304 3xx streamed body while request stream stays open
// =========================================================================

#[test]
fn non_304_3xx_delivers_streamed_body_while_request_stream_stays_open() {
  let t0 = Instant::now();
  let mut client = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut server = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut c_exp = 0u64;
  let mut s_exp = 0u64;

  // Handshake.
  let c1 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c1, |_| {}).expect("srv hs 1");
  let s1 = take_and_write(&mut server, t0, &mut s_exp);
  client.receive(t0, &s1, |_| {}).expect("cli hs 1");
  let c2 = take_and_write(&mut client, t0, &mut c_exp);
  server.receive(t0, &c2, |_| {}).expect("srv hs 2");
  let s2 = take_and_write(&mut server, t0, &mut s_exp);
  if !s2.is_empty() {
    client.receive(t0, &s2, |_| {}).expect("cli hs 2");
  }

  for status in [StatusCode::MULTIPLE_CHOICES, StatusCode::FOUND] {
    let c_key = client
      .request(
        t0,
        post_head(&format!("https://redir.example/{}", status.code())),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("client req");
    let _ = client
      .send(t0, c_key, Bytes::from(b"still-open-req".to_vec()))
      .expect("send open chunk");
    client.fill(t0);
    let req_wire = take_and_write(&mut client, t0, &mut c_exp);

    let mut s_key = None;
    let mut s_end = true;
    server
      .receive(t0, &req_wire, |item| {
        if let Inbound::Request(r) = item {
          s_key = Some(r.key());
          s_end = r.is_end();
        }
      })
      .expect("server recv");
    let s_key = s_key.expect("server key");
    assert!(!s_end, "request stream must remain open");

    let mut resp_head = ResponseHead::new(status);
    resp_head
      .fields_mut()
      .append("location", "/target")
      .unwrap();
    let rule = server
      .respond(t0, s_key, resp_head, BodyLength::Unknown, false)
      .expect("respond 3xx");
    assert_eq!(
      rule,
      BodyRule::Send,
      "non-304 3xx must permit a response body"
    );

    let mut got_status = None;
    let mut got_body = Vec::new();
    let mut got_end = false;

    let chunks: &[&[u8]] = &[b"choice-one|", b"choice-two|", b"choice-three"];
    for (idx, chunk) in chunks.iter().enumerate() {
      let _ = server
        .send(t0, s_key, Bytes::from(chunk.to_vec()))
        .expect("send 3xx chunk");
      if idx + 1 == chunks.len() {
        server.finish(t0, s_key, None).expect("finish 3xx");
      }
      server.fill(t0);
      let resp_wire = take_and_write(&mut server, t0, &mut s_exp);
      client
        .receive(t0, &resp_wire, |item| match item {
          Inbound::Response(mut r) if r.key() == c_key => {
            got_status = r.take_head().map(|h| h.status());
          }
          Inbound::Data(d) if d.key() == c_key => {
            got_body.extend_from_slice(d.payload());
            if d.is_end() {
              got_end = true;
            }
          }
          other => panic!("unexpected client item: {other:?}"),
        })
        .expect("client recv 3xx");
    }

    assert_eq!(got_status, Some(status));
    assert!(got_end, "3xx streamed response must reach END_STREAM");
    assert_eq!(got_body, b"choice-one|choice-two|choice-three");

    // Close the client's open request stream cleanly afterwards.
    client.finish(t0, c_key, None).expect("finish open req");
    client.fill(t0);
    let fin_wire = take_and_write(&mut client, t0, &mut c_exp);
    server.receive(t0, &fin_wire, |_| {}).expect("server fin");

    client.release(t0, c_key);
    server.release(t0, s_key);
  }
}

// =========================================================================
// RFC 9110 §6.5.1; RFC 9113 §§8.1, 8.2.2: Server outbound trailer filtering & rejection
// =========================================================================

#[test]
fn server_outbound_trailers_filter_connection_fields_and_reject_forbidden_fields() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  // 1. Forbidden trailer fields that cannot be stripped (content-length, host, expect, trailer)
  //    must be rejected without transmitting trailers and reset the stream with INTERNAL_ERROR.
  let forbidden_cases: &[(&str, &str, ValidationError)] = &[
    ("content-length", "4", ValidationError::InvalidContentLength),
    ("host", "trail.example", ValidationError::InvalidHost),
    (
      "expect",
      "100-continue",
      ValidationError::ProhibitedTrailerField,
    ),
    ("trailer", "x-sig", ValidationError::ProhibitedTrailerField),
  ];

  for &(name, value, expected_val_err) in forbidden_cases {
    let stream_id = client.send_get(&format!("/bad-trailer/{name}"), &[]);
    let wire = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &wire, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv req");
    let key = key.expect("stream key");

    let rule = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .expect("respond");
    assert_eq!(rule, BodyRule::Send);
    let _ = engine
      .send(t0, key, Bytes::from(b"body".to_vec()))
      .expect("send body");

    let mut trailers = Fields::new();
    trailers.append("x-valid", "kept").unwrap();
    trailers.append(name, value).unwrap();
    engine.finish(t0, key, Some(trailers)).expect("finish");

    let _ = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);

    let mut failed = None;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == key
        {
          failed = Some((f.fault().kind(), f.cause().cloned()));
        }
      })
      .expect("handle_deadline");
    assert_eq!(
      failed,
      Some((
        ErrorKind::InvalidMessage,
        Some(InvalidHead::Core(h2_proto::Error::InvalidHeaders(
          expected_val_err
        )))
      )),
      "forbidden trailer {name} must fail with InvalidMessage({expected_val_err:?})"
    );

    let st = client.streams.get(&stream_id).expect("client stream");
    assert!(
      !st.trailers_complete && st.trailers.is_empty(),
      "forbidden trailer {name} must never be transmitted"
    );
    assert_eq!(
      st.reset_code,
      Some(H2Error::InternalError),
      "rejected trailer {name} must emit RST_STREAM(INTERNAL_ERROR)"
    );
    engine.release(t0, key);
    assert_eq!(engine.stage(), Stage::Open);
  }

  // 2. Valid trailers alongside connection-specific fields: connection-specific headers are
  //    filtered out while valid trailers arrive in trailing HEADERS(END_STREAM).
  let ok_sid = client.send_get("/good-trailer", &[]);
  let wire = client.take_tx();
  let mut ok_key = None;
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Request(r) = item {
        ok_key = Some(r.key());
      }
    })
    .expect("recv good req");
  let ok_key = ok_key.expect("ok key");

  let _ = engine
    .respond(
      t0,
      ok_key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .expect("respond ok");
  let _ = engine
    .send(t0, ok_key, Bytes::from(b"ok-body".to_vec()))
    .expect("send ok body");
  let mut good_trailers = Fields::new();
  good_trailers
    .append("connection", "x-hop-only, keep-alive")
    .unwrap();
  good_trailers.append("x-hop-only", "drop").unwrap();
  good_trailers.append("keep-alive", "timeout=5").unwrap();
  good_trailers
    .append("proxy-connection", "keep-alive")
    .unwrap();
  good_trailers
    .append("transfer-encoding", "chunked")
    .unwrap();
  good_trailers.append("upgrade", "h2c").unwrap();
  good_trailers.append("te", "trailers").unwrap();
  good_trailers.append("x-checksum", "sha256=ok").unwrap();
  engine
    .finish(t0, ok_key, Some(good_trailers))
    .expect("finish ok");

  let out_wire = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
  let trailing_hdr = decode_wire_frames(&out_wire)
    .into_iter()
    .map(|(h, _)| h)
    .rfind(|h| h.stream_id() == ok_sid && h.frame_type() == FrameType::Headers)
    .expect("trailing HEADERS frame");
  assert!(trailing_hdr.flags().contains(Flags::END_STREAM));

  let st = client.streams.get(&ok_sid).expect("ok client stream");
  assert!(st.trailers_complete && st.end_stream);
  assert_eq!(st.data, b"ok-body");
  assert_eq!(
    find_decoded_header(&st.trailers, b"x-checksum"),
    Some(b"sha256=ok".as_slice())
  );
  for stripped in [
    b"connection".as_slice(),
    b"x-hop-only".as_slice(),
    b"keep-alive".as_slice(),
    b"proxy-connection".as_slice(),
    b"transfer-encoding".as_slice(),
    b"upgrade".as_slice(),
    b"te".as_slice(),
  ] {
    assert_eq!(
      find_decoded_header(&st.trailers, stripped),
      None,
      "connection-specific trailer {:?} must be filtered",
      String::from_utf8_lossy(stripped)
    );
  }
  engine.release(t0, ok_key);
}

// =========================================================================
// RFC 9113 §§5.1, 6.4: Peer RST_STREAM on flow-control-blocked upload
// =========================================================================

#[test]
fn peer_rst_stream_on_flow_control_blocked_upload_frees_slot_and_closes_cleanly() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::with_limits(
    CoreLimits::for_server()
      .with_max_concurrent_streams(1)
      .with_initial_window_size(16_384)
      .expect("iw")
      .with_connection_window_size(65_535)
      .expect("cw"),
  );
  peer.auto_release = false;
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Open stream 1 with 48 KiB body against a 16 KiB stream window -> 32 KiB stalls on flow control.
  let k1 = engine
    .request(
      t0,
      post_head("https://fc.example/stalled"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("req 1");
  let _ = engine
    .send(t0, k1, Bytes::from(vec![b'U'; 48 * 1024]))
    .expect("queue 48k");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(peer.streams[&sid(1)].data.len(), 16_384);

  // Queue stream 3 behind MAX_CONCURRENT_STREAMS = 1.
  let k2 = engine
    .request(
      t0,
      get_head("https://fc.example/next"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req 2 queued");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(engine.stats().open(), 1);
  assert_eq!(engine.stats().queued(), 1);
  assert_eq!(engine.free_streams(), 0);
  assert!(!peer.streams.contains_key(&sid(3)));

  // Peer resets the flow-control-blocked upload stream with ENHANCE_YOUR_CALM.
  peer.reset(sid(1), H2Error::EnhanceYourCalm);
  let rst_wire = peer.take_tx();
  let mut reset_fault = None;
  engine
    .receive(t0, &rst_wire, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k1
      {
        reset_fault = Some(f.fault());
      }
    })
    .expect("recv rst");

  let fault = reset_fault.expect("k1 must fail with reset");
  assert_eq!(fault.kind(), ErrorKind::Reset);
  assert_eq!(fault.code(), Some(Reason::EnhanceYourCalm));
  engine.release(t0, k1);

  // Concurrency slot must be freed so queued stream 3 opens immediately.
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(engine.stats().open(), 1);
  assert_eq!(engine.stats().queued(), 0);
  assert!(peer.streams.contains_key(&sid(3)));

  peer.send_response(sid(3), "200", &[], b"freed", None);
  let resp_wire = peer.take_tx();
  let mut got_body = Vec::new();
  engine
    .receive(t0, &resp_wire, |item| {
      if let Inbound::Data(d) = item
        && d.key() == k2
      {
        got_body.extend_from_slice(d.payload());
      }
    })
    .expect("recv stream 3");
  assert_eq!(got_body, b"freed");
  engine.release(t0, k2);
  assert_eq!(engine.stats().open(), 0);

  // Connection closes cleanly via graceful shutdown.
  engine.shutdown(t0);
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(engine.stage(), Stage::Closed);
  assert!(
    peer
      .goaways_received
      .iter()
      .any(|(_, code)| *code == H2Error::NoError),
    "clean shutdown must emit GOAWAY(NO_ERROR)"
  );
}

// =========================================================================
// RFC 9113 §5.1: Server frames targeting a locally queued unsent stream
// =========================================================================

#[test]
fn server_frames_for_queued_unsent_client_stream_trigger_goaway_protocol_error() {
  let t0 = Instant::now();
  let mut resp_block = Vec::new();
  hpack_literal_new(&mut resp_block, b":status", b"200");

  let cases: &[(&str, Vec<u8>)] = &[
    ("rst_stream", raw_rst_stream(sid(3), H2Error::Cancel)),
    ("window_update", raw_window_update(sid(3), 1_024)),
    (
      "headers",
      raw_headers_frame(sid(3), &resp_block, true, true),
    ),
    ("data", raw_data_frame(sid(3), b"premature", true)),
  ];

  for (label, bad_frame) in cases {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(CoreLimits::for_server().with_max_concurrent_streams(1));
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let k_active = engine
      .request(
        t0,
        get_head("https://queued.example/active"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("active req");
    let k_queued = engine
      .request(
        t0,
        get_head("https://queued.example/pending"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("queued req");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(engine.stats().open(), 1, "{label}");
    assert_eq!(engine.stats().queued(), 1, "{label}");
    assert!(
      !peer.streams.contains_key(&sid(3)),
      "{label}: stream 3 HEADERS must not have been sent"
    );

    let mut active_fault = None;
    let mut queued_fault = None;
    let mut queued_head_returned = false;
    let err = engine
      .receive(t0, bad_frame, |item| {
        if let Inbound::Failed(mut f) = item {
          if f.key() == k_active {
            active_fault = Some(f.fault());
          } else if f.key() == k_queued {
            queued_fault = Some(f.fault());
            queued_head_returned = f.take_head().is_some();
          }
        }
      })
      .expect_err("idle queued stream frame must fail connection");

    assert_eq!(err.kind(), ErrorKind::Protocol, "{label}");
    assert_eq!(
      active_fault.map(|f| f.kind()),
      Some(ErrorKind::Protocol),
      "{label}: active stream must fail"
    );
    let q_fault = queued_fault.unwrap_or_else(|| panic!("{label}: queued request must fail"));
    assert_eq!(q_fault.kind(), ErrorKind::Protocol, "{label}");
    assert_eq!(
      q_fault.retry_class(),
      RetryClass::Unprocessed,
      "{label}: unsent queued request must be Unprocessed"
    );
    assert!(
      queued_head_returned,
      "{label}: unsent queued request must return its RequestHead"
    );
    assert_eq!(engine.stats().queued(), 0, "{label}");
    assert_eq!(engine.stage(), Stage::Closing, "{label}");

    let out = take_and_write(&mut engine, t0, &mut exposed);
    let saw_goaway_proto = decode_wire_frames(&out).iter().any(|(hdr, payload)| {
      hdr.frame_type() == FrameType::GoAway
        && payload.len() >= 8
        && H2Error::from_code(u32::from_be_bytes([
          payload[4], payload[5], payload[6], payload[7],
        ]))
          == H2Error::ProtocolError
    });
    assert!(
      saw_goaway_proto,
      "{label}: client must emit GOAWAY(PROTOCOL_ERROR)"
    );
    assert_eq!(engine.stage(), Stage::Closed, "{label}");

    engine.release(t0, k_active);
    engine.release(t0, k_queued);
  }
}

// =========================================================================
// RFC 9113 §6.4: Peer RST_STREAM mid-body surfaces ErrorKind::Reset + code
// =========================================================================

#[test]
fn peer_rst_stream_mid_response_body_surfaces_reset_kind_and_exact_error_code() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  for (idx, reset_code) in [
    H2Error::EnhanceYourCalm,
    H2Error::InternalError,
    H2Error::Cancel,
  ]
  .into_iter()
  .enumerate()
  {
    let stream_id = sid(1 + (idx as u32) * 2);
    let key = engine
      .request(
        t0,
        get_head(&format!("https://midbody.example/{idx}")),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    peer.send_response_head(stream_id, "200", &[]);
    let _ = peer
      .send_data_chunk(stream_id, b"partial-body", false)
      .expect("partial data");
    let first = peer.take_tx();

    let mut got_head = false;
    let mut got_data = Vec::new();
    engine
      .receive(t0, &first, |item| match item {
        Inbound::Response(r) if r.key() == key => got_head = true,
        Inbound::Data(d) if d.key() == key => got_data.extend_from_slice(d.payload()),
        _ => {}
      })
      .expect("recv partial");
    assert!(got_head);
    assert_eq!(got_data, b"partial-body");

    peer.reset(stream_id, reset_code);
    let rst = peer.take_tx();
    let mut failure = None;
    engine
      .receive(t0, &rst, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == key
        {
          failure = Some(f.fault());
        }
      })
      .expect("recv mid-body rst");

    let fault = failure.expect("must fail mid-body");
    assert_eq!(fault.kind(), ErrorKind::Reset);
    assert_eq!(fault.code(), Some(reset_code));
    assert_eq!(fault.retry_class(), RetryClass::Unknown);
    engine.release(t0, key);
  }
  assert_eq!(engine.stage(), Stage::Open);
}

// =========================================================================
// RFC 9113 §§5.4.2, 8.1.4: Peer stream RST_STREAM(PROTOCOL_ERROR) is non-retryable
// =========================================================================

#[test]
fn peer_stream_protocol_error_reset_is_non_retryable_and_leaves_siblings_alive() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k1 = engine
    .request(
      t0,
      get_head("https://sibling.example/reset-me"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req 1");
  let k2 = engine
    .request(
      t0,
      get_head("https://sibling.example/keep-alive"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req 2");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(engine.stats().opened(), 2);

  peer.reset(sid(1), H2Error::ProtocolError);
  peer.send_response(sid(3), "200", &[], b"sibling-intact", None);
  let wire = peer.take_tx();

  let mut fail1 = None;
  let mut status2 = None;
  let mut body2 = Vec::new();
  engine
    .receive(t0, &wire, |item| match item {
      Inbound::Failed(f) if f.key() == k1 => fail1 = Some(f.fault()),
      Inbound::Response(mut r) if r.key() == k2 => status2 = r.take_head().map(|h| h.status()),
      Inbound::Data(d) if d.key() == k2 => body2.extend_from_slice(d.payload()),
      other => panic!("unexpected item: {other:?}"),
    })
    .expect("recv reset + sibling");

  let fault = fail1.expect("stream 1 must fail");
  assert_eq!(fault.kind(), ErrorKind::Reset);
  assert_eq!(fault.code(), Some(Reason::ProtocolError));
  assert_eq!(
    fault.retry_class(),
    RetryClass::Unknown,
    "PROTOCOL_ERROR reset must be non-retryable"
  );
  assert_eq!(
    engine.stats().refused(),
    0,
    "PROTOCOL_ERROR must not be counted as REFUSED_STREAM"
  );
  assert_eq!(
    engine.stats().opened(),
    2,
    "engine must not auto-retry failed stream"
  );
  assert_eq!(status2, Some(StatusCode::OK));
  assert_eq!(body2, b"sibling-intact");
  assert_eq!(engine.stage(), Stage::Open);

  // Follow-up stream on the same connection succeeds cleanly.
  let k3 = engine
    .request(
      t0,
      get_head("https://sibling.example/after"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req 3");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  peer.send_response(sid(5), "200", &[], b"still-healthy", None);
  let wire3 = peer.take_tx();
  let mut body3 = Vec::new();
  engine
    .receive(t0, &wire3, |item| {
      if let Inbound::Data(d) = item
        && d.key() == k3
      {
        body3.extend_from_slice(d.payload());
      }
    })
    .expect("recv stream 5");
  assert_eq!(body3, b"still-healthy");

  engine.release(t0, k1);
  engine.release(t0, k2);
  engine.release(t0, k3);
}

// =========================================================================
// RFC 9113 §8.1: Multi-window early response finishes DATA(END_STREAM) before RST_STREAM(NO_ERROR)
// =========================================================================

#[test]
fn server_early_response_delivers_all_multi_window_data_before_no_error_reset() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut client = ClientPeer::with_limits(
    CoreLimits::for_client()
      .with_initial_window_size(16_384)
      .expect("iw")
      .with_connection_window_size(65_535)
      .expect("cw")
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
  );
  client.auto_release = false;
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  // Client opens POST stream 1 without ending the request stream.
  let req_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"early.example".to_vec()),
    (b":path".to_vec(), b"/early-multi-window".to_vec()),
  ];
  let s1 = client
    .send_request_head(&req_hdrs, false)
    .expect("open POST");
  let _ = client
    .send_data_chunk(s1, b"ongoing-upload", false)
    .expect("req chunk");
  let req_wire = client.take_tx();

  let mut key = None;
  engine
    .receive(t0, &req_wire, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("server recv open POST");
  let key = key.expect("server key");

  // Server stops reading the ongoing request and starts a 64 KiB (4-window) response.
  engine.stop_reading(t0, key);
  let payload = deterministic_bytes(19, 64 * 1024);
  let rule = engine
    .respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(payload.len() as u64),
      false,
    )
    .expect("respond");
  assert_eq!(rule, BodyRule::Send);
  let _ = engine
    .send(t0, key, Bytes::from(payload.clone()))
    .expect("send 64k");
  engine.finish(t0, key, None).expect("finish");

  let mut all_frames = Vec::new();
  for round in 0..4usize {
    let wire = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    let frames = decode_wire_frames(&wire);
    if round < 3 {
      assert!(
        !frames
          .iter()
          .any(|(h, _)| h.frame_type() == FrameType::RstStream),
        "round {round}: RST_STREAM(NO_ERROR) must not be emitted while response DATA remains"
      );
      let got = client.streams[&s1].data.len();
      assert_eq!(got, (round + 1) * 16_384);
      // Grant one more 16 KiB stream + connection window.
      client
        .conn
        .release_data(s1, 16_384)
        .expect("client release 16k");
      let wu = client.take_tx();
      engine.receive(t0, &wu, |_| {}).expect("server recv wu");
    }
    all_frames.extend(frames);
  }

  // Inspect complete frame order emitted by the server on stream 1.
  let data_indices: Vec<(usize, Flags)> = all_frames
    .iter()
    .enumerate()
    .filter(|(_, (h, _))| h.stream_id() == s1 && h.frame_type() == FrameType::Data)
    .map(|(i, (h, _))| (i, h.flags()))
    .collect();
  assert!(
    data_indices.len() >= 4,
    "expected multi-window DATA frames, got {}",
    data_indices.len()
  );
  let (last_data_idx, last_data_flags) = *data_indices.last().expect("last data frame");
  assert!(
    last_data_flags.contains(Flags::END_STREAM),
    "final DATA frame must carry END_STREAM"
  );

  let rst_entries: Vec<(usize, H2Error)> = all_frames
    .iter()
    .enumerate()
    .filter(|(_, (h, _))| h.stream_id() == s1 && h.frame_type() == FrameType::RstStream)
    .map(|(i, (_, p))| {
      (
        i,
        H2Error::from_code(u32::from_be_bytes([p[0], p[1], p[2], p[3]])),
      )
    })
    .collect();
  assert_eq!(rst_entries.len(), 1, "expected exactly one RST_STREAM");
  assert_eq!(rst_entries[0].1, H2Error::NoError);
  assert!(
    rst_entries[0].0 > last_data_idx,
    "RST_STREAM(NO_ERROR) at index {} must follow DATA(END_STREAM) at index {}",
    rst_entries[0].0,
    last_data_idx
  );

  let st = &client.streams[&s1];
  assert!(st.end_stream);
  assert_eq!(st.data, payload);
  assert_eq!(st.reset_code, Some(H2Error::NoError));
  engine.release(t0, key);
}

// =========================================================================
// RFC 9113 §§5.1, 6.4: Non-NO_ERROR RST_STREAM after complete END_STREAM response
// =========================================================================

#[test]
fn non_no_error_rst_after_complete_response_preserves_response_and_reports_code() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let key = engine
    .request(
      t0,
      post_head("https://halfclosed.example/rst"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("req");
  let _ = engine
    .send(t0, key, Bytes::from(b"open-upload".to_vec()))
    .expect("send chunk");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Server delivers a complete 200 OK response with END_STREAM while client upload stays open.
  let s1 = sid(1);
  peer.send_response(s1, "200", &[("x-done", "1")], b"complete-response", None);
  let resp_wire = peer.take_tx();

  let mut resp_head = None;
  let mut resp_body = Vec::new();
  let mut resp_ended = false;
  engine
    .receive(t0, &resp_wire, |item| match item {
      Inbound::Response(mut r) if r.key() == key => resp_head = r.take_head(),
      Inbound::Data(d) if d.key() == key => {
        resp_body.extend_from_slice(d.payload());
        resp_ended = d.is_end();
      }
      other => panic!("unexpected item: {other:?}"),
    })
    .expect("recv complete response");

  assert_eq!(resp_head.expect("resp head").status(), StatusCode::OK);
  assert!(resp_ended);
  assert_eq!(resp_body, b"complete-response");

  // Server now sends non-NO_ERROR RST_STREAM(INTERNAL_ERROR) on the half-closed (remote) stream.
  peer.reset(s1, H2Error::InternalError);
  let rst_wire = peer.take_tx();
  let mut send_fault = None;
  let mut saw_stopped = false;
  engine
    .receive(t0, &rst_wire, |item| match item {
      Inbound::Failed(f) if f.key() == key => send_fault = Some(f.fault()),
      Inbound::Stopped(k) if k == key => saw_stopped = true,
      other => panic!("unexpected item: {other:?}"),
    })
    .expect("recv post-response rst");

  assert!(
    !saw_stopped,
    "non-NO_ERROR reset must surface Failed with error code rather than Stopped"
  );
  let fault = send_fault.expect("open send side must observe reset fault");
  assert_eq!(fault.kind(), ErrorKind::Reset);
  assert_eq!(fault.code(), Some(Reason::InternalError));
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_eq!(
    engine.send(t0, key, Bytes::from(b"after-rst".to_vec())),
    Err(fulmar_h2::engine::SendRefused::Gone)
  );
  engine.release(t0, key);
}

// =========================================================================
// RFC 9113 §§5.1, 6.8: GOAWAY(0, INTERNAL_ERROR) after complete END_STREAM response
// =========================================================================

#[test]
fn goaway_zero_internal_error_after_complete_response_preserves_response_and_fails_send() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let key = engine
    .request(
      t0,
      post_head("https://halfclosed.example/goaway"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("req");
  let _ = engine
    .send(t0, key, Bytes::from(b"open-upload".to_vec()))
    .expect("send chunk");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Server delivers a complete END_STREAM response while client's send half remains open.
  let s1 = sid(1);
  peer.send_response(s1, "200", &[], b"preserved-body", None);
  let resp_wire = peer.take_tx();

  let mut resp_status = None;
  let mut resp_body = Vec::new();
  let mut resp_ended = false;
  engine
    .receive(t0, &resp_wire, |item| match item {
      Inbound::Response(mut r) if r.key() == key => {
        resp_status = r.take_head().map(|h| h.status());
      }
      Inbound::Data(d) if d.key() == key => {
        resp_body.extend_from_slice(d.payload());
        resp_ended = d.is_end();
      }
      other => panic!("unexpected item: {other:?}"),
    })
    .expect("recv complete response");
  assert_eq!(resp_status, Some(StatusCode::OK));
  assert!(resp_ended);
  assert_eq!(resp_body, b"preserved-body");

  // Server sends GOAWAY(last_stream_id = 0, INTERNAL_ERROR) while stream 1's send side is open.
  let goaway_wire = raw_goaway(StreamId::ZERO, H2Error::InternalError);
  let mut send_fault = None;
  engine
    .receive(t0, &goaway_wire, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == key
      {
        send_fault = Some(f.fault());
      }
    })
    .expect("recv goaway(0, INTERNAL_ERROR)");

  let fault = send_fault.expect("open send side must observe GOAWAY failure");
  assert_eq!(fault.kind(), ErrorKind::Closed);
  assert_eq!(fault.code(), Some(Reason::InternalError));
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_eq!(
    engine.send(t0, key, Bytes::from(b"after-goaway".to_vec())),
    Err(fulmar_h2::engine::SendRefused::Gone)
  );
  engine.release(t0, key);
}

// =========================================================================
// RFC 9113 §§6.9, 8.1: Multi-window chunked DATA followed by trailing HEADERS(END_STREAM)
// =========================================================================

#[test]
fn large_outbound_body_chunks_under_flow_control_before_trailing_headers() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::with_limits(
    CoreLimits::for_server()
      .with_initial_window_size(65_535)
      .expect("iw")
      .with_connection_window_size(65_535)
      .expect("cw")
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
  );
  peer.auto_release = false;
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let payload = deterministic_bytes(31, 140_000);
  let key = engine
    .request(
      t0,
      post_head("https://chunk.example/trailers"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("req");
  let _ = engine
    .send(t0, key, Bytes::from(payload.clone()))
    .expect("send 140k");
  let mut trailers = Fields::new();
  trailers.append("x-digest", "sha256=verified").unwrap();
  trailers.append("x-parts", "3").unwrap();
  engine.finish(t0, key, Some(trailers)).expect("finish");

  let s1 = sid(1);
  let mut all_frames = Vec::new();

  // Round 1: initial 65,535-byte window fills; trailers must NOT be sent yet.
  let w1 = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  all_frames.extend(decode_wire_frames(&w1));
  assert_eq!(peer.streams[&s1].data.len(), 65_535);
  assert!(!peer.streams[&s1].trailers_complete);
  assert!(!peer.streams[&s1].end_stream);

  // Round 2: grant 40,000 bytes -> body advances to 105,535; trailers still held.
  peer.conn.release_data(s1, 40_000).expect("release 40k");
  let wu2 = peer.take_tx();
  engine.receive(t0, &wu2, |_| {}).expect("recv wu 40k");
  let w2 = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  all_frames.extend(decode_wire_frames(&w2));
  assert_eq!(peer.streams[&s1].data.len(), 105_535);
  assert!(!peer.streams[&s1].trailers_complete);
  assert!(!peer.streams[&s1].end_stream);

  // Round 3: release remaining 65,535 unconsumed bytes -> body finishes, then trailers arrive.
  peer.conn.release_data(s1, 65_535).expect("release 65k");
  let wu3 = peer.take_tx();
  engine.receive(t0, &wu3, |_| {}).expect("recv wu 65k");
  let w3 = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  all_frames.extend(decode_wire_frames(&w3));

  let st = &peer.streams[&s1];
  assert_eq!(st.data, payload);
  assert!(st.trailers_complete && st.end_stream);
  assert_eq!(
    find_decoded_header(&st.trailers, b"x-digest"),
    Some(b"sha256=verified".as_slice())
  );
  assert_eq!(
    find_decoded_header(&st.trailers, b"x-parts"),
    Some(b"3".as_slice())
  );

  // Check frame sizes (all DATA <= 16,384, END_STREAM=false) and ordering (trailers last).
  let s1_frames: Vec<&FrameHeader> = all_frames
    .iter()
    .map(|(h, _)| h)
    .filter(|h| h.stream_id() == s1)
    .collect();
  let mut last_data_idx = 0usize;
  let mut data_count = 0usize;
  for (i, hdr) in s1_frames.iter().enumerate() {
    if hdr.frame_type() == FrameType::Data {
      assert!(hdr.length() <= 16_384, "DATA frame exceeded MAX_FRAME_SIZE");
      assert!(
        !hdr.flags().contains(Flags::END_STREAM),
        "DATA frame must not set END_STREAM when trailers follow"
      );
      last_data_idx = i;
      data_count += 1;
    }
  }
  assert!(data_count >= 9, "expected >=9 DATA frames for 140k payload");
  let (last_idx, last_hdr) = s1_frames
    .iter()
    .enumerate()
    .next_back()
    .expect("last frame");
  assert_eq!(last_hdr.frame_type(), FrameType::Headers);
  assert!(last_hdr.flags().contains(Flags::END_STREAM));
  assert!(last_hdr.flags().contains(Flags::END_HEADERS));
  assert!(last_idx > last_data_idx);

  engine.release(t0, key);
}

// =========================================================================
// RFC 9113 §§5.2.1, 6.9.1: Zero window keeps END_STREAM behind stalled DATA
// =========================================================================

#[test]
fn zero_window_keeps_end_stream_queued_behind_stalled_payload() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::with_limits(
    CoreLimits::for_server()
      .with_initial_window_size(0)
      .expect("zero iw"),
  );
  peer.auto_release = false;
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let key = engine
    .request(
      t0,
      post_head("https://order.example/stalled-end"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("req");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let s1 = sid(1);
  assert!(peer.streams[&s1].headers_complete && !peer.streams[&s1].end_stream);

  // Queue non-empty payload and finish(None) while send window is 0.
  let _ = engine
    .send(t0, key, Bytes::from(b"ordered-payload".to_vec()))
    .expect("send stalled");
  engine.finish(t0, key, None).expect("finish while stalled");

  // Calling fill must emit ZERO bytes — END_STREAM must NOT overtake stalled payload.
  let stalled_wire = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert!(
    stalled_wire.is_empty(),
    "zero-length DATA(END_STREAM) must not overtake stalled DATA at zero window"
  );
  assert!(peer.streams[&s1].data.is_empty());
  assert!(!peer.streams[&s1].end_stream);

  // Grant partial 7-byte window: only prefix goes out, END_STREAM stays withheld.
  peer.conn.grant_stream_window(s1, 7).expect("grant 7");
  let wu1 = peer.take_tx();
  engine.receive(t0, &wu1, |_| {}).expect("recv wu 7");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(peer.streams[&s1].data, b"ordered");
  assert!(
    !peer.streams[&s1].end_stream,
    "END_STREAM must stay withheld while tail bytes remain stalled"
  );

  // Grant remaining 8 bytes: tail and END_STREAM flush in exact byte order.
  peer.conn.grant_stream_window(s1, 8).expect("grant 8");
  let wu2 = peer.take_tx();
  engine.receive(t0, &wu2, |_| {}).expect("recv wu 8");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(peer.streams[&s1].data, b"ordered-payload");
  assert!(peer.streams[&s1].end_stream);

  engine.release(t0, key);
}

// =========================================================================
// RFC 9113 §6.9.2: SETTINGS_INITIAL_WINDOW_SIZE increase flushes payload + END_STREAM
// =========================================================================

#[test]
fn settings_initial_window_increase_flushes_stalled_payload_and_end_stream() {
  let t0 = Instant::now();

  // Case 1: initial window 0 -> increase to 18 flushes 18-byte stalled payload + END_STREAM.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(
      CoreLimits::for_server()
        .with_initial_window_size(0)
        .expect("zero iw"),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let key = engine
      .request(
        t0,
        post_head("https://win.example/from-zero"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("req");
    let payload = b"flush-via-settings";
    let _ = engine
      .send(t0, key, Bytes::from(payload.to_vec()))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");

    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let s1 = sid(1);
    assert!(peer.streams[&s1].data.is_empty());
    assert!(!peer.streams[&s1].end_stream);

    peer.update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(payload.len() as u32)
        .expect("settings update"),
    );
    let settings_wire = peer.take_tx();
    engine
      .receive(t0, &settings_wire, |_| {})
      .expect("recv settings increase");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    assert_eq!(peer.streams[&s1].data, payload);
    assert!(peer.streams[&s1].end_stream);
    engine.release(t0, key);
  }

  // Case 2: negative window (-50 after shrink 100 -> 50) raised to +20 via SETTINGS 50 -> 120.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut peer = Peer::with_limits(
      CoreLimits::for_server()
        .with_initial_window_size(100)
        .expect("iw 100"),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    client_handshake(&mut engine, &mut peer, t0, &mut exposed);

    let key = engine
      .request(
        t0,
        post_head("https://win.example/from-negative"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("req");
    let first = vec![b'A'; 100];
    let _ = engine
      .send(t0, key, Bytes::from(first.clone()))
      .expect("send 100");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let s1 = sid(1);
    assert_eq!(peer.streams[&s1].data.len(), 100);

    // Shrink peer's initial window to 50 -> stream 1 send window becomes -50.
    peer.update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(50)
        .expect("shrink 50"),
    );
    let shrink_wire = peer.take_tx();
    engine
      .receive(t0, &shrink_wire, |_| {})
      .expect("recv shrink");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    let tail = b"after-negative-delta";
    assert_eq!(tail.len(), 20);
    let _ = engine
      .send(t0, key, Bytes::from(tail.to_vec()))
      .expect("send 20");
    engine.finish(t0, key, None).expect("finish");
    let stalled = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert!(stalled.is_empty());
    assert!(!peer.streams[&s1].end_stream);

    // Increase peer's initial window from 50 to 120 (+70 delta -> stream 1 window = +20).
    peer.update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(120)
        .expect("raise 120"),
    );
    let raise_wire = peer.take_tx();
    engine.receive(t0, &raise_wire, |_| {}).expect("recv raise");
    let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    let mut expected = first;
    expected.extend_from_slice(tail);
    assert_eq!(peer.streams[&s1].data, expected);
    assert!(peer.streams[&s1].end_stream);
    engine.release(t0, key);
  }
}

// =========================================================================
// RFC 9113 §§5.2, 6.9, 6.9.1: Unread bytes refunded to conn window once, no stream WU
// =========================================================================

#[test]
fn closing_dropping_or_resetting_unread_stream_refunds_conn_window_once_without_stream_update() {
  let t0 = Instant::now();
  // Connection window = 65,536 (threshold = 16,384); stream window = 32,768.
  let opts = Options::server()
    .with_connection_window(65_536)
    .with_stream_window(32_768)
    .with_max_stream_window(32_768);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  let unread_chunk_len: usize = 24_000;
  let post_hdrs = |path: &str| {
    [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"refund.example".to_vec()),
      (b":path".to_vec(), path.as_bytes().to_vec()),
    ]
  };

  for (action_idx, label) in [
    (0usize, "reset"),
    (1usize, "drop-release"),
    (2usize, "close-respond"),
  ] {
    let stream_id = client
      .send_request_head(&post_hdrs(&format!("/{label}")), false)
      .expect("open stream");
    // Send 24,000 bytes in two chunks (<= 16,384 each) and leave them unread on the server.
    let _ = client
      .send_data_chunk(stream_id, &[b'R'; 16_000], false)
      .expect("chunk 1");
    let _ = client
      .send_data_chunk(stream_id, &[b'R'; 8_000], false)
      .expect("chunk 2");
    let wire = client.take_tx();

    let mut key = None;
    engine
      .receive(t0, &wire, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("server recv unread");
    let key = key.expect("stream key");
    assert_eq!(engine.stats().unread(), unread_chunk_len as u64, "{label}");

    // Nothing should have been refunded yet while bytes are unread.
    let before = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert!(
      decode_wire_frames(&before)
        .iter()
        .all(|(h, _)| h.frame_type() != FrameType::WindowUpdate),
      "{label}: no WINDOW_UPDATE before unread bytes are released"
    );

    match action_idx {
      0 => engine.reset(t0, key, Reason::Cancel),
      1 => engine.release(t0, key),
      _ => {
        let _ = engine
          .respond(
            t0,
            key,
            ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .expect("respond");
        engine.release(t0, key);
      }
    }

    let out = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
    let frames = decode_wire_frames(&out);
    let conn_wus: Vec<u32> = frames
      .iter()
      .filter(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id().is_zero())
      .map(|(_, p)| u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff)
      .collect();
    let stream_wus: Vec<StreamId> = frames
      .iter()
      .filter(|(h, _)| h.frame_type() == FrameType::WindowUpdate && !h.stream_id().is_zero())
      .map(|(h, _)| h.stream_id())
      .collect();

    assert_eq!(
      conn_wus,
      [unread_chunk_len as u32],
      "{label}: must emit WINDOW_UPDATE(0, {unread_chunk_len}) exactly once"
    );
    assert!(
      stream_wus.is_empty(),
      "{label}: must emit ZERO stream-level WINDOW_UPDATE frames, got {stream_wus:?}"
    );
    assert_eq!(engine.stats().unread(), 0, "{label}");

    // For reset (action 0), releasing the handle afterward must NOT double-refund.
    if action_idx == 0 {
      engine.release(t0, key);
      let after_release = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
      assert!(
        decode_wire_frames(&after_release)
          .iter()
          .all(|(h, _)| h.frame_type() != FrameType::WindowUpdate),
        "release after reset must not double-refund connection window"
      );
    }
  }

  // Subsequent stream uploads 48,000 bytes (cumulative 120,000 > 65,536 conn window) cleanly.
  let follow_sid = client
    .send_request_head(&post_hdrs("/after-refunds"), false)
    .expect("follow stream");
  let follow_wire = client.take_tx();
  let mut follow_key = None;
  engine
    .receive(t0, &follow_wire, |item| {
      if let Inbound::Request(r) = item {
        follow_key = Some(r.key());
      }
    })
    .expect("recv follow head");
  let follow_key = follow_key.expect("follow key");

  let mut received_follow = 0usize;
  for chunk_idx in 0..3usize {
    let is_last = chunk_idx == 2;
    let n = client
      .send_data_chunk(follow_sid, &[b'F'; 16_000], is_last)
      .expect("send follow chunk");
    assert_eq!(n, 16_000, "subsequent stream must not stall on conn window");
    let w = client.take_tx();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Data(d) = item
          && d.key() == follow_key
        {
          received_follow += d.payload().len();
        }
      })
      .expect("recv follow chunk");
    engine.consumed(t0, follow_key, 16_000, true);
    let _ = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
  }
  assert_eq!(received_follow, 48_000);
  engine.release(t0, follow_key);
}

// =========================================================================
// RFC 9113 §§5.2, 6.9: stop_reading discards buffered & subsequent DATA with conn WU only
// =========================================================================

#[test]
fn server_stop_reading_discards_buffered_and_later_data_with_conn_window_updates_only() {
  let t0 = Instant::now();
  // Connection window = 131,072 (threshold = 32,768); stream window = 65,536.
  let opts = Options::server()
    .with_connection_window(131_072)
    .with_stream_window(65_536)
    .with_max_stream_window(65_536);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  let req_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"discard.example".to_vec()),
    (b":path".to_vec(), b"/stop-reading".to_vec()),
  ];
  let s1 = client
    .send_request_head(&req_hdrs, false)
    .expect("open POST");
  // Phase 1: send 32,768 bytes (buffered unread on server, leaving 32,768 in stream 1's window).
  let _ = client
    .send_data_chunk(s1, &[b'1'; 16_384], false)
    .expect("p1a");
  let _ = client
    .send_data_chunk(s1, &[b'1'; 16_384], false)
    .expect("p1b");
  let w1 = client.take_tx();

  let mut key = None;
  let mut buffered_seen = 0usize;
  engine
    .receive(t0, &w1, |item| match item {
      Inbound::Request(r) => key = Some(r.key()),
      Inbound::Data(d) => buffered_seen += d.payload().len(),
      _ => {}
    })
    .expect("recv phase 1");
  let key = key.expect("stream key");
  assert_eq!(buffered_seen, 32_768);
  assert_eq!(engine.stats().unread(), 32_768);

  // Stop reading while keeping the stream open to respond later.
  engine.stop_reading(t0, key);
  assert_eq!(engine.stats().unread(), 0);
  let out1 = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
  let frames1 = decode_wire_frames(&out1);
  let conn_wus1: Vec<u32> = frames1
    .iter()
    .filter(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id().is_zero())
    .map(|(_, p)| u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff)
    .collect();
  assert_eq!(
    conn_wus1,
    [32_768],
    "buffered unread bytes must return connection credit via WINDOW_UPDATE(0)"
  );
  assert!(
    !frames1
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id() == s1),
    "stop_reading must not emit stream WINDOW_UPDATE for buffered bytes"
  );
  assert!(
    !frames1
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::RstStream),
    "stream must stay open so the handler can still respond"
  );

  // Phase 2: client sends 32,768 MORE bytes on the same open stream AFTER stop_reading.
  let _ = client
    .send_data_chunk(s1, &[b'2'; 16_384], false)
    .expect("p2a");
  let _ = client
    .send_data_chunk(s1, &[b'2'; 16_384], false)
    .expect("p2b");
  let w2 = client.take_tx();

  let mut saw_late_data = false;
  engine
    .receive(t0, &w2, |item| {
      if matches!(item, Inbound::Data(_)) {
        saw_late_data = true;
      }
    })
    .expect("recv phase 2 discarded data");
  assert!(
    !saw_late_data,
    "subsequent DATA after stop_reading must be discarded without invoking Inbound::Data"
  );
  assert_eq!(engine.stats().unread(), 0);

  let out2 = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);
  let frames2 = decode_wire_frames(&out2);
  let conn_wus2: Vec<u32> = frames2
    .iter()
    .filter(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id().is_zero())
    .map(|(_, p)| u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff)
    .collect();
  assert_eq!(
    conn_wus2,
    [32_768],
    "subsequent discarded DATA must still return connection credit via WINDOW_UPDATE(0)"
  );
  assert!(
    !frames2
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id() == s1),
    "subsequent discarded DATA must not emit stream WINDOW_UPDATE"
  );
  // Client's send window on stream 1 is now exhausted (0) because no stream WU was emitted.
  assert_eq!(
    client.send_data_chunk(s1, b"blocked", false),
    Err(h2_proto::Error::FlowControlBlocked)
  );

  // Phase 3: server now responds cleanly on the kept-open stream.
  let rule = engine
    .respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(11),
      false,
    )
    .expect("respond after stop_reading");
  assert_eq!(rule, BodyRule::Send);
  let _ = engine
    .send(t0, key, Bytes::from(b"answered-ok".to_vec()))
    .expect("send answer");
  engine.finish(t0, key, None).expect("finish");
  let _ = flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);

  let st = &client.streams[&s1];
  assert!(st.end_stream);
  assert_eq!(st.data, b"answered-ok");
  assert_eq!(st.reset_code, Some(H2Error::NoError));
  engine.release(t0, key);
}

// =========================================================================
// RFC 8441 §4: Client Extended CONNECT normalizes empty path to `:path: /`
// =========================================================================

#[test]
fn client_extended_connect_normalizes_empty_path_to_root_slash() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::with_limits(CoreLimits::for_server().with_enable_connect_protocol(true));
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Case 1: literally empty `RequestHead::path_and_query()` with `:method=CONNECT` + `:protocol`
  // (exercises the engine's RequestHeaders empty-path normalization directly).
  let mut plain_connect = HeadBuilder::new(Version::H2);
  plain_connect.method(b"CONNECT");
  plain_connect.scheme(b"https");
  plain_connect.authority(b"ws.example");
  let plain_head = plain_connect.take_request().expect("plain connect head");
  assert_eq!(plain_head.path_and_query(), "");
  let ext_empty_head = Request::from_parts(plain_head, Body::empty(), RequestOptions::default())
    .with_upgrade("websocket")
    .expect("attach websocket protocol")
    .into_parts()
    .0;
  assert_eq!(ext_empty_head.path_and_query(), "");
  assert_eq!(ext_empty_head.protocol(), Some("websocket"));

  let k1 = engine
    .request(
      t0,
      ext_empty_head,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("ext connect empty head");

  // Case 2: Extended CONNECT constructed from an empty-path origin URI.
  let ext_uri_head = Request::get("https://ws.example")
    .expect("uri")
    .with_upgrade("websocket")
    .expect("upgrade")
    .into_parts()
    .0;
  let mut builder = HeadBuilder::new(Version::H2);
  builder.method(b"CONNECT");
  builder.scheme(b"https");
  builder.authority(ext_uri_head.authority().as_bytes());
  builder.path(ext_uri_head.path_and_query().as_bytes());
  builder.protocol(b"websocket");
  let k2 = engine
    .request(
      t0,
      builder.take_request().expect("ext connect uri head"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("ext connect uri req");

  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  for stream_id in [sid(1), sid(3)] {
    let st = peer.streams.get(&stream_id).expect("peer stream");
    assert!(st.headers_complete);
    assert_eq!(
      find_decoded_header(&st.headers, b":method"),
      Some(b"CONNECT".as_slice())
    );
    assert_eq!(
      find_decoded_header(&st.headers, b":protocol"),
      Some(b"websocket".as_slice())
    );
    assert_eq!(
      find_decoded_header(&st.headers, b":scheme"),
      Some(b"https".as_slice())
    );
    assert_eq!(
      find_decoded_header(&st.headers, b":authority"),
      Some(b"ws.example".as_slice())
    );
    assert_eq!(
      find_decoded_header(&st.headers, b":path"),
      Some(b"/".as_slice()),
      "stream {stream_id:?}: empty Extended CONNECT path must normalize to /"
    );
  }

  engine.release(t0, k1);
  engine.release(t0, k2);
}

// =========================================================================
// RFC 8441 §3: Extended CONNECT waiting for initial SETTINGS fails on close
// =========================================================================

#[test]
fn client_extended_connect_waiting_for_initial_settings_fails_on_close() {
  let t0 = Instant::now();

  for (failed_io, expected_kind) in [(false, ErrorKind::Closed), (true, ErrorKind::Io)] {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
    let mut exposed = 0u64;
    assert_eq!(engine.stage(), Stage::Handshake);

    let mut b = HeadBuilder::new(Version::H2);
    b.method(b"CONNECT");
    b.scheme(b"https");
    b.authority(b"ws.example");
    b.path(b"/chat");
    b.protocol(b"websocket");
    let key = engine
      .request(
        t0,
        b.take_request().expect("ext connect head"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("queue ext connect");

    // Flush preface + client SETTINGS: Extended CONNECT must stay queued waiting for server SETTINGS.
    engine.fill(t0);
    let _ = take_and_write(&mut engine, t0, &mut exposed);
    assert_eq!(engine.stats().open(), 0);
    assert_eq!(engine.stats().queued(), 1);

    // Transport closes before server's initial SETTINGS arrives.
    let mut fault = None;
    let mut returned_head = false;
    engine.receive_end(t0, failed_io, |item| {
      if let Inbound::Failed(mut f) = item
        && f.key() == key
      {
        fault = Some(f.fault());
        returned_head = f.take_head().is_some();
      }
    });

    let fault = fault.expect("queued Extended CONNECT must fail promptly on transport close");
    assert_eq!(fault.kind(), expected_kind);
    assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
    assert!(returned_head);
    assert_eq!(engine.stage(), Stage::Closed);
    assert_eq!(engine.stats().queued(), 0);
    engine.release(t0, key);
  }
}

// =========================================================================
// RFC 9113 §§6.5.2, 10.5.1: Bounded SETTINGS_MAX_HEADER_LIST_SIZE & 431 with HPACK intact
// =========================================================================

#[test]
fn server_advertises_bounded_header_list_size_and_answers_431_keeping_hpack_intact() {
  let t0 = Instant::now();

  // 1. Default server options also advertise a bounded SETTINGS_MAX_HEADER_LIST_SIZE on the wire.
  {
    let mut default_srv =
      Engine::<Server, Bytes>::new(&Options::server(), t0).expect("default srv");
    let mut exp = 0u64;
    let init_wire = take_and_write(&mut default_srv, t0, &mut exp);
    let init_frames = decode_wire_frames(&init_wire);
    let settings_payload = init_frames
      .iter()
      .find(|(h, _)| h.frame_type() == FrameType::Settings && !h.flags().contains(Flags::ACK))
      .map(|(_, p)| p.as_slice())
      .expect("initial server SETTINGS frame");
    let default_max_list = settings_payload
      .as_chunks::<6>()
      .0
      .iter()
      .find_map(|c| {
        let id = u16::from_be_bytes([c[0], c[1]]);
        let val = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
        (id == SETTING_MAX_HEADER_LIST_SIZE).then_some(val)
      })
      .expect("default server must advertise SETTINGS_MAX_HEADER_LIST_SIZE");
    assert!(default_max_list > 0 && default_max_list < u32::MAX);
  }

  // 2. Explicit bounded limit: max_head_bytes(512) + max_fields(16) * 32 = 1024.
  let opts = Options::server().with_limits(
    Limits::server()
      .with_max_head_bytes(512)
      .with_max_fields(16),
  );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut exposed = 0u64;

  // Verify initial server SETTINGS advertises exact SETTINGS_MAX_HEADER_LIST_SIZE = 1024.
  let srv_init = take_and_write(&mut engine, t0, &mut exposed);
  let srv_init_frames = decode_wire_frames(&srv_init);
  let advertised_max_list = srv_init_frames
    .iter()
    .find(|(h, _)| h.frame_type() == FrameType::Settings && !h.flags().contains(Flags::ACK))
    .and_then(|(_, p)| {
      p.as_chunks::<6>().0.iter().find_map(|c| {
        let id = u16::from_be_bytes([c[0], c[1]]);
        let val = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
        (id == SETTING_MAX_HEADER_LIST_SIZE).then_some(val)
      })
    })
    .expect("server must advertise SETTINGS_MAX_HEADER_LIST_SIZE");
  assert_eq!(advertised_max_list, 1_024);

  // Complete raw client handshake.
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings_empty(false));
  hs.extend_from_slice(&raw_settings_empty(true));
  engine.receive(t0, &hs, |_| {}).expect("hs");
  let _ = take_and_write(&mut engine, t0, &mut exposed);
  assert_eq!(engine.stage(), Stage::Open);

  // Stream 1: 9 header fields (well under max_fields=16) whose HPACK list size exceeds
  // SETTINGS_MAX_HEADER_LIST_SIZE (1,024), ending with an incrementally indexed header that
  // enters HPACK dynamic table index 62.
  let mut oversized = vec![0x82, 0x87, 0x84, 0x01, 9];
  oversized.extend_from_slice(b"a.example");
  let pad_val = [b'p'; 280];
  for idx in 0..4u8 {
    let name = format!("x-pad-{idx}");
    hpack_literal_new(&mut oversized, name.as_bytes(), &pad_val);
  }
  hpack_literal_incremental_new(&mut oversized, b"x-hpack-sync", b"alive-after-431");

  let s1_wire = raw_headers_frame(sid(1), &oversized, true, true);
  let mut app_saw_s1 = false;
  engine
    .receive(t0, &s1_wire, |_| app_saw_s1 = true)
    .expect("recv oversized s1");
  assert!(
    !app_saw_s1,
    "oversized header block must be answered internally with 431"
  );

  engine.fill(t0);
  let resp1_wire = take_and_write(&mut engine, t0, &mut exposed);
  let resp1_frames = decode_wire_frames(&resp1_wire);
  let (h1, block1) = resp1_frames
    .iter()
    .find(|(h, _)| h.stream_id() == sid(1) && h.frame_type() == FrameType::Headers)
    .expect("431 HEADERS frame on stream 1");
  assert!(h1.flags().contains(Flags::END_STREAM));
  assert!(h1.flags().contains(Flags::END_HEADERS));

  let mut decoder = Decoder::new(4_096);
  let mut decoded_431 = Vec::new();
  decoder
    .decode(block1, |f| {
      decoded_431.push((f.name().to_vec(), f.value().to_vec()));
    })
    .expect("decode 431");
  assert!(
    decoded_431
      .iter()
      .any(|(k, v)| k.as_slice() == b":status" && v.as_slice() == b"431"),
    "expected decoded :status 431, got {decoded_431:?}"
  );
  assert!(
    decoded_431
      .iter()
      .any(|(k, v)| k.as_slice() == b"content-length" && v.as_slice() == b"0")
  );
  assert_eq!(engine.stage(), Stage::Open);

  // Stream 3: reference dynamic table index 62 (`0x80 | 62 = 0xbe`) added inside stream 1's
  // rejected block to prove HPACK state stayed synchronized across the 431 response.
  let mut s3_block = minimal_get_block();
  s3_block.push(0x80 | 62);
  let s3_wire = raw_headers_frame(sid(3), &s3_block, true, true);
  let mut s3_req = None;
  engine
    .receive(t0, &s3_wire, |item| {
      if let Inbound::Request(mut r) = item {
        s3_req = Some((r.key(), r.take_head().expect("s3 head")));
      }
    })
    .expect("recv s3 referencing dynamic entry");
  let (s3_key, s3_head) = s3_req.expect("s3 request must succeed");
  assert_eq!(
    s3_head.fields().get("x-hpack-sync"),
    Some(b"alive-after-431".as_slice()),
    "HPACK dynamic table must remain synchronized after 431"
  );

  // Complete stream 3 with 200 OK and decode it with the same client-side decoder.
  let _ = engine
    .respond(
      t0,
      s3_key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    )
    .expect("respond s3");
  let _ = engine
    .send(t0, s3_key, Bytes::from(b"ok".to_vec()))
    .expect("send s3");
  engine.finish(t0, s3_key, None).expect("finish s3");
  engine.fill(t0);
  let resp3_wire = take_and_write(&mut engine, t0, &mut exposed);
  let resp3_frames = decode_wire_frames(&resp3_wire);
  let (_, block3) = resp3_frames
    .iter()
    .find(|(h, _)| h.stream_id() == sid(3) && h.frame_type() == FrameType::Headers)
    .expect("200 HEADERS on stream 3");
  let mut decoded_200 = Vec::new();
  decoder
    .decode(block3, |f| {
      decoded_200.push((f.name().to_vec(), f.value().to_vec()));
    })
    .expect("decode 200");
  assert!(
    decoded_200
      .iter()
      .any(|(k, v)| k.as_slice() == b":status" && v.as_slice() == b"200")
  );
  engine.release(t0, s3_key);
}

// =========================================================================
// RFC 9113 §10.5: Client bounds 1xx interims per stream and sends RST_STREAM
// =========================================================================

#[test]
fn client_bounds_1xx_interims_per_stream_and_transmits_rst_stream_on_flood() {
  let t0 = Instant::now();
  let cap: u32 = 4;
  let opts = Options::client().with_limits(Limits::client().with_max_interim(cap));
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k_ok = engine
    .request(
      t0,
      get_head("https://interim.example/at-cap"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_ok");
  let k_flood = engine
    .request(
      t0,
      get_head("https://interim.example/over-cap"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_flood");
  let k_sibling = engine
    .request(
      t0,
      get_head("https://interim.example/sibling"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_sibling");
  let _ = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Stream 1 receives exactly `cap` 103 interims + 200 OK -> succeeds.
  for _ in 0..cap {
    peer.send_interim(sid(1), "103", &[("link", "</a.css>; rel=preload")]);
  }
  peer.send_response(sid(1), "200", &[], b"at-cap-ok", None);

  // Stream 3 receives `cap + 1` 103 interims -> exceeds cap, must fail and emit RST_STREAM.
  for _ in 0..=cap {
    peer.send_interim(sid(3), "103", &[("link", "</flood.css>; rel=preload")]);
  }

  let wire = peer.take_tx();
  let mut ok_interims = 0u32;
  let mut ok_body = Vec::new();
  let mut flood_interims = 0u32;
  let mut flood_fault = None;
  engine
    .receive(t0, &wire, |item| match item {
      Inbound::Interim(r) if r.key() == k_ok => ok_interims += 1,
      Inbound::Data(d) if d.key() == k_ok => ok_body.extend_from_slice(d.payload()),
      Inbound::Interim(r) if r.key() == k_flood => flood_interims += 1,
      Inbound::Failed(f) if f.key() == k_flood => flood_fault = Some(f.fault()),
      _ => {}
    })
    .expect("recv interims");

  assert_eq!(ok_interims, cap);
  assert_eq!(ok_body, b"at-cap-ok");
  assert_eq!(flood_interims, cap);
  let fault = flood_fault.expect("flooded stream must fail");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_eq!(fault.code(), None);

  // Verify wire RST_STREAM(stream 3, CANCEL) is actually transmitted to the peer.
  let out_wire = flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let saw_wire_rst_s3 = decode_wire_frames(&out_wire)
    .iter()
    .any(|(h, _)| h.frame_type() == FrameType::RstStream && h.stream_id() == sid(3));
  assert!(
    saw_wire_rst_s3,
    "client must transmit wire RST_STREAM for stream 3 on 1xx flood"
  );
  assert_eq!(
    peer.streams[&sid(3)].reset_code,
    Some(H2Error::Cancel),
    "peer must receive RST_STREAM(CANCEL) on flooded stream 3"
  );
  assert_eq!(peer.streams[&sid(1)].reset_code, None);

  // Sibling stream 5 completes normally on the still-open connection.
  assert_eq!(engine.stage(), Stage::Open);
  peer.send_response(sid(5), "200", &[], b"sibling-ok", None);
  let sib_wire = peer.take_tx();
  let mut sib_body = Vec::new();
  engine
    .receive(t0, &sib_wire, |item| {
      if let Inbound::Data(d) = item
        && d.key() == k_sibling
      {
        sib_body.extend_from_slice(d.payload());
      }
    })
    .expect("recv sibling");
  assert_eq!(sib_body, b"sibling-ok");

  engine.release(t0, k_ok);
  engine.release(t0, k_flood);
  engine.release(t0, k_sibling);
}

// =========================================================================
// Async driver tests (`feature = "tokio"`)
// =========================================================================

#[cfg(feature = "tokio")]
mod driver_tests {
  use super::raw_goaway;
  use fulmar_h2::{ClientConnection, Options, Reason, ServerConnection};
  use fulmar_net::NetStream;
  use fulmar_proto::{
    Body, BodyLength, Bytes, Closed, ConnectInfo, ErrorKind, Request, Response, RetryClass,
    StatusCode,
  };
  use h2_proto::{H2Error, StreamId};
  use http_sim::{
    Plan,
    h2::{H2Client, H2Server, PeerEvent, ScriptControl},
    link,
  };
  use std::{
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;

  fn step_h2_client(client: &mut H2Client) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(client.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  async fn yield_rounds(n: usize) {
    for _ in 0..n {
      tokio::task::yield_now().await;
    }
  }

  // RFC 9110 §10.1.1; RFC 9113 §8.1: Server reading body after final response head emits no late 100
  #[tokio::test(start_paused = true)]
  async fn server_reading_body_after_final_response_head_emits_no_late_100_continue() {
    let (c_end, s_end) = link(8201, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    for _ in 0..4 {
      step_h2_client(&mut client);
      let _ = server.poll_next_request(&mut cx);
    }

    let req_sid = client
      .send_request_head(
        "POST",
        "https",
        "expect.example",
        "/respond-before-read",
        &[("expect", "100-continue"), ("content-length", "12")],
        false,
      )
      .unwrap();
    step_h2_client(&mut client);

    let ex = loop {
      match server.poll_next_request(&mut cx) {
        Poll::Ready(Ok(Some(ex))) => break ex,
        Poll::Pending => step_h2_client(&mut client),
        other => panic!("expected request, got {other:?}"),
      }
    };
    let (req, responder) = ex.into_parts();

    // Start sending final 200 OK headers BEFORE reading the request body.
    let mut start_fut = pin!(responder.start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    ));
    let mut writer = loop {
      let _ = server.poll_next_request(&mut cx);
      step_h2_client(&mut client);
      if let Poll::Ready(res) = start_fut.as_mut().poll(&mut cx) {
        break res.expect("start final 200");
      }
    };

    // Drive wire so client sees final 200 OK headers and zero interims.
    for _ in 0..4 {
      let _ = server.poll_next_request(&mut cx);
      step_h2_client(&mut client);
    }
    let st_mid = client.stream(req_sid).expect("stream after start");
    assert_eq!(st_mid.status(), Some("200"));
    assert!(
      st_mid.interims.is_empty(),
      "no 100 Continue before body read"
    );

    // Now begin reading the request body AFTER final response headers have been sent.
    let mut read_fut = pin!(req.into_body().collect(4_096));
    assert!(read_fut.as_mut().poll(&mut cx).is_pending());
    for _ in 0..4 {
      let _ = server.poll_next_request(&mut cx);
      step_h2_client(&mut client);
    }

    // Must STILL have emitted ZERO 100 Continue interims.
    let st_after_begin = client.stream(req_sid).expect("stream after begin");
    assert!(
      st_after_begin.interims.is_empty(),
      "reading request body after final response head must never emit a late 100 Continue"
    );

    // Client sends request body anyway; handler reads it and finishes its streamed response.
    client.push_data(req_sid, b"late-payload".to_vec(), true);
    let collected = loop {
      step_h2_client(&mut client);
      let _ = server.poll_next_request(&mut cx);
      if let Poll::Ready(res) = read_fut.as_mut().poll(&mut cx) {
        break res.expect("collect body");
      }
    };
    assert_eq!(collected, b"late-payload");

    {
      let mut send_fut = pin!(writer.send(Bytes::from(b"done".to_vec())));
      loop {
        let _ = server.poll_next_request(&mut cx);
        step_h2_client(&mut client);
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
          res.expect("writer send");
          break;
        }
      }
    }
    let mut fin_fut = pin!(writer.finish(None));
    loop {
      let _ = server.poll_next_request(&mut cx);
      step_h2_client(&mut client);
      if let Poll::Ready(res) = fin_fut.as_mut().poll(&mut cx) {
        res.expect("writer finish");
        break;
      }
    }
    for _ in 0..4 {
      let _ = server.poll_next_request(&mut cx);
      step_h2_client(&mut client);
    }

    let st_final = client.stream(req_sid).expect("final stream");
    assert!(st_final.interims.is_empty());
    assert_eq!(st_final.status(), Some("200"));
    assert_eq!(st_final.data, b"done");
    assert!(st_final.end_stream);
  }

  // RFC 9113 §6.4: ClientConnection body read reports ErrorKind::Reset with exact H2 error code
  #[tokio::test(start_paused = true)]
  async fn client_driver_rst_stream_mid_body_preserves_reset_error_code() {
    let (c_end, s_end) = link(8202, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let (send_rst_tx, send_rst_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
      let mut srv = H2Server::new(s_end);
      let mut target_sid = None;
      srv
        .run_script(|peer, ev| {
          if let PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } = ev
          {
            target_sid = Some(stream_id);
            peer
              .send_response_head(stream_id, 200, &[], false)
              .expect("head");
            peer.push_data(stream_id, b"first-part".to_vec(), false);
            ScriptControl::Stop
          } else {
            ScriptControl::Continue
          }
        })
        .await;

      // Flush the head + first chunk, wait until client has read it, then send RST_STREAM.
      tokio::select! {
        _ = send_rst_rx => {},
        _ = srv.run_script(|_, _| ScriptControl::Continue) => {},
      }
      if let Some(stream_id) = target_sid {
        let _ = srv.reset_stream(stream_id, H2Error::EnhanceYourCalm);
      }
      srv.run_script(|_, _| ScriptControl::Continue).await;
    });

    let resp = conn
      .send_request(Request::get("https://reset.example/stream").unwrap())
      .await
      .expect("response head");
    assert_eq!(resp.head().status(), StatusCode::OK);
    let mut body = resp.into_body();
    let first = body
      .data()
      .await
      .expect("first chunk")
      .expect("first chunk ok");
    assert_eq!(first.as_ref(), b"first-part");

    let _ = send_rst_tx.send(());
    let err = body
      .data()
      .await
      .expect("error item")
      .expect_err("mid-body reset must error");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(u64::from(Reason::EnhanceYourCalm.code())));

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // RFC 9113 §§5.1, 6.4: ClientConnection preserves complete END_STREAM response on post-response RST_STREAM
  #[tokio::test(start_paused = true)]
  async fn client_driver_non_no_error_rst_after_complete_response_keeps_body_and_closes_sender() {
    let (c_end, s_end) = link(8203, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let srv_task = tokio::spawn(async move {
      let mut srv = H2Server::new(s_end);
      srv
        .run_script(|peer, ev| {
          if let PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } = ev
          {
            peer
              .send_response(stream_id, 200, &[], b"intact-after-rst".to_vec(), None)
              .expect("send complete response");
            peer
              .reset_stream(stream_id, H2Error::InternalError)
              .expect("send INTERNAL_ERROR reset");
          }
          ScriptControl::Continue
        })
        .await;
    });

    let (mut tx, body) = Body::channel(16 * 1024);
    let req = Request::post("https://keep.example/rst")
      .unwrap()
      .with_body(body);
    let resp = conn
      .send_request(req)
      .await
      .expect("complete response must stay intact despite post-response RST_STREAM");
    assert_eq!(resp.head().status(), StatusCode::OK);
    let got = resp.into_body().collect(4_096).await.expect("body intact");
    assert_eq!(got, b"intact-after-rst");

    // Open send side must observe closure.
    let send_res = tokio::time::timeout(Duration::from_secs(2), async {
      tx.closed().await;
      tx.send(Bytes::from(b"late".to_vec())).await
    })
    .await
    .expect("sender must close promptly");
    assert_eq!(send_res, Err(Closed));

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // RFC 9113 §§5.1, 6.8: ClientConnection preserves complete END_STREAM response on GOAWAY(0, INTERNAL_ERROR)
  #[tokio::test(start_paused = true)]
  async fn client_driver_goaway_zero_after_complete_response_keeps_body_and_closes_sender() {
    let (c_end, s_end) = link(8204, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let srv_task = tokio::spawn(async move {
      let mut srv = H2Server::new(s_end);
      srv
        .run_script(|peer, ev| {
          if let PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } = ev
          {
            peer
              .send_response(stream_id, 200, &[], b"intact-after-goaway".to_vec(), None)
              .expect("send complete response");
            peer.send_raw(&raw_goaway(StreamId::ZERO, H2Error::InternalError));
          }
          ScriptControl::Continue
        })
        .await;
    });

    let (mut tx, body) = Body::channel(16 * 1024);
    let req = Request::post("https://keep.example/goaway")
      .unwrap()
      .with_body(body);
    let resp = conn
      .send_request(req)
      .await
      .expect("complete response must stay intact despite GOAWAY(0, INTERNAL_ERROR)");
    assert_eq!(resp.head().status(), StatusCode::OK);
    let got = resp.into_body().collect(4_096).await.expect("body intact");
    assert_eq!(got, b"intact-after-goaway");

    let send_res = tokio::time::timeout(Duration::from_secs(2), async {
      tx.closed().await;
      tx.send(Bytes::from(b"late".to_vec())).await
    })
    .await
    .expect("sender must close promptly");
    assert_eq!(send_res, Err(Closed));

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // RFC 8441 §3: ClientConnection::open_tunnel fails promptly if transport closes before SETTINGS
  #[tokio::test(start_paused = true)]
  async fn client_driver_open_tunnel_fails_promptly_when_transport_closes_before_settings() {
    let (c_end, s_end) = link(8205, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let ext_req = Request::get("https://tunnel.example/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap();
    let ext_task = tokio::spawn({
      let conn = conn.clone();
      async move { conn.open_tunnel(ext_req).await }
    });

    // Let client queue Extended CONNECT awaiting the server's initial SETTINGS (never sent).
    yield_rounds(6).await;
    assert!(
      !ext_task.is_finished(),
      "open_tunnel must wait for server SETTINGS"
    );

    // Close the server transport before sending SETTINGS.
    drop(s_end);

    let err = tokio::time::timeout(Duration::from_secs(1), ext_task)
      .await
      .expect("open_tunnel must not hang when transport closes before SETTINGS")
      .unwrap()
      .expect_err("open_tunnel must fail");
    assert!(
      matches!(err.error().kind(), ErrorKind::Closed | ErrorKind::Io),
      "expected Closed or Io when transport closes before SETTINGS, got {:?}",
      err.error().kind()
    );
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    let (_, returned) = err.into_parts();
    assert!(
      returned.is_some(),
      "unprocessed open_tunnel must return its original Request"
    );

    drop(conn);
    let _ = drv.await.unwrap();
  }
}

// =========================================================================
// TLS + ALPN HTTP/2 tests (`tokio` + `tls-aws-lc-rs` or `tls-ring`)
// =========================================================================

#[cfg(all(
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
mod tls_tests {
  use fulmar_h2::{ClientConnection, Options, ServerConnection};
  use fulmar_net::{ConnectInfo, NetStream, TlsClient, TlsServer};
  use fulmar_proto::{
    Body, Bytes, ErrorKind, Request, Response, RetryClass, StatusCode, TlsVersion, Version,
    pool::Shared as _,
  };
  use fulmar_tls::{
    RecordIoError, SystemClock,
    rustls::{
      self, ClientConfig, RootCertStore, ServerConfig,
      crypto::{CipherSuite, CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
      server::WebPkiClientVerifier,
    },
  };
  use futures_util::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
  use http_sim::{End, Plan, link};
  use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, PKCS_ED25519,
  };
  use std::{
    error::Error as _,
    io,
    pin::Pin,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;
  type WakerSlot = Arc<Mutex<Option<Waker>>>;

  struct Authority(CertifiedIssuer<'static, KeyPair>);

  impl Authority {
    fn new(name: &str) -> Self {
      let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
      params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
      params.distinguished_name.push(DnType::CommonName, name);
      let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
      Self(CertifiedIssuer::self_signed(params, key).unwrap())
    }

    fn issue(&self, dns_name: &str) -> (Arc<Identity<'static>>, PrivateKeyDer<'static>) {
      let mut params = CertificateParams::new([dns_name.to_owned()]).unwrap();
      params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
      let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
      let cert: CertificateDer<'static> = params.signed_by(&key, &self.0).unwrap().into();
      let identity = Identity::from_cert_chain(vec![cert]).unwrap();
      (Arc::new(identity), PrivateKeyDer::from(key))
    }

    fn roots(&self) -> RootCertStore {
      let mut roots = RootCertStore::empty();
      roots.add(self.0.der().clone()).unwrap();
      roots
    }
  }

  #[allow(clippy::vec_init_then_push)]
  fn active_providers() -> Vec<CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    providers
  }

  fn tls12_provider() -> CryptoProvider {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS12_PROVIDER
    }
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    {
      fulmar_tls::rustls_ring::DEFAULT_TLS12_PROVIDER
    }
  }

  fn tls13_provider() -> CryptoProvider {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER
    }
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    {
      fulmar_tls::rustls_ring::DEFAULT_TLS13_PROVIDER
    }
  }

  fn build_raw_client_hello(
    record_version: [u8; 2],
    client_version: [u8; 2],
    cipher_suites: &[u16],
    sni: &str,
    alpn: &[u8],
  ) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&client_version);
    body.extend_from_slice(&[0x24u8; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for &suite in cipher_suites {
      body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]

    let mut exts = Vec::new();
    // SNI (0x0000)
    let name = sni.as_bytes();
    let list_len = (name.len() + 3) as u16;
    let ext_len = list_len + 2;
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
    exts.extend_from_slice(name);

    // ALPN (0x0010)
    let alpn_list_len = (alpn.len() + 1) as u16;
    let alpn_ext_len = alpn_list_len + 2;
    exts.extend_from_slice(&[0x00, 0x10]);
    exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
    exts.extend_from_slice(&alpn_list_len.to_be_bytes());
    exts.push(alpn.len() as u8);
    exts.extend_from_slice(alpn);

    // Supported Groups (0x000a): x25519, secp256r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // EC Point Formats (0x000b): uncompressed
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // Signature Algorithms (0x000d): ed25519, ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    exts.extend_from_slice(&[
      0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x08, 0x07, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // HandshakeType::ClientHello
    let blen = body.len();
    handshake.push(((blen >> 16) & 0xff) as u8);
    handshake.push(((blen >> 8) & 0xff) as u8);
    handshake.push((blen & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16); // ContentType::Handshake
    record.extend_from_slice(&record_version);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
  }

  /// Wrapper over `End` that allows the client's initial `ClientHello` flight through
  /// and then pauses subsequent inbound reads until explicitly released, ensuring the
  /// client can open live HTTP/2 streams before the server inspects the second TLS flight.
  struct PauseReadEnd {
    inner: End,
    first_flight_done: bool,
    allow_second_flight: Arc<AtomicBool>,
    waker: WakerSlot,
  }

  impl PauseReadEnd {
    fn new(inner: End) -> (Self, Arc<AtomicBool>, WakerSlot) {
      let allow_second_flight = Arc::new(AtomicBool::new(false));
      let waker = Arc::new(Mutex::new(None));
      (
        Self {
          inner,
          first_flight_done: false,
          allow_second_flight: Arc::clone(&allow_second_flight),
          waker: Arc::clone(&waker),
        },
        allow_second_flight,
        waker,
      )
    }
  }

  impl AsyncRead for PauseReadEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.first_flight_done && !self.allow_second_flight.load(Ordering::SeqCst) {
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        return Poll::Pending;
      }
      let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
      if let Poll::Ready(Ok(n)) = &poll
        && *n > 0
      {
        self.first_flight_done = true;
      }
      poll
    }
  }

  impl AsyncWrite for PauseReadEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  // RFC 9113 §§8.1, 8.3.1, 9.2: HTTP/2 GET over TLS delivers status, decoded headers, and body
  #[tokio::test(start_paused = true)]
  async fn http2_get_over_tls_delivers_status_headers_and_body() {
    let ca = Authority::new("h2-tls-get-ca");
    let provider = Arc::new(active_providers().into_iter().next().expect("provider"));
    let (cert, key) = ca.issue("h2.example");

    let srv_cfg = ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(cert, key)
      .unwrap();
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::H2]).expect("tls server");

    let cli_cfg = ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_root_certificates(ca.roots())
      .with_no_client_auth()
      .unwrap();
    let tls_client = TlsClient::from_config(Arc::new(cli_cfg));

    let (c_end, s_end) = link(8301, Plan::new().with_buffer(256 * 1024));
    let c_plain = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let s_plain = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let (c_res, s_res) = tokio::join!(
      tls_client.connect(c_plain, "h2.example", &[Version::H2]),
      tls_server.accept(s_plain),
    );
    let c_stream = c_res.expect("client TLS handshake");
    let s_stream = s_res.expect("server TLS handshake");

    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);
    let mut server = ServerConnection::<TokioNet>::new(s_stream, &Options::server()).unwrap();

    let srv_task = tokio::spawn(async move {
      while let Some(ex) = server.next_request().await.unwrap() {
        let (req, responder) = ex.into_parts();
        assert_eq!(req.head().path_and_query(), "/tls-items?v=1");
        let resp = Response::new(StatusCode::OK)
          .with_field("content-type", "text/plain; charset=utf-8")
          .unwrap()
          .with_field("x-custom-alpha", "value-1")
          .unwrap()
          .with_field("x-repeated", "first")
          .unwrap()
          .with_field("x-repeated", "second")
          .unwrap()
          .with_field("cache-control", "no-store")
          .unwrap()
          .with_body(Body::full(Bytes::from(b"tls-h2-decoded-body".to_vec())));
        responder.respond(resp).await.unwrap();
      }
    });

    let resp = conn
      .send_request(Request::get("https://h2.example/tls-items?v=1").unwrap())
      .await
      .expect("HTTPS GET over H2");
    let info = resp.info().expect("response ConnectInfo");
    assert_eq!(info.version(), Some(Version::H2));
    assert!(info.tls().is_some(), "TLS metadata must be populated");

    assert_eq!(resp.head().status(), StatusCode::OK);
    let fields = resp.head().fields();
    assert_eq!(
      fields.get("content-type"),
      Some(b"text/plain; charset=utf-8".as_slice())
    );
    assert_eq!(fields.get("x-custom-alpha"), Some(b"value-1".as_slice()));
    let repeated: Vec<&[u8]> = fields.get_all("x-repeated").collect();
    assert_eq!(repeated, [b"first".as_slice(), b"second".as_slice()]);
    assert_eq!(fields.get("cache-control"), Some(b"no-store".as_slice()));
    let body = resp.into_body().collect(4_096).await.expect("collect body");
    assert_eq!(body, b"tls-h2-decoded-body");

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // RFC 9113 §9.2: Server rejects TLS 1.0 and TLS 1.1 connections
  #[tokio::test(start_paused = true)]
  async fn server_rejects_tls10_and_tls11_client_hello() {
    let ca = Authority::new("h2-tls-minver-ca");
    let provider = Arc::new(active_providers().into_iter().next().expect("provider"));
    let (cert, key) = ca.issue("h2.example");
    let srv_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(cert, key)
      .unwrap();
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::H2]).expect("tls server");

    for (label, ver) in [("TLS 1.0", [0x03, 0x01]), ("TLS 1.1", [0x03, 0x02])] {
      // Offer RFC 9113-compliant ECDHE-GCM cipher suites so rejection is solely for version < 1.2.
      let hello = build_raw_client_hello(ver, ver, &[0xc02b, 0xc02f], "h2.example", b"h2");
      let (mut c_end, s_end) = link(8302, Plan::new());
      let s_plain = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

      let (srv_res, wire_reply) = tokio::join!(tls_server.accept(s_plain), async {
        c_end.write_all(&hello).await.unwrap();
        c_end.flush().await.unwrap();
        let mut resp = Vec::new();
        let _ = c_end.read_to_end(&mut resp).await;
        resp
      });

      let err = srv_res.expect_err("server must reject TLS < 1.2");
      assert_eq!(err.kind(), ErrorKind::Tls, "{label}");
      let io_err = err
        .source()
        .and_then(|s| s.downcast_ref::<RecordIoError>())
        .expect("RecordIoError source");
      assert!(
        matches!(
          io_err,
          RecordIoError::Tls(rustls::Error::PeerIncompatible(_))
        ),
        "{label}: expected PeerIncompatible TLS error, got {io_err:?}"
      );
      assert!(
        wire_reply.len() >= 7 && wire_reply[0] == 0x15 && wire_reply[5] == 0x02,
        "{label}: server must emit a fatal TLS alert record, got {wire_reply:?}"
      );
      assert_eq!(
        wire_reply[6], 70,
        "{label}: fatal alert must be ProtocolVersion (70)"
      );
    }
  }

  // RFC 9113 §9.2.2, Appendix A: Reject blocklisted TLS 1.2 cipher suites; accept ECDHE+AEAD
  #[tokio::test(start_paused = true)]
  async fn server_rejects_appendix_a_blocklisted_tls12_ciphers_and_accepts_aead_ecdhe() {
    // 1. Every enabled crypto provider must exclude all RFC 9113 Appendix A blocklisted suites:
    //    only ECDHE + AEAD (GCM or ChaCha20-Poly1305) TLS 1.2 suites are permitted.
    for provider in active_providers() {
      assert!(!provider.tls12_cipher_suites.is_empty());
      for &suite in provider.tls12_cipher_suites.as_ref() {
        assert!(
          matches!(
            suite.common.suite,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
              | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
              | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
              | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
              | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
              | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
          ),
          "TLS 1.2 suite {:?} violates RFC 9113 §9.2.2 / Appendix A",
          suite.common.suite
        );
      }
    }

    let ca = Authority::new("h2-tls12-cipher-ca");
    let provider = Arc::new(tls12_provider());
    let (cert, key) = ca.issue("h2.example");
    let srv_cfg = ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(cert, key)
      .unwrap();
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::H2]).expect("tls12 server");

    // 2. TLS 1.2 ClientHello offering ONLY RFC 9113 Appendix A blocklisted suites:
    //    RSA CBC (0x002f, 0x0035), RSA static GCM (0x009c, 0x009d), ECDHE CBC (0xc013, 0xc014, 0xc027, 0xc028).
    let blocklisted = [
      0x002fu16, 0x0035, 0x009c, 0x009d, 0xc013, 0xc014, 0xc027, 0xc028,
    ];
    let bad_hello = build_raw_client_hello(
      [0x03, 0x03],
      [0x03, 0x03],
      &blocklisted,
      "h2.example",
      b"h2",
    );
    let (mut c_end, s_end) = link(8303, Plan::new());
    let s_plain = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

    let (srv_res, wire_reply) = tokio::join!(tls_server.accept(s_plain), async {
      c_end.write_all(&bad_hello).await.unwrap();
      c_end.flush().await.unwrap();
      let mut resp = Vec::new();
      let _ = c_end.read_to_end(&mut resp).await;
      resp
    });

    let err = srv_res.expect_err("server must reject blocklisted TLS 1.2 cipher suites");
    assert_eq!(err.kind(), ErrorKind::Tls);
    let io_err = err
      .source()
      .and_then(|s| s.downcast_ref::<RecordIoError>())
      .expect("RecordIoError source");
    assert!(
      matches!(
        io_err,
        RecordIoError::Tls(rustls::Error::PeerIncompatible(_))
      ),
      "expected PeerIncompatible on blocklisted ciphers, got {io_err:?}"
    );
    assert!(
      wire_reply.len() >= 7 && wire_reply[0] == 0x15 && wire_reply[5] == 0x02,
      "server must emit fatal TLS alert, got {wire_reply:?}"
    );
    assert_eq!(
      wire_reply[6], 40,
      "fatal alert must be HandshakeFailure (40)"
    );

    // 3. Control check: a compliant TLS 1.2 ECDHE+AEAD client connects and completes HTTP/2 GET.
    let cli_cfg = ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_root_certificates(ca.roots())
      .with_no_client_auth()
      .unwrap();
    let tls_client = TlsClient::from_config(Arc::new(cli_cfg));
    let (c_ok, s_ok) = link(8304, Plan::new().with_buffer(256 * 1024));
    let (c_res, s_res) = tokio::join!(
      tls_client.connect(
        NetStream::<TokioTcp>::boxed(c_ok, ConnectInfo::new(None)),
        "h2.example",
        &[Version::H2],
      ),
      tls_server.accept(NetStream::<TokioTcp>::boxed(s_ok, ConnectInfo::new(None))),
    );
    let c_stream = c_res.expect("compliant TLS 1.2 client");
    let s_stream = s_res.expect("compliant TLS 1.2 server");
    let tls_info = c_stream.info().tls().expect("TLS info");
    assert_eq!(tls_info.version(), TlsVersion::Tls12);
    assert!(
      !blocklisted.contains(&tls_info.suite()),
      "negotiated suite {:#06x} must not be on Appendix A blocklist",
      tls_info.suite()
    );

    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);
    let mut server = ServerConnection::<TokioNet>::new(s_stream, &Options::server()).unwrap();
    let srv_task = tokio::spawn(async move {
      if let Some(ex) = server.next_request().await.unwrap() {
        let (_, responder) = ex.into_parts();
        responder
          .respond(Response::new(StatusCode::OK).with_body(Body::full(Bytes::from(b"ok".to_vec()))))
          .await
          .unwrap();
      }
      while server.next_request().await.unwrap().is_some() {}
    });

    let resp = conn
      .send_request(Request::get("https://h2.example/tls12").unwrap())
      .await
      .expect("TLS 1.2 H2 GET");
    assert_eq!(resp.head().status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(1_024).await.unwrap(), b"ok");
    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // RFC 9113 §9.2: TLS 1.3 post-handshake mTLS rejection alert propagates to open HTTP/2 streams
  #[tokio::test(start_paused = true)]
  async fn tls13_post_handshake_mtls_rejection_propagates_to_open_h2_streams() {
    let servers_ca = Authority::new("h2-mtls-servers");
    let trusted_clients_ca = Authority::new("h2-mtls-trusted-clients");
    let untrusted_clients_ca = Authority::new("h2-mtls-strangers");

    let provider = Arc::new(tls13_provider());
    let verifier =
      WebPkiClientVerifier::builder(Arc::new(trusted_clients_ca.roots()), provider.as_ref())
        .build()
        .unwrap();
    let (srv_cert, srv_key) = servers_ca.issue("fulmar.example");
    let srv_cfg = ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
      .with_client_cert_verifier(Arc::new(verifier))
      .with_single_cert(srv_cert, srv_key)
      .unwrap();
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::H2]).expect("mTLS server");

    for (label, present_untrusted_cert) in [("untrusted-cert", true), ("missing-cert", false)] {
      let cli_builder =
        ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
          .with_root_certificates(servers_ca.roots());
      let cli_cfg = if present_untrusted_cert {
        let (bad_cert, bad_key) = untrusted_clients_ca.issue("stranger.example");
        cli_builder
          .with_client_auth_cert(bad_cert, bad_key)
          .unwrap()
      } else {
        cli_builder.with_no_client_auth().unwrap()
      };
      let tls_client = TlsClient::from_config(Arc::new(cli_cfg));

      let (c_end, s_end) = link(8305, Plan::new().with_buffer(256 * 1024));
      let (gated_s_end, allow_second_flight, srv_read_waker) = PauseReadEnd::new(s_end);
      let c_plain = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let s_plain = NetStream::<TokioTcp>::boxed(gated_s_end, ConnectInfo::new(None));

      let srv_accept = tokio::spawn({
        let tls_server = tls_server.clone();
        async move { tls_server.accept(s_plain).await }
      });

      // Under TLS 1.3 the client completes its handshake right after sending ClientFinished,
      // while the server is still gated before reading the client's second flight.
      let c_stream = tls_client
        .connect(c_plain, "fulmar.example", &[Version::H2])
        .await
        .expect("TLS 1.3 client handshake finishes before server validates client cert");

      assert_eq!(c_stream.info().version(), Some(Version::H2));
      assert_eq!(
        c_stream.info().tls().expect("tls info").version(),
        TlsVersion::Tls13
      );

      let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
      let drv = tokio::spawn(driver);

      let req1 = tokio::spawn({
        let conn = conn.clone();
        async move {
          conn
            .send_request(Request::get("https://fulmar.example/in-flight-1").unwrap())
            .await
        }
      });
      let req2 = tokio::spawn({
        let conn = conn.clone();
        async move {
          conn
            .send_request(Request::get("https://fulmar.example/in-flight-2").unwrap())
            .await
        }
      });

      for _ in 0..32 {
        if conn.stats().open() == 2 {
          break;
        }
        tokio::task::yield_now().await;
      }
      assert_eq!(
        conn.stats().open(),
        2,
        "{label}: both HTTP/2 streams must be open before the TLS alert arrives"
      );

      // Release server reads for the client's second flight: server verifies client cert,
      // rejects it, and sends a fatal TLS alert over the connection.
      allow_second_flight.store(true, Ordering::SeqCst);
      if let Some(w) = srv_read_waker.lock().unwrap().take() {
        w.wake();
      }

      let srv_err = tokio::time::timeout(Duration::from_secs(5), srv_accept)
        .await
        .expect("server accept resolves")
        .unwrap()
        .expect_err("mTLS server must reject bad/missing client cert");
      assert_eq!(srv_err.kind(), ErrorKind::Tls, "{label}");

      // Both open HTTP/2 streams must fail promptly and close.
      let err1 = tokio::time::timeout(Duration::from_secs(5), req1)
        .await
        .expect("stream 1 must fail promptly")
        .unwrap()
        .expect_err("stream 1 must fail on post-handshake TLS alert");
      let err2 = tokio::time::timeout(Duration::from_secs(5), req2)
        .await
        .expect("stream 2 must fail promptly")
        .unwrap()
        .expect_err("stream 2 must fail on post-handshake TLS alert");
      assert_eq!(err1.error().kind(), ErrorKind::Io, "{label}");
      assert_eq!(err2.error().kind(), ErrorKind::Io, "{label}");

      // Driver must surface the exact TLS AlertReceived error and close the connection.
      let drv_err = tokio::time::timeout(Duration::from_secs(5), drv)
        .await
        .expect("driver must terminate")
        .unwrap()
        .expect_err("driver must report post-handshake TLS rejection");
      assert_eq!(drv_err.kind(), ErrorKind::Tls, "{label}");
      let io_err = drv_err
        .source()
        .and_then(|s| s.downcast_ref::<RecordIoError>())
        .expect("RecordIoError source on driver");
      assert!(
        matches!(io_err, RecordIoError::Tls(rustls::Error::AlertReceived(_))),
        "{label}: expected AlertReceived on driver, got {io_err:?}"
      );
      assert!(!conn.is_open(), "{label}: connection must be closed");
      assert_eq!(
        conn.free_streams(),
        0,
        "{label}: closed connection must offer zero free streams"
      );
      assert_eq!(
        conn.queued(),
        0,
        "{label}: closed connection must have zero queued streams"
      );
      assert_eq!(
        conn.stats().failed(),
        2,
        "{label}: both open streams must be recorded as failed"
      );
      let late_err = conn
        .send_request(Request::get("https://fulmar.example/after-tls-alert").unwrap())
        .await
        .expect_err("subsequent request after TLS alert must fail");
      assert_eq!(late_err.error().kind(), ErrorKind::Closed, "{label}");
      assert_eq!(
        late_err.error().retry_class(),
        RetryClass::Unprocessed,
        "{label}"
      );
    }
  }
}
