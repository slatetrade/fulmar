#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use std::{vec, vec::Vec};

use super::*;
use crate::{
  backend::copy_from_slice,
  frame::{
    encode_continuation, encode_data, encode_headers, encode_ping, encode_priority_update,
    encode_push_promise, encode_rst_stream, encode_settings_params, encode_window_update,
  },
};

struct CapturedHeaders {
  stream_id: StreamId,
  fields: Vec<(Vec<u8>, Vec<u8>)>,
  meta: ValidatedMeta,
  end_stream: bool,
  is_trailers: bool,
}

#[derive(Default)]
struct Captured {
  headers: Vec<CapturedHeaders>,
  in_progress: Vec<(Vec<u8>, Vec<u8>)>,
  rejected: Vec<StreamErrorEvent>,
  data: Vec<(StreamId, Vec<u8>, bool)>,
  goaways: Vec<(StreamId, H2Error, Vec<u8>)>,
}

impl Captured {
  fn push_item(&mut self, item: InboundItem<'_>) {
    match item {
      InboundItem::HeaderField(hf) => {
        self
          .in_progress
          .push((hf.field().name().to_vec(), hf.field().value().to_vec()));
      }
      InboundItem::HeadersComplete(hc) => {
        let fields = core::mem::take(&mut self.in_progress);
        self.headers.push(CapturedHeaders {
          stream_id: hc.stream_id(),
          fields,
          meta: hc.meta(),
          end_stream: hc.end_stream(),
          is_trailers: hc.is_trailers(),
        });
      }
      InboundItem::HeadersRejected(ev) => {
        self.in_progress.clear();
        self.rejected.push(ev);
      }
      InboundItem::Data(d) => {
        self
          .data
          .push((d.stream_id(), d.payload().to_vec(), d.end_stream()));
      }
      InboundItem::GoAway(ga) => {
        self.goaways.push((
          ga.last_stream_id(),
          ga.error_code(),
          ga.debug_data().to_vec(),
        ));
      }
    }
  }
}

fn drain_tx<Ro: Role>(conn: &mut HeapConnection<Ro>, step: usize) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let mut flat = Vec::with_capacity(tx.len());
    for seg in tx.segments() {
      flat.extend_from_slice(seg);
    }
    let take = flat.len().min(step.max(1));
    out.extend_from_slice(&flat[..take]);
    conn.consume_transmit(take).expect("consume_transmit");
  }
  out
}

fn pump<RoA: Role, RoB: Role>(
  src: &mut HeapConnection<RoA>,
  dst: &mut HeapConnection<RoB>,
  tx_step: usize,
  rx_step: usize,
  cap: &mut Captured,
) -> Result<(), Error> {
  let bytes = drain_tx(src, tx_step);
  let mut off = 0usize;
  let chunk = rx_step.max(1);
  while off < bytes.len() {
    let end = off.saturating_add(chunk).min(bytes.len());
    dst.handle_bytes(&bytes[off..end], |item| cap.push_item(item))?;
    off = end;
  }
  Ok(())
}

fn handshake_pair(
  c_limits: Limits,
  s_limits: Limits,
  chunk: usize,
) -> (HeapConnection<Client>, HeapConnection<Server>) {
  let mut client = HeapConnection::<Client>::new(c_limits);
  let mut server = HeapConnection::<Server>::new(s_limits);
  client.start().expect("client start");
  server.start().expect("server start");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, chunk, chunk, &mut cap).expect("c->s init");
  pump(&mut server, &mut client, chunk, chunk, &mut cap).expect("s->c init");
  pump(&mut client, &mut server, chunk, chunk, &mut cap).expect("c->s ack");
  pump(&mut server, &mut client, chunk, chunk, &mut cap).expect("s->c ack");
  assert!(client.peer_settings_received());
  assert!(server.peer_settings_received());
  (client, server)
}

#[test]
fn loopback_handshake_one_byte_chunks_get_post_1xx_trailers_and_hpack_sync() {
  // 1-byte split TX and 1-byte split RX across preface, SETTINGS, HEADERS, DATA, trailers!
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_auto_window_update_threshold(1),
    Limits::for_server().with_auto_window_update_threshold(1),
    1,
  );

  // Stream 1: POST with Content-Length, body via vectored send_data_buf, request trailers,
  // 100 Continue interim, 200 OK response, response body + trailers.
  let s1 = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "api.example.com"),
        (":path", "/v1/items"),
        ("authorization", "Bearer secret-token"),
        ("x-custom-shared", "repeated-value"),
        ("content-length", "12"),
      ],
      false,
    )
    .expect("s1 req");
  assert_eq!(s1, StreamId::new(1).expect("1"));
  assert_eq!(
    client
      .send_data_buf(s1, copy_from_slice(b"hello world!"), .., false)
      .expect("s1 data"),
    12
  );
  client
    .send_trailers(s1, &[("x-req-sum", "sha256=abc")])
    .expect("s1 req trailers");

  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 1, 1, &mut s_cap).expect("c->s s1");
  assert_eq!(s_cap.headers.len(), 2);
  assert_eq!(s_cap.headers[0].stream_id, s1);
  assert!(!s_cap.headers[0].is_trailers);
  assert_eq!(s_cap.headers[0].meta.content_length(), Some(12));
  assert!(s_cap.headers[1].is_trailers);
  assert!(s_cap.headers[1].end_stream);
  assert_eq!(s_cap.data.len(), 1);
  assert_eq!(s_cap.data[0].1, b"hello world!");
  server.release_data(s1, 12).expect("release 12");

  // Server sends 100 Continue -> 200 OK -> DATA -> trailers.
  server
    .send_response(s1, &[(":status", "100")], false)
    .expect("100");
  server
    .send_response(
      s1,
      &[(":status", "200"), ("content-type", "text/plain")],
      false,
    )
    .expect("200");
  assert_eq!(
    server
      .send_data_buf(s1, copy_from_slice(b"resp-body"), .., false)
      .expect("resp data"),
    9
  );
  server
    .send_trailers(s1, &[("x-resp-end", "1")])
    .expect("resp trailers");

  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 3, 2, &mut c_cap).expect("s->c s1");
  assert_eq!(c_cap.headers.len(), 3);
  assert_eq!(c_cap.headers[0].meta.status_code(), Some(100));
  assert_eq!(c_cap.headers[1].meta.status_code(), Some(200));
  assert!(c_cap.headers[2].is_trailers);
  assert_eq!(c_cap.data[0].1, b"resp-body");
  client.release_data(s1, 9).expect("client release 9");
  assert_eq!(client.active_local_streams(), 0);
  assert_eq!(server.active_peer_streams(), 0);

  // Stream 3: second request reuses HPACK dynamic table entries from stream 1.
  let s3 = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "api.example.com"),
        (":path", "/v1/items"),
        ("x-custom-shared", "repeated-value"),
      ],
      true,
    )
    .expect("s3 req");
  assert_eq!(s3, StreamId::new(3).expect("3"));
  let mut s_cap2 = Captured::default();
  pump(&mut client, &mut server, 64, 64, &mut s_cap2).expect("c->s s3");
  assert_eq!(s_cap2.headers.len(), 1);
  assert!(
    s_cap2.headers[0]
      .fields
      .iter()
      .any(|(k, v)| k == b"x-custom-shared" && v == b"repeated-value")
  );
}

#[test]
fn extended_connect_negotiation_and_tunnel_data() {
  let ws_headers = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "ws.example.com"),
    (":path", "/chat"),
  ];

  // Before peer SETTINGS -> WouldBlock.
  let mut c_early = HeapConnection::<Client>::new(Limits::for_client());
  c_early.start().expect("start");
  assert_eq!(
    c_early.send_request(&ws_headers, false),
    Err(Error::WouldBlock)
  );

  // Default server (ENABLE_CONNECT_PROTOCOL=0, opt-in) -> ExtendedConnectUnsupported.
  let (mut c_no, _s_no) = handshake_pair(Limits::for_client(), Limits::for_server(), 64);
  assert!(!c_no.peer_supports_connect_protocol());
  assert_eq!(
    c_no.send_request(&ws_headers, false),
    Err(Error::ExtendedConnectUnsupported)
  );

  // Server opting into ENABLE_CONNECT_PROTOCOL=1 -> full bidirectional tunnel!
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_enable_connect_protocol(true),
    64,
  );
  assert!(client.peer_supports_connect_protocol());
  let sid = client
    .send_request(&ws_headers, false)
    .expect("ext connect");
  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 64, 64, &mut s_cap).expect("c->s");
  assert!(s_cap.headers[0].meta.is_extended_connect());

  server
    .send_response(sid, &[(":status", "200")], false)
    .expect("200 ws");
  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 64, 64, &mut c_cap).expect("s->c");
  assert_eq!(c_cap.headers[0].meta.status_code(), Some(200));

  client.send_data(sid, b"ws-frame-1", true).expect("c data");
  server.send_data(sid, b"ws-frame-2", true).expect("s data");
  pump(&mut client, &mut server, 64, 64, &mut s_cap).expect("c->s data");
  pump(&mut server, &mut client, 64, 64, &mut c_cap).expect("s->c data");
  assert_eq!(s_cap.data[0].1, b"ws-frame-1");
  assert_eq!(c_cap.data[0].1, b"ws-frame-2");
  assert_eq!(client.active_local_streams(), 0);
  assert_eq!(server.active_peer_streams(), 0);
}

#[test]
fn continuation_splitting_and_non_interleaving_of_control_frames() {
  // Build a header block > 16 KiB (using '~' which Huffman cannot compress
  // below 8 bits/byte) so `send_request` must split into HEADERS + CONTINUATION.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_header_list_size(128 * 1024),
    Limits::for_server()
      .with_max_header_list_size(128 * 1024)
      .with_max_header_block_bytes(128 * 1024)
      .expect("block cap"),
    4096,
  );
  let big_val = std::string::String::from_utf8(vec![b'~'; 20_000]).expect("ascii");
  let req = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "cont.example"),
    (":path", "/"),
    ("x-big", big_val.as_str()),
  ];
  let sid = client.send_request(&req, true).expect("big req");

  // Consume ONLY 5 bytes of the in-flight HEADERS+CONTINUATION block, then queue a PING!
  let mut wire = Vec::new();
  {
    let first_tx = client.poll_transmit().expect("tx");
    assert!(first_tx.len() > 16_384);
    wire.extend_from_slice(&first_tx.bytes()[..5]);
  }
  client.consume_transmit(5).expect("partial consume 5");
  // Queue a high-priority PING while HEADERS+CONTINUATION is partially written.
  client.send_ping(*b"NOINTERL").expect("send_ping");

  // Drain rest: PING MUST come AFTER the entire HEADERS+CONTINUATION block,
  // otherwise server's ContinuationAssembler would reject with PROTOCOL_ERROR!
  wire.extend_from_slice(&drain_tx(&mut client, 1024));
  let mut s_cap = Captured::default();
  server
    .handle_bytes(&wire, |item| s_cap.push_item(item))
    .expect("server accepts non-interleaved HEADERS+CONTINUATION then PING");
  assert_eq!(s_cap.headers.len(), 1);
  assert_eq!(s_cap.headers[0].stream_id, sid);
  assert!(
    s_cap.headers[0]
      .fields
      .iter()
      .any(|(k, v)| k == b"x-big" && v.len() == 20_000)
  );
}

#[test]
fn flow_control_negative_window_settings_reduction_and_recovery() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_auto_window_update_threshold(1),
    1024,
  );
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "fc.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  let payload = vec![b'x'; 1000];
  assert_eq!(client.send_data(sid, &payload, false).expect("1000"), 1000);
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");

  // Server shrinks SETTINGS_INITIAL_WINDOW_SIZE from 65535 -> 500, driving
  // client's stream send window negative (-500).
  let reduced = SettingsUpdate::new()
    .with_initial_window_size(500)
    .expect("500");
  server.update_settings(reduced).expect("update_settings");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c settings");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s ack");

  assert_eq!(client.stream(sid).expect("stream").send_window(), -500);
  assert_eq!(
    client.send_data(sid, b"blocked", false),
    Err(Error::FlowControlBlocked)
  );

  // Server releases the 1000 bytes -> queues stream WINDOW_UPDATE(1000) ->
  // client send window recovers to +500!
  server.release_data(sid, 1000).expect("release 1000");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c wu");
  assert_eq!(client.stream(sid).expect("stream").send_window(), 500);
  assert_eq!(client.send_data(sid, b"ok!", true).expect("send 3"), 3);
}

#[test]
fn two_phase_graceful_goaway_and_post_goaway_hpack_sync() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let s1 = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "go.example"),
        (":path", "/1"),
      ],
      false,
    )
    .expect("s1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s s1");

  // Phase 1: GOAWAY(MAX_STREAM_ID) + PING.
  server
    .begin_graceful_shutdown(*b"GRACEFUL")
    .expect("phase 1");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c phase 1");
  assert_eq!(
    client.peer_goaway_last_stream_id(),
    Some(StreamId::from_wire(MAX_STREAM_ID))
  );

  // Client responds with PING ACK -> server automatically sends Phase 2 GOAWAY(last_peer_id=1).
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s ping ack");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c phase 2");
  assert_eq!(client.peer_goaway_last_stream_id(), Some(s1));

  // Simulate a racing stream 3 HEADERS arriving at server after Phase 2 GOAWAY:
  // server decodes HPACK without error and silently discards stream 3.
  let mut enc = HpackEncoder::new(4096);
  let mut block = Vec::new();
  enc
    .encode_field_vec(b":method", b"GET", IndexingPolicy::Index, &mut block)
    .expect("enc");
  enc
    .encode_field_vec(b":scheme", b"https", IndexingPolicy::Index, &mut block)
    .expect("enc");
  enc
    .encode_field_vec(b":path", b"/late", IndexingPolicy::Index, &mut block)
    .expect("enc");
  enc
    .encode_field_vec(b"x-late", b"1", IndexingPolicy::Index, &mut block)
    .expect("enc");
  let mut frame = vec![0u8; FRAME_HEADER_LEN + block.len()];
  let n = encode_headers(
    StreamId::new(3).expect("3"),
    &block,
    true,
    true,
    None,
    &mut frame,
  )
  .expect("encode_headers");
  let mut late_cap = Captured::default();
  server
    .handle_bytes(&frame[..n], |item| late_cap.push_item(item))
    .expect("post-goaway stream discarded cleanly");
  assert!(late_cap.headers.is_empty());
  assert!(server.stream(StreamId::new(3).expect("3")).is_none());
  assert!(!server.is_closed());
}

#[test]
fn priority_update_and_preface_and_settings_protocol_errors() {
  // 1. Server rejects corrupt client preface with PROTOCOL_ERROR.
  let mut bad_srv = HeapConnection::<Server>::new(Limits::for_server());
  bad_srv.start().expect("start");
  assert_eq!(
    bad_srv.handle_bytes(b"GET / HTTP/1.1\r\n\r\n", |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
  assert!(bad_srv.is_closed());

  // 2. Client rejects server PRIORITY_UPDATE (client-only frame 0x10).
  let (mut client, _server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut pu_frame = [0u8; FRAME_HEADER_LEN + 7];
  let n = encode_priority_update(StreamId::new(1).expect("1"), b"u=0", &mut pu_frame).expect("pu");
  assert_eq!(
    client.handle_bytes(&pu_frame[..n], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  // 3. Client rejects server SETTINGS_ENABLE_PUSH=1 (RFC 9113 §6.5.2).
  let (mut c2, _s2) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut bad_set = [0u8; FRAME_HEADER_LEN + 6];
  let n =
    encode_settings_params(&[Setting::new(SETTING_ENABLE_PUSH, 1)], &mut bad_set).expect("bad set");
  assert_eq!(
    c2.handle_bytes(&bad_set[..n], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn defensive_budgets_peer_stream_errors_pending_control_and_continuation_floods() {
  // 1. Peer-provoked stream errors over max_peer_stream_errors -> ENHANCE_YOUR_CALM.
  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_peer_stream_errors(3),
    1024,
  );
  for i in 0..4u32 {
    let sid = 1 + i * 2;
    srv
      .handle_bytes(&raw_get(sid, true), |_| {})
      .expect("open request");
    let [a, b, c, d] = sid.to_be_bytes();
    let res = srv.handle_bytes(&[0, 0, 4, 8, 0, a, b, c, d, 0, 0, 0, 0], |_| {});
    let _ = drain_tx(&mut srv, usize::MAX);
    while srv.poll_event().is_some() {}
    if i < 3 {
      res.expect("within error budget");
    } else {
      assert_eq!(res, Err(Error::Protocol(H2Error::EnhanceYourCalm)));
    }
  }

  // 2. Unsent PING replies over max_pending_control_frames -> ENHANCE_YOUR_CALM.
  let (_c, mut srv_ping) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_pending_control_frames(2),
    1024,
  );
  let mut ping_buf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"12345678", false, &mut ping_buf).expect("ping");
  srv_ping.handle_bytes(&ping_buf[..pn], |_| {}).expect("1");
  srv_ping.handle_bytes(&ping_buf[..pn], |_| {}).expect("2");
  assert_eq!(
    srv_ping.handle_bytes(&ping_buf[..pn], |_| {}),
    Err(Error::Protocol(H2Error::EnhanceYourCalm))
  );

  // 3. Empty DATA frames without END_STREAM stay open and are not handed to the driver.
  let (mut c_emp, mut s_emp) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = c_emp
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "empty.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  let mut cap = Captured::default();
  pump(&mut c_emp, &mut s_emp, 1024, 1024, &mut cap).expect("open");
  let mut empty_data = [0u8; FRAME_HEADER_LEN];
  let dn = encode_data(sid, &[], false, &mut empty_data).expect("empty data");
  let mut data_cap = Captured::default();
  for _ in 0..100 {
    s_emp
      .handle_bytes(&empty_data[..dn], |item| data_cap.push_item(item))
      .expect("empty data harmless");
  }
  assert!(data_cap.data.is_empty());
  assert!(!s_emp.is_closed());

  // 4. CONTINUATION flood -> ENHANCE_YOUR_CALM.
  let (_c, mut s_cont) = handshake_pair(
    Limits::for_client(),
    Limits::for_server()
      .with_max_header_list_size(16_384)
      .with_max_continuation_frames(1)
      .expect("cont cap"),
    1024,
  );
  let sid1 = StreamId::new(1).expect("1");
  let mut hbuf = [0u8; FRAME_HEADER_LEN + 1];
  let hn = encode_headers(sid1, &[0x82], false, false, None, &mut hbuf).expect("hdr");
  s_cont.handle_bytes(&hbuf[..hn], |_| {}).expect("open cont");
  let mut cbuf = [0u8; FRAME_HEADER_LEN];
  let cn = encode_continuation(sid1, &[], false, &mut cbuf).expect("cont");
  s_cont.handle_bytes(&cbuf[..cn], |_| {}).expect("cont 1");
  assert_eq!(
    s_cont.handle_bytes(&cbuf[..cn], |_| {}),
    Err(Error::Protocol(H2Error::EnhanceYourCalm))
  );
}

#[test]
fn stream_scoped_semantic_error_resets_stream_without_breaking_hpack_or_connection() {
  let (client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);

  // Craft a raw request on stream 1 with an illegal uppercase header name ("X-Bad")
  // using incremental HPACK indexing so the dynamic table updates!
  let mut enc = HpackEncoder::new(4096);
  let mut blk1 = Vec::new();
  enc
    .encode_field_vec(b":method", b"GET", IndexingPolicy::Index, &mut blk1)
    .expect("m");
  enc
    .encode_field_vec(b":scheme", b"https", IndexingPolicy::Index, &mut blk1)
    .expect("s");
  enc
    .encode_field_vec(b":path", b"/bad", IndexingPolicy::Index, &mut blk1)
    .expect("p");
  enc
    .encode_field_vec(b"x-reused", b"same-value", IndexingPolicy::Index, &mut blk1)
    .expect("reused");
  enc
    .encode_field_vec(b"X-Bad", b"oops", IndexingPolicy::Index, &mut blk1)
    .expect("bad");
  let mut f1 = vec![0u8; FRAME_HEADER_LEN + blk1.len()];
  let n1 = encode_headers(
    StreamId::new(1).expect("1"),
    &blk1,
    true,
    true,
    None,
    &mut f1,
  )
  .expect("f1");

  let mut cap = Captured::default();
  server
    .handle_bytes(&f1[..n1], |item| cap.push_item(item))
    .expect("stream error keeps connection live");
  assert!(!server.is_closed());
  assert_eq!(cap.rejected.len(), 1);
  assert_eq!(cap.rejected[0].stream_id(), StreamId::new(1).expect("1"));
  assert_eq!(cap.rejected[0].error_code(), H2Error::ProtocolError);

  // Now send a valid stream 3 referencing `x-reused: same-value` by HPACK dynamic
  // index inserted during the rejected stream 1!
  let mut blk3 = Vec::new();
  enc
    .encode_field_vec(b":method", b"GET", IndexingPolicy::Index, &mut blk3)
    .expect("m");
  enc
    .encode_field_vec(b":scheme", b"https", IndexingPolicy::Index, &mut blk3)
    .expect("s");
  enc
    .encode_field_vec(b":path", b"/good", IndexingPolicy::Index, &mut blk3)
    .expect("p");
  enc
    .encode_field_vec(b"x-reused", b"same-value", IndexingPolicy::Index, &mut blk3)
    .expect("reused dynamic index");
  enc
    .encode_field_vec(
      b"x-good",
      b"still-in-sync",
      IndexingPolicy::Index,
      &mut blk3,
    )
    .expect("g");
  let mut f3 = vec![0u8; FRAME_HEADER_LEN + blk3.len()];
  let n3 = encode_headers(
    StreamId::new(3).expect("3"),
    &blk3,
    true,
    true,
    None,
    &mut f3,
  )
  .expect("f3");

  server
    .handle_bytes(&f3[..n3], |item| cap.push_item(item))
    .expect("hpack stayed synchronized");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, StreamId::new(3).expect("3"));
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(k, v)| k == b"x-reused" && v == b"same-value")
  );
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(k, v)| k == b"x-good" && v == b"still-in-sync")
  );
  // Drain server's RST_STREAM for stream 1 cleanly.
  let _ = drain_tx(&mut server, 64);
  let _ = client.is_started();
}

#[test]
fn handle_bytes_before_start_rejected_and_reset_preserves_headers_and_refunds_unsent_data() {
  let mut unstarted = HeapConnection::<Server>::new(Limits::for_server());
  assert!(matches!(
    unstarted.handle_bytes(CLIENT_CONNECTION_PREFACE, |_| {}),
    Err(Error::InvalidState(_))
  ));

  // Client queues HEADERS + DATA, then resets stream 1 BEFORE draining TX:
  // HEADERS must stay ahead of RST_STREAM, unsent DATA is suppressed, and
  // connection send window credit is refunded!
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let initial_conn_win = client.conn_send_window_available();
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "fifo.example"),
        (":path", "/cancel"),
        ("x-indexed", "keep-hpack-sync"),
      ],
      false,
    )
    .expect("req");
  assert_eq!(
    client.send_data(sid, b"0123456789", false).expect("data"),
    10
  );
  assert_eq!(client.conn_send_window_available(), initial_conn_win - 10);

  client.reset_stream(sid, H2Error::Cancel).expect("rst");
  assert_eq!(client.conn_send_window_available(), initial_conn_win);

  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("server accepts HEADERS then RST");
  assert!(!server.is_closed());
  assert!(cap.data.is_empty());
  assert_eq!(cap.headers.len(), 1);
  // Reset stream retains its concurrency slot until poll_event hands out RstStream.
  assert_eq!(server.active_peer_streams(), 1);
  while server.poll_event().is_some() {}
  assert_eq!(server.active_peer_streams(), 0);
}

#[test]
fn fifo_prevents_settings_ack_overtaking_and_locks_polled_head_entry() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);

  // Queue a HEADERS frame, then poll_transmit (locking it), then enqueue a
  // PING before consume_transmit(1): consume MUST advance the HEADERS frame,
  // and PING MUST follow in FIFO order.
  let sid = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "lock.example"),
        (":path", "/1"),
      ],
      true,
    )
    .expect("s1");
  let first_byte = {
    let tx = client.poll_transmit().expect("headers tx");
    tx.bytes()[0]
  };
  client.send_ping(*b"AFTERHDR").expect("ping");
  // Re-poll must still offer the exact same locked HEADERS frame first.
  assert_eq!(
    client.poll_transmit().expect("still headers").bytes()[0],
    first_byte
  );
  let mut wire = vec![first_byte];
  client.consume_transmit(1).expect("consume 1");
  wire.extend_from_slice(&drain_tx(&mut client, 64));

  // Verify wire frame order: HEADERS (type 0x01) comes BEFORE PING (type 0x06).
  let hdr0 = decode_header(&wire[..FRAME_HEADER_LEN]).expect("hdr0");
  assert_eq!(hdr0.frame_type(), FrameType::Headers);
  let second_off = FRAME_HEADER_LEN + (hdr0.length() as usize);
  let hdr1 = decode_header(&wire[second_off..second_off + FRAME_HEADER_LEN]).expect("hdr1");
  assert_eq!(hdr1.frame_type(), FrameType::Ping);

  let mut cap = Captured::default();
  server
    .handle_bytes(&wire, |item| cap.push_item(item))
    .expect("server accepts ordered HEADERS + PING");
  assert_eq!(cap.headers[0].stream_id, sid);

  // SETTINGS ACK stays ordered after what is already queued: the server shrinks
  // HEADER_TABLE_SIZE to 0 while the client has a HEADERS queued that uses the
  // table.
  let s3 = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "lock.example"),
        (":path", "/pre-ack"),
        ("x-pre-ack", "uses-old-table"),
      ],
      true,
    )
    .expect("s3");
  let shrink = SettingsUpdate::new().with_header_table_size(0);
  server.update_settings(shrink).expect("shrink table");
  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 1024, 1024, &mut c_cap).expect("client receives shrink SETTINGS");
  // Client now has queued: [s3 HEADERS (old table), SETTINGS ACK].
  // Because TxEngine is strict FIFO, server receives s3 BEFORE SETTINGS ACK!
  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 64, 64, &mut s_cap).expect("server decodes s3 before ACK");
  assert!(!server.is_closed());
  assert_eq!(s_cap.headers.len(), 1);
  assert_eq!(s_cap.headers[0].stream_id, s3);
}

#[test]
fn idle_priority_update_concurrency_limit_and_evicted_local_reset_history() {
  // 1. RFC 9218 §7.1 combined limit: active_peer_streams + prioritized_idle <= max.
  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(2),
    1024,
  );
  let mut pu = [0u8; FRAME_HEADER_LEN + 7];
  let n1 = encode_priority_update(StreamId::new(1).expect("1"), b"u=1", &mut pu).expect("pu1");
  srv.handle_bytes(&pu[..n1], |_| {}).expect("idle 1 ok");
  // Re-prioritizing same idle stream 1 does not consume an extra slot.
  srv
    .handle_bytes(&pu[..n1], |_| {})
    .expect("idle 1 repeat ok");
  let n3 = encode_priority_update(StreamId::new(3).expect("3"), b"u=2", &mut pu).expect("pu3");
  srv.handle_bytes(&pu[..n3], |_| {}).expect("idle 3 ok");
  // Third distinct idle stream 5 exceeds max=2 -> PROTOCOL_ERROR.
  let n5 = encode_priority_update(StreamId::new(5).expect("5"), b"u=3", &mut pu).expect("pu5");
  assert_eq!(
    srv.handle_bytes(&pu[..n5], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  // 2. More than 64 local resets must still minimally process racing frames on
  // evicted stream 1 (RFC 9113 §5.1) without fatal STREAM_CLOSED.
  let (mut client, server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut first_sid = StreamId::ZERO;
  for i in 0..66u32 {
    let sid = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "evict.example"),
          (":path", "/"),
        ],
        true,
      )
      .expect("req");
    if i == 0 {
      first_sid = sid;
    }
    client.reset_stream(sid, H2Error::Cancel).expect("reset");
  }
  let _ = drain_tx(&mut client, 4096);
  // Racing response HEADERS + DATA on stream 1 from server arrives at client.
  let mut enc = HpackEncoder::new(4096);
  let mut blk = Vec::new();
  enc
    .encode_field_vec(b":status", b"200", IndexingPolicy::Index, &mut blk)
    .expect("s");
  enc
    .encode_field_vec(b"x-racing", b"sync-ok", IndexingPolicy::Index, &mut blk)
    .expect("r");
  let mut hframe = vec![0u8; FRAME_HEADER_LEN + blk.len()];
  let hn = encode_headers(first_sid, &blk, false, true, None, &mut hframe).expect("hdr");
  let mut dframe = [0u8; FRAME_HEADER_LEN + 5];
  let dn = encode_data(first_sid, b"hello", true, &mut dframe).expect("data");
  let mut cap = Captured::default();
  client
    .handle_bytes(&hframe[..hn], |item| cap.push_item(item))
    .expect("evicted local-reset HEADERS ignored cleanly");
  client
    .handle_bytes(&dframe[..dn], |item| cap.push_item(item))
    .expect("evicted local-reset DATA ignored cleanly");
  assert!(!client.is_closed());
  assert!(cap.headers.is_empty());
  assert!(cap.data.is_empty());
  let _ = server.is_started();
}

#[test]
fn partial_ping_ack_drain_decrements_pending_and_update_settings_clears_limits() {
  // 1. max_pending_control_frames = 2: receive 2 PINGs, drain ONLY 1 PING ACK,
  // then receive a 3rd PING -> must succeed because the first completed!
  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_pending_control_frames(2),
    1024,
  );
  let mut pbuf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"PING0001", false, &mut pbuf).expect("p1");
  srv.handle_bytes(&pbuf[..pn], |_| {}).expect("ping 1");
  srv.handle_bytes(&pbuf[..pn], |_| {}).expect("ping 2");
  // Drain exactly 1 PING ACK (17 bytes).
  let tx_len = srv.poll_transmit().expect("ack 1").len();
  assert_eq!(tx_len, FRAME_HEADER_LEN + 8);
  srv.consume_transmit(tx_len).expect("consume ack 1");
  // Now 3rd PING fits because pending dropped from 2 -> 1!
  srv.handle_bytes(&pbuf[..pn], |_| {}).expect("ping 3 ok");
  assert!(!srv.is_closed());

  // 2. update_settings clearing max_concurrent_streams emits u32::MAX on wire.
  let (mut c2, mut s2) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let cleared = SettingsUpdate::new()
    .with_max_concurrent_streams(None)
    .with_max_header_list_size(None);
  s2.update_settings(cleared).expect("update_settings");
  let mut cap = Captured::default();
  pump(&mut s2, &mut c2, 1024, 1024, &mut cap).expect("s->c");
  pump(&mut c2, &mut s2, 1024, 1024, &mut cap).expect("c->s ack");
  assert_eq!(c2.peer_settings().max_concurrent_streams(), Some(u32::MAX));
  assert_eq!(s2.local_settings().max_concurrent_streams(), Some(u32::MAX));
  assert_eq!(c2.peer_settings().max_header_list_size(), Some(u32::MAX));
  assert_eq!(s2.local_settings().max_header_list_size(), Some(u32::MAX));
}

#[test]
fn bare_backpressure_and_deferred_window_update_flush() {
  let c_limits = Limits::for_client()
    .with_header_table_size(0)
    .with_max_concurrent_streams(2)
    .with_max_header_list_size(256)
    .with_auto_window_update_threshold(1);
  let s_limits = Limits::for_server()
    .with_header_table_size(0)
    .with_max_concurrent_streams(2)
    .with_max_header_list_size(256)
    .with_auto_window_update_threshold(1);

  let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 256];
  let mut c_hpack_rx = [0u8; 4096];
  let mut c_tx = [0u8; 256];
  let mut c_tx_hpack = [0u8; 256];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [StreamSlot::EMPTY; 2];

  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 256];
  let mut s_hpack_rx = [0u8; 4096];
  // Tight bare TX buffer (128 bytes minimum) to trigger backpressure cleanly.
  let mut s_tx = [0u8; 128];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [StreamSlot::EMPTY; 2];

  let mut client = BareConnection::<Client>::with_buffers(
    c_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx, &mut c_cont, &mut c_hpack_rx),
      BareTxBuffers::new(&mut c_tx, &mut c_tx_hpack),
      BareHpackBuffers::decoder_only(&mut c_dec_b, &mut c_dec_m),
      &mut c_streams,
    ),
  )
  .expect("bare client");
  let mut server = BareConnection::<Server>::with_buffers(
    s_limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_b, &mut s_dec_m),
      &mut s_streams,
    ),
  )
  .expect("bare server");

  client.start().expect("c start");
  server.start().expect("s start");
  let mut wire = [0u8; 256];
  let pump_bare_once =
    |src: &mut BareConnection<'_, Client>, dst: &mut BareConnection<'_, Server>, w: &mut [u8]| {
      while let Some(tx) = src.poll_transmit() {
        let mut n = 0usize;
        for seg in tx.segments() {
          w[n..n + seg.len()].copy_from_slice(seg);
          n += seg.len();
        }
        src.consume_transmit(n).expect("c");
        let mut fed = 0usize;
        while fed < n {
          let got = dst.handle_bytes(&w[fed..n], |_| {}).expect("h");
          fed += got;
        }
      }
    };
  let pump_bare_srv =
    |src: &mut BareConnection<'_, Server>, dst: &mut BareConnection<'_, Client>, w: &mut [u8]| {
      while let Some(tx) = src.poll_transmit() {
        let mut n = 0usize;
        for seg in tx.segments() {
          w[n..n + seg.len()].copy_from_slice(seg);
          n += seg.len();
        }
        src.consume_transmit(n).expect("c");
        let mut fed = 0usize;
        while fed < n {
          let got = dst.handle_bytes(&w[fed..n], |_| {}).expect("h");
          fed += got;
        }
      }
    };
  pump_bare_once(&mut client, &mut server, &mut wire);
  pump_bare_srv(&mut server, &mut client, &mut wire);
  pump_bare_once(&mut client, &mut server, &mut wire);
  pump_bare_srv(&mut server, &mut client, &mut wire);
  while server.poll_event().is_some() {}

  // Fill server's 128-byte bare TX buffer with 7 PINGs (7 * 17 = 119 bytes),
  // leaving only 9 bytes (< MANDATORY_CTRL_RESERVE = 17).
  for i in 0..7u8 {
    server.send_ping([i; 8]).expect("fill ping");
  }
  // Feed a client PING into server: server MUST pause cleanly with WouldBlock
  // rather than dropping the PING ACK or failing the connection!
  let mut pbuf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"WAITBACK", false, &mut pbuf).expect("p");
  assert_eq!(
    server.handle_bytes(&pbuf[..pn], |_| {}),
    Err(Error::WouldBlock)
  );
  assert!(!server.is_closed());

  // Drain server TX, then retry: PING succeeds and queues PING ACK!
  pump_bare_srv(&mut server, &mut client, &mut wire);
  assert_eq!(server.handle_bytes(&pbuf[..pn], |_| {}), Ok(pn));
  assert!(!server.is_closed());
  assert!(server.poll_transmit().is_some());
  pump_bare_srv(&mut server, &mut client, &mut wire);

  // Verify deferred WINDOW_UPDATE retention when TX buffer is full during
  // release_data, followed by automatic flush on consume_transmit!
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bare-wu.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  assert_eq!(client.send_data(sid, b"12345678", false).expect("data"), 8);
  pump_bare_once(&mut client, &mut server, &mut wire);
  let avail_before = server.conn_recv_window_available();
  // Fill server TX buffer so release_data cannot immediately enqueue WINDOW_UPDATE.
  for i in 0..7u8 {
    server.send_ping([i; 8]).expect("fill ping 2");
  }
  server.release_data(sid, 8).expect("release 8 deferred");
  // Credit stays preserved in pending_update until space frees up.
  assert_eq!(server.conn_recv_window_available(), avail_before);
  // Draining server TX triggers try_flush_pending_window_updates automatically!
  pump_bare_srv(&mut server, &mut client, &mut wire);
  assert_eq!(server.conn_recv_window_available(), avail_before + 8);
}

#[test]
fn reset_after_committed_trailers_preserves_data_and_recv_rst_refunds_unsent_data() {
  // 1. HEADERS + DATA + terminal trailers + local reset must NOT drop DATA
  // preceding committed terminal trailers (otherwise peer receives truncated
  // completed message!).
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "trailers.example"),
        (":path", "/upload"),
      ],
      false,
    )
    .expect("req");
  assert_eq!(client.send_data(sid, b"full-body", false).expect("data"), 9);
  client
    .send_trailers(sid, &[("x-done", "yes")])
    .expect("trailers");
  client.reset_stream(sid, H2Error::Cancel).expect("reset");

  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("server receives complete msg");
  assert_eq!(cap.data.len(), 1);
  assert_eq!(cap.data[0].1, b"full-body");
  assert_eq!(cap.headers.len(), 2);

  // 2. Peer RST_STREAM arriving while unsent DATA (and even final END_STREAM
  // DATA whose stream already moved to closed_history) is queued must suppress
  // untouched DATA and reclaim connection send-window credit!
  let (mut c2, mut s2) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let s1 = c2
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "refund.example"),
        (":path", "/1"),
      ],
      false,
    )
    .expect("s1");
  let mut cap2 = Captured::default();
  pump(&mut c2, &mut s2, 1024, 1024, &mut cap2).expect("deliver s1 req");
  let win_before = c2.conn_send_window_available();
  assert_eq!(c2.send_data(s1, &[b'a'; 1000], false).expect("1000"), 1000);
  assert_eq!(c2.conn_send_window_available(), win_before - 1000);
  // Server resets stream 1 before client polls its DATA.
  s2.reset_stream(s1, H2Error::Cancel).expect("srv reset");
  pump(&mut s2, &mut c2, 1024, 1024, &mut cap2).expect("deliver rst");
  assert_eq!(c2.conn_send_window_available(), win_before);
  assert!(c2.poll_transmit().is_none());

  // 3. Same refund when client already queued final END_STREAM DATA (retired to EndStream).
  let s3 = c2
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "refund.example"),
        (":path", "/3"),
      ],
      false,
    )
    .expect("s3");
  pump(&mut c2, &mut s2, 1024, 1024, &mut cap2).expect("deliver s3 req");
  s2.send_response(s3, &[(":status", "200")], true)
    .expect("srv resp");
  pump(&mut s2, &mut c2, 1024, 1024, &mut cap2).expect("deliver srv resp");
  let win_before3 = c2.conn_send_window_available();
  assert_eq!(c2.send_data(s3, &[b'b'; 500], true).expect("500"), 500);
  assert_eq!(c2.conn_send_window_available(), win_before3 - 500);
  // Crossing peer RST_STREAM for s3 arrives while final DATA is still queued untouched.
  let mut rst = [0u8; FRAME_HEADER_LEN + 4];
  let rn = encode_rst_stream(s3, H2Error::NoError, &mut rst).expect("rst");
  c2.handle_bytes(&rst[..rn], |_| {})
    .expect("crossing rst tolerated");
  assert_eq!(c2.conn_send_window_available(), win_before3);
  assert!(c2.poll_transmit().is_none());
}

#[test]
fn window_update_liveness_small_window_and_explicit_flush() {
  // 16 KiB stream initial window with default 32 KiB auto threshold must NOT
  // strand released credit when the window is exhausted!
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server()
      .with_initial_window_size(16_384)
      .expect("16k"),
    1024,
  );
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "wu.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  let chunk = vec![b'z'; 16_384];
  assert_eq!(client.send_data(sid, &chunk, false).expect("16k"), 16_384);
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s 16k");
  assert_eq!(server.stream(sid).expect("s").recv_window_available(), 0);

  // Releasing 16 KiB (below default 32 KiB threshold!) must immediately emit a
  // stream WINDOW_UPDATE so client unblocks!
  server.release_data(sid, 16_384).expect("release 16k");
  assert_eq!(
    server.stream(sid).expect("s").recv_window_available(),
    16_384
  );
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c wu");
  assert_eq!(
    client.stream(sid).expect("s").send_window_available(),
    16_384
  );

  // Explicit flush_window_updates drains even tiny sub-threshold credit.
  assert_eq!(client.send_data(sid, b"tiny", false).expect("4"), 4);
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s 4");
  server.release_data(sid, 4).expect("release 4");
  assert_eq!(
    server.stream(sid).expect("s").recv_window_pending_update(),
    4
  );
  server.flush_window_updates().expect("explicit flush");
  assert_eq!(
    server.stream(sid).expect("s").recv_window_pending_update(),
    0
  );
  assert_eq!(server.conn_recv_window_pending_update(), 0);
}

#[test]
fn evicted_end_stream_history_tolerates_crossing_control_frames() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut cap = Captured::default();
  let mut first = StreamId::ZERO;
  for i in 0..66u32 {
    let sid = client
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "evict-es.example"),
          (":path", "/"),
        ],
        true,
      )
      .expect("req");
    if i == 0 {
      first = sid;
    }
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
    server
      .send_response(sid, &[(":status", "200")], true)
      .expect("resp");
  }
  // Stream 1's EndStream record was evicted after 66 responses. A crossing
  // positive WINDOW_UPDATE or RST_STREAM from client must stay non-fatal.
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let wn = encode_window_update(first, 1024, &mut wu).expect("wu");
  server
    .handle_bytes(&wu[..wn], |_| {})
    .expect("crossing positive WINDOW_UPDATE tolerated");
  let mut rst = [0u8; FRAME_HEADER_LEN + 4];
  let rn = encode_rst_stream(first, H2Error::Cancel, &mut rst).expect("rst");
  server
    .handle_bytes(&rst[..rn], |_| {})
    .expect("crossing RST_STREAM tolerated");
  assert!(!server.is_closed());
}

#[test]
fn client_priority_update_concurrency_and_settings_no_rfc7540_immutable() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(1),
    1024,
  );
  // Prioritize idle stream 3 first -> prioritizing another distinct idle stream
  // 5 exceeds peer limit 1!
  client
    .send_priority_update(
      StreamId::new(3).expect("3"),
      Priority::new(1, true).expect("p"),
    )
    .expect("prio 3");
  assert_eq!(
    client.send_priority_update(StreamId::new(5).expect("5"), Priority::default()),
    Err(Error::MaxConcurrentStreams)
  );
  // Opening a request skips idle 1 and opens the prioritized stream 3 cleanly
  // (RFC 9113 §5.1.1), preventing permanent deadlock under peer max = 1!
  let opened = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "prio.example"),
        (":path", "/3"),
      ],
      false,
    )
    .expect("skips to stream 3");
  assert_eq!(opened, StreamId::new(3).expect("3"));
  // While stream 3 is active, neither another request nor idle priority fits.
  assert_eq!(
    client.send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "prio.example"),
        (":path", "/5"),
      ],
      true,
    ),
    Err(Error::MaxConcurrentStreams)
  );
  assert_eq!(
    client.send_priority_update(StreamId::new(5).expect("5"), Priority::default()),
    Err(Error::MaxConcurrentStreams)
  );

  // RFC 8441 §3: disabling ENABLE_CONNECT_PROTOCOL once enabled is rejected.
  server
    .update_settings(SettingsUpdate::new().with_enable_connect_protocol(true))
    .expect("enable connect");
  assert!(matches!(
    server.update_settings(SettingsUpdate::new().with_enable_connect_protocol(false)),
    Err(Error::InvalidState(_))
  ));
}

#[test]
fn graceful_shutdown_ignores_earlier_matching_ping_ack_and_clamps_racing_push_promise() {
  // 1. send_ping(X) + drain + begin_graceful_shutdown(X): earlier PING ACK(X)
  // must NOT prematurely trigger phase 2 GOAWAY!
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let opaque = *b"SAMEPING";
  server.send_ping(opaque).expect("earlier ping");
  let mut cap = Captured::default();
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("deliver earlier ping");
  // Now start graceful shutdown with the SAME opaque bytes BEFORE earlier ACK returns.
  server
    .begin_graceful_shutdown(opaque)
    .expect("begin shutdown");
  // Client replies with ACK for the earlier ping only.
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("deliver earlier ping ack");
  // Server MUST NOT have emitted phase-2 GOAWAY(0) yet (only phase-1 GOAWAY+PING queued).
  let s_wire = drain_tx(&mut server, 1024);
  let mut c_cap = Captured::default();
  client
    .handle_bytes(&s_wire, |item| c_cap.push_item(item))
    .expect("client receives phase 1 only");
  assert_eq!(
    client.peer_goaway_last_stream_id(),
    Some(StreamId::from_wire(MAX_STREAM_ID))
  );
  // Now client replies with ACK for the shutdown PING -> phase 2 GOAWAY(0) fires!
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("deliver shutdown ping ack");
  pump(&mut server, &mut client, 1024, 1024, &mut c_cap).expect("deliver phase 2 goaway");
  assert_eq!(client.peer_goaway_last_stream_id(), Some(StreamId::ZERO));

  // 2. Push-enabled client sends GOAWAY(0) then receives racing PUSH_PROMISE(2):
  // must decode HPACK in sync, NOT raise GOAWAY cutoff to 2!
  let (mut pclient, mut pserver) = handshake_pair(
    Limits::for_client().with_enable_push(true),
    Limits::for_server(),
    1024,
  );
  let s1 = pclient
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "push.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("s1");
  let mut pcap = Captured::default();
  pump(&mut pclient, &mut pserver, 1024, 1024, &mut pcap).expect("open s1");
  pclient.go_away(H2Error::NoError, &[]).expect("goaway 0");
  let _ = drain_tx(&mut pclient, 1024);

  let mut enc = HpackEncoder::new(4096);
  let mut blk = Vec::new();
  enc
    .encode_field_vec(b":method", b"GET", IndexingPolicy::Index, &mut blk)
    .expect("m");
  enc
    .encode_field_vec(b":scheme", b"https", IndexingPolicy::Index, &mut blk)
    .expect("s");
  enc
    .encode_field_vec(b":path", b"/pushed", IndexingPolicy::Index, &mut blk)
    .expect("p");
  let mut pp = vec![0u8; FRAME_HEADER_LEN + 4 + blk.len()];
  let pn = encode_push_promise(s1, StreamId::new(2).expect("2"), &blk, true, &mut pp).expect("pp");
  pclient
    .handle_bytes(&pp[..pn], |_| {})
    .expect("racing push promise decoded and discarded");
  assert_eq!(pclient.last_peer_stream_id(), StreamId::ZERO);
  pclient
    .go_away(H2Error::NoError, b"second")
    .expect("second goaway");
  let wire2 = drain_tx(&mut pclient, 1024);
  let mut gcap = Captured::default();
  pserver
    .handle_bytes(&wire2, |item| gcap.push_item(item))
    .expect("server parses second goaway");
  assert_eq!(gcap.goaways.last().expect("ga").0, StreamId::ZERO);
}

#[test]
fn bare_validation_rx_frame_size_priority_cap_and_tx_clamping() {
  // 1. with_buffers rejects rx_frame < 16_384.
  let mut small_rx = [0u8; 8192];
  let mut cont = [0u8; 256];
  let mut hpack_rx = [0u8; 4096];
  let mut tx = [0u8; 128];
  let mut tx_hpack = [0u8; 256];
  let mut dec_b = [0u8; 4096];
  let mut dec_m = [EntryMeta::default(); 128];
  let mut streams = [StreamSlot::EMPTY; 2];
  assert!(matches!(
    BareConnection::<Client>::with_buffers(
      Limits::for_client()
        .with_header_table_size(0)
        .with_max_concurrent_streams(2)
        .with_max_header_list_size(256),
      BareBuffers::new(
        BareRxBuffers::new(&mut small_rx, &mut cont, &mut hpack_rx),
        BareTxBuffers::new(&mut tx, &mut tx_hpack),
        BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
        &mut streams,
      ),
    ),
    Err(Error::BufferTooSmall(_))
  ));

  // 2. Minimum 128-byte bare TX buffer succeeds on standard GET, clamps 200-byte
  // DATA to 119 bytes (never WouldBlock forever), and returns BufferTooSmall for
  // permanently oversized headers!
  let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 512];
  let mut s_hpack_rx = [0u8; 4096];
  let mut s_tx = [0u8; 256];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = vec![StreamSlot::EMPTY; 128];

  let mut client = BareConnection::<Client>::with_buffers(
    Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(2)
      .with_max_header_list_size(256),
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx, &mut cont, &mut hpack_rx),
      BareTxBuffers::new(&mut tx, &mut tx_hpack),
      BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
      &mut streams,
    ),
  )
  .expect("128B bare client");
  let mut server = BareConnection::<Server>::with_buffers(
    Limits::for_server()
      .with_header_table_size(0)
      .with_max_header_list_size(512),
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_b, &mut s_dec_m),
      &mut s_streams,
    ),
  )
  .expect("default-128 bare server");

  client.start().expect("c start");
  server.start().expect("s start");
  let mut w = [0u8; 256];
  let drain_c =
    |c: &mut BareConnection<'_, Client>, s: &mut BareConnection<'_, Server>, buf: &mut [u8]| {
      while let Some(t) = c.poll_transmit() {
        let len = t.bytes().len();
        buf[..len].copy_from_slice(t.bytes());
        c.consume_transmit(len).expect("c");
        s.handle_bytes(&buf[..len], |_| {}).expect("s");
      }
    };
  let drain_s =
    |s: &mut BareConnection<'_, Server>, c: &mut BareConnection<'_, Client>, buf: &mut [u8]| {
      while let Some(t) = s.poll_transmit() {
        let len = t.bytes().len();
        buf[..len].copy_from_slice(t.bytes());
        s.consume_transmit(len).expect("s");
        c.handle_bytes(&buf[..len], |_| {}).expect("c");
      }
    };
  drain_c(&mut client, &mut server, &mut w);
  drain_s(&mut server, &mut client, &mut w);
  drain_c(&mut client, &mut server, &mut w);
  drain_s(&mut server, &mut client, &mut w);

  // Standard POST fits in 128-byte bare TX buffer!
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.org"),
        (":path", "/"),
      ],
      false,
    )
    .expect("standard POST fits in 128B TX");
  drain_c(&mut client, &mut server, &mut w);
  // 200-byte DATA clamps cleanly to 128 - 34 (reply reserve) - 9 = 85 bytes!
  let sent = client
    .send_data(sid, &[b'x'; 200], false)
    .expect("clamped DATA");
  assert_eq!(sent, 85);
  drain_c(&mut client, &mut server, &mut w);

  // Permanently oversized header block returns BufferTooSmall (not WouldBlock).
  let huge_bytes = [b'a'; 200];
  let huge = core::str::from_utf8(&huge_bytes).expect("ascii");
  assert!(matches!(
    client.send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.org"),
        (":path", "/"),
        ("x-huge", huge),
      ],
      true,
    ),
    Err(Error::BufferTooSmall(_))
  ));

  // 3. Default bare server (max_concurrent_streams=128) accepts 127 distinct
  // idle PRIORITY_UPDATE frames alongside 1 active stream (combined = 128)!
  let mut pu = [0u8; FRAME_HEADER_LEN + 7];
  for i in 1..128u32 {
    while server.poll_event().is_some() {}
    let id = StreamId::new(1 + i * 2).expect("odd");
    let pn = encode_priority_update(id, b"u=1", &mut pu).expect("pu");
    server.handle_bytes(&pu[..pn], |_| {}).expect("within 128");
  }
  // 128th idle (combined = 129 > 128) triggers PROTOCOL_ERROR.
  while server.poll_event().is_some() {}
  let pn = encode_priority_update(StreamId::new(257).expect("257"), b"u=1", &mut pu).expect("pu");
  assert_eq!(
    server.handle_bytes(&pu[..pn], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn round3_regressions_pre_ack_priority_settings_wu_goaway_retire_and_trailers_budget() {
  // 1. Pre-ACK pipelined PRIORITY_UPDATEs (1 and 3) on server configured with
  // max_concurrent_streams = 1 succeed before peer ACKs server SETTINGS.
  let mut c_pipe = HeapConnection::<Client>::new(Limits::for_client());
  let mut s_pipe =
    HeapConnection::<Server>::new(Limits::for_server().with_max_concurrent_streams(1));
  c_pipe.start().expect("c start");
  s_pipe.start().expect("s start");
  c_pipe
    .send_priority_update(StreamId::new(1).expect("1"), Priority::default())
    .expect("pu 1");
  c_pipe
    .send_priority_update(StreamId::new(3).expect("3"), Priority::default())
    .expect("pu 3");
  let mut cap = Captured::default();
  pump(&mut c_pipe, &mut s_pipe, 1024, 1024, &mut cap).expect("pre-ACK pipelined priorities ok");
  assert!(!s_pipe.is_closed());

  // 2. SETTINGS_INITIAL_WINDOW_SIZE reduction matching already-released pending
  // credit immediately flushes stream WINDOW_UPDATE (never strands credit!).
  let (mut c_wu, mut s_wu) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid_wu = c_wu
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "wu-settings.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  assert_eq!(
    c_wu.send_data(sid_wu, &[b'a'; 1024], false).expect("1024"),
    1024
  );
  pump(&mut c_wu, &mut s_wu, 1024, 1024, &mut cap).expect("deliver 1024");
  // Release 1024 bytes (< 32 KiB threshold -> stays in pending_update).
  s_wu.release_data(sid_wu, 1024).expect("release 1024");
  assert_eq!(
    s_wu.stream(sid_wu).expect("s").recv_window_pending_update(),
    1024
  );
  // Shrink local INITIAL_WINDOW_SIZE to 1024 -> ACK drops available to 0 and
  // MUST immediately flush the pending 1024-byte WINDOW_UPDATE!
  let smaller = SettingsUpdate::new()
    .with_initial_window_size(1024)
    .expect("1024");
  s_wu.update_settings(smaller).expect("update_settings");
  pump(&mut s_wu, &mut c_wu, 1024, 1024, &mut cap).expect("s->c settings");
  pump(&mut c_wu, &mut s_wu, 1024, 1024, &mut cap).expect("c->s ack triggers wu");
  assert_eq!(
    s_wu.stream(sid_wu).expect("s").recv_window_pending_update(),
    0
  );
  assert_eq!(
    s_wu.stream(sid_wu).expect("s").recv_window_available(),
    1024
  );

  // 3. Received GOAWAY(1) retires excluded local stream 3, rejects further
  // writes, and refunds untouched queued DATA credit!
  let (mut c_ga, mut s_ga) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let s1 = c_ga
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "go-retire.example"),
        (":path", "/1"),
      ],
      false,
    )
    .expect("s1");
  pump(&mut c_ga, &mut s_ga, 1024, 1024, &mut cap).expect("open s1");
  let s3 = c_ga
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "go-retire.example"),
        (":path", "/3"),
      ],
      false,
    )
    .expect("s3");
  let win_before = c_ga.conn_send_window_available();
  assert_eq!(c_ga.send_data(s3, &[b'q'; 500], false).expect("500"), 500);
  assert_eq!(c_ga.active_local_streams(), 2);
  // Server sends GOAWAY(1) -> client retires stream 3 and refunds 500 bytes!
  s_ga.go_away(H2Error::NoError, &[]).expect("goaway 1");
  pump(&mut s_ga, &mut c_ga, 1024, 1024, &mut cap).expect("deliver goaway 1");
  assert_eq!(c_ga.active_local_streams(), 1);
  assert!(c_ga.stream(s1).is_some());
  assert!(c_ga.stream(s3).is_none());
  assert_eq!(c_ga.conn_send_window_available(), win_before);
  assert_eq!(c_ga.send_data(s3, b"more", false), Err(Error::Closed));

  // 4. Post-GOAWAY PRIORITY_UPDATEs above cutoff do NOT abort surviving stream 1!
  let mut pu = [0u8; FRAME_HEADER_LEN + 7];
  for id_raw in [3u32, 5, 7, 9] {
    let pn =
      encode_priority_update(StreamId::new(id_raw).expect("odd"), b"u=1", &mut pu).expect("pu");
    s_ga
      .handle_bytes(&pu[..pn], |_| {})
      .expect("post-GOAWAY priority ignored");
  }
  assert!(!s_ga.is_closed());

  // 5. 17 distinct in-flight PINGs + begin_graceful_shutdown(FRESH) still
  // completes Phase 2 on FRESH's ACK!
  let (mut c_p, mut s_p) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  for i in 0..17u8 {
    s_p.send_ping([i; 8]).expect("ping");
  }
  s_p
    .begin_graceful_shutdown(*b"FRESHSHU")
    .expect("shutdown after 17 pings");
  pump(&mut s_p, &mut c_p, 4096, 4096, &mut cap).expect("deliver 17 pings + phase 1");
  pump(&mut c_p, &mut s_p, 4096, 4096, &mut cap).expect("deliver all 18 ping acks");
  pump(&mut s_p, &mut c_p, 4096, 4096, &mut cap).expect("deliver phase 2 goaway");
  assert_eq!(c_p.peer_goaway_last_stream_id(), Some(StreamId::ZERO));

  // 6. A cancelled stream keeps its concurrency slot until poll_event drains
  // RstStream, refusing excess streams until the driver has seen the cancel.
  let (mut c_tr, mut s_tr) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(1),
    1024,
  );
  while s_tr.poll_event().is_some() {}
  let r1 = c_tr
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "grpc.example"),
        (":path", "/1"),
      ],
      true,
    )
    .expect("r1");
  pump(&mut c_tr, &mut s_tr, 1024, 1024, &mut cap).expect("open r1");
  c_tr.reset_stream(r1, H2Error::Cancel).expect("cancel r1");
  pump(&mut c_tr, &mut s_tr, 1024, 1024, &mut cap).expect("rst 1 ok");
  assert_eq!(s_tr.active_peer_streams(), 1);
  // Before server polls RstStream, stream 3 is refused with REFUSED_STREAM.
  let mut ref_cap = Captured::default();
  s_tr
    .handle_bytes(&raw_get(3, true), |item| ref_cap.push_item(item))
    .expect("refused stream is non-fatal");
  assert!(ref_cap.headers.is_empty());
  let _ = drain_tx(&mut s_tr, usize::MAX);
  // Draining RstStream frees the slot; stream 5 is now accepted.
  let mut saw_rst = false;
  while let Some(ev) = s_tr.poll_event() {
    if matches!(ev, Event::RstStream(r) if r.stream_id() == r1) {
      saw_rst = true;
    }
  }
  assert!(saw_rst);
  assert_eq!(s_tr.active_peer_streams(), 0);
  let mut ok_cap = Captured::default();
  s_tr
    .handle_bytes(&raw_get(5, true), |item| ok_cap.push_item(item))
    .expect("stream 5 accepted after draining cancel");
  assert_eq!(ok_cap.headers.len(), 1);
  assert!(!s_tr.is_closed());

  // 7. Evicted odd client resets must NOT mask idle even server stream 2!
  let (mut c_wm, mut s_wm) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  for _ in 0..66 {
    let id = c_wm
      .send_request(
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "wm.example"),
          (":path", "/"),
        ],
        false,
      )
      .expect("req");
    pump(&mut c_wm, &mut s_wm, 4096, 4096, &mut cap).expect("open");
    s_wm.reset_stream(id, H2Error::Cancel).expect("srv reset");
    let _ = drain_tx(&mut s_wm, 4096);
  }
  let mut even_data = [0u8; FRAME_HEADER_LEN + 2];
  let en = encode_data(StreamId::new(2).expect("2"), b"hi", true, &mut even_data).expect("ed");
  assert_eq!(
    s_wm.handle_bytes(&even_data[..en], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn bare_saturated_tx_still_processes_window_update_and_preserves_forced_flush() {
  let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 256];
  let mut c_hpack_rx = [0u8; 4096];
  let mut c_tx = [0u8; 128];
  let mut c_tx_hpack = [0u8; 256];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [StreamSlot::EMPTY; 2];

  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 256];
  let mut s_hpack_rx = [0u8; 4096];
  let mut s_tx = [0u8; 128];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [StreamSlot::EMPTY; 2];

  let mut client = BareConnection::<Client>::with_buffers(
    Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(2)
      .with_max_header_list_size(256),
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx, &mut c_cont, &mut c_hpack_rx),
      BareTxBuffers::new(&mut c_tx, &mut c_tx_hpack),
      BareHpackBuffers::decoder_only(&mut c_dec_b, &mut c_dec_m),
      &mut c_streams,
    ),
  )
  .expect("client");
  let mut server = BareConnection::<Server>::with_buffers(
    Limits::for_server()
      .with_header_table_size(0)
      .with_max_concurrent_streams(2)
      .with_max_header_list_size(256),
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_b, &mut s_dec_m),
      &mut s_streams,
    ),
  )
  .expect("server");

  client.start().expect("c start");
  server.start().expect("s start");
  let mut w = [0u8; 256];
  let pump_c =
    |c: &mut BareConnection<'_, Client>, s: &mut BareConnection<'_, Server>, buf: &mut [u8]| {
      while let Some(t) = c.poll_transmit() {
        let n = t.bytes().len();
        buf[..n].copy_from_slice(t.bytes());
        c.consume_transmit(n).expect("c");
        s.handle_bytes(&buf[..n], |_| {}).expect("s");
      }
    };
  let pump_s =
    |s: &mut BareConnection<'_, Server>, c: &mut BareConnection<'_, Client>, buf: &mut [u8]| {
      while let Some(t) = s.poll_transmit() {
        let n = t.bytes().len();
        buf[..n].copy_from_slice(t.bytes());
        s.consume_transmit(n).expect("s");
        c.handle_bytes(&buf[..n], |_| {}).expect("c");
      }
    };
  pump_c(&mut client, &mut server, &mut w);
  pump_s(&mut server, &mut client, &mut w);
  pump_c(&mut client, &mut server, &mut w);
  pump_s(&mut server, &mut client, &mut w);

  // Open stream 1, send 1 byte, then fill client's 128-byte TX with a 119-byte DATA!
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "deadlock.example"),
        (":path", "/"),
      ],
      false,
    )
    .expect("post");
  assert_eq!(client.send_data(sid, b"x", false).expect("1"), 1);
  pump_c(&mut client, &mut server, &mut w);
  while client.poll_event().is_some() {}
  // Fill client's stream capacity (128 - 34 reserve - 9 hdr = 85B DATA), then
  // consume the 34-byte reply reserve with 2 local PINGs (2 * 17 = 34B) to
  // saturate 128/128 bytes completely.
  assert_eq!(client.send_data(sid, &[b'd'; 119], false).expect("85"), 85);
  client.send_ping(*b"FILLRES1").expect("ping 1");
  client.send_ping(*b"FILLRES2").expect("ping 2");
  // Inbound WINDOW_UPDATE MUST STILL succeed despite 100% full TX buffer!
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let wn = encode_window_update(StreamId::ZERO, 1024, &mut wu).expect("wu");
  assert_eq!(client.handle_bytes(&wu[..wn], |_| {}), Ok(wn));

  // Split inbound PING whose final byte arrives while TX is full MUST leave
  // the final byte unconsumed (Err(WouldBlock)), never swallowing it!
  let mut pbuf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"SPLITPNG", false, &mut pbuf).expect("ping");
  assert_eq!(client.handle_bytes(&pbuf[..pn - 1], |_| {}), Ok(pn - 1));
  assert_eq!(
    client.handle_bytes(&pbuf[pn - 1..pn], |_| {}),
    Err(Error::WouldBlock)
  );
  // Drain client TX -> retry final 1 byte -> PING dispatches cleanly!
  pump_c(&mut client, &mut server, &mut w);
  assert_eq!(client.handle_bytes(&pbuf[pn - 1..pn], |_| {}), Ok(1));
  pump_s(&mut server, &mut client, &mut w);

  // Forced flush_window_updates under bare TX saturation persists across
  // consume_transmit and flushes sub-threshold 1-byte credit!
  server.release_data(sid, 1).expect("release 1");
  assert_eq!(
    server.stream(sid).expect("s").recv_window_pending_update(),
    1
  );
  for i in 0..7u8 {
    server.send_ping([i; 8]).expect("fill srv tx");
  }
  server
    .flush_window_updates()
    .expect("forced flush deferred");
  assert_eq!(
    server.stream(sid).expect("s").recv_window_pending_update(),
    1
  );
  // Drain server TX directly: consume_transmit must retain forced_wu_flush and
  // enqueue both connection and stream 1-byte WINDOW_UPDATEs as space frees!
  let mut drained_bytes = 0usize;
  while let Some(t) = server.poll_transmit() {
    let n = t.bytes().len();
    drained_bytes += n;
    server.consume_transmit(n).expect("consume");
  }
  assert!(drained_bytes >= 7 * 17 + 2 * 13);
  assert_eq!(
    server.stream(sid).expect("s").recv_window_pending_update(),
    0
  );
  assert_eq!(server.conn_recv_window_pending_update(), 0);
}

const GET_REQ: [(&str, &str); 4] = [
  (":method", "GET"),
  (":scheme", "https"),
  (":authority", "a.example"),
  (":path", "/"),
];
const POST_REQ: [(&str, &str); 4] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":authority", "a.example"),
  (":path", "/"),
];

/// `:method GET`, `:scheme https`, `:path /` from the HPACK static table.
fn raw_get(sid: u32, end_stream: bool) -> Vec<u8> {
  let mut out = vec![0u8; FRAME_HEADER_LEN + 3];
  let id = StreamId::new(sid).expect("sid");
  let n = encode_headers(id, &[0x82, 0x87, 0x84], end_stream, true, None, &mut out).expect("h");
  out.truncate(n);
  out
}

/// A server whose client has sent SETTINGS and will never acknowledge ours.
fn server_without_ack(limits: Limits) -> HeapConnection<Server> {
  let mut srv = HeapConnection::<Server>::new(limits);
  srv.start().expect("start");
  srv
    .handle_bytes(CLIENT_CONNECTION_PREFACE, |_| {})
    .expect("preface");
  let mut set = [0u8; FRAME_HEADER_LEN];
  let n = encode_settings_params(&[], &mut set).expect("settings");
  srv
    .handle_bytes(&set[..n], |_| {})
    .expect("client SETTINGS");
  srv
}

#[test]
fn stream_limit_holds_before_the_settings_ack() {
  let mut srv = server_without_ack(Limits::for_server().with_max_concurrent_streams(4));
  for i in 0..64u32 {
    srv
      .handle_bytes(&raw_get(1 + 2 * i, false), |_| {})
      .expect("refused, not fatal");
    let _ = drain_tx(&mut srv, usize::MAX);
  }
  assert!(srv.active_peer_streams() <= 4);
}

#[test]
fn idle_priority_state_is_bounded_before_the_settings_ack() {
  let mut srv = server_without_ack(Limits::for_server());
  let mut pu = [0u8; FRAME_HEADER_LEN + 4];
  for i in 0..4_096u32 {
    let id = StreamId::new(1 + 2 * i).expect("sid");
    let n = encode_priority_update(id, b"", &mut pu).expect("pu");
    srv
      .handle_bytes(&pu[..n], |_| {})
      .expect("no protocol violation before the ACK");
    while srv.poll_event().is_some() {}
  }
  assert!(srv.core.prioritized_idle.len_u32() <= 128);
}

#[test]
fn late_frames_on_a_stream_the_peer_closed_are_ignored() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let a = client.send_request(&POST_REQ, false).expect("a");
  let b = client.send_request(&POST_REQ, false).expect("b");
  let c = client.send_request(&POST_REQ, false).expect("c");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  let mut buf = [0u8; 64];
  for code in [
    H2Error::NoError,
    H2Error::StreamClosed,
    H2Error::StreamClosed,
  ] {
    let n = encode_rst_stream(a, code, &mut buf).expect("rst");
    client
      .handle_bytes(&buf[..n], |_| {})
      .expect("RFC 9113 5.4.2 allows a repeated reset");
  }
  let n = encode_window_update(a, 1, &mut buf).expect("wu");
  client
    .handle_bytes(&buf[..n], |_| {})
    .expect("RFC 9113 6.9");
  let n = encode_goaway(b, H2Error::NoError, &[], &mut buf).expect("goaway");
  client.handle_bytes(&buf[..n], |_| {}).expect("goaway");
  let n = encode_rst_stream(c, H2Error::RefusedStream, &mut buf).expect("rst");
  client
    .handle_bytes(&buf[..n], |_| {})
    .expect("an excluded stream may be refused");
  // Late HEADERS and DATA on GOAWAY-excluded stream c are dropped with HPACK
  // and connection flow control kept in step.
  let mut enc = HpackEncoder::new(4096);
  let mut blk = Vec::new();
  enc
    .encode_field_vec(b":status", b"200", IndexingPolicy::Index, &mut blk)
    .expect("s");
  enc
    .encode_field_vec(b"x-goaway-sync", b"ok", IndexingPolicy::Index, &mut blk)
    .expect("x");
  let mut hframe = vec![0u8; FRAME_HEADER_LEN + blk.len()];
  let hn = encode_headers(c, &blk, false, true, None, &mut hframe).expect("hdr");
  let mut dframe = [0u8; FRAME_HEADER_LEN + 8];
  let dn = encode_data(c, b"latebody", true, &mut dframe).expect("data");
  let mut late_cap = Captured::default();
  client
    .handle_bytes(&hframe[..hn], |item| late_cap.push_item(item))
    .expect("late headers on excluded stream ignored");
  client
    .handle_bytes(&dframe[..dn], |item| late_cap.push_item(item))
    .expect("late data on excluded stream ignored");
  assert!(late_cap.headers.is_empty());
  assert!(late_cap.data.is_empty());
  assert!(!client.is_closed());
  assert!(client.stream(b).is_some());
}

#[test]
fn a_download_with_answered_pings_stays_open() {
  #[cfg(miri)]
  const PINGS: usize = 128;
  #[cfg(not(miri))]
  const PINGS: usize = 1_000;

  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let sid = client.send_request(&GET_REQ, true).expect("get");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  server
    .send_response(sid, &[(":status", "200")], false)
    .expect("200");
  for _ in 0..PINGS {
    assert_eq!(
      server.send_data(sid, &[0u8; 512], false).expect("data"),
      512
    );
    pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c");
    client.release_data(sid, 512).expect("release");
    client.send_ping(*b"BDPPROBE").expect("ping");
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("an answered PING is no flood");
    while client.poll_event().is_some() {}
    while server.poll_event().is_some() {}
  }
  assert!(!server.is_closed());
  assert!(!client.is_closed());
}

#[test]
fn sequential_cancelled_calls_do_not_end_the_connection() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut cap = Captured::default();
  for _ in 0..300 {
    let sid = client.send_request(&GET_REQ, true).expect("get");
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
    server
      .send_response(sid, &[(":status", "200")], false)
      .expect("200");
    assert_eq!(server.send_data(sid, b"part", false).expect("data"), 4);
    pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c");
    client.release_data(sid, 4).expect("release");
    client.reset_stream(sid, H2Error::Cancel).expect("cancel");
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("an honest cancel");
    while server.poll_event().is_some() {}
    while client.poll_event().is_some() {}
  }
  assert!(!server.is_closed());
}

#[test]
fn resets_that_the_peer_provokes_are_budgeted() {
  let (_c, mut srv) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut last = Ok(0);
  for i in 0..20_000u32 {
    let sid = 1 + 2 * i;
    srv
      .handle_bytes(&raw_get(sid, true), |_| {})
      .expect("request");
    let [a, b, c, d] = sid.to_be_bytes();
    // WINDOW_UPDATE with increment 0: a stream error.
    last = srv.handle_bytes(&[0, 0, 4, 8, 0, a, b, c, d, 0, 0, 0, 0], |_| {});
    let _ = drain_tx(&mut srv, usize::MAX);
    while srv.poll_event().is_some() {}
    if last.is_err() {
      break;
    }
  }
  assert_eq!(last, Err(Error::Protocol(H2Error::EnhanceYourCalm)));
}

#[test]
fn unknown_frames_with_window_updates_keep_connection_open() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  let unknown = [0, 0, 1, 0xfe, 0, 0, 0, 0, 0, 0x42];
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let wn = encode_window_update(sid, 1000, &mut wu).expect("wu");
  for _ in 0..100 {
    client
      .handle_bytes(&unknown, |_| {})
      .expect("unknown frame discarded");
    client
      .handle_bytes(&wu[..wn], |_| {})
      .expect("window update ok");
    while client.poll_event().is_some() {}
  }
  assert!(!client.is_closed());
}

#[test]
fn reset_stream_returns_unread_bytes_on_event_drain_and_release_is_noop() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_auto_window_update_threshold(1),
    4096,
  );
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("open");
  while server.poll_event().is_some() {}

  // Send 60,000 octets on stream 1 and 1,000 octets on stream 3 without releasing.
  let mut sent = 0usize;
  while sent < 60_000 {
    let n = client
      .send_data(s1, &vec![b'a'; 60_000 - sent], false)
      .expect("send s1");
    sent += n;
  }
  assert_eq!(
    client
      .send_data(s3, &[b'b'; 1_000], false)
      .expect("send s3"),
    1_000
  );
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("deliver data");
  assert_eq!(server.conn_recv_window_unconsumed(), 61_000);

  // Peer resets stream 1; unread bytes stay held until poll_event drains RstStream.
  client.reset_stream(s1, H2Error::Cancel).expect("rst s1");
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("deliver rst");
  assert_eq!(server.conn_recv_window_unconsumed(), 61_000);

  let ev = server.poll_event().expect("rst event");
  assert!(matches!(ev, Event::RstStream(r) if r.stream_id() == s1));
  assert_eq!(server.conn_recv_window_unconsumed(), 1_000);
  // Connection window update was queued automatically for the 60,000 returned octets.
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("deliver conn wu");
  assert_eq!(
    server.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE) - 1_000
  );

  // Calling release_data on reset stream 1 afterwards is a no-op and never steals stream 3's credit.
  server
    .release_data(s1, 60_000)
    .expect("post-reset release is a no-op");
  assert_eq!(server.conn_recv_window_unconsumed(), 1_000);
  server
    .release_data(s3, 1_000)
    .expect("stream 3 credit intact");
  assert_eq!(server.conn_recv_window_unconsumed(), 0);
}

#[test]
fn ten_thousand_open_and_cancel_rounds_with_and_without_event_drain() {
  #[cfg(miri)]
  const ROUNDS: u32 = 256;
  #[cfg(not(miri))]
  const ROUNDS: u32 = 10_000;

  // 1. Draining events after each round keeps the connection open across all rounds.
  let (_c1, mut srv1) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(4),
    4096,
  );
  while srv1.poll_event().is_some() {}
  let mut rst = [0u8; FRAME_HEADER_LEN + 4];
  let mut accepted_drained = 0u32;
  for i in 0..ROUNDS {
    let sid_raw = 1 + 2 * i;
    let sid = StreamId::new(sid_raw).expect("odd");
    let mut cap = Captured::default();
    srv1
      .handle_bytes(&raw_get(sid_raw, false), |item| cap.push_item(item))
      .expect("open");
    accepted_drained += cap.headers.len() as u32;
    let rn = encode_rst_stream(sid, H2Error::Cancel, &mut rst).expect("rst");
    srv1
      .handle_bytes(&rst[..rn], |_| {})
      .expect("cancel stays open");
    let _ = drain_tx(&mut srv1, usize::MAX);
    while srv1.poll_event().is_some() {}
  }
  assert!(!srv1.is_closed());
  assert_eq!(accepted_drained, ROUNDS);
  assert_eq!(srv1.active_peer_streams(), 0);

  // 2. Without draining events, the server never hands more than the configured
  // limit (4) to the application across all rounds.
  let (_c2, mut srv2) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(4),
    4096,
  );
  while srv2.poll_event().is_some() {}
  let mut accepted_undrained = 0u32;
  for i in 0..ROUNDS {
    let sid_raw = 1 + 2 * i;
    let sid = StreamId::new(sid_raw).expect("odd");
    let mut cap = Captured::default();
    srv2
      .handle_bytes(&raw_get(sid_raw, false), |item| cap.push_item(item))
      .expect("refused excess, not fatal");
    accepted_undrained += cap.headers.len() as u32;
    let rn = encode_rst_stream(sid, H2Error::Cancel, &mut rst).expect("rst");
    srv2
      .handle_bytes(&rst[..rn], |_| {})
      .expect("cancel on active or refused stream ok");
    let _ = drain_tx(&mut srv2, usize::MAX);
  }
  assert!(!srv2.is_closed());
  assert!(
    accepted_undrained <= 4,
    "handed {accepted_undrained} streams to app against limit 4"
  );
  assert_eq!(accepted_undrained, 4);
}

#[test]
fn oversized_header_list_resets_stream_only_and_keeps_hpack_synced() {
  let (_c, mut srv) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  while srv.poll_event().is_some() {}

  // Stream 1: > 70,000 decoded octets in a compact < 4 KiB compressed block,
  // followed by an indexed insertion AFTER exceeding 65,536 octets.
  let mut enc = HpackEncoder::new(4096).with_huffman_mode(crate::hpack::HuffmanMode::Never);
  let mut blk1 = Vec::new();
  enc
    .encode_field_vec(
      b":method",
      b"GET",
      IndexingPolicy::WithoutIndexing,
      &mut blk1,
    )
    .expect("m");
  enc
    .encode_field_vec(
      b":scheme",
      b"https",
      IndexingPolicy::WithoutIndexing,
      &mut blk1,
    )
    .expect("s");
  enc
    .encode_field_vec(b":path", b"/", IndexingPolicy::WithoutIndexing, &mut blk1)
    .expect("p");
  let big_cookie = vec![b'a'; 3_500];
  enc
    .encode_field_vec(b"cookie", &big_cookie, IndexingPolicy::Index, &mut blk1)
    .expect("cookie");
  // Repeat index 62 twenty times (~70,760 decoded octets > 65,536).
  blk1.resize(blk1.len() + 20, 0xbe);
  // Insert a new entry AFTER the limit was exceeded: decoder must still insert it.
  enc
    .encode_field_vec(
      b"x-post-limit",
      b"still-synced",
      IndexingPolicy::Index,
      &mut blk1,
    )
    .expect("post");

  let s1 = StreamId::new(1).expect("1");
  let mut h1 = vec![0u8; FRAME_HEADER_LEN + blk1.len()];
  let n1 = encode_headers(s1, &blk1, true, true, None, &mut h1).expect("h1");
  let mut cap1 = Captured::default();
  srv
    .handle_bytes(&h1[..n1], |item| cap1.push_item(item))
    .expect("oversized list resets stream only, not connection");
  assert!(!srv.is_closed());
  assert!(cap1.headers.is_empty());
  assert_eq!(cap1.rejected.len(), 1);
  assert_eq!(cap1.rejected[0].stream_id(), s1);
  assert_eq!(cap1.rejected[0].error_code(), H2Error::EnhanceYourCalm);

  let mut saw_stream_err = false;
  while let Some(ev) = srv.poll_event() {
    if let Event::StreamError(se) = ev
      && se.stream_id() == s1
      && se.error_code() == H2Error::EnhanceYourCalm
    {
      saw_stream_err = true;
    }
  }
  assert!(saw_stream_err);
  let _ = drain_tx(&mut srv, usize::MAX);

  // Stream 3 references index 62 (`x-post-limit: still-synced`) and must succeed.
  let s3 = StreamId::new(3).expect("3");
  let blk3 = [0x82, 0x87, 0x84, 0xbe];
  let mut h3 = [0u8; FRAME_HEADER_LEN + 4];
  let n3 = encode_headers(s3, &blk3, true, true, None, &mut h3).expect("h3");
  let mut cap3 = Captured::default();
  srv
    .handle_bytes(&h3[..n3], |item| cap3.push_item(item))
    .expect("normal request after oversized list succeeds");
  assert!(!srv.is_closed());
  assert_eq!(cap3.headers.len(), 1);
  assert!(
    cap3.headers[0]
      .fields
      .iter()
      .any(|(n, v)| n == b"x-post-limit" && v == b"still-synced")
  );
}

#[test]
fn never_indexed_flag_is_preserved_on_the_wire_and_forwarded() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let req = [
    HeaderField::new(b":method", b"GET"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"proxy.example"),
    HeaderField::new(b":path", b"/secret"),
    HeaderField::never_indexed(b"x-api-key", b"s3cret-value"),
    HeaderField::new(b"authorization", b"Bearer floor-secret"),
  ];
  let sid = client.send_request(&req, true).expect("send_request");
  let wire = drain_tx(&mut client, usize::MAX);
  // Confirm the HEADERS payload contains literal never-indexed (`0x10`) for x-api-key.
  let (_, raw) = crate::frame::decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("frame");
  let RawFrame::Headers(hf) = raw else {
    panic!("expected HEADERS frame");
  };
  let block = hf.fragment();
  assert!(
    block.contains(&0x10),
    "expected 0x10 never-indexed prefix in block {block:?}"
  );

  // Feed to server and verify never_index() survives end-to-end and neither
  // secret entered the dynamic table.
  let mut saw_api_key_never = false;
  let mut saw_auth_never = false;
  server
    .handle_bytes(&wire, |item| {
      if let InboundItem::HeaderField(hf) = item {
        if hf.field().name() == b"x-api-key" && hf.field().value() == b"s3cret-value" {
          saw_api_key_never = hf.field().never_index();
        }
        if hf.field().name() == b"authorization" && hf.field().value() == b"Bearer floor-secret" {
          saw_auth_never = hf.field().never_index();
        }
      }
    })
    .expect("server decodes");
  assert!(saw_api_key_never);
  assert!(saw_auth_never);
  assert!(server.stream(sid).is_some());
  // Neither sensitive field may be stored in the HPACK dynamic table.
  for i in 0..server.core.hpack_decoder.dynamic_table().len() {
    let (n, _) = server
      .core
      .hpack_decoder
      .dynamic_table()
      .get(i)
      .expect("entry");
    assert_ne!(n, b"x-api-key");
    assert_ne!(n, b"authorization");
  }
}

#[test]
fn non_repeatable_headers_supplier_fails_before_queueing_anything() {
  use core::cell::Cell;

  struct DrainingSupplier(Cell<bool>);
  impl Headers for DrainingSupplier {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
      if !self.0.replace(true) {
        for &(n, v) in &GET_REQ {
          f(HeaderField::new(n.as_bytes(), v.as_bytes()));
        }
      }
      Ok(())
    }
  }

  struct MutatingSupplier(Cell<u8>);
  impl Headers for MutatingSupplier {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
      let call = self.0.get();
      self.0.set(call + 1);
      f(HeaderField::new(b":method", b"GET"));
      f(HeaderField::new(b":scheme", b"https"));
      f(HeaderField::new(b":authority", b"a.example"));
      if call == 0 {
        f(HeaderField::new(b":path", b"/first"));
      } else {
        f(HeaderField::new(b":path", b"/mutated"));
      }
      Ok(())
    }
  }

  // 1. Draining supplier yields 0 fields on the second walk -> InvalidState,
  // nothing queued, connection stays open.
  let (mut client, _server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let _ = drain_tx(&mut client, usize::MAX);
  let err = client
    .send_request(&DrainingSupplier(Cell::new(false)), true)
    .unwrap_err();
  assert!(matches!(err, Error::InvalidState(_)));
  assert!(client.poll_transmit().is_none());
  assert!(!client.is_closed());

  // 2. Mutating supplier alters a field mid-encode after encoder moved ->
  // fails with InternalError, queues no HEADERS (only GOAWAY), closes cleanly.
  let err2 = client
    .send_request(&MutatingSupplier(Cell::new(0)), true)
    .unwrap_err();
  assert_eq!(err2, Error::Protocol(H2Error::InternalError));
  assert!(client.is_closed());
  let wire = drain_tx(&mut client, usize::MAX);
  let (_, raw) = crate::frame::decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
  assert!(matches!(raw, RawFrame::GoAway(_)));
}

#[test]
fn bare_with_buffers_and_update_settings_reject_undersized_buffers_and_slots() {
  let mut rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut tx = [0u8; 256];
  let mut tx_hpack = [0u8; 256];
  let mut dec_b = [0u8; 4096];
  let mut dec_m = [EntryMeta::default(); 128];

  // 1. Undersized hpack_rx_scratch (< max_header_list_size - 32) rejected.
  {
    let mut cont = [0u8; 1024];
    let mut hpack_rx = [0u8; 256];
    let mut streams = [StreamSlot::EMPTY; 4];
    let res = BareConnection::<Server>::with_buffers(
      Limits::for_server()
        .with_header_table_size(0)
        .with_max_concurrent_streams(4)
        .with_max_header_list_size(1024),
      BareBuffers::new(
        BareRxBuffers::new(&mut rx, &mut cont, &mut hpack_rx),
        BareTxBuffers::new(&mut tx, &mut tx_hpack),
        BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
        &mut streams,
      ),
    );
    assert!(matches!(res, Err(Error::BufferTooSmall(_))));
  }

  // 2. Undersized continuation buffer (< max_header_block_bytes) rejected.
  {
    let mut cont = [0u8; 256];
    let mut hpack_rx = [0u8; 4096];
    let mut streams = [StreamSlot::EMPTY; 4];
    let res = BareConnection::<Server>::with_buffers(
      Limits::for_server()
        .with_header_table_size(0)
        .with_max_concurrent_streams(4)
        .with_max_header_list_size(1024),
      BareBuffers::new(
        BareRxBuffers::new(&mut rx, &mut cont, &mut hpack_rx),
        BareTxBuffers::new(&mut tx, &mut tx_hpack),
        BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
        &mut streams,
      ),
    );
    assert!(matches!(res, Err(Error::BufferTooSmall(_))));
  }

  // 3. Fewer stream slots than max_concurrent_streams rejected.
  {
    let mut cont = [0u8; 512];
    let mut hpack_rx = [0u8; 4096];
    let mut streams = [StreamSlot::EMPTY; 2];
    let res = BareConnection::<Server>::with_buffers(
      Limits::for_server()
        .with_header_table_size(0)
        .with_max_concurrent_streams(4)
        .with_max_header_list_size(512),
      BareBuffers::new(
        BareRxBuffers::new(&mut rx, &mut cont, &mut hpack_rx),
        BareTxBuffers::new(&mut tx, &mut tx_hpack),
        BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
        &mut streams,
      ),
    );
    assert!(matches!(res, Err(Error::BufferTooSmall(_))));
  }

  // 4. Matching buffers succeed, and update_settings refuses raising limits past buffers.
  let mut cont = [0u8; 512];
  let mut hpack_rx = [0u8; 4096];
  let mut streams = [StreamSlot::EMPTY; 4];
  let mut srv = BareConnection::<Server>::with_buffers(
    Limits::for_server()
      .with_header_table_size(0)
      .with_max_concurrent_streams(4)
      .with_max_header_list_size(512),
    BareBuffers::new(
      BareRxBuffers::new(&mut rx, &mut cont, &mut hpack_rx),
      BareTxBuffers::new(&mut tx, &mut tx_hpack),
      BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
      &mut streams,
    ),
  )
  .expect("matching bare buffers");
  srv.start().expect("start");
  assert!(matches!(
    srv.update_settings(SettingsUpdate::new().with_max_header_list_size(Some(1024))),
    Err(Error::BufferTooSmall(_))
  ));
  assert!(matches!(
    srv.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(8))),
    Err(Error::BufferTooSmall(_))
  ));
}

#[test]
fn limits_derives_block_and_continuation_caps_from_header_list_size() {
  // Raising max_header_list_size to 1 MiB automatically raises block and
  // continuation caps, and refuses smaller explicit overrides.
  let lim = Limits::for_server().with_max_header_list_size(1 << 20);
  // Heap block cap: 4 x the list size; frames derived at 16,384 octets.
  assert_eq!(lim.max_header_block_bytes(), 4 << 20);
  assert_eq!(lim.max_continuation_frames(), (4 << 20) / 16_384);
  assert!(matches!(
    lim.with_max_header_block_bytes(65_536),
    Err(Error::InvalidState(_))
  ));
  assert!(matches!(
    lim.with_max_continuation_frames(10),
    Err(Error::InvalidState(_))
  ));

  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_header_list_size(1 << 20),
    lim,
    16_384,
  );
  // Send a ~100 KiB header list across HEADERS + CONTINUATION frames.
  let big = std::string::String::from_utf8(vec![b'~'; 100_000]).expect("ascii");
  let req = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "large.example"),
    (":path", "/"),
    ("x-large", big.as_str()),
  ];
  let sid = client.send_request(&req, true).expect("100 KiB req");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("deliver 100 KiB headers");
  assert!(!server.is_closed());
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, sid);
}

#[test]
fn reset_no_error_after_complete_response_keeps_the_body() {
  // RFC 9113 §8.1 — sending RST_STREAM(NO_ERROR) after a complete
  // response (END_STREAM) must NOT suppress the queued response DATA.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  server
    .send_response(sid, &[(":status", "200")], false)
    .expect("200");
  assert_eq!(
    server.send_data(sid, b"complete-body", true).expect("body"),
    13
  );
  server
    .reset_stream(sid, H2Error::NoError)
    .expect("rst no_error");
  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 4096, 4096, &mut c_cap).expect("s->c");
  let mut body = Vec::new();
  let mut saw_end = false;
  for (s, payload, es) in &c_cap.data {
    if *s == sid {
      body.extend_from_slice(payload);
      saw_end |= *es;
    }
  }
  assert_eq!(body, b"complete-body");
  assert!(saw_end);
  let mut saw_rst = false;
  while let Some(ev) = client.poll_event() {
    if matches!(ev, Event::RstStream(r) if r.stream_id() == sid && r.error_code() == H2Error::NoError)
    {
      saw_rst = true;
    }
  }
  assert!(saw_rst);
}

#[test]
fn ping_ack_window_update_and_rst_stream_jump_ahead_of_queued_data() {
  // PING ACK and WINDOW_UPDATE go right after the locked front entry;
  // RST_STREAM passes other streams' DATA while staying after its own HEADERS.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_auto_window_update_threshold(1),
    16_384,
  );
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("open");
  let _ = drain_tx(&mut client, usize::MAX);
  let _ = drain_tx(&mut server, usize::MAX);

  // Queue 10 DATA frames on stream 1 and lock frame #1 via poll_transmit().
  for _ in 0..10 {
    assert_eq!(client.send_data(s1, b"chunk", false).expect("data"), 5);
  }
  let first_len = client.poll_transmit().expect("lock head").len();
  assert!(first_len > 0);

  // Receive a PING -> PING ACK must become the 2nd frame on the wire!
  let mut pbuf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"URGENT01", false, &mut pbuf).expect("ping");
  client.handle_bytes(&pbuf[..pn], |_| {}).expect("rx ping");

  // Also queue a connection WINDOW_UPDATE -> must become the 3rd frame!
  client.grant_connection_window(1024).expect("grant wu");

  // Queue s5 HEADERS (at tail behind DATA), then reset s3 (no queued frames)
  // and reset s5 (must stay after s5's HEADERS at tail!).
  let s5 = client.send_request(&POST_REQ, false).expect("s5");
  assert_eq!(client.send_data(s1, b"after", false).expect("data11"), 5);
  client.reset_stream(s3, H2Error::Cancel).expect("rst s3");
  client.reset_stream(s5, H2Error::Cancel).expect("rst s5");

  let wire = drain_tx(&mut client, usize::MAX);
  let mut frames = Vec::new();
  let mut rest = wire.as_slice();
  while !rest.is_empty() {
    let (consumed, raw) = crate::frame::decode_frame(rest, DEFAULT_MAX_FRAME_SIZE).expect("frame");
    frames.push((raw.frame_type(), raw.stream_id()));
    rest = &rest[consumed..];
  }
  assert_eq!(frames[0], (FrameType::Data, s1));
  assert_eq!(frames[1], (FrameType::Ping, StreamId::ZERO));
  assert_eq!(frames[2], (FrameType::WindowUpdate, StreamId::ZERO));
  assert_eq!(frames[3], (FrameType::RstStream, s3));
  let s5_hdr_pos = frames
    .iter()
    .position(|&(t, s)| t == FrameType::Headers && s == s5)
    .expect("s5 headers");
  let s5_rst_pos = frames
    .iter()
    .position(|&(t, s)| t == FrameType::RstStream && s == s5)
    .expect("s5 rst");
  let last_s1_data_pos = frames
    .iter()
    .rposition(|&(t, s)| t == FrameType::Data && s == s1)
    .expect("last s1 data");
  assert!(
    s5_rst_pos > s5_hdr_pos,
    "RST_STREAM(s5) must stay after HEADERS(s5)"
  );
  assert!(
    s5_rst_pos < last_s1_data_pos,
    "RST_STREAM(s5) must overtake later DATA of other streams"
  );
}

#[test]
fn bare_reply_reserve_free_clamping_would_block_owed_rst_and_terminal_event_slot() {
  let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 512];
  let mut c_hpack_rx = [0u8; 4096];
  let mut c_tx = [0u8; 256];
  let mut c_tx_hpack = [0u8; 512];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [StreamSlot::EMPTY; 4];

  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 512];
  let mut s_hpack_rx = [0u8; 4096];
  let mut s_tx = [0u8; 256];
  let mut s_tx_hpack = [0u8; 512];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [StreamSlot::EMPTY; 4];

  let mut client = BareConnection::<Client>::with_buffers(
    Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(4)
      .with_max_header_list_size(512),
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx, &mut c_cont, &mut c_hpack_rx),
      BareTxBuffers::new(&mut c_tx, &mut c_tx_hpack),
      BareHpackBuffers::decoder_only(&mut c_dec_b, &mut c_dec_m),
      &mut c_streams,
    ),
  )
  .expect("client");
  let mut server = BareConnection::<Server>::with_buffers(
    Limits::for_server()
      .with_header_table_size(0)
      .with_max_concurrent_streams(4)
      .with_max_header_list_size(512),
    BareBuffers::new(
      BareRxBuffers::new(&mut s_rx, &mut s_cont, &mut s_hpack_rx),
      BareTxBuffers::new(&mut s_tx, &mut s_tx_hpack),
      BareHpackBuffers::decoder_only(&mut s_dec_b, &mut s_dec_m),
      &mut s_streams,
    ),
  )
  .expect("server");

  client.start().expect("c start");
  server.start().expect("s start");
  let mut w = [0u8; 512];
  let drain =
    |src: &mut BareConnection<'_, Client>, dst: &mut BareConnection<'_, Server>, buf: &mut [u8]| {
      while let Some(t) = src.poll_transmit() {
        let n = t.bytes().len();
        buf[..n].copy_from_slice(t.bytes());
        src.consume_transmit(n).expect("c");
        dst.handle_bytes(&buf[..n], |_| {}).expect("s");
      }
    };
  let drain_s =
    |src: &mut BareConnection<'_, Server>, dst: &mut BareConnection<'_, Client>, buf: &mut [u8]| {
      while let Some(t) = src.poll_transmit() {
        let n = t.bytes().len();
        buf[..n].copy_from_slice(t.bytes());
        src.consume_transmit(n).expect("s");
        dst.handle_bytes(&buf[..n], |_| {}).expect("c");
      }
    };
  drain(&mut client, &mut server, &mut w);
  drain_s(&mut server, &mut client, &mut w);
  drain(&mut client, &mut server, &mut w);
  drain_s(&mut server, &mut client, &mut w);
  while client.poll_event().is_some() {}
  while server.poll_event().is_some() {}

  // With one 17-byte PING queued in a 256B bare TX buffer, send_data
  // clamps to free space minus 34B reserve minus 9B header = 196 bytes!
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bare.example"),
        (":path", "/cl"),
        ("content-length", "1"),
      ],
      false,
    )
    .expect("post");
  drain(&mut client, &mut server, &mut w);

  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  drain(&mut client, &mut server, &mut w);
  client.send_ping(*b"OCCUPY17").expect("17B ping");
  let sent = client
    .send_data(s3, &[b'z'; 500], false)
    .expect("clamped to free stream bytes");
  assert_eq!(sent, 256 - 34 - 17 - 9);
  // TX stream capacity is now 100% full, yet incoming PING and HEADERS
  // both return Ok using the reply reserve and owed-RST path!
  let mut pbuf = [0u8; FRAME_HEADER_LEN + 8];
  let pn = encode_ping(b"INBOUNDP", false, &mut pbuf).expect("ping");
  assert_eq!(client.handle_bytes(&pbuf[..pn], |_| {}), Ok(pn));
  // Receive a server response HEADERS on s3 while client TX stream space is full
  // (begins with 0x20 size-update=0 to satisfy client's header_table_size=0).
  let mut hbuf = [0u8; FRAME_HEADER_LEN + 2];
  let hn = encode_headers(s3, &[0x20, 0x88], false, true, None, &mut hbuf).expect("200");
  assert_eq!(client.handle_bytes(&hbuf[..hn], |_| {}), Ok(hn));
  assert!(!client.is_closed());
  // Fill the remaining 17 bytes with a local PING; next control frames
  // return WouldBlock (NOT BufferTooSmall)!
  client.send_ping(*b"LAST17BT").expect("fill last 17B");
  assert_eq!(client.send_ping(*b"OVERFLOW"), Err(Error::WouldBlock));
  assert_eq!(client.grant_connection_window(1024), Err(Error::WouldBlock));
  assert_eq!(
    client.send_priority_update(StreamId::new(5).expect("5"), Priority::default()),
    Err(Error::WouldBlock)
  );
  drain(&mut client, &mut server, &mut w);
  drain_s(&mut server, &mut client, &mut w);

  // First, saturate server's 256B bare TX completely with 15 PINGs
  // (15 * 17 = 255B -> 1B free), then feed DATA exceeding content-length=1 on
  // stream `sid`. Server MUST stay open and emit RST_STREAM once drained!
  while server.poll_event().is_some() {}
  for i in 0..15u8 {
    server.send_ping([i; 8]).expect("fill srv");
  }
  assert_eq!(server.send_ping(*b"FULLPING"), Err(Error::WouldBlock));
  let mut dbuf = [0u8; FRAME_HEADER_LEN + 5];
  let dn = encode_data(sid, b"12345", true, &mut dbuf).expect("over-cl data");
  assert_eq!(server.handle_bytes(&dbuf[..dn], |_| {}), Ok(dn));
  assert!(!server.is_closed());
  let mut saw_rst = false;
  while let Some(t) = server.poll_transmit() {
    let n = t.bytes().len();
    let (_, raw) = crate::frame::decode_frame(t.bytes(), DEFAULT_MAX_FRAME_SIZE).expect("frame");
    if let RawFrame::RstStream(rf) = raw
      && rf.stream_id() == sid
      && rf.error_code() == H2Error::ProtocolError
    {
      saw_rst = true;
    }
    server.consume_transmit(n).expect("consume");
  }
  assert!(saw_rst, "owed RST_STREAM must be flushed as TX drains");
  assert!(!server.is_closed());

  // Second, fill all 64 bare event slots without calling poll_event(),
  // then trigger a fatal frame-size error. All 64 earlier events plus the
  // terminal Event::ConnError MUST be delivered!
  while server.poll_event().is_some() {}
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let wn = encode_window_update(StreamId::ZERO, 1, &mut wu).expect("wu");
  for _ in 0..BARE_EVENT_CAP {
    assert_eq!(server.handle_bytes(&wu[..wn], |_| {}), Ok(wn));
  }
  // Frame with length 16_385 (> max_frame_size) triggers fatal FrameSizeError
  // even while the 64-slot event ring is completely full!
  let bad_hdr = [0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
  assert_eq!(
    server.handle_bytes(&bad_hdr, |_| {}),
    Err(Error::Protocol(H2Error::FrameSizeError))
  );
  let mut count = 0usize;
  let mut last_ev = None;
  while let Some(ev) = server.poll_event() {
    count += 1;
    last_ev = Some(ev);
  }
  assert_eq!(count, BARE_EVENT_CAP + 1);
  assert!(matches!(
    last_ev,
    Some(Event::ConnError(e)) if e.error_code() == H2Error::FrameSizeError
  ));
}

#[test]
fn bare_duplex_fill_last_256_no_deadlock() {
  // A fixed schedule at the tightest setting: both endpoints bare, tx_buf = 256,
  // pipe = 256, body <= 700, and each writer refills after flushing. Must make
  // continuous progress without deadlocking.
  use std::collections::VecDeque;

  #[cfg(miri)]
  const SEEDS: u64 = 2;
  #[cfg(not(miri))]
  const SEEDS: u64 = 12;
  #[cfg(miri)]
  const STEPS: usize = 80;
  #[cfg(not(miri))]
  const STEPS: usize = 500;

  struct XorShift64(u64);
  impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
      let mut x = self.0;
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      self.0 = x;
      x
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
      let span = (hi - lo + 1) as u64;
      lo + (self.next_u64() % span) as usize
    }
  }

  const PIPE_CAP: usize = 256;
  const MAX_CONC: usize = 8;

  for seed in 1..=SEEDS {
    let mut rng = XorShift64(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));

    let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
    let mut c_cont = [0u8; 512];
    let mut c_hpack_rx = [0u8; 4096];
    let mut c_tx = [0u8; 256];
    let mut c_tx_hpack = [0u8; 512];
    let mut c_dec_b = [0u8; 4096];
    let mut c_dec_m = [EntryMeta::default(); 128];
    let mut c_streams = [StreamSlot::EMPTY; MAX_CONC];

    let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
    let mut s_cont = [0u8; 512];
    let mut s_hpack_rx = [0u8; 4096];
    let mut s_tx = [0u8; 256];
    let mut s_tx_hpack = [0u8; 512];
    let mut s_dec_b = [0u8; 4096];
    let mut s_dec_m = [EntryMeta::default(); 128];
    let mut s_streams = [StreamSlot::EMPTY; MAX_CONC];

    let c_limits = Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(MAX_CONC as u32)
      .with_max_header_list_size(512)
      .with_auto_window_update_threshold(1);
    let s_limits = Limits::for_server()
      .with_header_table_size(0)
      .with_max_concurrent_streams(MAX_CONC as u32)
      .with_max_header_list_size(512)
      .with_auto_window_update_threshold(1);

    let mut client = BareConnection::<Client>::with_buffers(
      c_limits,
      BareBuffers::new(
        BareRxBuffers::new(&mut c_rx, &mut c_cont, &mut c_hpack_rx),
        BareTxBuffers::new(&mut c_tx, &mut c_tx_hpack),
        BareHpackBuffers::decoder_only(&mut c_dec_b, &mut c_dec_m),
        &mut c_streams,
      ),
    )
    .expect("client");
    let mut server = BareConnection::<Server>::with_buffers(
      s_limits,
      BareBuffers::new(
        BareRxBuffers::new(&mut s_rx, &mut s_cont, &mut s_hpack_rx),
        BareTxBuffers::new(&mut s_tx, &mut s_tx_hpack),
        BareHpackBuffers::decoder_only(&mut s_dec_b, &mut s_dec_m),
        &mut s_streams,
      ),
    )
    .expect("server");
    client.start().expect("c start");
    server.start().expect("s start");

    let mut p_c2s: VecDeque<u8> = VecDeque::new();
    let mut p_s2c: VecDeque<u8> = VecDeque::new();
    let mut c_left: Vec<(StreamId, usize)> = Vec::new();
    let mut s_await_resp: Vec<StreamId> = Vec::new();
    let mut s_left: Vec<(StreamId, usize)> = Vec::new();
    let mut completed = 0usize;
    let payload_buf = [b'x'; 700];
    let mut scratch_in = [0u8; PIPE_CAP];

    let mut quiet = 0usize;
    for _step in 0..STEPS {
      let mut moved = false;

      // Client turn: deliver -> drain/release -> flush -> refill.
      if !p_s2c.is_empty() {
        let avail = p_s2c.len();
        for (i, slot) in scratch_in.iter_mut().take(avail).enumerate() {
          *slot = p_s2c[i];
        }
        let mut to_release: Vec<(StreamId, u32)> = Vec::new();
        match client.handle_bytes(&scratch_in[..avail], |item| {
          if let InboundItem::Data(d) = item {
            if !d.payload().is_empty() {
              to_release.push((d.stream_id(), d.payload().len() as u32));
            }
            if d.end_stream() {
              completed += 1;
            }
          }
        }) {
          Ok(n) if n > 0 => {
            p_s2c.drain(..n);
            moved = true;
          }
          Ok(_) | Err(Error::WouldBlock) => {}
          Err(e) => panic!("client handle_bytes failed on seed {seed}: {e:?}"),
        }
        while client.poll_event().is_some() {
          moved = true;
        }
        for (sid, n) in to_release {
          let _ = client.release_data(sid, n);
          moved = true;
        }
      }
      while let Some(t) = client.poll_transmit() {
        let free = PIPE_CAP.saturating_sub(p_c2s.len());
        if free == 0 {
          break;
        }
        let take = t.bytes().len().min(free);
        p_c2s.extend(&t.bytes()[..take]);
        client.consume_transmit(take).expect("c consume");
        moved = true;
      }
      while (client.active_local_streams() as usize) < MAX_CONC {
        match client.send_request(&POST_REQ, false) {
          Ok(sid) => {
            c_left.push((sid, rng.range(1, 700)));
            moved = true;
          }
          Err(Error::WouldBlock | Error::MaxConcurrentStreams) => break,
          Err(e) => panic!("client send_request error: {e:?}"),
        }
      }
      c_left.retain_mut(|(sid, rem)| {
        while *rem > 0 {
          match client.send_data(*sid, &payload_buf[..*rem], true) {
            Ok(n) if n > 0 => {
              *rem -= n;
              moved = true;
            }
            _ => break,
          }
        }
        *rem > 0
      });

      // Server turn: deliver -> drain/release -> flush -> refill.
      if !p_c2s.is_empty() {
        let avail = p_c2s.len();
        for (i, slot) in scratch_in.iter_mut().take(avail).enumerate() {
          *slot = p_c2s[i];
        }
        let mut to_release: Vec<(StreamId, u32)> = Vec::new();
        match server.handle_bytes(&scratch_in[..avail], |item| match item {
          InboundItem::HeadersComplete(hc) if !hc.is_trailers() => {
            s_await_resp.push(hc.stream_id());
          }
          InboundItem::Data(d) if !d.payload().is_empty() => {
            to_release.push((d.stream_id(), d.payload().len() as u32));
          }
          _ => {}
        }) {
          Ok(n) if n > 0 => {
            p_c2s.drain(..n);
            moved = true;
          }
          Ok(_) | Err(Error::WouldBlock) => {}
          Err(e) => panic!("server handle_bytes failed on seed {seed}: {e:?}"),
        }
        while server.poll_event().is_some() {
          moved = true;
        }
        for (sid, n) in to_release {
          let _ = server.release_data(sid, n);
          moved = true;
        }
      }
      while let Some(t) = server.poll_transmit() {
        let free = PIPE_CAP.saturating_sub(p_s2c.len());
        if free == 0 {
          break;
        }
        let take = t.bytes().len().min(free);
        p_s2c.extend(&t.bytes()[..take]);
        server.consume_transmit(take).expect("s consume");
        moved = true;
      }
      s_await_resp.retain(
        |&sid| match server.send_response(sid, &[(":status", "200")], false) {
          Ok(()) => {
            s_left.push((sid, rng.range(1, 700)));
            moved = true;
            false
          }
          Err(Error::WouldBlock) => true,
          Err(e) => panic!("server send_response error: {e:?}"),
        },
      );
      s_left.retain_mut(|(sid, rem)| {
        while *rem > 0 {
          match server.send_data(*sid, &payload_buf[..*rem], true) {
            Ok(n) if n > 0 => {
              *rem -= n;
              moved = true;
            }
            _ => break,
          }
        }
        *rem > 0
      });

      if moved {
        quiet = 0;
      } else {
        quiet += 1;
        assert!(
          quiet < 4 || (p_c2s.is_empty() && p_s2c.is_empty()),
          "bare duplex fill-last deadlocked on seed {seed} with pipes ({}, {})",
          p_c2s.len(),
          p_s2c.len()
        );
      }
    }
    assert!(
      completed > 0,
      "bare duplex fill-last completed 0 responses on seed {seed}"
    );
    assert!(!client.is_closed());
    assert!(!server.is_closed());
  }
}

#[test]
fn consecutive_update_settings_compose_without_reverting_unnamed_fields() {
  // Two consecutive update_settings calls before ACK keep both changes.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  server
    .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(42)))
    .expect("first update");
  server
    .update_settings(
      SettingsUpdate::new()
        .with_initial_window_size(32_768)
        .expect("32k"),
    )
    .expect("second update");
  let mut cap = Captured::default();
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c settings");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s acks");

  assert_eq!(server.local_settings().max_concurrent_streams(), Some(42));
  assert_eq!(server.local_settings().initial_window_size(), 32_768);
  assert_eq!(client.peer_settings().max_concurrent_streams(), Some(42));
  assert_eq!(client.peer_settings().initial_window_size(), 32_768);
}

#[test]
fn default_heap_connection_window_prevents_one_unread_stream_stalling_others() {
  // Default heap limits advertise a 1 MiB connection window in start(),
  // so filling stream 1 (65,535 bytes) unread does not stall stream 3.
  assert!(
    Limits::for_server()
      .with_connection_window_size(65_534)
      .is_err()
  );
  assert!(
    Limits::for_server()
      .with_connection_window_size(crate::MAX_WINDOW_SIZE + 1)
      .is_err()
  );
  let custom = Limits::for_server()
    .with_connection_window_size(262_144)
    .expect("256k");
  assert_eq!(custom.connection_window_size(), Some(262_144));

  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  assert_eq!(
    server.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
  assert_eq!(
    client.conn_send_window_available(),
    crate::DEFAULT_CONNECTION_WINDOW_SIZE
  );

  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("open both");

  // Fill stream 1's entire 65,535-byte window without releasing on the server.
  let mut sent = 0usize;
  let fill = vec![b'a'; 65_535];
  while sent < 65_535 {
    let n = client.send_data(s1, &fill[sent..], false).expect("fill s1");
    assert!(n > 0);
    sent += n;
  }
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("deliver s1");
  assert_eq!(server.stream(s1).expect("s1").recv_window_available(), 0);

  // Stream 3 must still accept DATA cleanly!
  assert_eq!(
    client
      .send_data(s3, b"stream-3-alive", true)
      .expect("send s3"),
    14
  );
  let mut cap3 = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap3).expect("deliver s3");
  assert_eq!(cap3.data, vec![(s3, b"stream-3-alive".to_vec(), true)]);
}

#[test]
fn send_data_buf_sends_zero_copy_subranges_and_rejects_out_of_bounds() {
  // `send_data_buf` slices an existing DataBuf by RangeBounds without copy.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let buf = copy_from_slice(b"0123456789ABCDEF");

  let reversed = core::hint::black_box(10)..5;
  assert!(matches!(
    client.send_data_buf(sid, buf.clone(), reversed, false),
    Err(Error::InvalidState(_))
  ));
  assert!(matches!(
    client.send_data_buf(sid, buf.clone(), 0..17, false),
    Err(Error::InvalidState(_))
  ));

  assert_eq!(
    client
      .send_data_buf(sid, buf.clone(), 0..5, false)
      .expect("0..5"),
    5
  );
  assert_eq!(
    client
      .send_data_buf(sid, buf.clone(), 5..=10, false)
      .expect("5..=10"),
    6
  );
  assert_eq!(
    client
      .send_data_buf(sid, buf.clone(), 11.., false)
      .expect("11.."),
    5
  );
  assert_eq!(
    client
      .send_data_buf(sid, buf, 16..16, true)
      .expect("empty end_stream"),
    0
  );

  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  let mut combined = Vec::new();
  let mut saw_end = false;
  for (id, bytes, es) in cap.data {
    assert_eq!(id, sid);
    combined.extend_from_slice(&bytes);
    if es {
      saw_end = true;
    }
  }
  assert_eq!(combined, b"0123456789ABCDEF");
  assert!(saw_end);
}

#[test]
fn goaway_emits_retryable_stream_goaway_event_for_each_excluded_stream() {
  // GOAWAY removes excluded local streams in one pass and emits
  // Event::StreamGoAway for each removed stream alongside Event::GoAway.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let s1 = client.send_request(&GET_REQ, false).expect("s1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("open s1");
  let s3 = client.send_request(&GET_REQ, false).expect("s3");
  let s5 = client.send_request(&GET_REQ, false).expect("s5");
  let s7 = client.send_request(&GET_REQ, false).expect("s7");
  while client.poll_event().is_some() {}

  server.go_away(H2Error::NoError, b"drain").expect("goaway");
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("deliver goaway");

  let mut excluded = Vec::new();
  let mut saw_goaway = false;
  while let Some(ev) = client.poll_event() {
    match ev {
      Event::StreamGoAway(sga) => {
        assert_eq!(sga.error_code(), H2Error::NoError);
        assert!(sga.is_retryable());
        excluded.push(sga.stream_id());
      }
      Event::GoAway(ga) => {
        assert_eq!(ga.last_stream_id(), s1);
        assert_eq!(ga.error_code(), H2Error::NoError);
        assert_eq!(ga.debug_len(), 5);
        saw_goaway = true;
      }
      _ => {}
    }
  }
  excluded.sort();
  assert!(saw_goaway);
  assert_eq!(excluded, vec![s3, s5, s7]);
  assert!(client.stream(s1).is_some());
  assert_eq!(client.active_local_streams(), 1);
}

#[test]
fn encoder_table_size_is_independent_and_bare_reports_true_buffer_counts() {
  // `header_table_size(0)` does not disable outbound encoder indexing when
  // encoder_table_size is set independently, and bare with_buffers reports the
  // true required/available encoder buffer sizes.
  let limits = Limits::for_client()
    .with_header_table_size(0)
    .with_encoder_table_size(512)
    .with_max_concurrent_streams(2)
    .with_max_header_list_size(512);
  assert_eq!(limits.header_table_size(), 0);
  assert_eq!(limits.encoder_table_size(), 512);

  let (mut client, mut server) = handshake_pair(limits, Limits::for_server(), 4096);
  let _ = client
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "enc.example"),
        (":path", "/one"),
        ("x-custom-index", "value-kept-in-encoder-table"),
      ],
      true,
    )
    .expect("req1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert!(!client.core.hpack_encoder.dynamic_table().is_empty());

  // Bare with_buffers with undersized encoder table reports exact (needed, have).
  let mut rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut cont = [0u8; 512];
  let mut hpack_rx = [0u8; 4096];
  let mut tx = [0u8; 512];
  let mut tx_hpack = [0u8; 512];
  let mut dec_b = [0u8; 4096];
  let mut dec_m = [EntryMeta::default(); 128];
  let mut tiny_enc_b = [0u8; 64];
  let mut enc_m = [EntryMeta::default(); 16];
  let mut streams = [StreamSlot::EMPTY; 2];

  let err = BareConnection::<Client>::with_buffers(
    limits,
    BareBuffers::new(
      BareRxBuffers::new(&mut rx, &mut cont, &mut hpack_rx),
      BareTxBuffers::new(&mut tx, &mut tx_hpack),
      BareHpackBuffers::new(&mut dec_b, &mut dec_m, &mut tiny_enc_b, &mut enc_m),
      &mut streams,
    ),
  )
  .unwrap_err();
  assert_eq!(
    err,
    Error::BufferTooSmall(BufferTooSmallDetail::new(512, 64))
  );
}

#[test]
fn heap_rx_payload_continuation_and_tx_scratch_shrink_to_4kib_after_large_exchange() {
  // Large split frames, CONTINUATION blocks, and outbound HPACK
  // encoding grow heap buffers during processing and shrink them back to <= 4 KiB
  // once idle.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let big_hdr = vec![b'h'; 20_000];
  let fields = [
    HeaderField::new(b":method", b"POST"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"shrink.example"),
    HeaderField::new(b":path", b"/big"),
    HeaderField::new(b"x-big-hdr", &big_hdr),
  ];
  let sid = client.send_request(&fields, false).expect("send big");
  assert!(
    client.heap_tx_scratch_capacity() <= crate::hpack::IDLE_BUF_SHRINK_THRESHOLD,
    "tx scratch stayed pinned at {}",
    client.heap_tx_scratch_capacity()
  );

  // Feed across 512-byte reads so both rx_payload (split frames) and
  // continuation (HEADERS + CONTINUATION) grow past 4 KiB. The continuation
  // buffer shrinks back at once; rx_payload keeps its capacity while a stream
  // is open, so the next split frame costs no allocation.
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 512, &mut cap).expect("c->s big headers");
  assert_eq!(cap.headers.len(), 1);
  let kept = server.heap_rx_payload_capacity();
  assert!(
    kept > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD,
    "rx_payload shrank to {kept} while stream {sid:?} is open"
  );
  assert!(
    server.heap_continuation_capacity() <= crate::hpack::IDLE_BUF_SHRINK_THRESHOLD,
    "continuation stayed pinned at {}",
    server.heap_continuation_capacity()
  );

  let big_body = vec![b'd'; 12_000];
  assert_eq!(
    client.send_data(sid, &big_body, true).expect("big data"),
    12_000
  );
  pump(&mut client, &mut server, 4096, 512, &mut cap).expect("c->s big data");
  assert_eq!(
    server.heap_rx_payload_capacity(),
    kept,
    "a DATA frame split over 24 reads must reuse the buffer"
  );
  server.release_data(sid, 12_000).expect("release body");

  // Once no stream is open, the next split frame shrinks the buffer.
  server
    .send_response(sid, &[(":status", "204")], true)
    .expect("204");
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c 204");
  assert!(server.stream(sid).is_none());
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let pn = encode_ping(b"IDLEPING", false, &mut ping).expect("ping");
  for byte in ping[..pn].chunks(1) {
    server.handle_bytes(byte, |_| {}).expect("split PING");
  }
  assert!(
    server.heap_rx_payload_capacity() <= crate::hpack::IDLE_BUF_SHRINK_THRESHOLD,
    "rx_payload stayed pinned at {} with no stream open",
    server.heap_rx_payload_capacity()
  );
}

#[test]
fn malformed_priority_update_is_ignored_without_resetting_prior_value() {
  // A malformed PRIORITY_UPDATE field value is silently ignored without
  // emitting an event or closing the connection, while role/element-ID checks
  // still fail with PROTOCOL_ERROR.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  while server.poll_event().is_some() {}

  let mut buf = [0u8; FRAME_HEADER_LEN + 16];
  let n_ok = encode_priority_update(StreamId::new(1).expect("1"), b"u=1, i", &mut buf).expect("ok");
  server
    .handle_bytes(&buf[..n_ok], |_| {})
    .expect("valid priority update");
  assert!(matches!(
    server.poll_event(),
    Some(Event::PriorityUpdate(ev)) if ev.stream_id() == StreamId::new(1).expect("1") && ev.priority().urgency() == 1 && ev.priority().incremental()
  ));

  let raw_pu = |elem_id: u32, val: &[u8]| -> Vec<u8> {
    let len = (4 + val.len()) as u32;
    let hdr =
      FrameHeader::new(len, FrameType::PriorityUpdate, Flags::EMPTY, StreamId::ZERO).expect("hdr");
    let mut out = vec![0u8; FRAME_HEADER_LEN + 4 + val.len()];
    encode_header(hdr, &mut out[..FRAME_HEADER_LEN]).expect("enc hdr");
    out[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 4].copy_from_slice(&elem_id.to_be_bytes());
    out[FRAME_HEADER_LEN + 4..].copy_from_slice(val);
    out
  };

  let bad_frame = raw_pu(1, b"u=99, bad=");
  server
    .handle_bytes(&bad_frame, |_| {})
    .expect("malformed priority update ignored");
  assert!(!server.is_closed());
  assert!(server.poll_event().is_none());

  // Even element ID still fails with PROTOCOL_ERROR even with malformed value.
  let even_frame = raw_pu(2, b"u=99");
  assert_eq!(
    server.handle_bytes(&even_frame, |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  // Client receiving malformed PRIORITY_UPDATE from server still fails with PROTOCOL_ERROR.
  assert_eq!(
    client.handle_bytes(&bad_frame, |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn headers_on_skipped_stream_id_fails_with_protocol_error() {
  // HEADERS on stream 5 implicitly closes 3; a subsequent HEADERS on
  // skipped stream 3 must fail with PROTOCOL_ERROR (RFC 9113 §5.1.1), whereas
  // HEADERS on a previously opened-and-closed stream fails with STREAM_CLOSED.
  let (_c, mut srv1) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  srv1
    .handle_bytes(&raw_get(5, true), |_| {})
    .expect("open stream 5");
  assert_eq!(
    srv1.handle_bytes(&raw_get(3, true), |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  let (_c2, mut srv2) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let s5 = StreamId::new(5).expect("5");
  srv2
    .handle_bytes(&raw_get(5, true), |_| {})
    .expect("open stream 5");
  srv2
    .send_response(s5, &[(":status", "200")], true)
    .expect("close stream 5");
  assert_eq!(
    srv2.handle_bytes(&raw_get(5, true), |_| {}),
    Err(Error::Protocol(H2Error::StreamClosed))
  );
}

#[test]
fn push_promise_on_closed_or_half_closed_remote_stream_fails_with_protocol_error() {
  // PUSH_PROMISE on a stream neither open nor half-closed (local) must
  // fail with PROTOCOL_ERROR (RFC 9113 §6.6), not STREAM_CLOSED.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_enable_push(true),
    Limits::for_server(),
    1024,
  );
  let s1 = client.send_request(&GET_REQ, true).expect("s1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  server
    .send_response(s1, &[(":status", "200")], true)
    .expect("200");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c close s1");
  assert!(client.stream(s1).is_none());

  let mut pp = [0u8; FRAME_HEADER_LEN + 16];
  let n = encode_push_promise(
    s1,
    StreamId::new(2).expect("2"),
    &[0x82, 0x87, 0x84],
    true,
    &mut pp,
  )
  .expect("pp");
  assert_eq!(
    client.handle_bytes(&pp[..n], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn settings_with_64_initial_window_entries_walks_streams_once_and_catches_peak_overflow() {
  // 64 INITIAL_WINDOW_SIZE entries in one SETTINGS frame walk the 10
  // active streams once (10 visits, not 640), applying the final net delta,
  // while still catching an intermediate peak overflow above 2^31 - 1.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut sids = Vec::new();
  for _ in 0..10 {
    sids.push(client.send_request(&POST_REQ, false).expect("open"));
  }
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("open 10");
  client.core.settings_window_walks = 0;

  let mut params = Vec::new();
  for i in 0..63u32 {
    let v = if (i & 1) == 0 { 100_000 } else { 1_000 };
    params.push(Setting::new(SETTING_INITIAL_WINDOW_SIZE, v));
  }
  params.push(Setting::new(SETTING_INITIAL_WINDOW_SIZE, 32_768));
  let mut frame = vec![0u8; FRAME_HEADER_LEN + 64 * 6];
  let n = encode_settings_params(&params, &mut frame).expect("settings 64");
  client
    .handle_bytes(&frame[..n], |_| {})
    .expect("apply 64 window settings");
  assert_eq!(client.core.settings_window_walks, 10);
  for &sid in &sids {
    assert_eq!(client.stream(sid).expect("stream").send_window(), 32_768);
  }

  // Boost stream 1 by 10 via WINDOW_UPDATE (send_window = 32_778), then send
  // [MAX_WINDOW_SIZE, 32_768]: intermediate peak overflows 2^31 - 1 by 10!
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let wn = encode_window_update(sids[0], 10, &mut wu).expect("wu");
  client.handle_bytes(&wu[..wn], |_| {}).expect("wu +10");
  let peak_params = [
    Setting::new(SETTING_INITIAL_WINDOW_SIZE, crate::MAX_WINDOW_SIZE),
    Setting::new(SETTING_INITIAL_WINDOW_SIZE, 32_768),
  ];
  let mut peak_frame = [0u8; FRAME_HEADER_LEN + 12];
  let pn = encode_settings_params(&peak_params, &mut peak_frame).expect("peak settings");
  assert_eq!(
    client.handle_bytes(&peak_frame[..pn], |_| {}),
    Err(Error::Protocol(H2Error::FlowControlError))
  );
}

#[test]
fn client_enable_connect_protocol_1_then_0_ignored_by_server_but_fatal_from_server() {
  // RFC 8441 §3 — client ENABLE_CONNECT_PROTOCOL 1->0 has no impact on
  // a server (while invalid value 2 is still PROTOCOL_ERROR); server 1->0 to a
  // client remains a connection PROTOCOL_ERROR.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let raw_settings = |pairs: &[(u16, u32)]| -> Vec<u8> {
    let payload_len = (pairs.len() * 6) as u32;
    let hdr = FrameHeader::new(
      payload_len,
      FrameType::Settings,
      Flags::EMPTY,
      StreamId::ZERO,
    )
    .expect("h");
    let mut out = vec![0u8; FRAME_HEADER_LEN + pairs.len() * 6];
    encode_header(hdr, &mut out[..FRAME_HEADER_LEN]).expect("enc");
    for (i, &(id, val)) in pairs.iter().enumerate() {
      let off = FRAME_HEADER_LEN + i * 6;
      out[off..off + 2].copy_from_slice(&id.to_be_bytes());
      out[off + 2..off + 6].copy_from_slice(&val.to_be_bytes());
    }
    out
  };
  let seq_frame = raw_settings(&[
    (SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    (SETTING_ENABLE_CONNECT_PROTOCOL, 0),
  ]);
  server
    .handle_bytes(&seq_frame, |_| {})
    .expect("server ignores client ENABLE_CONNECT_PROTOCOL 1->0");
  assert!(!server.is_closed());

  // Server receiving value 2 still fails with PROTOCOL_ERROR.
  let bad_frame = raw_settings(&[(SETTING_ENABLE_CONNECT_PROTOCOL, 2)]);
  assert_eq!(
    server.handle_bytes(&bad_frame, |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  // Client receiving 1->0 from server fails with PROTOCOL_ERROR.
  assert_eq!(
    client.handle_bytes(&seq_frame, |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn handle_eof_is_shutdown_complete_and_closed_stream_returns_error_closed() {
  // Clean EOF vs truncated frame/CONTINUATION EOF, is_shutdown_complete
  // lifecycle, and Error::Closed for peer-reset/closed streams.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  assert!(!client.is_shutdown_complete());
  assert!(!server.is_shutdown_complete());

  // Open stream 1, server resets it -> client sees Error::Closed on sends/reset
  // while an idle stream 99 returns Error::InvalidState.
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("open s1");
  server.reset_stream(s1, H2Error::Cancel).expect("rst s1");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("deliver rst");
  assert_eq!(client.send_data(s1, b"x", false), Err(Error::Closed));
  assert_eq!(
    client.send_trailers(s1, &[("x-t", "1")]),
    Err(Error::Closed)
  );
  assert_eq!(client.reset_stream(s1, H2Error::Cancel), Err(Error::Closed));
  assert_eq!(
    server.send_response(s1, &[(":status", "200")], true),
    Err(Error::Closed)
  );
  let idle = StreamId::new(99).expect("99");
  assert!(matches!(
    client.send_data(idle, b"x", false),
    Err(Error::InvalidState(_))
  ));

  // Graceful shutdown: is_shutdown_complete stays false until Phase 2 GOAWAY is
  // drained and 0 streams remain.
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("open s3");
  server.finish_graceful_shutdown().expect("phase 2 goaway");
  assert!(!server.is_shutdown_complete());
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("deliver goaway");
  assert!(!server.is_shutdown_complete()); // s3 still open
  client.send_data(s3, b"done", true).expect("c end s3");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("deliver end");
  server
    .send_response(s3, &[(":status", "200")], true)
    .expect("s end s3");
  assert!(!server.is_shutdown_complete()); // response still queued in tx
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("drain resp");
  assert!(server.is_shutdown_complete());
  assert!(client.is_shutdown_complete());

  // Clean EOF marks connection closed and returns Ok(()).
  server.handle_eof().expect("clean eof");
  assert!(server.is_closed());
  assert!(server.is_shutdown_complete());
  server.handle_eof().expect("idempotent eof");

  // Truncated preface, truncated frame header, and mid-CONTINUATION EOF fail
  // with PROTOCOL_ERROR.
  let mut srv_pre = HeapConnection::<Server>::new(Limits::for_server());
  srv_pre.start().expect("start");
  srv_pre
    .handle_bytes(b"PRI * HTTP", |_| {})
    .expect("partial preface");
  assert_eq!(
    srv_pre.handle_eof(),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  let (_c_hdr, mut srv_hdr) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  srv_hdr
    .handle_bytes(&[0, 0, 4, 0], |_| {})
    .expect("partial header");
  assert_eq!(
    srv_hdr.handle_eof(),
    Err(Error::Protocol(H2Error::ProtocolError))
  );

  let (_c_cont, mut srv_cont) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut hbuf = [0u8; FRAME_HEADER_LEN + 4];
  let hn = encode_headers(
    StreamId::new(1).expect("1"),
    &[0x82],
    false,
    false,
    None,
    &mut hbuf,
  )
  .expect("no end_headers");
  srv_cont
    .handle_bytes(&hbuf[..hn], |_| {})
    .expect("open continuation");
  assert_eq!(
    srv_cont.handle_eof(),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn shutdown_ping_ack_before_consume_transmit_still_enters_phase2() {
  // Completion-based drivers may deliver the peer's shutdown PING ACK
  // before calling consume_transmit; offering the shutdown PING in
  // poll_transmit is sufficient to arm Phase 2 transition.
  let (_client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let opaque = *b"OFFERED!";
  server
    .begin_graceful_shutdown(opaque)
    .expect("begin shutdown");

  // Before poll_transmit offers the shutdown PING, an unsolicited matching
  // PING ACK must NOT trigger Phase 2.
  let mut ack = [0u8; FRAME_HEADER_LEN + 8];
  let n = encode_ping(&opaque, true, &mut ack).expect("ack");
  server.handle_bytes(&ack[..n], |_| {}).expect("early ack");
  assert!(matches!(
    server.core.shutdown,
    ShutdownState::DrainingPhase1 { .. }
  ));

  // Now offer the shutdown entry via poll_transmit WITHOUT calling consume_transmit.
  let offered_len = server.poll_transmit().expect("phase 1 bytes").bytes().len();
  assert!(offered_len > 0);
  // Peer's matching PING ACK arrives before consume_transmit -> transitions to Phase 2!
  server
    .handle_bytes(&ack[..n], |_| {})
    .expect("ack after offer");
  assert!(matches!(
    server.core.shutdown,
    ShutdownState::DrainingPhase2 { .. }
  ));
  server
    .consume_transmit(offered_len)
    .expect("consume phase 1");
  let phase2 = drain_tx(&mut server, usize::MAX);
  let (_, raw) = crate::frame::decode_frame(&phase2, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
  assert!(matches!(raw, RawFrame::GoAway(_)));
}

#[test]
fn send_priority_update_rejects_closed_stream_and_peer_without_no_rfc7540_priorities() {
  // `send_priority_update` rejects closed streams with Error::Closed and
  // rejects sending when peer SETTINGS omitted NO_RFC7540_PRIORITIES=1.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let s1 = client.send_request(&GET_REQ, true).expect("s1");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  server
    .send_response(s1, &[(":status", "200")], true)
    .expect("200");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  assert_eq!(
    client.send_priority_update(s1, Priority::default()),
    Err(Error::Closed)
  );

  let (mut c_no_prio, _s_no_prio) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_no_rfc7540_priorities(false),
    1024,
  );
  assert!(matches!(
    c_no_prio.send_priority_update(StreamId::new(1).expect("1"), Priority::default()),
    Err(Error::InvalidState(_))
  ));
}

/// Splits `wire` into its frame headers, skipping a leading client preface.
fn frame_headers(wire: &[u8]) -> Vec<FrameHeader> {
  let mut at = if wire.starts_with(CLIENT_CONNECTION_PREFACE) {
    CLIENT_CONNECTION_PREFACE.len()
  } else {
    0
  };
  let mut out = Vec::new();
  while at + FRAME_HEADER_LEN <= wire.len() {
    let header = decode_header(&wire[at..at + FRAME_HEADER_LEN]).expect("frame header");
    at += FRAME_HEADER_LEN + header.length() as usize;
    out.push(header);
  }
  assert_eq!(at, wire.len(), "wire ends on a frame boundary");
  out
}

#[test]
fn server_that_reads_before_writing_sends_settings_first() {
  // RFC 9113 §3.4: the server's SETTINGS is its first frame, even when the
  // client's first flight already needs a PING ACK, a RST_STREAM, or a
  // WINDOW_UPDATE before the server writes anything.
  for case in 0..3 {
    let mut client = HeapConnection::<Client>::new(Limits::for_client());
    client.start().expect("client start");
    let server_limits = if case == 1 {
      Limits::for_server().with_max_concurrent_streams(0)
    } else {
      Limits::for_server()
    };
    let mut server = HeapConnection::<Server>::new(server_limits);
    server.start().expect("server start");
    let mut body_stream = None;
    let reply = match case {
      0 => {
        client.send_ping(*b"FIRSTFLT").expect("ping");
        FrameType::Ping
      }
      1 => {
        client.send_request(&GET_REQ, true).expect("request");
        FrameType::RstStream
      }
      _ => {
        let sid = client.send_request(&POST_REQ, false).expect("post");
        let body = vec![b'b'; 32_768];
        let mut sent = 0usize;
        while sent < body.len() {
          sent += client.send_data(sid, &body[sent..], false).expect("body");
        }
        body_stream = Some(sid);
        FrameType::WindowUpdate
      }
    };
    let flight = drain_tx(&mut client, usize::MAX);
    let mut cap = Captured::default();
    assert_eq!(
      server.handle_bytes(&flight, |item| cap.push_item(item)),
      Ok(flight.len())
    );
    if let Some(sid) = body_stream {
      server.release_data(sid, 32_768).expect("released at once");
    }
    let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
    assert_eq!(frames[0].frame_type(), FrameType::Settings, "case {case}");
    assert!(!frames[0].flags().contains(Flags::ACK), "case {case}");
    assert!(
      frames[1..].iter().any(|h| h.frame_type() == reply),
      "case {case}: no {reply:?} after the SETTINGS"
    );
  }

  // A client that grants connection window between start() and its first
  // write still opens with the preface and its SETTINGS.
  let mut client = HeapConnection::<Client>::new(Limits::for_client());
  client.start().expect("client start");
  client.grant_connection_window(100_000).expect("grant");
  let wire = drain_tx(&mut client, usize::MAX);
  assert!(wire.starts_with(CLIENT_CONNECTION_PREFACE));
  let frames = frame_headers(&wire);
  assert_eq!(frames[0].frame_type(), FrameType::Settings);
  assert_eq!(
    frames.last().map(|h| h.frame_type()),
    Some(FrameType::WindowUpdate)
  );
}

#[test]
fn reset_then_idle_priority_update_at_the_acknowledged_limit_keeps_the_connection() {
  // RFC 9218 §7.1 counts open and half-closed streams only: a place held for
  // a reset stream until its event is taken is not one of them.
  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(4),
    4096,
  );
  while srv.poll_event().is_some() {}
  let mut cap = Captured::default();
  for sid in [1u32, 3, 5, 7] {
    srv
      .handle_bytes(&raw_get(sid, true), |item| cap.push_item(item))
      .expect("open");
  }
  assert_eq!(cap.headers.len(), 4);
  assert_eq!(srv.active_peer_streams(), 4);

  let mut flight = Vec::new();
  let mut buf = [0u8; 64];
  let n = encode_rst_stream(StreamId::new(1).expect("1"), H2Error::Cancel, &mut buf).expect("rst");
  flight.extend_from_slice(&buf[..n]);
  let n = encode_priority_update(StreamId::new(9).expect("9"), b"u=1", &mut buf).expect("pu");
  flight.extend_from_slice(&buf[..n]);
  flight.extend_from_slice(&raw_get(9, true));
  assert_eq!(
    srv.handle_bytes(&flight, |item| cap.push_item(item)),
    Ok(flight.len())
  );
  assert!(!srv.is_closed());
  assert_eq!(srv.fatal_error(), None);

  for sid in [3u32, 5, 7] {
    srv
      .send_response(
        StreamId::new(sid).expect("sid"),
        &[(":status", "200")],
        true,
      )
      .expect("answer");
  }
  let frames = frame_headers(&drain_tx(&mut srv, usize::MAX));
  assert!(!frames.iter().any(|h| h.frame_type() == FrameType::GoAway));
  assert_eq!(
    frames
      .iter()
      .filter(|h| h.frame_type() == FrameType::Headers)
      .count(),
    3
  );
  while srv.poll_event().is_some() {}
  assert!(!srv.is_closed());
}

#[test]
fn evicted_finished_streams_return_their_window_when_released() {
  // 100 requests; the newest is reset, the other 99 end with 10,000 unread
  // octets each, so 35 finished records leave the 64-entry history before
  // anybody reads. Reading and releasing everything restores the window.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 16_384);
  let mut cap = Captured::default();
  let mut sids = Vec::new();
  for _ in 0..100 {
    sids.push(client.send_request(&GET_REQ, true).expect("get"));
  }
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s");
  while server.poll_event().is_some() {}
  let newest = *sids.last().expect("100 streams");
  server
    .reset_stream(newest, H2Error::Cancel)
    .expect("reset newest");
  let body = vec![b'r'; 10_000];
  let mut c_cap = Captured::default();
  for &sid in &sids[..99] {
    server
      .send_response(sid, &[(":status", "200")], false)
      .expect("200");
    assert_eq!(server.send_data(sid, &body, true).expect("body"), 10_000);
    pump(&mut server, &mut client, 16_384, 16_384, &mut c_cap).expect("s->c");
  }
  while client.poll_event().is_some() {}
  assert_eq!(client.conn_recv_window_unconsumed(), 990_000);
  for &sid in &sids[..99] {
    client.release_data(sid, 10_000).expect("release");
  }
  assert_eq!(client.conn_recv_window_unconsumed(), 0);
  client.flush_window_updates().expect("flush");
  assert_eq!(client.conn_recv_window_pending_update(), 0);
  assert_eq!(
    client.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s window");
  assert_eq!(
    server.conn_send_window(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
}

#[test]
fn header_lists_over_the_advisory_limit_do_not_use_up_the_error_budget() {
  // RFC 9113 §10.5.1: SETTINGS_MAX_HEADER_LIST_SIZE is advisory, so lists
  // over it end their stream without counting as stream errors the peer
  // caused.
  #[cfg(miri)]
  const BUDGET: u32 = 16;
  #[cfg(not(miri))]
  const BUDGET: u32 = crate::limits::DEFAULT_MAX_PEER_STREAM_ERRORS;
  const REQUESTS: u32 = BUDGET + 76;

  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server()
      .with_max_header_list_size(1_024)
      .with_max_peer_stream_errors(BUDGET),
    4096,
  );
  while srv.poll_event().is_some() {}
  // 2,162 decoded octets: over 1,024, within four times it.
  let mut blk = vec![0x82, 0x87, 0x84];
  let mut enc = HpackEncoder::new(4096).with_huffman_mode(crate::hpack::HuffmanMode::Never);
  enc
    .encode_field_vec(
      b"cookie",
      &[b'c'; 2_000],
      IndexingPolicy::WithoutIndexing,
      &mut blk,
    )
    .expect("cookie");
  let mut frame = vec![0u8; FRAME_HEADER_LEN + blk.len()];
  for i in 0..REQUESTS {
    let sid = StreamId::new(1 + 2 * i).expect("sid");
    let n = encode_headers(sid, &blk, true, true, None, &mut frame).expect("headers");
    let mut cap = Captured::default();
    srv
      .handle_bytes(&frame[..n], |item| cap.push_item(item))
      .expect("an over-limit list ends only its stream");
    assert_eq!(cap.rejected.len(), 1);
    let _ = drain_tx(&mut srv, usize::MAX);
    while srv.poll_event().is_some() {}
  }
  assert!(!srv.is_closed());
}

/// A server whose stream 1 has one octet of receive window left (65,534 unread
/// octets) and whose stream 3 is open, with all its output taken.
fn server_with_one_octet_left() -> (HeapConnection<Server>, StreamId, StreamId) {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 16_384);
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("open");
  let body = vec![b'u'; 65_534];
  let mut sent = 0usize;
  while sent < body.len() {
    sent += client.send_data(s1, &body[sent..], false).expect("fill");
    pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("deliver");
  }
  let _ = drain_tx(&mut server, usize::MAX);
  while server.poll_event().is_some() {}
  assert_eq!(server.stream(s1).expect("s1").recv_window_available(), 1);
  (server, s1, s3)
}

/// A DATA frame with the PADDED flag, Pad Length 0 and no data: 10 octets on
/// the wire, 1 octet of flow control.
fn padded_empty_data(sid: StreamId) -> [u8; 10] {
  let [a, b, c, d] = sid.get().to_be_bytes();
  [0, 0, 1, 0, 0x08, a, b, c, d, 0]
}

/// Feeds a PING and an empty SETTINGS and checks both are consumed whole.
fn feed_ping_and_settings(server: &mut HeapConnection<Server>) {
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let pn = encode_ping(b"STILLHER", false, &mut ping).expect("ping");
  assert_eq!(server.handle_bytes(&ping[..pn], |_| {}), Ok(pn));
  let mut set = [0u8; FRAME_HEADER_LEN];
  let sn = encode_settings_params(&[], &mut set).expect("settings");
  assert_eq!(server.handle_bytes(&set[..sn], |_| {}), Ok(sn));
}

fn has_ack(frames: &[FrameHeader], ty: FrameType) -> bool {
  frames
    .iter()
    .any(|h| h.frame_type() == ty && h.flags().contains(Flags::ACK))
}

#[test]
fn padded_flood_into_an_empty_window_queues_at_most_64_window_updates() {
  // The flood itself: every frame is fed while nobody takes our output.
  // Frames 1 to 64 each queue a stream WINDOW_UPDATE of 1; the 65th leaves its
  // credit pending, so frame 66 exceeds the credited window and resets stream
  // 1 with FLOW_CONTROL_ERROR. The rest is accounted on the connection.
  #[cfg(miri)]
  const FRAMES: usize = 300;
  #[cfg(not(miri))]
  const FRAMES: usize = 10_000;

  let (mut server, s1, s3) = server_with_one_octet_left();
  let flood = padded_empty_data(s1).repeat(FRAMES);
  assert_eq!(server.handle_bytes(&flood, |_| {}), Ok(flood.len()));
  assert!(!server.is_closed());
  assert_eq!(server.core.tx.queued_window_updates(), 64);

  feed_ping_and_settings(&mut server);
  server
    .reset_stream(s3, H2Error::Cancel)
    .expect("reset_stream while the WINDOW_UPDATEs wait");
  assert_eq!(server.core.tx.queued_window_updates(), 64);
  let mut flow_error = false;
  while let Some(ev) = server.poll_event() {
    if let Event::StreamError(se) = ev
      && se.stream_id() == s1
      && se.error_code() == H2Error::FlowControlError
    {
      flow_error = true;
    }
  }
  assert!(flow_error, "frame 66 exceeds the credited window");

  let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
  assert!(has_ack(&frames, FrameType::Ping));
  assert!(has_ack(&frames, FrameType::Settings));
  assert!(!frames.iter().any(|h| h.frame_type() == FrameType::GoAway));
  server.flush_window_updates().expect("flush");
  let _ = drain_tx(&mut server, usize::MAX);
  assert!(!server.is_closed());
  assert_eq!(server.conn_recv_window_unconsumed(), 0);
  assert_eq!(server.conn_recv_window_pending_update(), 0);
  assert_eq!(
    server.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
}

#[test]
fn deferred_window_credit_goes_out_as_the_transport_drains() {
  // A peer that keeps to the window we credited: once 64 WINDOW_UPDATEs wait
  // and the 65th credit is pending, the window is empty and it stops. The
  // pending credit goes out as the transport takes our output; nothing is lost.
  #[cfg(miri)]
  const FRAMES: usize = 200;
  #[cfg(not(miri))]
  const FRAMES: usize = 10_000;

  let (mut server, s1, s3) = server_with_one_octet_left();
  let frame = padded_empty_data(s1);
  let mut accepted = 0usize;
  while accepted < FRAMES && server.stream(s1).expect("s1").recv_window_available() > 0 {
    assert_eq!(server.handle_bytes(&frame, |_| {}), Ok(frame.len()));
    accepted += 1;
  }
  assert_eq!(
    accepted, 65,
    "1 credited octet and 64 queued WINDOW_UPDATEs"
  );
  assert_eq!(server.core.tx.queued_window_updates(), 64);
  assert!(server.core.deferred_stream_wu);
  assert_eq!(
    server.stream(s1).expect("s1").recv_window_pending_update(),
    1
  );

  feed_ping_and_settings(&mut server);
  server
    .reset_stream(s3, H2Error::Cancel)
    .expect("reset_stream while the WINDOW_UPDATEs wait");
  let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
  assert_eq!(
    frames
      .iter()
      .filter(|h| h.frame_type() == FrameType::WindowUpdate && h.stream_id() == s1)
      .count(),
    65
  );
  assert!(has_ack(&frames, FrameType::Ping));
  assert!(has_ack(&frames, FrameType::Settings));
  assert_eq!(server.core.tx.queued_window_updates(), 0);
  assert_eq!(server.stream(s1).expect("s1").recv_window_available(), 1);

  // With our output taken, the peer goes on.
  while accepted < FRAMES {
    assert_eq!(server.handle_bytes(&frame, |_| {}), Ok(frame.len()));
    let _ = drain_tx(&mut server, usize::MAX);
    accepted += 1;
  }
  server.release_data(s1, 65_534).expect("release the body");
  server.flush_window_updates().expect("flush");
  let _ = drain_tx(&mut server, usize::MAX);
  while server.poll_event().is_some() {}
  assert!(!server.is_closed());
  assert_eq!(
    server.stream(s1).expect("s1").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  assert_eq!(
    server.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
}

#[test]
fn idle_stream_prioritized_again_is_checked_against_the_present_limit() {
  // A lower MAX_CONCURRENT_STREAMS that arrives after an idle stream was
  // prioritized applies to the next PRIORITY_UPDATE for that stream too.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_concurrent_streams(4),
    4096,
  );
  let prio = Priority::new(1, false).expect("prio");
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let idle = StreamId::new(7).expect("7");
  client
    .send_priority_update(StreamId::new(5).expect("5"), prio)
    .expect("idle 5");
  client.send_priority_update(idle, prio).expect("idle 7");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  server
    .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(2)))
    .expect("lower the limit");
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c");
  assert_eq!(
    client.send_priority_update(idle, prio),
    Err(Error::MaxConcurrentStreams)
  );
  assert!(client.stream(s1).is_some() && client.stream(s3).is_some());
}
