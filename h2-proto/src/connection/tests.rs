#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use std::{vec, vec::Vec};

use super::*;
use crate::{
  backend::copy_from_slice,
  frame::{
    encode_continuation, encode_data, encode_headers, encode_ping, encode_priority_update,
    encode_rst_stream, encode_settings_params,
  },
};

#[derive(Default)]
struct Captured {
  headers: Vec<(StreamId, Vec<(Vec<u8>, Vec<u8>)>, ValidatedMeta, bool, bool)>,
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
        self.headers.push((
          hc.stream_id(),
          fields,
          hc.meta(),
          hc.end_stream(),
          hc.is_trailers(),
        ));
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
      .send_data_buf(s1, copy_from_slice(b"hello world!"), false)
      .expect("s1 data"),
    12
  );
  client
    .send_trailers(s1, &[("x-req-sum", "sha256=abc")])
    .expect("s1 req trailers");

  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 1, 1, &mut s_cap).expect("c->s s1");
  assert_eq!(s_cap.headers.len(), 2);
  assert_eq!(s_cap.headers[0].0, s1);
  assert!(!s_cap.headers[0].4);
  assert_eq!(s_cap.headers[0].2.content_length(), Some(12));
  assert!(s_cap.headers[1].4);
  assert!(s_cap.headers[1].3);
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
      .send_data_buf(s1, copy_from_slice(b"resp-body"), false)
      .expect("resp data"),
    9
  );
  server
    .send_trailers(s1, &[("x-resp-end", "1")])
    .expect("resp trailers");

  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 3, 2, &mut c_cap).expect("s->c s1");
  assert_eq!(c_cap.headers.len(), 3);
  assert_eq!(c_cap.headers[0].2.status_code(), Some(100));
  assert_eq!(c_cap.headers[1].2.status_code(), Some(200));
  assert!(c_cap.headers[2].4);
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
      .1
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

  // Server with ENABLE_CONNECT_PROTOCOL=0 -> ExtendedConnectUnsupported.
  let (mut c_no, _s_no) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_enable_connect_protocol(false),
    64,
  );
  assert_eq!(
    c_no.send_request(&ws_headers, false),
    Err(Error::ExtendedConnectUnsupported)
  );

  // Server with ENABLE_CONNECT_PROTOCOL=1 -> full bidirectional tunnel!
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 64);
  let sid = client
    .send_request(&ws_headers, false)
    .expect("ext connect");
  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 64, 64, &mut s_cap).expect("c->s");
  assert!(s_cap.headers[0].2.is_extended_connect());

  server
    .send_response(sid, &[(":status", "200")], false)
    .expect("200 ws");
  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 64, 64, &mut c_cap).expect("s->c");
  assert_eq!(c_cap.headers[0].2.status_code(), Some(200));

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
  // Build a header block > 16 KiB so `send_request` must split into HEADERS + CONTINUATION.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_header_list_size(128 * 1024),
    Limits::for_server()
      .with_max_header_list_size(128 * 1024)
      .with_max_header_block_bytes(128 * 1024),
    4096,
  );
  let big_val = std::string::String::from_utf8(vec![b'a'; 20_000]).expect("ascii");
  let req = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "cont.example"),
    (":path", "/"),
    ("x-big", big_val.as_str()),
  ];
  let sid = client.send_request(&req, true).expect("big req");

  // Consume ONLY 5 bytes of the in-flight HEADERS+CONTINUATION block, then queue a PING!
  let first_tx = client.poll_transmit().expect("tx");
  assert!(first_tx.len() > 16_384);
  let mut wire = Vec::new();
  wire.extend_from_slice(&first_tx.bytes()[..5]);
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
  assert_eq!(s_cap.headers[0].0, sid);
  assert!(
    s_cap.headers[0]
      .1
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
  let reduced = server
    .local_settings()
    .with_initial_window_size(500)
    .expect("500");
  server.update_settings(reduced).expect("update_settings");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c settings");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s ack");

  assert_eq!(
    client.stream(sid).expect("stream").send_window().size(),
    -500
  );
  assert_eq!(
    client.send_data(sid, b"blocked", false),
    Err(Error::FlowControlBlocked)
  );

  // Server releases the 1000 bytes -> queues stream WINDOW_UPDATE(1000) ->
  // client send window recovers to +500!
  server.release_data(sid, 1000).expect("release 1000");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c wu");
  assert_eq!(
    client.stream(sid).expect("stream").send_window().size(),
    500
  );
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
fn defensive_budgets_rapid_reset_ping_settings_empty_and_continuation_floods() {
  // 1. Rapid Reset (RST_STREAM flood) -> ENHANCE_YOUR_CALM.
  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_rapid_resets(3),
    1024,
  );
  let mut rst_buf = [0u8; FRAME_HEADER_LEN + 4];
  let mut enc = HpackEncoder::new(4096);
  for i in 0..4u32 {
    let sid = StreamId::new(1 + i * 2).expect("odd");
    let mut blk = Vec::new();
    enc
      .encode_field_vec(
        b":method",
        b"GET",
        IndexingPolicy::WithoutIndexing,
        &mut blk,
      )
      .expect("m");
    enc
      .encode_field_vec(
        b":scheme",
        b"https",
        IndexingPolicy::WithoutIndexing,
        &mut blk,
      )
      .expect("s");
    enc
      .encode_field_vec(b":path", b"/", IndexingPolicy::WithoutIndexing, &mut blk)
      .expect("p");
    let mut hdr = vec![0u8; FRAME_HEADER_LEN + blk.len()];
    let hn = encode_headers(sid, &blk, false, true, None, &mut hdr).expect("h");
    srv.handle_bytes(&hdr[..hn], |_| {}).expect("open");
    let rn = encode_rst_stream(sid, H2Error::Cancel, &mut rst_buf).expect("rst");
    let res = srv.handle_bytes(&rst_buf[..rn], |_| {});
    if i < 3 {
      res.expect("within budget");
    } else {
      assert_eq!(res, Err(Error::Protocol(H2Error::EnhanceYourCalm)));
    }
  }

  // 2. PING burst -> ENHANCE_YOUR_CALM.
  let (_c, mut srv_ping) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_ping_burst(2),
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

  // 3. Empty DATA flood -> ENHANCE_YOUR_CALM.
  let (mut c_emp, mut s_emp) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_consecutive_empty_frames(2),
    1024,
  );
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
  s_emp.handle_bytes(&empty_data[..dn], |_| {}).expect("1");
  s_emp.handle_bytes(&empty_data[..dn], |_| {}).expect("2");
  assert_eq!(
    s_emp.handle_bytes(&empty_data[..dn], |_| {}),
    Err(Error::Protocol(H2Error::EnhanceYourCalm))
  );

  // 4. CONTINUATION flood -> ENHANCE_YOUR_CALM.
  let (_c, mut s_cont) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_continuation_frames(1),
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
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);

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
  assert_eq!(cap.headers[0].0, StreamId::new(3).expect("3"));
  assert!(
    cap.headers[0]
      .1
      .iter()
      .any(|(k, v)| k == b"x-reused" && v == b"same-value")
  );
  assert!(
    cap.headers[0]
      .1
      .iter()
      .any(|(k, v)| k == b"x-good" && v == b"still-in-sync")
  );
  // Drain server's RST_STREAM for stream 1 cleanly.
  let _ = drain_tx(&mut server, 64);
  let _ = client.is_started();
}
