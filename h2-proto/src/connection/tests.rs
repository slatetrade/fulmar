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
  let initial_conn_win = client.conn_send_window().available();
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
  assert_eq!(client.conn_send_window().available(), initial_conn_win - 10);

  client.reset_stream(sid, H2Error::Cancel).expect("rst");
  assert_eq!(client.conn_send_window().available(), initial_conn_win);

  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("server accepts HEADERS then RST");
  assert!(!server.is_closed());
  assert!(cap.data.is_empty());
  assert_eq!(cap.headers.len(), 1);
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
  assert_eq!(cap.headers[0].0, sid);

  // Now verify SETTINGS ACK stays ordered AFTER previously queued DATA:
  // Server sends SETTINGS shrinking MAX_FRAME_SIZE? Better: shrink
  // HEADER_TABLE_SIZE to 0 while client already queued a HEADERS using table!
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
  let shrink = server.local_settings().with_header_table_size(0);
  server.update_settings(shrink).expect("shrink table");
  let mut c_cap = Captured::default();
  pump(&mut server, &mut client, 1024, 1024, &mut c_cap).expect("client receives shrink SETTINGS");
  // Client now has queued: [s3 HEADERS (old table), SETTINGS ACK].
  // Because TxEngine is strict FIFO, server receives s3 BEFORE SETTINGS ACK!
  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 64, 64, &mut s_cap).expect("server decodes s3 before ACK");
  assert!(!server.is_closed());
  assert_eq!(s_cap.headers.len(), 1);
  assert_eq!(s_cap.headers[0].0, s3);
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
    Limits::for_server()
      .with_max_pending_control_frames(2)
      .with_max_ping_burst(10),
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
  let cleared = s2
    .local_settings()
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
    .with_auto_window_update_threshold(1);
  let s_limits = Limits::for_server()
    .with_header_table_size(0)
    .with_max_concurrent_streams(2)
    .with_auto_window_update_threshold(1);

  let mut c_rx = [0u8; 256];
  let mut c_cont = [0u8; 256];
  let mut c_hpack_rx = [0u8; 256];
  let mut c_tx = [0u8; 256];
  let mut c_tx_hpack = [0u8; 256];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [ArraySlot::<StreamEntry>::EMPTY; 2];

  let mut s_rx = [0u8; 256];
  let mut s_cont = [0u8; 256];
  let mut s_hpack_rx = [0u8; 256];
  // Tight bare TX buffer (128 bytes minimum) to trigger backpressure cleanly.
  let mut s_tx = [0u8; 128];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [ArraySlot::<StreamEntry>::EMPTY; 2];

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
  let avail_before = server.conn_recv_window().available();
  // Fill server TX buffer so release_data cannot immediately enqueue WINDOW_UPDATE.
  for i in 0..7u8 {
    server.send_ping([i; 8]).expect("fill ping 2");
  }
  server.release_data(sid, 8).expect("release 8 deferred");
  // Credit stays preserved in pending_update until space frees up.
  assert_eq!(server.conn_recv_window().available(), avail_before);
  // Draining server TX triggers try_flush_pending_window_updates automatically!
  pump_bare_srv(&mut server, &mut client, &mut wire);
  assert_eq!(server.conn_recv_window().available(), avail_before + 8);
}
