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
      .with_max_header_block_bytes(128 * 1024),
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
  assert_eq!(cap.headers[0].stream_id, sid);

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

  let mut c_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut c_cont = [0u8; 256];
  let mut c_hpack_rx = [0u8; 256];
  let mut c_tx = [0u8; 256];
  let mut c_tx_hpack = [0u8; 256];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [ArraySlot::<StreamEntry>::EMPTY; 2];

  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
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
  let win_before = c2.conn_send_window().available();
  assert_eq!(c2.send_data(s1, &[b'a'; 1000], false).expect("1000"), 1000);
  assert_eq!(c2.conn_send_window().available(), win_before - 1000);
  // Server resets stream 1 before client polls its DATA.
  s2.reset_stream(s1, H2Error::Cancel).expect("srv reset");
  pump(&mut s2, &mut c2, 1024, 1024, &mut cap2).expect("deliver rst");
  assert_eq!(c2.conn_send_window().available(), win_before);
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
  let win_before3 = c2.conn_send_window().available();
  assert_eq!(c2.send_data(s3, &[b'b'; 500], true).expect("500"), 500);
  assert_eq!(c2.conn_send_window().available(), win_before3 - 500);
  // Crossing peer RST_STREAM for s3 arrives while final DATA is still queued untouched.
  let mut rst = [0u8; FRAME_HEADER_LEN + 4];
  let rn = encode_rst_stream(s3, H2Error::NoError, &mut rst).expect("rst");
  c2.handle_bytes(&rst[..rn], |_| {})
    .expect("crossing rst tolerated");
  assert_eq!(c2.conn_send_window().available(), win_before3);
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
  assert_eq!(server.stream(sid).expect("s").recv_window().available(), 0);

  // Releasing 16 KiB (below default 32 KiB threshold!) must immediately emit a
  // stream WINDOW_UPDATE so client unblocks!
  server.release_data(sid, 16_384).expect("release 16k");
  assert_eq!(
    server.stream(sid).expect("s").recv_window().available(),
    16_384
  );
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c wu");
  assert_eq!(
    client.stream(sid).expect("s").send_window().available(),
    16_384
  );

  // Explicit flush_window_updates drains even tiny sub-threshold credit.
  assert_eq!(client.send_data(sid, b"tiny", false).expect("4"), 4);
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s 4");
  server.release_data(sid, 4).expect("release 4");
  assert_eq!(
    server
      .stream(sid)
      .expect("s")
      .recv_window()
      .pending_update(),
    4
  );
  server.flush_window_updates().expect("explicit flush");
  assert_eq!(
    server
      .stream(sid)
      .expect("s")
      .recv_window()
      .pending_update(),
    0
  );
  assert_eq!(server.conn_recv_window().pending_update(), 0);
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

  // RFC 9218 §2.1: changing NO_RFC7540_PRIORITIES after initial SETTINGS is rejected.
  let flipped = server.local_settings().with_no_rfc7540_priorities(false);
  assert!(matches!(
    server.update_settings(flipped),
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
  let mut hpack_rx = [0u8; 256];
  let mut tx = [0u8; 128];
  let mut tx_hpack = [0u8; 256];
  let mut dec_b = [0u8; 4096];
  let mut dec_m = [EntryMeta::default(); 128];
  let mut streams = [ArraySlot::<StreamEntry>::EMPTY; 2];
  assert!(matches!(
    BareConnection::<Client>::with_buffers(
      Limits::for_client().with_header_table_size(0),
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
  let mut s_cont = [0u8; 256];
  let mut s_hpack_rx = [0u8; 256];
  let mut s_tx = [0u8; 256];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [ArraySlot::<StreamEntry>::EMPTY; 4];

  let mut client = BareConnection::<Client>::with_buffers(
    Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(2),
    BareBuffers::new(
      BareRxBuffers::new(&mut c_rx, &mut cont, &mut hpack_rx),
      BareTxBuffers::new(&mut tx, &mut tx_hpack),
      BareHpackBuffers::decoder_only(&mut dec_b, &mut dec_m),
      &mut streams,
    ),
  )
  .expect("128B bare client");
  let mut server = BareConnection::<Server>::with_buffers(
    Limits::for_server().with_header_table_size(0),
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
  // 200-byte DATA clamps cleanly to 128 - 9 = 119 bytes!
  let sent = client
    .send_data(sid, &[b'x'; 200], false)
    .expect("clamped DATA");
  assert_eq!(sent, 119);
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
    s_wu
      .stream(sid_wu)
      .expect("s")
      .recv_window()
      .pending_update(),
    1024
  );
  // Shrink local INITIAL_WINDOW_SIZE to 1024 -> ACK drops available to 0 and
  // MUST immediately flush the pending 1024-byte WINDOW_UPDATE!
  let smaller = s_wu
    .local_settings()
    .with_initial_window_size(1024)
    .expect("1024");
  s_wu.update_settings(smaller).expect("update_settings");
  pump(&mut s_wu, &mut c_wu, 1024, 1024, &mut cap).expect("s->c settings");
  pump(&mut c_wu, &mut s_wu, 1024, 1024, &mut cap).expect("c->s ack triggers wu");
  assert_eq!(
    s_wu
      .stream(sid_wu)
      .expect("s")
      .recv_window()
      .pending_update(),
    0
  );
  assert_eq!(
    s_wu.stream(sid_wu).expect("s").recv_window().available(),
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
  let win_before = c_ga.conn_send_window().available();
  assert_eq!(c_ga.send_data(s3, &[b'q'; 500], false).expect("500"), 500);
  assert_eq!(c_ga.active_local_streams(), 2);
  // Server sends GOAWAY(1) -> client retires stream 3 and refunds 500 bytes!
  s_ga.go_away(H2Error::NoError, &[]).expect("goaway 1");
  pump(&mut s_ga, &mut c_ga, 1024, 1024, &mut cap).expect("deliver goaway 1");
  assert_eq!(c_ga.active_local_streams(), 1);
  assert!(c_ga.stream(s1).is_some());
  assert!(c_ga.stream(s3).is_none());
  assert_eq!(c_ga.conn_send_window().available(), win_before);
  assert!(matches!(
    c_ga.send_data(s3, b"more", false),
    Err(Error::InvalidState(_))
  ));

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

  // 6. Successful trailer-terminated RPC replenishes rapid_reset_count!
  let (mut c_tr, mut s_tr) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_rapid_resets(1),
    1024,
  );
  // Cancel stream 1 (rapid_reset_count: 0 -> 1).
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
  // Complete stream 3 cleanly with response headers + final trailers (budget: 1 -> 0!).
  let r3 = c_tr
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "grpc.example"),
        (":path", "/3"),
      ],
      true,
    )
    .expect("r3");
  pump(&mut c_tr, &mut s_tr, 1024, 1024, &mut cap).expect("open r3");
  s_tr
    .send_response(r3, &[(":status", "200")], false)
    .expect("resp 3");
  s_tr
    .send_trailers(r3, &[("grpc-status", "0")])
    .expect("trailers 3");
  pump(&mut s_tr, &mut c_tr, 1024, 1024, &mut cap).expect("finish r3");
  // Cancel stream 5 (budget: 0 -> 1 <= 1 -> stays open!).
  let r5 = c_tr
    .send_request(
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "grpc.example"),
        (":path", "/5"),
      ],
      true,
    )
    .expect("r5");
  pump(&mut c_tr, &mut s_tr, 1024, 1024, &mut cap).expect("open r5");
  c_tr.reset_stream(r5, H2Error::Cancel).expect("cancel r5");
  pump(&mut c_tr, &mut s_tr, 1024, 1024, &mut cap).expect("second rst ok after trailer rpc");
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
  let mut c_hpack_rx = [0u8; 256];
  let mut c_tx = [0u8; 128];
  let mut c_tx_hpack = [0u8; 256];
  let mut c_dec_b = [0u8; 4096];
  let mut c_dec_m = [EntryMeta::default(); 128];
  let mut c_streams = [ArraySlot::<StreamEntry>::EMPTY; 2];

  let mut s_rx = vec![0u8; DEFAULT_MAX_FRAME_SIZE as usize];
  let mut s_cont = [0u8; 256];
  let mut s_hpack_rx = [0u8; 256];
  let mut s_tx = [0u8; 128];
  let mut s_tx_hpack = [0u8; 256];
  let mut s_dec_b = [0u8; 4096];
  let mut s_dec_m = [EntryMeta::default(); 128];
  let mut s_streams = [ArraySlot::<StreamEntry>::EMPTY; 2];

  let mut client = BareConnection::<Client>::with_buffers(
    Limits::for_client()
      .with_header_table_size(0)
      .with_max_concurrent_streams(2),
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
      .with_max_concurrent_streams(2),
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
  // Saturate client's 128-byte bare TX buffer completely (128/128 bytes used!).
  assert_eq!(
    client.send_data(sid, &[b'd'; 119], false).expect("119"),
    119
  );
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

  // Forced flush_window_updates under bare TX saturation persists across
  // consume_transmit and flushes sub-threshold 1-byte credit!
  server.release_data(sid, 1).expect("release 1");
  assert_eq!(
    server
      .stream(sid)
      .expect("s")
      .recv_window()
      .pending_update(),
    1
  );
  for i in 0..7u8 {
    server.send_ping([i; 8]).expect("fill srv tx");
  }
  server
    .flush_window_updates()
    .expect("forced flush deferred");
  assert_eq!(
    server
      .stream(sid)
      .expect("s")
      .recv_window()
      .pending_update(),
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
    server
      .stream(sid)
      .expect("s")
      .recv_window()
      .pending_update(),
    0
  );
  assert_eq!(server.conn_recv_window().pending_update(), 0);
}
