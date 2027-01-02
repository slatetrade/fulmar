use core::ops::{Deref, DerefMut};
use std::{vec, vec::Vec};

use super::*;
use crate::{
  DEFAULT_MAX_FRAME_SIZE,
  frame::{
    encode_continuation, encode_data, encode_headers, encode_ping, encode_priority_update,
    encode_push_promise, encode_rst_stream, encode_settings_params, encode_window_update,
  },
  hpack::Encoder as HpackEncoder,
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
  too_large: Vec<HeadersTooLargeItem>,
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
      InboundItem::HeadersTooLarge(item) => {
        self.in_progress.clear();
        self.too_large.push(item);
      }
      // The pieces of a body are joined as long as nothing of another one comes
      // between them.
      InboundItem::Data(d) => match self.data.last_mut() {
        Some((sid, body, ended)) if *sid == d.stream_id() && !*ended => {
          body.extend_from_slice(d.payload());
          *ended = d.end_stream();
        }
        _ => self
          .data
          .push((d.stream_id(), d.payload().to_vec(), d.end_stream())),
      },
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

/// A connection with what its driver has put together for the transport.
struct Driven<Ro: Role> {
  conn: Connection<Ro>,
  out: Vec<u8>,
}

impl<Ro: Role> Driven<Ro> {
  fn new(limits: Limits) -> Self {
    Self {
      conn: Connection::new(limits),
      out: Vec::new(),
    }
  }

  /// Joins the header of a `DATA` frame and its payload, behind all that waits
  /// in the connection, and returns how much of `payload` that took.
  fn send_data(&mut self, sid: StreamId, payload: &[u8], end_stream: bool) -> Result<usize, Error> {
    self.out = drain_tx(self, usize::MAX);
    let start = self.conn.start_data(sid, payload.len(), end_stream)?;
    self.out.extend_from_slice(start.header());
    self.out.extend_from_slice(&payload[..start.len()]);
    Ok(start.len())
  }
}

impl<Ro: Role> Deref for Driven<Ro> {
  type Target = Connection<Ro>;

  fn deref(&self) -> &Self::Target {
    &self.conn
  }
}

impl<Ro: Role> DerefMut for Driven<Ro> {
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.conn
  }
}

/// A connection, with a driver around it or without.
trait Endpoint {
  type Side: Role;

  fn conn(&mut self) -> &mut Connection<Self::Side>;

  /// Takes what goes out in front of all that waits in the connection.
  fn take_out(&mut self) -> Vec<u8>;
}

impl<Ro: Role> Endpoint for Connection<Ro> {
  type Side = Ro;

  fn conn(&mut self) -> &mut Connection<Ro> {
    self
  }

  fn take_out(&mut self) -> Vec<u8> {
    Vec::new()
  }
}

impl<Ro: Role> Endpoint for Driven<Ro> {
  type Side = Ro;

  fn conn(&mut self) -> &mut Connection<Ro> {
    &mut self.conn
  }

  fn take_out(&mut self) -> Vec<u8> {
    core::mem::take(&mut self.out)
  }
}

fn drain_tx(from: &mut impl Endpoint, step: usize) -> Vec<u8> {
  let mut out = from.take_out();
  let conn = from.conn();
  while let Some(tx) = conn.poll_transmit() {
    let take = tx.len().min(step.max(1));
    out.extend_from_slice(&tx.bytes()[..take]);
    conn.consume_transmit(take).expect("consume_transmit");
  }
  out
}

fn pump(
  src: &mut impl Endpoint,
  dst: &mut impl Endpoint,
  tx_step: usize,
  rx_step: usize,
  cap: &mut Captured,
) -> Result<(), Error> {
  let bytes = drain_tx(src, tx_step);
  let dst = dst.conn();
  let mut off = 0usize;
  let chunk = rx_step.max(1);
  while off < bytes.len() {
    let end = off.saturating_add(chunk).min(bytes.len());
    let mut rest = &bytes[off..end];
    while !rest.is_empty() {
      let taken = dst.handle_bytes(rest, |item| cap.push_item(item))?;
      rest = &rest[taken..];
      if !rest.is_empty() {
        // No test drops events that it did not mean to have few places for.
        let places = dst.core.limits.max_events();
        assert!(
          places < crate::limits::DEFAULT_MAX_EVENTS,
          "take the events"
        );
        while dst.poll_event().is_some() {}
      }
    }
    off = end;
  }
  Ok(())
}

fn handshake_pair(
  c_limits: Limits,
  s_limits: Limits,
  chunk: usize,
) -> (Driven<Client>, Driven<Server>) {
  let mut client = Driven::<Client>::new(c_limits);
  let mut server = Driven::<Server>::new(s_limits);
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
    Limits::for_client()
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
    Limits::for_server()
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
    1,
  );

  // Stream 1: POST with Content-Length, body in one frame, request trailers,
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
      .send_data(s1, b"hello world!", false)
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
      .send_data(s1, b"resp-body", false)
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
  let mut c_early = Connection::<Client>::new(Limits::for_client());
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
    Limits::for_server()
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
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
  let mut bad_srv = Connection::<Server>::new(Limits::for_server());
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
fn handle_bytes_before_start_rejected_and_reset_preserves_headers() {
  let mut unstarted = Connection::<Server>::new(Limits::for_server());
  assert!(matches!(
    unstarted.handle_bytes(CLIENT_CONNECTION_PREFACE, |_| {}),
    Err(Error::InvalidState(_))
  ));

  // Client queues HEADERS, then resets stream 1 BEFORE draining TX: HEADERS must
  // stay ahead of RST_STREAM.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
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
  client.reset_stream(sid, H2Error::Cancel).expect("rst");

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
  let tx_len = srv.poll_transmit().expect("both").len();
  assert_eq!(tx_len, 2 * (FRAME_HEADER_LEN + 8));
  srv.consume_transmit(tx_len / 2).expect("consume ack 1");
  // Now 3rd PING fits because pending dropped from 2 -> 1!
  srv.handle_bytes(&pbuf[..pn], |_| {}).expect("ping 3 ok");
  assert!(!srv.is_closed());

  // 2. update_settings clearing max_concurrent_streams emits u32::MAX on wire.
  let limits = Limits::for_server()
    .with_max_concurrent_streams(u32::MAX)
    .with_max_header_list_size(u32::MAX);
  let (mut c2, mut s2) = handshake_pair(Limits::for_client(), limits, 1024);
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
fn a_body_and_its_trailers_arrive_ahead_of_a_reset() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = client.send_request(&POST_REQ, false).expect("req");
  assert_eq!(client.send_data(sid, b"full-body", false).expect("data"), 9);
  client
    .send_trailers(sid, &[("x-done", "yes")])
    .expect("trailers");
  client.reset_stream(sid, H2Error::Cancel).expect("reset");

  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("server receives complete msg");
  assert_eq!(cap.data, vec![(sid, b"full-body".to_vec(), false)]);
  assert_eq!(cap.headers.len(), 2);
  assert!(cap.headers[1].is_trailers);
}

#[test]
fn a_reset_of_the_peer_gives_nothing_back_for_a_started_frame() {
  // The frame is on its way when the RST_STREAM arrives. The peer counts it on
  // the connection, and gives the credit back itself.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut cap = Captured::default();
  let sid = client.send_request(&POST_REQ, false).expect("post");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  let whole = client.conn_send_window();
  assert_eq!(client.send_data(sid, &[b'a'; 1000], false), Ok(1000));
  server.reset_stream(sid, H2Error::Cancel).expect("reset");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  assert_eq!(client.conn_send_window(), whole - 1000);
  assert_eq!(client.send_data(sid, b"more", false), Err(Error::Closed));

  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("a late frame");
  assert!(cap.data.is_empty());
  server.flush_window_updates().expect("flush");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  assert_eq!(client.conn_send_window(), whole);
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
fn round3_regressions_pre_ack_priority_settings_wu_goaway_retire_and_trailers_budget() {
  // 1. Pre-ACK pipelined PRIORITY_UPDATEs (1 and 3) on server configured with
  // max_concurrent_streams = 1 succeed before peer ACKs server SETTINGS.
  let mut c_pipe = Connection::<Client>::new(Limits::for_client());
  let mut s_pipe = Connection::<Server>::new(Limits::for_server().with_max_concurrent_streams(1));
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

  // 3. Received GOAWAY(1) retires excluded local stream 3 and rejects further
  // writes. The octets of its DATA are on their way, and stay taken.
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
  // Server sends GOAWAY(1) -> client retires stream 3.
  s_ga.go_away(H2Error::NoError, &[]).expect("goaway 1");
  pump(&mut s_ga, &mut c_ga, 1024, 1024, &mut cap).expect("deliver goaway 1");
  assert_eq!(c_ga.active_local_streams(), 1);
  assert!(c_ga.stream(s1).is_some());
  assert!(c_ga.stream(s3).is_none());
  assert_eq!(c_ga.conn_send_window_available(), win_before - 500);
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

  // 5. As many PINGs in flight as may be + begin_graceful_shutdown(FRESH) still
  // completes Phase 2 on FRESH's ACK!
  let (mut c_p, mut s_p) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  for i in 0..16u8 {
    s_p.send_ping([i; 8]).expect("ping");
  }
  assert_eq!(s_p.send_ping([16; 8]), Err(Error::WouldBlock));
  s_p
    .begin_graceful_shutdown(*b"FRESHSHU")
    .expect("shutdown after 16 pings");
  pump(&mut s_p, &mut c_p, 4096, 4096, &mut cap).expect("deliver 16 pings + phase 1");
  pump(&mut c_p, &mut s_p, 4096, 4096, &mut cap).expect("deliver all 17 ping acks");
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
fn server_without_ack(limits: Limits) -> Connection<Server> {
  let mut srv = Connection::<Server>::new(limits);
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
    Limits::for_server()
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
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
  // It stopped taking frames when its events were full.
  assert_eq!(srv2.core.events.queued.len(), srv2.core.limits.max_events());
}

#[test]
fn oversized_header_list_opens_its_stream_and_keeps_hpack_synced() {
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
    .expect("an oversized list ends nothing");
  assert!(!srv.is_closed());
  assert!(cap1.headers.is_empty());
  assert!(cap1.rejected.is_empty());
  assert_eq!(cap1.too_large, [HeadersTooLargeItem::new(s1, true)]);
  assert_eq!(srv.active_peer_streams(), 1);
  assert!(srv.poll_event().is_none());
  assert!(srv.poll_transmit().is_none());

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
  let mut entries = 0;
  while let Some((name, _)) = server.core.hpack_decoder.table_entry(entries) {
    assert_ne!(name, b"x-api-key");
    assert_ne!(name, b"authorization");
    entries += 1;
  }
  assert!(entries > 0);
}

#[test]
fn a_head_is_walked_once() {
  use core::cell::Cell;

  struct Once(Cell<u32>);
  impl Headers for Once {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
      self.0.set(self.0.get() + 1);
      for (name, value) in GET_REQ {
        f(HeaderField::new(name.as_bytes(), value.as_bytes()));
      }
      Ok(())
    }
  }

  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let head = Once(Cell::new(0));
  client.send_request(&head, true).expect("request");
  assert_eq!(head.0.get(), 1);
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 1);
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
    Limits::for_client()
      .with_max_header_list_size(1 << 20)
      .with_max_outbound_octets(1 << 20),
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
  // RFC 9113 §8.1: RST_STREAM(NO_ERROR) behind a complete response asks the
  // client to stop sending, and takes nothing of the response away.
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
fn ping_ack_window_update_and_rst_stream_jump_ahead_of_queued_heads() {
  // PING ACK and WINDOW_UPDATE go right behind the frame that has gone in part.
  // RST_STREAM passes the HEADERS of other streams, and stays behind its own.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 16_384);
  let open = client.send_request(&POST_REQ, false).expect("open");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("open");
  let _ = drain_tx(&mut client, usize::MAX);

  // Five heads wait, and the transport has taken an octet of the first.
  let queued: Vec<StreamId> = (0..5)
    .map(|_| client.send_request(&POST_REQ, false).expect("head"))
    .collect();
  let mut wire = client.poll_transmit().expect("five heads").bytes()[..1].to_vec();
  client.consume_transmit(1).expect("one octet");

  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"URGENT01", false, &mut ping).expect("ping");
  client.handle_bytes(&ping[..n], |_| {}).expect("ping");
  client.grant_connection_window(1024).expect("grant");
  client.reset_stream(open, H2Error::Cancel).expect("open");
  client
    .reset_stream(queued[2], H2Error::Cancel)
    .expect("queued");

  wire.extend_from_slice(&drain_tx(&mut client, usize::MAX));
  let frames = frame_headers(&wire);
  let order: Vec<(FrameType, StreamId)> = frames
    .iter()
    .map(|h| (h.frame_type(), h.stream_id()))
    .collect();
  assert_eq!(
    order,
    [
      (FrameType::Headers, queued[0]),
      (FrameType::Ping, StreamId::ZERO),
      (FrameType::WindowUpdate, StreamId::ZERO),
      (FrameType::RstStream, open),
      (FrameType::Headers, queued[1]),
      (FrameType::Headers, queued[2]),
      (FrameType::RstStream, queued[2]),
      (FrameType::Headers, queued[3]),
      (FrameType::Headers, queued[4]),
    ]
  );
}

/// A server that has answered the 128 requests of a client that does not read:
/// the heads wait, about 62,000 of the 65,536 octets that they may have, and the
/// transport has taken an octet of the first. Returns that octet too.
fn server_whose_client_does_not_read() -> (Driven<Server>, u8) {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 16_384);
  let streams: Vec<StreamId> = (0..crate::limits::DEFAULT_MAX_CONCURRENT_STREAMS)
    .map(|_| client.send_request(&GET_REQ, true).expect("get"))
    .collect();
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s");
  let fill = [b'~'; 470];
  let head = [
    HeaderField::new(b":status", b"200"),
    HeaderField::never_indexed(b"x-fill", &fill),
  ];
  for sid in streams {
    server
      .send_response(sid, &head.as_slice(), false)
      .expect("head");
  }
  let first = server.poll_transmit().expect("heads").bytes()[0];
  server.consume_transmit(1).expect("one octet");
  (server, first)
}

/// Until the transport takes more, frames in front move what our own frames may
/// have, and once more all that waits.
fn assert_moved_within_the_budget(server: &Connection<Server>) {
  let own = server.core.limits.max_outbound_octets();
  let moved = server.core.tx.moved_octets();
  assert!(moved > own, "the budget was not used up: {moved}");
  let most = own + server.core.tx.queued_octets();
  assert!(moved <= most, "{moved} octets moved, {most} at most");
}

/// Drains what waits behind `first`, and counts its heads and its frames of `ty`.
fn heads_and(server: &mut Driven<Server>, first: u8, ty: FrameType) -> (usize, usize) {
  let mut wire = vec![first];
  wire.extend_from_slice(&drain_tx(server, usize::MAX));
  let frames = frame_headers(&wire);
  let count = |ty: FrameType| frames.iter().filter(|h| h.frame_type() == ty).count();
  (count(FrameType::Headers), count(ty))
}

#[test]
fn pings_move_what_waits_no_further_than_the_budget() {
  let (mut server, first) = server_whose_client_does_not_read();
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"AGAIN&AG", false, &mut ping).expect("ping");
  for _ in 0..1_024 {
    assert_eq!(server.handle_bytes(&ping[..n], |_| {}), Ok(n));
    while server.poll_event().is_some() {}
  }
  assert_moved_within_the_budget(&server);
  assert_eq!(heads_and(&mut server, first, FrameType::Ping), (128, 1_024));
}

#[test]
fn what_the_transport_takes_gives_the_budget_back() {
  let (mut server, _) = server_whose_client_does_not_read();
  let own = server.core.limits.max_outbound_octets();
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"AGAIN&AG", false, &mut ping).expect("ping");
  while server.core.tx.moved_octets() <= own {
    server.handle_bytes(&ping[..n], |_| {}).expect("ping");
  }
  let moved = server.core.tx.moved_octets();

  // A peer that takes one octet at a time makes nothing move.
  for taken in 1..=9 {
    assert!(server.poll_transmit().is_some());
    server.consume_transmit(1).expect("one octet");
    server.handle_bytes(&ping[..n], |_| {}).expect("ping");
    assert_eq!(server.core.tx.moved_octets(), moved - taken);
  }

  // When as much is gone as has moved above the budget, a frame goes in front again.
  let rest = moved - 9 - own;
  assert!(rest <= server.poll_transmit().expect("heads").bytes().len());
  server.consume_transmit(rest).expect("the rest");
  server.handle_bytes(&ping[..n], |_| {}).expect("ping");
  assert!(server.core.tx.moved_octets() > own);
}

/// What a head takes beside its strings, with the largest numbers that there can be.
#[test]
fn the_bound_of_a_head_holds_for_the_largest_numbers() {
  let octets = |number, prefix| crate::hpack::int::encoded_len(number, prefix).expect("octets");
  let largest_table = u64::from(u32::MAX);
  assert!(2 * octets(largest_table, 5) <= MOST_BESIDE_ITS_FIELDS);
  let entries = largest_table / ENTRY_OVERHEAD as u64 + 61;
  let longest = (1 << 56) - 1;
  assert!(octets(entries, 4) + 2 * octets(longest, 7) <= MOST_BESIDE_A_FIELD);
}

/// The head pays, in one step or in two. The header of the `DATA` frame never waits here.
#[test]
fn a_whole_response_gives_the_budget_back_too() {
  let fill = [b'~'; 400];
  let head = [
    HeaderField::new(b":status", b"200"),
    HeaderField::never_indexed(b"x-fill", &fill),
  ];
  let left = [false, true].map(|is_whole| {
    let (mut client, mut server) =
      handshake_pair(Limits::for_client(), Limits::for_server(), 16_384);
    let first = client.send_request(&GET_REQ, true).expect("get");
    let second = client.send_request(&GET_REQ, true).expect("get");
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s");
    server.send_response(first, &head, false).expect("head");
    for _ in 0..8 {
      client.send_ping(*b"AGAIN&AG").expect("ping");
    }
    pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s");
    drain_tx(&mut server, usize::MAX);
    let before = server.core.tx.moved_octets();

    let mut front = 0;
    if is_whole {
      let sent = server.send_whole_response(second, &head, max_head_len(416, 2), 300, |run| {
        front = run.len();
        true
      });
      sent.expect("whole");
    } else {
      server.send_response(second, &head, false).expect("head");
      front = drain_tx(&mut server, usize::MAX).len() + FRAME_HEADER_LEN;
      assert_eq!(server.send_data(second, &[b'~'; 300], true), Ok(300));
    }
    assert!(server.stream(second).is_none());
    let left = server.core.tx.moved_octets();
    assert_eq!(left, before - (front - FRAME_HEADER_LEN));
    (front, left)
  });
  assert_eq!(left[0], left[1]);
}

#[test]
fn window_updates_move_what_waits_no_further_than_the_budget() {
  let (mut server, first) = server_whose_client_does_not_read();
  for _ in 0..64 {
    server.grant_connection_window(1).expect("64 may wait");
  }
  assert_moved_within_the_budget(&server);
  assert_eq!(
    heads_and(&mut server, first, FrameType::WindowUpdate),
    (128, 64)
  );
}

#[test]
fn refused_streams_move_what_waits_no_further_than_the_budget() {
  // 128 streams are open, and the client opens 256 more.
  let (mut server, first) = server_whose_client_does_not_read();
  for i in 128..384u32 {
    let request = raw_get(1 + 2 * i, true);
    assert_eq!(server.handle_bytes(&request, |_| {}), Ok(request.len()));
    while server.poll_event().is_some() {}
  }
  assert_eq!(server.active_peer_streams(), 128);
  assert_moved_within_the_budget(&server);
  assert_eq!(
    heads_and(&mut server, first, FrameType::RstStream),
    (128, 256)
  );
}

#[test]
fn what_waits_behind_for_the_budget_arrives_once_and_in_order() {
  let limits = Limits::for_client().with_max_outbound_octets(2_000);
  let (mut client, mut server) = handshake_pair(limits, Limits::for_server(), 16_384);
  let open = client.send_request(&POST_REQ, false).expect("open");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("open");

  // Five heads of about 300 octets wait, and the transport has taken an octet.
  let fill = [b'~'; 280];
  let head = [
    HeaderField::new(b":method", b"POST"),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"a.example"),
    HeaderField::new(b":path", b"/"),
    HeaderField::never_indexed(b"x-fill", &fill),
  ];
  let queued: Vec<StreamId> = (0..5)
    .map(|_| client.send_request(&head.as_slice(), false).expect("head"))
    .collect();
  let mut wire = vec![client.poll_transmit().expect("heads").bytes()[0]];
  client.consume_transmit(1).expect("one octet");

  // Two answers go in front, and each moves four heads: that is the budget.
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"FROMPEER", false, &mut ping).expect("ping");
  for _ in 0..4 {
    client.handle_bytes(&ping[..n], |_| {}).expect("ping");
  }
  client
    .grant_stream_window(queued[4], 1)
    .expect("queued stream");
  client.grant_connection_window(1).expect("connection");
  client
    .reset_stream(queued[2], H2Error::Cancel)
    .expect("queued stream");
  client.grant_stream_window(open, 1).expect("open stream");
  client
    .reset_stream(open, H2Error::Cancel)
    .expect("open stream");
  // One more octet does not bring the budget back, so the next answer goes behind.
  wire.push(client.poll_transmit().expect("all").bytes()[0]);
  client.consume_transmit(1).expect("one more");
  client.handle_bytes(&ping[..n], |_| {}).expect("ping");
  wire.extend_from_slice(&drain_tx(&mut client, usize::MAX));

  let order: Vec<(FrameType, StreamId)> = frame_headers(&wire)
    .iter()
    .map(|h| (h.frame_type(), h.stream_id()))
    .collect();
  let zero = StreamId::ZERO;
  assert_eq!(
    order,
    [
      (FrameType::Headers, queued[0]),
      (FrameType::Ping, zero),
      (FrameType::Ping, zero),
      (FrameType::Headers, queued[1]),
      (FrameType::Headers, queued[2]),
      (FrameType::Headers, queued[3]),
      (FrameType::Headers, queued[4]),
      (FrameType::Ping, zero),
      (FrameType::Ping, zero),
      (FrameType::WindowUpdate, queued[4]),
      (FrameType::WindowUpdate, zero),
      (FrameType::RstStream, queued[2]),
      (FrameType::WindowUpdate, open),
      (FrameType::RstStream, open),
      (FrameType::Ping, zero),
    ]
  );

  // The peer takes all of it.
  let mut cap = Captured::default();
  assert_eq!(
    server.handle_bytes(&wire, |item| cap.push_item(item)),
    Ok(wire.len())
  );
  assert_eq!(cap.headers.len(), 5);
  // A stream that the peer reset has its place until the event is taken.
  while server.poll_event().is_some() {}
  assert!(server.stream(open).is_none());
  assert!(server.stream(queued[2]).is_none());
  assert_eq!(server.active_peer_streams(), 4);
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
fn encoder_table_size_is_independent_of_the_header_table_size() {
  // `header_table_size(0)` does not disable outbound encoder indexing when
  // encoder_table_size is set independently.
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
  assert!(client.core.hpack_encoder.table_len() > 0);
}

#[test]
fn heap_buffers_shrink_to_4kib_after_large_exchange() {
  // Large split frames, CONTINUATION blocks, and the send queue grow heap buffers
  // during processing and shrink them back to <= 4 KiB once idle.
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
  assert!(client.heap_tx_capacity() > 10_000);

  // Feed across 512-byte reads so both rx_payload (split frames) and
  // continuation (HEADERS + CONTINUATION) grow past 4 KiB. Both shrink back at
  // once, also while a stream is open.
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 512, &mut cap).expect("c->s big headers");
  assert_eq!(cap.headers.len(), 1);
  let kept = client.heap_tx_capacity();
  assert!(
    kept <= crate::block::MOST_IDLE,
    "the send queue kept {kept}"
  );
  assert!(server.stream(sid).is_some());
  let kept = server.heap_rx_payload_capacity();
  assert!(
    kept <= crate::block::MOST_IDLE,
    "rx_payload stayed pinned at {kept}"
  );
  assert!(
    server.heap_continuation_capacity() <= crate::block::MOST_IDLE,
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
    "a DATA frame split over 24 reads does not touch the buffer"
  );
  assert_eq!(cap.data, vec![(sid, big_body, true)]);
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
  let mut srv_pre = Connection::<Server>::new(Limits::for_server());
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
    let mut client = Driven::<Client>::new(Limits::for_client());
    client.start().expect("client start");
    let server_limits = if case == 1 {
      Limits::for_server().with_max_concurrent_streams(0)
    } else {
      Limits::for_server()
    };
    let mut server = Connection::<Server>::new(server_limits);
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
  let mut client = Connection::<Client>::new(Limits::for_client());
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
  // over it do not count as stream errors the peer caused.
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
      .expect("an over-limit list ends nothing");
    assert_eq!(cap.too_large, [HeadersTooLargeItem::new(sid, true)]);
    srv
      .send_response(sid, &[(":status", "431")], true)
      .expect("431");
    let _ = drain_tx(&mut srv, usize::MAX);
  }
  assert_eq!(srv.active_peer_streams(), 0);
  assert!(!srv.is_closed());
}

/// A server whose stream 1 has one octet of receive window left (65,534 unread
/// octets) and whose stream 3 is open, with all its output taken.
fn server_with_one_octet_left() -> (Driven<Server>, StreamId, StreamId) {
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
fn feed_ping_and_settings(server: &mut Connection<Server>) {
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

#[test]
fn credit_released_while_64_window_updates_wait_goes_out_as_the_transport_drains() {
  // Credit that no WINDOW_UPDATE can carry yet stays pending, on the connection
  // as on the stream, and goes out by itself once the transport takes our
  // output: credit over the threshold, and after `flush_window_updates` any.
  for (threshold, flush) in [(1u32, false), (32_768, true)] {
    let (mut client, mut server) = handshake_pair(
      Limits::for_client(),
      Limits::for_server()
        .with_stream_update_threshold(threshold)
        .with_connection_update_threshold(threshold),
      1024,
    );
    let sid = client.send_request(&POST_REQ, false).expect("post");
    assert_eq!(client.send_data(sid, b"12345678", false).expect("data"), 8);
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");

    for _ in 0..64 {
      server.grant_connection_window(1).expect("grant");
    }
    let available = server.conn_recv_window_available();
    assert_eq!(server.grant_connection_window(1024), Err(Error::WouldBlock));
    assert_eq!(server.conn_recv_window_available(), available);

    server.release_data(sid, 8).expect("release");
    if flush {
      server.flush_window_updates().expect("flush");
    }
    assert_eq!(server.core.tx.queued_window_updates(), 64);
    assert_eq!(server.conn_recv_window_pending_update(), 8);
    assert_eq!(server.conn_recv_window_available(), available);
    let stream = server.stream(sid).expect("stream");
    assert_eq!(stream.recv_window_pending_update(), 8);

    let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
    let updates = |id: StreamId| {
      frames
        .iter()
        .filter(|h| h.frame_type() == FrameType::WindowUpdate && h.stream_id() == id)
        .count()
    };
    assert_eq!(updates(StreamId::ZERO), 65);
    assert_eq!(updates(sid), 1);
    assert_eq!(server.conn_recv_window_pending_update(), 0);
    assert_eq!(server.conn_recv_window_available(), available + 8);
    let stream = server.stream(sid).expect("stream");
    assert_eq!(stream.recv_window_pending_update(), 0);
  }
}

#[test]
fn a_full_send_queue_refuses_our_heads_and_takes_the_peers_frames() {
  // With as many header blocks queued as `max_outbound_frames` allows, a further
  // one of ours is refused and leaves no trace, while every frame of the peer is
  // taken and answered.
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_outbound_frames(2),
    Limits::for_server(),
    1024,
  );
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut s_cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut s_cap).expect("c->s");
  for _ in 0..2 {
    client.send_request(&GET_REQ, true).expect("queued");
  }
  let conn_window = client.conn_send_window();
  let stream = client.stream(sid).expect("stream");
  assert_eq!(client.send_request(&GET_REQ, true), Err(Error::WouldBlock));
  assert_eq!(
    client.send_trailers(sid, &[("x-end", "1")]),
    Err(Error::WouldBlock)
  );
  assert_eq!(client.start_data(sid, 7, false), Err(Error::WouldBlock));
  assert_eq!(client.conn_send_window(), conn_window);
  assert_eq!(client.stream(sid), Some(stream));
  assert_eq!(client.active_local_streams(), 3);

  let mut flight = Vec::new();
  let mut buf = [0u8; 64];
  let n = encode_window_update(StreamId::ZERO, 1024, &mut buf).expect("wu");
  flight.extend_from_slice(&buf[..n]);
  let n = encode_ping(b"INBOUNDP", false, &mut buf).expect("ping");
  flight.extend_from_slice(&buf[..n]);
  let n = encode_headers(sid, &[0x88], false, true, None, &mut buf).expect("200");
  flight.extend_from_slice(&buf[..n]);
  let mut c_cap = Captured::default();
  assert_eq!(
    client.handle_bytes(&flight, |item| c_cap.push_item(item)),
    Ok(flight.len())
  );
  assert_eq!(client.conn_send_window(), conn_window + 1024);
  assert_eq!(c_cap.headers.len(), 1);
  assert_eq!(c_cap.headers[0].meta.status_code(), Some(200));

  let frames = frame_headers(&drain_tx(&mut client, usize::MAX));
  assert!(has_ack(&frames, FrameType::Ping));
  assert_eq!(
    frames
      .iter()
      .filter(|h| h.frame_type() == FrameType::Headers)
      .count(),
    2
  );
  // The refused request took no stream identifier.
  assert_eq!(
    client.send_request(&GET_REQ, true),
    Ok(StreamId::new(7).expect("7"))
  );
}

#[test]
fn idle_priorities_and_open_streams_share_the_acknowledged_limit() {
  // RFC 9218 §7.1: under the default limit of 128 one open request leaves room
  // for 127 prioritized idle streams, and the next one is a PROTOCOL_ERROR.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  client.send_request(&POST_REQ, false).expect("open");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  let mut pu = [0u8; FRAME_HEADER_LEN + 7];
  for i in 1..128u32 {
    let id = StreamId::new(1 + i * 2).expect("odd");
    let n = encode_priority_update(id, b"u=1", &mut pu).expect("pu");
    server.handle_bytes(&pu[..n], |_| {}).expect("within 128");
  }
  let over = StreamId::new(257).expect("257");
  let n = encode_priority_update(over, b"u=1", &mut pu).expect("pu");
  assert_eq!(
    server.handle_bytes(&pu[..n], |_| {}),
    Err(Error::Protocol(H2Error::ProtocolError))
  );
}

#[test]
fn data_past_the_declared_length_resets_its_stream_alone() {
  // RFC 9113 §8.1.1: the body is malformed, so the stream ends and the
  // connection goes on. `Event::StreamError` alone reports it.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = client
    .send_request(
      &[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "length.example"),
        (":path", "/"),
        ("content-length", "1"),
      ],
      false,
    )
    .expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  while server.poll_event().is_some() {}

  let mut frame = [0u8; FRAME_HEADER_LEN + 5];
  let n = encode_data(sid, b"12345", true, &mut frame).expect("data");
  assert_eq!(
    server.handle_bytes(&frame[..n], |item| cap.push_item(item)),
    Ok(n)
  );
  assert!(cap.data.is_empty());
  assert!(cap.rejected.is_empty());
  assert!(!server.is_closed());
  assert!(matches!(
    server.poll_event(),
    Some(Event::StreamError(e)) if e.stream_id() == sid && e.error_code() == H2Error::ProtocolError
  ));
  let wire = drain_tx(&mut server, usize::MAX);
  let (_, raw) = crate::frame::decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("frame");
  assert!(matches!(
    raw,
    RawFrame::RstStream(r) if r.stream_id() == sid && r.error_code() == H2Error::ProtocolError
  ));
}

#[test]
fn a_connection_error_is_reported_after_every_event_before_it() {
  let (_client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  while server.poll_event().is_some() {}
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let n = encode_window_update(StreamId::ZERO, 1, &mut wu).expect("wu");
  for _ in 0..3 {
    assert_eq!(server.handle_bytes(&wu[..n], |_| {}), Ok(n));
  }
  // The header of a DATA frame of 16,385 octets, one over our limit.
  let too_long = [0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
  assert_eq!(
    server.handle_bytes(&too_long, |_| {}),
    Err(Error::Protocol(H2Error::FrameSizeError))
  );
  for _ in 0..3 {
    assert!(matches!(server.poll_event(), Some(Event::WindowUpdate(_))));
  }
  assert!(matches!(
    server.poll_event(),
    Some(Event::ConnError(e)) if e.error_code() == H2Error::FrameSizeError
  ));
  assert!(server.poll_event().is_none());
}

#[test]
fn no_request_opens_after_the_peers_goaway() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  server.go_away(H2Error::NoError, &[]).expect("goaway");
  let mut cap = Captured::default();
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  assert_eq!(client.send_request(&GET_REQ, true), Err(Error::GoingAway));
  assert!(client.poll_transmit().is_none());
  assert!(!client.is_closed());
}

/// Raises our own windows until 64 `WINDOW_UPDATE` frames wait.
fn fill_with_window_updates<Ro: Role>(conn: &mut Connection<Ro>, sid: StreamId) {
  for i in 0..64 {
    if i % 2 == 0 {
      conn.grant_connection_window(1).expect("connection grant");
    } else {
      conn.grant_stream_window(sid, 1).expect("stream grant");
    }
  }
  assert_eq!(conn.core.tx.queued_window_updates(), 64);
}

/// The position in `frames` of the first frame of this type on `sid`.
fn position(frames: &[FrameHeader], ty: FrameType, sid: StreamId) -> usize {
  frames
    .iter()
    .position(|h| h.frame_type() == ty && h.stream_id() == sid)
    .unwrap_or_else(|| panic!("no {ty:?} on {sid:?}"))
}

#[test]
fn start_data_waits_for_the_queue() {
  // Whatever waits for transmission has to go first, also what is left of a
  // frame. Until then nothing changes.
  for case in 0..4 {
    let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
    let sid = client.send_request(&POST_REQ, false).expect("post");
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
    match case {
      0 => {
        let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
        let n = encode_ping(b"ANSWERME", false, &mut ping).expect("ping");
        client.handle_bytes(&ping[..n], |_| {}).expect("ping");
      }
      1 => {
        client.send_request(&GET_REQ, true).expect("get");
      }
      2 => client.grant_connection_window(1).expect("grant"),
      _ => {
        client.send_ping(*b"HALFSENT").expect("ping");
        assert!(client.poll_transmit().is_some());
        client.consume_transmit(16).expect("all but one octet");
      }
    }
    let conn_window = client.conn_send_window();
    let stream = client.stream(sid).expect("stream");
    assert_eq!(
      client.start_data(sid, 100, true),
      Err(Error::WouldBlock),
      "case {case}"
    );
    assert_eq!(client.conn_send_window(), conn_window);
    assert_eq!(client.stream(sid), Some(stream));

    let _ = drain_tx(&mut client, usize::MAX);
    let start = client.start_data(sid, 100, true).expect("start_data");
    assert_eq!((start.len(), start.end_stream()), (100, true));
    assert!(!start.is_empty());
    assert_eq!(client.conn_send_window(), conn_window - 100);
  }
}

#[test]
fn a_started_frame_survives_a_reset() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");

  let start = client.start_data(sid, 1000, false).expect("start_data");
  client.reset_stream(sid, H2Error::Cancel).expect("reset");
  let mut wire = start.header().to_vec();
  wire.extend_from_slice(&[b's'; 1000]);
  wire.extend_from_slice(&drain_tx(&mut client, usize::MAX));
  let frames = frame_headers(&wire);
  assert_eq!(frames.len(), 2);
  assert_eq!(frames[0].frame_type(), FrameType::Data);
  assert_eq!(frames[1].frame_type(), FrameType::RstStream);

  server
    .handle_bytes(&wire, |item| cap.push_item(item))
    .expect("DATA, then RST_STREAM");
  assert_eq!(cap.data, vec![(sid, vec![b's'; 1000], false)]);
  while server.poll_event().is_some() {}
  server.flush_window_updates().expect("flush");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  let whole = i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE);
  assert_eq!(server.conn_recv_window_available(), whole);
  assert_eq!(client.conn_send_window(), whole);
}

#[test]
fn a_window_update_waits_for_its_own_headers() {
  // RFC 9113 §5.1: before its HEADERS a stream is idle for the peer, and a
  // WINDOW_UPDATE for an idle stream is a connection error. The peer here is a
  // real one, so it would say so.
  let long = std::string::String::from_utf8(vec![b'~'; 20_000]).expect("ascii");
  for (big_head, half_sent) in [(false, false), (false, true), (true, false), (true, true)] {
    let (mut client, mut server) = handshake_pair(
      Limits::for_client(),
      Limits::for_server().with_max_header_list_size(64 * 1024),
      16_384,
    );
    let mut cap = Captured::default();
    // The head of another request in front, unless ours is on its way already,
    // and one behind.
    if !half_sent {
      client.send_request(&GET_REQ, true).expect("in front");
    }
    let mut head = POST_REQ.to_vec();
    if big_head {
      head.push(("x-long", long.as_str()));
    }
    let sid = client.send_request(&head.as_slice(), false).expect("post");
    let mut wire = Vec::new();
    if half_sent {
      wire.extend_from_slice(&client.poll_transmit().expect("HEADERS").bytes()[..5]);
      client.consume_transmit(5).expect("half of HEADERS");
    }
    client.send_request(&GET_REQ, true).expect("behind");
    client.grant_stream_window(sid, 1000).expect("grant");
    client.send_data(sid, b"own", false).expect("DATA");
    wire.extend_from_slice(&drain_tx(&mut client, usize::MAX));

    let frames = frame_headers(&wire);
    let head_end = if big_head {
      position(&frames, FrameType::Continuation, sid)
    } else {
      position(&frames, FrameType::Headers, sid)
    };
    let update = position(&frames, FrameType::WindowUpdate, sid);
    assert_eq!(update, head_end + 1);
    assert_eq!(position(&frames, FrameType::Data, sid), update + 2);

    server
      .handle_bytes(&wire, |item| cap.push_item(item))
      .expect("the peer knows the stream");
    assert_eq!(
      server.stream(sid).expect("open").send_window(),
      i64::from(DEFAULT_INITIAL_WINDOW_SIZE) + 1000
    );
  }
}

#[test]
fn a_window_update_waits_for_no_response_and_no_trailers() {
  // The peer knows the stream before any of these, so the upload goes on at
  // once, whatever waits.
  fn kinds(from: &mut impl Endpoint) -> Vec<FrameType> {
    let frames = frame_headers(&drain_tx(from, usize::MAX));
    frames.iter().map(|h| h.frame_type()).collect()
  }
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut cap = Captured::default();
  let other = client.send_request(&GET_REQ, true).expect("other");
  let sid = client.send_request(&POST_REQ, false).expect("post");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  let head = [(":status", "200")];
  let end = [("x-end", "1")];

  server.send_response(other, &head, true).expect("other");
  server.send_response(sid, &head, false).expect("200");
  server.grant_stream_window(sid, 1).expect("grant");
  assert_eq!(
    kinds(&mut server),
    [
      FrameType::WindowUpdate,
      FrameType::Headers,
      FrameType::Headers
    ]
  );

  server.send_trailers(sid, &end).expect("trailers");
  server.grant_stream_window(sid, 1).expect("grant");
  assert_eq!(
    kinds(&mut server),
    [FrameType::WindowUpdate, FrameType::Headers]
  );

  client.send_trailers(sid, &end).expect("trailers");
  client.grant_stream_window(sid, 1).expect("grant");
  assert_eq!(
    kinds(&mut client),
    [FrameType::WindowUpdate, FrameType::Headers]
  );
}

#[test]
fn a_reset_goes_behind_its_window_update() {
  // RST_STREAM ends the stream for the peer, and so it comes last, also where
  // it passes the head of another stream.
  for opened in [true, false] {
    let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
    let mut cap = Captured::default();
    let sid = client.send_request(&POST_REQ, false).expect("post");
    if opened {
      pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
    }
    let other = client.send_request(&GET_REQ, true).expect("other");
    client.grant_stream_window(sid, 1000).expect("grant");
    client.reset_stream(sid, H2Error::Cancel).expect("reset");
    let wire = drain_tx(&mut client, usize::MAX);
    let frames = frame_headers(&wire);
    let update = position(&frames, FrameType::WindowUpdate, sid);
    let reset = position(&frames, FrameType::RstStream, sid);
    assert_eq!(reset, update + 1);
    assert!(reset < position(&frames, FrameType::Headers, other));
    server
      .handle_bytes(&wire, |item| cap.push_item(item))
      .expect("the peer takes all of it");
  }
}

#[test]
fn grants_are_refused_where_nothing_can_come() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let mut cap = Captured::default();
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let ended = client.send_request(&GET_REQ, true).expect("get");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");

  let idle = StreamId::new(99).expect("99");
  assert!(matches!(
    server.grant_stream_window(idle, 1),
    Err(Error::InvalidState(_))
  ));
  assert!(matches!(
    server.grant_stream_window(StreamId::ZERO, 1),
    Err(Error::InvalidState(_))
  ));
  // The peer has ended this one.
  assert!(matches!(
    server.grant_stream_window(ended, 1),
    Err(Error::InvalidState(_))
  ));
  server
    .send_response(ended, &[(":status", "204")], true)
    .expect("204");
  let _ = drain_tx(&mut server, usize::MAX);
  assert_eq!(server.grant_stream_window(ended, 1), Err(Error::Closed));

  let most = crate::MAX_WINDOW_SIZE - DEFAULT_INITIAL_WINDOW_SIZE;
  for increment in [0, most + 1, u32::MAX] {
    assert!(matches!(
      server.grant_stream_window(sid, increment),
      Err(Error::InvalidState(_))
    ));
  }
  assert!(server.poll_transmit().is_none());
  assert_eq!(
    server.stream(sid).expect("open").recv_window_available(),
    i64::from(DEFAULT_INITIAL_WINDOW_SIZE)
  );
  server.grant_stream_window(sid, most).expect("up to 2^31-1");
  assert_eq!(
    server.stream(sid).expect("open").recv_window_available(),
    i64::from(crate::MAX_WINDOW_SIZE)
  );
}

#[test]
fn discarded_data_gives_the_stream_nothing() {
  // Both windows are 65,535 octets, so that one stream can take all of the
  // connection's.
  let whole = DEFAULT_INITIAL_WINDOW_SIZE;
  let limits = Limits::for_server()
    .with_connection_window_size(whole)
    .expect("window");
  let (mut client, mut server) = handshake_pair(Limits::for_client(), limits, 16_384);
  let mut cap = Captured::default();
  let s1 = client.send_request(&POST_REQ, false).expect("s1");
  let s3 = client.send_request(&POST_REQ, false).expect("s3");
  let fill = |client: &mut Driven<Client>, server: &mut Driven<Server>, sid, len| {
    let body = vec![b'f'; len];
    let mut sent = 0usize;
    while sent < len {
      sent += client.send_data(sid, &body[sent..], false).expect("DATA");
      pump(client, server, 16_384, 16_384, &mut Captured::default()).expect("c->s");
    }
  };
  fill(&mut client, &mut server, s1, whole as usize);

  // Too many octets, or a stream that never was: as `release_data`.
  assert!(matches!(
    server.discard_data(s1, whole + 1),
    Err(Error::InvalidState(_))
  ));
  assert!(matches!(
    server.discard_data(StreamId::new(99).expect("99"), 1),
    Err(Error::InvalidState(_))
  ));
  assert_eq!(server.conn_recv_window_unconsumed(), u64::from(whole));

  server.discard_data(s1, whole).expect("discard");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  let stream = server.stream(s1).expect("s1");
  assert_eq!(stream.recv_window_available(), 0);
  assert_eq!(stream.recv_window_unconsumed(), 0);
  assert_eq!(stream.recv_window_pending_update(), 0);
  assert_eq!(
    client.send_data(s1, b"more", false),
    Err(Error::FlowControlBlocked)
  );
  assert_eq!(client.conn_send_window_available(), whole);

  // The other stream has all of the connection's window. Of what it sends, a
  // part is read and a part is not.
  fill(&mut client, &mut server, s3, whole as usize);
  server.release_data(s3, 40_000).expect("release");
  server.discard_data(s3, whole - 40_000).expect("discard");
  server.flush_window_updates().expect("flush");
  pump(&mut server, &mut client, 1024, 1024, &mut cap).expect("s->c");
  assert_eq!(client.conn_send_window_available(), whole);
  assert_eq!(
    client.stream(s3).expect("s3").send_window_available(),
    40_000
  );

  // After the end, with octets unread, and after a reset whose event waits.
  assert_eq!(client.send_data(s3, b"end", true).expect("end"), 3);
  let s5 = client.send_request(&POST_REQ, false).expect("s5");
  assert_eq!(client.send_data(s5, b"reset", false).expect("DATA"), 5);
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  server
    .send_response(s3, &[(":status", "204")], true)
    .expect("204");
  assert!(server.stream(s3).is_none());
  server.discard_data(s3, 3).expect("a stream that has ended");
  client.reset_stream(s5, H2Error::Cancel).expect("reset");
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  server.discard_data(s5, 5).expect("a stream that was reset");
  while server.poll_event().is_some() {}
  server
    .discard_data(s5, 5)
    .expect("nothing is left of it to give back");
  server.flush_window_updates().expect("flush");
  assert_eq!(server.conn_recv_window_unconsumed(), 0);
  assert_eq!(server.conn_recv_window_available(), i64::from(whole));
}

#[test]
fn a_request_head_over_the_limit_can_be_answered() {
  // More of them than the budget for stream errors holds, and with every way in
  // which a request goes on behind its head.
  #[cfg(miri)]
  const REQUESTS: u32 = 24;
  #[cfg(not(miri))]
  const REQUESTS: u32 = 1_100;

  #[derive(Copy, Clone, Eq, PartialEq, Debug)]
  enum Rest {
    None,
    Body,
    BodyAndTrailers,
    ComesAfterTheReset,
  }

  let (_c, mut srv) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_header_list_size(1_024),
    4096,
  );
  while srv.poll_event().is_some() {}
  let mut enc = HpackEncoder::new(4096);
  let mut buf = vec![0u8; 8_192];
  for i in 0..REQUESTS {
    let rest = [
      Rest::None,
      Rest::Body,
      Rest::BodyAndTrailers,
      Rest::ComesAfterTheReset,
    ][i as usize % 4];
    let sid = StreamId::new(1 + 4 * i).expect("sid");
    let mut cap = Captured::default();
    let mut take = |srv: &mut Connection<Server>, frame: &[u8]| {
      assert_eq!(
        srv.handle_bytes(frame, |item| cap.push_item(item)),
        Ok(frame.len())
      );
    };

    // 2,000 octets of cookie in a list of 1,024, and behind them a field that
    // the decoder's table has to keep.
    let mut head = vec![0x82, 0x87, 0x84];
    enc
      .encode_field_vec(
        b"cookie",
        &[b'c'; 2_000],
        IndexingPolicy::WithoutIndexing,
        &mut head,
      )
      .expect("cookie");
    let mark = std::format!("kept-{i}");
    enc
      .encode_field_vec(b"x-mark", mark.as_bytes(), IndexingPolicy::Index, &mut head)
      .expect("x-mark");
    let ends = rest == Rest::None;
    let n = encode_headers(sid, &head, ends, true, None, &mut buf).expect("HEADERS");
    take(&mut srv, &buf[..n]);
    assert_eq!(srv.active_peer_streams(), 1);

    let body = [b'b'; 700];
    if matches!(rest, Rest::Body | Rest::BodyAndTrailers) {
      let n = encode_data(sid, &body, rest == Rest::Body, &mut buf).expect("DATA");
      take(&mut srv, &buf[..n]);
      srv.discard_data(sid, 700).expect("nobody reads it");
    }
    if rest == Rest::BodyAndTrailers {
      let mut trailers = Vec::new();
      enc
        .encode_field_vec(b"x-end", b"1", IndexingPolicy::Index, &mut trailers)
        .expect("x-end");
      let n = encode_headers(sid, &trailers, true, true, None, &mut buf).expect("trailers");
      take(&mut srv, &buf[..n]);
    }
    srv
      .send_response(sid, &[(":status", "431")], true)
      .expect("431");
    if rest == Rest::ComesAfterTheReset {
      srv.reset_stream(sid, H2Error::NoError).expect("reset");
      let n = encode_data(sid, &body, true, &mut buf).expect("DATA");
      take(&mut srv, &buf[..n]);
    }
    assert_eq!(srv.active_peer_streams(), 0, "{rest:?}");
    let wire = drain_tx(&mut srv, usize::MAX);
    let frames = frame_headers(&wire);
    let answer = position(&frames, FrameType::Headers, sid);
    assert!(frames[answer].flags().contains(Flags::END_STREAM));
    assert_eq!(
      frames
        .iter()
        .any(|h| h.frame_type() == FrameType::RstStream),
      rest == Rest::ComesAfterTheReset
    );

    // The next request takes the field out of the table.
    let next = StreamId::new(3 + 4 * i).expect("sid");
    let mut head = vec![0x82, 0x87, 0x84];
    enc
      .encode_field_vec(b"x-mark", mark.as_bytes(), IndexingPolicy::Index, &mut head)
      .expect("x-mark");
    assert_eq!(head.len(), 4, "one index");
    let n = encode_headers(next, &head, true, true, None, &mut buf).expect("HEADERS");
    take(&mut srv, &buf[..n]);
    srv
      .send_response(next, &[(":status", "204")], true)
      .expect("204");
    let _ = drain_tx(&mut srv, usize::MAX);
    assert!(srv.poll_event().is_none(), "{rest:?}");

    assert_eq!(cap.too_large, [HeadersTooLargeItem::new(sid, ends)]);
    assert!(cap.rejected.is_empty());
    let trailers = usize::from(rest == Rest::BodyAndTrailers);
    assert_eq!(cap.headers.len(), 1 + trailers);
    let last = cap.headers.last().expect("the next request");
    assert_eq!(last.stream_id, next);
    assert!(
      last
        .fields
        .contains(&(b"x-mark".to_vec(), mark.clone().into_bytes()))
    );
  }
  assert!(!srv.is_closed());
  srv.flush_window_updates().expect("flush");
  assert_eq!(srv.conn_recv_window_unconsumed(), 0);
  assert_eq!(
    srv.conn_recv_window_available(),
    i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE)
  );
}

#[test]
fn a_response_head_over_the_limit_is_reset() {
  // On a client nobody can be answered, so the stream ends. The code tells a
  // head over the limit from a malformed one.
  let (mut client, _server) = handshake_pair(
    Limits::for_client().with_max_header_list_size(1_024),
    Limits::for_server(),
    1024,
  );
  let mut enc = HpackEncoder::new(4096);
  let mut buf = vec![0u8; 8_192];
  for (name, value, code) in [
    (
      &b"set-cookie"[..],
      vec![b'c'; 2_000],
      H2Error::EnhanceYourCalm,
    ),
    (b"X-Upper", b"1".to_vec(), H2Error::ProtocolError),
  ] {
    let sid = client.send_request(&GET_REQ, true).expect("get");
    let _ = drain_tx(&mut client, usize::MAX);
    let mut block = vec![0x88];
    enc
      .encode_field_vec(name, &value, IndexingPolicy::WithoutIndexing, &mut block)
      .expect("field");
    let n = encode_headers(sid, &block, false, true, None, &mut buf).expect("HEADERS");
    let mut cap = Captured::default();
    client
      .handle_bytes(&buf[..n], |item| cap.push_item(item))
      .expect("one stream");
    assert!(cap.headers.is_empty());
    assert!(cap.too_large.is_empty());
    assert_eq!(cap.rejected, [StreamErrorEvent::new(sid, code)]);
    let wire = drain_tx(&mut client, usize::MAX);
    let (_, raw) = crate::frame::decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("frame");
    assert!(matches!(
      raw,
      RawFrame::RstStream(r) if r.stream_id() == sid && r.error_code() == code
    ));
    assert!(!client.is_closed());
  }
}

#[test]
fn trailers_over_the_limit_are_reset() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client(),
    Limits::for_server().with_max_header_list_size(1_024),
    1024,
  );
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  let mut block = Vec::new();
  HpackEncoder::disabled()
    .encode_field_vec(
      b"x-long",
      &[b'l'; 2_000],
      IndexingPolicy::WithoutIndexing,
      &mut block,
    )
    .expect("field");
  let mut frame = vec![0u8; FRAME_HEADER_LEN + block.len()];
  let n = encode_headers(sid, &block, true, true, None, &mut frame).expect("trailers");
  server
    .handle_bytes(&frame[..n], |item| cap.push_item(item))
    .expect("one stream");
  assert!(cap.too_large.is_empty());
  assert_eq!(
    cap.rejected,
    [StreamErrorEvent::new(sid, H2Error::EnhanceYourCalm)]
  );
}

#[test]
fn each_threshold_is_its_own() {
  for (stream, connection) in [(1, 1), (1, 30_000), (30_000, 1), (30_000, 30_000)] {
    let limits = Limits::for_server()
      .with_stream_update_threshold(stream)
      .with_connection_update_threshold(connection);
    assert_eq!(limits.stream_update_threshold(), stream);
    assert_eq!(limits.connection_update_threshold(), connection);
    let (mut client, mut server) = handshake_pair(Limits::for_client(), limits, 1024);
    let sid = client.send_request(&POST_REQ, false).expect("post");
    client.send_data(sid, &[b't'; 100], false).expect("DATA");
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
    server.release_data(sid, 100).expect("release");
    let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
    let updated = |id: StreamId| frames.iter().any(|h| h.stream_id() == id);
    assert_eq!(updated(sid), stream == 1, "{stream} {connection}");
    assert_eq!(
      updated(StreamId::ZERO),
      connection == 1,
      "{stream} {connection}"
    );
  }
  let zero = Limits::for_client()
    .with_stream_update_threshold(0)
    .with_connection_update_threshold(0);
  assert_eq!(zero.stream_update_threshold(), 1);
  assert_eq!(zero.connection_update_threshold(), 1);
}

#[test]
fn waiting_updates_stop_nothing_else() {
  // 64 of our WINDOW_UPDATE frames wait, and nobody takes them. Every frame of
  // the peer is taken in full and answered all the same.
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 1024);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 1024, 1024, &mut cap).expect("c->s");
  fill_with_window_updates(&mut server, sid);
  let stream = server.stream(sid).expect("stream");
  assert_eq!(server.grant_stream_window(sid, 1), Err(Error::WouldBlock));
  assert_eq!(server.grant_connection_window(1), Err(Error::WouldBlock));
  assert_eq!(server.stream(sid), Some(stream));

  feed_ping_and_settings(&mut server);
  client.send_data(sid, b"taken", false).expect("DATA");
  let next = client.send_request(&GET_REQ, true).expect("get");
  let flight = drain_tx(&mut client, usize::MAX);
  let mut cap = Captured::default();
  assert_eq!(
    server.handle_bytes(&flight, |item| cap.push_item(item)),
    Ok(flight.len())
  );
  assert_eq!(cap.data, vec![(sid, b"taken".to_vec(), false)]);
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, next);
  server
    .reset_stream(sid, H2Error::Cancel)
    .expect("a reset has room");

  let frames = frame_headers(&drain_tx(&mut server, usize::MAX));
  assert!(has_ack(&frames, FrameType::Ping));
  assert!(has_ack(&frames, FrameType::Settings));
  assert!(position(&frames, FrameType::RstStream, sid) > 0);
}

#[test]
fn deferred_updates_all_go_out() {
  // 200 streams release their octets at once, three times what may wait. The
  // transport takes frame after frame, and no credit is lost.
  const STREAMS: usize = 200;
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_outbound_frames(2 * STREAMS),
    Limits::for_server()
      .with_max_concurrent_streams(STREAMS as u32)
      .with_stream_update_threshold(1)
      .with_connection_update_threshold(1),
    16_384,
  );
  let mut sids = Vec::new();
  for _ in 0..STREAMS {
    let sid = client.send_request(&POST_REQ, false).expect("post");
    client.send_data(sid, b"1234", false).expect("DATA");
    sids.push(sid);
  }
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 16_384, 16_384, &mut cap).expect("c->s");
  for &sid in &sids {
    server.release_data(sid, 4).expect("release");
    assert!(server.core.tx.queued_window_updates() <= 64);
  }
  while let Some(tx) = server.poll_transmit() {
    let frame = tx.bytes().to_vec();
    server.consume_transmit(frame.len()).expect("consume");
    assert!(server.core.tx.queued_window_updates() <= 64);
    client.handle_bytes(&frame, |_| {}).expect("WINDOW_UPDATE");
    while client.poll_event().is_some() {}
  }
  let whole = i64::from(DEFAULT_INITIAL_WINDOW_SIZE);
  for &sid in &sids {
    let ours = server.stream(sid).expect("open");
    assert_eq!(ours.recv_window_available(), whole);
    assert_eq!(ours.recv_window_pending_update(), 0);
    assert_eq!(client.stream(sid).expect("open").send_window(), whole);
  }
  let whole = i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE);
  assert_eq!(server.conn_recv_window_available(), whole);
  assert_eq!(client.conn_send_window(), whole);
}

/// Where a parser that starts over at every octet stands behind `input`.
fn state_after(input: &[u8], is_server: bool) -> InboundState {
  let mut rest = input;
  if is_server {
    if rest.len() < CLIENT_CONNECTION_PREFACE.len() {
      return if rest.is_empty() {
        InboundState::Boundary
      } else {
        InboundState::InFrame
      };
    }
    rest = &rest[CLIENT_CONNECTION_PREFACE.len()..];
  }
  let mut block = None;
  while !rest.is_empty() {
    let whole = rest.len() >= FRAME_HEADER_LEN && {
      let header = decode_header(&rest[..FRAME_HEADER_LEN]).expect("header");
      rest.len() >= FRAME_HEADER_LEN + header.length() as usize
    };
    if !whole {
      return block.map_or(InboundState::InFrame, InboundState::InFieldBlock);
    }
    let header = decode_header(&rest[..FRAME_HEADER_LEN]).expect("header");
    if matches!(
      header.frame_type(),
      FrameType::Headers | FrameType::Continuation
    ) {
      let ends = header.flags().contains(Flags::END_HEADERS);
      block = (!ends).then_some(header.stream_id());
    }
    rest = &rest[FRAME_HEADER_LEN + header.length() as usize..];
  }
  block.map_or(InboundState::Boundary, InboundState::InFieldBlock)
}

#[test]
fn inbound_state_at_every_octet() {
  let sid = StreamId::new(1).expect("1");
  // A header block in three frames, one of them empty, DATA with padding, an
  // empty frame, and frames of the connection between them.
  let exchange = |opening: &[u8]| -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    let n = encode_settings_params(&[Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 7)], &mut buf)
      .expect("SETTINGS");
    out.extend_from_slice(&buf[..n]);
    let n = encode_settings_ack(&mut buf).expect("ACK");
    out.extend_from_slice(&buf[..n]);
    let n = encode_headers(sid, &opening[..1], false, false, None, &mut buf).expect("HEADERS");
    out.extend_from_slice(&buf[..n]);
    let n = encode_continuation(sid, &[], false, &mut buf).expect("CONTINUATION");
    out.extend_from_slice(&buf[..n]);
    let n = encode_continuation(sid, &opening[1..], true, &mut buf).expect("CONTINUATION");
    out.extend_from_slice(&buf[..n]);
    out.extend_from_slice(&[
      0, 0, 8, 0x00, 0x08, 0, 0, 0, 1, 3, b'd', b'a', b't', b'a', 0, 0, 0,
    ]);
    let n = encode_ping(b"BETWEEN!", false, &mut buf).expect("PING");
    out.extend_from_slice(&buf[..n]);
    let n = encode_data(sid, b"", true, &mut buf).expect("DATA");
    out.extend_from_slice(&buf[..n]);
    out
  };

  // GET is no method with a body, but nothing forbids one.
  let mut to_server = CLIENT_CONNECTION_PREFACE.to_vec();
  to_server.extend_from_slice(&exchange(&[0x82, 0x87, 0x84]));
  check_state_at_every_octet(&to_server, true, || {
    let mut server = Connection::<Server>::new(Limits::for_server());
    server.start().expect("start");
    server
  });
  check_state_at_every_octet(&exchange(&[0x88, 0x5f, 0x01, b'x']), false, || {
    let mut client = Connection::<Client>::new(Limits::for_client());
    client.start().expect("start");
    assert_eq!(client.send_request(&POST_REQ, false), Ok(sid));
    client
  });
}

fn check_state_at_every_octet<Ro: Role>(
  input: &[u8],
  is_server: bool,
  connect: impl Fn() -> Connection<Ro>,
) {
  let mut conn = connect();
  for at in 0..=input.len() {
    let want = state_after(&input[..at], is_server);
    assert_eq!(conn.inbound_state(), want, "behind {at} octets");

    let mut ended = connect();
    assert_eq!(ended.handle_bytes(&input[..at], |_| {}), Ok(at));
    assert_eq!(ended.inbound_state(), want, "{at} octets in one read");
    assert_eq!(
      ended.handle_eof().is_ok(),
      want == InboundState::Boundary,
      "the input ends behind {at} octets"
    );
    if at < input.len() {
      assert_eq!(conn.handle_bytes(&input[at..=at], |_| {}), Ok(1));
    }
  }
}

/// One `DATA` frame on `sid`, padded when `pad` says so.
fn data_frame(sid: StreamId, payload: &[u8], pad: Option<u8>, end_stream: bool) -> Vec<u8> {
  let padding = pad.map_or(0, |pad| 1 + usize::from(pad));
  let len = (payload.len() + padding).to_be_bytes();
  let flags = u8::from(end_stream) | if pad.is_some() { 0x08 } else { 0 };
  let mut out = vec![len[len.len() - 3], len[len.len() - 2], len[len.len() - 1]];
  out.extend_from_slice(&[0, flags]);
  out.extend_from_slice(&sid.get().to_be_bytes());
  out.extend(pad);
  out.extend_from_slice(payload);
  out.resize(out.len() + usize::from(pad.unwrap_or(0)), 0);
  out
}

/// A server that has read the head of a POST on the returned stream, and has
/// nothing to send. With `answered`, its own half of the stream has ended.
fn server_with_upload(
  limits: Limits,
  content_length: Option<usize>,
  answered: bool,
) -> (Driven<Server>, StreamId) {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
  let length = content_length.map(|n| std::format!("{n}"));
  let mut head = POST_REQ.to_vec();
  if let Some(length) = &length {
    head.push(("content-length", length.as_str()));
  }
  let sid = client.send_request(&head.as_slice(), false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  if answered {
    server
      .send_response(sid, &[(":status", "204")], true)
      .expect("204");
  }
  let _ = drain_tx(&mut server, usize::MAX);
  while server.poll_event().is_some() {}
  (server, sid)
}

/// What a frame has left behind.
#[derive(Debug, PartialEq)]
struct Outcome {
  body: Vec<u8>,
  ended: bool,
  stream: Option<StreamView>,
  window: (i64, u64, u64),
  streams: u32,
  events: Vec<Event>,
  wire: Vec<u8>,
}

/// Gives `input` to `server` in reads of `read` octets, and checks each piece:
/// it lies in the input where it says, only the last one ends the stream, and
/// only that one may be empty.
fn take_in_reads(server: &mut Connection<Server>, input: &[u8], read: usize) -> Outcome {
  let mut body = Vec::new();
  let mut ended = false;
  for input in input.chunks(read) {
    let taken = server.handle_bytes(input, |item| {
      let InboundItem::Data(data) = item else {
        panic!("not DATA: {item:?}");
      };
      assert!(!ended, "a piece behind the end");
      assert!(!data.payload().is_empty() || data.end_stream());
      let place = &input[data.place()];
      assert!(core::ptr::eq(place, data.payload()), "a copy");
      body.extend_from_slice(place);
      ended = data.end_stream();
    });
    assert_eq!(taken, Ok(input.len()));
  }
  let mut events = Vec::new();
  while let Some(event) = server.poll_event() {
    events.push(event);
  }
  Outcome {
    body,
    ended,
    stream: server.stream(StreamId::new(1).expect("1")),
    window: (
      server.conn_recv_window_available(),
      server.conn_recv_window_unconsumed(),
      server.conn_recv_window_pending_update(),
    ),
    streams: server.active_peer_streams(),
    events,
    wire: drain_tx(server, usize::MAX),
  }
}

#[test]
fn a_frame_in_pieces_does_what_the_whole_frame_does() {
  let payload: Vec<u8> = (0..700u16).map(|i| (i % 251) as u8).collect();
  // The frame ends the stream or not, on a stream whose other half has ended or
  // not, with a `Content-Length` that is right, too small, or not there. The
  // window of the stream has room, or is full behind the frame.
  let (pads, lens, reads) = if cfg!(miri) {
    (&[None, Some(1)][..], &[0, 3][..], &[1, 11][..])
  } else {
    (
      &[None, Some(0), Some(1), Some(255)][..],
      &[0, 1, 700][..],
      &[1, 2, 9, 10, 11, 300][..],
    )
  };
  for &pad in pads {
    for &len in lens {
      let whole = len + pad.map_or(0, |pad| 1 + usize::from(pad));
      for case in 0..16 {
        let end_stream = case & 1 != 0;
        let answered = case & 2 != 0;
        let content_length = [None, Some(len), Some(len / 2), None][case >> 2];
        let window = if case >> 2 == 3 { whole as u32 } else { 65_535 };
        let connect = || {
          let limits = Limits::for_server()
            .with_initial_window_size(window)
            .expect("window");
          server_with_upload(limits, content_length, answered)
        };
        let (mut server, sid) = connect();
        let frame = data_frame(sid, &payload[..len], pad, end_stream);
        let want = take_in_reads(&mut server, &frame, frame.len());
        if want.events.is_empty() {
          assert_eq!(want.body, payload[..len]);
          assert_eq!(want.ended, end_stream);
        } else {
          assert!(want.body.is_empty() && !want.ended);
        }
        for &read in reads {
          let (mut server, _) = connect();
          let got = take_in_reads(&mut server, &frame, read);
          assert_eq!(got, want, "pad {pad:?} len {len} case {case} read {read}");
        }
      }
    }
  }
}

/// Takes the place of a callback where nothing may come.
fn no_item(item: InboundItem<'_>) {
  panic!("not expected: {item:?}");
}

#[test]
fn a_frame_is_judged_by_its_header() {
  let sid = StreamId::new(1).expect("1");
  let idle = StreamId::new(9).expect("9");
  let stream = |code| (None, Some(StreamErrorEvent::new(sid, code)));
  let connection = |code| (Some(Error::Protocol(code)), None);
  let of = |payload: usize, pad, end| data_frame(sid, &vec![b'j'; payload], pad, end);
  // The frame, and behind how many of its octets the verdict stands.
  for (name, frame, octets, (error, event)) in [
    (
      "more than Content-Length",
      of(101, None, false),
      9,
      stream(H2Error::ProtocolError),
    ),
    (
      "more than Content-Length, padded",
      of(101, Some(3), false),
      10,
      stream(H2Error::ProtocolError),
    ),
    (
      "less than Content-Length",
      of(99, None, true),
      9,
      stream(H2Error::ProtocolError),
    ),
    (
      "more than the stream's window",
      of(201, None, false),
      9,
      stream(H2Error::FlowControlError),
    ),
    (
      "more than the stream's window, padded",
      of(100, Some(100), false),
      9,
      stream(H2Error::FlowControlError),
    ),
    (
      "an idle stream",
      data_frame(idle, b"idle", None, false),
      9,
      connection(H2Error::ProtocolError),
    ),
    (
      "stream 0",
      data_frame(StreamId::ZERO, b"zero", None, false),
      9,
      connection(H2Error::ProtocolError),
    ),
    (
      "no room for the pad length",
      vec![0, 0, 0, 0, 0x08, 0, 0, 0, 1],
      9,
      connection(H2Error::FrameSizeError),
    ),
    (
      "all padding and more",
      vec![0, 0, 5, 0, 0x08, 0, 0, 0, 1, 5, 0, 0, 0, 0],
      10,
      connection(H2Error::ProtocolError),
    ),
  ] {
    let limits = Limits::for_server()
      .with_initial_window_size(200)
      .expect("window");
    let (mut server, _) = server_with_upload(limits, Some(100), false);
    let mut verdict = Ok(0);
    for (i, octet) in frame[..octets].iter().enumerate() {
      assert_eq!(verdict, Ok(usize::from(i > 0)), "{name}: octet {i}");
      assert!(server.poll_event().is_none(), "{name}: octet {i}");
      verdict = server.handle_bytes(&[*octet], no_item);
    }
    assert_eq!(verdict.err(), error, "{name}");
    let Some(event) = event else {
      assert!(server.is_closed());
      continue;
    };
    assert_eq!(server.poll_event(), Some(Event::StreamError(event)));

    // The rest is passed over, and the connection has all of its window again.
    assert_eq!(
      server.handle_bytes(&frame[octets..], no_item),
      Ok(frame.len() - octets)
    );
    assert_eq!(server.inbound_state(), InboundState::Boundary);
    server.flush_window_updates().expect("flush");
    assert_eq!(server.conn_recv_window_unconsumed(), 0);
    assert_eq!(
      server.conn_recv_window_available(),
      i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE),
      "{name}"
    );
  }
}

#[test]
fn a_reset_between_two_pieces_passes_the_rest_over() {
  let whole = i64::from(crate::DEFAULT_CONNECTION_WINDOW_SIZE);
  for (pad, end_stream) in [
    (None, false),
    (None, true),
    (Some(0), false),
    (Some(7), true),
  ] {
    let (_, sid) = server_with_upload(Limits::for_server(), None, false);
    let frame = data_frame(sid, b"twelve octet", pad, end_stream);
    // Reset behind every octet, with what came before released or not.
    for cut in (9..frame.len()).step_by(if cfg!(miri) { 5 } else { 1 }) {
      for release in [false, true] {
        let (mut server, _) = server_with_upload(Limits::for_server(), None, false);
        let first = take_in_reads(&mut server, &frame[..cut], cut);
        assert_eq!(server.inbound_state(), InboundState::InFrame);
        let lent = first.body.len() as u32;
        if release {
          server.release_data(sid, lent).expect("release");
        }
        server.reset_stream(sid, H2Error::Cancel).expect("reset");
        // Too late, and no harm.
        server
          .release_data(sid, lent)
          .expect("a stream that was reset");

        for octet in &frame[cut..] {
          assert_eq!(server.handle_bytes(&[*octet], no_item), Ok(1));
        }
        assert_eq!(server.inbound_state(), InboundState::Boundary);
        assert_eq!(server.active_peer_streams(), 0);
        assert!(server.poll_event().is_none());
        server.flush_window_updates().expect("flush");
        assert_eq!(server.conn_recv_window_unconsumed(), 0);
        assert_eq!(server.conn_recv_window_available(), whole, "cut {cut}");
        // The peer may have sent more before it heard of the reset.
        assert_eq!(
          server.handle_bytes(&data_frame(sid, b"late", None, false), no_item),
          Ok(13)
        );
        assert!(!server.is_closed());
      }
    }
  }
}

#[test]
fn a_piece_is_released_before_its_frame_has_ended() {
  let limits = Limits::for_server()
    .with_stream_update_threshold(1)
    .with_connection_update_threshold(1);
  let (mut server, sid) = server_with_upload(limits, None, false);
  let frame = data_frame(sid, &[b'r'; 100], Some(50), false);
  let window = i64::from(DEFAULT_INITIAL_WINDOW_SIZE);

  let first = take_in_reads(&mut server, &frame[..50], 50);
  assert_eq!(first.body.len(), 40);
  let stream = first.stream.expect("open");
  // The window has shrunk by the whole frame, and what is out is 40 octets.
  assert_eq!(stream.recv_window_available(), window - 151);
  assert_eq!(stream.recv_window_unconsumed(), 40);
  assert!(matches!(
    server.release_data(sid, 41),
    Err(Error::InvalidState(_))
  ));
  server.release_data(sid, 30).expect("release");
  server.discard_data(sid, 10).expect("discard");
  let stream = server.stream(sid).expect("open");
  assert_eq!(stream.recv_window_available(), window - 151 + 30);
  assert_eq!(stream.recv_window_unconsumed(), 0);

  // The padding comes back once, behind the frame.
  let _ = drain_tx(&mut server, usize::MAX);
  let rest = take_in_reads(&mut server, &frame[50..], 25);
  assert_eq!(rest.body.len(), 60);
  let frames = frame_headers(&rest.wire);
  assert_eq!(frames.len(), 2, "one WINDOW_UPDATE for each window");
  let stream = rest.stream.expect("open");
  assert_eq!(stream.recv_window_available(), window - 151 + 30 + 51);
  assert_eq!(stream.recv_window_unconsumed(), 60);
}

#[test]
fn a_response_between_two_pieces_ends_the_stream_with_the_frame() {
  let (mut server, sid) = server_with_upload(Limits::for_server(), Some(4), false);
  let frame = data_frame(sid, b"last", Some(2), true);
  let first = take_in_reads(&mut server, &frame[..12], 12);
  assert_eq!((first.body.as_slice(), first.ended), (&b"la"[..], false));
  server
    .send_response(sid, &[(":status", "204")], true)
    .expect("204");
  assert_eq!(server.active_peer_streams(), 1, "the request has not ended");
  let rest = take_in_reads(&mut server, &frame[12..], 2);
  assert_eq!((rest.body.as_slice(), rest.ended), (&b"st"[..], true));
  assert_eq!(rest.streams, 0);
  assert!(rest.stream.is_none());
  server.release_data(sid, 4).expect("unread at the end");
  assert_eq!(server.conn_recv_window_unconsumed(), 0);
}

#[test]
fn a_body_takes_no_room_in_the_connection() {
  let (mut server, sid) = server_with_upload(Limits::for_server(), None, false);
  assert_eq!(server.heap_rx_payload_capacity(), 0);
  let frame = data_frame(sid, &[b'n'; 16_000], None, true);
  let got = take_in_reads(&mut server, &frame, 7);
  assert_eq!(got.body.len(), 16_000);
  assert_eq!(server.heap_rx_payload_capacity(), 0);
}

/// Every call with which a driver asks for a frame, with a name. Each of them has
/// to say `WouldBlock` when the send queue is full, and to change nothing.
fn ask_for_every_frame<Ro: Role>(
  conn: &mut Connection<Ro>,
  sid: StreamId,
) -> Vec<(&'static str, Result<(), Error>)> {
  let table = SettingsUpdate::new().with_header_table_size(17);
  vec![
    ("send_ping", conn.send_ping(*b"NO PLACE")),
    ("update_settings", conn.update_settings(table)),
    (
      "begin_graceful_shutdown",
      conn.begin_graceful_shutdown(*b"SHUTDOWN"),
    ),
    ("finish_graceful_shutdown", conn.finish_graceful_shutdown()),
    ("go_away", conn.go_away(H2Error::NoError, b"why")),
    ("reset_stream", conn.reset_stream(sid, H2Error::Cancel)),
    ("send_trailers", conn.send_trailers(sid, &[("x-end", "1")])),
    ("start_data", conn.start_data(sid, 1, false).map(|_| ())),
  ]
}

/// Queues octets of ours, no real frames, until `left` more find no room.
fn fill_send_queue<Ro: Role>(conn: &mut Connection<Ro>, left: usize) {
  let tx = &mut conn.core.tx;
  let free = (0..)
    .take_while(|&octets| tx.ask_room(octets).is_ok())
    .count()
    - 1;
  if free >= left {
    let filler = vec![0; free - left + 1];
    tx.queue(Kind::Own, StreamId::ZERO, &filler, &[])
      .expect("filler");
  }
}

#[test]
fn a_full_send_queue_refuses_our_frames_and_changes_nothing() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_outbound_octets(200),
    Limits::for_server(),
    4096,
  );
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  while client.poll_event().is_some() {}

  // Not one octet more. A WINDOW_UPDATE has room of its own.
  fill_send_queue(&mut client, 1);
  assert_eq!(client.core.tx.queued_octets(), 200);
  let stream = client.stream(sid);
  let settings = *client.local_settings();
  let window = client.conn_send_window();
  for (name, answer) in ask_for_every_frame(&mut client, sid) {
    assert_eq!(answer, Err(Error::WouldBlock), "{name}");
  }
  let priority = Priority::default();
  let idle = StreamId::new(5).expect("5");
  assert_eq!(
    client.send_priority_update(idle, priority),
    Err(Error::WouldBlock)
  );
  assert_eq!(client.send_request(&GET_REQ, true), Err(Error::WouldBlock));
  assert_eq!(client.stream(sid), stream);
  assert_eq!(*client.local_settings(), settings);
  assert_eq!(client.conn_send_window(), window);
  assert_eq!(client.active_local_streams(), 1);
  assert!(!client.is_going_away());
  assert!(client.core.pending_local_pings.as_slice().is_empty());
  assert_eq!(client.core.pending_local_settings.len, 0);
  assert_eq!(client.core.prioritized_idle.len_u32(), 0);
  assert_eq!(client.core.tx.queued_octets(), 200);
  client.grant_stream_window(sid, 1).expect("credit");
  client.grant_connection_window(1).expect("credit");

  // With the queue empty each of them goes out, and HPACK is in step.
  let _ = drain_tx(&mut client, usize::MAX);
  client.send_ping(*b"NO PLACE").expect("ping");
  client.send_priority_update(idle, priority).expect("idle");
  let next = client.send_request(&GET_REQ, true).expect("get");
  assert_eq!(next, StreamId::new(3).expect("3"));
  client.reset_stream(sid, H2Error::Cancel).expect("reset");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].fields.len(), GET_REQ.len());
}

#[test]
fn replies_find_room_behind_our_own_frames() {
  // Our octets are at their bound, and the peer sends as many frames that need an
  // answer as it may. Every one is taken, and the next ends the connection with
  // a GOAWAY that has room as well.
  const REPLIES: u32 = 40;
  let limits = Limits::for_server()
    .with_max_outbound_octets(200)
    .with_max_pending_control_frames(REPLIES);
  let (_client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
  while server.poll_event().is_some() {}
  fill_send_queue(&mut server, 1);
  for _ in 0..64 {
    server.grant_connection_window(1).expect("64 wait");
  }
  assert_eq!(server.grant_connection_window(1), Err(Error::WouldBlock));

  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"ANSWERME", false, &mut ping).expect("ping");
  for _ in 0..REPLIES {
    assert_eq!(server.handle_bytes(&ping[..n], |_| {}), Ok(n));
    while server.poll_event().is_some() {}
  }
  assert!(!server.is_closed());
  assert_eq!(
    server.handle_bytes(&ping[..n], |_| {}),
    Err(Error::Protocol(H2Error::EnhanceYourCalm))
  );
  // What `Limits::with_max_outbound_octets` promises, to the octet.
  let most = 200 + 17 * REPLIES as usize + 64 * 13 + 17;
  assert_eq!(server.core.tx.queued_octets(), most);
  assert_eq!(tx::most_octets(&limits), most);
}

#[test]
fn a_head_larger_than_the_send_queue_leaves_no_trace() {
  let (mut client, mut server) = handshake_pair(
    Limits::for_client().with_max_outbound_octets(1_000),
    Limits::for_server(),
    4096,
  );
  let long = std::string::String::from_utf8(vec![b'~'; 1_000]).expect("ascii");
  let mut head = GET_REQ.to_vec();
  head.push(("x-indexed", "kept in the table"));
  head.push(("x-long", long.as_str()));
  // Not `WouldBlock`: there will never be room for it.
  assert!(matches!(
    client.send_request(&head.as_slice(), true),
    Err(Error::BufferTooSmall(_))
  ));
  assert!(matches!(
    client.go_away(H2Error::NoError, &[b'd'; 1_000]),
    Err(Error::BufferTooSmall(_))
  ));
  assert!(!client.is_going_away());
  assert_eq!(client.active_local_streams(), 0);
  assert!(client.poll_transmit().is_none());

  let _ = head.pop();
  let mut cap = Captured::default();
  for id in [1, 3] {
    let sid = client.send_request(&head.as_slice(), true).expect("get");
    assert_eq!(sid.get(), id);
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("HPACK is in step");
  }
  assert_eq!(cap.headers.len(), 2);
  assert_eq!(cap.headers[0].fields, cap.headers[1].fields);
}

#[test]
fn an_answer_in_a_new_second_searches_for_its_date_alone() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut cap = Captured::default();
  // The first head searches for three fields, and its trailers for one.
  for (second, searched) in [(0, 4), (0, 4), (1, 5), (1, 5), (2, 6), (3, 7)] {
    let sid = client.send_request(&GET_REQ, true).expect("get");
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
    let date = std::format!("Sat, 02 Jan 2027 10:00:0{second} GMT");
    let answer = [
      (":status", "200"),
      ("date", date.as_str()),
      ("content-type", "application/grpc"),
      ("server", "a"),
    ];
    server.send_response(sid, &answer, false).expect("head");
    let trailers = [("grpc-status", "0")];
    server.send_trailers(sid, &trailers).expect("trailers");
    pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c");
    let arrived = &cap.headers[cap.headers.len() - 2].fields;
    assert_eq!(arrived[1].1, date.as_bytes());
    assert_eq!(server.core.hpack_encoder.searched(), searched, "{second}");
  }
}

/// What the table of the client's encoder has, from the newest entry on.
fn known_to(client: &Driven<Client>) -> Vec<(Vec<u8>, Vec<u8>)> {
  let encoder = &client.core.hpack_encoder;
  (0..encoder.table_len())
    .filter_map(|index| encoder.table_entry(index))
    .map(|(name, value)| (name.to_vec(), value.to_vec()))
    .collect()
}

/// Sends trailers without a field while the queue has room for `left` octets. Their block
/// is `update` alone, since the server has allowed tables of these `sizes`, one after the
/// other.
fn send_empty_trailers(sizes: &[u32], update: &[u8], left: usize) {
  let ours = Limits::for_client().with_max_outbound_octets(200);
  let (mut client, mut server) = handshake_pair(ours, Limits::for_server(), 4096);
  let head = get_with(&[("x-one", "1111 1111 1111"), ("x-two", "2222 2222 2222")]);
  arrives(&mut client, &mut server, &head);
  let sid = client.send_request(&POST_REQ, false).expect("post");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  for &size in sizes {
    resize(&mut client, &mut server, size);
  }
  let known = known_to(&client);
  assert_eq!(known.is_empty(), sizes.contains(&0));

  let none: [(&str, &str); 0] = [];
  let needed = FRAME_HEADER_LEN + update.len();
  fill_send_queue(&mut client, left + 1);
  let waiting = client.core.tx.queued_octets();
  let mut answer = client.send_trailers(sid, &none);
  if left < needed {
    assert_eq!(
      answer,
      Err(Error::WouldBlock),
      "{needed} octets, room for {left}"
    );
    assert_eq!(client.core.tx.queued_octets(), waiting);
    assert_eq!(known_to(&client), known);
    let _ = drain_tx(&mut client, usize::MAX);
    answer = client.send_trailers(sid, &none);
  }
  assert_eq!(answer, Ok(()), "{needed} octets, room for {left}");

  // What has filled the queue is no real frame, and stays here.
  let mut out = drain_tx(&mut client, usize::MAX);
  let frame = out.split_off(out.len() - needed);
  assert_eq!(frame[FRAME_HEADER_LEN..], *update);
  let mut cap = Captured::default();
  let taken = server.handle_bytes(&frame, |item| cap.push_item(item));
  assert_eq!(taken, Ok(needed));
  assert!(cap.headers[0].is_trailers && cap.headers[0].fields.is_empty());
  arrives(&mut client, &mut server, &head);
}

#[test]
fn empty_trailers_need_room_for_the_header_of_their_frame() {
  for left in 8..=10 {
    send_empty_trailers(&[], &[], left);
  }
}

#[test]
fn empty_trailers_need_room_for_an_update_of_the_tables_size() {
  for left in 8..=12 {
    send_empty_trailers(&[0], &[0x20], left);
    send_empty_trailers(&[120], &[0x3f, 89], left);
    send_empty_trailers(&[0, 120], &[0x20, 0x3f, 89], left);
  }
}

#[test]
fn a_full_event_queue_stops_in_front_of_the_next_frame() {
  // Three places. Frames that leave no event pass while they are taken, and so
  // does a header block until its last frame.
  let limits = Limits::for_server().with_max_events(3);
  let sid = StreamId::new(1).expect("1");
  let mut wire = Vec::new();
  let mut frame = [0u8; 64];
  for i in 0..3u8 {
    let n = encode_ping(&[i; 8], false, &mut frame).expect("ping");
    wire.extend_from_slice(&frame[..n]);
  }
  wire.extend_from_slice(&[0, 0, 1, 0xfe, 0, 0, 0, 0, 0, 0x42]);
  let n = encode_headers(sid, &[0x83, 0x87], false, false, None, &mut frame).expect("HEADERS");
  wire.extend_from_slice(&frame[..n]);
  let stop = wire.len();
  let n = encode_continuation(sid, &[0x84], true, &mut frame).expect("CONTINUATION");
  wire.extend_from_slice(&frame[..n]);
  let n = encode_data(sid, b"body", true, &mut frame).expect("DATA");
  wire.extend_from_slice(&frame[..n]);
  for i in 3..6u8 {
    let n = encode_ping(&[i; 8], false, &mut frame).expect("ping");
    wire.extend_from_slice(&frame[..n]);
  }

  for read in [wire.len(), 1, 5, 9, 10] {
    let (_client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
    while server.poll_event().is_some() {}
    let mut cap = Captured::default();
    let mut at = 0usize;
    let mut stops = Vec::new();
    let mut pings = Vec::new();
    while at < wire.len() {
      let input = &wire[at..(at + read).min(wire.len())];
      let taken = server
        .handle_bytes(input, |item| cap.push_item(item))
        .expect("nothing is lost");
      at += taken;
      if taken < input.len() {
        // The frame in front of which it stopped was not touched, and asking
        // again without taking an event changes nothing.
        stops.push(at);
        assert_eq!(server.handle_bytes(&wire[at..], no_item), Ok(0));
        assert_eq!(server.core.events.queued.len(), 3);
        while let Some(event) = server.poll_event() {
          pings.push(event);
        }
      }
    }
    // Of a header that was cut the last octets are given again, so it can stand up
    // to eight octets behind the end of the frame before.
    assert_eq!(stops.len(), 1, "read {read}");
    assert!(
      (stop..stop + 9).contains(&stops[0]),
      "read {read}: {stops:?}"
    );
    while let Some(event) = server.poll_event() {
      pings.push(event);
    }
    let want: Vec<Event> = (0..6u8)
      .map(|i| Event::Ping(PingEvent::new([i; 8], false)))
      .collect();
    assert_eq!(pings, want);
    assert_eq!(cap.headers.len(), 1);
    assert_eq!(cap.data, vec![(sid, b"body".to_vec(), true)]);
    let acks = frame_headers(&drain_tx(&mut server, usize::MAX));
    assert_eq!(acks.len(), 6);
  }
}

#[test]
fn data_asks_for_its_place_at_the_header() {
  // One place. While it is taken DATA waits in front of its header, and once
  // inside no frame stops between two pieces.
  let (mut server, sid) =
    server_with_upload(Limits::for_server().with_max_events(1), Some(4), false);
  let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
  let n = encode_ping(b"TAKESONE", false, &mut ping).expect("ping");
  assert_eq!(server.handle_bytes(&ping[..n], no_item), Ok(n));
  let frame = data_frame(sid, b"more than four", Some(3), false);
  assert_eq!(server.handle_bytes(&frame, no_item), Ok(0));
  assert_eq!(server.inbound_state(), InboundState::Boundary);
  assert!(matches!(server.poll_event(), Some(Event::Ping(_))));
  // The pad length shows that the frame breaks Content-Length. The place for
  // that event was asked for at the header.
  for octet in &frame {
    assert_eq!(server.handle_bytes(&[*octet], no_item), Ok(1));
  }
  assert_eq!(
    server.poll_event(),
    Some(Event::StreamError(StreamErrorEvent::new(
      sid,
      H2Error::ProtocolError
    )))
  );
  assert!(server.poll_event().is_none());
}

#[test]
fn the_last_error_has_a_place_of_its_own() {
  let limits = Limits::for_server()
    .with_max_events(4)
    .with_max_outbound_octets(200);
  let (_client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
  while server.poll_event().is_some() {}
  fill_send_queue(&mut server, 1);
  let mut wu = [0u8; FRAME_HEADER_LEN + 4];
  let n = encode_window_update(StreamId::ZERO, 1, &mut wu).expect("wu");
  for _ in 0..4 {
    assert_eq!(server.handle_bytes(&wu[..n], |_| {}), Ok(n));
  }
  assert_eq!(server.handle_bytes(&wu[..n], |_| {}), Ok(0));
  // 16,385 octets, one more than a frame may have. No event has been taken.
  assert_eq!(
    server.handle_bytes(&[0, 0x40, 1, 0, 0, 0, 0, 0, 1], |_| {}),
    Err(Error::Protocol(H2Error::FrameSizeError))
  );
  let mut events = Vec::new();
  while let Some(event) = server.poll_event() {
    events.push(event);
  }
  assert_eq!(events.len(), 5);
  assert_eq!(
    events.last(),
    Some(&Event::ConnError(ConnErrorEvent::new(
      H2Error::FrameSizeError
    )))
  );
  // And the peer hears of it.
  let wire = drain_tx(&mut server, usize::MAX);
  let goaway = &wire[200..];
  let (_, raw) = crate::frame::decode_frame(goaway, DEFAULT_MAX_FRAME_SIZE).expect("GOAWAY");
  assert!(matches!(
    raw,
    RawFrame::GoAway(g) if g.error_code() == H2Error::FrameSizeError
  ));
}

#[test]
fn a_goaway_has_a_place_for_every_stream_that_it_ends() {
  // The number asked for is one, which counts as our streams and one more.
  let limits = Limits::for_client()
    .with_max_events(1)
    .with_max_local_streams(3);
  assert_eq!(limits.max_events(), 4);
  let (mut client, _server) = handshake_pair(limits, Limits::for_server(), 4096);
  while client.poll_event().is_some() {}
  let sids: Vec<StreamId> = (0..3)
    .map(|_| client.send_request(&POST_REQ, false).expect("post"))
    .collect();
  assert_eq!(
    client.send_request(&POST_REQ, false),
    Err(Error::MaxConcurrentStreams)
  );

  let mut wire = [0u8; 64];
  let n = encode_ping(b"TAKESONE", false, &mut wire).expect("ping");
  assert_eq!(client.handle_bytes(&wire[..n], no_item), Ok(n));
  let n =
    crate::frame::encode_goaway(StreamId::ZERO, H2Error::NoError, &[], &mut wire).expect("goaway");
  // Three places are free, and it may need four.
  assert_eq!(client.handle_bytes(&wire[..n], no_item), Ok(0));
  assert_eq!(client.active_local_streams(), 3);
  assert!(!client.is_going_away());
  assert!(matches!(client.poll_event(), Some(Event::Ping(_))));
  assert_eq!(client.handle_bytes(&wire[..n], |_| {}), Ok(n));
  let mut ended: Vec<StreamId> = Vec::new();
  let mut goaways = 0;
  while let Some(event) = client.poll_event() {
    match event {
      Event::StreamGoAway(e) => ended.push(e.stream_id()),
      Event::GoAway(_) => goaways += 1,
      other => panic!("{other:?}"),
    }
  }
  ended.sort();
  assert_eq!((ended, goaways), (sids, 1));
}

#[test]
fn our_streams_have_a_bound_of_ours() {
  let limits = Limits::for_client().with_max_local_streams(2);
  let (mut client, mut server) = handshake_pair(limits, Limits::for_server(), 4096);
  let first = client.send_request(&POST_REQ, false).expect("first");
  client.send_request(&POST_REQ, false).expect("second");
  let waiting = client.core.tx.queued_octets();
  assert_eq!(
    client.send_request(&GET_REQ, true),
    Err(Error::MaxConcurrentStreams)
  );
  assert_eq!(client.core.tx.queued_octets(), waiting);
  client.reset_stream(first, H2Error::Cancel).expect("reset");
  assert_eq!(
    client.send_request(&GET_REQ, true),
    Ok(StreamId::new(5).expect("5"))
  );
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 3);
  // A server opens none, and its events need no room for them.
  assert_eq!(Limits::for_server().max_local_streams(), 0);
  assert_eq!(Limits::for_server().with_max_events(0).max_events(), 1);
}

#[test]
fn our_pings_wait_for_their_answers() {
  let limits = Limits::for_client().with_max_pending_pings(2);
  let (mut client, mut server) = handshake_pair(limits, Limits::for_server(), 4096);
  let mut cap = Captured::default();
  client.send_ping([1; 8]).expect("1");
  client.send_ping([2; 8]).expect("2");
  assert_eq!(client.send_ping([3; 8]), Err(Error::WouldBlock));
  let wire = drain_tx(&mut client, usize::MAX);
  assert_eq!(frame_headers(&wire).len(), 2);
  // They are out, and no answer is there.
  assert_eq!(client.send_ping([3; 8]), Err(Error::WouldBlock));
  // The one of a shutdown has its own place.
  client
    .begin_graceful_shutdown(*b"SHUTDOWN")
    .expect("phase 1");
  assert_eq!(server.handle_bytes(&wire, |_| {}), Ok(wire.len()));
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("answers");
  client.send_ping([3; 8]).expect("3");
}

#[test]
fn settings_stay_within_the_limits() {
  let limits = Limits::for_server()
    .with_header_table_size(1_000)
    .with_max_concurrent_streams(10)
    .with_max_header_list_size(2_000)
    .with_max_frame_size(20_000)
    .expect("frame size");
  let (mut client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
  let above = [
    SettingsUpdate::new().with_header_table_size(1_001),
    SettingsUpdate::new().with_max_concurrent_streams(Some(11)),
    SettingsUpdate::new().with_max_concurrent_streams(None),
    SettingsUpdate::new().with_max_header_list_size(Some(2_001)),
    SettingsUpdate::new().with_max_header_list_size(None),
    SettingsUpdate::new()
      .with_max_frame_size(20_001)
      .expect("frame size"),
  ];
  let before = *server.local_settings();
  for update in above {
    assert!(
      matches!(server.update_settings(update), Err(Error::InvalidState(_))),
      "{update:?}"
    );
  }
  assert!(server.poll_transmit().is_none());
  // Down, and up again to where they were. A window needs no memory here.
  let mut cap = Captured::default();
  for (table, streams, list) in [(0, 1, 100), (1_000, 10, 2_000)] {
    let update = SettingsUpdate::new()
      .with_header_table_size(table)
      .with_max_concurrent_streams(Some(streams))
      .with_max_header_list_size(Some(list))
      .with_initial_window_size(1 << 20)
      .expect("window");
    server.update_settings(update).expect("within the limits");
    pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("s->c");
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
    assert_eq!(
      server.local_settings().max_concurrent_streams(),
      Some(streams)
    );
  }
  assert_eq!(server.local_settings().header_table_size(), 1_000);
  assert_eq!(
    server.local_settings().max_header_list_size(),
    before.max_header_list_size()
  );
}

#[test]
fn the_send_queue_never_goes_below_the_opening() {
  // The least that counts is enough for what `start` sends.
  let limits = Limits::for_client().with_max_outbound_octets(0);
  assert_eq!(limits.max_outbound_octets(), 128);
  let limits = limits
    .with_header_table_size(1)
    .with_enable_connect_protocol(true)
    .with_max_frame_size(20_000)
    .and_then(|limits| limits.with_initial_window_size(1))
    .expect("limits");
  let (mut client, _server) = handshake_pair(limits, Limits::for_server(), 4096);
  client.send_ping(*b"WITHROOM").expect("ping");
}

#[test]
fn a_request_without_a_slot_changes_nothing() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let headers = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
    ("x-indexed", "by the encoder"),
  ];
  client.core.streams = StreamStore::new_in(0, Global);
  assert_eq!(client.send_request(&headers, true), Err(Error::NoMemory));
  assert_eq!(client.core.hpack_encoder.table_len(), 0);
  assert!(client.poll_transmit().is_none());
  assert_eq!(client.active_local_streams(), 0);
  assert_eq!(client.last_local_stream_id(), StreamId::ZERO);

  // With a slot the same request goes out, and the peer can read it.
  client.core.streams = StreamStore::new_in(1, Global);
  let sid = client.send_request(&headers, true).expect("request");
  assert_eq!(sid, StreamId::new(1).expect("1"));
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].fields.len(), headers.len());
}

#[test]
fn a_priority_without_a_place_changes_nothing() {
  let (mut client, _server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let idle = StreamId::new(1).expect("1");
  client.core.prioritized_idle = PrioritizedIdleSet::new_in(0, Global);
  assert_eq!(
    client.send_priority_update(idle, Priority::default()),
    Err(Error::NoMemory)
  );
  assert!(client.poll_transmit().is_none());
  assert_eq!(client.core.prioritized_idle.len_u32(), 0);
}

#[test]
fn a_request_of_the_peer_without_a_slot_is_decoded_and_refused() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  server.core.streams = StreamStore::new_in(1, Global);
  let request = |path| {
    [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", path),
    ]
  };
  let first = client.send_request(&request("/1"), true).expect("first");
  let second = client.send_request(&request("/2"), true).expect("second");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, first);
  let refused = StreamErrorEvent::new(second, H2Error::RefusedStream);
  let mut events = Vec::new();
  while let Some(event) = server.poll_event() {
    events.push(event);
  }
  assert!(events.contains(&Event::StreamError(refused)), "{events:?}");
  assert_eq!(server.active_peer_streams(), 1);

  // The slot is free again, and the table has the path of the refused request.
  server
    .send_response(first, &[(":status", "204")], true)
    .expect("response");
  let third = client.send_request(&request("/2"), true).expect("third");
  let mut cap = Captured::default();
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("c->s");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, third);
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(name, value)| name == b":path" && value == b"/2")
  );
}

/// The numbers that come with the items of `wire`, by kind, and with the events
/// behind them.
fn numbers<Ro: Role>(
  conn: &mut Connection<Ro>,
  wire: &[u8],
) -> (Vec<(&'static str, Option<u32>)>, Vec<Event>) {
  let mut items = Vec::new();
  let taken = conn
    .handle_bytes(wire, |item| match item {
      InboundItem::HeaderField(item) => items.push(("field", item.attached())),
      InboundItem::HeadersComplete(item) => items.push(("head", item.attached())),
      InboundItem::HeadersRejected(item) => items.push(("rejected", item.attached())),
      InboundItem::Data(item) => items.push(("data", item.attached())),
      InboundItem::HeadersTooLarge(_) | InboundItem::GoAway(_) => {}
    })
    .expect("handle_bytes");
  assert_eq!(taken, wire.len());
  items.dedup();
  let mut events = Vec::new();
  while let Some(event) = conn.poll_event() {
    events.push(event);
  }
  (items, events)
}

#[test]
fn a_number_comes_back_with_each_item_and_event_of_its_stream() {
  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  while client.poll_event().is_some() {}
  while server.poll_event().is_some() {}
  let sid = client.send_request(&POST_REQ, false).expect("request");
  client.attach(sid, 7).expect("attach");
  assert_eq!(client.stream(sid).and_then(|s| s.attached()), Some(7));

  // The stream is new to the server, and so has no number yet.
  let (items, _) = numbers(&mut server, &drain_tx(&mut client, usize::MAX));
  assert_eq!(items, [("field", None), ("head", None)]);
  server.attach(sid, 1).expect("attach");
  server.attach(sid, 0).expect("another number");

  client.send_data(sid, b"body", false).expect("data");
  client
    .send_priority_update(sid, Priority::default())
    .expect("priority");
  let (items, events) = numbers(&mut server, &drain_tx(&mut client, usize::MAX));
  assert_eq!(items, [("data", Some(0))]);
  assert_eq!(
    events,
    [Event::PriorityUpdate(
      PriorityUpdateEvent::new(sid, Priority::default()).with_attached(Some(0))
    )]
  );

  server.grant_connection_window(5).expect("connection");
  server.grant_stream_window(sid, 5).expect("stream");
  server
    .send_response(sid, &[(":status", "200")], false)
    .expect("response");
  server.send_data(sid, b"answer", false).expect("data");
  let (items, events) = numbers(&mut client, &drain_tx(&mut server, usize::MAX));
  assert_eq!(
    items,
    [("field", Some(7)), ("head", Some(7)), ("data", Some(7))]
  );
  assert_eq!(
    events,
    [
      Event::WindowUpdate(WindowUpdateEvent::new(StreamId::ZERO, 5)),
      Event::WindowUpdate(WindowUpdateEvent::new(sid, 5).with_attached(Some(7))),
    ]
  );

  // Trailers with an uppercase name end the stream on the server, and the reset
  // ends it on the client.
  let mut frame = [0u8; 64];
  let block = [0x00, 0x01, b'A', 0x01, b'b'];
  let n = encode_headers(sid, &block, true, true, None, &mut frame).expect("trailers");
  let (items, events) = numbers(&mut server, &frame[..n]);
  assert_eq!(items, [("field", Some(0)), ("rejected", Some(0))]);
  let error = StreamErrorEvent::new(sid, H2Error::ProtocolError);
  assert_eq!(events, [Event::StreamError(error.with_attached(Some(0)))]);
  let (_, events) = numbers(&mut client, &drain_tx(&mut server, usize::MAX));
  let reset = RstStreamEvent::new(sid, H2Error::ProtocolError);
  assert_eq!(events, [Event::RstStream(reset.with_attached(Some(7)))]);

  assert_eq!(client.attach(sid, 8), Err(Error::Closed));
  let idle = StreamId::new(3).expect("3");
  assert!(matches!(
    client.attach(idle, 8),
    Err(Error::InvalidState(_))
  ));

  // A stream that the server has never seen, and that its GOAWAY ends.
  let unseen = client.send_request(&POST_REQ, false).expect("request");
  client.attach(unseen, 9).expect("attach");
  server.go_away(H2Error::NoError, b"").expect("goaway");
  let (_, events) = numbers(&mut client, &drain_tx(&mut server, usize::MAX));
  let ended = StreamGoAwayEvent::new(unseen, H2Error::NoError);
  assert!(
    events.contains(&Event::StreamGoAway(ended.with_attached(Some(9)))),
    "{events:?}"
  );
}

#[test]
fn the_streams_with_a_priority_stay_sorted() {
  let id = |n| StreamId::new(n).expect("id");
  let mut set = PrioritizedIdleSet::new_in(6, Global);
  for n in [9, 3, 21, 1, 15] {
    assert!(set.has_place());
    set.insert_new(id(n));
  }
  assert_eq!(set.as_slice(), [1, 3, 9, 15, 21]);
  assert_eq!(set.len_u32(), 5);
  assert!(set.contains(id(15)) && !set.contains(id(13)));
  assert_eq!(set.count_above(id(9)), 2);
  assert_eq!(set.count_above(id(10)), 2);
  // Of 9, 15 and 21 the first leaves two behind it that count.
  assert_eq!(set.smallest_openable(id(5), 0, 3), Some(id(9)));
  assert_eq!(set.smallest_openable(id(5), 0, 2), Some(id(15)));
  assert_eq!(set.smallest_openable(id(5), 2, 2), None);
  set.retire_up_to(id(3));
  assert_eq!(set.as_slice(), [9, 15, 21]);
  set.retire_above(id(15));
  assert_eq!(set.as_slice(), [9, 15]);
  assert_eq!(
    set.track_if_within(id(9), 0, 0, 2, 2),
    PriorityTrackResult::AlreadyTracked
  );
  assert_eq!(
    set.track_if_within(id(11), 0, 0, 2, 9),
    PriorityTrackResult::OverConfiguredLimit
  );
  assert_eq!(
    set.track_if_within(id(11), 0, 0, 9, 2),
    PriorityTrackResult::OverAckedLimit
  );
  assert_eq!(
    set.track_if_within(id(11), 0, 0, 9, 9),
    PriorityTrackResult::Inserted
  );
  assert_eq!(set.as_slice(), [9, 11, 15]);
}

type Lines<'a> = Vec<(&'a str, &'a str)>;

/// Sends `head`, and looks whether the server reads the same and has every entry that
/// the client's table has, at the same index.
fn arrives(client: &mut Driven<Client>, server: &mut Driven<Server>, head: &Lines<'_>) {
  client
    .send_request(&head.as_slice(), true)
    .expect("a good head");
  let mut cap = Captured::default();
  pump(client, server, 4096, 4096, &mut cap).expect("the tables are in step");
  let read = &cap.headers[0].fields;
  let read: Vec<(&[u8], &[u8])> = read.iter().map(|(n, v)| (&n[..], &v[..])).collect();
  let sent: Vec<(&[u8], &[u8])> = head
    .iter()
    .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
    .collect();
  assert_eq!(read, sent);
  let encoder = &client.core.hpack_encoder;
  for index in 0..encoder.table_len() {
    let theirs = server.core.hpack_decoder.table_entry(index);
    assert_eq!(encoder.table_entry(index), theirs, "entry {index}");
  }
  let sid = cap.headers[0].stream_id;
  server
    .send_response(sid, &[(":status", "204")], true)
    .expect("answer");
  pump(server, client, 4096, 4096, &mut Captured::default()).expect("s->c");
  while client.poll_event().is_some() || server.poll_event().is_some() {}
}

/// Fails to send a head because of `fault`, and looks whether that leaves the queue as it
/// was.
fn fails(client: &mut Driven<Client>, head: &Lines<'_>, fault: Fault) {
  let head = match fault {
    Fault::Wrong(at) => {
      let mut head = head.clone();
      head.insert(at, ("X-Upper", "not in HTTP/2"));
      head
    }
    Fault::Long(at) => {
      let mut head = head.clone();
      head.insert(at.max(4), ("x-long", LONG));
      head
    }
    Fault::NoRoom(left) => {
      fill_send_queue(client, left + 1);
      head.clone()
    }
  };
  let before = client.core.tx.queued_octets();
  let answer = client.send_request(&head.as_slice(), true);
  match fault {
    Fault::Wrong(_) => assert!(matches!(answer, Err(Error::InvalidHeaders(_)))),
    Fault::Long(_) => assert_eq!(answer, Err(Error::HeaderListTooLarge)),
    Fault::NoRoom(_) => assert_eq!(answer, Err(Error::WouldBlock)),
  }
  assert_eq!(client.core.tx.queued_octets(), before);
  assert_eq!(client.active_local_streams(), 0);
  if matches!(fault, Fault::NoRoom(_)) {
    // No real frames.
    let _ = drain_tx(client, usize::MAX);
  }
}

#[derive(Debug, Copy, Clone)]
enum Fault {
  /// A field at this place that HTTP/2 does not allow.
  Wrong(usize),
  /// A field at this place that makes the list too long for the peer.
  Long(usize),
  /// So many octets are left in the queue.
  NoRoom(usize),
}

const LONG: &str = match core::str::from_utf8(&[b'~'; 2_000]) {
  Ok(long) => long,
  Err(_) => "",
};

/// A pair whose tables have `table` octets.
fn pair_with_tables(table: u32) -> (Driven<Client>, Driven<Server>) {
  let ours = Limits::for_client().with_encoder_table_size(table);
  let theirs = Limits::for_server()
    .with_header_table_size(table)
    .with_max_header_list_size(2_000);
  handshake_pair(ours, theirs, 4096)
}

/// The server allows a table of another size, and the client has heard of it. Its next
/// block has to say so.
fn resize(client: &mut Driven<Client>, server: &mut Driven<Server>, table: u32) {
  let update = SettingsUpdate::new().with_header_table_size(table);
  server.update_settings(update).expect("settings");
  let mut cap = Captured::default();
  pump(server, client, 4096, 4096, &mut cap).expect("s->c");
  pump(client, server, 4096, 4096, &mut cap).expect("c->s");
  while client.poll_event().is_some() || server.poll_event().is_some() {}
}

fn get_with<'a>(more: &[(&'a str, &'a str)]) -> Lines<'a> {
  let mut head = GET_REQ.to_vec();
  head.extend_from_slice(more);
  head
}

#[test]
fn a_head_that_fails_leaves_the_tables_in_step() {
  let first = get_with(&[("x-one", "1111 1111 1111"), ("x-two", "2222 2222 2222")]);
  let failing = get_with(&[
    ("x-three", "3333 3333 3333"),
    ("x-one", "1111 1111 1111"),
    ("x-four", "4444 4444 4444"),
    ("x-five", "5555 5555 5555"),
  ]);
  // The tables hold nothing, one entry, three, or all.
  // Under Miri, run a smaller grid so the test fits the crate budget.
  let (tables, resized, place_step, no_room_step) = if cfg!(miri) {
    (&[170][..], &[true][..], 3, 24)
  } else {
    (&[0, 60, 170, 4_096][..], &[false, true][..], 1, 3)
  };
  for &table in tables {
    for &is_resized in resized {
      let places = failing.len();
      let faults = (0..=places)
        .step_by(place_step)
        .flat_map(|at| [Fault::Wrong(at), Fault::Long(at)])
        // The block takes 71 octets at least.
        .chain((0..70).step_by(no_room_step).map(Fault::NoRoom));
      for fault in faults {
        let (mut client, mut server) = pair_with_tables(table);
        arrives(&mut client, &mut server, &first);
        if is_resized {
          resize(&mut client, &mut server, table / 2);
        }
        let known = client.core.hpack_encoder.table_len();
        fails(&mut client, &failing, fault);
        assert!(client.core.hpack_encoder.table_len() <= known);
        let follow: &[&Lines<'_>] = if cfg!(miri) {
          &[&first, &failing]
        } else {
          &[&first, &failing, &first]
        };
        for &head in follow {
          arrives(&mut client, &mut server, head);
        }
      }
    }
  }
}

mod in_step {
  use proptest::prelude::*;

  use super::*;

  #[derive(Debug, Clone)]
  enum Step {
    Good(Vec<(usize, usize)>),
    Fails(Vec<(usize, usize)>, Fault),
    Resize(u32),
  }

  const NAMES: [&str; 5] = ["x-a", "accept", "cookie", "x-longer-name", "user-agent"];
  const VALUES: [&str; 6] = ["", "1", "two", "a value", "another value, longer", "*/*"];

  const MAX_LINES: usize = if cfg!(miri) { 3 } else { 8 };
  const MAX_STEPS: usize = if cfg!(miri) { 6 } else { 25 };

  fn step() -> impl Strategy<Value = Step> {
    let lines = || prop::collection::vec((0..NAMES.len(), 0..VALUES.len()), 0..=MAX_LINES);
    let fault = prop_oneof![
      (0usize..=4).prop_map(Fault::Wrong),
      (0usize..=4).prop_map(Fault::Long),
      (0usize..=20).prop_map(Fault::NoRoom),
    ];
    prop_oneof![
      4 => lines().prop_map(Step::Good),
      4 => (lines(), fault).prop_map(|(lines, fault)| Step::Fails(lines, fault)),
      1 => (0u32..=300).prop_map(Step::Resize),
    ]
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 1 } else { 128 },
      failure_persistence: None,
      ..ProptestConfig::default()
    })]

    #[test]
    fn whatever_fails_in_between(steps in prop::collection::vec(step(), 1..=MAX_STEPS)) {
      let (mut client, mut server) = pair_with_tables(300);
      let head = |lines: &[(usize, usize)]| {
        let more = lines.iter().map(|&(name, value)| (NAMES[name], VALUES[value]));
        get_with(&more.collect::<Vec<_>>())
      };
      for step in steps {
        match step {
          Step::Good(lines) => arrives(&mut client, &mut server, &head(&lines)),
          Step::Fails(lines, fault) => {
            let mut head = head(&lines);
            // Long enough for any `NoRoom`, whatever the table knows.
            head.push(("x-end", "0123456789 0123456789 0123456789"));
            fails(&mut client, &head, fault);
          }
          Step::Resize(table) => resize(&mut client, &mut server, table),
        }
      }
      arrives(&mut client, &mut server, &head(&[(0, 0), (1, 1), (0, 0)]));
    }
  }
}

mod known_fields {
  use proptest::prelude::*;

  use super::*;
  use crate::{hpack::IndexingPolicy, validate::tag_of};

  /// Right and wrong ones, and one that is right behind an `:authority` alone.
  const LINES: [(&str, &str); 14] = [
    ("accept", "*/*"),
    ("host", "a.example"),
    ("content-length", "0"),
    ("content-length", "none"),
    ("te", "trailers"),
    ("te", "gzip"),
    ("x-token", "0123456789"),
    ("X-Upper", "x"),
    ("connection", "close"),
    ("x-space", " x"),
    (":path", "/again"),
    (":unknown", "x"),
    ("", "x"),
    ("cookie", "a=b"),
  ];

  const LIST: usize = 420;

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 2 } else { 256 },
      failure_persistence: None,
      ..ProptestConfig::default()
    })]

    /// A field may come written out, with indexing or without, and by its index, and the
    /// table may shrink and grow. The verdict is always that of the octets.
    #[test]
    fn the_way_of_a_field_does_not_matter(
      heads in prop::collection::vec(
        (
          prop::collection::vec((0..LINES.len(), 0..6), 0..=5),
          prop_oneof![5 => Just(None), 1 => (0u32..=300).prop_map(Some)],
        ),
        1..=20,
      ),
    ) {
      let limits = Limits::for_server()
        .with_header_table_size(300)
        .with_max_header_list_size(LIST as u32);
      let (_client, mut server) = handshake_pair(Limits::for_client(), limits, 4096);
      let mut encoder = HpackEncoder::new(300);
      let mut ids = (1u32..).step_by(2);
      for (lines, table) in heads {
        if let Some(size) = table {
          encoder.set_max_table_size(size).expect("size");
        }
        let mut head: Vec<(&str, &str, IndexingPolicy)> = GET_REQ
          .map(|(name, value)| (name, value, IndexingPolicy::Index))
          .to_vec();
        head.extend(lines.iter().map(|&(line, policy)| {
          let (name, value) = LINES[line];
          let policy = match policy {
            0 => IndexingPolicy::WithoutIndexing,
            1 => IndexingPolicy::NeverIndex,
            _ => IndexingPolicy::Index,
          };
          (name, value, policy)
        }));
        let mut block = Vec::new();
        let mut judge = HeaderValidator::new(MessageKind::Request, ValidationConfig::inbound());
        let mut listed = 0;
        for &(name, value, policy) in &head {
          let (name, value) = (name.as_bytes(), value.as_bytes());
          encoder.encode_field_vec(name, value, policy, &mut block).expect("encode");
          let _ = judge.observe(name, value, Tag::NONE);
          listed += name.len() + value.len() + ENTRY_OVERHEAD;
        }
        let sid = StreamId::new(ids.next().expect("id")).expect("id");
        let mut frame = vec![0; FRAME_HEADER_LEN + block.len()];
        encode_headers(sid, &block, true, true, None, &mut frame).expect("HEADERS");
        let mut cap = Captured::default();
        let taken = server.handle_bytes(&frame, |item| cap.push_item(item));
        prop_assert_eq!(taken, Ok(frame.len()));

        let came = (cap.headers.len(), cap.rejected.len(), cap.too_large.len());
        let right = match judge.finish() {
          _ if listed > LIST => (0, 0, 1),
          Ok(_) => (1, 0, 0),
          Err(_) => (0, 1, 0),
        };
        prop_assert_eq!(came, right, "{:?}", head);
        let decoder = &server.core.hpack_decoder;
        for index in 0.. {
          let Some((name, value)) = decoder.table_entry(index) else {
            break;
          };
          let tag = decoder.table_tag(index).expect("tag");
          prop_assert!(tag.is_none() || tag == tag_of(name, value));
        }
        if came.1 == 0 {
          server.reset_stream(sid, H2Error::Cancel).expect("reset");
        }
        let _ = drain_tx(&mut server, usize::MAX);
        while server.poll_event().is_some() {}
      }
    }
  }
}

#[test]
fn settings_param_count_cap_closes_connection_with_enhance_your_calm() {
  use crate::frame::{RawFrame, SETTING_MAX_CONCURRENT_STREAMS, Setting, decode_frame};

  // Default cap is 64: 64 parameters succeed, 65 end the connection with ENHANCE_YOUR_CALM.
  {
    let (_client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
    let ok_params = vec![Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 100); 64];
    let mut ok_frame = vec![0u8; FRAME_HEADER_LEN + 64 * 6];
    let ok_len = encode_settings_params(&ok_params, &mut ok_frame).expect("encode 64");
    assert_eq!(server.handle_bytes(&ok_frame[..ok_len], |_| {}), Ok(ok_len));
    assert!(!server.is_closed());
    let _ = drain_tx(&mut server, usize::MAX);

    let bad_params = vec![Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 100); 65];
    let mut bad_frame = vec![0u8; FRAME_HEADER_LEN + 65 * 6];
    let bad_len = encode_settings_params(&bad_params, &mut bad_frame).expect("encode 65");
    assert_eq!(
      server.handle_bytes(&bad_frame[..bad_len], |_| {}),
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    );
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::EnhanceYourCalm));

    let wire = drain_tx(&mut server, usize::MAX);
    let (_, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
    let RawFrame::GoAway(ga) = raw else {
      panic!("expected GOAWAY, got {raw:?}");
    };
    assert_eq!(ga.error_code(), H2Error::EnhanceYourCalm);
  }

  // Explicit custom cap via `Limits::with_max_settings_params_per_frame`.
  {
    let s_limits = Limits::for_server().with_max_settings_params_per_frame(10);
    assert_eq!(s_limits.max_settings_params_per_frame(), 10);
    let (_client, mut server) = handshake_pair(Limits::for_client(), s_limits, 4096);

    let ok_params = [Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 64); 10];
    let mut ok_frame = [0u8; FRAME_HEADER_LEN + 10 * 6];
    let ok_len = encode_settings_params(&ok_params, &mut ok_frame).expect("encode 10");
    assert_eq!(server.handle_bytes(&ok_frame[..ok_len], |_| {}), Ok(ok_len));
    assert!(!server.is_closed());
    let _ = drain_tx(&mut server, usize::MAX);

    let bad_params = [Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 64); 11];
    let mut bad_frame = [0u8; FRAME_HEADER_LEN + 11 * 6];
    let bad_len = encode_settings_params(&bad_params, &mut bad_frame).expect("encode 11");
    assert_eq!(
      server.handle_bytes(&bad_frame[..bad_len], |_| {}),
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    );
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::EnhanceYourCalm));

    let wire = drain_tx(&mut server, usize::MAX);
    let (_, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
    let RawFrame::GoAway(ga) = raw else {
      panic!("expected GOAWAY, got {raw:?}");
    };
    assert_eq!(ga.error_code(), H2Error::EnhanceYourCalm);
  }
}

#[test]
fn connection_hpack_header_list_overrun_ends_with_enhance_your_calm() {
  use crate::{
    frame::{RawFrame, decode_frame},
    hpack::IndexingPolicy,
  };

  const MAX_LIST: u32 = 256;

  // Builds a small compressed HPACK block (< 250 octets) whose decoded header-list size exceeds
  // `4 * MAX_LIST = 1024` octets by indexing one 200-octet field and referencing it six times.
  fn build_overrun_block(prefix: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = HpackEncoder::new(4096);
    let mut block = Vec::new();
    for &(name, value) in prefix {
      enc
        .encode_field_vec(name, value, IndexingPolicy::WithoutIndexing, &mut block)
        .expect("encode prefix");
    }
    let big_val = [b'a'; 200];
    enc
      .encode_field_vec(b"x-big", &big_val, IndexingPolicy::Index, &mut block)
      .expect("insert dynamic entry");
    for _ in 0..5 {
      // Dynamic index 62 -> single wire byte 0xbe, adding 5 + 200 + 32 = 237 decoded octets each.
      block.push(0x80 | 62);
    }
    assert!(block.len() < (MAX_LIST as usize) * 4);
    block
  }

  let req_prefix: [(&[u8], &[u8]); 4] = [
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/overrun"),
  ];
  let resp_prefix: [(&[u8], &[u8]); 1] = [(b":status", b"200")];

  // 1. Server `NewPeerRequest` plan: > 4x max_header_list_size closes with ENHANCE_YOUR_CALM.
  {
    let s_limits = Limits::for_server().with_max_header_list_size(MAX_LIST);
    let (_client, mut server) = handshake_pair(Limits::for_client(), s_limits, 4096);
    let block = build_overrun_block(&req_prefix);
    let mut frame = vec![0u8; FRAME_HEADER_LEN + block.len()];
    let n = encode_headers(
      StreamId::new(1).expect("sid"),
      &block,
      true,
      true,
      None,
      &mut frame,
    )
    .expect("encode HEADERS");
    let mut cap = Captured::default();
    assert_eq!(
      server.handle_bytes(&frame[..n], |item| cap.push_item(item)),
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    );
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::EnhanceYourCalm));
    assert!(cap.too_large.is_empty());

    let wire = drain_tx(&mut server, usize::MAX);
    let (_, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
    let RawFrame::GoAway(ga) = raw else {
      panic!("expected GOAWAY, got {raw:?}");
    };
    assert_eq!(ga.error_code(), H2Error::EnhanceYourCalm);
  }

  // 2. Client `Existing` response plan: > 4x max_header_list_size closes with ENHANCE_YOUR_CALM.
  {
    let c_limits = Limits::for_client().with_max_header_list_size(MAX_LIST);
    let (mut client, mut server) = handshake_pair(c_limits, Limits::for_server(), 4096);
    let sid = client.send_request(&GET_REQ, true).expect("send_request");
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("deliver req");

    let block = build_overrun_block(&resp_prefix);
    let mut frame = vec![0u8; FRAME_HEADER_LEN + block.len()];
    let n = encode_headers(sid, &block, true, true, None, &mut frame).expect("encode HEADERS");
    assert_eq!(
      client.handle_bytes(&frame[..n], |item| cap.push_item(item)),
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    );
    assert!(client.is_closed());
    assert_eq!(client.fatal_error(), Some(H2Error::EnhanceYourCalm));

    let wire = drain_tx(&mut client, usize::MAX);
    let (_, raw) = decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE).expect("goaway");
    let RawFrame::GoAway(ga) = raw else {
      panic!("expected GOAWAY, got {raw:?}");
    };
    assert_eq!(ga.error_code(), H2Error::EnhanceYourCalm);
  }

  // 3. Server `Discard` plan (trailing HEADERS after local reset) also catches > 4x overrun.
  {
    let s_limits = Limits::for_server().with_max_header_list_size(MAX_LIST);
    let (mut client, mut server) = handshake_pair(Limits::for_client(), s_limits, 4096);
    let sid = client.send_request(&POST_REQ, false).expect("send_request");
    let mut cap = Captured::default();
    pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("deliver req");
    server.reset_stream(sid, H2Error::Cancel).expect("reset");
    let _ = drain_tx(&mut server, usize::MAX);

    let block = build_overrun_block(&[]);
    let mut frame = vec![0u8; FRAME_HEADER_LEN + block.len()];
    let n = encode_headers(sid, &block, true, true, None, &mut frame).expect("encode trailers");
    assert_eq!(
      server.handle_bytes(&frame[..n], |item| cap.push_item(item)),
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    );
    assert!(server.is_closed());
    assert_eq!(server.fatal_error(), Some(H2Error::EnhanceYourCalm));
  }
}

#[test]
fn failing_headers_supplier_rolls_back_hpack_and_sends_nothing() {
  struct FailingHeaders<'a> {
    fields: &'a [(&'a [u8], &'a [u8])],
  }

  impl Headers for FailingHeaders<'_> {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
      for &(name, value) in self.fields {
        f(HeaderField::new(name, value));
      }
      Err(Error::InvalidState("supplier aborted"))
    }
  }

  let (mut client, mut server) = handshake_pair(Limits::for_client(), Limits::for_server(), 4096);
  let mut cap = Captured::default();

  // 1. Failing `send_request` emits novel dynamic-table fields then aborts: nothing queued,
  //    stream ID not consumed, and HPACK encoder rolls back so the next request stays in sync.
  let bad_req = FailingHeaders {
    fields: &[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/aborted"),
      (b"x-undo-req-a", b"value-alpha-123456"),
      (b"x-undo-req-b", b"value-beta-789012"),
    ],
  };
  assert_eq!(
    client.send_request(&bad_req, false),
    Err(Error::InvalidState("supplier aborted"))
  );
  assert!(client.poll_transmit().is_none());
  assert_eq!(client.active_local_streams(), 0);
  assert_eq!(client.last_local_stream_id(), StreamId::ZERO);

  // Follow with a valid request carrying the same custom fields: if undo had failed, the encoder
  // would reference evicted/unseen dynamic entries and the server would hit COMPRESSION_ERROR.
  let good_req: [(&str, &str); 6] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/ok"),
    ("x-undo-req-a", "value-alpha-123456"),
    ("x-undo-req-b", "value-beta-789012"),
  ];
  let sid = client.send_request(&good_req, true).expect("valid request");
  assert_eq!(sid.get(), 1);
  pump(&mut client, &mut server, 4096, 4096, &mut cap).expect("server decodes valid request");
  assert_eq!(cap.headers.len(), 1);
  assert_eq!(cap.headers[0].stream_id, sid);
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(n, v)| n == b"x-undo-req-a" && v == b"value-alpha-123456")
  );
  cap.headers.clear();

  // 2. Failing `send_response`: nothing queued, stream still open, HPACK stays in sync.
  let bad_resp = FailingHeaders {
    fields: &[
      (b":status", b"200"),
      (b"x-undo-resp-a", b"resp-alpha-123456"),
      (b"x-undo-resp-b", b"resp-beta-789012"),
    ],
  };
  assert_eq!(
    server.send_response(sid, &bad_resp, true),
    Err(Error::InvalidState("supplier aborted"))
  );
  assert!(server.poll_transmit().is_none());
  assert_eq!(
    server.stream(sid).expect("stream still open").state(),
    StreamState::HalfClosedRemote
  );

  let good_resp: [(&str, &str); 3] = [
    (":status", "200"),
    ("x-undo-resp-a", "resp-alpha-123456"),
    ("x-undo-resp-b", "resp-beta-789012"),
  ];
  server
    .send_response(sid, &good_resp, false)
    .expect("valid response");
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("client decodes valid response");
  assert_eq!(cap.headers.len(), 1);
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(n, v)| n == b"x-undo-resp-a" && v == b"resp-alpha-123456")
  );
  cap.headers.clear();

  // 3. Failing `send_trailers`: nothing queued, stream still open, HPACK stays in sync.
  let bad_trailers = FailingHeaders {
    fields: &[
      (b"x-undo-tr-a", b"trailer-alpha-123456"),
      (b"x-undo-tr-b", b"trailer-beta-789012"),
    ],
  };
  assert_eq!(
    server.send_trailers(sid, &bad_trailers),
    Err(Error::InvalidState("supplier aborted"))
  );
  assert!(server.poll_transmit().is_none());

  let good_trailers: [(&str, &str); 2] = [
    ("x-undo-tr-a", "trailer-alpha-123456"),
    ("x-undo-tr-b", "trailer-beta-789012"),
  ];
  server
    .send_trailers(sid, &good_trailers)
    .expect("valid trailers");
  pump(&mut server, &mut client, 4096, 4096, &mut cap).expect("client decodes valid trailers");
  assert_eq!(cap.headers.len(), 1);
  assert!(cap.headers[0].is_trailers);
  assert!(
    cap.headers[0]
      .fields
      .iter()
      .any(|(n, v)| n == b"x-undo-tr-a" && v == b"trailer-alpha-123456")
  );
}

#[test]
fn probe_h2_proto_sizes() {
  use std::mem::size_of;
  eprintln!(
    "PROBE_H2_PROTO: Connection<Server> = {}",
    size_of::<Connection<Server>>()
  );
  eprintln!(
    "PROBE_H2_PROTO: Core<Server> = {}",
    size_of::<Core<Server, std::alloc::Global>>()
  );
  eprintln!("PROBE_H2_PROTO:   limits = {}", size_of::<Limits>());
  eprintln!(
    "PROBE_H2_PROTO:   pending_local_pings = {}",
    size_of::<PendingLocalPings<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   active_local_settings = {}",
    size_of::<Settings>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   pending_local_settings = {}",
    size_of::<PendingSettingsQueue>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   peer_settings = {}",
    size_of::<Settings>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   id_tracker = {}",
    size_of::<StreamIdTracker>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   concurrency = {}",
    size_of::<ConcurrencyTracker>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   prioritized_idle = {}",
    size_of::<PrioritizedIdleSet<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   streams (StreamStore) = {}",
    size_of::<StreamStore<StreamEntry, std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   StreamEntry = {}",
    size_of::<StreamEntry>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   closed_history = {}",
    size_of::<ClosedHistory>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   conn_send_window = {}",
    size_of::<SendWindow>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   conn_recv_window = {}",
    size_of::<RecvWindow>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   hpack_decoder (OwnedDecoder) = {}",
    size_of::<OwnedDecoder<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   hpack_encoder (OwnedEncoder) = {}",
    size_of::<OwnedEncoder<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   tx (TxEngine) = {}",
    size_of::<TxEngine<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   events (EventQueue) = {}",
    size_of::<EventQueue<std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO:   QueuedEvent = {}",
    size_of::<QueuedEvent>()
  );
  eprintln!("PROBE_H2_PROTO: rx_data = {}", size_of::<Option<DataRx>>());
  eprintln!(
    "PROBE_H2_PROTO: rx_active_header = {}",
    size_of::<Option<FrameHeader>>()
  );
  eprintln!(
    "PROBE_H2_PROTO: rx_payload = {}",
    size_of::<Block<u8, std::alloc::Global>>()
  );
  eprintln!(
    "PROBE_H2_PROTO: continuation = {}",
    size_of::<ContinuationAssembler<Block<u8, std::alloc::Global>>>()
  );
  panic!("PROBE_H2_PROTO_DUMP");
}
