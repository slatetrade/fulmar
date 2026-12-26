#![cfg(all(
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]

//! TLS record-boundary tests for `fulmar-h2` over `http-sim` (`TlsClient::connect` on
//! `NetStream::boxed`, paired with `TlsServer::accept` over bare `h2-proto`).

mod pooled_common;

use fulmar_h2::{ClientConnection, ClientDriver, H2, KeepAlive, Never, Options, tcp_options};
use fulmar_net::{
  ClientPool, ConnectInfo, DialOptions, Dialer, Established, Lease, NetStream, Protocol,
  SharedConnection, TlsClient, TlsServer,
};
use fulmar_proto::{
  Body, Bytes, Error, ErrorKind, InputEnd, Origin, Phase, Request, RetryClass, StatusCode,
  Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use fulmar_tls::rustls::{client::Resumption, server::Tls13Tickets};
use h2_proto::{
  Connection as CoreConn, Event, H2Error, HeaderField, Headers, InboundItem, Limits as CoreLimits,
  Server as CoreServer, StreamId,
};
use http_sim::{Plan, Side, Trace, link};
use std::{
  collections::{BTreeMap, VecDeque},
  future::{Future, poll_fn},
  io::IoSlice,
  num::NonZeroUsize,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Duration,
};
use tokio::time::Instant as TokioInstant;

type TokioNet = agnostic_net::tokio::Net;
type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;
type TokioTcp = agnostic_net::tokio::TcpStream;

fn stream_id(n: u32) -> StreamId {
  StreamId::new(n).expect("valid stream id")
}

// =========================================================================
// TLS record framing inspector
// =========================================================================

#[derive(Debug, Clone, Copy)]
struct TlsRecordSpan {
  content_type: u8,
  wire_start: usize,
  wire_end: usize,
  payload_len: usize,
}

/// Parses consecutive TLS records using the 5-octet TLS record header (`type`, 2-byte version,
/// 2-byte length). Returns all complete records and the byte offset past the last complete record.
fn parse_tls_records(wire: &[u8]) -> (Vec<TlsRecordSpan>, usize) {
  let mut records = Vec::new();
  let mut pos = 0usize;
  while pos + 5 <= wire.len() {
    let content_type = wire[pos];
    let payload_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
    let end = pos + 5 + payload_len;
    if end > wire.len() {
      break;
    }
    records.push(TlsRecordSpan {
      content_type,
      wire_start: pos,
      wire_end: end,
      payload_len,
    });
    pos = end;
  }
  (records, pos)
}

/// Walks consecutive 9-byte-header HTTP/2 frames in `plaintext` and returns `true` iff every
/// frame ends cleanly inside `plaintext` with zero trailing partial bytes.
fn h2_frames_align_to_slice(plaintext: &[u8]) -> bool {
  let mut pos = 0usize;
  while pos < plaintext.len() {
    if pos + 9 > plaintext.len() {
      return false;
    }
    let len = ((plaintext[pos] as usize) << 16)
      | ((plaintext[pos + 1] as usize) << 8)
      | (plaintext[pos + 2] as usize);
    let end = pos + 9 + len;
    if end > plaintext.len() {
      return false;
    }
    pos = end;
  }
  pos == plaintext.len()
}

// =========================================================================
// Bare `h2-proto` server running over `TlsServer`-accepted `NetStream`
// =========================================================================

struct OwnedHeaders(Vec<(Vec<u8>, Vec<u8>)>);

impl Headers for OwnedHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
    for (k, v) in &self.0 {
      f(HeaderField::new(k, v));
    }
    Ok(())
  }
}

#[derive(Default, Clone, Debug)]
struct ServerStream {
  headers_complete: bool,
  data: Vec<u8>,
  end_stream: bool,
}

struct TlsH2Server {
  stream: NetStream<TokioTcp>,
  conn: CoreConn<CoreServer>,
  streams: BTreeMap<StreamId, ServerStream>,
  goaways: Vec<(StreamId, H2Error)>,
  tx_buf: VecDeque<u8>,
  auto_release: bool,
  peer_settings: bool,
  settings_acked: bool,
  eof: bool,
  record_plaintexts: Vec<Vec<u8>>,
  record_plaintexts_capture: bool,
}

impl TlsH2Server {
  fn new(stream: NetStream<TokioTcp>, limits: CoreLimits, auto_release: bool) -> Self {
    let mut conn = CoreConn::<CoreServer>::new(limits);
    conn.start().expect("server core start");
    let mut server = Self {
      stream,
      conn,
      streams: BTreeMap::new(),
      goaways: Vec::new(),
      tx_buf: VecDeque::new(),
      auto_release,
      peer_settings: false,
      settings_acked: false,
      eof: false,
      record_plaintexts: Vec::new(),
      record_plaintexts_capture: false,
    };
    server.drain_tx();
    server
  }

  fn drain_tx(&mut self) {
    while let Some(tx) = self.conn.poll_transmit() {
      let bytes = tx.bytes();
      let len = bytes.len();
      self.tx_buf.extend(bytes.iter().copied());
      let _ = self.conn.consume_transmit(len);
    }
  }

  fn send_response(&mut self, sid: StreamId, status: u16, body: &[u8]) {
    let end_head = body.is_empty();
    let hdrs = OwnedHeaders(vec![(b":status".to_vec(), status.to_string().into_bytes())]);
    if self.conn.send_response(sid, &hdrs, end_head) == Err(h2_proto::Error::WouldBlock) {
      self.drain_tx();
      self.conn.send_response(sid, &hdrs, end_head).unwrap();
    }
    self.drain_tx();
    if !body.is_empty() {
      let mut off = 0usize;
      while off < body.len() {
        let chunk = (body.len() - off).min(16_384);
        let is_last = off + chunk == body.len();
        let start = self
          .conn
          .start_data(sid, chunk, is_last)
          .expect("start_data");
        let n = start.len();
        self.tx_buf.extend(start.header().iter().copied());
        self.tx_buf.extend(body[off..off + n].iter().copied());
        off += n;
        if n == 0 {
          break;
        }
      }
    }
  }

  fn feed_plaintext(&mut self, input: &[u8]) {
    let mut pos = 0usize;
    while pos < input.len() {
      let mut to_release = Vec::new();
      let res = self.conn.handle_bytes(&input[pos..], |item| match item {
        InboundItem::HeadersComplete(hc) => {
          let sid = hc.stream_id();
          let st = self.streams.entry(sid).or_default();
          if !hc.is_trailers() {
            st.headers_complete = true;
          }
          if hc.end_stream() || hc.is_trailers() {
            st.end_stream = true;
          }
        }
        InboundItem::Data(d) => {
          let sid = d.stream_id();
          let payload = d.payload();
          let st = self.streams.entry(sid).or_default();
          st.data.extend_from_slice(payload);
          if !payload.is_empty() {
            to_release.push((sid, payload.len() as u32));
          }
          if d.end_stream() {
            st.end_stream = true;
          }
        }
        InboundItem::GoAway(ga) => {
          self.goaways.push((ga.last_stream_id(), ga.error_code()));
        }
        _ => {}
      });

      if self.auto_release {
        for (sid, len) in to_release {
          if self.conn.release_data(sid, len) == Err(h2_proto::Error::WouldBlock) {
            self.drain_tx();
            let _ = self.conn.release_data(sid, len);
          }
        }
      }

      let mut evs = 0usize;
      while let Some(ev) = self.conn.poll_event() {
        evs += 1;
        match ev {
          Event::PeerSettings(_) => self.peer_settings = true,
          Event::SettingsAck => self.settings_acked = true,
          Event::GoAway(ga) => {
            self.goaways.push((ga.last_stream_id(), ga.error_code()));
          }
          _ => {}
        }
      }
      self.drain_tx();

      match res {
        Ok(n) => {
          pos += n;
          if n == 0 && evs == 0 {
            break;
          }
        }
        Err(_) => break,
      }
    }
  }

  fn poll_write_step(&mut self, cx: &mut Context<'_>) -> bool {
    self.drain_tx();
    let mut moved = false;
    while !self.tx_buf.is_empty() {
      let (front, _) = self.tx_buf.as_slices();
      match self.stream.poll_write(cx, &[IoSlice::new(front)]) {
        Poll::Pending => break,
        Poll::Ready(Ok(n)) if n > 0 => {
          self.tx_buf.drain(..n);
          moved = true;
        }
        Poll::Ready(_) => {
          self.tx_buf.clear();
          break;
        }
      }
    }
    if self.stream.waiting() > 0 {
      let _ = self.stream.poll_flush(cx);
    }
    moved
  }

  fn poll_read_step(&mut self, cx: &mut Context<'_>, room: usize) -> bool {
    if self.eof {
      return false;
    }
    match self.stream.poll_fill(cx, room) {
      Poll::Pending => {
        self.stream.settle();
        false
      }
      Poll::Ready(Ok(0)) => {
        self.stream.settle();
        self.eof = true;
        let _ = self.conn.handle_eof();
        true
      }
      Poll::Ready(Ok(_)) => {
        let data = self.stream.filled().to_vec();
        let len = data.len();
        self.stream.consume(len);
        self.stream.settle();
        if self.record_plaintexts_capture && !data.is_empty() {
          self.record_plaintexts.push(data.clone());
        }
        self.feed_plaintext(&data);
        true
      }
      Poll::Ready(Err(_)) => {
        self.stream.settle();
        self.eof = true;
        true
      }
    }
  }

  fn step_noop(&mut self) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    let mut any = false;
    for _ in 0..64 {
      let w = self.poll_write_step(&mut cx);
      let r = self.poll_read_step(&mut cx, 64 * 1024);
      if !w && !r {
        break;
      }
      any = true;
    }
    any
  }

  async fn flush_all(&mut self) {
    self.drain_tx();
    poll_fn(|cx| {
      while !self.tx_buf.is_empty() {
        let (front, _) = self.tx_buf.as_slices();
        match self.stream.poll_write(cx, &[IoSlice::new(front)]) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Ok(n)) if n > 0 => {
            self.tx_buf.drain(..n);
          }
          Poll::Ready(_) => return Poll::Ready(()),
        }
      }
      match self.stream.poll_flush(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(_) => Poll::Ready(()),
      }
    })
    .await;
  }

  async fn shutdown(&mut self) {
    self.flush_all().await;
    let _ = poll_fn(|cx| self.stream.poll_shutdown(cx)).await;
  }

  fn headers_complete(&self, sid: StreamId) -> bool {
    self.streams.get(&sid).is_some_and(|s| s.headers_complete)
  }

  fn stream_ended(&self, sid: StreamId) -> bool {
    self.streams.get(&sid).is_some_and(|s| s.end_stream)
  }

  fn input_end(&self) -> Option<InputEnd> {
    self.stream.input_end()
  }
}

fn tls_pair_configs(tickets: Tls13Tickets) -> (TlsClient, TlsServer) {
  let authority = pooled_common::Authority::new("fulmar-h2-tls-records");
  let provider = pooled_common::tls13_provider();
  let mut cli_cfg = pooled_common::client_config(&provider, &authority);
  if tickets.default == 0 {
    // Disable client session storage (including `kx_hint`) so every connection sends an identical
    // `ClientHello` length when deterministic wire offsets are measured across connections.
    cli_cfg.resumption = Resumption::disabled();
  }
  let srv_cfg = pooled_common::server_config(&provider, authority.issue("127.0.0.1"), tickets);
  (
    TlsClient::from_config(Arc::new(cli_cfg)),
    TlsServer::from_config(srv_cfg, &[Version::H2]).expect("TlsServer"),
  )
}

async fn connect_tls_sim(
  seed: u64,
  plan: Plan,
  tls_client: &TlsClient,
  tls_server: &TlsServer,
) -> (NetStream<TokioTcp>, NetStream<TokioTcp>, Trace, Trace) {
  let (c_end, s_end) = link(seed, plan);
  let c_trace = c_end.trace();
  let s_trace = s_end.trace();
  let c_plain = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_plain = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (c_res, s_res) = tokio::join!(
    tls_client.connect(c_plain, "127.0.0.1", &[Version::H2]),
    tls_server.accept(s_plain),
  );
  let c_stream = c_res.expect("client TLS handshake");
  let s_stream = s_res.expect("server TLS handshake");
  assert_eq!(c_stream.info().version(), Some(Version::H2));
  assert_eq!(s_stream.info().version(), Some(Version::H2));
  (c_stream, s_stream, c_trace, s_trace)
}

fn large_window_limits() -> CoreLimits {
  CoreLimits::for_server()
    .with_connection_window_size(2 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(2 * 1024 * 1024)
    .unwrap()
}

/// Pumps client driver and TLS server synchronously until the HTTP/2 SETTINGS exchange has
/// completed in both directions and nothing remains waiting on either side.
fn finish_h2_handshake(driver: &mut ClientDriver<TokioNet>, server: &mut TlsH2Server) {
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..128 {
    let _ = Pin::new(&mut *driver).poll(&mut cx);
    let moved = server.step_noop();
    let _ = Pin::new(&mut *driver).poll(&mut cx);
    if server.peer_settings && server.settings_acked && server.tx_buf.is_empty() && !moved {
      break;
    }
  }
  assert!(
    server.peer_settings && server.settings_acked,
    "HTTP/2 handshake must complete cleanly"
  );
}

fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
  struct Counter(Arc<AtomicUsize>);
  impl Wake for Counter {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let count = Arc::new(AtomicUsize::new(0));
  (Waker::from(Arc::new(Counter(Arc::clone(&count)))), count)
}

// =========================================================================
// 1. the_class_over_real_records
// =========================================================================

#[tokio::test(start_paused = true)]
async fn the_class_over_real_records() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });
  let body1 = pooled_common::pattern(1, 100_000);
  let body2 = pooled_common::pattern(2, 100_000);

  // Baseline clean run: two sequential 100 KB POSTs on one TLS connection to discover the exact
  // TLS record boundaries of both requests.
  let (after_h2_hs, after_req1, req1_records, req2_records) = {
    let (c_stream, s_stream, c_trace, _) = connect_tls_sim(
      201,
      Plan::new().with_buffer(256 * 1024),
      &tls_client,
      &tls_server,
    )
    .await;
    let (conn, mut driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    let after_h2_hs = c_trace.sent().len();

    // Request 1 (100 KB).
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut1 = std::pin::pin!(
      conn.send_request(
        Request::post("https://127.0.0.1/r1")
          .unwrap()
          .with_body(Body::full(Bytes::from(body1.clone())))
      )
    );
    let mut answered1 = false;
    let mut resp1 = None;
    for _ in 0..256 {
      if resp1.is_none()
        && let Poll::Ready(r) = fut1.as_mut().poll(&mut cx)
      {
        resp1 = Some(r.expect("baseline req1"));
        break;
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);
      server.step_noop();
      if !answered1 && server.stream_ended(stream_id(1)) {
        answered1 = true;
        server.send_response(stream_id(1), 200, &[]);
      }
    }
    assert_eq!(resp1.expect("req1 done").status(), StatusCode::OK);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    server.step_noop();
    let after_req1 = c_trace.sent().len();

    // Request 2 (100 KB), one behind the other on the same connection.
    let mut fut2 = std::pin::pin!(
      conn.send_request(
        Request::post("https://127.0.0.1/r2")
          .unwrap()
          .with_body(Body::full(Bytes::from(body2.clone())))
      )
    );
    let mut answered2 = false;
    let mut resp2 = None;
    for _ in 0..256 {
      if resp2.is_none()
        && let Poll::Ready(r) = fut2.as_mut().poll(&mut cx)
      {
        resp2 = Some(r.expect("baseline req2"));
        break;
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);
      server.step_noop();
      if !answered2 && server.stream_ended(stream_id(3)) {
        answered2 = true;
        server.send_response(stream_id(3), 200, &[]);
      }
    }
    assert_eq!(resp2.expect("req2 done").status(), StatusCode::OK);
    let after_req2 = c_trace.sent().len();

    let wire = c_trace.sent();
    let (r1_rel, r1_parsed) = parse_tls_records(&wire[after_h2_hs..after_req1]);
    assert_eq!(r1_parsed, after_req1 - after_h2_hs);
    let r1: Vec<TlsRecordSpan> = r1_rel
      .into_iter()
      .map(|r| TlsRecordSpan {
        content_type: r.content_type,
        wire_start: r.wire_start + after_h2_hs,
        wire_end: r.wire_end + after_h2_hs,
        payload_len: r.payload_len,
      })
      .collect();

    let (r2_rel, r2_parsed) = parse_tls_records(&wire[after_req1..after_req2]);
    assert_eq!(r2_parsed, after_req2 - after_req1);
    let r2: Vec<TlsRecordSpan> = r2_rel
      .into_iter()
      .map(|r| TlsRecordSpan {
        content_type: r.content_type,
        wire_start: r.wire_start + after_req1,
        wire_end: r.wire_end + after_req1,
        payload_len: r.payload_len,
      })
      .collect();

    assert!(
      r1.len() >= 7,
      "100 KB req1 needs >= 7 records, got {}",
      r1.len()
    );
    assert!(
      r2.len() >= 7,
      "100 KB req2 needs >= 7 records, got {}",
      r2.len()
    );
    (after_h2_hs, after_req1, r1, r2)
  };

  // Sweep 1: cut in the middle of and right after every record of request 1.
  for (rec_idx, rec) in req1_records.iter().enumerate() {
    let mid = rec.wire_start + (rec.wire_end - rec.wire_start) / 2;
    for (where_cut, cut_at) in [("mid", mid), ("end", rec.wire_end)] {
      let plan = Plan::new()
        .with_buffer(256 * 1024)
        .with_stop_and_eof(Side::Left, cut_at as u64);
      let (c_stream, s_stream, c_trace, _) =
        connect_tls_sim(300 + rec_idx as u64, plan, &tls_client, &tls_server).await;
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
      let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
      finish_h2_handshake(&mut driver, &mut server);
      assert_eq!(
        c_trace.sent().len(),
        after_h2_hs,
        "deterministic TLS 1.3 handshake length must match baseline"
      );

      let mut cx = Context::from_waker(Waker::noop());
      let mut fut1 = std::pin::pin!(
        conn.send_request(
          Request::post("https://127.0.0.1/r1")
            .unwrap()
            .with_body(Body::full(Bytes::from(body1.clone())))
        )
      );
      let mut err1 = None;
      for _ in 0..256 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if err1.is_none()
          && let Poll::Ready(res) = fut1.as_mut().poll(&mut cx)
        {
          err1 = Some(res.expect_err("cut req1 must fail"));
          break;
        }
      }
      // Drain every whole record the link delivered to the server oracle.
      while server.step_noop() {}

      assert_eq!(c_trace.sent().len(), cut_at);
      let send_err = err1.expect("req1 must resolve with error");
      let class = send_err.error().retry_class();
      let (err_obj, returned) = send_err.into_parts();
      let server_saw_headers = server.headers_complete(stream_id(1));

      if server_saw_headers {
        assert_ne!(
          class,
          RetryClass::Unprocessed,
          "req1 rec {rec_idx} ({where_cut} @ {cut_at}): server saw HeadersComplete, must not be Unprocessed (err={err_obj:?})"
        );
      } else {
        assert_eq!(
          class,
          RetryClass::Unprocessed,
          "req1 rec {rec_idx} ({where_cut} @ {cut_at}): server did NOT see HeadersComplete, must be Unprocessed (err={err_obj:?})"
        );
        assert!(returned.is_some());
      }
      if rec_idx == 0 && where_cut == "mid" {
        assert!(!server_saw_headers);
        assert_eq!(class, RetryClass::Unprocessed);
      }
      if rec_idx == 0 && where_cut == "end" {
        assert!(server_saw_headers);
        assert_eq!(class, RetryClass::Unknown);
      }
    }
  }

  // Sweep 2: complete request 1 cleanly, then cut in the middle of and right after every record
  // of request 2 on the same connection.
  for (rec_idx, rec) in req2_records.iter().enumerate() {
    let mid = rec.wire_start + (rec.wire_end - rec.wire_start) / 2;
    for (where_cut, cut_at) in [("mid", mid), ("end", rec.wire_end)] {
      let plan = Plan::new()
        .with_buffer(256 * 1024)
        .with_stop_and_eof(Side::Left, cut_at as u64);
      let (c_stream, s_stream, c_trace, _) =
        connect_tls_sim(400 + rec_idx as u64, plan, &tls_client, &tls_server).await;
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
      let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
      finish_h2_handshake(&mut driver, &mut server);

      let mut cx = Context::from_waker(Waker::noop());
      let mut fut1 = std::pin::pin!(
        conn.send_request(
          Request::post("https://127.0.0.1/r1")
            .unwrap()
            .with_body(Body::full(Bytes::from(body1.clone())))
        )
      );
      let mut answered1 = false;
      let mut resp1 = None;
      for _ in 0..256 {
        if resp1.is_none()
          && let Poll::Ready(r) = fut1.as_mut().poll(&mut cx)
        {
          resp1 = Some(r.expect("req1 succeeds before req2 cut"));
          break;
        }
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if !answered1 && server.stream_ended(stream_id(1)) {
          answered1 = true;
          server.send_response(stream_id(1), 200, &[]);
        }
      }
      assert_eq!(resp1.expect("req1 done").status(), StatusCode::OK);
      let _ = Pin::new(&mut driver).poll(&mut cx);
      server.step_noop();
      assert_eq!(c_trace.sent().len(), after_req1);

      let mut fut2 = std::pin::pin!(
        conn.send_request(
          Request::post("https://127.0.0.1/r2")
            .unwrap()
            .with_body(Body::full(Bytes::from(body2.clone())))
        )
      );
      let mut err2 = None;
      for _ in 0..256 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if err2.is_none()
          && let Poll::Ready(res) = fut2.as_mut().poll(&mut cx)
        {
          err2 = Some(res.expect_err("cut req2 must fail"));
          break;
        }
      }
      while server.step_noop() {}

      assert_eq!(c_trace.sent().len(), cut_at);
      let send_err = err2.expect("req2 must resolve with error");
      let class = send_err.error().retry_class();
      let (err_obj, returned) = send_err.into_parts();
      let server_saw_headers = server.headers_complete(stream_id(3));

      if server_saw_headers {
        assert_ne!(
          class,
          RetryClass::Unprocessed,
          "req2 rec {rec_idx} ({where_cut} @ {cut_at}): server saw HeadersComplete, must not be Unprocessed (err={err_obj:?})"
        );
      } else {
        assert_eq!(
          class,
          RetryClass::Unprocessed,
          "req2 rec {rec_idx} ({where_cut} @ {cut_at}): server did NOT see HeadersComplete, must be Unprocessed (err={err_obj:?})"
        );
        assert!(returned.is_some());
      }
      if rec_idx == 0 && where_cut == "mid" {
        assert!(!server_saw_headers);
        assert_eq!(class, RetryClass::Unprocessed);
      }
      if rec_idx == 0 && where_cut == "end" {
        assert!(server_saw_headers);
        assert_eq!(class, RetryClass::IdleClosed);
      }
    }
  }

  // Concurrent back-to-back check: request 1 stays open (unanswered) while request 2 begins
  // behind it. Cutting mid-record of request 2's first record leaves request 1 `Unknown` and
  // request 2 `Unprocessed`; cutting after request 2's first record makes both `Unknown`.
  {
    let req2_first = req2_records[0];
    let req2_mid = req2_first.wire_start + (req2_first.wire_end - req2_first.wire_start) / 2;
    for (cut_idx, (is_end, cut_at)) in [(false, req2_mid), (true, req2_first.wire_end)]
      .into_iter()
      .enumerate()
    {
      let plan = Plan::new()
        .with_buffer(256 * 1024)
        .with_stop_and_eof(Side::Left, cut_at as u64);
      let (c_stream, s_stream, c_trace, _) =
        connect_tls_sim(490 + cut_idx as u64, plan, &tls_client, &tls_server).await;
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
      let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
      finish_h2_handshake(&mut driver, &mut server);

      let mut cx = Context::from_waker(Waker::noop());
      let mut fut1 = std::pin::pin!(
        conn.send_request(
          Request::post("https://127.0.0.1/r1")
            .unwrap()
            .with_body(Body::full(Bytes::from(body1.clone())))
        )
      );
      assert!(fut1.as_mut().poll(&mut cx).is_pending());
      for _ in 0..256 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if server.stream_ended(stream_id(1)) {
          break;
        }
      }
      assert!(server.stream_ended(stream_id(1)));
      assert_eq!(c_trace.sent().len(), after_req1);

      let mut fut2 = std::pin::pin!(
        conn.send_request(
          Request::post("https://127.0.0.1/r2")
            .unwrap()
            .with_body(Body::full(Bytes::from(body2.clone())))
        )
      );
      assert!(fut2.as_mut().poll(&mut cx).is_pending());
      let (mut err1, mut err2) = (None, None);
      for _ in 0..256 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if err1.is_none()
          && let Poll::Ready(r) = fut1.as_mut().poll(&mut cx)
        {
          err1 = Some(r.expect_err("open req1 must fail on cut"));
        }
        if err2.is_none()
          && let Poll::Ready(r) = fut2.as_mut().poll(&mut cx)
        {
          err2 = Some(r.expect_err("cut req2 must fail"));
        }
        if err1.is_some() && err2.is_some() {
          break;
        }
      }
      while server.step_noop() {}

      assert_eq!(c_trace.sent().len(), cut_at);
      assert!(server.headers_complete(stream_id(1)));
      assert_eq!(server.headers_complete(stream_id(3)), is_end);
      assert_eq!(
        err1.expect("err1").error().retry_class(),
        RetryClass::Unknown
      );
      let e2 = err2.expect("err2");
      if is_end {
        assert_eq!(e2.error().retry_class(), RetryClass::Unknown);
      } else {
        assert_eq!(e2.error().retry_class(), RetryClass::Unprocessed);
        assert!(e2.into_parts().1.is_some());
      }
    }
  }

  // Failed-write subcase: the stream below TLS is boxed, so when a write fails mid-record,
  // every request offered in that failed write counts as exposed -> `Unknown`.
  {
    let fail_at = after_h2_hs + 20;
    let plan = Plan::new()
      .with_buffer(256 * 1024)
      .with_write_error(Side::Left, fail_at as u64);
    let (c_stream, s_stream, c_trace, _) =
      connect_tls_sim(500, plan, &tls_client, &tls_server).await;
    let (conn, mut driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    assert_eq!(c_trace.sent().len(), after_h2_hs);

    let mut cx = Context::from_waker(Waker::noop());
    let mut fut_a = std::pin::pin!(conn.send_request(Request::get("https://127.0.0.1/a").unwrap()));
    let mut fut_b = std::pin::pin!(conn.send_request(Request::get("https://127.0.0.1/b").unwrap()));
    assert!(fut_a.as_mut().poll(&mut cx).is_pending());
    assert!(fut_b.as_mut().poll(&mut cx).is_pending());

    let mut err_a = None;
    let mut err_b = None;
    for _ in 0..64 {
      let _ = Pin::new(&mut driver).poll(&mut cx);
      server.step_noop();
      if err_a.is_none()
        && let Poll::Ready(r) = fut_a.as_mut().poll(&mut cx)
      {
        err_a = Some(r.expect_err("req a must fail on write error"));
      }
      if err_b.is_none()
        && let Poll::Ready(r) = fut_b.as_mut().poll(&mut cx)
      {
        err_b = Some(r.expect_err("req b must fail on write error"));
      }
      if err_a.is_some() && err_b.is_some() {
        break;
      }
    }
    while server.step_noop() {}

    assert!(!server.headers_complete(stream_id(1)));
    assert!(!server.headers_complete(stream_id(3)));
    assert_eq!(
      err_a.expect("err_a").error().retry_class(),
      RetryClass::Unknown,
      "failed boxed write must classify first request as Unknown"
    );
    assert_eq!(
      err_b.expect("err_b").error().retry_class(),
      RetryClass::Unknown,
      "failed boxed write must classify second request in the same write as Unknown"
    );
  }
}

// =========================================================================
// 2. a_stalled_record_never_arrives
// =========================================================================

async fn resend_on_fresh_connection(
  req: Request,
  tls_client: &TlsClient,
  tls_server: &TlsServer,
  deliveries: &Arc<AtomicUsize>,
) {
  let (c_stream, s_stream, _, _) = connect_tls_sim(
    999,
    Plan::new().with_buffer(256 * 1024),
    tls_client,
    tls_server,
  )
  .await;
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
  finish_h2_handshake(&mut driver, &mut server);

  let mut cx = Context::from_waker(Waker::noop());
  let mut fut = std::pin::pin!(conn.send_request(req));
  let mut answered = false;
  let mut resp = None;
  for _ in 0..256 {
    if resp.is_none()
      && let Poll::Ready(r) = fut.as_mut().poll(&mut cx)
    {
      resp = Some(r.expect("resent request must succeed"));
      break;
    }
    let _ = Pin::new(&mut driver).poll(&mut cx);
    server.step_noop();
    if !answered && server.stream_ended(stream_id(1)) {
      answered = true;
      deliveries.fetch_add(1, Ordering::SeqCst);
      server.send_response(stream_id(1), 200, b"ok");
    }
  }
  let resp = resp.expect("resent response");
  assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_record_never_arrives() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });

  // Measure the exact post-handshake wire offset so our stall lands squarely inside the single
  // TLS record carrying the request's header block (~280 wire bytes).
  let after_h2_hs = {
    let (c_stream, s_stream, c_trace, _) =
      connect_tls_sim(600, Plan::new(), &tls_client, &tls_server).await;
    let (_conn, mut driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    c_trace.sent().len()
  };

  let half_cut = after_h2_hs + 100;
  let make_req = || {
    Request::post("https://127.0.0.1/order")
      .unwrap()
      .with_field("x-pad", "p".repeat(200))
      .unwrap()
      .with_body(Body::full(Bytes::from(b"order-payload".to_vec())))
  };

  // (a) `write` timeout ends it: once with link returning AFTER clock expiry, and once in the
  //     VERY POLL in which the clock runs out.
  for (idx, stall_dur) in [Duration::from_millis(1_000), Duration::from_millis(500)]
    .into_iter()
    .enumerate()
  {
    let deliveries = Arc::new(AtomicUsize::new(0));
    let plan = Plan::new().with_stall(Side::Left, half_cut as u64, stall_dur);
    let (c_stream, s_stream, c_trace, _) =
      connect_tls_sim(610 + idx as u64, plan, &tls_client, &tls_server).await;
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_write(Some(Duration::from_millis(500))));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &opts).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    assert_eq!(c_trace.sent().len(), after_h2_hs);

    let mut cx = Context::from_waker(Waker::noop());
    let mut req_fut = std::pin::pin!(conn.send_request(make_req()));
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    assert_eq!(c_trace.sent().len(), half_cut);

    // Advance exactly 500 ms: in idx == 1, the stall ends in this VERY poll!
    tokio::time::advance(Duration::from_millis(500)).await;
    let drv_res = Pin::new(&mut driver).poll(&mut cx);
    assert!(
      matches!(drv_res, Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Timeout(Phase::Write)),
      "stall={stall_dur:?}: expected Timeout(Write), got {drv_res:?}"
    );

    // Advance well past the stall so the link comes back.
    tokio::time::advance(Duration::from_secs(2)).await;
    while server.step_noop() {}

    assert_eq!(
      c_trace.sent().len(),
      half_cut,
      "stall={stall_dur:?}: not one octet more and no alert may leave after abort"
    );
    assert!(!server.headers_complete(stream_id(1)));
    assert_ne!(
      server.input_end(),
      Some(InputEnd::Clean),
      "no close_notify alert may be sent while sealed octets wait"
    );

    let Poll::Ready(Err(send_err)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("request must fail with Timeout(Write)");
    };
    assert_eq!(send_err.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
    let (_, returned) = send_err.into_parts();
    let retry_req = *returned.expect("Unprocessed failure must return the request");

    resend_on_fresh_connection(retry_req, &tls_client, &tls_server, &deliveries).await;
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);
  }

  // (b) `keepalive` timeout ends it: once after expiry, and once in the VERY POLL in which
  //     keepalive runs out.
  for (idx, stall_dur) in [Duration::from_millis(1_000), Duration::from_millis(300)]
    .into_iter()
    .enumerate()
  {
    let deliveries = Arc::new(AtomicUsize::new(0));
    let plan = Plan::new().with_stall(Side::Left, half_cut as u64, stall_dur);
    let (c_stream, s_stream, c_trace, _) =
      connect_tls_sim(620 + idx as u64, plan, &tls_client, &tls_server).await;
    let opts = Options::client()
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_millis(200))
          .with_timeout(Duration::from_millis(300))
          .with_while_idle(true),
      ))
      .with_timeouts(Timeouts::client().with_write(Some(Duration::from_secs(30))));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &opts).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    assert_eq!(c_trace.sent().len(), after_h2_hs);

    // At t = 200 ms, keepalive sends PING alongside our request headers, and stalls mid-record.
    tokio::time::advance(Duration::from_millis(200)).await;
    let mut cx = Context::from_waker(Waker::noop());
    let mut req_fut = std::pin::pin!(conn.send_request(make_req()));
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    assert_eq!(c_trace.sent().len(), half_cut);

    // Advance 300 ms -> keepalive timeout expires at t = 500 ms (for idx == 1, stall ends too!).
    tokio::time::advance(Duration::from_millis(300)).await;
    let drv_res = Pin::new(&mut driver).poll(&mut cx);
    assert!(
      matches!(drv_res, Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Timeout(Phase::KeepAlive)),
      "ka stall={stall_dur:?}: expected Timeout(KeepAlive), got {drv_res:?}"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    while server.step_noop() {}

    assert_eq!(
      c_trace.sent().len(),
      half_cut,
      "ka stall={stall_dur:?}: not one octet more and no alert may leave after keepalive abort"
    );
    assert!(!server.headers_complete(stream_id(1)));
    assert_ne!(server.input_end(), Some(InputEnd::Clean));

    let Poll::Ready(Err(send_err)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("request must fail with Timeout(KeepAlive)");
    };
    assert_eq!(
      send_err.error().kind(),
      ErrorKind::Timeout(Phase::KeepAlive)
    );
    assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
    let (_, returned) = send_err.into_parts();
    let retry_req = *returned.expect("Unprocessed failure must return the request");

    resend_on_fresh_connection(retry_req, &tls_client, &tls_server, &deliveries).await;
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);
  }

  // (c) `driver` is dropped while half a TLS record waits sealed, then the link comes back.
  {
    let deliveries = Arc::new(AtomicUsize::new(0));
    let plan = Plan::new().with_stall(Side::Left, half_cut as u64, Duration::from_millis(500));
    let (c_stream, s_stream, c_trace, _) =
      connect_tls_sim(630, plan, &tls_client, &tls_server).await;
    let (conn, mut driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);
    assert_eq!(c_trace.sent().len(), after_h2_hs);

    let mut cx = Context::from_waker(Waker::noop());
    let mut req_fut = std::pin::pin!(conn.send_request(make_req()));
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    assert_eq!(c_trace.sent().len(), half_cut);

    drop(driver);
    tokio::time::advance(Duration::from_secs(2)).await;
    while server.step_noop() {}

    assert_eq!(c_trace.sent().len(), half_cut);
    assert!(!server.headers_complete(stream_id(1)));
    assert_ne!(server.input_end(), Some(InputEnd::Clean));

    let Poll::Ready(Err(send_err)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("request must fail when driver is dropped");
    };
    assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
    let (_, returned) = send_err.into_parts();
    let retry_req = *returned.expect("Unprocessed failure must return the request");

    resend_on_fresh_connection(retry_req, &tls_client, &tls_server, &deliveries).await;
    assert_eq!(deliveries.load(Ordering::SeqCst), 1);
  }
}

// =========================================================================
// 3. sealed_octets_are_sent_when_there_is_room
// =========================================================================

#[tokio::test(start_paused = true)]
async fn sealed_octets_are_sent_when_there_is_room() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });
  // 10 KB in-flight link buffer: client can only push 10 KB at a time before blocking until
  // the server drains another 10 KB after a pause.
  let (c_stream, s_stream, _, s_trace) = connect_tls_sim(
    701,
    Plan::new().with_buffer(10 * 1024),
    &tls_client,
    &tls_server,
  )
  .await;

  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);

  let driver_task = tokio::spawn(driver);

  // Let the initial HTTP/2 handshake complete cleanly.
  while !(server.peer_settings && server.settings_acked) {
    server.flush_all().await;
    if server.peer_settings && server.settings_acked {
      break;
    }
    assert!(!server.eof, "unexpected EOF during HTTP/2 handshake");
    let _ = poll_fn(|cx| {
      if server.poll_read_step(cx, 10 * 1024) {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }
  server.flush_all().await;
  let server_sent_after_hs = s_trace.sent().len();

  let payload = pooled_common::pattern(77, 500_000);
  let payload_expected = payload.clone();
  let req_task = tokio::spawn(async move {
    let req = Request::post("https://127.0.0.1/slow-drain")
      .unwrap()
      .with_body(Body::full(Bytes::from(payload)));
    conn.send_request(req).await
  });

  // Drain 10 KB at a time with 3 s pauses while sending NOTHING back from the peer.
  let t0 = TokioInstant::now();
  while !server.stream_ended(stream_id(1)) {
    assert!(
      !server.eof,
      "unexpected EOF before 500 KB upload finished (received {} bytes)",
      server
        .streams
        .get(&stream_id(1))
        .map_or(0, |s| s.data.len())
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let _ = poll_fn(|cx| {
      if server.poll_read_step(cx, 10 * 1024) {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }
  let elapsed = TokioInstant::now() - t0;

  assert_eq!(
    s_trace.sent().len(),
    server_sent_after_hs,
    "nothing may be sent by the peer during the upload"
  );
  assert!(
    elapsed > Duration::from_secs(60),
    "transfer lasted {elapsed:?}, exceeding default write/response_head clocks without timing out"
  );
  assert_eq!(server.streams[&stream_id(1)].data, payload_expected);

  server.send_response(stream_id(1), 200, b"done");
  server.flush_all().await;

  let resp = req_task
    .await
    .unwrap()
    .expect("500 KB request must complete without any clock ending it");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"done");

  server.shutdown().await;
  let _ = driver_task.await;
}

// =========================================================================
// 4. frames_end_where_records_end
// =========================================================================

#[tokio::test(start_paused = true)]
async fn frames_end_where_records_end() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });
  let (c_stream, s_stream, c_trace, _) = connect_tls_sim(
    702,
    Plan::new().with_buffer(256 * 1024),
    &tls_client,
    &tls_server,
  )
  .await;
  assert_eq!(
    c_stream.record_plaintext().map(NonZeroUsize::get),
    Some(16_367),
    "TLS 1.3 full record plaintext must be 16,367 octets"
  );

  let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
  finish_h2_handshake(&mut driver, &mut server);
  let after_h2_hs = c_trace.sent().len();
  server.record_plaintexts_capture = true;

  let payload = pooled_common::pattern(88, 500_000);
  let mut cx = Context::from_waker(Waker::noop());
  let mut req_fut = std::pin::pin!(
    conn.send_request(
      Request::post("https://127.0.0.1/aligned")
        .unwrap()
        .with_body(Body::full(Bytes::from(payload.clone())))
    )
  );
  let mut answered = false;
  let mut resp = None;
  for _ in 0..512 {
    if resp.is_none()
      && let Poll::Ready(r) = req_fut.as_mut().poll(&mut cx)
    {
      resp = Some(r.expect("500,000-byte request"));
      break;
    }
    let _ = Pin::new(&mut driver).poll(&mut cx);
    server.step_noop();
    if !answered && server.stream_ended(stream_id(1)) {
      answered = true;
      server.send_response(stream_id(1), 200, &[]);
    }
  }
  assert_eq!(resp.expect("response").status(), StatusCode::OK);
  assert_eq!(server.streams[&stream_id(1)].data, payload);

  let wire = c_trace.sent();
  let (records, parsed) = parse_tls_records(&wire[after_h2_hs..]);
  assert_eq!(parsed, wire.len() - after_h2_hs);
  assert_eq!(
    records.len(),
    31,
    "500,000 octets in 16,367-octet TLS 1.3 records must occupy exactly 31 records"
  );
  // Every record except the last is full: 16,367 plaintext + 1 inner type + 16 AEAD tag = 16,384.
  for (idx, rec) in records[..30].iter().enumerate() {
    assert_eq!(rec.content_type, 23);
    assert_eq!(
      rec.payload_len, 16_384,
      "record {idx} must be a full 16,367-plaintext TLS 1.3 record"
    );
  }
  assert!(
    records[30].payload_len > 17 && records[30].payload_len < 16_384,
    "last record carries the tail ({} encrypted bytes)",
    records[30].payload_len
  );

  // Verify every single decrypted record ends cleanly on an HTTP/2 frame boundary.
  assert_eq!(server.record_plaintexts.len(), 31);
  for (idx, pt) in server.record_plaintexts.iter().enumerate() {
    if idx < 30 {
      assert_eq!(pt.len(), 16_367, "plaintext {idx} must be 16,367 octets");
    }
    assert!(
      h2_frames_align_to_slice(pt),
      "HTTP/2 frame split across TLS record boundary at record {idx} (len={})",
      pt.len()
    );
  }
}

// =========================================================================
// 5. an_answer_behind_a_failed_write
// =========================================================================

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_failed_write() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });
  let upload = pooled_common::pattern(99, 200_000);

  // Measure the server wire byte offset right behind its 413 TLS record + close_notify so we
  // can arm `Plan::with_close(Side::Right, at)`: then the client's ongoing upload write fails
  // with `BrokenPipe` while the 413 answer sits behind that failed write.
  let s_after_413 = {
    let (c_stream, s_stream, _, s_trace) = connect_tls_sim(
      703,
      Plan::new().with_buffer(32 * 1024),
      &tls_client,
      &tls_server,
    )
    .await;
    let (conn, mut driver) =
      ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);

    let mut cx = Context::from_waker(Waker::noop());
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("https://127.0.0.1/upload-413")
          .unwrap()
          .with_body(Body::full(Bytes::from(upload.clone())))
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    server.step_noop();
    assert!(server.headers_complete(stream_id(1)));
    server.send_response(stream_id(1), 413, b"payload too large");
    server.step_noop();
    let _ = server.stream.poll_shutdown(&mut cx);
    s_trace.sent().len()
  };

  let (c_stream, s_stream, c_trace, _) = connect_tls_sim(
    704,
    Plan::new()
      .with_buffer(32 * 1024)
      .with_close(Side::Right, s_after_413 as u64),
    &tls_client,
    &tls_server,
  )
  .await;

  let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
  finish_h2_handshake(&mut driver, &mut server);

  let mut cx = Context::from_waker(Waker::noop());
  let mut req_fut = std::pin::pin!(
    conn.send_request(
      Request::post("https://127.0.0.1/upload-413")
        .unwrap()
        .with_body(Body::full(Bytes::from(upload)))
    )
  );
  // First poll queues the 200 KB upload; driver writes 32 KB (filling the link buffer) and waits
  // with sealed bytes still pending in TLS.
  assert!(req_fut.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

  // Server reads the headers + first DATA chunk, sends 413 + close_notify, and triggers
  // `with_close(Side::Right, s_after_413)` so the client's next write fails with BrokenPipe.
  server.step_noop();
  assert!(server.headers_complete(stream_id(1)));
  server.send_response(stream_id(1), 413, b"payload too large");
  server.step_noop();
  let _ = server.stream.poll_shutdown(&mut cx);

  let mut got_resp = None;
  for _ in 0..128 {
    let _ = Pin::new(&mut driver).poll(&mut cx);
    server.step_noop();
    if got_resp.is_none()
      && let Poll::Ready(res) = req_fut.as_mut().poll(&mut cx)
    {
      got_resp = Some(res.expect("caller must receive 413 behind failed write"));
      break;
    }
  }

  let resp = got_resp.expect("413 response must arrive");
  assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
  let body = resp.into_body().collect(1024).await.unwrap();
  assert_eq!(body, b"payload too large");
  assert!(
    c_trace.sent().len() < 200_000,
    "upload must have stopped mid-flight on the failed write"
  );
}

// =========================================================================
// 6. an_alert_behind_the_last_octet
// =========================================================================

#[tokio::test(start_paused = true)]
async fn an_alert_behind_the_last_octet() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 0, max: 0 });

  for via_idle_timeout in [false, true] {
    let (c_stream, s_stream, c_trace, _) = connect_tls_sim(
      705 + u64::from(via_idle_timeout),
      Plan::new().with_buffer(256 * 1024),
      &tls_client,
      &tls_server,
    )
    .await;
    let opts = if via_idle_timeout {
      Options::client()
        .with_timeouts(Timeouts::client().with_idle(Some(Duration::from_millis(100))))
    } else {
      Options::client()
    };
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(c_stream, &opts).unwrap();
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), false);
    finish_h2_handshake(&mut driver, &mut server);

    // Complete one exchange so traffic was written before going idle.
    let mut cx = Context::from_waker(Waker::noop());
    let resp = {
      let mut req_fut =
        std::pin::pin!(conn.send_request(Request::get("https://127.0.0.1/ok").unwrap()));
      let mut answered = false;
      let mut resp = None;
      for _ in 0..128 {
        if resp.is_none()
          && let Poll::Ready(r) = req_fut.as_mut().poll(&mut cx)
        {
          resp = Some(r.expect("idle-end warmup request"));
          break;
        }
        let _ = Pin::new(&mut driver).poll(&mut cx);
        server.step_noop();
        if !answered && server.stream_ended(stream_id(1)) {
          answered = true;
          server.send_response(stream_id(1), 200, b"hi");
        }
      }
      resp.expect("resp")
    };
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"hi");

    if via_idle_timeout {
      tokio::time::advance(Duration::from_millis(150)).await;
    } else {
      drop(conn);
    }

    let mut drv_done = None;
    for _ in 0..128 {
      if drv_done.is_none()
        && let Poll::Ready(res) = Pin::new(&mut driver).poll(&mut cx)
      {
        drv_done = Some(res);
      }
      if !server.step_noop() && server.eof {
        break;
      }
    }
    assert!(server.eof, "server must observe FIN");
    if drv_done.is_none() {
      // `TlsH2Server` never closes its own write half; advance past client `linger` (5 s) so
      // orderly shutdown's `poll_discard` finishes cleanly.
      tokio::time::advance(Duration::from_secs(6)).await;
      for _ in 0..16 {
        if let Poll::Ready(res) = Pin::new(&mut driver).poll(&mut cx) {
          drv_done = Some(res);
          break;
        }
      }
    }
    assert!(
      matches!(drv_done, Some(Ok(()))),
      "idle driver must end cleanly: {drv_done:?}"
    );
    assert_eq!(
      server.input_end(),
      Some(InputEnd::Clean),
      "server must receive TLS close_notify alert before FIN"
    );
    assert!(
      server
        .goaways
        .iter()
        .any(|(_, code)| *code == H2Error::NoError),
      "GOAWAY(NO_ERROR) must precede close_notify"
    );

    let wire = c_trace.sent();
    let (records, parsed) = parse_tls_records(&wire);
    assert_eq!(parsed, wire.len());
    let last = records.last().expect("final TLS record");
    // TLS 1.3 encrypted close_notify alert: 2-byte Alert + 1-byte ContentType + 16-byte GCM tag.
    assert_eq!(
      last.payload_len, 19,
      "final record must be TLS 1.3 close_notify alert (19 encrypted bytes)"
    );
  }
}

// =========================================================================
// 7. session_tickets_wake_nobody
// =========================================================================

struct OneShotProto {
  h2: H2<TokioNet>,
  stream: Mutex<Option<NetStream<TokioTcp>>>,
  dials: Arc<AtomicUsize>,
}

impl Protocol for OneShotProto {
  type Exclusive = Never;
  type Shared = ClientConnection;

  fn connect(
    &self,
    _to: &Origin,
    _at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    self.dials.fetch_add(1, Ordering::SeqCst);
    let stream = self
      .stream
      .lock()
      .unwrap()
      .take()
      .expect("OneShotProto must only be dialled once");
    let h2 = self.h2.clone();
    Box::pin(async move { Ok(Established::Shared(h2.adopt(stream))) })
  }
}

type AcceptFuture = Pin<Box<dyn Future<Output = Result<NetStream<TokioTcp>, Error>> + Send>>;

struct PausedHandshake {
  client: NetStream<TokioTcp>,
  server_accept: AcceptFuture,
  client_trace: Trace,
  server_trace: Trace,
}

/// Runs TLS 1.3 handshake until `TlsClient::connect` finishes (right after ClientFinished),
/// pausing `TlsServer::accept` BEFORE it emits its post-handshake `NewSessionTicket` records.
fn handshake_paused_before_tickets(
  seed: u64,
  tls_client: &TlsClient,
  tls_server: &TlsServer,
) -> PausedHandshake {
  let (c_end, s_end) = link(seed, Plan::new().with_buffer(256 * 1024));
  let client_trace = c_end.trace();
  let server_trace = s_end.trace();
  let c_plain = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_plain = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

  let tls_c = tls_client.clone();
  let mut c_fut =
    std::pin::pin!(async move { tls_c.connect(c_plain, "127.0.0.1", &[Version::H2]).await });
  let tls_s = tls_server.clone();
  let mut server_accept: AcceptFuture = Box::pin(async move { tls_s.accept(s_plain).await });

  let mut cx = Context::from_waker(Waker::noop());
  let mut client_stream = None;
  for _ in 0..64 {
    if let Poll::Ready(res) = c_fut.as_mut().poll(&mut cx) {
      client_stream = Some(res.expect("client TLS handshake"));
      break;
    }
    let _ = server_accept.as_mut().poll(&mut cx);
  }
  let client = client_stream.expect("client finishes before server tickets");
  PausedHandshake {
    client,
    server_accept,
    client_trace,
    server_trace,
  }
}

#[tokio::test(start_paused = true)]
async fn session_tickets_wake_nobody() {
  let (tls_client, tls_server) = tls_pair_configs(Tls13Tickets { default: 4, max: 4 });

  // Part A: direct `ClientConnection::poll_change` sees 0 wakeups when 4 TLS 1.3 session tickets
  // arrive on an idle connection.
  {
    let PausedHandshake {
      client: c_stream,
      server_accept: s_accept,
      client_trace: c_trace,
      server_trace: s_trace,
    } = handshake_paused_before_tickets(710, &tls_client, &tls_server);
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let driver_task = tokio::spawn(driver);

    let (waker, change_wakes) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(conn.poll_change(&mut cx).is_pending());
    assert!(conn.is_open());

    let reads_before = c_trace.read_into().len();
    let server_sent_before = s_trace.sent().len();

    // Now let TlsServer finish `accept`: it sends 4 NewSessionTicket records to the idle client.
    let s_stream = s_accept.await.expect("server TLS accept");
    let server_sent_after = s_trace.sent().len();
    assert!(
      server_sent_after > server_sent_before,
      "server must have emitted 4 TLS 1.3 NewSessionTicket records"
    );

    // Let ClientDriver read and silently consume every NewSessionTicket record.
    for _ in 0..20 {
      tokio::task::yield_now().await;
      tokio::time::advance(Duration::from_millis(1)).await;
    }
    assert!(
      c_trace.read_into().len() > reads_before,
      "client driver must have read the session ticket records"
    );
    assert_eq!(
      change_wakes.load(Ordering::SeqCst),
      0,
      "session tickets must wake nobody watching poll_change"
    );
    assert!(conn.poll_change(&mut cx).is_pending());
    assert!(conn.is_open());

    // Connection remains open and serves a request cleanly.
    let mut server = TlsH2Server::new(s_stream, large_window_limits(), true);
    let req_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .send_request(Request::get("https://127.0.0.1/after-tickets").unwrap())
          .await
      }
    });
    while !server.stream_ended(stream_id(1)) {
      assert!(
        !server.eof,
        "unexpected EOF waiting for request after tickets"
      );
      server.flush_all().await;
      let _ = poll_fn(|pcx| {
        if server.poll_read_step(pcx, 64 * 1024) {
          Poll::Ready(())
        } else {
          Poll::Pending
        }
      })
      .await;
    }
    server.send_response(stream_id(1), 200, b"alive");
    server.flush_all().await;

    let resp = req_task.await.unwrap().expect("request after tickets");
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"alive");
    drop(conn);
    let _ = driver_task.await;
  }

  // Part B: inside `ClientPool` with the pool janitor active, tickets leave the connection open
  // in the pool (`shared == 1`, `draining == 0`) and the next checkout reuses it without dialling.
  {
    let PausedHandshake {
      client: c_stream,
      server_accept: s_accept,
      client_trace: c_trace,
      server_trace: s_trace,
    } = handshake_paused_before_tickets(711, &tls_client, &tls_server);
    let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_tcp(tcp_options())).unwrap();
    let h2 = H2::new(dialer, Options::client()).unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let proto = OneShotProto {
      h2,
      stream: Mutex::new(Some(c_stream)),
      dials: Arc::clone(&dials),
    };
    let pool = ClientPool::<TokioRuntime, OneShotProto>::new(
      proto,
      PoolLimits::default(),
      &Timeouts::client(),
    );
    let origin = Origin::parse("https://127.0.0.1:443").unwrap();

    let conn1 = match pool.checkout(&origin, Want::new()).await.unwrap() {
      Lease::Shared { connection, reused } => {
        assert!(!reused);
        connection
      }
      Lease::Exclusive { connection, .. } => match connection {},
    };
    assert_eq!(pool.stats().shared(), 1);
    assert_eq!(pool.stats().draining(), 0);

    let reads_before = c_trace.read_into().len();
    let sent_before = s_trace.sent().len();
    let s_stream = s_accept.await.expect("server TLS accept");
    assert!(s_trace.sent().len() > sent_before);

    for _ in 0..20 {
      tokio::task::yield_now().await;
      tokio::time::advance(Duration::from_millis(1)).await;
    }
    assert!(c_trace.read_into().len() > reads_before);
    assert!(conn1.is_open());
    assert_eq!(pool.stats().shared(), 1);
    assert_eq!(pool.stats().draining(), 0);

    // Subsequent checkout must reuse the exact same pooled connection.
    let conn2 = match pool.checkout(&origin, Want::new()).await.unwrap() {
      Lease::Shared { connection, reused } => {
        assert!(reused, "pool must reuse the idle connection after tickets");
        connection
      }
      Lease::Exclusive { connection, .. } => match connection {},
    };
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    let mut server = TlsH2Server::new(s_stream, large_window_limits(), true);
    let req_task = tokio::spawn(async move {
      conn2
        .send_request(Request::get("https://127.0.0.1/pooled-after-tickets").unwrap())
        .await
    });
    while !server.stream_ended(stream_id(1)) {
      assert!(
        !server.eof,
        "unexpected EOF waiting for request after tickets"
      );
      server.flush_all().await;
      let _ = poll_fn(|pcx| {
        if server.poll_read_step(pcx, 64 * 1024) {
          Poll::Ready(())
        } else {
          Poll::Pending
        }
      })
      .await;
    }
    server.send_response(stream_id(1), 200, b"reused");
    server.flush_all().await;

    let resp = req_task
      .await
      .unwrap()
      .expect("pooled request after tickets");
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"reused");
    drop(conn1);
    drop(pool);
  }
}
