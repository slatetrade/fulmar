#![cfg(feature = "tokio")]

//! Integration tests for the `fulmar-h2` server driver over `http-sim`, loopback TCP/TLS,
//! and `hyper`'s HTTP/2 client.

mod common;

use fulmar_h2::{ClientConnection, KeepAlive, Options, Reason, ServerConnection};
use fulmar_net::NetStream;
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Fields, Limit, Limits, Phase,
  Request, Response, RetryClass, StatusCode, Timeouts, Wait,
};
use futures_util::{AsyncRead, AsyncWrite};
use h2_proto::{H2Error, Limits as CoreLimits, StreamId};
use http_sim::{
  End, Plan,
  h2::{H2Client, PeerEvent, ScriptControl},
  link,
};
use std::{
  collections::VecDeque,
  future::{Future, poll_fn},
  io,
  pin::{Pin, pin},
  rc::Rc,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Duration,
};
use tokio::time::{Instant as TokioInstant, Sleep, sleep_until};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

#[derive(Clone)]
struct TokioSpawner;

impl common::TaskSpawner for TokioSpawner {
  fn spawn_bg<F: Future<Output = ()> + Send + 'static>(&self, fut: F) {
    tokio::spawn(fut);
  }
}

// =========================================================================
// Helper stream wrappers and polling helpers
// =========================================================================

struct FlagWaker(AtomicBool);

impl FlagWaker {
  fn new() -> (Waker, Arc<Self>) {
    let flag = Arc::new(Self(AtomicBool::new(false)));
    (Waker::from(Arc::clone(&flag)), flag)
  }

  fn take(&self) -> bool {
    self.0.swap(false, Ordering::SeqCst)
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

fn step_h2_client(cli: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut fut = pin!(cli.run_script(|_, _| ScriptControl::Continue));
  let _ = fut.as_mut().poll(&mut cx);
}

/// Boxed stream that buffers all writes in `poll_write` and only forwards them on `poll_flush`,
/// returning `Poll::Pending` for the first `per_write_pending` flush calls after each write.
struct BufferedFlushEnd {
  inner: End,
  pending_out: VecDeque<u8>,
  pending_flushes_left: usize,
  per_write_pending: usize,
  sleep: Option<Pin<Box<Sleep>>>,
}

impl BufferedFlushEnd {
  fn new(inner: End, per_write_pending: usize) -> Self {
    Self {
      inner,
      pending_out: VecDeque::new(),
      pending_flushes_left: 0,
      per_write_pending,
      sleep: None,
    }
  }
}

impl AsyncRead for BufferedFlushEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for BufferedFlushEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    self.pending_out.extend(buf.iter().copied());
    self.pending_flushes_left = self.per_write_pending;
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if this.pending_flushes_left > 0 {
      if let Some(sleep) = this.sleep.as_mut() {
        if sleep.as_mut().poll(cx).is_pending() {
          return Poll::Pending;
        }
        this.sleep = None;
        this.pending_flushes_left -= 1;
        if this.pending_flushes_left > 0 {
          let mut s = Box::pin(sleep_until(TokioInstant::now() + Duration::from_millis(5)));
          let _ = s.as_mut().poll(cx);
          this.sleep = Some(s);
          return Poll::Pending;
        }
      } else {
        let mut s = Box::pin(sleep_until(TokioInstant::now() + Duration::from_millis(5)));
        let _ = s.as_mut().poll(cx);
        this.sleep = Some(s);
        return Poll::Pending;
      }
    }

    while !this.pending_out.is_empty() {
      let (front, _) = this.pending_out.as_slices();
      match Pin::new(&mut this.inner).poll_write(cx, front) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Ok(0)) => {
          return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        Poll::Ready(Ok(n)) => {
          this.pending_out.drain(..n);
        }
        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
      }
    }
    Pin::new(&mut this.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if self.as_mut().poll_flush(cx).is_pending() {
      return Poll::Pending;
    }
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Boxed stream that fails `poll_write` once `arm_fail` is set, while continuing to allow reads.
struct FailWriteEnd {
  inner: End,
  arm_fail: Arc<AtomicBool>,
  failed: bool,
}

impl FailWriteEnd {
  fn new(inner: End, arm_fail: Arc<AtomicBool>) -> Self {
    Self {
      inner,
      arm_fail,
      failed: false,
    }
  }
}

impl AsyncRead for FailWriteEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for FailWriteEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if self.failed || self.arm_fail.load(Ordering::SeqCst) {
      self.failed = true;
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if self.failed {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Boxed stream that trickles small writes with periodic `Poll::Pending` pauses so TLS records
/// accumulate in `NetStream::waiting()` and must be drained as room opens.
#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
struct TrickleWriteEnd {
  inner: End,
  rng: u64,
  sleep: Option<Pin<Box<Sleep>>>,
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl TrickleWriteEnd {
  fn new(inner: End, seed: u64) -> Self {
    Self {
      inner,
      rng: seed ^ 0x9E37_79B9_7F4A_7C15,
      sleep: None,
    }
  }

  fn next_u64(&mut self) -> u64 {
    self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.rng;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl AsyncRead for TrickleWriteEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl AsyncWrite for TrickleWriteEnd {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if let Some(sleep) = this.sleep.as_mut() {
      if sleep.as_mut().poll(cx).is_pending() {
        return Poll::Pending;
      }
      this.sleep = None;
    } else if (this.next_u64() & 3) == 0 {
      let mut s = Box::pin(sleep_until(TokioInstant::now() + Duration::from_millis(1)));
      if s.as_mut().poll(cx).is_pending() {
        this.sleep = Some(s);
        return Poll::Pending;
      }
    }
    let cap = 1 + (this.next_u64() as usize % 700);
    let take = buf.len().min(cap);
    Pin::new(&mut this.inner).poll_write(cx, &buf[..take])
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

struct Observed {
  read_bytes: Arc<AtomicUsize>,
  closed_write: Arc<AtomicBool>,
  dropped: Arc<AtomicBool>,
}

/// Boxed stream counting total bytes read and observing `poll_close` (for `the_end_in_stages`).
struct ObservingEnd {
  inner: End,
  read_bytes: Arc<AtomicUsize>,
  closed_write: Arc<AtomicBool>,
  dropped: Arc<AtomicBool>,
}

impl ObservingEnd {
  fn new(inner: End) -> (Self, Observed) {
    let read_bytes = Arc::new(AtomicUsize::new(0));
    let closed_write = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    (
      Self {
        inner,
        read_bytes: Arc::clone(&read_bytes),
        closed_write: Arc::clone(&closed_write),
        dropped: Arc::clone(&dropped),
      },
      Observed {
        read_bytes,
        closed_write,
        dropped,
      },
    )
  }
}

impl Drop for ObservingEnd {
  fn drop(&mut self) {
    self.dropped.store(true, Ordering::SeqCst);
  }
}

impl AsyncRead for ObservingEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
    if let Poll::Ready(Ok(n)) = poll {
      self.read_bytes.fetch_add(n, Ordering::SeqCst);
    }
    poll
  }
}

impl AsyncWrite for ObservingEnd {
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
    let poll = Pin::new(&mut self.inner).poll_close(cx);
    if matches!(poll, Poll::Ready(Ok(()))) {
      self.closed_write.store(true, Ordering::SeqCst);
    }
    poll
  }
}

/// Custom `BodySource` that emits chunks and yields `Pending` between them for drop testing.
struct StepSource {
  chunks: VecDeque<Bytes>,
  paused: bool,
  abandoned: Arc<AtomicBool>,
}

impl StepSource {
  fn new(chunks: Vec<Bytes>) -> (Self, Arc<AtomicBool>) {
    let abandoned = Arc::new(AtomicBool::new(false));
    (
      Self {
        chunks: chunks.into_iter().collect(),
        paused: false,
        abandoned: Arc::clone(&abandoned),
      },
      abandoned,
    )
  }
}

impl BodySource for StepSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if !self.paused {
      self.paused = true;
      if let Some(chunk) = self.chunks.pop_front() {
        return Poll::Ready(Some(Ok(chunk)));
      }
    }
    Poll::Pending
  }

  fn abandon(self: Box<Self>) {
    self.abandoned.store(true, Ordering::SeqCst);
  }
}

/// Raw HTTP/2 wire frame builder for `slow_and_hostile`.
fn raw_frame(frame_type: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
  let len = payload.len();
  let mut out = Vec::with_capacity(9 + len);
  out.push(((len >> 16) & 0xff) as u8);
  out.push(((len >> 8) & 0xff) as u8);
  out.push((len & 0xff) as u8);
  out.push(frame_type);
  out.push(flags);
  let id = sid & 0x7fff_ffff;
  out.extend_from_slice(&id.to_be_bytes());
  out.extend_from_slice(payload);
  out
}

/// Minimal valid HPACK block for `GET http://localhost/` without mutating dynamic table.
fn hpack_get_root() -> &'static [u8] {
  b"\x82\x86\x84\x01\x09localhost"
}

/// Minimal valid HPACK block for `POST http://localhost/` without mutating dynamic table.
fn hpack_post_root() -> &'static [u8] {
  b"\x83\x86\x84\x01\x09localhost"
}

// =========================================================================
// 1. a_thousand_exchanges (http-sim bare client, http-sim ClientConnection,
//    loopback plain, loopback TLS)
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_thousand_exchanges() {
  // (a) Over `http-sim` with cuts and delays, against our own `ClientConnection`.
  {
    let plan = Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(0)..Duration::from_millis(3));
    let (c_end, s_end) = link(1001, plan);

    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let srv_opts = Options::server().with_max_concurrent_streams(200);
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &srv_opts).unwrap();

    let server_task = tokio::spawn(async move {
      let mut handlers = Vec::new();
      while let Some(exchange) = server.next_request().await.expect("server next_request") {
        handlers.push(tokio::spawn(common::handle_thousand_exchange(exchange)));
      }
      for h in handlers {
        h.await.expect("handler join");
      }
      let stats = server.stats();
      assert_eq!(stats.open(), 0, "server open must be 0");
      assert_eq!(stats.unread(), 0, "server unread must be 0");
    });

    let cli_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
    let driver_task = tokio::spawn(driver);

    common::drive_server_thousand_client(&conn, "http://sim.test").await;

    conn.shutdown();
    drop(conn);
    driver_task.await.unwrap().expect("client driver ok");
    server_task.await.unwrap();
  }

  // (b) Over `http-sim` with cuts and delays, against bare `H2Client` peer (200 varied exchanges).
  {
    let plan = Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(0)..Duration::from_millis(2));
    let (c_end, s_end) = link(1002, plan);

    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let srv_opts = Options::server().with_max_concurrent_streams(128);
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &srv_opts).unwrap();

    let server_task = tokio::spawn(async move {
      let mut handlers = Vec::new();
      while let Some(exchange) = server.next_request().await.expect("server next_request") {
        handlers.push(tokio::spawn(common::handle_thousand_exchange(exchange)));
      }
      for h in handlers {
        h.await.expect("handler join");
      }
      assert_eq!(server.stats().open(), 0);
      assert_eq!(server.stats().unread(), 0);
    });

    let client_limits = CoreLimits::for_client()
      .with_connection_window_size(4 * 1024 * 1024)
      .unwrap()
      .with_initial_window_size(1024 * 1024)
      .unwrap();
    let mut client = H2Client::with_limits(c_end, client_limits);

    let mut expected: Vec<(StreamId, Vec<u8>, Option<String>)> = Vec::new();
    for id in 0..200usize {
      let seed_s = id.to_string();
      match id % 5 {
        0 => {
          let sid = client
            .send_request(
              "HEAD",
              "http",
              "sim.test",
              &format!("/head/{}", id * 13),
              &[("x-seed", &seed_s)],
              Vec::new(),
              None,
            )
            .unwrap();
          expected.push((sid, Vec::new(), None));
        }
        1 => {
          let len = if id == 101 {
            256 * 1024
          } else {
            (id * 97) % 12_000
          };
          let sid = client
            .send_request(
              "GET",
              "http",
              "sim.test",
              &format!("/get/{len}"),
              &[("x-seed", &seed_s), ("x-want-trailers", "1")],
              Vec::new(),
              None,
            )
            .unwrap();
          expected.push((
            sid,
            common::pattern(id, len),
            Some(format!("get-{id}-{len}")),
          ));
        }
        _ => {
          let len = if id == 102 {
            256 * 1024
          } else {
            (id * 53) % 8_000
          };
          let payload = common::pattern(id, len);
          let tag = format!("bare-{id}");
          let sid = client
            .send_request(
              "POST",
              "http",
              "sim.test",
              "/echo",
              &[("x-seed", &seed_s)],
              payload.clone(),
              Some(vec![("x-req-tr".to_owned(), tag.clone())]),
            )
            .unwrap();
          expected.push((sid, payload, Some(tag)));
        }
      }
      if (id + 1).is_multiple_of(25) {
        let target = id + 1;
        let batch_res = tokio::time::timeout(Duration::from_secs(60), async {
          while client.streams().values().filter(|s| s.end_stream).count() < target {
            let evs = client.next_events().await;
            assert!(
              !evs.is_empty(),
              "H2Client ended early before batch {target} finished (done={})",
              client.streams().values().filter(|s| s.end_stream).count()
            );
          }
        })
        .await;
        if batch_res.is_err() {
          panic!(
            "H2Client batch {target} timed out (done={} open={})",
            client.streams().values().filter(|s| s.end_stream).count(),
            client.open_stream_count()
          );
        }
      }
    }

    let _ = client.close().await;
    let report = client.into_report();
    assert_eq!(report.streams.len(), 200);
    for (sid, body, tr) in expected {
      let st = report.streams.get(&sid).expect("stream present");
      assert_eq!(st.status(), Some("200"));
      assert!(st.end_stream);
      assert_eq!(st.data, body);
      if let Some(tag) = tr {
        assert_eq!(st.trailer("x-resp-tr"), Some(tag.as_bytes()));
      }
    }
    server_task.await.unwrap();
  }
}

#[tokio::test]
async fn a_thousand_exchanges_loopback_plain() {
  common::run_server_thousand_loopback::<TokioNet, _>(TokioSpawner, false).await;
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[tokio::test]
async fn a_thousand_exchanges_loopback_tls() {
  common::run_server_thousand_loopback::<TokioNet, _>(TokioSpawner, true).await;
}

// =========================================================================
// 2. every_drop_leaves_a_whole_or_a_reset
// =========================================================================

#[tokio::test(start_paused = true)]
async fn every_drop_leaves_a_whole_or_a_reset() {
  let (c_end, s_end) = link(2001, Plan::new());
  let opts = Options::server().with_limits(Limits::server().with_send_high_water(1024));
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };

  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // Row 1: Drop whole `Exchange` before `into_parts` -> 500 with empty body.
  let sid1 = client
    .send_request("GET", "http", "sim.test", "/drop-ex", &[], Vec::new(), None)
    .unwrap();
  let ex1 = pull_req(&mut server, &mut client);
  drop(ex1);
  pump(&mut server, &mut client);
  let st1 = client.stream(sid1).unwrap();
  assert_eq!(st1.status(), Some("500"));
  assert!(st1.end_stream);
  assert!(st1.data.is_empty());

  // Row 2: Drop `Responder` before answering, with unread request body -> 500 + NO_ERROR / clean slot.
  let sid2 = client
    .send_request_head("POST", "http", "sim.test", "/drop-resp", &[], false)
    .unwrap();
  client.push_data(sid2, vec![b'x'; 2048], false);
  let ex2 = pull_req(&mut server, &mut client);
  let (req2, resp2) = ex2.into_parts();
  drop(resp2);
  drop(req2);
  pump(&mut server, &mut client);
  let st2 = client.stream(sid2).unwrap();
  assert_eq!(st2.status(), Some("500"));
  assert!(st2.end_stream);
  assert_eq!(st2.reset_code, Some(H2Error::NoError));

  // Row 3: Drop `Request` body mid-read, then answer normally -> whole 200 + NO_ERROR.
  let sid3 = client
    .send_request_head("POST", "http", "sim.test", "/drop-body", &[], false)
    .unwrap();
  client.push_data(sid3, vec![b'y'; 4096], false);
  let ex3 = pull_req(&mut server, &mut client);
  let (req3, resp3) = ex3.into_parts();
  {
    let mut body3 = req3.into_body();
    let mut d = pin!(body3.data());
    assert!(d.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    assert!(matches!(d.as_mut().poll(&mut cx), Poll::Ready(Some(Ok(_)))));
    // Drop `body3` before END_STREAM.
  }
  resp3
    .respond(Response::new(StatusCode::OK).with_body("partial-read-ok"))
    .await
    .unwrap();
  pump(&mut server, &mut client);
  let st3 = client.stream(sid3).unwrap();
  assert_eq!(st3.status(), Some("200"));
  assert_eq!(st3.data, b"partial-read-ok");
  assert!(st3.end_stream);
  assert_eq!(st3.reset_code, Some(H2Error::NoError));

  // Row 4: Drop `BodyWriter` without `finish` -> stream reset with INTERNAL_ERROR.
  let sid4 = client
    .send_request("GET", "http", "sim.test", "/drop-bw", &[], Vec::new(), None)
    .unwrap();
  let ex4 = pull_req(&mut server, &mut client);
  let (_req4, resp4) = ex4.into_parts();
  let mut bw4 = resp4
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    )
    .await
    .unwrap();
  bw4.send(Bytes::from(b"partial".to_vec())).await.unwrap();
  pump(&mut server, &mut client);
  drop(bw4);
  pump(&mut server, &mut client);
  let st4 = client.stream(sid4).unwrap();
  assert_eq!(st4.reset_code, Some(H2Error::InternalError));

  // Row 5: Drop `BodyWriter::send` while parked at `Pending`, then drop `BodyWriter` -> INTERNAL_ERROR.
  client.set_auto_release(false);
  let sid5 = client
    .send_request(
      "GET",
      "http",
      "sim.test",
      "/drop-bw-pending",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let ex5 = pull_req(&mut server, &mut client);
  let (_req5, resp5) = ex5.into_parts();
  let mut bw5 = resp5
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    )
    .await
    .unwrap();
  bw5.send(Bytes::from(vec![b'p'; 128 * 1024])).await.unwrap();
  pump(&mut server, &mut client);
  bw5.send(Bytes::from(vec![b'q'; 4096])).await.unwrap();
  {
    let mut stalled = pin!(bw5.send(Bytes::from(vec![b'r'; 4096])));
    assert!(stalled.as_mut().poll(&mut cx).is_pending());
  }
  drop(bw5);
  pump(&mut server, &mut client);
  let st5 = client.stream(sid5).unwrap();
  assert_eq!(st5.reset_code, Some(H2Error::InternalError));
  client.set_auto_release(true);

  // Row 6: Drop `BodySender` of `Body::channel` without `finish` -> INTERNAL_ERROR.
  let sid6 = client
    .send_request("GET", "http", "sim.test", "/drop-ch", &[], Vec::new(), None)
    .unwrap();
  let ex6 = pull_req(&mut server, &mut client);
  let (_req6, resp6) = ex6.into_parts();
  let (mut tx6, body6) = Body::channel(4096);
  resp6
    .respond(Response::new(StatusCode::OK).with_body(body6))
    .await
    .unwrap();
  tx6.send(Bytes::from(b"chunk".to_vec())).await.unwrap();
  pump(&mut server, &mut client);
  drop(tx6);
  pump(&mut server, &mut client);
  let st6 = client.stream(sid6).unwrap();
  assert_eq!(st6.reset_code, Some(H2Error::InternalError));

  // Row 7: Drop `Responder::respond(Body::from_source)` while `Pending` -> `abandon` + INTERNAL_ERROR.
  let sid7 = client
    .send_request(
      "GET",
      "http",
      "sim.test",
      "/drop-src",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let ex7 = pull_req(&mut server, &mut client);
  let (_req7, resp7) = ex7.into_parts();
  let (src7, abandoned7) = StepSource::new(vec![Bytes::from(b"first".to_vec())]);
  {
    let mut f7 = pin!(
      resp7.respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src7))),)
    );
    assert!(f7.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
  }
  assert!(
    abandoned7.load(Ordering::SeqCst),
    "dropped BodySource must run abandon"
  );
  pump(&mut server, &mut client);
  let st7 = client.stream(sid7).unwrap();
  assert_eq!(st7.reset_code, Some(H2Error::InternalError));

  // Follow-up clean exchange succeeds and leaves zero open streams and zero unread bytes.
  let sid_ok = client
    .send_request("GET", "http", "sim.test", "/after", &[], Vec::new(), None)
    .unwrap();
  let ex_ok = pull_req(&mut server, &mut client);
  let (_req_ok, resp_ok) = ex_ok.into_parts();
  server
    .respond(resp_ok, Response::new(StatusCode::OK).with_body("healthy"))
    .unwrap();
  pump(&mut server, &mut client);
  let st_ok = client.stream(sid_ok).unwrap();
  assert_eq!(st_ok.status(), Some("200"));
  assert_eq!(st_ok.data, b"healthy");
  assert!(st_ok.end_stream);

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 3. a_loop_that_awaits_its_handler
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_loop_that_awaits_its_handler() {
  let payload = common::pattern(3001, 100 * 1024);

  // (a) With `drive_with`, an in-place handler reading 100 KB and writing 100 KB finishes cleanly.
  {
    let (c_end, s_end) = link(3001, Plan::new());
    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &Options::server()).unwrap();
    let cli_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
    let drv_task = tokio::spawn(driver);

    let srv_task = tokio::spawn(async move {
      while let Some(exchange) = server.next_request().await.expect("next_request") {
        server
          .drive_with(async move {
            let (req, responder) = exchange.into_parts();
            let got = req
              .into_body()
              .collect(256 * 1024)
              .await
              .expect("collect 100KB");
            let head = Response::new(StatusCode::OK).map_body(|_| ());
            let mut writer = responder
              .start(head, BodyLength::Exact(got.len() as u64))
              .await
              .expect("start");
            for chunk in got.chunks(8 * 1024) {
              writer.send(Bytes::from(chunk.to_vec())).await.unwrap();
            }
            writer.finish(None).await.unwrap();
          })
          .await;
      }
      assert_eq!(server.stats().open(), 0);
      assert_eq!(server.stats().unread(), 0);
    });

    let resp = tokio::time::timeout(
      Duration::from_secs(10),
      conn.send_request(
        Request::post("http://sim.test/inplace")
          .unwrap()
          .with_body(payload.clone()),
      ),
    )
    .await
    .expect("drive_with must finish")
    .expect("response ok");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(256 * 1024).await.unwrap(), payload);

    conn.shutdown();
    drop(conn);
    drv_task.await.unwrap().expect("driver ok");
    srv_task.await.unwrap();
  }

  // (b) Without `drive_with`, awaiting the same handler in place stalls because nobody polls the connection.
  {
    let (c_end, s_end) = link(3002, Plan::new());
    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &Options::server()).unwrap();
    let cli_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
    let drv_task = tokio::spawn(driver);

    let req_task = tokio::spawn({
      let conn = conn.clone();
      let payload = payload.clone();
      async move {
        conn
          .send_request(
            Request::post("http://sim.test/stall")
              .unwrap()
              .with_body(payload),
          )
          .await
      }
    });

    let exchange = server
      .next_request()
      .await
      .expect("next_request")
      .expect("some exchange");
    // Await handler directly without polling `server` -> must time out (stall).
    let timed_out = tokio::time::timeout(Duration::from_millis(500), async move {
      let (req, responder) = exchange.into_parts();
      let got = req.into_body().collect(256 * 1024).await?;
      responder
        .respond(Response::new(StatusCode::OK).with_body(got))
        .await
    })
    .await;
    assert!(
      timed_out.is_err(),
      "awaiting a streaming handler in place without drive_with must stall"
    );

    drop(server);
    drop(conn);
    let _ = req_task.await;
    let _ = drv_task.await;
  }
}

// =========================================================================
// 4. drive_with_is_one_poll_ahead
// =========================================================================

#[tokio::test(start_paused = true)]
async fn drive_with_is_one_poll_ahead() {
  let (c_end, s_end) = link(4001, Plan::new());
  let s_trace = s_end.trace();
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);

  // Handshake.
  {
    let mut cx = Context::from_waker(Waker::noop());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
  }

  // Send request 1 and request 2 back-to-back.
  let sid1 = client
    .send_request("GET", "http", "sim.test", "/one", &[], Vec::new(), None)
    .unwrap();
  step_h2_client(&mut client);

  let ex1 = server.next_request().await.unwrap().expect("ex1");
  let sent_before = s_trace.sent().len();

  // Queue request 2 on the wire so it arrives during `drive_with`.
  let sid2 = client
    .send_request("GET", "http", "sim.test", "/two", &[], Vec::new(), None)
    .unwrap();
  step_h2_client(&mut client);

  // `!Send` handler using `Rc` pushes its answer on its very last poll inside `drive_with`.
  let marker = Rc::new(b"pushed-on-last-poll".to_vec());
  let out = server
    .drive_with(async move {
      let (_req, responder) = ex1.into_parts();
      let payload = (*marker).clone();
      responder
        .respond(Response::new(StatusCode::OK).with_body(payload))
        .await
        .unwrap();
      42usize
    })
    .await;
  assert_eq!(out, 42);

  // Because `drive_with` polls the owner behind `work` (including on `work`'s final poll),
  // the answer is ALREADY in the link trace when `drive_with` returns!
  let sent_after = s_trace.sent().len();
  assert!(
    sent_after > sent_before,
    "answer pushed on last poll of work must already be written to link trace"
  );
  step_h2_client(&mut client);
  let st1 = client.stream(sid1).expect("st1");
  assert_eq!(st1.status(), Some("200"));
  assert_eq!(st1.data, b"pushed-on-last-poll");
  assert!(st1.end_stream);

  // Request 2 arrived during `drive_with` and waited for the next `next_request`.
  let ex2 = server.next_request().await.unwrap().expect("ex2");
  assert_eq!(ex2.request().head().path(), "/two");
  let (_req2, resp2) = ex2.into_parts();
  server
    .respond(resp2, Response::new(StatusCode::OK).with_body("two"))
    .unwrap();
  {
    let mut cx = Context::from_waker(Waker::noop());
    let _ = server.poll_next_request(&mut cx);
  }
  step_h2_client(&mut client);
  assert_eq!(client.stream(sid2).unwrap().data, b"two");

  // A connection error that happens during `drive_with` waits for `next_request`, while `work` finishes.
  // Send a malformed frame on stream 0 (`DATA` on stream 0 -> PROTOCOL_ERROR).
  let bad = raw_frame(0x00, 0x00, 0, b"boom");
  client.send_raw(&bad);
  step_h2_client(&mut client);

  let (tx, rx) = tokio::sync::oneshot::channel::<&'static str>();
  let work_val = server
    .drive_with(async move {
      let _ = tx.send("finished-despite-conn-error");
      rx.await.unwrap()
    })
    .await;
  assert_eq!(work_val, "finished-despite-conn-error");

  // Next `next_request` returns the deferred connection error once, then `Ok(None)` forever.
  let err = server
    .next_request()
    .await
    .expect_err("deferred connection error must surface on next_request");
  assert_eq!(err.kind(), ErrorKind::Protocol);
  assert!(server.next_request().await.unwrap().is_none());
  assert!(server.next_request().await.unwrap().is_none());
}

// =========================================================================
// 5. sixteen_requests_in_one_read
// =========================================================================

#[tokio::test(start_paused = true)]
async fn sixteen_requests_in_one_read() {
  let (c_end, s_end) = link(5001, Plan::new());
  let s_trace = s_end.trace();
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  // Send 16 GET requests in one write on the wire.
  let mut sids = Vec::with_capacity(16);
  for i in 0..16usize {
    let sid = client
      .send_request(
        "GET",
        "http",
        "sim.test",
        &format!("/batch/{i}"),
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
    sids.push(sid);
  }
  step_h2_client(&mut client);

  let reads_before = s_trace.read_into().len();
  let writes_before = s_trace.writes().len();

  // First `poll_next_request` does 1 read; the next 15 pop directly from `ready` without any read or turn!
  let mut responders = Vec::with_capacity(16);
  for i in 0..16usize {
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("request {i} must be immediately ready");
    };
    assert_eq!(ex.request().head().path(), format!("/batch/{i}"));
    let (_req, responder) = ex.into_parts();
    responders.push(responder);
  }
  let reads_after = s_trace.read_into().len();
  assert_eq!(
    reads_after - reads_before,
    1,
    "all 16 requests must come from 1 read (15 zero-turn pops)"
  );

  // Answer all 16 directly on the owner's task; one poll flushes all 16 answers in ONE write!
  for (i, responder) in responders.into_iter().enumerate() {
    server
      .respond(
        responder,
        Response::new(StatusCode::OK).with_body(format!("ans-{i}")),
      )
      .unwrap();
  }
  assert!(server.poll_next_request(&mut cx).is_pending());

  let writes_after = s_trace.writes().len();
  assert_eq!(
    writes_after - writes_before,
    1,
    "all 16 answers must leave in 1 write"
  );

  step_h2_client(&mut client);
  for (i, sid) in sids.into_iter().enumerate() {
    let st = client.stream(sid).expect("client stream");
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, format!("ans-{i}").as_bytes());
    assert!(st.end_stream);
  }
  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 6. a_request_nobody_took
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_request_nobody_took() {
  let (c_end, s_end) = link(6001, Plan::new());
  let opts = Options::server().with_max_concurrent_streams(128);
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  // Send 128 requests AND reset all 128 before the server ever pops any of them!
  for i in 0..128usize {
    let sid = client
      .send_request(
        "GET",
        "http",
        "sim.test",
        &format!("/untaken/{i}"),
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
    client.reset_stream(sid, H2Error::Cancel).unwrap();
  }
  step_h2_client(&mut client);

  // One poll ingests the 128 requests + 128 resets, removes all from `ready`, frees all 128 slots.
  assert!(
    server.poll_next_request(&mut cx).is_pending(),
    "ready list must be empty when all 128 untaken requests were reset"
  );
  assert_eq!(server.stats().open(), 0, "all 128 slots must be freed");
  assert_eq!(server.stats().unread(), 0);

  // Now 128 more real requests succeed cleanly!
  let mut sids = Vec::with_capacity(128);
  for i in 0..128usize {
    let sid = client
      .send_request(
        "GET",
        "http",
        "sim.test",
        &format!("/fresh/{i}"),
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
    sids.push(sid);
  }
  step_h2_client(&mut client);

  for i in 0..128usize {
    let ex = loop {
      match server.poll_next_request(&mut cx) {
        Poll::Ready(Ok(Some(ex))) => break ex,
        Poll::Pending => step_h2_client(&mut client),
        other => panic!("expected fresh request {i}, got {other:?}"),
      }
    };
    let (_req, responder) = ex.into_parts();
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
      .unwrap();
  }
  for _ in 0..4 {
    let _ = server.poll_next_request(&mut cx);
    step_h2_client(&mut client);
  }
  for sid in sids {
    let st = client.stream(sid).expect("fresh stream");
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"ok");
    assert!(st.end_stream);
  }
  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 7. expect_100
// =========================================================================

#[tokio::test(start_paused = true)]
async fn expect_100() {
  let (c_end, s_end) = link(7001, Plan::new());
  let opts = Options::server().with_limits(Limits::server().with_max_body_bytes(Some(1024)));
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };
  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // (a) Handler reads body -> one 100 Continue ONLY after read starts, then body arrives.
  {
    let sid = client
      .send_request_head(
        "POST",
        "http",
        "sim.test",
        "/100-read",
        &[("expect", "100-continue"), ("content-length", "12")],
        false,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    // Before reading, NO 100 Continue has been sent!
    pump(&mut server, &mut client);
    assert_eq!(
      client.stream(sid).map_or(0, |s| s.interims.len()),
      0,
      "100 must not be sent before handler begins reading"
    );

    let (req, responder) = ex.into_parts();
    let mut collect_fut = pin!(req.into_body().collect(4096));
    assert!(collect_fut.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);

    // Exactly ONE 100 Continue now!
    let st = client.stream(sid).expect("stream after 100");
    assert_eq!(st.interims.len(), 1, "expected exactly one 100 Continue");
    assert_eq!(st.interims[0][0].value, b"100");

    client.push_data(sid, b"hello-100-ok".to_vec(), true);
    pump(&mut server, &mut client);
    let Poll::Ready(Ok(got)) = collect_fut.as_mut().poll(&mut cx) else {
      panic!("body must complete after 100");
    };
    assert_eq!(got, b"hello-100-ok");
    server
      .respond(responder, Response::new(StatusCode::OK).with_body(got))
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(st.interims.len(), 1);
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"hello-100-ok");
  }

  // (b) Handler answers without reading -> ZERO 100 Continue.
  {
    let sid = client
      .send_request_head(
        "POST",
        "http",
        "sim.test",
        "/100-skip",
        &[("expect", "100-continue"), ("content-length", "50")],
        false,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (_req, responder) = ex.into_parts();
    server
      .respond(responder, Response::new(StatusCode::UNAUTHORIZED))
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(
      st.interims.len(),
      0,
      "handler answering without reading must never send 100"
    );
    assert_eq!(st.status(), Some("401"));
  }

  // (c) Client sends DATA right behind head without waiting -> ZERO 100 Continue, body arrives.
  {
    let sid = client
      .send_request(
        "POST",
        "http",
        "sim.test",
        "/100-eager",
        &[("expect", "100-continue"), ("content-length", "10")],
        b"0123456789".to_vec(),
        None,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, responder) = ex.into_parts();
    let got = req.into_body().collect(4096).await.unwrap();
    assert_eq!(got, b"0123456789");
    server
      .respond(responder, Response::new(StatusCode::OK).with_body(got))
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(
      st.interims.len(),
      0,
      "client sending DATA already must not get 100"
    );
    assert_eq!(st.status(), Some("200"));
  }

  // (d) Announced content-length above limit (1024) -> ZERO 100, read returns Refused(Body) at once.
  {
    let sid = client
      .send_request_head(
        "POST",
        "http",
        "sim.test",
        "/100-too-big",
        &[("expect", "100-continue"), ("content-length", "5000")],
        false,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, responder) = ex.into_parts();
    let mut body = req.into_body();
    let mut read_fut = pin!(body.data());
    assert!(read_fut.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    let Poll::Ready(Some(Err(err))) = read_fut.as_mut().poll(&mut cx) else {
      panic!("over-limit announced body must fail with Refused(Body)");
    };
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
    drop(responder);
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(
      st.interims.len(),
      0,
      "must not send 100 when announced length exceeds max_body"
    );
    assert_eq!(st.status(), Some("413"));
  }

  // (e) Announced length above default limit, but handler calls `set_max_body(None)` before read
  //     -> 100 Continue is sent and the full 5000-byte body arrives!
  {
    let sid = client
      .send_request_head(
        "POST",
        "http",
        "sim.test",
        "/100-raised",
        &[("expect", "100-continue"), ("content-length", "5000")],
        false,
      )
      .unwrap();
    let mut ex = pull_req(&mut server, &mut client);
    ex.set_max_body(None);
    let (req, responder) = ex.into_parts();
    let mut collect_fut = pin!(req.into_body().collect(16 * 1024));
    assert!(collect_fut.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    let st = client.stream(sid).expect("stream after raised 100");
    assert_eq!(st.interims.len(), 1, "raised limit must allow 100 Continue");

    let payload = common::pattern(7005, 5000);
    client.push_data(sid, payload.clone(), true);
    pump(&mut server, &mut client);
    let Poll::Ready(Ok(got)) = collect_fut.as_mut().poll(&mut cx) else {
      panic!("full raised body must arrive");
    };
    assert_eq!(got, payload);
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("raised"))
      .unwrap();
    pump(&mut server, &mut client);
    assert_eq!(client.stream(sid).unwrap().status(), Some("200"));
  }

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 8. a_handler_can_raise_the_limit
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_handler_can_raise_the_limit() {
  let (c_end, s_end) = link(8001, Plan::new().with_buffer(512 * 1024));
  let opts = Options::server()
    .with_stream_window(256 * 1024)
    .with_limits(Limits::server().with_max_body_bytes(Some(1024)));
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..6 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  for size in [10 * 1024usize, 100 * 1024usize] {
    let payload = common::pattern(size, size);

    // Without raising the limit: head + whole body arrive in the same read -> Refused(Body).
    {
      client.set_max_tx_buf(512 * 1024);
      let sid = client
        .send_request(
          "POST",
          "http",
          "sim.test",
          "/default-limit",
          &[],
          payload.clone(),
          None,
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
      let mut col = pin!(req.into_body().collect(256 * 1024));
      assert!(col.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);
      let Poll::Ready(Err(err)) = col.as_mut().poll(&mut cx) else {
        panic!("body of {size} bytes must be refused under 1 KiB default limit");
      };
      assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
      drop(responder);
      pump(&mut server, &mut client);
      assert_eq!(client.stream(sid).unwrap().status(), Some("413"));
    }

    // With `set_max_body(None)` before reading: all `size` bytes arrive intact!
    {
      client.set_max_tx_buf(512 * 1024);
      let sid = client
        .send_request(
          "POST",
          "http",
          "sim.test",
          "/raised-limit",
          &[],
          payload.clone(),
          None,
        )
        .unwrap();
      step_h2_client(&mut client);

      let mut ex = loop {
        match server.poll_next_request(&mut cx) {
          Poll::Ready(Ok(Some(ex))) => break ex,
          Poll::Pending => step_h2_client(&mut client),
          other => panic!("expected request, got {other:?}"),
        }
      };
      ex.set_max_body(None);
      let (req, responder) = ex.into_parts();
      let mut col = pin!(req.into_body().collect(256 * 1024));
      assert!(col.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);
      let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
        panic!("body of {size} bytes must arrive after set_max_body(None)");
      };
      assert_eq!(got, payload);
      server
        .respond(responder, Response::new(StatusCode::OK).with_body("ok"))
        .unwrap();
      pump(&mut server, &mut client);
      assert_eq!(client.stream(sid).unwrap().status(), Some("200"));
    }
  }

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 9. a_body_that_nobody_read
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_body_that_nobody_read() {
  let (c_end, s_end) = link(9001, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // (a) Handler answers whole without beginning to read -> client gets answer + NO_ERROR,
  //     slot is free immediately, and a late read returns Closed.
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/unread", &[], false)
      .unwrap();
    client.push_data(sid, vec![b'u'; 4096], false);
    step_h2_client(&mut client);

    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("unread request must arrive");
    };
    let (req, responder) = ex.into_parts();
    server
      .respond(
        responder,
        Response::new(StatusCode::OK).with_body("answered-without-reading"),
      )
      .unwrap();
    pump(&mut server, &mut client);

    let st = client.stream(sid).unwrap();
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"answered-without-reading");
    assert!(st.end_stream);
    assert_eq!(st.reset_code, Some(H2Error::NoError));
    assert_eq!(server.stats().open(), 0, "slot must be free");
    assert_eq!(server.stats().unread(), 0, "unread bytes must be 0");

    // Late read after answer is whole returns Closed.
    let mut late_body = req.into_body();
    let err = late_body
      .data()
      .await
      .expect("some err")
      .expect_err("late read must fail with Closed");
    assert_eq!(err.kind(), ErrorKind::Closed);
  }

  // (b) Handler begins reading BEFORE answering -> request body continues cleanly after answer!
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/begun", &[], false)
      .unwrap();
    client.push_data(sid, b"first-half-".to_vec(), false);
    step_h2_client(&mut client);

    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("begun request must arrive");
    };
    let (req, responder) = ex.into_parts();
    let mut body = req.into_body();

    // Read first half before answering.
    {
      let mut d1 = pin!(body.data());
      assert!(d1.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);
      let Poll::Ready(Some(Ok(chunk1))) = d1.as_mut().poll(&mut cx) else {
        panic!("first half must arrive");
      };
      assert_eq!(&*chunk1, b"first-half-");
    }

    // Answer whole while client has NOT finished sending the request body yet.
    server
      .respond(
        responder,
        Response::new(StatusCode::OK).with_body("early-answer"),
      )
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"early-answer");
    assert!(st.end_stream);
    assert_eq!(
      st.reset_code, None,
      "stream must not be reset while handler is reading"
    );

    // Client sends second half -> handler receives it cleanly!
    client.push_data(sid, b"second-half".to_vec(), true);
    {
      let mut d2 = pin!(body.data());
      pump(&mut server, &mut client);
      let Poll::Ready(Some(Ok(chunk2))) = d2.as_mut().poll(&mut cx) else {
        panic!("second half must arrive");
      };
      assert_eq!(&*chunk2, b"second-half");
    }
    {
      let mut d3 = pin!(body.data());
      assert!(matches!(d3.as_mut().poll(&mut cx), Poll::Ready(None)));
    }
    drop(body);
    pump(&mut server, &mut client);
  }

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 10. broken_requests_are_answered
// =========================================================================

#[tokio::test(start_paused = true)]
async fn broken_requests_are_answered() {
  let (c_end, s_end) = link(10_001, Plan::new());
  let opts = Options::server()
    .with_limits(Limits::server().with_max_body_bytes(Some(512)))
    .with_timeouts(Timeouts::server().with_body(Some(Duration::from_millis(200))));
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };
  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // (a) Too long -> dropped responder sends 413.
  {
    let sid = client
      .send_request(
        "POST",
        "http",
        "sim.test",
        "/too-long-drop",
        &[],
        vec![b'a'; 2000],
        None,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, responder) = ex.into_parts();
    let mut col = pin!(req.into_body().collect(4096));
    assert!(col.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    let Poll::Ready(Err(err)) = col.as_mut().poll(&mut cx) else {
      panic!("must fail with Refused(Body)");
    };
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
    drop(responder);
    pump(&mut server, &mut client);
    assert_eq!(client.stream(sid).unwrap().status(), Some("413"));
  }

  // (b) Too long -> handler's custom answer wins over default 413.
  {
    let sid = client
      .send_request(
        "POST",
        "http",
        "sim.test",
        "/too-long-custom",
        &[],
        vec![b'b'; 2000],
        None,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, responder) = ex.into_parts();
    let mut col = pin!(req.into_body().collect(4096));
    assert!(col.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    assert!(matches!(col.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
    server
      .respond(
        responder,
        Response::new(StatusCode::CONTENT_TOO_LARGE).with_body("custom-too-large"),
      )
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(st.status(), Some("413"));
    assert_eq!(st.data, b"custom-too-large");
  }

  // (c) Too late -> dropped responder sends 408 (also checks per-exchange Wait::Body override
  //     and that Wait::ResponseHead is a no-op on a server).
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/late-drop", &[], false)
      .unwrap();
    let mut ex = pull_req(&mut server, &mut client);
    ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
    ex.set_limit_for(Wait::Body, Some(Duration::from_millis(100)));
    let (req, responder) = ex.into_parts();
    let mut body = req.into_body();
    {
      let mut d = pin!(body.data());
      assert!(d.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);

      tokio::time::advance(Duration::from_millis(120)).await;
      pump(&mut server, &mut client);
      let Poll::Ready(Some(Err(err))) = d.as_mut().poll(&mut cx) else {
        panic!("must fail with Timeout(Body)");
      };
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    }
    drop(body);
    drop(responder);
    pump(&mut server, &mut client);
    assert_eq!(client.stream(sid).unwrap().status(), Some("408"));
  }

  // (d) Too late -> handler's custom answer wins over default 408.
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/late-custom", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, responder) = ex.into_parts();
    let mut col = pin!(req.into_body().collect(4096));
    assert!(col.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);

    tokio::time::advance(Duration::from_millis(250)).await;
    pump(&mut server, &mut client);
    let Poll::Ready(Err(err)) = col.as_mut().poll(&mut cx) else {
      panic!("collect must fail with Timeout(Body)");
    };
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    server
      .respond(
        responder,
        Response::new(StatusCode::REQUEST_TIMEOUT).with_body("custom-timeout"),
      )
      .unwrap();
    pump(&mut server, &mut client);
    let st = client.stream(sid).unwrap();
    assert_eq!(st.status(), Some("408"));
    assert_eq!(st.data, b"custom-timeout");
  }

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 11. head_requests_and_writers
// =========================================================================

#[tokio::test(start_paused = true)]
async fn head_requests_and_writers() {
  let (c_end, s_end) = link(11_001, Plan::new());
  let opts = Options::server().with_limits(Limits::server().with_send_high_water(1024));
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };
  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // (a) HEAD answered with a known body.
  let sid_a = client
    .send_request(
      "HEAD",
      "http",
      "sim.test",
      "/h-known",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let ex_a = pull_req(&mut server, &mut client);
  let (_req, resp) = ex_a.into_parts();
  server
    .respond(
      resp,
      Response::new(StatusCode::OK)
        .with_field("content-length", "12345")
        .unwrap()
        .with_body(vec![b'k'; 4096]),
    )
    .unwrap();
  pump(&mut server, &mut client);
  let st_a = client.stream(sid_a).unwrap();
  assert_eq!(st_a.status(), Some("200"));
  assert_eq!(st_a.header("content-length"), Some(&b"12345"[..]));
  assert!(st_a.data.is_empty());
  assert!(st_a.headers_end_stream);
  assert_eq!(st_a.reset_code, None);

  // (b) HEAD answered with `Body::channel`, sending > high-water bytes and finishing.
  let sid_b = client
    .send_request("HEAD", "http", "sim.test", "/h-chan", &[], Vec::new(), None)
    .unwrap();
  let ex_b = pull_req(&mut server, &mut client);
  let (_req, resp) = ex_b.into_parts();
  let (mut tx, ch_body) = Body::channel(1024);
  resp
    .respond(
      Response::new(StatusCode::OK)
        .with_field("content-length", "9999")
        .unwrap()
        .with_body(ch_body),
    )
    .await
    .unwrap();
  pump(&mut server, &mut client);
  for _ in 0..4 {
    let mut s = pin!(tx.send(Bytes::from(vec![b'c'; 2048])));
    let res = loop {
      if let Poll::Ready(r) = s.as_mut().poll(&mut cx) {
        break r;
      }
      pump(&mut server, &mut client);
    };
    res.expect("channel send on HEAD must succeed");
  }
  tx.finish(None);
  pump(&mut server, &mut client);
  let st_b = client.stream(sid_b).unwrap();
  assert_eq!(st_b.status(), Some("200"));
  assert!(st_b.data.is_empty());
  assert!(st_b.headers_end_stream);
  assert_eq!(st_b.reset_code, None);

  // (c) HEAD answered with `start` + `BodyWriter::send` + `finish` -> writer hears no error.
  let sid_c = client
    .send_request(
      "HEAD",
      "http",
      "sim.test",
      "/h-bw-ok",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let ex_c = pull_req(&mut server, &mut client);
  let (_req, resp) = ex_c.into_parts();
  let mut bw_c = resp
    .start(
      Response::new(StatusCode::OK)
        .with_field("content-length", "8192")
        .unwrap()
        .map_body(|_| ()),
      BodyLength::Exact(8192),
    )
    .await
    .unwrap();
  pump(&mut server, &mut client);
  for _ in 0..4 {
    let mut s = pin!(bw_c.send(Bytes::from(vec![b'w'; 2048])));
    let res = loop {
      if let Poll::Ready(r) = s.as_mut().poll(&mut cx) {
        break r;
      }
      pump(&mut server, &mut client);
    };
    res.expect("BodyWriter::send on HEAD must hear no error");
  }
  let mut fin = pin!(bw_c.finish(None));
  let fin_res = loop {
    if let Poll::Ready(r) = fin.as_mut().poll(&mut cx) {
      break r;
    }
    pump(&mut server, &mut client);
  };
  fin_res.expect("BodyWriter::finish on HEAD must hear no error");
  pump(&mut server, &mut client);
  let st_c = client.stream(sid_c).unwrap();
  assert_eq!(st_c.status(), Some("200"));
  assert!(st_c.data.is_empty());
  assert!(st_c.headers_end_stream);
  assert_eq!(st_c.reset_code, None);

  // (d) HEAD answered with `start` + `send` + drop WITHOUT `finish` -> zero DATA, zero reset!
  let sid_d = client
    .send_request(
      "HEAD",
      "http",
      "sim.test",
      "/h-bw-drop",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let ex_d = pull_req(&mut server, &mut client);
  let (_req, resp) = ex_d.into_parts();
  let mut bw_d = resp
    .start(
      Response::new(StatusCode::OK)
        .with_field("content-length", "4096")
        .unwrap()
        .map_body(|_| ()),
      BodyLength::Unknown,
    )
    .await
    .unwrap();
  pump(&mut server, &mut client);
  {
    let mut s = pin!(bw_d.send(Bytes::from(vec![b'd'; 2048])));
    let res = loop {
      if let Poll::Ready(r) = s.as_mut().poll(&mut cx) {
        break r;
      }
      pump(&mut server, &mut client);
    };
    res.expect("BodyWriter::send before drop on HEAD must succeed");
  }
  drop(bw_d);
  pump(&mut server, &mut client);
  let st_d = client.stream(sid_d).unwrap();
  assert_eq!(st_d.status(), Some("200"));
  assert!(st_d.data.is_empty());
  assert!(st_d.headers_end_stream);
  assert_eq!(
    st_d.reset_code, None,
    "dropping BodyWriter without finish on HEAD must not reset stream"
  );

  // Follow-up GET works cleanly.
  let sid_e = client
    .send_request("GET", "http", "sim.test", "/ok", &[], Vec::new(), None)
    .unwrap();
  let ex_e = pull_req(&mut server, &mut client);
  let (_req, resp) = ex_e.into_parts();
  server
    .respond(resp, Response::new(StatusCode::OK).with_body("still-good"))
    .unwrap();
  pump(&mut server, &mut client);
  assert_eq!(client.stream(sid_e).unwrap().data, b"still-good");
  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// 12. peer_closed_hears
// =========================================================================

#[tokio::test(start_paused = true)]
async fn peer_closed_hears() {
  let (c_end, s_end) = link(12_001, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };
  let pump = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
      let _ = srv.poll_next_request(&mut lcx);
      step_h2_client(cli);
    }
  };

  // (a) Reset BEFORE `peer_closed` is called -> resolves immediately, and a second call also resolves!
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/pc-before", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (_req, mut resp) = ex.into_parts();
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    pump(&mut server, &mut client);

    {
      let mut f1 = pin!(resp.peer_closed());
      if f1.as_mut().poll(&mut cx).is_pending() {
        pump(&mut server, &mut client);
        assert!(
          f1.as_mut().poll(&mut cx).is_ready(),
          "peer_closed must resolve when reset happened before call"
        );
      }
    }
    // Second call resolves immediately without needing another turn.
    let mut f2 = pin!(resp.peer_closed());
    assert!(
      f2.as_mut().poll(&mut cx).is_ready(),
      "second peer_closed call must be immediately ready"
    );
  }

  // (b) Reset DURING `peer_closed` -> wakes and resolves.
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/pc-during", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (_req, mut resp) = ex.into_parts();
    let (waker, woken) = FlagWaker::new();
    let mut wcx = Context::from_waker(&waker);
    let mut f = pin!(resp.peer_closed());
    assert!(f.as_mut().poll(&mut wcx).is_pending());
    pump(&mut server, &mut client);
    assert!(f.as_mut().poll(&mut wcx).is_pending());

    client.reset_stream(sid, H2Error::Cancel).unwrap();
    pump(&mut server, &mut client);
    assert!(
      woken.0.load(Ordering::SeqCst),
      "reset must wake peer_closed"
    );
    assert!(f.as_mut().poll(&mut wcx).is_ready());
  }

  // (c) `peer_closed` cancelled, then called again -> still hears reset.
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/pc-retry", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (_req, mut resp) = ex.into_parts();
    {
      let mut f_cancel = pin!(resp.peer_closed());
      assert!(f_cancel.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);
    }
    let mut f_again = pin!(resp.peer_closed());
    assert!(f_again.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    client.reset_stream(sid, H2Error::Cancel).unwrap();
    pump(&mut server, &mut client);
    assert!(f_again.as_mut().poll(&mut cx).is_ready());
  }

  // (d) Exchange whose request body ends cleanly stays pending on `peer_closed`!
  {
    let sid = client
      .send_request_head("POST", "http", "sim.test", "/pc-clean", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (req, mut resp) = ex.into_parts();
    {
      let mut f = pin!(resp.peer_closed());
      assert!(f.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);

      client.push_data(sid, b"clean-body".to_vec(), true);
      let mut col = pin!(req.into_body().collect(4096));
      assert!(col.as_mut().poll(&mut cx).is_pending());
      pump(&mut server, &mut client);
      assert_eq!(
        col.as_mut().poll(&mut cx).map(|r| r.unwrap()),
        Poll::Ready(b"clean-body".to_vec())
      );
      assert!(
        f.as_mut().poll(&mut cx).is_pending(),
        "clean request completion must NOT resolve peer_closed"
      );
    }
    server
      .respond(resp, Response::new(StatusCode::OK).with_body("done"))
      .unwrap();
    pump(&mut server, &mut client);
  }

  // (e) Connection ends -> wakes `peer_closed`.
  {
    let _sid = client
      .send_request_head("POST", "http", "sim.test", "/pc-conn-end", &[], false)
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    let (_req, mut resp) = ex.into_parts();
    let mut f = pin!(resp.peer_closed());
    assert!(f.as_mut().poll(&mut cx).is_pending());
    pump(&mut server, &mut client);
    drop(client);
    while server.poll_next_request(&mut cx).is_pending() {
      tokio::task::yield_now().await;
    }
    assert!(
      f.as_mut().poll(&mut cx).is_ready(),
      "connection end must resolve peer_closed"
    );
  }
}

// =========================================================================
// 13. the_end_in_stages
// =========================================================================

#[tokio::test(start_paused = true)]
async fn the_end_in_stages() {
  // (a) Protocol error while client keeps sending -> client receives GOAWAY cleanly.
  {
    let (c_end, s_end) = link(13_001, Plan::new());
    let opts = Options::server()
      .with_timeouts(Timeouts::server().with_linger(Some(Duration::from_millis(100))));
    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();

    let srv_task = tokio::spawn(async move {
      let err = server
        .next_request()
        .await
        .expect_err("protocol error expected");
      assert_eq!(err.kind(), ErrorKind::Protocol);
    });

    let mut client = H2Client::new(c_end);
    // Send valid preface + SETTINGS + illegal DATA on stream 0 + extra trailing traffic.
    let bad = raw_frame(0x00, 0x00, 0, b"bad");
    client.send_raw(&bad);
    client.send_raw(&raw_frame(0x06, 0x00, 0, &[1; 8]));
    client
      .run_script(|_, ev| {
        if matches!(ev, PeerEvent::GoAway { .. }) {
          ScriptControl::FlushAndClose
        } else {
          ScriptControl::Continue
        }
      })
      .await;
    let report = client.into_report();
    assert!(
      report
        .goaways
        .iter()
        .any(|&(_, code)| code == H2Error::ProtocolError),
      "client must receive GOAWAY(PROTOCOL_ERROR): {:?}",
      report.goaways
    );
    srv_task.await.unwrap();
  }

  // (b) `shutdown()` whose last answer AND GOAWAY leave in ONE write, while client keeps sending.
  {
    let (c_end, s_end) = link(13_002, Plan::new());
    let s_trace = s_end.trace();
    let opts = Options::server()
      .with_timeouts(Timeouts::server().with_linger(Some(Duration::from_millis(150))));
    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());

    let sid = client
      .send_request("GET", "http", "sim.test", "/last", &[], Vec::new(), None)
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("last request must arrive");
    };
    let (_req, responder) = ex.into_parts();

    // Phase 1 of RFC 9113 §6.8 graceful shutdown: server sends GOAWAY(MAX_STREAM_ID) + PING.
    server.shutdown();
    assert!(server.poll_next_request(&mut cx).is_pending());
    // Client reads phase-1 GOAWAY + PING and puts PING ACK on the wire.
    step_h2_client(&mut client);
    // Client also queues trailing traffic behind PING ACK while the server closes.
    client.send_raw(&raw_frame(0x01, 0x05, 3, hpack_get_root()));

    // Answer the last request on-task: the next poll reads PING ACK (queuing final
    // GOAWAY(sid, NO_ERROR)) and writes BOTH "final-answer" AND final GOAWAY in ONE write.
    let writes_before = s_trace.writes().len();
    server
      .respond(
        responder,
        Response::new(StatusCode::OK).with_body("final-answer"),
      )
      .unwrap();

    let srv_task = tokio::spawn(async move {
      let res = server.next_request().await;
      assert!(
        matches!(res, Ok(None)),
        "shutdown must end Ok(None): {res:?}"
      );
    });

    let mut got_final_goaway = false;
    let mut got_stream_end = false;
    client
      .run_script(|_, ev| {
        if let PeerEvent::GoAway {
          last_stream_id,
          code,
        } = ev
          && last_stream_id == sid
          && code == H2Error::NoError
        {
          got_final_goaway = true;
        }
        if matches!(ev, PeerEvent::StreamEnded(id) if id == sid) {
          got_stream_end = true;
        }
        if got_final_goaway && got_stream_end {
          ScriptControl::FlushAndClose
        } else {
          ScriptControl::Continue
        }
      })
      .await;
    let report = client.into_report();
    srv_task.await.unwrap();

    let st = report.streams.get(&sid).expect("final stream");
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, b"final-answer");
    assert!(st.end_stream);
    assert!(
      report
        .goaways
        .iter()
        .any(|&(last, code)| last == sid && code == H2Error::NoError),
      "client must receive final GOAWAY(sid, NO_ERROR): {:?}",
      report.goaways
    );
    // Final answer + final GOAWAY left together in one write before shutdown.
    assert_eq!(
      s_trace.writes().len() - writes_before,
      1,
      "final answer and GOAWAY must leave in one write: {:?}",
      &s_trace.writes()[writes_before..]
    );
  }

  // (c) `idle` timeout ends cleanly with GOAWAY.
  {
    let (c_end, s_end) = link(13_003, Plan::new());
    let opts = Options::server().with_keep_alive(None).with_timeouts(
      Timeouts::server()
        .with_idle(Some(Duration::from_millis(200)))
        .with_linger(Some(Duration::from_millis(100))),
    );
    let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();

    let srv_task = tokio::spawn(async move {
      assert!(server.next_request().await.unwrap().is_none());
    });
    let mut client = H2Client::new(c_end);
    client
      .run_script(|_, ev| {
        if matches!(ev, PeerEvent::GoAway { .. }) {
          ScriptControl::FlushAndClose
        } else {
          ScriptControl::Continue
        }
      })
      .await;
    let report = client.into_report();
    assert!(
      report
        .goaways
        .iter()
        .any(|&(_, code)| code == H2Error::NoError),
      "idle timeout must send GOAWAY(NO_ERROR)"
    );
    srv_task.await.unwrap();
  }

  // (d) Client that never closes its write side -> server ends after `linger`!
  {
    let (c_end, s_end) = link(13_004, Plan::new());
    let opts = Options::server()
      .with_timeouts(Timeouts::server().with_linger(Some(Duration::from_millis(250))));
    let (
      obs,
      Observed {
        closed_write,
        dropped,
        ..
      },
    ) = ObservingEnd::new(s_end);
    let srv_stream = NetStream::<TokioTcp>::boxed(obs, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);

    {
      let mut cx = Context::from_waker(Waker::noop());
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
    }

    let t0 = TokioInstant::now();
    server.shutdown();

    let client_task = tokio::spawn(async move {
      // Read GOAWAY and EOF from server, but NEVER close our own write side!
      loop {
        let evs = client.next_events().await;
        if evs.is_empty() || evs.iter().any(|e| matches!(e, PeerEvent::Eof)) {
          break;
        }
      }
      // Keep `client` alive past server's linger timeout.
      tokio::time::sleep(Duration::from_secs(5)).await;
      client
    });

    assert!(server.next_request().await.unwrap().is_none());
    let elapsed = TokioInstant::now().duration_since(t0);
    assert!(
      elapsed >= Duration::from_millis(240) && elapsed < Duration::from_secs(2),
      "linger must bound wait for peer close, elapsed = {elapsed:?}"
    );
    assert!(
      closed_write.load(Ordering::SeqCst),
      "E2 poll_shutdown must run before linger"
    );
    assert!(
      dropped.load(Ordering::SeqCst),
      "E4 must drop stream once linger expires"
    );
    client_task.abort();
  }

  // (e) Client that reads nothing -> `write` timeout expires and server aborts/resets (E4).
  {
    let (c_end, s_end) = link(13_005, Plan::new().with_buffer(4096));
    let opts = Options::server().with_timeouts(
      Timeouts::server()
        .with_write(Some(Duration::from_millis(200)))
        .with_linger(Some(Duration::from_millis(50))),
    );
    let (
      obs,
      Observed {
        closed_write,
        dropped,
        ..
      },
    ) = ObservingEnd::new(s_end);
    let srv_stream = NetStream::<TokioTcp>::boxed(obs, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());

    // Stop client from reading anything, queue a large response + shutdown so link fills up.
    client.set_stop_reading(true);
    let _sid = client
      .send_request("GET", "http", "sim.test", "/clog", &[], Vec::new(), None)
      .unwrap();
    step_h2_client(&mut client);
    let ex = server.next_request().await.unwrap().expect("clog req");
    let (_req, responder) = ex.into_parts();
    server.shutdown();
    server
      .respond(
        responder,
        Response::new(StatusCode::OK).with_body(vec![b'x'; 32 * 1024]),
      )
      .unwrap();

    let err = server
      .next_request()
      .await
      .expect_err("non-reading client must trigger write timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert!(
      !closed_write.load(Ordering::SeqCst),
      "aborted connection skips graceful E2 shutdown"
    );
    assert!(dropped.load(Ordering::SeqCst), "stream must be dropped");
  }

  // (f) 1 GB behind the end -> ~256 KiB discarded and ZERO streams opened behind end!
  {
    let (c_end, s_end) = link(13_006, Plan::new().with_buffer(64 * 1024));
    let opts = Options::server()
      .with_timeouts(Timeouts::server().with_linger(Some(Duration::from_secs(10))));
    let (
      obs,
      Observed {
        read_bytes,
        closed_write,
        dropped,
      },
    ) = ObservingEnd::new(s_end);
    let srv_stream = NetStream::<TokioTcp>::boxed(obs, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(srv_stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);

    {
      let mut cx = Context::from_waker(Waker::noop());
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
    }

    server.shutdown();

    // Complete RFC 9113 §6.8 phase-1 graceful shutdown (GOAWAY(MAX_STREAM_ID) + PING -> PING ACK)
    // so the server emits GOAWAY(0, NO_ERROR), finishes E2 (`poll_shutdown`), and enters E3
    // (`poll_discard`) waiting behind the end before the client blasts 1 GB of request frames.
    {
      let mut cx = Context::from_waker(Waker::noop());
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
    }
    assert!(closed_write.load(Ordering::SeqCst));
    assert!(!dropped.load(Ordering::SeqCst));

    let read_before_end = read_bytes.load(Ordering::SeqCst);

    // Blast valid HTTP/2 request frames (towards 1 GB) from the client behind the end while
    // reading the server's GOAWAY; server must discard ~256 KiB and open none.
    let mut raw_end = client.into_end();
    let blast_task = tokio::spawn(async move {
      let mut next_sid: u32 = 1;
      let mut sent = 0usize;
      let mut batch = Vec::with_capacity(32 * 1024);
      while sent < 1024 * 1024 * 1024 {
        batch.clear();
        while batch.len() < 32 * 1024 {
          batch.extend_from_slice(&raw_frame(0x01, 0x05, next_sid, hpack_get_root()));
          next_sid = next_sid.wrapping_add(2);
        }
        let mut rbuf = [0u8; 4096];
        let mut off = 0usize;
        let ok = loop {
          if off >= batch.len() {
            break true;
          }
          let step = poll_fn(|cx| {
            let _ = Pin::new(&mut raw_end).poll_read(cx, &mut rbuf);
            match Pin::new(&mut raw_end).poll_write(cx, &batch[off..]) {
              Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => Poll::Ready(Err(())),
              Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
              Poll::Pending => Poll::Pending,
            }
          })
          .await;
          match step {
            Ok(n) => {
              off += n;
              sent += n;
            }
            Err(()) => break false,
          }
        };
        if !ok {
          break;
        }
      }
      sent
    });

    let res = server.next_request().await;
    assert!(
      matches!(res, Ok(None)),
      "server must open zero requests behind end and finish Ok(None): {res:?}"
    );
    assert!(closed_write.load(Ordering::SeqCst));
    assert!(dropped.load(Ordering::SeqCst));

    let discarded = read_bytes
      .load(Ordering::SeqCst)
      .saturating_sub(read_before_end);
    assert!(
      (256 * 1024..=320 * 1024).contains(&discarded),
      "expected ~256 KiB discarded behind end, got {discarded}"
    );
    assert_eq!(server.stats().open(), 0);
    assert_eq!(server.stats().opened(), 0);
    let _ = blast_task.await;
  }
}

// =========================================================================
// 14. shutdown_loses_nothing
// =========================================================================

#[tokio::test(start_paused = true)]
async fn shutdown_loses_nothing() {
  let plan = Plan::new()
    .with_cuts()
    .with_delays(Duration::from_millis(0)..Duration::from_millis(2));
  let (c_end, s_end) = link(14_001, plan);

  let srv_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let srv_opts = Options::server().with_max_concurrent_streams(64);
  let mut server = ServerConnection::<TokioNet>::new(srv_stream, &srv_opts).unwrap();

  let cli_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
  let drv_task = tokio::spawn(driver);

  let surfaced = Arc::new(AtomicUsize::new(0));
  let surfaced_srv = Arc::clone(&surfaced);

  let srv_task = tokio::spawn(async move {
    let mut handlers = Vec::new();
    let mut shutdown_called = false;
    while let Some(ex) = server.next_request().await.expect("server next_request") {
      let n = surfaced_srv.fetch_add(1, Ordering::SeqCst) + 1;
      if n == 20 && !shutdown_called {
        shutdown_called = true;
        server.shutdown();
      }
      handlers.push(tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let body = req.into_body().collect(64 * 1024).await.expect("req body");
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await;
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
    assert_eq!(server.stats().open(), 0);
    assert_eq!(server.stats().unread(), 0);
  });

  // Launch 100 requests concurrently under load; server calls `shutdown()` after 20 surface.
  let mut futs = Vec::with_capacity(100);
  for i in 0..100usize {
    let conn = conn.clone();
    futs.push(tokio::spawn(async move {
      let body = common::pattern(14_000 + i, 2048);
      let req = Request::post(&format!("http://sim.test/s/{i}"))
        .unwrap()
        .with_body(body.clone());
      match conn.send_request(req).await {
        Ok(resp) => {
          assert_eq!(resp.status(), StatusCode::OK);
          let got = resp.into_body().collect(64 * 1024).await.unwrap();
          assert_eq!(got, body, "every surfaced request must be answered whole");
          true
        }
        Err(se) => {
          let (err, back) = se.into_parts();
          assert_eq!(
            err.retry_class(),
            RetryClass::Unprocessed,
            "refused request behind GOAWAY must be Unprocessed, got {err:?}"
          );
          assert!(back.is_some(), "unprocessed request must be returned");
          false
        }
      }
    }));
  }

  let mut answered = 0usize;
  let mut unprocessed = 0usize;
  for h in futs {
    if h.await.unwrap() {
      answered += 1;
    } else {
      unprocessed += 1;
    }
  }
  drop(conn);
  let _ = drv_task.await.unwrap();
  srv_task.await.unwrap();

  assert_eq!(
    answered,
    surfaced.load(Ordering::SeqCst),
    "every request that surfaced on the server must have been answered whole"
  );
  assert!(answered >= 20);
  assert!(unprocessed > 0, "some requests must fall behind GOAWAY");
  assert_eq!(answered + unprocessed, 100);
}

// =========================================================================
// 15. it_reads_before_it_looks_at_the_clock
// =========================================================================

#[tokio::test(start_paused = true)]
async fn it_reads_before_it_looks_at_the_clock() {
  // (a) Request body arrives at t = 50 ms before 300 ms `body` timeout, but owner is not polled
  //     until t = 500 ms -> reading first wins over the expired clock!
  {
    let (c_end, s_end) = link(15_001, Plan::new());
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_body(Some(Duration::from_millis(300))));
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());

    let sid = client
      .send_request_head("POST", "http", "sim.test", "/clock-body", &[], false)
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("request must arrive");
    };
    let (req, responder) = ex.into_parts();
    let mut col = pin!(req.into_body().collect(4096));
    assert!(col.as_mut().poll(&mut cx).is_pending());
    assert!(server.poll_next_request(&mut cx).is_pending());

    // At t = 50 ms client delivers the body into the socket.
    tokio::time::advance(Duration::from_millis(50)).await;
    client.push_data(sid, b"arrived-in-time".to_vec(), true);
    step_h2_client(&mut client);

    // Do NOT poll server until t = 500 ms (past the 300 ms body timeout).
    tokio::time::advance(Duration::from_millis(450)).await;
    assert!(server.poll_next_request(&mut cx).is_pending());

    let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
      panic!("body sitting in socket must win over expired body clock");
    };
    assert_eq!(got, b"arrived-in-time");
    server
      .respond(responder, Response::new(StatusCode::OK).with_body(got))
      .unwrap();
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert_eq!(client.stream(sid).unwrap().status(), Some("200"));
  }

  // (b) Keepalive PING ACK arrives at t = 250 ms before 500 ms keepalive deadline, owner not
  //     polled until t = 650 ms -> connection stays alive!
  {
    let (c_end, s_end) = link(15_002, Plan::new());
    let opts = Options::server().with_keep_alive(Some(
      KeepAlive::new(Duration::from_millis(200))
        .with_timeout(Duration::from_millis(300))
        .with_while_idle(true),
    ));
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());

    // At t = 200 ms, server sends keepalive PING.
    tokio::time::advance(Duration::from_millis(200)).await;
    assert!(server.poll_next_request(&mut cx).is_pending());

    // At t = 250 ms, client receives PING and sends PING ACK automatically.
    tokio::time::advance(Duration::from_millis(50)).await;
    step_h2_client(&mut client);

    // Do NOT poll server until t = 650 ms (past 200 + 300 = 500 ms keepalive timeout).
    tokio::time::advance(Duration::from_millis(400)).await;
    assert!(
      server.poll_next_request(&mut cx).is_pending(),
      "PING ACK waiting in socket must keep connection alive"
    );

    // Verify a subsequent request still succeeds cleanly.
    let sid = client
      .send_request("GET", "http", "sim.test", "/alive", &[], Vec::new(), None)
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("connection must still serve requests");
    };
    let (_req, responder) = ex.into_parts();
    server
      .respond(responder, Response::new(StatusCode::OK).with_body("alive"))
      .unwrap();
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert_eq!(client.stream(sid).unwrap().data, b"alive");
  }
}

// =========================================================================
// 16. sealed_octets_are_sent_when_there_is_room
// =========================================================================

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[tokio::test(start_paused = true)]
async fn sealed_octets_are_sent_when_there_is_room() {
  let (tls_server, tls_client) = common::test_tls_pair();
  let (c_end, s_end) = link(16_001, Plan::new().with_buffer(8 * 1024));
  let trickle = TrickleWriteEnd::new(s_end, 16_001);

  let srv_raw = NetStream::<TokioTcp>::boxed(trickle, ConnectInfo::new(None));
  let cli_raw = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));

  let (srv_stream, cli_stream) = tokio::try_join!(
    tls_server.accept(srv_raw),
    tls_client.connect(cli_raw, "localhost", &[fulmar_proto::Version::H2]),
  )
  .expect("in-memory TLS handshake");

  let mut server = ServerConnection::<TokioNet>::new(srv_stream, &Options::server()).unwrap();
  assert!(server.info().tls().is_some());

  let payload = common::pattern(16_001, 512 * 1024);
  let expected = payload.clone();

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.expect("next_request") {
      let body = expected.clone();
      tokio::spawn(async move {
        let (_req, responder) = ex.into_parts();
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await;
      });
    }
    assert_eq!(server.stats().open(), 0);
    assert_eq!(server.stats().unread(), 0);
  });

  let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
  let drv_task = tokio::spawn(driver);

  let resp = conn
    .send_request(Request::get("https://localhost/sealed").unwrap())
    .await
    .expect("TLS response over trickle stream");
  assert_eq!(resp.status(), StatusCode::OK);
  let got = resp.into_body().collect(1024 * 1024).await.unwrap();
  assert_eq!(got, payload);

  conn.shutdown();
  drop(conn);
  drv_task.await.unwrap().expect("client driver ok");
  srv_task.await.unwrap();
}

// =========================================================================
// 17. an_answer_behind_a_failed_write
// =========================================================================

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_failed_write() {
  let (c_end, s_end) = link(17_001, Plan::new());
  let arm_fail = Arc::new(AtomicBool::new(false));
  let fail_end = FailWriteEnd::new(s_end, Arc::clone(&arm_fail));
  let stream = NetStream::<TokioTcp>::boxed(fail_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  // Client opens stream 1 (waiting for response) and stream 3 (already on the wire behind write failure).
  let sid1 = client
    .send_request_head("POST", "http", "sim.test", "/s1", &[], false)
    .unwrap();
  step_h2_client(&mut client);
  let Poll::Ready(Ok(Some(ex1))) = server.poll_next_request(&mut cx) else {
    panic!("s1 must arrive");
  };
  let (req1, resp1) = ex1.into_parts();
  let mut col1 = pin!(req1.into_body().collect(64 * 1024));
  assert!(col1.as_mut().poll(&mut cx).is_pending());
  assert!(server.poll_next_request(&mut cx).is_pending());

  // Arm write failure, queue a response on stream 1 so the server's next write fails,
  // AND put stream 1's request body + a second request on the wire BEFORE that poll!
  arm_fail.store(true, Ordering::SeqCst);
  server
    .respond(
      resp1,
      Response::new(StatusCode::OK).with_body("will-fail-write"),
    )
    .unwrap();
  client.push_data(sid1, b"readable-behind-failed-write".to_vec(), true);
  let _sid3 = client
    .send_request("GET", "http", "sim.test", "/s3", &[], Vec::new(), None)
    .unwrap();
  step_h2_client(&mut client);

  // Even though `poll_write` fails, the owner drains what was already sitting in the socket
  // so stream 1's body is delivered cleanly!
  let mut saw_s3 = false;
  let mut saw_err = false;
  for _ in 0..8 {
    match server.poll_next_request(&mut cx) {
      Poll::Ready(Ok(Some(ex))) => {
        if ex.request().head().path() == "/s3" {
          saw_s3 = true;
        }
      }
      Poll::Ready(Err(err)) => {
        assert_eq!(err.kind(), ErrorKind::Closed);
        saw_err = true;
        break;
      }
      Poll::Ready(Ok(None)) => break,
      Poll::Pending => tokio::task::yield_now().await,
    }
  }
  let Poll::Ready(Ok(got1)) = col1.as_mut().poll(&mut cx) else {
    panic!("body waiting behind failed write must still be read");
  };
  assert_eq!(got1, b"readable-behind-failed-write");
  assert!(
    saw_s3 || saw_err,
    "server must drain socket and report error"
  );
}

// =========================================================================
// 18. a_stream_that_keeps_what_it_is_given
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_stream_that_keeps_what_it_is_given() {
  let (c_end, s_end) = link(18_001, Plan::new());
  let buffered = BufferedFlushEnd::new(s_end, 2);
  let srv_stream = NetStream::<TokioTcp>::boxed(buffered, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(srv_stream, &Options::server()).unwrap();

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.expect("server next_request") {
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let data = req.into_body().collect(64 * 1024).await.unwrap();
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(data))
          .await;
      });
    }
    assert_eq!(server.stats().open(), 0);
    assert_eq!(server.stats().unread(), 0);
  });

  let cli_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(cli_stream, &Options::client()).unwrap();
  let drv_task = tokio::spawn(driver);

  let resp = tokio::time::timeout(
    Duration::from_secs(5),
    conn.send_request(
      Request::post("http://sim.test/buffered")
        .unwrap()
        .with_body("server-must-flush-after-two-pendings"),
    ),
  )
  .await
  .expect("must not stall waiting for flush")
  .expect("request ok");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    resp.into_body().collect(128).await.unwrap(),
    b"server-must-flush-after-two-pendings"
  );

  conn.shutdown();
  drop(conn);
  drv_task.await.unwrap().expect("client driver ok");
  srv_task.await.unwrap();
}

// =========================================================================
// 19. connections_do_not_end_together
// =========================================================================

#[tokio::test(start_paused = true)]
async fn connections_do_not_end_together() {
  let max_age = Duration::from_secs(10);
  let opts = Options::server()
    .with_keep_alive(None)
    .with_max_age(Some(max_age))
    .with_timeouts(
      Timeouts::server()
        .with_idle(None)
        .with_linger(Some(Duration::from_millis(50))),
    );

  let t0 = TokioInstant::now();
  let mut tasks = Vec::with_capacity(100);

  for i in 0..100u64 {
    let (c_end, s_end) = link(19_000 + i, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();

    tasks.push(tokio::spawn(async move {
      let mut client = H2Client::new(c_end);
      let cli_task = tokio::spawn(async move {
        let mut goaway_at = None;
        client
          .run_script(|_, ev| {
            if matches!(ev, PeerEvent::GoAway { .. }) {
              goaway_at.get_or_insert_with(TokioInstant::now);
              ScriptControl::FlushAndClose
            } else {
              ScriptControl::Continue
            }
          })
          .await;
        goaway_at.expect("max_age must send GOAWAY")
      });
      assert!(server.next_request().await.unwrap().is_none());
      cli_task.await.unwrap()
    }));
  }

  let mut buckets = [0usize; 10];
  let window_start = Duration::from_secs(9);
  for h in tasks {
    let when = h.await.unwrap();
    let elapsed = when.duration_since(t0);
    assert!(
      elapsed >= window_start && elapsed <= max_age + Duration::from_millis(50),
      "max_age GOAWAY outside [9s, 10s]: {elapsed:?}"
    );
    let offset_ms = elapsed.saturating_sub(window_start).as_millis() as usize;
    let bucket = (offset_ms / 100).min(9);
    buckets[bucket] += 1;
  }

  let peak = buckets.iter().copied().max().unwrap_or(0);
  assert!(
    peak <= 30,
    "too many connections ended in the same tenth of the last 10%: {buckets:?}"
  );
}

// =========================================================================
// 20. slow_and_hostile (real loopback sockets)
// =========================================================================

async fn run_hostile_case(
  name: &'static str,
  opts: Options,
  attack: impl FnOnce(std::net::SocketAddr) + Send + 'static,
) -> Result<(), Error> {
  use agnostic_net::TcpListener as _;
  use fulmar_net::{Acceptor, AcceptorOptions};

  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind hostile listener");
  let addr = listener.local_addr().unwrap();
  let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let attacker = std::thread::spawn(move || attack(addr));

  let (tcp, _) = listener.accept().await.expect("accept hostile");
  let stream = acceptor.accept(tcp).await.expect("acceptor");
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();

  let outcome = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      match server.next_request().await {
        Ok(Some(ex)) => {
          tokio::spawn(async move {
            let (_req, responder) = ex.into_parts();
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body(vec![b'x'; 4096]))
              .await;
          });
        }
        Ok(None) => return Ok(()),
        Err(err) => return Err(err),
      }
    }
  })
  .await
  .unwrap_or_else(|_| panic!("hostile case `{name}` did not end within 10s"));

  let _ = attacker.join();
  outcome
}

fn connect_raw_attacker(addr: std::net::SocketAddr) -> std::net::TcpStream {
  let tcp = std::net::TcpStream::connect(addr).expect("attacker connect");
  let _ = tcp.set_nodelay(true);
  let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
  let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
  tcp
}

fn write_preface_and_settings(tcp: &mut std::net::TcpStream, ack_server: bool) {
  use std::io::{Read, Write};
  let _ = tcp.write_all(h2_proto::CLIENT_CONNECTION_PREFACE);
  let _ = tcp.write_all(&raw_frame(0x04, 0x00, 0, &[]));
  if ack_server {
    let mut buf = [0u8; 512];
    let _ = tcp.read(&mut buf);
    let _ = tcp.write_all(&raw_frame(0x04, 0x01, 0, &[]));
  }
}

#[tokio::test]
async fn slow_and_hostile() {
  use std::io::{Read, Write};

  let fast_opts = || {
    Options::server()
      .with_handshake(Some(Duration::from_millis(250)))
      .with_keep_alive(None)
      .with_timeouts(
        Timeouts::server()
          .with_idle(Some(Duration::from_millis(250)))
          .with_write(Some(Duration::from_millis(250)))
          .with_request_head(Some(Duration::from_millis(250)))
          .with_drain(Some(Duration::from_millis(250)))
          .with_linger(Some(Duration::from_millis(100))),
      )
  };

  // 1. Non-reader GET flood: client opens the connection send window and keeps sending GETs
  // without ever reading -> write timeout or ENHANCE_YOUR_CALM.
  {
    let res = run_hostile_case("non_reader_get_flood", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      // Open the peer's connection send window so 4 KiB responses saturate the TCP buffers
      // instead of stopping at the 65,535-octet initial HTTP/2 window.
      if tcp
        .write_all(&raw_frame(0x08, 0x00, 0, &0x4000_0000u32.to_be_bytes()))
        .is_err()
      {
        return;
      }
      let start = std::time::Instant::now();
      let mut batch = Vec::with_capacity(32 * 1024);
      let mut sid: u32 = 1;
      while start.elapsed() < Duration::from_secs(5) && sid <= 0x7fff_fffd {
        batch.clear();
        while batch.len() < 16 * 1024 && sid <= 0x7fff_fffd {
          batch.extend_from_slice(&raw_frame(0x01, 0x05, sid, hpack_get_root()));
          sid = sid.saturating_add(2);
        }
        match tcp.write_all(&batch) {
          Ok(()) => {}
          Err(err)
            if matches!(
              err.kind(),
              std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
          {
            // Keep the socket open without reading while buffers are saturated so
            // the server's write timeout fires instead of observing a clean FIN.
            std::thread::sleep(Duration::from_millis(50));
          }
          Err(_) => return,
        }
      }
      std::thread::sleep(Duration::from_secs(1));
    })
    .await;
    assert!(
      res.is_err(),
      "non-reader GET flood must end with error, got {res:?}"
    );
  }

  // 2. Non-reader PING flood -> outbound control queue cap or write timeout.
  {
    let res = run_hostile_case("non_reader_ping_flood", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let ping = raw_frame(0x06, 0x00, 0, &[0x42; 8]);
      let mut batch = Vec::with_capacity(ping.len() * 512);
      for _ in 0..512 {
        batch.extend_from_slice(&ping);
      }
      for _ in 0..20 {
        if tcp.write_all(&batch).is_err() {
          break;
        }
      }
      std::thread::sleep(Duration::from_secs(1));
    })
    .await;
    assert!(
      res.is_err(),
      "non-reader PING flood must end with error, got {res:?}"
    );
  }

  // 3a. Provoked rapid-reset flood (CVE-2025-8671: HEADERS + WINDOW_UPDATE(sid, 0)) -> Protocol.
  {
    let res = run_hostile_case("provoked_rapid_reset", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let mut batch = Vec::with_capacity(64 * 40);
      for chunk in (0..2_000u32).step_by(64) {
        batch.clear();
        for i in chunk..(chunk + 64).min(2_000) {
          let sid = 1 + i * 2;
          // HEADERS without END_STREAM (0x04), followed by zero-increment WINDOW_UPDATE.
          batch.extend_from_slice(&raw_frame(0x01, 0x04, sid, hpack_get_root()));
          batch.extend_from_slice(&raw_frame(0x08, 0x00, sid, &0u32.to_be_bytes()));
        }
        if tcp.write_all(&batch).is_err() {
          break;
        }
      }
      let mut buf = [0u8; 4096];
      while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    assert!(
      matches!(&res, Err(e) if e.kind() == ErrorKind::Protocol),
      "provoked rapid reset must fail with Protocol, got {res:?}"
    );
  }

  // 3b. Rapid reset (CVE-2023-44487: HEADERS + RST_STREAM) with held handlers + non-reader GET flood:
  // handler count stays capped at max_concurrent_streams and the connection ends with error.
  {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{Acceptor, AcceptorOptions};

    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind rapid reset listener");
    let addr = listener.local_addr().unwrap();
    let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let max_conc = fast_opts().max_concurrent_streams() as usize;

    let attacker = std::thread::spawn(move || {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let mut batch = Vec::new();
      for i in 0..256u32 {
        let sid = 1 + i * 2;
        batch.extend_from_slice(&raw_frame(0x01, 0x05, sid, hpack_get_root()));
        batch.extend_from_slice(&raw_frame(0x03, 0x00, sid, &8u32.to_be_bytes()));
      }
      if tcp.write_all(&batch).is_err() {
        return;
      }
      let start = std::time::Instant::now();
      let mut sid: u32 = 1 + 256 * 2;
      while start.elapsed() < Duration::from_secs(5) && sid <= 0x7fff_fffd {
        batch.clear();
        while batch.len() < 32 * 1024 && sid <= 0x7fff_fffd {
          batch.extend_from_slice(&raw_frame(0x01, 0x05, sid, hpack_get_root()));
          sid = sid.saturating_add(2);
        }
        match tcp.write_all(&batch) {
          Ok(()) => {}
          Err(err)
            if matches!(
              err.kind(),
              std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
          {
            // Keep the socket open without reading while buffers are saturated so
            // the server's write timeout fires instead of observing a clean FIN.
            std::thread::sleep(Duration::from_millis(50));
          }
          Err(_) => return,
        }
      }
      std::thread::sleep(Duration::from_secs(1));
    });

    let (tcp, _) = listener.accept().await.expect("accept rapid reset");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let mut server = ServerConnection::<TokioNet>::new(stream, &fast_opts()).unwrap();
    let mut held = Vec::new();
    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        match server.next_request().await {
          Ok(Some(ex)) => held.push(ex),
          Ok(None) => return Ok(()),
          Err(err) => return Err(err),
        }
      }
    })
    .await
    .expect("rapid reset with held handlers must end within 10s");
    let _ = attacker.join();
    assert!(
      held.len() <= max_conc,
      "rapid reset must cap held handlers at {max_conc}, got {}",
      held.len()
    );
    assert!(
      matches!(&outcome, Err(e) if matches!(e.kind(), ErrorKind::Protocol | ErrorKind::Timeout(_))),
      "rapid reset + GET flood must end with Protocol/Timeout, got {outcome:?}"
    );
  }

  // 4a. Padding-only DATA flood beyond stream window (one POST, then nothing but padding):
  // stream is reset for breaking its window (`FLOW_CONTROL_ERROR` -> `ErrorKind::Protocol`)
  // while the connection stays bounded and ends cleanly.
  {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{Acceptor, AcceptorOptions};

    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind padding window listener");
    let addr = listener.local_addr().unwrap();
    let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let (got_req_tx, got_req_rx) = std::sync::mpsc::channel::<()>();

    let attacker = std::thread::spawn(move || {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let _ = tcp.write_all(&raw_frame(0x01, 0x04, 1, hpack_post_root()));
      let _ = got_req_rx.recv_timeout(Duration::from_secs(5));
      // Fill the 16 KiB stream receive window, then flood padding-only DATA without reading.
      let fill = vec![b'p'; 16 * 1024];
      let _ = tcp.write_all(&raw_frame(0x00, 0x00, 1, &fill));
      let mut pad_payload = vec![0u8; 201];
      pad_payload[0] = 200;
      let frame = raw_frame(0x00, 0x08, 1, &pad_payload);
      let mut batch = Vec::with_capacity(frame.len() * 64);
      for _ in 0..64 {
        batch.extend_from_slice(&frame);
      }
      let _ = tcp.write_all(&batch);
      let mut drain = [0u8; 4096];
      while let Ok(n) = tcp.read(&mut drain) {
        if n == 0 {
          break;
        }
      }
    });

    let (tcp, _) = listener.accept().await.expect("accept padding window");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let opts = fast_opts()
      .with_stream_window(16 * 1024)
      .with_max_stream_window(16 * 1024)
      .with_connection_window(65_536)
      .with_timeouts(
        Timeouts::server()
          .with_idle(Some(Duration::from_millis(250)))
          .with_write(Some(Duration::from_millis(250)))
          .with_request_head(Some(Duration::from_millis(250)))
          .with_drain(Some(Duration::from_millis(250)))
          .with_linger(Some(Duration::from_millis(100))),
      );
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let (stream_err_tx, stream_err_rx) = tokio::sync::oneshot::channel::<ErrorKind>();
    let mut err_tx = Some(stream_err_tx);
    let mut req_tx = Some(got_req_tx);

    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        match server.next_request().await {
          Ok(Some(ex)) => {
            if let Some(tx) = req_tx.take() {
              let _ = tx.send(());
            }
            let out_tx = err_tx.take();
            tokio::spawn(async move {
              let (req, mut responder) = ex.into_parts();
              responder.peer_closed().await;
              let mut body = req.into_body();
              let kind = match body.data().await {
                Some(Err(err)) => err.kind(),
                other => {
                  panic!("expected stream Protocol error on padding overflow, got {other:?}")
                }
              };
              if let Some(tx) = out_tx {
                let _ = tx.send(kind);
              }
            });
          }
          Ok(None) => return Ok(()),
          Err(err) => return Err(err),
        }
      }
    })
    .await
    .expect("padding window overflow case did not end within 10s");
    let _ = attacker.join();
    let kind = stream_err_rx.await.expect("padding stream error");
    assert_eq!(
      kind,
      ErrorKind::Protocol,
      "padding overflow must reset stream with Protocol"
    );
    assert_eq!(server.stats().failed(), 1);
    assert_eq!(server.stats().open(), 0);
    let _ = outcome;
  }

  // 4b. Continuous padding-only DATA flood on an active reader -> Wait::Body timeout (`408`).
  {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{Acceptor, AcceptorOptions};

    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind padding timeout listener");
    let addr = listener.local_addr().unwrap();
    let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();

    let attacker = std::thread::spawn(move || {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let _ = tcp.write_all(&raw_frame(0x01, 0x04, 1, hpack_post_root()));
      let mut pad_payload = vec![0u8; 201];
      pad_payload[0] = 200;
      let frame = raw_frame(0x00, 0x08, 1, &pad_payload);
      let _ = tcp.set_nonblocking(true);
      let start = std::time::Instant::now();
      let mut drain = [0u8; 4096];
      while start.elapsed() < Duration::from_secs(2) {
        match tcp.write_all(&frame) {
          Ok(()) => {}
          Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
          Err(_) => break,
        }
        match tcp.read(&mut drain) {
          Ok(0) => break,
          Ok(_) => {}
          Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
          Err(_) => break,
        }
        std::thread::sleep(Duration::from_millis(10));
      }
    });

    let (tcp, _) = listener.accept().await.expect("accept padding timeout");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let opts = fast_opts().with_timeouts(
      Timeouts::server()
        .with_body(Some(Duration::from_millis(250)))
        .with_idle(Some(Duration::from_millis(250)))
        .with_write(Some(Duration::from_millis(250)))
        .with_request_head(Some(Duration::from_millis(250)))
        .with_drain(Some(Duration::from_millis(250)))
        .with_linger(Some(Duration::from_millis(100))),
    );
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let (body_err_tx, body_err_rx) = tokio::sync::oneshot::channel::<ErrorKind>();
    let mut err_tx = Some(body_err_tx);

    let _outcome = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        match server.next_request().await {
          Ok(Some(ex)) => {
            let out_tx = err_tx.take();
            tokio::spawn(async move {
              let (req, _responder) = ex.into_parts();
              let mut body = req.into_body();
              let kind = match body.data().await {
                Some(Err(err)) => err.kind(),
                other => panic!("expected body timeout on padding flood, got {other:?}"),
              };
              if let Some(tx) = out_tx {
                let _ = tx.send(kind);
              }
            });
          }
          Ok(None) => return Ok(()),
          Err(err) => return Err(err),
        }
      }
    })
    .await
    .expect("padding body timeout case did not end within 10s");
    let _ = attacker.join();
    let kind = body_err_rx.await.expect("padding body timeout");
    assert_eq!(
      kind,
      ErrorKind::Timeout(Phase::Body),
      "continuous padding-only DATA flood must hit Wait::Body timeout"
    );
    assert_eq!(server.stats().open(), 0);
  }

  // 5. PRIORITY_UPDATE flood without end (distinct idle stream IDs exceeding max_concurrent_streams)
  // -> Protocol (PROTOCOL_ERROR).
  {
    let res = run_hostile_case("priority_update_flood", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let mut batch = Vec::with_capacity(512 * 20);
      for i in 0..512u32 {
        let sid = 1 + i * 2;
        let mut payload = Vec::from(sid.to_be_bytes());
        payload.extend_from_slice(b"u=1, i");
        batch.extend_from_slice(&raw_frame(0x10, 0x00, 0, &payload));
      }
      let _ = tcp.write_all(&batch);
      let mut drain = [0u8; 4096];
      while let Ok(n) = tcp.read(&mut drain) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    assert!(
      matches!(&res, Err(e) if e.kind() == ErrorKind::Protocol),
      "PRIORITY_UPDATE flood must fail with Protocol, got {res:?}"
    );
  }

  // 6. SETTINGS flood without end -> Protocol (ENHANCE_YOUR_CALM).
  {
    let res = run_hostile_case("settings_flood", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      let frame = raw_frame(0x04, 0x00, 0, &[]);
      // 2,048 frames (18 KiB) fit in a single loopback read, overflowing max_pending_control_frames (1,024).
      let mut batch = Vec::with_capacity(frame.len() * 2048);
      for _ in 0..2048 {
        batch.extend_from_slice(&frame);
      }
      for _ in 0..64 {
        if tcp.write_all(&batch).is_err() {
          break;
        }
      }
      let mut drain = [0u8; 4096];
      while let Ok(n) = tcp.read(&mut drain) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    assert!(
      matches!(&res, Err(e) if e.kind() == ErrorKind::Protocol),
      "SETTINGS flood must fail with Protocol, got {res:?}"
    );
  }

  // 7. No ACK for SETTINGS -> handshake timeout (SETTINGS_TIMEOUT).
  {
    let handshake_opts = fast_opts().with_timeouts(
      Timeouts::server()
        .with_idle(Some(Duration::from_secs(5)))
        .with_write(Some(Duration::from_millis(250)))
        .with_request_head(Some(Duration::from_millis(250)))
        .with_drain(Some(Duration::from_millis(250)))
        .with_linger(Some(Duration::from_millis(100))),
    );
    let res = run_hostile_case("no_settings_ack", handshake_opts, |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, false);
      let mut buf = [0u8; 512];
      // Keep reading until server closes after handshake timeout.
      while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    assert!(
      matches!(&res, Err(e) if e.kind() == ErrorKind::Timeout(Phase::Handshake)),
      "unacked SETTINGS must fail with Timeout(Handshake), got {res:?}"
    );
  }

  // 8. CONTINUATION without end -> Protocol (ENHANCE_YOUR_CALM / header list limit).
  {
    let res = run_hostile_case("infinite_continuation", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      // HEADERS without END_HEADERS (flags = 0x01: END_STREAM only).
      let _ = tcp.write_all(&raw_frame(0x01, 0x01, 1, hpack_get_root()));
      // Literal header without indexing: `x-a: b`.
      let cont_field = b"\x00\x03x-a\x01b";
      let mut block = Vec::with_capacity(cont_field.len() * 64);
      for _ in 0..64 {
        block.extend_from_slice(cont_field);
      }
      let cont = raw_frame(0x09, 0x00, 1, &block);
      for _ in 0..200 {
        if tcp.write_all(&cont).is_err() {
          break;
        }
      }
      let mut drain = [0u8; 4096];
      while let Ok(n) = tcp.read(&mut drain) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    assert!(
      matches!(&res, Err(e) if matches!(e.kind(), ErrorKind::Protocol | ErrorKind::Timeout(_))),
      "infinite CONTINUATION must end connection with Protocol/Timeout, got {res:?}"
    );
  }

  // 9. Half a frame and silence -> ends cleanly on idle timeout.
  {
    let res = run_hostile_case("half_frame_and_silence", fast_opts(), |addr| {
      let mut tcp = connect_raw_attacker(addr);
      write_preface_and_settings(&mut tcp, true);
      // Write only 4 bytes of a 9-byte frame header and go silent.
      let _ = tcp.write_all(&[0x00, 0x00, 0x10, 0x01]);
      let mut buf = [0u8; 512];
      while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
          break;
        }
      }
    })
    .await;
    // Idle close is Ok(()) (or Timeout/Protocol if half-frame is treated as incomplete head).
    assert!(
      res.is_ok()
        || matches!(&res, Err(e) if matches!(e.kind(), ErrorKind::Timeout(_) | ErrorKind::Protocol)),
      "half frame and silence must end promptly, got {res:?}"
    );
  }
}

// =========================================================================
// 21. four_workers (10,000 exchanges over 100 concurrent streams, 4 worker threads)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_workers() {
  use agnostic_net::TcpListener as _;
  use fulmar_net::{Acceptor, AcceptorOptions};

  const TOTAL: usize = 10_000;
  const CONCURRENCY: usize = 100;

  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind four_workers");
  let addr = listener.local_addr().unwrap();
  let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let srv_task = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.expect("accept");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let opts = Options::server().with_max_concurrent_streams(CONCURRENCY as u32);
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    while let Some(ex) = server.next_request().await.expect("server next_request") {
      tokio::spawn(async move {
        let seed: usize = ex
          .request()
          .head()
          .path()
          .strip_prefix("/w/")
          .and_then(|s| s.parse().ok())
          .unwrap_or(0);
        // Deterministic pseudo-random yield count so wakeup races surface immediately.
        let yields = (seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) >> 16) % 5;
        for _ in 0..yields {
          tokio::task::yield_now().await;
        }
        let (req, responder) = ex.into_parts();
        let data = req.into_body().collect(64 * 1024).await.expect("req body");
        if seed.is_multiple_of(3) {
          let head = Response::new(StatusCode::OK).map_body(|_| ());
          if let Ok(mut w) = responder
            .start(head, BodyLength::Exact(data.len() as u64))
            .await
          {
            if !data.is_empty() {
              let _ = w.send(Bytes::from(data)).await;
            }
            let _ = w.finish(None).await;
          }
        } else {
          let _ = responder
            .respond(Response::new(StatusCode::OK).with_body(data))
            .await;
        }
      });
    }
    assert_eq!(server.stats().open(), 0);
    assert_eq!(server.stats().unread(), 0);
  });

  let stream = common::connect_plain::<TokioNet>(addr).await;
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let drv_task = tokio::spawn(driver);

  let run = async {
    let per_worker = TOTAL / CONCURRENCY;
    let mut workers = Vec::with_capacity(CONCURRENCY);
    for w in 0..CONCURRENCY {
      let conn = conn.clone();
      workers.push(tokio::spawn(async move {
        for j in 0..per_worker {
          let id = w * per_worker + j;
          let payload = format!("msg-{id:05}").into_bytes();
          let resp = conn
            .send_request(
              Request::post(&format!("http://{addr}/w/{id}"))
                .unwrap()
                .with_body(payload.clone()),
            )
            .await
            .expect("four_workers request");
          assert_eq!(resp.status(), StatusCode::OK);
          let got = resp.into_body().collect(64 * 1024).await.unwrap();
          assert_eq!(got, payload);
        }
      }));
    }
    for h in workers {
      h.await.unwrap();
    }
  };

  tokio::time::timeout(Duration::from_secs(60), run)
    .await
    .expect("10,000 exchanges over 4 workers must finish within 60s");

  conn.shutdown();
  drop(conn);
  drv_task.await.unwrap().expect("client driver ok");
  srv_task.await.unwrap();
}

// =========================================================================
// 22. against_hypers_client (loopback plain + TLS)
// =========================================================================

#[tokio::test]
async fn against_hypers_client_plain() {
  common::run_server_against_hyper_client::<TokioNet, _>(TokioSpawner, false).await;
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[tokio::test]
async fn against_hypers_client_tls() {
  common::run_server_against_hyper_client::<TokioNet, _>(TokioSpawner, true).await;
}

/// The status and the fields of answer `number`. Each of them changes, or is missing, in a
/// rhythm of its own.
fn changing_head(number: usize) -> (StatusCode, Vec<(&'static str, String)>) {
  let status = match number % 9 {
    3 => StatusCode::NOT_FOUND,
    7 => StatusCode::CREATED,
    _ => StatusCode::OK,
  };
  let mut fields = vec![(
    "date",
    format!("Sat, 02 Jan 2027 10:{:02}:00 GMT", number / 10),
  )];
  if number % 5 != 0 {
    fields.push(("content-type", "text/plain".to_owned()));
  }
  if number % 4 == 0 {
    fields.push(("x-request-id", number.to_string()));
  }
  fields.push(("server", "a".to_owned()));
  if number % 7 == 0 {
    let more = ["x-a", "x-b", "x-c", "x-d", "x-e", "x-f", "x-g", "x-h"];
    fields.extend(more.map(|name| (name, "same".to_owned())));
  }
  (status, fields)
}

#[tokio::test]
async fn hypers_client_reads_a_run_of_changing_heads() {
  use agnostic_net::TcpListener as _;
  use fulmar_net::{Acceptor, AcceptorOptions};
  use http_body_util::{BodyExt as _, Empty};
  use hyper_util::rt::{TokioExecutor, TokioIo};

  const HEADS: usize = 300;

  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind");
  let addr = listener.local_addr().unwrap();
  let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.expect("accept");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
    while let Some(exchange) = server.next_request().await.expect("next_request") {
      tokio::spawn(async move {
        let number: Result<usize, _> = exchange.request().head().path()[1..].parse();
        let (status, fields) = changing_head(number.expect("a number"));
        let mut response = Response::new(status).with_body(Bytes::from(b"body".to_vec()));
        for (name, value) in fields {
          response = response.with_field(name, value).expect("a field");
        }
        let (_request, responder) = exchange.into_parts();
        responder.respond(response).await.expect("respond");
      });
    }
  });

  let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
  let (sender, connection) =
    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
      .await
      .expect("handshake");
  let client = tokio::spawn(connection);
  let ask = |number: usize| {
    let mut sender = sender.clone();
    async move {
      let request = hyper::Request::builder()
        .uri(format!("http://{addr}/{number}"))
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
      sender.ready().await.expect("ready");
      let response = sender.send_request(request).await.expect("an answer");
      let (status, fields) = changing_head(number);
      assert_eq!(response.status().as_u16(), status.code(), "{number}");
      for (name, value) in fields {
        assert_eq!(
          response.headers()[name],
          value.as_str(),
          "{name} of {number}"
        );
      }
      let body = response.into_body().collect().await.expect("a body");
      assert_eq!(body.to_bytes(), "body");
    }
  };
  for number in 0..HEADS {
    ask(number).await;
  }
  futures_util::future::join_all((0..HEADS).map(ask)).await;

  drop(sender);
  client.await.unwrap().expect("the connection ends well");
  server.await.unwrap();
}

// =========================================================================
// Extra targeted check: Responder::inform + Responder::reset + invalid inform
// =========================================================================

#[tokio::test(start_paused = true)]
async fn responder_inform_and_reset() {
  let (c_end, s_end) = link(23_001, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  // 103 Early Hints works; 100, 101, and 200 are rejected with InvalidMessage.
  let sid1 = client
    .send_request("GET", "http", "sim.test", "/hints", &[], Vec::new(), None)
    .unwrap();
  step_h2_client(&mut client);
  let Poll::Ready(Ok(Some(ex1))) = server.poll_next_request(&mut cx) else {
    panic!("hints req");
  };
  let (_req1, mut resp1) = ex1.into_parts();
  let mut hint_fields = Fields::new();
  hint_fields
    .append("link", "</style.css>; rel=preload; as=style")
    .unwrap();
  assert_eq!(
    resp1
      .inform(StatusCode::CONTINUE, &Fields::new())
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidMessage
  );
  assert_eq!(
    resp1
      .inform(StatusCode::SWITCHING_PROTOCOLS, &Fields::new())
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidMessage
  );
  assert_eq!(
    resp1
      .inform(StatusCode::OK, &Fields::new())
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidMessage
  );
  resp1
    .inform(StatusCode::EARLY_HINTS, &hint_fields)
    .await
    .unwrap();
  server
    .respond(resp1, Response::new(StatusCode::OK).with_body("hinted"))
    .unwrap();
  for _ in 0..4 {
    let _ = server.poll_next_request(&mut cx);
    step_h2_client(&mut client);
  }
  let st1 = client.stream(sid1).unwrap();
  assert_eq!(st1.interims.len(), 1);
  assert_eq!(st1.interims[0][0].value, b"103");
  assert_eq!(st1.status(), Some("200"));
  assert_eq!(st1.data, b"hinted");

  // `Responder::reset(Reason::RefusedStream)` resets stream cleanly.
  let sid2 = client
    .send_request("GET", "http", "sim.test", "/reset", &[], Vec::new(), None)
    .unwrap();
  step_h2_client(&mut client);
  let Poll::Ready(Ok(Some(ex2))) = server.poll_next_request(&mut cx) else {
    panic!("reset req");
  };
  let (_req2, resp2) = ex2.into_parts();
  resp2.reset(Reason::RefusedStream);
  for _ in 0..4 {
    let _ = server.poll_next_request(&mut cx);
    step_h2_client(&mut client);
  }
  let st2 = client.stream(sid2).unwrap();
  assert_eq!(st2.reset_code, Some(H2Error::RefusedStream));

  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

// =========================================================================
// Backpressured response sender drop (`BodySource` & `Body::channel`)
// =========================================================================

#[tokio::test(start_paused = true)]
async fn dropped_response_sender_under_backpressure_resets_without_write_timeout() {
  struct BurstSource {
    remaining: usize,
    chunk_size: usize,
    abandoned: Arc<AtomicBool>,
  }

  impl BodySource for BurstSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.remaining == 0 {
        return Poll::Ready(None);
      }
      let take = self.remaining.min(self.chunk_size);
      self.remaining -= take;
      Poll::Ready(Some(Ok(Bytes::from(vec![b'z'; take]))))
    }

    fn abandon(self: Box<Self>) {
      self.abandoned.store(true, Ordering::SeqCst);
    }
  }

  // Case (a): `Responder::respond` with a 1 MiB `BodySource` to a peer whose stream window stays
  // shut and with `Wait::Write` off; dropping the `respond` future must wake the owner, reset with
  // `INTERNAL_ERROR`, and bring `stats().open()` to 0 while the peer does nothing.
  {
    let (c_end, s_end) = link(24_001, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let opts = Options::server().with_timeouts(Timeouts::server().with_write(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    client.set_auto_release(false);

    let (owner_waker, owner_woken) = FlagWaker::new();
    let mut owner_cx = Context::from_waker(&owner_waker);

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut owner_cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut owner_cx).is_pending());

    let sid = client
      .send_request(
        "GET",
        "http",
        "sim.test",
        "/bp-source",
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut owner_cx) else {
      panic!("expected /bp-source request");
    };
    let (_req, responder) = ex.into_parts();

    let abandoned = Arc::new(AtomicBool::new(false));
    let src = BurstSource {
      remaining: 1024 * 1024,
      chunk_size: 16 * 1024,
      abandoned: Arc::clone(&abandoned),
    };
    let resp = Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src)));

    {
      let mut resp_fut = pin!(responder.respond(resp));
      let mut noop_cx = Context::from_waker(Waker::noop());
      // Pump until client's 64 KiB stream window is shut, engine has >= 32 KiB queued
      // (`wants == false`), and the channel is full so `respond` parks.
      for _ in 0..8 {
        let _ = resp_fut.as_mut().poll(&mut noop_cx);
        assert!(server.poll_next_request(&mut owner_cx).is_pending());
        step_h2_client(&mut client);
      }
      assert!(
        resp_fut.as_mut().poll(&mut noop_cx).is_pending(),
        "respond future must stay parked while peer stream window is shut"
      );
      assert!(server.poll_next_request(&mut owner_cx).is_pending());
      assert_eq!(server.stats().open(), 1);
      let _ = owner_woken.take();
      // Drop the parked `respond` future while client does nothing.
    }

    assert!(abandoned.load(Ordering::SeqCst), "source must be abandoned");
    assert!(
      owner_woken.take(),
      "dropping parked respond future under backpressure must wake owner"
    );
    assert!(server.poll_next_request(&mut owner_cx).is_pending());
    assert_eq!(
      server.stats().open(),
      0,
      "stats().open() must fall to 0 immediately without client action"
    );

    step_h2_client(&mut client);
    assert_eq!(
      client.stream(sid).and_then(|st| st.reset_code),
      Some(H2Error::InternalError)
    );
  }

  // Case (b): `Body::channel` where the handler drops `BodySender` without `finish` while the
  // peer's stream window stays shut and `Wait::Write` is off.
  {
    let (c_end, s_end) = link(24_002, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let opts = Options::server().with_timeouts(Timeouts::server().with_write(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    client.set_auto_release(false);

    let (owner_waker, owner_woken) = FlagWaker::new();
    let mut owner_cx = Context::from_waker(&owner_waker);

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut owner_cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut owner_cx).is_pending());

    let sid = client
      .send_request("GET", "http", "sim.test", "/bp-chan", &[], Vec::new(), None)
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut owner_cx) else {
      panic!("expected /bp-chan request");
    };
    let (_req, responder) = ex.into_parts();
    let (mut tx, body) = Body::channel(32 * 1024);
    responder
      .respond(Response::new(StatusCode::OK).with_body(body))
      .await
      .unwrap();

    // Fill the peer's 64 KiB stream window and leave >= 32 KiB queued in the engine (`wants == false`)
    // plus one chunk still sitting inside the channel.
    tx.send(Bytes::from(vec![b'c'; 128 * 1024])).await.unwrap();
    for _ in 0..4 {
      assert!(server.poll_next_request(&mut owner_cx).is_pending());
      step_h2_client(&mut client);
    }
    tx.send(Bytes::from(vec![b'd'; 32 * 1024])).await.unwrap();
    assert!(server.poll_next_request(&mut owner_cx).is_pending());
    assert_eq!(server.stats().open(), 1);

    let _ = owner_woken.take();
    drop(tx);
    assert!(
      owner_woken.take(),
      "dropping BodySender under backpressure must wake owner"
    );
    assert!(server.poll_next_request(&mut owner_cx).is_pending());
    assert_eq!(
      server.stats().open(),
      0,
      "stats().open() must fall to 0 immediately without client action"
    );

    step_h2_client(&mut client);
    assert_eq!(
      client.stream(sid).and_then(|st| st.reset_code),
      Some(H2Error::InternalError)
    );
  }
}

// =========================================================================
// Dropped unread completed request bodies return connection credit at once
// =========================================================================

#[tokio::test(start_paused = true)]
async fn dropped_unread_completed_bodies_return_connection_window_credit() {
  let (c_end, s_end) = link(24_003, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  // Default connection receive window is 2 MiB; 32 * 64 KiB == 2 MiB fills it completely.
  let opts = Options::server()
    .with_stream_window(64 * 1024)
    .with_max_stream_window(64 * 1024)
    .with_connection_window(2 * 1024 * 1024);
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let pull_req = |srv: &mut ServerConnection<TokioNet>, cli: &mut H2Client| {
    let mut lcx = Context::from_waker(Waker::noop());
    step_h2_client(cli);
    loop {
      match srv.poll_next_request(&mut lcx) {
        Poll::Ready(Ok(Some(ex))) => return ex,
        Poll::Pending => step_h2_client(cli),
        other => panic!("expected request, got {other:?}"),
      }
    }
  };

  // 32 handlers each receive a complete 64 KiB request body (total = 2 MiB = whole conn window),
  // drop the request body unread while keeping their responder alive.
  let mut held_responders = Vec::with_capacity(32);
  let body_64k = vec![b'u'; 64 * 1024];
  for i in 0..32usize {
    let _sid = client
      .send_request(
        "POST",
        "http",
        "sim.test",
        &format!("/drop-unread/{i}"),
        &[],
        body_64k.clone(),
        None,
      )
      .unwrap();
    let ex = pull_req(&mut server, &mut client);
    // Let the entire 64 KiB body + END_STREAM reach the server before dropping the body unread.
    for _ in 0..8 {
      step_h2_client(&mut client);
      assert!(server.poll_next_request(&mut cx).is_pending());
    }
    let (req, responder) = ex.into_parts();
    drop(req);
    held_responders.push(responder);
    // Drive the server so `Released(Cut)` runs and emits the connection WINDOW_UPDATE.
    for _ in 0..4 {
      assert!(server.poll_next_request(&mut cx).is_pending());
      step_h2_client(&mut client);
    }
  }

  assert_eq!(
    server.stats().unread(),
    0,
    "dropping completed unread bodies must release unread credit immediately"
  );

  // While all 32 responders remain unanswered, a fresh 1 MiB upload must arrive whole.
  let upload = common::pattern(24_003, 1024 * 1024);
  let big_sid = client
    .send_request(
      "POST",
      "http",
      "sim.test",
      "/big-upload",
      &[],
      upload.clone(),
      None,
    )
    .unwrap();
  let mut big_ex = pull_req(&mut server, &mut client);
  big_ex.set_max_body(None);
  let (big_req, big_resp) = big_ex.into_parts();
  let mut big_body = big_req.into_body();
  let mut got = Vec::with_capacity(upload.len());
  let mut read_done = false;
  for _ in 0..2048 {
    loop {
      let mut data_fut = pin!(big_body.data());
      match data_fut.as_mut().poll(&mut cx) {
        Poll::Ready(Some(Ok(chunk))) => {
          got.extend_from_slice(&chunk);
        }
        Poll::Ready(Some(Err(err))) => panic!("unexpected upload error: {err:?}"),
        Poll::Ready(None) => {
          read_done = true;
          break;
        }
        Poll::Pending => break,
      }
    }
    if read_done {
      break;
    }
    let _ = server.poll_next_request(&mut cx);
    step_h2_client(&mut client);
  }
  assert!(read_done, "1 MiB upload must finish without stalling");
  assert_eq!(got, upload);

  big_resp
    .respond(Response::new(StatusCode::OK).with_body("uploaded"))
    .await
    .unwrap();
  for responder in held_responders {
    responder
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
  }
  for _ in 0..16 {
    let _ = server.poll_next_request(&mut cx);
    step_h2_client(&mut client);
  }
  assert_eq!(client.stream(big_sid).unwrap().data, b"uploaded");
  assert_eq!(server.stats().open(), 0);
  assert_eq!(server.stats().unread(), 0);
}

/// Receiving a peer `GOAWAY` with an unknown error code on an idle server connection followed by a
/// trailing `PING` frame must close cleanly with TCP FIN (EOF) rather than TCP RST.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_goaway_unknown_code_then_ping_closes_cleanly_without_rst() {
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_net::{Acceptor, AcceptorOptions};
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};

  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind");
  let addr = listener.local_addr().unwrap();
  let acceptor = Acceptor::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let srv_task = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.expect("accept");
    let stream = acceptor.accept(tcp).await.expect("acceptor");
    let mut server = ServerConnection::<TokioNet>::new(stream, &Options::server()).unwrap();
    let next = server.next_request().await;
    assert!(
      matches!(next, Ok(None)),
      "server must end cleanly after peer GOAWAY, got {next:?}"
    );
  });

  let mut cli = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
    .await
    .expect("connect");
  cli.set_nodelay(true).unwrap();

  // Client preface + empty SETTINGS frame.
  cli
    .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
    .await
    .expect("write preface");

  // Read server SETTINGS and SETTINGS ACK (order independent), answering SETTINGS with ACK.
  let mut got_settings = false;
  let mut got_ack = false;
  while !(got_settings && got_ack) {
    let mut hdr = [0u8; 9];
    cli.read_exact(&mut hdr).await.expect("read frame header");
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut payload = vec![0u8; len];
    if len > 0 {
      cli
        .read_exact(&mut payload)
        .await
        .expect("read frame payload");
    }
    if hdr[3] == 0x04 {
      if (hdr[4] & 0x01) != 0 {
        got_ack = true;
      } else {
        got_settings = true;
        // SETTINGS ACK.
        cli
          .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
          .await
          .expect("write settings ack");
      }
    }
  }

  // Send GOAWAY with an unknown error code (0xffff_ffff) followed by a PING frame.
  let goaway: [u8; 17] = [
    0, 0, 8, 0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
  ];
  let ping: [u8; 17] = [
    0, 0, 8, 0x06, 0, 0, 0, 0, 0, b'h', b'2', b's', b'p', b'e', b'c', 0, 0,
  ];
  cli.write_all(&goaway).await.expect("write goaway");
  cli.write_all(&ping).await.expect("write ping");
  cli.flush().await.expect("flush");

  // Drain until EOF; a server `io.abort()` would surface as `ConnectionReset`.
  let mut buf = [0u8; 64];
  loop {
    match cli.read(&mut buf).await {
      Ok(0) => break,
      Ok(_) => {}
      Err(err) => panic!("expected clean EOF after peer GOAWAY + PING, got {err:?}"),
    }
  }
  drop(cli);
  srv_task.await.expect("server task");
}

#[tokio::test(start_paused = true)]
async fn buffered_flush_failure_on_final_server_response_fails_next_request() {
  struct BufferedServerFlushEnd {
    inner: End,
    pending_out: VecDeque<u8>,
    hold_flush: Arc<AtomicBool>,
    fail_flush: Arc<AtomicBool>,
  }

  impl AsyncRead for BufferedServerFlushEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for BufferedServerFlushEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      self.pending_out.extend(buf.iter().copied());
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      if self.hold_flush.load(Ordering::SeqCst) {
        return Poll::Pending;
      }
      if self.fail_flush.load(Ordering::SeqCst) {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      while !self.pending_out.is_empty() {
        let (front, _) = self.pending_out.as_slices();
        let copy = front.to_vec();
        match Pin::new(&mut self.inner).poll_write(cx, &copy) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Ok(0)) => {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
          }
          Poll::Ready(Ok(n)) => {
            self.pending_out.drain(..n);
          }
          Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
        }
      }
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  #[derive(Copy, Clone)]
  enum FlushFailure {
    ImmediateError,
    DeferredError,
    DeferredTimeout,
  }

  let mut seed = 19_100u64;
  for mode in [
    FlushFailure::ImmediateError,
    FlushFailure::DeferredError,
    FlushFailure::DeferredTimeout,
  ] {
    seed += 1;
    let (c_end, s_end) = link(seed, Plan::new());
    let hold_flush = Arc::new(AtomicBool::new(false));
    let fail_flush = Arc::new(AtomicBool::new(false));
    let end = BufferedServerFlushEnd {
      inner: s_end,
      pending_out: VecDeque::new(),
      hold_flush: Arc::clone(&hold_flush),
      fail_flush: Arc::clone(&fail_flush),
    };
    let opts = Options::server().with_keep_alive(None).with_timeouts(
      Timeouts::server()
        .with_write(Some(Duration::from_millis(150)))
        .with_linger(Some(Duration::from_secs(5)))
        .with_idle(None)
        .with_request_head(None)
        .with_body(None),
    );
    let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut client = H2Client::new(c_end);
    let mut cx = Context::from_waker(Waker::noop());

    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);
    assert!(server.poll_next_request(&mut cx).is_pending());

    let _sid = client
      .send_request("GET", "http", "sim.test", "/final", &[], Vec::new(), None)
      .unwrap();
    step_h2_client(&mut client);
    let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
      panic!("final request must arrive");
    };
    let (_req, responder) = ex.into_parts();

    server.shutdown();
    assert!(server.poll_next_request(&mut cx).is_pending());
    step_h2_client(&mut client);

    let response = Response::new(StatusCode::OK).with_body("final-server-body");
    server.respond(responder, response).unwrap();

    let t0 = TokioInstant::now();
    match mode {
      FlushFailure::ImmediateError => {
        fail_flush.store(true, Ordering::SeqCst);
        let err = server
          .next_request()
          .await
          .expect_err("immediate final response flush error must surface");
        assert_eq!(err.kind(), ErrorKind::Closed);
      }
      FlushFailure::DeferredError => {
        hold_flush.store(true, Ordering::SeqCst);
        assert!(
          server.poll_next_request(&mut cx).is_pending(),
          "server must wait while the final response is unflushed"
        );
        fail_flush.store(true, Ordering::SeqCst);
        hold_flush.store(false, Ordering::SeqCst);
        let err = server
          .next_request()
          .await
          .expect_err("deferred error of the last flush must surface");
        assert_eq!(err.kind(), ErrorKind::Closed);
      }
      FlushFailure::DeferredTimeout => {
        hold_flush.store(true, Ordering::SeqCst);
        assert!(
          server.poll_next_request(&mut cx).is_pending(),
          "server must wait while the final response is unflushed"
        );
        let err = server
          .next_request()
          .await
          .expect_err("stalled last flush must fail with write timeout");
        assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
        let elapsed = TokioInstant::now().duration_since(t0);
        assert!(
          elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(1),
          "expected 150ms write timeout (not 5s linger), elapsed = {elapsed:?}"
        );
      }
    }
    drop(client);
  }
}

#[tokio::test(start_paused = true)]
async fn stalled_buffered_flush_before_closed_times_out_server() {
  struct BufferedServerHoldEnd {
    inner: End,
    pending_out: VecDeque<u8>,
    hold_flush: Arc<AtomicBool>,
  }

  impl AsyncRead for BufferedServerHoldEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for BufferedServerHoldEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      self.pending_out.extend(buf.iter().copied());
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      if self.hold_flush.load(Ordering::SeqCst) {
        return Poll::Pending;
      }
      while !self.pending_out.is_empty() {
        let (front, _) = self.pending_out.as_slices();
        let copy = front.to_vec();
        match Pin::new(&mut self.inner).poll_write(cx, &copy) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Ok(0)) => {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
          }
          Poll::Ready(Ok(n)) => {
            self.pending_out.drain(..n);
          }
          Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
        }
      }
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  let (c_end, s_end) = link(19_200, Plan::new());
  let hold_flush = Arc::new(AtomicBool::new(false));
  let end = BufferedServerHoldEnd {
    inner: s_end,
    pending_out: VecDeque::new(),
    hold_flush: Arc::clone(&hold_flush),
  };
  let opts = Options::server().with_keep_alive(None).with_timeouts(
    Timeouts::server()
      .with_write(Some(Duration::from_millis(200)))
      .with_idle(None)
      .with_request_head(None)
      .with_body(None),
  );
  let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut client = H2Client::new(c_end);
  let mut cx = Context::from_waker(Waker::noop());

  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());
  step_h2_client(&mut client);
  assert!(server.poll_next_request(&mut cx).is_pending());

  let _sid = client
    .send_request_head("POST", "http", "sim.test", "/stall-srv", &[], false)
    .unwrap();
  step_h2_client(&mut client);
  let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) else {
    panic!("request must arrive");
  };
  let (_req, responder) = ex.into_parts();

  let (mut tx, body) = Body::channel(64 * 1024);
  server
    .respond(responder, Response::new(StatusCode::OK).with_body(body))
    .unwrap();
  hold_flush.store(true, Ordering::SeqCst);
  tx.send(Bytes::from(b"stalled-server-chunk".to_vec()))
    .await
    .unwrap();
  assert!(server.poll_next_request(&mut cx).is_pending());

  let t0 = TokioInstant::now();
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(server.poll_next_request(&mut cx).is_pending());

  let err = server
    .next_request()
    .await
    .expect_err("stalled buffered flush before Closed must hit write timeout");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
  let elapsed = TokioInstant::now().duration_since(t0);
  assert!(
    elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(1),
    "expected 200ms write timeout, elapsed = {elapsed:?}"
  );
  drop(tx);
  drop(client);
}

// =========================================================================
// Endless HEAD writer on another OS thread must not starve other requests
// =========================================================================

#[tokio::test]
async fn endless_head_writer_on_other_thread_does_not_starve_other_requests() {
  use fulmar_proto::Method;

  let (c_end, s_end) = link(23_050, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server = ServerConnection::<TokioNet>::new(s_stream, &Options::server()).unwrap();

  let stop_writer = Arc::new(AtomicBool::new(false));
  let sent_pieces = Arc::new(AtomicUsize::new(0));
  let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
  let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
  let (thread_tx, thread_rx) = tokio::sync::oneshot::channel::<std::thread::JoinHandle<()>>();

  let stop_for_srv = Arc::clone(&stop_writer);
  let sent_for_srv = Arc::clone(&sent_pieces);
  let srv_task = tokio::spawn(async move {
    let mut started_tx = Some(started_tx);
    let mut done_tx = Some(done_tx);
    let mut thread_tx = Some(thread_tx);
    while let Some(ex) = server.next_request().await.unwrap() {
      let (req, responder) = ex.into_parts();
      if req.head().method() == &Method::HEAD {
        let mut writer = responder
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        let stop = Arc::clone(&stop_for_srv);
        let sent = Arc::clone(&sent_for_srv);
        let mut started = started_tx.take();
        let done = done_tx.take();
        let handle = std::thread::spawn(move || {
          let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
          rt.block_on(async move {
            let chunk = Bytes::copy_from_slice(&[b'h'; 16]);
            while !stop.load(Ordering::Relaxed) {
              if writer.send(chunk.clone()).await.is_err() {
                break;
              }
              if sent.fetch_add(1, Ordering::Relaxed) + 1 >= 5_000
                && let Some(tx) = started.take()
              {
                let _ = tx.send(());
              }
            }
            let _ = writer.finish(None).await;
            if let Some(tx) = done {
              let _ = tx.send(());
            }
          });
        });
        if let Some(tx) = thread_tx.take() {
          let _ = tx.send(handle);
        }
      } else {
        let reply = format!("ok:{}", req.head().path());
        server
          .respond(responder, Response::new(StatusCode::OK).with_body(reply))
          .unwrap();
      }
    }
  });

  // Start the HEAD request whose handler spawns the endless 16-octet writer thread.
  let head_resp = conn
    .send_request(Request::new(Method::HEAD, "http://sim.test/endless-head").unwrap())
    .await
    .unwrap();
  assert_eq!(head_resp.status(), StatusCode::OK);
  assert!(
    head_resp
      .into_body()
      .collect(1024)
      .await
      .unwrap()
      .is_empty()
  );

  // Wait until the background OS thread has filled past the channel buffer and is actively racing.
  tokio::time::timeout(Duration::from_secs(10), started_rx)
    .await
    .expect("HEAD writer thread must start promptly")
    .unwrap();

  // While the HEAD writer thread keeps flooding 16-octet chunks endlessly, other requests on
  // the same connection must still be answered promptly.
  tokio::time::timeout(Duration::from_secs(10), async {
    for i in 0..20usize {
      let path = format!("/other/{i}");
      let resp = conn
        .send_request(Request::get(&format!("http://sim.test{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).await.unwrap();
      assert_eq!(body, format!("ok:{path}").as_bytes());
    }
  })
  .await
  .expect("other requests on the same connection must be answered while HEAD floods");

  assert!(
    sent_pieces.load(Ordering::Relaxed) >= 5_000,
    "HEAD writer thread must have continuously written 16-octet chunks"
  );

  stop_writer.store(true, Ordering::Relaxed);
  tokio::time::timeout(Duration::from_secs(10), done_rx)
    .await
    .expect("HEAD writer thread must stop promptly")
    .unwrap();
  thread_rx.await.unwrap().join().unwrap();

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn set_max_body_rejects_inlined_body_and_honors_exact_and_wider_limits() {
  let (c_end, s_end) = link(1803, Plan::new());
  let mut cli = H2Client::new(c_end);
  let mut server = ServerConnection::<TokioNet>::new(
    NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None)),
    &Options::server().with_limits(Limits::server().with_max_body_bytes(Some(64))),
  )
  .unwrap();

  let srv_task = tokio::spawn(async move {
    let mut handlers = Vec::new();
    while let Some(mut ex) = server.next_request().await.unwrap() {
      let path = ex.request().head().path().to_owned();
      handlers.push(tokio::spawn(async move {
        match path.as_str() {
          "/tighten-data" => {
            ex.set_max_body(Some(4));
            let (mut req, resp) = ex.into_parts();
            let err = req
              .body_mut()
              .data()
              .await
              .expect("must yield error")
              .expect_err("5-byte inlined body must fail under set_max_body(Some(4))");
            assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
            assert!(
              req.body_mut().trailers().is_none(),
              "trailers must be dropped immediately when set_max_body rejects an inlined body"
            );
            let err2 = req
              .body_mut()
              .data()
              .await
              .expect("error must persist")
              .expect_err("second read must also return Refused(Limit::Body)");
            assert_eq!(err2.kind(), ErrorKind::Refused(Limit::Body));
            resp
              .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
              .await
              .unwrap();
          }
          "/tighten-collect" => {
            ex.set_max_body(Some(4));
            let (req, resp) = ex.into_parts();
            let err = req
              .into_body()
              .collect(64)
              .await
              .expect_err("collect must fail with Refused(Limit::Body)");
            assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
            resp
              .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
              .await
              .unwrap();
          }
          "/exact-limit" => {
            ex.set_max_body(Some(5));
            let (req, resp) = ex.into_parts();
            let mut body = req.into_body();
            let mut out = Vec::new();
            while let Some(chunk) = body.data().await {
              out.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(out, b"hello");
            let trailers = body.trailers().expect("trailers preserved at exact limit");
            assert_eq!(trailers.get("x-tr"), Some(b"1".as_slice()));
            resp
              .respond(Response::new(StatusCode::OK).with_body("exact-ok"))
              .await
              .unwrap();
          }
          "/wider-limit" => {
            ex.set_max_body(Some(10));
            let (req, resp) = ex.into_parts();
            assert_eq!(req.into_body().collect(64).await.unwrap(), b"hello");
            resp
              .respond(Response::new(StatusCode::OK).with_body("wider-ok"))
              .await
              .unwrap();
          }
          "/none-limit" => {
            ex.set_max_body(None);
            let (req, resp) = ex.into_parts();
            assert_eq!(req.into_body().collect(64).await.unwrap(), b"hello");
            resp
              .respond(Response::new(StatusCode::OK).with_body("none-ok"))
              .await
              .unwrap();
          }
          "/no-body" => {
            ex.set_max_body(Some(0));
            let (req, resp) = ex.into_parts();
            assert!(req.into_body().collect(64).await.unwrap().is_empty());
            resp
              .respond(Response::new(StatusCode::OK).with_body("empty-ok"))
              .await
              .unwrap();
          }
          other => panic!("unexpected path {other}"),
        }
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
  });

  // Queue all 6 requests with complete bodies + trailers in one shot so the server reads HEADERS,
  // DATA, and trailers together and takes the `inline_ok` path.
  let mut sent = Vec::new();
  let trailers = || Some(vec![("x-tr".to_owned(), "1".to_owned())]);
  for (path, expected_status, expected_body, with_body) in [
    ("/tighten-data", "413", b"" as &[u8], true),
    ("/tighten-collect", "413", b"", true),
    ("/exact-limit", "200", b"exact-ok", true),
    ("/wider-limit", "200", b"wider-ok", true),
    ("/none-limit", "200", b"none-ok", true),
    ("/no-body", "200", b"empty-ok", false),
  ] {
    let sid = if with_body {
      cli
        .send_request(
          "POST",
          "http",
          "sim.test",
          path,
          &[],
          b"hello".to_vec(),
          trailers(),
        )
        .unwrap()
    } else {
      cli
        .send_request("GET", "http", "sim.test", path, &[], Vec::new(), None)
        .unwrap()
    };
    sent.push((sid, path, expected_status, expected_body));
  }

  let mut ended = 0usize;
  let expected_total = sent.len();
  cli
    .run_script(|peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        let st = peer.stream(sid).expect("stream");
        let (_, path, want_status, want_body) = sent
          .iter()
          .find(|(s, ..)| *s == sid)
          .copied()
          .expect("known stream");
        assert_eq!(st.status(), Some(want_status), "path {path}");
        assert_eq!(st.data.as_slice(), want_body, "path {path}");
        ended += 1;
        if ended == expected_total {
          return ScriptControl::FlushAndClose;
        }
      }
      ScriptControl::Continue
    })
    .await;
  assert_eq!(ended, expected_total);
  srv_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn body_writer_enforces_exact_body_length_and_resets_with_internal_error() {
  let (c_end, s_end) = link(1804, Plan::new());
  let mut cli = H2Client::new(c_end);
  let mut server = ServerConnection::<TokioNet>::new(
    NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None)),
    &Options::server(),
  )
  .unwrap();

  let (abc_sent_tx, abc_sent_rx) = tokio::sync::oneshot::channel::<()>();
  let abc_sent_rx = Arc::new(tokio::sync::Mutex::new(Some(abc_sent_rx)));

  let srv_task = tokio::spawn({
    let abc_sent_rx = Arc::clone(&abc_sent_rx);
    async move {
      let mut handlers = Vec::new();
      while let Some(ex) = server.next_request().await.unwrap() {
        let path = ex.request().head().path().to_owned();
        let abc_sent_rx = Arc::clone(&abc_sent_rx);
        handlers.push(tokio::spawn(async move {
          let (_req, resp) = ex.into_parts();
          match path.as_str() {
            "/overrun" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::new()).await.unwrap();
              w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
              // Wait until peer has observed the valid first chunk before sending the overrun.
              if let Some(rx) = abc_sent_rx.lock().await.take() {
                let _ = rx.await;
              }
              let err = w
                .send(Bytes::from(b"def".to_vec()))
                .await
                .expect_err("writing 6 bytes into Exact(5) must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
              // Every subsequent call after overrun must also fail.
              assert!(w.send(Bytes::new()).await.is_err());
              assert!(w.send(Bytes::from(b"a".to_vec())).await.is_err());
              assert!(w.finish(None).await.is_err());
            }
            "/underrun" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::from(b"ab".to_vec())).await.unwrap();
              let err = w
                .finish(None)
                .await
                .expect_err("finishing 2 bytes for Exact(5) must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
            }
            "/exact-ok" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::new()).await.unwrap();
              w.send(Bytes::from(b"ab".to_vec())).await.unwrap();
              w.send(Bytes::from(b"cde".to_vec())).await.unwrap();
              w.finish(None).await.unwrap();
            }
            "/head-omitted" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::from(b"abcdef".to_vec())).await.unwrap();
              w.finish(None).await.unwrap();
            }
            "/unknown-ok" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Unknown,
                )
                .await
                .unwrap();
              w.send(Bytes::from(b"hello".to_vec())).await.unwrap();
              w.finish(None).await.unwrap();
            }
            other => panic!("unexpected path {other}"),
          }
        }));
      }
      for h in handlers {
        h.await.unwrap();
      }
    }
  });

  let sid_over = cli
    .send_request("GET", "http", "sim.test", "/overrun", &[], Vec::new(), None)
    .unwrap();
  let sid_under = cli
    .send_request(
      "GET",
      "http",
      "sim.test",
      "/underrun",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let sid_exact = cli
    .send_request(
      "GET",
      "http",
      "sim.test",
      "/exact-ok",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let sid_head = cli
    .send_request(
      "HEAD",
      "http",
      "sim.test",
      "/head-omitted",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();
  let sid_unknown = cli
    .send_request(
      "GET",
      "http",
      "sim.test",
      "/unknown-ok",
      &[],
      Vec::new(),
      None,
    )
    .unwrap();

  let mut abc_sent_tx = Some(abc_sent_tx);
  let mut over_reset = false;
  let mut under_reset = false;
  let mut over_data = Vec::new();
  let mut under_ended = false;
  let mut exact_done = false;
  let mut head_done = false;
  let mut unknown_done = false;

  cli
    .run_script(|peer, ev| {
      match ev {
        PeerEvent::Data { stream_id, .. } if stream_id == sid_over => {
          if peer.stream(stream_id).is_some_and(|st| st.data == b"abc")
            && let Some(tx) = abc_sent_tx.take()
          {
            let _ = tx.send(());
          }
        }
        PeerEvent::Reset { stream_id, code } => {
          assert_eq!(
            code,
            H2Error::InternalError,
            "stream {stream_id:?} must reset with INTERNAL_ERROR"
          );
          if stream_id == sid_over {
            over_data = peer.stream(stream_id).expect("over").data.clone();
            over_reset = true;
          } else if stream_id == sid_under {
            under_reset = true;
          } else {
            panic!("unexpected reset on {stream_id:?}");
          }
        }
        PeerEvent::StreamEnded(stream_id) => {
          let st = peer.stream(stream_id).expect("stream");
          if stream_id == sid_under {
            under_ended = true;
          } else if stream_id == sid_exact {
            assert_eq!(st.status(), Some("200"));
            assert_eq!(st.data, b"abcde");
            exact_done = true;
          } else if stream_id == sid_head {
            assert_eq!(st.status(), Some("200"));
            assert!(st.data.is_empty());
            head_done = true;
          } else if stream_id == sid_unknown {
            assert_eq!(st.status(), Some("200"));
            assert_eq!(st.data, b"hello");
            unknown_done = true;
          }
        }
        _ => {}
      }
      if over_reset && under_reset && exact_done && head_done && unknown_done {
        ScriptControl::FlushAndClose
      } else {
        ScriptControl::Continue
      }
    })
    .await;

  assert!(over_reset, "overrun must reset stream with INTERNAL_ERROR");
  assert_eq!(
    over_data, b"abc",
    "prior valid chunk 'abc' must stay sent while overrun 'def' never goes on wire"
  );
  assert!(
    under_reset,
    "underrun must reset stream with INTERNAL_ERROR"
  );
  assert!(
    !under_ended,
    "underrun must never deliver a complete END_STREAM body"
  );
  assert!(exact_done && head_done && unknown_done);
  srv_task.await.unwrap();
}

// =========================================================================
// ServerConnection::respond error contracts & Exchange::request_mut
// =========================================================================

#[tokio::test(start_paused = true)]
async fn server_connection_respond_on_task_error_contracts_and_request_mut() {
  let (ca_end, sa_end) = link(1801, Plan::new());
  let (cb_end, sb_end) = link(1802, Plan::new());

  let (client_a, driver_a) = ClientConnection::new::<TokioNet>(
    NetStream::<TokioTcp>::boxed(ca_end, ConnectInfo::new(None)),
    &Options::client(),
  )
  .unwrap();
  let drv_a = tokio::spawn(driver_a);
  let mut server_a = ServerConnection::<TokioNet>::new(
    NetStream::<TokioTcp>::boxed(sa_end, ConnectInfo::new(None)),
    &Options::server(),
  )
  .unwrap();

  let (client_b, driver_b) = ClientConnection::new::<TokioNet>(
    NetStream::<TokioTcp>::boxed(cb_end, ConnectInfo::new(None)),
    &Options::client(),
  )
  .unwrap();
  let drv_b = tokio::spawn(driver_b);
  let mut server_b = ServerConnection::<TokioNet>::new(
    NetStream::<TokioTcp>::boxed(sb_end, ConnectInfo::new(None)),
    &Options::server(),
  )
  .unwrap();

  // Send one request on connection B so we have a foreign Responder.
  let b_req = tokio::spawn({
    let client_b = client_b.clone();
    async move {
      client_b
        .send_request(Request::get("http://sim.test/foreign").unwrap())
        .await
    }
  });
  let ex_b = server_b
    .next_request()
    .await
    .unwrap()
    .expect("connection B exchange");
  let (_req_b, foreign_responder) = ex_b.into_parts();

  // Keep driving server B in the background so dropping `foreign_responder` transmits its 500.
  let srv_b_task = tokio::spawn(async move {
    let _ = server_b.next_request().await;
  });

  // 1. Exchange::request_mut + cross-connection responder rejection.
  let a_req_echo = tokio::spawn({
    let client_a = client_a.clone();
    async move {
      client_a
        .send_request(
          Request::post("http://sim.test/echo")
            .unwrap()
            .with_body("from-mut"),
        )
        .await
    }
  });
  let mut ex_echo = server_a
    .next_request()
    .await
    .unwrap()
    .expect("echo exchange");
  let received = tokio::select! {
    body = async {
      let mut out = Vec::new();
      while let Some(chunk) = ex_echo.request_mut().body_mut().data().await {
        out.extend_from_slice(&chunk.unwrap());
      }
      out
    } => body,
    _ = server_a.next_request() => panic!("server_a ended unexpectedly while reading echo body"),
  };
  assert_eq!(received, b"from-mut");
  let (_req_echo, responder_echo) = ex_echo.into_parts();

  // Passing server B's responder to server A must return InvalidMessage and drop the foreign
  // responder (producing a 500 on connection B) without disturbing server A.
  let err = server_a
    .respond(foreign_responder, Response::new(StatusCode::OK))
    .expect_err("foreign responder must fail with InvalidMessage");
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  let resp_b = b_req.await.unwrap().unwrap();
  assert_eq!(resp_b.status(), StatusCode::INTERNAL_SERVER_ERROR);

  server_a
    .respond(
      responder_echo,
      Response::new(StatusCode::OK).with_body("echoed:from-mut"),
    )
    .expect("server A remains usable after foreign responder rejection");
  let (echo_status, echo_body) = tokio::select! {
    res = async {
      let resp = a_req_echo.await.unwrap().unwrap();
      let status = resp.status();
      let body = resp.into_body().collect(64).await.unwrap();
      (status, body)
    } => res,
    _ = server_a.next_request() => panic!("server_a ended unexpectedly while flushing echo"),
  };
  assert_eq!(echo_status, StatusCode::OK);
  assert_eq!(echo_body, b"echoed:from-mut");

  // 2. Body::from_source passed to ServerConnection::respond -> InvalidMessage + abandon + 500.
  let a_req_src = tokio::spawn({
    let client_a = client_a.clone();
    async move {
      client_a
        .send_request(Request::get("http://sim.test/source").unwrap())
        .await
    }
  });
  let ex_src = server_a
    .next_request()
    .await
    .unwrap()
    .expect("source exchange");
  let (_req_src, responder_src) = ex_src.into_parts();
  let (src, abandoned) = StepSource::new(vec![Bytes::from(b"chunk".to_vec())]);
  let err = server_a
    .respond(
      responder_src,
      Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))),
    )
    .expect_err("Body::from_source must fail on ServerConnection::respond");
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert!(
    abandoned.load(Ordering::SeqCst),
    "rejected Body::from_source must be abandoned"
  );
  // Pump server A so the 500 answer flushes to client A.
  let resp_src = tokio::select! {
    r = a_req_src => r.unwrap().unwrap(),
    _ = server_a.next_request() => panic!("server_a ended unexpectedly"),
  };
  assert_eq!(resp_src.status(), StatusCode::INTERNAL_SERVER_ERROR);

  // 3. ServerConnection::respond after the connection has ended -> ErrorKind::Closed.
  let a_req_end = tokio::spawn({
    let client_a = client_a.clone();
    async move {
      let _ = client_a
        .send_request(Request::get("http://sim.test/ended").unwrap())
        .await;
    }
  });
  let ex_end = server_a
    .next_request()
    .await
    .unwrap()
    .expect("ended exchange");
  let (_req_end, held_responder) = ex_end.into_parts();

  // Abort client A's driver and drop client A so server A sees EOF and marks itself ended.
  drv_a.abort();
  a_req_end.abort();
  drop(client_a);
  let _ = server_a.next_request().await;

  let err = server_a
    .respond(held_responder, Response::new(StatusCode::OK))
    .expect_err("respond on ended connection must return Closed");
  assert_eq!(err.kind(), ErrorKind::Closed);

  client_b.shutdown();
  drop(client_b);
  drv_b.await.unwrap().unwrap();
  srv_b_task.await.unwrap();
}
