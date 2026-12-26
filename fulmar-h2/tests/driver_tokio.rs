#![cfg(feature = "tokio")]

//! Integration tests for the `fulmar-h2` client driver over `http-sim` and `hyper`.

mod common;

use fulmar_h2::{ClientConnection, KeepAlive, Options};
use fulmar_net::{Change, NetStream, SharedConnection};
use fulmar_proto::{
  Body, BodySource, Bytes, Closed, ConnectInfo, Error, ErrorKind, Fields, Limit, Limits, Method,
  Phase, Request, RetryClass, StatusCode, Timeouts, Version,
  pool::{Lane, Shared},
};
use futures_util::{AsyncRead, AsyncWrite, AsyncWriteExt};
use h2_proto::{H2Error, Limits as CoreLimits, StreamId};
use http_semantics::priority::Priority;
use http_sim::{
  End, Plan, Side,
  h2::{H2Server, PeerEvent, ScriptControl, raw_goaway},
  link,
};
use std::{
  collections::VecDeque,
  future::{Future, poll_fn},
  io,
  pin::Pin,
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

// =========================================================================
// Helper stream wrappers for fault injection, buffering, drop observation
// =========================================================================

struct DropFlagEnd {
  inner: End,
  dropped: Arc<AtomicBool>,
}

impl DropFlagEnd {
  fn new(inner: End) -> (Self, Arc<AtomicBool>) {
    let dropped = Arc::new(AtomicBool::new(false));
    (
      Self {
        inner,
        dropped: Arc::clone(&dropped),
      },
      dropped,
    )
  }
}

impl Drop for DropFlagEnd {
  fn drop(&mut self) {
    self.dropped.store(true, Ordering::SeqCst);
  }
}

impl AsyncRead for DropFlagEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for DropFlagEnd {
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

/// Boxed stream that hands half of one targeted `poll_write` to the peer and returns `Err`.
struct HalfFailEnd {
  inner: End,
  arm_fail: Arc<AtomicBool>,
  fail_without_sending: bool,
  failed: bool,
}

impl HalfFailEnd {
  fn new(inner: End, arm_fail: Arc<AtomicBool>, fail_without_sending: bool) -> Self {
    Self {
      inner,
      arm_fail,
      fail_without_sending,
      failed: false,
    }
  }
}

impl AsyncRead for HalfFailEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for HalfFailEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if self.failed {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    if self.arm_fail.load(Ordering::SeqCst) {
      self.failed = true;
      if !self.fail_without_sending && !buf.is_empty() {
        let half = (buf.len() / 2).max(1);
        let _ = Pin::new(&mut self.inner).poll_write(cx, &buf[..half]);
      }
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Boxed stream that buffers all writes in `poll_write` and only forwards them on `poll_flush`,
/// returning `Poll::Pending` for the first `pending_flushes` flush calls after each write.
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

/// Boxed stream that writes 1..=1000 seeded bytes per `poll_write` with periodic `Pending` pauses.
struct TrickleWriteEnd {
  inner: End,
  rng: u64,
  sleep: Option<Pin<Box<Sleep>>>,
}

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

impl AsyncRead for TrickleWriteEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for TrickleWriteEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if let Some(sleep) = self.sleep.as_mut() {
      if sleep.as_mut().poll(cx).is_pending() {
        return Poll::Pending;
      }
      self.sleep = None;
    } else if (self.next_u64() & 7) == 0 {
      let mut s = Box::pin(sleep_until(TokioInstant::now() + Duration::from_millis(1)));
      let _ = s.as_mut().poll(cx);
      self.sleep = Some(s);
      return Poll::Pending;
    }
    let cap = 1 + (self.next_u64() as usize % 1_000);
    let take = buf.len().min(cap);
    Pin::new(&mut self.inner).poll_write(cx, &buf[..take])
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Boxed stream that allows normal writes until `arm` is set, then forwards `allow_bytes`
/// of the next write and stalls all further writes for `stall_duration`.
struct StallOnNextWriteEnd {
  inner: End,
  arm: Arc<AtomicBool>,
  allow_bytes: usize,
  stall_duration: Duration,
  stall_until: Option<TokioInstant>,
  stall_done: bool,
  sleep: Option<Pin<Box<Sleep>>>,
}

impl StallOnNextWriteEnd {
  fn new(inner: End, arm: Arc<AtomicBool>, allow_bytes: usize, stall_duration: Duration) -> Self {
    Self {
      inner,
      arm,
      allow_bytes,
      stall_duration,
      stall_until: None,
      stall_done: false,
      sleep: None,
    }
  }
}

impl AsyncRead for StallOnNextWriteEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for StallOnNextWriteEnd {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if !this.stall_done && this.arm.load(Ordering::SeqCst) {
      if this.allow_bytes > 0 {
        let take = buf.len().min(this.allow_bytes);
        let res = Pin::new(&mut this.inner).poll_write(cx, &buf[..take]);
        if let Poll::Ready(Ok(n)) = res {
          this.allow_bytes = this.allow_bytes.saturating_sub(n);
        }
        return res;
      }
      let now = TokioInstant::now();
      let dur = this.stall_duration;
      let end = *this.stall_until.get_or_insert_with(|| now + dur);
      if now < end {
        if let Some(sleep) = this.sleep.as_mut() {
          if sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
          }
        } else {
          let mut s = Box::pin(sleep_until(end));
          if s.as_mut().poll(cx).is_pending() {
            this.sleep = Some(s);
            return Poll::Pending;
          }
        }
      }
      this.stall_done = true;
      this.sleep = None;
    }
    Pin::new(&mut this.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

fn step_h2_server(
  server: &mut H2Server,
  mut on_ev: impl FnMut(&mut H2Server, PeerEvent) -> ScriptControl,
) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut fut = std::pin::pin!(server.run_script(&mut on_ev));
  let _ = fut.as_mut().poll(&mut cx);
}

// =========================================================================
// 1. a_thousand_requests (over http-sim with cuts and delays)
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_thousand_requests() {
  let (c_end, s_end) = link(
    42,
    Plan::new()
      .with_cuts()
      .with_delays(Duration::from_millis(1)..Duration::from_millis(5))
      .with_buffer(128 * 1024),
  );
  let limits = CoreLimits::for_server()
    .with_max_concurrent_streams(200)
    .with_connection_window_size(8 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(2 * 1024 * 1024)
    .unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, limits);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let st = peer.stream(sid).unwrap().clone();
          let method = st.method().unwrap_or("GET").to_owned();
          let path = st.path().unwrap_or("/").to_owned();
          let want_tr = st.header("x-want-trailers").is_some();
          let seed: usize = st
            .header("x-seed")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
          if method == "HEAD" {
            let len = path.strip_prefix("/head/").unwrap_or("0");
            peer
              .send_response(sid, 200, &[("content-length", len)], Vec::new(), None)
              .unwrap();
          } else if method == "GET" {
            let len: usize = path
              .strip_prefix("/get/")
              .and_then(|s| s.parse().ok())
              .unwrap_or(0);
            let body = common::pattern(seed, len);
            let trailers =
              want_tr.then(|| vec![("x-resp-tr".to_owned(), format!("get-{seed}-{len}"))]);
            peer.send_response(sid, 200, &[], body, trailers).unwrap();
          } else {
            let req_tr = st
              .trailer("x-req-tr")
              .and_then(|v| std::str::from_utf8(v).ok())
              .map(ToOwned::to_owned);
            let trailers = if want_tr || req_tr.is_some() {
              Some(vec![(
                "x-resp-tr".to_owned(),
                req_tr.unwrap_or_else(|| "echo".to_owned()),
              )])
            } else {
              None
            };
            peer
              .send_response(sid, 200, &[], st.data, trailers)
              .unwrap();
          }
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let driver_task = tokio::spawn(driver);

  common::drive_thousand_workload(&conn, "http://sim.test").await;

  conn.shutdown();
  drop(conn);
  let drv_res = driver_task.await.unwrap();
  assert!(drv_res.is_ok(), "driver failed: {drv_res:?}");
  let report = server_task.await.unwrap();
  assert_eq!(report.open_streams, 0);
}

// =========================================================================
// 2. a_drop_at_every_pending
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  let (c_end, s_end) = link(2, Plan::new());
  let trace = c_end.trace();
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // (a) Dropped before first poll: nothing sent.
  let sent_before = trace.sent().len();
  {
    let _fut = conn.send_request(Request::get("http://sim.test/never-polled").unwrap());
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  assert_eq!(trace.sent().len(), sent_before);

  // (b) Dropped after first poll (still in inbox before owner runs): nothing goes out!
  {
    let mut fut =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/in-inbox").unwrap()));
    assert!(fut.as_mut().poll(&mut cx).is_pending());
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(
    trace.sent().len(),
    sent_before,
    "cancelled request still in inbox must send zero octets"
  );
  assert!(server.streams().is_empty());

  // (c) Fill the single server stream with `blocker`, then drop a queued request in engine queue:
  // nothing goes out for the queued request!
  let mut blocker = Box::pin(conn.send_request(Request::get("http://sim.test/blocker").unwrap()));
  assert!(blocker.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);
  let sent_with_blocker = trace.sent().len();

  {
    let mut queued =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/queued").unwrap()));
    assert!(queued.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    assert_eq!(conn.queued(), 1);
    // Drop while queued in engine.
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(
    trace.sent().len(),
    sent_with_blocker,
    "dropping a request in the engine queue must send zero octets"
  );
  assert_eq!(conn.queued(), 0);

  // (d) Drop `blocker` while waiting for response head -> server sees RST_STREAM(CANCEL).
  drop(blocker);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let s1 = StreamId::new(1).unwrap();
  assert_eq!(server.stream(s1).unwrap().reset_code, Some(H2Error::Cancel));

  // (e) Drop a request AFTER response HEADERS + partial DATA have arrived:
  // (e1) dropped before polling `send_request` (answer sits in Reply -> drops Received -> CANCEL)
  // (e2) dropped after receiving `Response` mid-body (Body::drop -> Received::abandon -> CANCEL)
  {
    let mut mid = std::pin::pin!(conn.send_request(Request::get("http://sim.test/mid1").unwrap()));
    assert!(mid.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer.send_response_head(sid, 200, &[], false).unwrap();
        peer.push_data(sid, b"part1".to_vec(), false);
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);
    // Drop mid-body before polling the ready `Response` out of `Reply`.
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let s3 = StreamId::new(3).unwrap();
  assert_eq!(server.stream(s3).unwrap().reset_code, Some(H2Error::Cancel));

  {
    let mut mid2 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/mid2").unwrap()));
    assert!(mid2.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer.send_response_head(sid, 200, &[], false).unwrap();
        peer.push_data(sid, b"part1".to_vec(), false);
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let Poll::Ready(Ok(resp)) = mid2.as_mut().poll(&mut cx) else {
      panic!("streamed response head must be ready");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    // Drop `Response` mid-body -> RST_STREAM(CANCEL).
    drop(resp);
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let s5 = StreamId::new(5).unwrap();
  assert_eq!(server.stream(s5).unwrap().reset_code, Some(H2Error::Cancel));

  // (f) Follow-up request succeeds on the same connection and every server slot is free at the end.
  let mut after = std::pin::pin!(conn.send_request(Request::get("http://sim.test/ok").unwrap()));
  assert!(after.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::StreamEnded(sid) = ev {
      peer
        .send_response(sid, 200, &[], b"alive".to_vec(), None)
        .unwrap();
    }
    ScriptControl::Continue
  });
  let _ = Pin::new(&mut driver).poll(&mut cx);
  let Poll::Ready(Ok(resp)) = after.as_mut().poll(&mut cx) else {
    panic!("follow-up request must succeed");
  };
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"alive");
  assert_eq!(server.open_stream_count(), 0);
}

// =========================================================================
// 3. a_call_that_fails_half_way
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_call_that_fails_half_way() {
  let (c_end, s_end) = link(3, Plan::new());
  let arm = Arc::new(AtomicBool::new(false));
  let half = HalfFailEnd::new(c_end, Arc::clone(&arm), false);
  let limits = CoreLimits::for_server().with_max_concurrent_streams(2);
  let stream = NetStream::<TokioTcp>::boxed(half, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake succeeds before arming the failure.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Arm half-way failure on the next write carrying R1 & R2 (while R3 waits for a stream slot).
  arm.store(true, Ordering::SeqCst);
  let mut r1 = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/1")
        .unwrap()
        .with_body("payload-one")
    )
  );
  let mut r2 = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/2")
        .unwrap()
        .with_body("payload-two")
    )
  );
  let mut r3 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/3").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  assert!(r3.as_mut().poll(&mut cx).is_pending());

  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(drv_res.is_err());

  let Poll::Ready(Err(e1)) = r1.as_mut().poll(&mut cx) else {
    panic!("r1 must fail");
  };
  let Poll::Ready(Err(e2)) = r2.as_mut().poll(&mut cx) else {
    panic!("r2 must fail");
  };
  let Poll::Ready(Err(e3)) = r3.as_mut().poll(&mut cx) else {
    panic!("r3 must fail");
  };

  assert_eq!(e1.error().retry_class(), RetryClass::Unknown);
  assert_eq!(e2.error().retry_class(), RetryClass::Unknown);
  let (err3, back3) = e3.into_parts();
  assert_eq!(err3.retry_class(), RetryClass::Unprocessed);
  assert!(back3.is_some());
}

// =========================================================================
// 4. a_stream_that_was_used_before
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_stream_that_was_used_before() {
  // Part A: 100 proxy-prelude octets went through NetStream before ClientConnection::new,
  // then run the exact `a_call_that_fails_half_way` scenario.
  {
    let (c_end, mut s_end) = link(4, Plan::new());
    let arm = Arc::new(AtomicBool::new(false));
    let half = HalfFailEnd::new(c_end, Arc::clone(&arm), false);
    let mut stream = NetStream::<TokioTcp>::boxed(half, ConnectInfo::new(None));

    // Send 100 bytes through the NetStream as through a proxy before handing it to HTTP/2.
    stream.write_all(&[b'P'; 100]).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(stream.progress().taken(), 100);
    assert_eq!(stream.progress().exposed(), 100);
    assert_eq!(stream.progress().wire(), 100);

    // Drain the 100 proxy bytes on the peer end before handing it to H2Server.
    let mut prelude = [0u8; 100];
    futures_util::AsyncReadExt::read_exact(&mut s_end, &mut prelude)
      .await
      .unwrap();
    assert_eq!(&prelude[..], &[b'P'; 100]);

    let limits = CoreLimits::for_server().with_max_concurrent_streams(2);
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    arm.store(true, Ordering::SeqCst);
    let mut r1 = std::pin::pin!(
      conn.send_request(Request::post("http://sim.test/1").unwrap().with_body("aaa"))
    );
    let mut r2 = std::pin::pin!(
      conn.send_request(Request::post("http://sim.test/2").unwrap().with_body("bbb"))
    );
    let mut r3 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/3").unwrap()));
    assert!(r1.as_mut().poll(&mut cx).is_pending());
    assert!(r2.as_mut().poll(&mut cx).is_pending());
    assert!(r3.as_mut().poll(&mut cx).is_pending());

    let _ = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
    let Poll::Ready(Err(e1)) = r1.as_mut().poll(&mut cx) else {
      panic!("r1");
    };
    let Poll::Ready(Err(e2)) = r2.as_mut().poll(&mut cx) else {
      panic!("r2");
    };
    let Poll::Ready(Err(e3)) = r3.as_mut().poll(&mut cx) else {
      panic!("r3");
    };

    assert_eq!(e1.error().retry_class(), RetryClass::Unknown);
    assert_eq!(e2.error().retry_class(), RetryClass::Unknown);
    assert_eq!(e3.error().retry_class(), RetryClass::Unprocessed);
    assert!(e3.into_parts().1.is_some());
  }

  // Part B: 200 prior bytes on NetStream; request encoded into outbound batch (< 200 bytes)
  // fails on peer EOF BEFORE any write of the request occurs -> must still be Unprocessed
  // (catches forgetting to subtract `base.taken()` from `exposed`).
  {
    let (c_end, mut s_end) = link(40, Plan::new());
    let mut stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    stream.write_all(&[b'X'; 200]).await.unwrap();
    stream.flush().await.unwrap();
    let mut prelude = [0u8; 200];
    futures_util::AsyncReadExt::read_exact(&mut s_end, &mut prelude)
      .await
      .unwrap();

    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut cx = Context::from_waker(Waker::noop());

    // Push request, then close peer BEFORE driver ever writes anything.
    let mut req = std::pin::pin!(conn.send_request(Request::get("http://sim.test/small").unwrap()));
    assert!(req.as_mut().poll(&mut cx).is_pending());
    s_end.close().await.unwrap();
    drop(s_end);

    let _ = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
    let Poll::Ready(Err(se)) = req.as_mut().poll(&mut cx) else {
      panic!("req must fail");
    };
    let (err, back) = se.into_parts();
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(back.is_some());
  }
}

// =========================================================================
// 5. nothing_goes_out_after_the_verdict
// =========================================================================

#[tokio::test(start_paused = true)]
async fn nothing_goes_out_after_the_verdict() {
  // (a) `write` timeout expires in the very poll where the link stall ends.
  {
    let (c_end, s_end) = link(51, Plan::new());
    let trace = c_end.trace();
    let arm = Arc::new(AtomicBool::new(false));
    let stalled = StallOnNextWriteEnd::new(c_end, Arc::clone(&arm), 16, Duration::from_millis(500));
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_write(Some(Duration::from_millis(500))));
    let stream = NetStream::<TokioTcp>::boxed(stalled, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake cleanly before arming the stall.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let hs_len = trace.sent().len();

    // Arm stall 16 bytes into the request header block, stalling for 500 ms.
    arm.store(true, Ordering::SeqCst);
    let mut req1 = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/stalled")
          .unwrap()
          .with_field("x-pad", "a".repeat(200))
          .unwrap()
          .with_body(vec![b'b'; 4096])
      )
    );
    assert!(req1.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    let sent_at_stall = trace.sent().len();
    assert_eq!(sent_at_stall, hs_len + 16);

    // Advance exactly 500 ms: BOTH the stall AND the write timeout expire in this very poll!
    tokio::time::advance(Duration::from_millis(500)).await;
    let drv_res = Pin::new(&mut driver).poll(&mut cx);
    assert!(
      matches!(drv_res, Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Timeout(Phase::Write)),
      "expected Timeout(Write), got {drv_res:?}"
    );
    // Not a single octet may leave after the verdict!
    assert_eq!(
      trace.sent().len(),
      sent_at_stall,
      "octets left after write timeout verdict!"
    );

    let Poll::Ready(Err(se)) = req1.as_mut().poll(&mut cx) else {
      panic!("req1 must fail");
    };
    assert_eq!(se.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(se.error().retry_class(), RetryClass::Unprocessed);
    assert!(se.into_parts().1.is_some());
  }

  // (b) `keepalive` timeout expires in the very poll where the link stall ends.
  {
    let (c_end, s_end) = link(52, Plan::new());
    let trace = c_end.trace();
    let arm = Arc::new(AtomicBool::new(false));
    // Keepalive timeout is 300 ms starting at t = 200 ms, so stall duration = 300 ms
    // means BOTH expire at t = 500 ms in the very same poll!
    let stalled = StallOnNextWriteEnd::new(c_end, Arc::clone(&arm), 16, Duration::from_millis(300));
    let opts = Options::client()
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_millis(200))
          .with_timeout(Duration::from_millis(300))
          .with_while_idle(true),
      ))
      .with_timeouts(Timeouts::client().with_write(Some(Duration::from_secs(30))));
    let stream = NetStream::<TokioTcp>::boxed(stalled, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let hs_len = trace.sent().len();

    // At t = 200 ms, arm stall and queue a request as keepalive sends its PING.
    tokio::time::advance(Duration::from_millis(200)).await;
    arm.store(true, Ordering::SeqCst);
    let mut req = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/ka-stall")
          .unwrap()
          .with_field("x-pad", "z".repeat(200))
          .unwrap()
          .with_body("body")
      )
    );
    assert!(req.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    let sent_at_stall = trace.sent().len();
    assert_eq!(sent_at_stall, hs_len + 16);

    // Advance 300 ms -> keepalive timeout fires at t = 500 ms in the same poll the stall ends!
    tokio::time::advance(Duration::from_millis(300)).await;
    let drv_res = Pin::new(&mut driver).poll(&mut cx);
    assert!(
      matches!(drv_res, Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Timeout(Phase::KeepAlive)),
      "expected Timeout(KeepAlive), got {drv_res:?}"
    );
    assert_eq!(
      trace.sent().len(),
      sent_at_stall,
      "octets left after keepalive timeout verdict!"
    );

    let Poll::Ready(Err(se)) = req.as_mut().poll(&mut cx) else {
      panic!("req must fail");
    };
    assert_eq!(se.error().kind(), ErrorKind::Timeout(Phase::KeepAlive));
    assert_eq!(se.error().retry_class(), RetryClass::Unprocessed);
    assert!(se.into_parts().1.is_some());
  }

  // (c) Dropped driver mid-batch: nothing more goes out after drop.
  {
    let (c_end, s_end) = link(53, Plan::new());
    let trace = c_end.trace();
    let arm = Arc::new(AtomicBool::new(false));
    let stalled = StallOnNextWriteEnd::new(c_end, Arc::clone(&arm), 16, Duration::from_millis(500));
    let stream = NetStream::<TokioTcp>::boxed(stalled, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let hs_len = trace.sent().len();

    arm.store(true, Ordering::SeqCst);
    let mut req = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/drop-stall")
          .unwrap()
          .with_field("x-pad", "d".repeat(200))
          .unwrap()
          .with_body("body")
      )
    );
    assert!(req.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    let sent_before_drop = trace.sent().len();
    assert_eq!(sent_before_drop, hs_len + 16);

    tokio::time::advance(Duration::from_millis(500)).await;
    drop(driver);
    assert_eq!(trace.sent().len(), sent_before_drop);
    let Poll::Ready(Err(se)) = req.as_mut().poll(&mut cx) else {
      panic!("req must fail on drop");
    };
    assert_eq!(se.error().retry_class(), RetryClass::Unprocessed);
  }
}

// =========================================================================
// 6. nobody_hears_before_the_stream_is_gone
// =========================================================================

#[tokio::test]
async fn nobody_hears_before_the_stream_is_gone() {
  for mode in ["eof", "reset", "write_timeout", "keepalive_timeout", "drop"] {
    let plan = match mode {
      "write_timeout" => Plan::new().with_stall(Side::Left, 150, Duration::from_secs(10)),
      _ => Plan::new(),
    };
    let (c_end, s_end) = link(60, plan);
    let (flagged, dropped) = DropFlagEnd::new(c_end);

    let mut opts = Options::client();
    if mode == "write_timeout" {
      opts = opts.with_timeouts(Timeouts::client().with_write(Some(Duration::from_millis(40))));
    } else if mode == "keepalive_timeout" {
      opts = opts.with_keep_alive(Some(
        KeepAlive::new(Duration::from_millis(20))
          .with_timeout(Duration::from_millis(30))
          .with_while_idle(true),
      ));
    }

    let stream = NetStream::<TokioTcp>::boxed(flagged, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);

    // Complete handshake first.
    {
      let mut cx = Context::from_waker(Waker::noop());
      let _ = Pin::new(&mut driver).poll(&mut cx);
      step_h2_server(&mut server, |_, _| ScriptControl::Continue);
      let _ = Pin::new(&mut driver).poll(&mut cx);
      step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    }

    // Spawn 4 callers on dedicated OS threads of their own!
    let mut threads = Vec::new();
    let ready_count = Arc::new(AtomicUsize::new(0));
    for i in 0..4usize {
      let c = conn.clone();
      let flag = Arc::clone(&dropped);
      let ready = Arc::clone(&ready_count);
      let m = mode;
      threads.push(std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()
          .unwrap();
        rt.block_on(async move {
          let req = Request::post(&format!("http://sim.test/t/{i}"))
            .unwrap()
            .with_field("x-pad", "v".repeat(200))
            .unwrap()
            .with_body("payload");
          let mut fut = std::pin::pin!(c.send_request(req));
          // First poll pushes into inbox, then signal ready.
          let first = poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
          ready.fetch_add(1, Ordering::SeqCst);
          let res = match first {
            Poll::Ready(r) => r,
            Poll::Pending => fut.await,
          };
          assert!(res.is_err(), "{m}: caller {i} must fail");
          assert!(
            flag.load(Ordering::SeqCst),
            "{m}: caller {i} heard failure BEFORE stream Drop ran!"
          );
        });
      }));
    }

    while ready_count.load(Ordering::SeqCst) < 4 {
      tokio::time::sleep(Duration::from_millis(1)).await;
    }

    match mode {
      "eof" => {
        let drv = tokio::spawn(driver);
        tokio::time::sleep(Duration::from_millis(5)).await;
        step_h2_server(&mut server, |_, _| ScriptControl::Continue);
        let _ = server.close().await;
        drop(server);
        let _ = drv.await.unwrap();
      }
      "reset" => {
        let drv = tokio::spawn(driver);
        tokio::time::sleep(Duration::from_millis(5)).await;
        // Leave client bytes unread in flight so dropping `server` triggers TCP reset.
        server.set_stop_reading(true);
        drop(server);
        let _ = drv.await.unwrap();
      }
      "write_timeout" | "keepalive_timeout" => {
        let drv = tokio::spawn(driver);
        let _ = drv.await.unwrap();
        drop(server);
      }
      "drop" => {
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut driver).poll(&mut cx);
        drop(driver);
        drop(server);
      }
      _ => {}
    }

    for t in threads {
      t.join().expect("caller thread panicked");
    }
    assert!(dropped.load(Ordering::SeqCst));
  }
}

// =========================================================================
// 8. a_stream_that_keeps_what_it_is_given
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_stream_that_keeps_what_it_is_given() {
  let (c_end, s_end) = link(8, Plan::new());
  let buffered = BufferedFlushEnd::new(c_end, 2);
  let stream = NetStream::<TokioTcp>::boxed(buffered, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let data = peer.stream(sid).unwrap().data.clone();
          peer.send_response(sid, 200, &[], data, None).unwrap();
          return ScriptControl::FlushAndClose;
        }
        ScriptControl::Continue
      })
      .await;
  });

  let driver_task = tokio::spawn(driver);
  let resp = tokio::time::timeout(
    Duration::from_secs(5),
    conn.send_request(
      Request::post("http://sim.test/flush")
        .unwrap()
        .with_body("must-flush-after-two-pendings"),
    ),
  )
  .await
  .expect("must not stall waiting for flush")
  .expect("request must succeed");

  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    resp.into_body().collect(128).await.unwrap(),
    b"must-flush-after-two-pendings"
  );
  let _ = driver_task.await.unwrap();
  server_task.await.unwrap();
}

// =========================================================================
// 9. it_reads_before_it_looks_at_the_clock
// =========================================================================

#[tokio::test(start_paused = true)]
async fn it_reads_before_it_looks_at_the_clock() {
  // (a) `response_head` = 500 ms, answer arrives at 50 ms, owner polled at 600 ms -> answer arrives!
  {
    let (c_end, s_end) = link(91, Plan::new());
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_response_head(Some(Duration::from_millis(500))));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Send request at t = 0.
    let mut fut = std::pin::pin!(conn.send_request(Request::get("http://sim.test/fast").unwrap()));
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

    // At t = 50 ms, server receives request and writes answer into the link.
    tokio::time::advance(Duration::from_millis(50)).await;
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer
          .send_response(sid, 200, &[], b"on-time".to_vec(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });

    // Do NOT poll owner until t = 600 ms (past the 500 ms response_head timeout!).
    tokio::time::advance(Duration::from_millis(550)).await;
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

    let Poll::Ready(Ok(resp)) = fut.as_mut().poll(&mut cx) else {
      panic!("answer sitting in socket must win over expired response_head clock");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"on-time");
  }

  // (b) Keepalive: PING sent at t = 200 ms, timeout 300 ms (due at 500 ms), PING ACK arrives at 250 ms,
  // owner not polled until t = 600 ms -> connection stays alive!
  {
    let (c_end, s_end) = link(92, Plan::new());
    let opts = Options::client().with_keep_alive(Some(
      KeepAlive::new(Duration::from_millis(200))
        .with_timeout(Duration::from_millis(300))
        .with_while_idle(true),
    ));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake at t = 0.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // At t = 200 ms, client sends keepalive PING.
    tokio::time::advance(Duration::from_millis(200)).await;
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

    // At t = 250 ms, server receives PING and automatically queues & sends PING ACK.
    tokio::time::advance(Duration::from_millis(50)).await;
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert!(!server.pings().is_empty());

    // Do NOT poll owner until t = 600 ms (past the t = 500 ms keepalive timeout!).
    tokio::time::advance(Duration::from_millis(350)).await;
    assert!(
      Pin::new(&mut driver).poll(&mut cx).is_pending(),
      "PING ACK sitting in socket must prevent keepalive timeout"
    );
    assert!(conn.is_open());

    // Follow-up exchange proves the connection is healthy.
    let mut fut = std::pin::pin!(conn.send_request(Request::get("http://sim.test/alive").unwrap()));
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer
          .send_response(sid, 200, &[], b"ok".to_vec(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let Poll::Ready(Ok(resp)) = fut.as_mut().poll(&mut cx) else {
      panic!("connection must remain usable after keepalive read-before-clock");
    };
    assert_eq!(resp.status(), StatusCode::OK);
  }
}

// =========================================================================
// 10. a_request_whose_time_ran_out_in_the_inbox
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_request_whose_time_ran_out_in_the_inbox() {
  let (c_end, s_end) = link(10, Plan::new());
  let trace = c_end.trace();
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake first so we know exact baseline bytes sent.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let sent_before = trace.sent().len();

  // Push request with total_timeout = 200 ms at t = 0.
  let req = Request::post("http://sim.test/expired")
    .unwrap()
    .with_total_timeout(Duration::from_millis(200))
    .with_body("never-sent");
  let mut fut = std::pin::pin!(conn.send_request(req));
  assert!(fut.as_mut().poll(&mut cx).is_pending());

  // Poll owner only after 250 ms.
  tokio::time::advance(Duration::from_millis(250)).await;
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let Poll::Ready(Err(se)) = fut.as_mut().poll(&mut cx) else {
    panic!("expired inbox request must fail");
  };
  let (err, back) = se.into_parts();
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert!(back.is_some());
  assert_eq!(
    trace.sent().len(),
    sent_before,
    "peer must see zero octets of a request that timed out in the inbox"
  );
  assert!(server.streams().is_empty());
}

// =========================================================================
// 11. an_answer_behind_a_failed_write
// =========================================================================

async fn run_413_case(
  with_front_answers: bool,
  close_at: Option<u64>,
) -> (u64, StatusCode, Vec<Vec<u8>>) {
  let mut plan = Plan::new().with_buffer(512 * 1024);
  if let Some(at) = close_at {
    plan = plan.with_close(Side::Right, at);
  }
  let (c_end, s_end) = link(11, plan);
  let limits = CoreLimits::for_server()
    .with_max_concurrent_streams(100)
    .with_connection_window_size(4 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(2 * 1024 * 1024)
    .unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, limits);
    server.set_max_tx_buf(512 * 1024);
    let mut held_front: Vec<StreamId> = Vec::new();
    let mut answered_413 = false;
    server
      .run_script(|peer, ev| {
        match ev {
          PeerEvent::StreamEnded(sid) => {
            if let Some(st) = peer.stream(sid)
              && st.path().is_some_and(|p| p.starts_with("/front/"))
            {
              held_front.push(sid);
            }
          }
          PeerEvent::Data {
            stream_id, total, ..
          } if !answered_413 && total >= 100_000 => {
            answered_413 = true;
            // Put all 300 KB of other answers into tx_buf strictly IN FRONT of the 413 frame.
            for (idx, fsid) in held_front.drain(..).enumerate() {
              peer
                .send_response(fsid, 200, &[], common::pattern(idx + 1, 100 * 1024), None)
                .unwrap();
            }
            peer
              .send_response(stream_id, 413, &[], Vec::new(), None)
              .unwrap();
            return ScriptControl::FlushAndClose;
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let driver_task = tokio::spawn(driver);

  let mut front_tasks = Vec::new();
  if with_front_answers {
    for i in 0..3usize {
      let c = conn.clone();
      front_tasks.push(tokio::spawn(async move {
        let resp = c
          .send_request(Request::get(&format!("http://sim.test/front/{i}")).unwrap())
          .await
          .expect("front answer must arrive");
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect(256 * 1024).await.unwrap()
      }));
    }
    for _ in 0..4 {
      tokio::task::yield_now().await;
    }
  }

  let upload = vec![b'U'; 1024 * 1024];
  let resp = conn
    .send_request(
      Request::post("http://sim.test/upload")
        .unwrap()
        .with_body(upload),
    )
    .await
    .expect("413 answer behind failed write must arrive");
  let status = resp.status();

  let mut front_bodies = Vec::new();
  for h in front_tasks {
    front_bodies.push(h.await.unwrap());
  }

  let _ = driver_task.await.unwrap();
  let report = server_task.await.unwrap();
  (report.total_tx as u64, status, front_bodies)
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_failed_write() {
  // Subcase A: 413 alone, closed cleanly right behind the 413 frame via `Plan::with_close`.
  let (close_at, status_a, _) = run_413_case(false, None).await;
  assert_eq!(status_a, StatusCode::CONTENT_TOO_LARGE);
  let (_, status_a2, _) = run_413_case(false, Some(close_at)).await;
  assert_eq!(status_a2, StatusCode::CONTENT_TOO_LARGE);

  // Subcase B: 300 KB of other answers in front of the 413, closed behind it via `Plan::with_close`.
  let (close_at_b, status_b, bodies_b) = run_413_case(true, None).await;
  assert_eq!(status_b, StatusCode::CONTENT_TOO_LARGE);
  assert_eq!(bodies_b.len(), 3);
  let (_, status_b2, bodies_b2) = run_413_case(true, Some(close_at_b)).await;
  assert_eq!(status_b2, StatusCode::CONTENT_TOO_LARGE);
  for (idx, body) in bodies_b2.iter().enumerate() {
    assert_eq!(body, &common::pattern(idx + 1, 100 * 1024));
  }
}

// =========================================================================
// 12. a_socket_that_takes_little
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_socket_that_takes_little() {
  let (c_end, s_end) = link(12, Plan::new().with_buffer(64 * 1024));
  let trickle = TrickleWriteEnd::new(c_end, 12_345);
  let limits = CoreLimits::for_server()
    .with_connection_window_size(2 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(2 * 1024 * 1024)
    .unwrap();

  let payload = common::pattern(99, 1024 * 1024);
  let expected = payload.clone();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, limits);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let got = peer.stream(sid).unwrap().data.clone();
          assert_eq!(got, expected);
          peer
            .send_response(sid, 200, &[], b"received-1mb".to_vec(), None)
            .unwrap();
          return ScriptControl::FlushAndClose;
        }
        ScriptControl::Continue
      })
      .await;
  });

  let stream = NetStream::<TokioTcp>::boxed(trickle, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let driver_task = tokio::spawn(driver);

  let resp = conn
    .send_request(
      Request::post("http://sim.test/1mb")
        .unwrap()
        .with_body(payload),
    )
    .await
    .expect("1 MB upload over trickle socket");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"received-1mb");
  let _ = driver_task.await.unwrap();
  server_task.await.unwrap();
}

// =========================================================================
// 13. a_driver_that_has_ended_and_is_kept
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_driver_that_has_ended_and_is_kept() {
  let (c_end, s_end) = link(13, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake (let the server read the client's SETTINGS ACK so close is a clean EOF, not a reset).
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Close peer AND put a request in the inbox right as the driver ends.
  let _ = server.close().await;
  drop(server);
  let mut in_inbox =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/at-end").unwrap()));
  assert!(in_inbox.as_mut().poll(&mut cx).is_pending());

  // Poll driver to Ready, and KEEP `driver` alive without dropping it!
  let err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
    .await
    .expect_err("EOF with request open returns Closed");
  assert_eq!(err.kind(), ErrorKind::Closed);

  // Request that lay in the inbox at that moment fails immediately with its request.
  let Poll::Ready(Err(se1)) = in_inbox.as_mut().poll(&mut cx) else {
    panic!("request in inbox at end must resolve immediately");
  };
  let (e1, req1) = se1.into_parts();
  assert_eq!(e1.kind(), ErrorKind::Closed);
  assert_eq!(e1.retry_class(), RetryClass::Unprocessed);
  assert!(req1.is_some());

  // A new send_request while `driver` is still kept fails immediately on its first poll!
  let mut after =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/after-end").unwrap()));
  let Poll::Ready(Err(se2)) = after.as_mut().poll(&mut cx) else {
    panic!("send_request on ended driver must fail immediately on first poll");
  };
  let (e2, req2) = se2.into_parts();
  assert_eq!(e2.kind(), ErrorKind::Closed);
  assert_eq!(e2.retry_class(), RetryClass::Unprocessed);
  assert!(req2.is_some());

  // Polling the kept driver once more returns Ready(Ok(())).
  let second = Pin::new(&mut driver).poll(&mut cx);
  assert!(matches!(second, Poll::Ready(Ok(()))));
  drop(driver);
}

// =========================================================================
// 14. what_the_pool_sees
// =========================================================================

#[tokio::test(start_paused = true)]
async fn what_the_pool_sees() {
  // (a) GOAWAY with an open stream: NotOpen, then Ended ONLY after socket is closed; plus the 3 numbers.
  {
    let (c_end, s_end) = link(141, Plan::new());
    let (flagged, dropped) = DropFlagEnd::new(c_end);
    let limits = CoreLimits::for_server().with_max_concurrent_streams(2);
    let stream = NetStream::<TokioTcp>::boxed(flagged, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    assert_eq!(conn.version(), Version::H2);
    assert!(conn.is_open());
    assert!(conn.poll_change(&mut cx).is_pending());

    // Handshake: server announces max_concurrent_streams = 2.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    assert_eq!(conn.free_streams(), 2);
    assert_eq!(conn.queued(), 0);

    // Open 2 streams + queue 1.
    let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/1").unwrap()));
    let mut r2 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/2").unwrap()));
    let mut r3 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/3").unwrap()));
    let _ = r1.as_mut().poll(&mut cx);
    let _ = r2.as_mut().poll(&mut cx);
    let _ = r3.as_mut().poll(&mut cx);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(conn.free_streams(), 0);
    assert_eq!(conn.queued(), 1);
    assert!(conn.is_open());

    // Server sends GOAWAY(NO_ERROR) -> r3 (queued) fails, r1 & r2 stay open -> NotOpen!
    server.send_goaway(H2Error::NoError, &[]).unwrap();
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    assert!(!conn.is_open());
    assert_eq!(conn.free_streams(), 0);
    assert_eq!(conn.queued(), 0);
    assert_eq!(conn.poll_change(&mut cx), Poll::Ready(Change::NotOpen));
    assert!(conn.poll_change(&mut cx).is_pending());
    assert!(!dropped.load(Ordering::SeqCst), "socket must still be open");

    // Answer r1 and r2 -> driver finishes -> socket drops -> Ended!
    server
      .send_response(StreamId::new(1).unwrap(), 200, &[], b"1".to_vec(), None)
      .unwrap();
    server
      .send_response(StreamId::new(3).unwrap(), 200, &[], b"2".to_vec(), None)
      .unwrap();
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
    assert!(res.is_ok());
    assert_eq!(conn.poll_change(&mut cx), Poll::Ready(Change::Ended));
    assert!(
      dropped.load(Ordering::SeqCst),
      "Ended only after socket is closed"
    );
  }

  // (b) `shutdown` with an open stream: NotOpen, then Ended after socket drop.
  {
    let (c_end, s_end) = link(142, Plan::new());
    let (flagged, dropped) = DropFlagEnd::new(c_end);
    let stream = NetStream::<TokioTcp>::boxed(flagged, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/s").unwrap()));
    let _ = r1.as_mut().poll(&mut cx);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    conn.shutdown();
    let _ = Pin::new(&mut driver).poll(&mut cx);
    assert_eq!(conn.poll_change(&mut cx), Poll::Ready(Change::NotOpen));
    assert!(!dropped.load(Ordering::SeqCst));

    server
      .send_response(StreamId::new(1).unwrap(), 200, &[], b"ok".to_vec(), None)
      .unwrap();
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
    assert!(res.is_ok());
    assert_eq!(conn.poll_change(&mut cx), Poll::Ready(Change::Ended));
    assert!(dropped.load(Ordering::SeqCst));
  }

  // (c) `idle` timeout and failure: Ended only after socket is closed; Ended alone if ended before first poll_change.
  for case in ["idle", "failure", "ended_before_first_poll"] {
    let (c_end, s_end) = link(143, Plan::new());
    let (flagged, dropped) = DropFlagEnd::new(c_end);
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_idle(Some(Duration::from_millis(200))));
    let stream = NetStream::<TokioTcp>::boxed(flagged, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    if case != "ended_before_first_poll" {
      assert!(conn.poll_change(&mut cx).is_pending());
    }
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    match case {
      "idle" => {
        tokio::time::advance(Duration::from_millis(250)).await;
        let res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
        assert!(res.is_ok());
      }
      "failure" => {
        // Send invalid HTTP/2 frame (frame length > max_frame_size on stream 0 SETTINGS ACK with non-zero len).
        server.send_raw(&[0, 0, 1, 0x04, 0x01, 0, 0, 0, 0, 0]);
        step_h2_server(&mut server, |_, _| ScriptControl::Continue);
        let res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
        assert!(res.is_err());
      }
      "ended_before_first_poll" => {
        conn.shutdown();
        let res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
        assert!(res.is_ok());
      }
      _ => {}
    }

    assert!(!conn.is_open());
    assert_eq!(conn.poll_change(&mut cx), Poll::Ready(Change::Ended));
    assert!(
      dropped.load(Ordering::SeqCst),
      "{case}: Ended before socket drop"
    );
  }
}

// =========================================================================
// 16. a_goaway_and_a_refusal_give_the_request_back
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_goaway_and_a_refusal_give_the_request_back() {
  for mode in ["refused_stream", "goaway"] {
    let (c_end, s_end) = link(16, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();

    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      server
        .run_script(|peer, ev| {
          if let PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } = ev
          {
            if mode == "refused_stream" {
              peer
                .reset_stream(stream_id, H2Error::RefusedStream)
                .unwrap();
            } else {
              // GOAWAY with last_stream_id = 0 excludes stream 1.
              peer.send_raw(&raw_goaway(StreamId::ZERO, H2Error::NoError));
              return ScriptControl::FlushAndClose;
            }
          }
          ScriptControl::Continue
        })
        .await;
    });

    let driver_task = tokio::spawn(driver);

    let mut req_trailers = Fields::new();
    req_trailers.append("x-tr-a", b"val-a").unwrap();
    let mut req = Request::post("https://api.example:8443/v1/orders?k=1&b=2")
      .unwrap()
      .with_field("x-custom", "hello")
      .unwrap()
      .with_field("x-secret-mark", "top-secret")
      .unwrap()
      .with_idempotent(true)
      .with_retry(false)
      .with_lane(Lane::Urgent)
      .with_priority(Priority::new(1, true).unwrap())
      .with_total_timeout(Duration::from_secs(12))
      .with_max_body(Some(42_000))
      .with_body(Body::full_with_trailers(
        Bytes::from(b"order-payload".to_vec()),
        req_trailers,
      ));
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-secret-mark")
      .unwrap();

    let err = conn.send_request(req).await.expect_err("must be refused");
    let (error, returned) = err.into_parts();
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    let back = returned.expect("request must be returned whole");

    assert_eq!(back.head().method(), &Method::POST);
    assert_eq!(back.head().authority(), "api.example:8443");
    assert_eq!(back.head().path_and_query(), "/v1/orders?k=1&b=2");
    assert_eq!(
      back.head().fields().get("x-custom"),
      Some(b"hello".as_slice())
    );
    assert_eq!(
      back.head().fields().get("x-secret-mark"),
      Some(b"top-secret".as_slice())
    );
    let secret_line = back
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "x-secret-mark")
      .expect("secret line preserved");
    assert!(
      secret_line.is_sensitive(),
      "sensitive mark must be preserved"
    );
    assert!(back.options().is_idempotent());
    assert!(!back.options().retries());
    assert_eq!(back.options().lane(), Lane::Urgent);
    assert_eq!(
      back.options().priority(),
      Some(Priority::new(1, true).unwrap())
    );
    assert_eq!(
      back.options().total_timeout(),
      Some(Duration::from_secs(12))
    );
    assert_eq!(back.options().max_body(), Some(Some(42_000)));

    let mut body = back.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
      bytes.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(bytes, b"order-payload");
    let tr = body.trailers().expect("trailers preserved");
    assert_eq!(tr.get("x-tr-a"), Some(b"val-a".as_slice()));

    conn.shutdown();
    drop(conn);
    let _ = driver_task.await.unwrap();
    server_task.await.unwrap();
  }
}

// =========================================================================
// 17. a_repeat_after_a_refusal_waits
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_repeat_after_a_refusal_waits() {
  let (c_end, s_end) = link(17, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Request 1 opens on stream 1 and stays open.
  let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/first").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);

  // Request 2 has `after_refusal = true`: must wait until stream 1 ends!
  let mut req2 = Request::get("http://sim.test/retry").unwrap();
  req2.options_mut().set_after_refusal(true);
  let mut r2 = std::pin::pin!(conn.send_request(req2));
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(
    server.streams().len(),
    1,
    "after_refusal request must wait until another stream ends"
  );
  assert_eq!(conn.queued(), 1);

  // Finish stream 1 -> now Request 2 opens and completes!
  server
    .send_response(
      StreamId::new(1).unwrap(),
      200,
      &[],
      b"done-1".to_vec(),
      None,
    )
    .unwrap();
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::StreamEnded(sid) = ev {
      peer
        .send_response(sid, 200, &[], b"done-2".to_vec(), None)
        .unwrap();
    }
    ScriptControl::Continue
  });
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let Poll::Ready(Ok(resp1)) = r1.as_mut().poll(&mut cx) else {
    panic!("r1");
  };
  let Poll::Ready(Ok(resp2)) = r2.as_mut().poll(&mut cx) else {
    panic!("r2");
  };
  assert_eq!(resp1.into_body().collect(64).await.unwrap(), b"done-1");
  assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"done-2");
}

// =========================================================================
// 18. gathered_answers_do_not_close_the_window
// =========================================================================

#[tokio::test(start_paused = true)]
async fn gathered_answers_do_not_close_the_window() {
  let (c_end, s_end) = link(18, Plan::new().with_buffer(256 * 1024));
  let limits = CoreLimits::for_server().with_max_concurrent_streams(64);
  let one_mib = 1024 * 1024;

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, limits);
    let mut pending: Vec<StreamId> = Vec::new();
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          pending.push(sid);
          if pending.len() == 20 {
            // Interleave 1 MiB bodies across all 20 streams simultaneously so none finishes
            // before all 20 have delivered > 19 MiB total (far exceeding the 8 MiB connection window).
            for &s in &pending {
              peer.send_response_head(s, 200, &[], false).unwrap();
            }
            let chunk_size = 64 * 1024;
            let num_chunks = one_mib / chunk_size;
            for c in 0..num_chunks {
              let end = c + 1 == num_chunks;
              for (idx, &s) in pending.iter().enumerate() {
                let byte = (idx as u8).wrapping_add(c as u8);
                peer.push_data(s, vec![byte; chunk_size], end);
              }
            }
          }
        }
        ScriptControl::Continue
      })
      .await;
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let driver_task = tokio::spawn(driver);

  let mut tasks = Vec::with_capacity(20);
  for i in 0..20usize {
    let c = conn.clone();
    tasks.push(tokio::spawn(async move {
      let resp = tokio::time::timeout(
        Duration::from_secs(60),
        c.send_request(Request::get(&format!("http://sim.test/big/{i}")).unwrap()),
      )
      .await
      .expect("20 x 1 MiB answers must not deadlock connection window")
      .expect("response ok");
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(one_mib).await.unwrap();
      assert_eq!(body.len(), one_mib);
      // Verify first and last chunks match interleaved byte pattern.
      let chunk_size = 64 * 1024;
      for c_idx in 0..(one_mib / chunk_size) {
        let expected = (i as u8).wrapping_add(c_idx as u8);
        assert_eq!(body[c_idx * chunk_size], expected);
        assert_eq!(body[(c_idx + 1) * chunk_size - 1], expected);
      }
    }));
  }

  for t in tasks {
    t.await.unwrap();
  }

  conn.shutdown();
  drop(conn);
  let res = driver_task.await.unwrap();
  assert!(res.is_ok(), "driver failed: {res:?}");
  server_task.await.unwrap();
}

// =========================================================================
// 19. too_large_until_bodies_stream
// =========================================================================

#[tokio::test(start_paused = true)]
async fn too_large_until_bodies_stream() {
  let one_mib_plus_one = 1024 * 1024 + 1;
  let (c_end, s_end) = link(19, Plan::new().with_buffer(256 * 1024));
  let limits = CoreLimits::for_server().with_max_concurrent_streams(64);

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, limits);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer.stream(sid).unwrap().path().unwrap_or("").to_owned();
          match path.as_str() {
            "/too-big-announced" => {
              let cl = one_mib_plus_one.to_string();
              peer
                .send_response_head(sid, 200, &[("content-length", cl.as_str())], false)
                .unwrap();
              peer.push_data(sid, vec![b'A'; one_mib_plus_one], false);
            }
            "/too-big-streamed" => {
              // Keep `end_stream = false` on the crossing frame so the stream is still open
              // when the client rejects the 1 MiB + 1 octet body and sends `RST_STREAM(CANCEL)`.
              peer.send_response_head(sid, 200, &[], false).unwrap();
              peer.push_data(sid, vec![b'B'; one_mib_plus_one], false);
            }
            _ => {
              peer
                .send_response(sid, 200, &[], b"neighbour-ok".to_vec(), None)
                .unwrap();
            }
          }
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  let opts = Options::client().with_limits(Limits::client().with_max_body_bytes(Some(1024 * 1024)));
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let c1 = conn.clone();
  let c2 = conn.clone();
  let c3 = conn.clone();
  let c4 = conn.clone();

  let (r_ann, r_str, r_n1, r_n2) = tokio::join!(
    c1.send_request(Request::get("http://sim.test/too-big-announced").unwrap()),
    c2.send_request(Request::get("http://sim.test/too-big-streamed").unwrap()),
    c3.send_request(Request::get("http://sim.test/n1").unwrap()),
    c4.send_request(Request::get("http://sim.test/n2").unwrap()),
  );

  let Err(ann_err) = r_ann else {
    panic!("announced must fail with Refused(Body)");
  };
  assert_eq!(ann_err.error().kind(), ErrorKind::Refused(Limit::Body));
  assert_eq!(ann_err.error().retry_class(), RetryClass::Unknown);
  let ann_head = ann_err
    .error()
    .head()
    .expect("announced error must carry response head");
  assert_eq!(ann_head.status(), StatusCode::OK);

  let str_err = match r_str {
    Err(se) => se.into_parts().0,
    Ok(resp) => resp
      .into_body()
      .collect(2 * 1024 * 1024)
      .await
      .expect_err("streamed oversized body must fail with Refused(Body)"),
  };
  assert_eq!(str_err.kind(), ErrorKind::Refused(Limit::Body));
  assert_eq!(str_err.retry_class(), RetryClass::Unknown);

  for res in [r_n1, r_n2] {
    let resp = res.expect("neighbour must succeed");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"neighbour-ok");
  }

  conn.shutdown();
  drop(conn);
  let drv_res = driver_task.await.unwrap();
  assert!(drv_res.is_ok(), "driver stays healthy: {drv_res:?}");
  let report = server_task.await.unwrap();
  let cancels = report
    .streams
    .values()
    .filter(|s| s.reset_code == Some(H2Error::Cancel))
    .count();
  assert_eq!(
    cancels, 2,
    "both oversized streams must be reset with CANCEL"
  );
}

// =========================================================================
// 21. how_the_driver_ends
// =========================================================================

#[tokio::test(start_paused = true)]
async fn how_the_driver_ends() {
  // 1. `shutdown()` -> Ok(())
  {
    let (c_end, s_end) = link(210, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    conn.shutdown();
    assert!(driver.await.is_ok());
    srv.await.unwrap();
  }

  // 2. `idle` timeout -> Ok(())
  {
    let (c_end, s_end) = link(211, Plan::new());
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_idle(Some(Duration::from_millis(150))));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    assert!(driver.await.is_ok());
    srv.await.unwrap();
  }

  // 3. Last handle dropped -> Ok(())
  {
    let (c_end, s_end) = link(212, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    drop(conn);
    assert!(driver.await.is_ok());
    srv.await.unwrap();
  }

  // 4. Transport EOF while idle -> Ok(())
  {
    let (c_end, mut s_end) = link(213, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    s_end.close().await.unwrap();
    drop(s_end);
    assert!(driver.await.is_ok());
  }

  // 5. Transport reset while idle -> Ok(())
  {
    let (c_end, s_end) = link(214, Plan::new().with_reset(Side::Left, 1));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    drop(s_end);
    assert!(driver.await.is_ok());
  }

  // 6. Transport EOF while a request is open -> Err(Closed)
  {
    let (c_end, s_end) = link(215, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, ev| {
        if matches!(ev, PeerEvent::StreamEnded(_)) {
          return ScriptControl::FlushAndClose;
        }
        ScriptControl::Continue
      })
      .await;
    });
    let req = tokio::spawn(async move {
      conn
        .send_request(Request::get("http://sim.test/eof").unwrap())
        .await
    });
    let err = driver.await.expect_err("EOF while request open must fail");
    assert_eq!(err.kind(), ErrorKind::Closed);
    assert!(req.await.unwrap().is_err());
    srv.await.unwrap();
  }

  // 7. Transport reset while a request is open -> Err(Closed | Io)
  {
    let (c_end, s_end) = link(216, Plan::new().with_reset(Side::Left, 200));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    let req = tokio::spawn(async move {
      conn
        .send_request(
          Request::post("http://sim.test/rst")
            .unwrap()
            .with_body(vec![b'x'; 512]),
        )
        .await
    });
    let err = driver
      .await
      .expect_err("reset while request open must fail");
    assert!(matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io));
    assert!(req.await.unwrap().is_err());
    srv.await.unwrap();
  }

  // 8. Peer protocol error -> Err(Protocol)
  {
    let (c_end, mut s_end) = link(217, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    // Invalid SETTINGS ACK with non-zero payload length (1).
    s_end
      .write_all(&[0, 0, 1, 0x04, 0x01, 0, 0, 0, 0, 0])
      .await
      .unwrap();
    s_end.flush().await.unwrap();
    let err = driver.await.expect_err("protocol error must fail");
    assert_eq!(err.kind(), ErrorKind::Protocol);
  }

  // 9. Handshake timeout -> Err(Timeout(Handshake))
  {
    let (c_end, _s_end) = link(218, Plan::new());
    let opts = Options::client().with_handshake(Some(Duration::from_millis(100)));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let err = driver.await.expect_err("handshake timeout must fail");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
  }

  // 10. Keepalive timeout -> Err(Timeout(KeepAlive))
  {
    let (c_end, s_end) = link(219, Plan::new());
    let opts = Options::client().with_keep_alive(Some(
      KeepAlive::new(Duration::from_millis(100))
        .with_timeout(Duration::from_millis(100))
        .with_while_idle(true),
    ));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      // Complete handshake then stop reading so keepalive PING gets no ACK.
      s.run_script(|peer, ev| {
        if matches!(ev, PeerEvent::SettingsAck) {
          peer.set_stop_reading(true);
        }
        ScriptControl::Continue
      })
      .await;
    });
    let err = driver.await.expect_err("keepalive timeout must fail");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
    srv.abort();
  }

  // 11. Connection write timeout -> Err(Timeout(Write))
  {
    let (c_end, _s_end) = link(
      220,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(10)),
    );
    let opts = Options::client()
      .with_handshake(None)
      .with_timeouts(Timeouts::client().with_write(Some(Duration::from_millis(100))));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let err = driver.await.expect_err("write timeout must fail");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
  }
}

// =========================================================================
// 22. against_hyper (on tokio)
// =========================================================================

#[tokio::test]
async fn against_hyper() {
  common::run_against_hyper::<TokioNet, _, _>(|driver| {
    let task = tokio::spawn(driver);
    async move { task.await.expect("driver task") }
  })
  .await;
}

// =========================================================================
// Exact peer window probe helper (catches even a 1-byte unread window leak)
// =========================================================================

struct ProbeState {
  conn_win: u32,
  stream_win: u32,
  probe_stream: Option<StreamId>,
  verified_conn: bool,
  verified_stream: bool,
}

impl ProbeState {
  fn new(opts: &Options) -> Self {
    Self {
      conn_win: opts.connection_window(),
      stream_win: opts.stream_window(),
      probe_stream: None,
      verified_conn: false,
      verified_stream: false,
    }
  }

  /// Handles `/__probe_*` requests on `peer`. Returns `true` if `ev` was consumed as a probe.
  fn handle(&mut self, peer: &mut H2Server, ev: &PeerEvent) -> bool {
    let PeerEvent::StreamEnded(sid) = *ev else {
      return false;
    };
    let path = peer
      .stream(sid)
      .and_then(|s| s.path())
      .unwrap_or("")
      .to_owned();
    match path.as_str() {
      "/__probe_sync" | "/__probe_conn_sync" => {
        peer.send_response(sid, 200, &[], Vec::new(), None).unwrap();
        true
      }
      "/__probe_conn" => {
        let avail = peer.conn().conn_send_window_available();
        let threshold = self.conn_win / 4;
        if avail >= self.conn_win {
          peer.send_response(sid, 200, &[], Vec::new(), None).unwrap();
        } else {
          let gap = self.conn_win - avail;
          assert!(
            gap < threshold,
            "peer connection window leaked: avail={avail}, init={}, gap={gap} >= threshold={threshold}",
            self.conn_win
          );
          let pad = (threshold - gap) as usize;
          peer
            .send_response(sid, 200, &[], vec![0x55u8; pad], None)
            .unwrap();
        }
        true
      }
      "/__probe_stream_open" => {
        let avail = peer.conn().conn_send_window_available();
        assert!(
          avail >= self.conn_win,
          "peer connection window not whole after threshold probe: avail={avail}, expected >= {}",
          self.conn_win
        );
        self.verified_conn = true;
        let st = (self.stream_win / 4).max(1) as usize;
        peer.send_response_head(sid, 200, &[], false).unwrap();
        peer.push_data(sid, vec![0xAAu8; st], false);
        self.probe_stream = Some(sid);
        true
      }
      "/__probe_stream_check" => {
        let psid = self.probe_stream.take().expect("probe stream open");
        let stream_avail = peer
          .conn()
          .stream(psid)
          .expect("probe stream active")
          .send_window_available();
        assert!(
          stream_avail >= self.stream_win,
          "peer stream window not whole: avail={stream_avail}, expected >= {}",
          self.stream_win
        );
        self.verified_stream = true;
        peer.push_data(psid, Vec::new(), true);
        peer.send_response(sid, 200, &[], Vec::new(), None).unwrap();
        true
      }
      _ => false,
    }
  }

  fn assert_verified(&self) {
    assert!(self.verified_conn, "connection window probe did not run");
    assert!(self.verified_stream, "stream window probe did not run");
  }
}

async fn assert_windows_whole(conn: &ClientConnection, opts: &Options) {
  let conn_threshold = (opts.connection_window() / 4) as usize;
  let stream_threshold = (opts.stream_window() / 4).max(1) as usize;

  // Let any in-flight `Released` commands reach the owner before syncing with the peer.
  for _ in 0..4 {
    tokio::task::yield_now().await;
  }

  let r0 = conn
    .send_request(Request::get("http://sim.test/__probe_sync").unwrap())
    .await
    .expect("probe sync");
  assert!(r0.into_body().collect(64).await.unwrap().is_empty());

  let r1 = conn
    .send_request(Request::get("http://sim.test/__probe_conn").unwrap())
    .await
    .expect("probe conn");
  let _ = r1.into_body().collect(conn_threshold).await.unwrap();

  let r2 = conn
    .send_request(Request::get("http://sim.test/__probe_conn_sync").unwrap())
    .await
    .expect("probe conn sync");
  assert!(r2.into_body().collect(64).await.unwrap().is_empty());

  let r3 = conn
    .send_request(Request::get("http://sim.test/__probe_stream_open").unwrap())
    .await
    .expect("probe stream open");
  let mut probe_body = r3.into_body();
  let mut got = 0usize;
  while got < stream_threshold {
    let chunk = probe_body
      .data()
      .await
      .expect("probe chunk")
      .expect("probe ok");
    got += chunk.len();
  }
  assert_eq!(got, stream_threshold);

  // Sync so the stream credit `WINDOW_UPDATE` arrives at the peer before checking it.
  let r4 = conn
    .send_request(Request::get("http://sim.test/__probe_sync").unwrap())
    .await
    .expect("probe stream sync");
  assert!(r4.into_body().collect(64).await.unwrap().is_empty());

  let r5 = conn
    .send_request(Request::get("http://sim.test/__probe_stream_check").unwrap())
    .await
    .expect("probe stream check");
  assert!(r5.into_body().collect(64).await.unwrap().is_empty());

  assert!(probe_body.data().await.is_none());
}

struct CountWaker(AtomicUsize);

impl CountWaker {
  fn new() -> (Waker, Arc<Self>) {
    let c = Arc::new(Self(AtomicUsize::new(0)));
    (Waker::from(Arc::clone(&c)), c)
  }

  fn get(&self) -> usize {
    self.0.load(Ordering::SeqCst)
  }

  fn reset(&self) {
    self.0.store(0, Ordering::SeqCst);
  }
}

impl Wake for CountWaker {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

/// Deterministic streaming [`BodySource`] generating `total` bytes in `chunk_size` slices.
struct PatternSource {
  stream_gen: common::ByteStream,
  remaining: usize,
  chunk_size: usize,
  sent: Arc<AtomicUsize>,
}

impl PatternSource {
  fn new(seed: usize, total: usize, chunk_size: usize, sent: Arc<AtomicUsize>) -> Self {
    Self {
      stream_gen: common::ByteStream::new(seed),
      remaining: total,
      chunk_size,
      sent,
    }
  }
}

impl BodySource for PatternSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let n = self.remaining.min(self.chunk_size);
    let mut buf = vec![0u8; n];
    self.stream_gen.fill(&mut buf);
    self.remaining -= n;
    self.sent.fetch_add(n, Ordering::SeqCst);
    Poll::Ready(Some(Ok(Bytes::from(buf))))
  }
}

// =========================================================================
// 23. every_way_of_reading (property + explicit 10 MB)
// =========================================================================

struct ReadCase {
  seed: u64,
  size: usize,
  chunk_cut: usize,
  with_cl: bool,
  with_trailers: bool,
  read_mode: u8,
  read_buf_len: usize,
  use_cuts: bool,
}

async fn run_read_case(case: ReadCase) {
  let ReadCase {
    seed,
    size,
    chunk_cut,
    with_cl,
    with_trailers,
    read_mode,
    read_buf_len,
    use_cuts,
  } = case;
  let mut plan = Plan::new().with_buffer(256 * 1024);
  if use_cuts {
    plan = plan.with_cuts();
  }
  let (c_end, s_end) = link(seed, plan);
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut probe = ProbeState::new(&opts_srv);
    let mut stream_gen = common::ByteStream::new(seed as usize);
    let mut active_sid: Option<StreamId> = None;
    let mut remaining = size;
    let cut = chunk_cut.max(1);

    let refill =
      |peer: &mut H2Server, sid: StreamId, rem: &mut usize, sgen: &mut common::ByteStream| {
        while *rem > 0 && peer.queued_out_bytes(sid) < 512 * 1024 {
          let n = (*rem).min(cut);
          let mut buf = vec![0u8; n];
          sgen.fill(&mut buf);
          *rem -= n;
          let is_last = *rem == 0;
          peer.push_data(sid, buf, is_last && !with_trailers);
          if is_last && with_trailers {
            peer.push_trailers(sid, vec![("x-done".to_owned(), format!("len-{size}"))]);
          }
        }
      };

    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        match ev {
          PeerEvent::StreamEnded(sid) => {
            let cl_str = size.to_string();
            let hdrs: Vec<(&str, &str)> = if with_cl {
              vec![("content-length", cl_str.as_str())]
            } else {
              Vec::new()
            };
            let empty_no_tr = size == 0 && !with_trailers;
            peer
              .send_response_head(sid, 200, &hdrs, empty_no_tr)
              .unwrap();
            if !empty_no_tr {
              active_sid = Some(sid);
              if size == 0 {
                peer.push_trailers(sid, vec![("x-done".to_owned(), format!("len-{size}"))]);
              } else {
                refill(peer, sid, &mut remaining, &mut stream_gen);
              }
            }
          }
          PeerEvent::WindowUpdate { .. } => {
            if let Some(sid) = active_sid {
              refill(peer, sid, &mut remaining, &mut stream_gen);
            }
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let resp = conn
    .send_request(Request::get("http://sim.test/read").unwrap())
    .await
    .expect("read head");
  assert_eq!(resp.status(), StatusCode::OK);
  let mut body = resp.into_body();
  let mut verifier = common::ByteStream::new(seed as usize);
  let mut got = 0usize;

  match read_mode % 4 {
    0 => {
      while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("data chunk");
        verifier.verify(&chunk);
        got += chunk.len();
      }
      assert_eq!(got, size);
      if with_trailers {
        let tr = body.trailers().expect("trailers present");
        assert_eq!(tr.get("x-done"), Some(format!("len-{size}").as_bytes()));
      }
    }
    1 => {
      let mut buf = vec![0u8; read_buf_len.max(1)];
      loop {
        let n = body.read(&mut buf).await.expect("read ok");
        if n == 0 {
          break;
        }
        verifier.verify(&buf[..n]);
        got += n;
      }
      assert_eq!(got, size);
      if with_trailers {
        let tr = body.trailers().expect("trailers present");
        assert_eq!(tr.get("x-done"), Some(format!("len-{size}").as_bytes()));
      }
    }
    2 => {
      let vec = body.collect(size + 1024).await.expect("collect ok");
      assert_eq!(vec.len(), size);
      verifier.verify(&vec);
    }
    _ => {
      let mut buf = vec![0u8; read_buf_len.max(1)];
      let mut step = 0usize;
      while got < size / 2 {
        if step.is_multiple_of(2) {
          match body.data().await {
            Some(Ok(chunk)) => {
              verifier.verify(&chunk);
              got += chunk.len();
            }
            Some(Err(err)) => panic!("mixed data err: {err:?}"),
            None => break,
          }
        } else {
          let n = body.read(&mut buf).await.expect("mixed read ok");
          if n == 0 {
            break;
          }
          verifier.verify(&buf[..n]);
          got += n;
        }
        step += 1;
      }
      let rest = body
        .collect(size - got + 1024)
        .await
        .expect("mixed collect");
      verifier.verify(&rest);
      got += rest.len();
      assert_eq!(got, size);
    }
  }

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  let drv = driver_task.await.unwrap();
  assert!(drv.is_ok(), "driver ok: {drv:?}");
  server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_way_of_reading() {
  use proptest::{
    prelude::*,
    strategy::ValueTree,
    test_runner::{Config, TestRunner},
  };

  let strategy = (
    prop_oneof![
      Just(0usize),
      Just(1usize),
      Just(16_383usize),
      Just(16_384usize),
      Just(16_385usize),
      Just(40_960usize),
      Just(65_535usize),
      0usize..=200_000usize,
    ],
    1usize..=20_000usize,
    any::<bool>(),
    any::<bool>(),
    0u8..4u8,
    1usize..=8_192usize,
    any::<bool>(),
  );

  let mut runner = TestRunner::new(Config {
    cases: 32,
    ..Config::default()
  });
  let mut cases = Vec::new();
  for idx in 0..32u64 {
    let val = strategy.new_tree(&mut runner).unwrap().current();
    cases.push((10_000 + idx, val));
  }

  for (seed, (size, chunk_cut, with_cl, with_trailers, read_mode, read_buf_len, use_cuts)) in cases
  {
    run_read_case(ReadCase {
      seed,
      size,
      chunk_cut,
      with_cl,
      with_trailers,
      read_mode,
      read_buf_len,
      use_cuts,
    })
    .await;
  }

  // Explicit 10 MB body cases across `data`, `read`, `collect`, and a mixture.
  const TEN_MB: usize = 10 * 1024 * 1024;
  for (idx, (mode, with_cl, with_tr)) in [
    (0u8, true, true),
    (1u8, false, true),
    (2u8, true, false),
    (3u8, false, false),
  ]
  .into_iter()
  .enumerate()
  {
    run_read_case(ReadCase {
      seed: 20_000 + idx as u64,
      size: TEN_MB,
      chunk_cut: 16_384,
      with_cl,
      with_trailers: with_tr,
      read_mode: mode,
      read_buf_len: 13_337,
      use_cuts: false,
    })
    .await;
  }
}

// =========================================================================
// 24. both_ways_at_once (on tokio over http-sim)
// =========================================================================

#[tokio::test(start_paused = true)]
async fn both_ways_at_once() {
  const FIFTY_MB: usize = 50 * 1024 * 1024;
  const SIDE_STREAMS: usize = 20;
  const SIDE_LEN: usize = 64 * 1024;
  const UP_SEED: usize = 0x5011;
  const DOWN_SEED: usize = 0x5022;

  let (c_end, s_end) = link(24, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(2 * 1024 * 1024)
    .with_stream_window(512 * 1024)
    .with_max_stream_window(1024 * 1024);
  let opts_srv = opts.clone();
  let srv_limits = CoreLimits::for_server()
    .with_max_concurrent_streams(64)
    .with_connection_window_size(4 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(1024 * 1024)
    .unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, srv_limits);
    server.set_max_tx_buf(256 * 1024);
    let mut probe = ProbeState::new(&opts_srv);
    let mut duplex_sid: Option<StreamId> = None;
    let mut up_verifier = common::ByteStream::new(UP_SEED);
    let mut up_received = 0usize;
    let mut up_done = false;
    let mut down_gen = common::ByteStream::new(DOWN_SEED);
    let mut down_remaining = FIFTY_MB;
    let mut sides_done = 0usize;

    let refill_down =
      |peer: &mut H2Server, sid: StreamId, rem: &mut usize, sgen: &mut common::ByteStream| {
        while *rem > 0 && peer.queued_out_bytes(sid) < 1024 * 1024 {
          let n = (*rem).min(64 * 1024);
          let mut buf = vec![0u8; n];
          sgen.fill(&mut buf);
          *rem -= n;
          peer.push_data(sid, buf, *rem == 0);
        }
      };

    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        match ev {
          PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } => {
            let path = peer
              .stream(stream_id)
              .and_then(|s| s.path())
              .unwrap_or("")
              .to_owned();
            if path == "/duplex" {
              duplex_sid = Some(stream_id);
              peer.send_response_head(stream_id, 200, &[], false).unwrap();
              refill_down(peer, stream_id, &mut down_remaining, &mut down_gen);
            }
          }
          PeerEvent::Data {
            stream_id,
            end_stream,
            ..
          } => {
            if duplex_sid == Some(stream_id) {
              let chunk = peer.take_stream_data(stream_id);
              up_verifier.verify(&chunk);
              up_received += chunk.len();
              if end_stream {
                assert_eq!(up_received, FIFTY_MB);
                up_done = true;
              }
              refill_down(peer, stream_id, &mut down_remaining, &mut down_gen);
            }
          }
          PeerEvent::StreamEnded(sid) => {
            if duplex_sid == Some(sid) {
              if !up_done {
                let chunk = peer.take_stream_data(sid);
                up_verifier.verify(&chunk);
                up_received += chunk.len();
                assert_eq!(up_received, FIFTY_MB);
                up_done = true;
              }
            } else {
              let path = peer
                .stream(sid)
                .and_then(|s| s.path())
                .unwrap_or("")
                .to_owned();
              if let Some(idx_str) = path.strip_prefix("/side/") {
                let idx: usize = idx_str.parse().unwrap_or(0);
                let data = peer.take_stream_data(sid);
                assert_eq!(data.len(), SIDE_LEN);
                common::ByteStream::new(3000 + idx).verify(&data);
                let mut resp = vec![0u8; SIDE_LEN];
                common::ByteStream::new(4000 + idx).fill(&mut resp);
                peer.send_response(sid, 200, &[], resp, None).unwrap();
                sides_done += 1;
              }
            }
          }
          PeerEvent::WindowUpdate { .. } => {
            if let Some(sid) = duplex_sid {
              refill_down(peer, sid, &mut down_remaining, &mut down_gen);
            }
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    assert!(up_done, "server must receive complete 50 MB upload");
    assert_eq!(down_remaining, 0, "server must queue complete 50 MB down");
    assert_eq!(sides_done, SIDE_STREAMS);
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let (mut tx, up_body) = Body::channel(128 * 1024);
  let duplex_req = Request::post("http://sim.test/duplex")
    .unwrap()
    .with_body(up_body);

  let c_down = conn.clone();
  let down_task = tokio::spawn(async move {
    let resp = c_down.send_request(duplex_req).await.expect("duplex head");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut verifier = common::ByteStream::new(DOWN_SEED);
    let mut got = 0usize;
    while let Some(chunk) = body.data().await {
      let chunk = chunk.expect("duplex down chunk");
      verifier.verify(&chunk);
      got += chunk.len();
    }
    assert_eq!(got, FIFTY_MB);
  });

  let up_task = tokio::spawn(async move {
    let mut stream_gen = common::ByteStream::new(UP_SEED);
    let mut sent = 0usize;
    while sent < FIFTY_MB {
      let n = (FIFTY_MB - sent).min(64 * 1024);
      let mut buf = vec![0u8; n];
      stream_gen.fill(&mut buf);
      tx.send(Bytes::from(buf)).await.expect("duplex up send");
      sent += n;
    }
    tx.finish(None);
  });

  let mut side_tasks = Vec::with_capacity(SIDE_STREAMS);
  for i in 0..SIDE_STREAMS {
    let c = conn.clone();
    side_tasks.push(tokio::spawn(async move {
      let mut payload = vec![0u8; SIDE_LEN];
      common::ByteStream::new(3000 + i).fill(&mut payload);
      let resp = c
        .send_request(
          Request::post(&format!("http://sim.test/side/{i}"))
            .unwrap()
            .with_body(payload),
        )
        .await
        .expect("side head");
      assert_eq!(resp.status(), StatusCode::OK);
      let got = resp.into_body().collect(SIDE_LEN).await.expect("side body");
      assert_eq!(got.len(), SIDE_LEN);
      common::ByteStream::new(4000 + i).verify(&got);
    }));
  }

  down_task.await.unwrap();
  up_task.await.unwrap();
  for t in side_tasks {
    t.await.unwrap();
  }

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  let drv_res = driver_task.await.unwrap();
  assert!(drv_res.is_ok(), "duplex driver ok: {drv_res:?}");
  server_task.await.unwrap();
}

// =========================================================================
// 25. slow_readers_hold_only_themselves
// =========================================================================

#[tokio::test(start_paused = true)]
async fn slow_readers_hold_only_themselves() {
  const STREAM_WIN: u32 = 64 * 1024;
  const CONN_WIN: u32 = 4 * 1024 * 1024;
  const BODY_LEN: usize = 256 * 1024;

  let (c_end, s_end) = link(25, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_stream_window(STREAM_WIN)
    .with_connection_window(CONN_WIN)
    .with_max_stream_window(CONN_WIN / 2)
    .with_max_concurrent_streams(128)
    .with_timeouts(Timeouts::client().with_body(None));
  let opts_srv = opts.clone();
  let srv_limits = CoreLimits::for_server().with_max_concurrent_streams(128);

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, srv_limits);
    server.set_max_tx_buf(256 * 1024);
    let mut probe = ProbeState::new(&opts_srv);
    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          if let Some(seed_str) = path
            .strip_prefix("/slow/")
            .or_else(|| path.strip_prefix("/fast/"))
          {
            let seed: usize = seed_str.parse().unwrap_or(0);
            let mut body = vec![0u8; BODY_LEN];
            common::ByteStream::new(seed).fill(&mut body);
            peer.send_response(sid, 200, &[], body, None).unwrap();
          }
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  // Open 50 slow responses and hold all 50 unread.
  let mut slow_resps = Vec::with_capacity(50);
  for i in 0..50usize {
    let resp = conn
      .send_request(Request::get(&format!("http://sim.test/slow/{i}")).unwrap())
      .await
      .expect("slow head");
    assert_eq!(resp.status(), StatusCode::OK);
    slow_resps.push((i, resp));
  }

  // Open 50 fast responses while all 50 slow bodies remain unread: all 50 fast must finish!
  let mut fast_tasks = Vec::with_capacity(50);
  for i in 0..50usize {
    let c = conn.clone();
    fast_tasks.push(tokio::spawn(async move {
      let seed = 1000 + i;
      let resp = tokio::time::timeout(
        Duration::from_secs(30),
        c.send_request(Request::get(&format!("http://sim.test/fast/{seed}")).unwrap()),
      )
      .await
      .expect("fast head must not stall behind slow readers")
      .expect("fast ok");
      let got = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect(BODY_LEN))
        .await
        .expect("fast body must finish while slow readers hold their streams")
        .expect("fast collect");
      assert_eq!(got.len(), BODY_LEN);
      common::ByteStream::new(seed).verify(&got);
    }));
  }

  for t in fast_tasks {
    t.await.unwrap();
    assert!(
      conn.stats().unread() <= u64::from(CONN_WIN),
      "unread octets {} exceeded connection_window {CONN_WIN}",
      conn.stats().unread()
    );
  }

  // Now read all 50 slow bodies and verify every byte arrives cleanly.
  let mut slow_tasks = Vec::with_capacity(50);
  for (i, resp) in slow_resps {
    slow_tasks.push(tokio::spawn(async move {
      let got = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect(BODY_LEN))
        .await
        .expect("slow body must finish once read")
        .expect("slow collect");
      assert_eq!(got.len(), BODY_LEN);
      common::ByteStream::new(i).verify(&got);
    }));
  }
  for t in slow_tasks {
    t.await.unwrap();
  }

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  let drv = driver_task.await.unwrap();
  assert!(drv.is_ok(), "driver ok: {drv:?}");
  server_task.await.unwrap();
}

// =========================================================================
// 26. windows_are_whole_at_the_end
// =========================================================================

#[tokio::test(start_paused = true)]
async fn windows_are_whole_at_the_end() {
  let (c_end, s_end) = link(26, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut probe = ProbeState::new(&opts_srv);
    let mut peer_reset_sid: Option<StreamId> = None;
    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          match path.as_str() {
            "/inline" => {
              peer
                .send_response(sid, 200, &[], vec![b'I'; 8_192], None)
                .unwrap();
            }
            "/stream-grow" => {
              peer
                .send_response(sid, 200, &[], vec![b'G'; 300_000], None)
                .unwrap();
            }
            "/drop-early" | "/over-limit" => {
              peer
                .send_response(sid, 200, &[], vec![b'D'; 200_000], None)
                .unwrap();
            }
            "/peer-reset" => {
              peer.send_response_head(sid, 200, &[], false).unwrap();
              peer.push_data(sid, vec![b'R'; 50_000], false);
              peer_reset_sid = Some(sid);
            }
            "/peer-reset-now" => {
              if let Some(psid) = peer_reset_sid.take() {
                peer.reset_stream(psid, H2Error::InternalError).unwrap();
              }
              peer.send_response(sid, 200, &[], Vec::new(), None).unwrap();
            }
            _ => {
              peer
                .send_response(sid, 200, &[], b"ok".to_vec(), None)
                .unwrap();
            }
          }
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  // 1. Inline
  let r = conn
    .send_request(Request::get("http://sim.test/inline").unwrap())
    .await
    .unwrap();
  assert_eq!(r.into_body().collect(16_384).await.unwrap().len(), 8_192);

  // 2. Streamed (> stream_window, growing window)
  let r = conn
    .send_request(Request::get("http://sim.test/stream-grow").unwrap())
    .await
    .unwrap();
  let mut b = r.into_body();
  let mut total = 0usize;
  while let Some(c) = b.data().await {
    total += c.unwrap().len();
  }
  assert_eq!(total, 300_000);

  // 3. Dropped unread + dropped mid-read
  let r = conn
    .send_request(Request::get("http://sim.test/drop-early").unwrap())
    .await
    .unwrap();
  drop(r);

  let r = conn
    .send_request(Request::get("http://sim.test/drop-early").unwrap())
    .await
    .unwrap();
  let mut b = r.into_body();
  let _ = b.data().await.unwrap().unwrap();
  drop(b);

  // 4. Over collect limit
  let r = conn
    .send_request(Request::get("http://sim.test/over-limit").unwrap())
    .await
    .unwrap();
  let err = r.into_body().collect(30_000).await.unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Refused(Limit::Collect));

  // 5. Peer reset mid-body (read one chunk first, leave unread bytes, then peer resets stream).
  let r = conn
    .send_request(Request::get("http://sim.test/peer-reset").unwrap())
    .await
    .unwrap();
  let mut b = r.into_body();
  let first_chunk = b.data().await.unwrap().unwrap();
  assert!(!first_chunk.is_empty());
  let trig = conn
    .send_request(Request::get("http://sim.test/peer-reset-now").unwrap())
    .await
    .unwrap();
  assert!(trig.into_body().collect(64).await.unwrap().is_empty());
  let _ = b.collect(100_000).await.unwrap_err();

  // Exact verification of BOTH peer windows after every scenario above.
  assert_windows_whole(&conn, &opts).await;

  conn.shutdown();
  drop(conn);
  let drv = driver_task.await.unwrap();
  assert!(drv.is_ok(), "driver ok: {drv:?}");
  server_task.await.unwrap();
}

// =========================================================================
// 27. a_body_that_nobody_wants
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_body_that_nobody_wants() {
  let (c_end, s_end) = link(27, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(64 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut probe = ProbeState::new(&opts_srv);
    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          if path.starts_with("/unwanted/") {
            peer.send_response_head(sid, 200, &[], false).unwrap();
            // Send 256 KiB without ending the stream so dropping at any point forces CANCEL.
            peer.push_data(sid, vec![b'U'; 256 * 1024], false);
          }
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
    server.into_report()
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  // Point 1: drop `SendRequest` after head + data arrived in `Reply`, before polling it out.
  {
    let mut fut =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/unwanted/reply").unwrap()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    tokio::time::sleep(Duration::from_millis(10)).await;
  }

  // Point 2: drop `Response` immediately without touching body.
  {
    let resp = conn
      .send_request(Request::get("http://sim.test/unwanted/head").unwrap())
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(resp);
  }

  // Point 3: drop `Body` after reading one chunk via `data()`.
  {
    let resp = conn
      .send_request(Request::get("http://sim.test/unwanted/data").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let _ = body.data().await.unwrap().unwrap();
    drop(body);
  }

  // Point 4: drop `Body` after partial `read()`.
  {
    let resp = conn
      .send_request(Request::get("http://sim.test/unwanted/read").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut small = [0u8; 100];
    let n = body.read(&mut small).await.unwrap();
    assert_eq!(n, 100);
    drop(body);
  }

  // Point 5: drop `collect()` future while active in the owner.
  {
    let resp = conn
      .send_request(Request::get("http://sim.test/unwanted/collect").unwrap())
      .await
      .unwrap();
    let mut col = std::pin::pin!(resp.into_body().collect(512 * 1024));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(col.as_mut().poll(&mut cx).is_pending());
    tokio::time::sleep(Duration::from_millis(10)).await;
  }

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  let drv = driver_task.await.unwrap();
  assert!(drv.is_ok(), "driver ok: {drv:?}");
  let report = server_task.await.unwrap();
  let cancels = report
    .streams
    .values()
    .filter(|s| {
      s.path().is_some_and(|p| p.starts_with("/unwanted/")) && s.reset_code == Some(H2Error::Cancel)
    })
    .count();
  assert_eq!(cancels, 5, "all 5 abandoned bodies must send CANCEL");
}

// =========================================================================
// 28. collect_costs_two_wakeups
// =========================================================================

#[tokio::test(start_paused = true)]
async fn collect_costs_two_wakeups() {
  let (c_end, s_end) = link(28, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client();
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::new(s_end);
  server.set_max_tx_buf(256 * 1024);
  let mut drv_cx = Context::from_waker(Waker::noop());

  // Handshake.
  let _ = Pin::new(&mut driver).poll(&mut drv_cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut drv_cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Case A: 500 KB (non-power-of-two 500,000 bytes) with content-length -> exactly 2 wakeups,
  // one vector allocated with exact capacity 500,000 that never grows.
  {
    const LEN: usize = 500_000;
    let payload = common::pattern(281, LEN);
    let (waker, wakes) = CountWaker::new();
    let mut cx = Context::from_waker(&waker);

    let mut req = std::pin::pin!(conn.send_request(Request::get("http://sim.test/500k").unwrap()));
    assert!(req.as_mut().poll(&mut cx).is_pending());
    assert_eq!(wakes.get(), 0);

    // Owner sends request; server answers head + first 32 KiB.
    let _ = Pin::new(&mut driver).poll(&mut drv_cx);
    let first = payload[..32_768].to_vec();
    let cl = LEN.to_string();
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer
          .send_response_head(sid, 200, &[("content-length", cl.as_str())], false)
          .unwrap();
        peer.push_data(sid, first.clone(), false);
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut drv_cx);
    assert_eq!(wakes.get(), 1, "head arrival must wake caller once");

    let Poll::Ready(Ok(resp)) = req.as_mut().poll(&mut cx) else {
      panic!("500 KB head must be ready");
    };
    let mut col = std::pin::pin!(resp.into_body().collect(1024 * 1024));
    assert!(col.as_mut().poll(&mut cx).is_pending());
    assert_eq!(wakes.get(), 1, "submitting Collect must not wake caller");

    // Owner accepts `Collect` and reserves exact 500,000 bytes.
    let _ = Pin::new(&mut driver).poll(&mut drv_cx);
    assert_eq!(wakes.get(), 1);

    // Server streams the remaining 467,232 bytes in multiple frames + END_STREAM.
    let sid = StreamId::new(1).unwrap();
    let mut off = 32_768usize;
    while off < LEN {
      let end_off = (off + 64 * 1024).min(LEN);
      server.push_data(sid, payload[off..end_off].to_vec(), end_off == LEN);
      off = end_off;
      step_h2_server(&mut server, |_, _| ScriptControl::Continue);
      let _ = Pin::new(&mut driver).poll(&mut drv_cx);
      step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    }

    assert_eq!(
      wakes.get(),
      2,
      "500 KB collect must wake caller twice total"
    );
    let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
      panic!("500 KB collect must be ready");
    };
    assert_eq!(got.len(), LEN);
    assert_eq!(
      got.capacity(),
      LEN,
      "collector vector must be allocated once at exact size and never grow"
    );
    assert_eq!(got, payload);
  }

  // Case B: 40 KB arriving whole with its head -> exactly 1 wakeup total.
  {
    const LEN: usize = 40 * 1024;
    let payload = common::pattern(282, LEN);
    let (waker, wakes) = CountWaker::new();
    let mut cx = Context::from_waker(&waker);

    let mut req = std::pin::pin!(conn.send_request(Request::get("http://sim.test/40k").unwrap()));
    assert!(req.as_mut().poll(&mut cx).is_pending());
    wakes.reset();

    let _ = Pin::new(&mut driver).poll(&mut drv_cx);
    let body_clone = payload.clone();
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev {
        peer
          .send_response(sid, 200, &[], body_clone.clone(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut drv_cx);
    assert_eq!(
      wakes.get(),
      1,
      "40 KB whole with head must wake caller once"
    );

    let Poll::Ready(Ok(resp)) = req.as_mut().poll(&mut cx) else {
      panic!("40 KB head must be ready");
    };
    let mut col = std::pin::pin!(resp.into_body().collect(64 * 1024));
    let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
      panic!("40 KB whole with head must complete on first collect poll");
    };
    assert_eq!(got, payload);
    assert_eq!(
      wakes.get(),
      1,
      "40 KB whole with head must cost 1 wakeup total"
    );
  }

  // Verify windows whole via the running driver + server.
  let opts_srv = opts.clone();
  let server_task = tokio::spawn(async move {
    let mut probe = ProbeState::new(&opts_srv);
    server
      .run_script(|peer, ev| {
        let _ = probe.handle(peer, &ev);
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });
  let driver_task = tokio::spawn(driver);
  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  assert!(driver_task.await.unwrap().is_ok());
  server_task.await.unwrap();
}

// =========================================================================
// 29. limits_are_exact
// =========================================================================

#[tokio::test(start_paused = true)]
async fn limits_are_exact() {
  let (c_end, s_end) = link(29, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut probe = ProbeState::new(&opts_srv);
    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        if let PeerEvent::StreamEnded(sid) = ev {
          let path = peer
            .stream(sid)
            .and_then(|s| s.path())
            .unwrap_or("")
            .to_owned();
          if let Some(rest) = path.strip_prefix("/exact/") {
            let mut parts = rest.split('/');
            let n: usize = parts.next().unwrap_or("0").parse().unwrap_or(0);
            let with_cl = parts.next() == Some("cl");
            let cl_str = n.to_string();
            let hdrs: Vec<(&str, &str)> = if with_cl {
              vec![("content-length", cl_str.as_str())]
            } else {
              Vec::new()
            };
            peer
              .send_response(sid, 200, &hdrs, common::pattern(n + 7, n), None)
              .unwrap();
          }
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  for n in [1usize, 4_096usize, 40_000usize] {
    for tag in ["cl", "nocl"] {
      let url = format!("http://sim.test/exact/{n}/{tag}");
      let expected = common::pattern(n + 7, n);

      // n - 1 -> Refused(Collect)
      let resp = conn
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      let err = resp.into_body().collect(n - 1).await.unwrap_err();
      assert_eq!(
        err.kind(),
        ErrorKind::Refused(Limit::Collect),
        "n={n} {tag}: n-1 must fail Refused(Collect)"
      );

      // n -> Ok
      let resp = conn
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      let got = resp.into_body().collect(n).await.expect("n must succeed");
      assert_eq!(got, expected);

      // n + 1 -> Ok
      let resp = conn
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      let got = resp
        .into_body()
        .collect(n + 1)
        .await
        .expect("n+1 must succeed");
      assert_eq!(got, expected);
    }
  }

  // Also n = 0 with limit 0 and 1.
  for tag in ["cl", "nocl"] {
    let url = format!("http://sim.test/exact/0/{tag}");
    for lim in [0usize, 1usize] {
      let resp = conn
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      assert!(resp.into_body().collect(lim).await.unwrap().is_empty());
    }
  }

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  assert!(driver_task.await.unwrap().is_ok());
  server_task.await.unwrap();
}

// =========================================================================
// 30. a_channel_moves_by_itself
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_channel_moves_by_itself() {
  const TEN_MB: usize = 10 * 1024 * 1024;
  const SEED: usize = 0xC100;

  let (c_end, s_end) = link(30, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();
  let srv_limits = CoreLimits::for_server()
    .with_connection_window_size(2 * 1024 * 1024)
    .unwrap()
    .with_initial_window_size(512 * 1024)
    .unwrap();

  let (up_done_tx, up_done_rx) = tokio::sync::oneshot::channel::<usize>();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, srv_limits);
    let mut probe = ProbeState::new(&opts_srv);
    let mut verifier = common::ByteStream::new(SEED);
    let mut received = 0usize;
    let mut up_sid: Option<StreamId> = None;
    let mut done_tx = Some(up_done_tx);

    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        match ev {
          PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } => {
            if peer.stream(stream_id).and_then(|s| s.path()) == Some("/ch-10m") {
              up_sid = Some(stream_id);
              // Send response head + initial data right away; caller will NOT read it yet!
              peer.send_response_head(stream_id, 200, &[], false).unwrap();
              peer.push_data(stream_id, vec![b'R'; 32 * 1024], false);
            }
          }
          PeerEvent::Data {
            stream_id,
            end_stream,
            ..
          } if up_sid == Some(stream_id) => {
            let chunk = peer.take_stream_data(stream_id);
            verifier.verify(&chunk);
            received += chunk.len();
            if end_stream {
              if let Some(tx) = done_tx.take() {
                let _ = tx.send(received);
              }
              peer.push_data(stream_id, b"done".to_vec(), true);
            }
          }
          PeerEvent::StreamEnded(sid) if up_sid == Some(sid) => {
            if let Some(tx) = done_tx.take() {
              let chunk = peer.take_stream_data(sid);
              verifier.verify(&chunk);
              received += chunk.len();
              let _ = tx.send(received);
              peer.push_data(sid, b"done".to_vec(), true);
            }
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let (mut tx, body) = Body::channel(128 * 1024);
  let resp = conn
    .send_request(
      Request::post("http://sim.test/ch-10m")
        .unwrap()
        .with_body(body),
    )
    .await
    .expect("head arrives immediately");
  assert_eq!(resp.status(), StatusCode::OK);

  // Hold `resp` completely UNREAD while sending all 10 MB through `BodySender`.
  let mut stream_gen = common::ByteStream::new(SEED);
  let mut sent = 0usize;
  while sent < TEN_MB {
    let n = (TEN_MB - sent).min(64 * 1024);
    let mut buf = vec![0u8; n];
    stream_gen.fill(&mut buf);
    tx.send(Bytes::from(buf)).await.expect("send 10 MB");
    sent += n;
  }
  tx.finish(None);

  let server_got = tokio::time::timeout(Duration::from_secs(30), up_done_rx)
    .await
    .expect("all 10 MB must arrive while response body stays unread")
    .unwrap();
  assert_eq!(server_got, TEN_MB);

  // Now read the response body to completion.
  let resp_bytes = resp.into_body().collect(64 * 1024).await.unwrap();
  assert!(resp_bytes.ends_with(b"done"));

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  assert!(driver_task.await.unwrap().is_ok());
  server_task.await.unwrap();
}

// =========================================================================
// 31. a_source_moves_with_its_reader
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_source_moves_with_its_reader() {
  const TWO_MB: usize = 2 * 1024 * 1024;
  const SEED: usize = 0x5100;

  let (c_end, s_end) = link(31, Plan::new().with_buffer(256 * 1024));
  let opts = Options::client()
    .with_connection_window(512 * 1024)
    .with_stream_window(128 * 1024)
    .with_max_stream_window(256 * 1024);
  let opts_srv = opts.clone();
  let server_received = Arc::new(AtomicUsize::new(0));
  let server_received_srv = Arc::clone(&server_received);

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    let mut probe = ProbeState::new(&opts_srv);
    let mut verifier = common::ByteStream::new(SEED);
    let mut up_sid: Option<StreamId> = None;
    let mut done_sent = false;

    server
      .run_script(|peer, ev| {
        if probe.handle(peer, &ev) {
          return ScriptControl::Continue;
        }
        match ev {
          PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } => {
            if peer.stream(stream_id).and_then(|s| s.path()) == Some("/src-2m") {
              up_sid = Some(stream_id);
              peer.send_response_head(stream_id, 200, &[], false).unwrap();
            }
          }
          PeerEvent::Data {
            stream_id,
            end_stream,
            ..
          } if up_sid == Some(stream_id) => {
            let chunk = peer.take_stream_data(stream_id);
            verifier.verify(&chunk);
            server_received_srv.fetch_add(chunk.len(), Ordering::SeqCst);
            if end_stream && !done_sent {
              done_sent = true;
              peer.push_data(stream_id, b"src-done".to_vec(), true);
            }
          }
          PeerEvent::StreamEnded(sid) if up_sid == Some(sid) => {
            let chunk = peer.take_stream_data(sid);
            if !chunk.is_empty() {
              verifier.verify(&chunk);
              server_received_srv.fetch_add(chunk.len(), Ordering::SeqCst);
            }
            if !done_sent {
              done_sent = true;
              peer.push_data(sid, b"src-done".to_vec(), true);
            }
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    probe.assert_verified();
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let produced = Arc::new(AtomicUsize::new(0));
  let source = PatternSource::new(SEED, TWO_MB, 16 * 1024, Arc::clone(&produced));
  let resp = conn
    .send_request(
      Request::post("http://sim.test/src-2m")
        .unwrap()
        .with_body(Body::from_source(Box::new(source))),
    )
    .await
    .expect("head arrives");
  assert_eq!(resp.status(), StatusCode::OK);

  // Hold `resp` unread: once the pump's channel buffer drains, no further chunks are polled.
  tokio::time::sleep(Duration::from_millis(50)).await;
  let paused_at = server_received.load(Ordering::SeqCst);
  tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(
    server_received.load(Ordering::SeqCst),
    paused_at,
    "source upload must stall while nobody polls the response body"
  );
  assert!(
    paused_at < TWO_MB,
    "2 MB upload must not finish without polling response body (got {paused_at})"
  );

  // Reading the response body drives the pump until the whole 2 MB upload finishes.
  let got = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect(64 * 1024))
    .await
    .expect("reading body must drive pump to completion")
    .expect("collect ok");
  assert_eq!(got, b"src-done");
  assert_eq!(server_received.load(Ordering::SeqCst), TWO_MB);
  assert_eq!(produced.load(Ordering::SeqCst), TWO_MB);

  assert_windows_whole(&conn, &opts).await;
  conn.shutdown();
  drop(conn);
  assert!(driver_task.await.unwrap().is_ok());
  server_task.await.unwrap();
}

// =========================================================================
// 32. a_source_that_fails
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_source_that_fails() {
  use std::{error::Error as StdError, sync::Mutex};

  struct FailGate {
    armed: Arc<AtomicBool>,
    waker: Arc<Mutex<Option<Waker>>>,
  }

  struct FailingSource {
    chunks_left: usize,
    gate: Option<FailGate>,
  }

  impl BodySource for FailingSource {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.chunks_left > 0 {
        self.chunks_left -= 1;
        return Poll::Ready(Some(Ok(Bytes::from(vec![b'F'; 8 * 1024]))));
      }
      if let Some(gate) = &self.gate
        && !gate.armed.load(Ordering::SeqCst)
      {
        *gate.waker.lock().unwrap() = Some(cx.waker().clone());
        if !gate.armed.load(Ordering::SeqCst) {
          return Poll::Pending;
        }
      }
      Poll::Ready(Some(Err(Error::new(ErrorKind::Io, RetryClass::Unknown))))
    }
  }

  for after_head in [false, true] {
    let (c_end, s_end) = link(32, Plan::new());
    let (data_seen_tx, data_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      let mut seen_tx = Some(data_seen_tx);
      server
        .run_script(|peer, ev| {
          match ev {
            PeerEvent::Headers {
              stream_id,
              is_trailers: false,
              ..
            } if after_head => {
              peer.send_response_head(stream_id, 200, &[], false).unwrap();
            }
            PeerEvent::Data { .. } => {
              if let Some(tx) = seen_tx.take() {
                let _ = tx.send(());
              }
            }
            _ => {}
          }
          ScriptControl::Continue
        })
        .await;
      server.into_report()
    });

    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let driver_task = tokio::spawn(driver);

    let armed = Arc::new(AtomicBool::new(false));
    let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
    let gate = Some(FailGate {
      armed: Arc::clone(&armed),
      waker: Arc::clone(&waker_slot),
    });
    let req = Request::post("http://sim.test/fail-src")
      .unwrap()
      .with_body(Body::from_source(Box::new(FailingSource {
        chunks_left: 2,
        gate,
      })));

    let err = if after_head {
      let resp = conn.send_request(req).await.expect("head arrives first");
      data_seen_rx.await.unwrap();
      armed.store(true, Ordering::SeqCst);
      if let Some(w) = waker_slot.lock().unwrap().take() {
        w.wake();
      }
      resp
        .into_body()
        .collect(64 * 1024)
        .await
        .expect_err("failing source after head must fail body")
    } else {
      let arm_task = tokio::spawn({
        let armed = Arc::clone(&armed);
        let waker_slot = Arc::clone(&waker_slot);
        async move {
          data_seen_rx.await.unwrap();
          armed.store(true, Ordering::SeqCst);
          if let Some(w) = waker_slot.lock().unwrap().take() {
            w.wake();
          }
        }
      });
      let err = conn
        .send_request(req)
        .await
        .expect_err("failing source before head must fail request")
        .into_parts()
        .0;
      arm_task.await.unwrap();
      err
    };
    assert_eq!(err.kind(), ErrorKind::BodySource);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert!(
      StdError::source(&err).is_some(),
      "source error must be preserved on BodySource failure"
    );

    conn.shutdown();
    drop(conn);
    assert!(driver_task.await.unwrap().is_ok());
    let report = server_task.await.unwrap();
    let s1 = report.streams.get(&StreamId::new(1).unwrap()).expect("s1");
    assert_eq!(s1.reset_code, Some(H2Error::Cancel));
    assert!(
      !s1.end_stream,
      "peer must never see END_STREAM on a failed source (after_head={after_head})"
    );
  }
}

// =========================================================================
// 33. a_sender_that_is_dropped
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_sender_that_is_dropped() {
  for after_head in [false, true] {
    let (c_end, s_end) = link(33, Plan::new());
    let (data_seen_tx, data_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      let mut seen_tx = Some(data_seen_tx);
      server
        .run_script(|peer, ev| {
          match ev {
            PeerEvent::Headers {
              stream_id,
              is_trailers: false,
              ..
            } if after_head => {
              peer.send_response_head(stream_id, 200, &[], false).unwrap();
            }
            PeerEvent::Data { .. } => {
              if let Some(tx) = seen_tx.take() {
                let _ = tx.send(());
              }
            }
            _ => {}
          }
          ScriptControl::Continue
        })
        .await;
      server.into_report()
    });

    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let driver_task = tokio::spawn(driver);

    let (mut tx, body) = Body::channel(64 * 1024);
    let req = Request::post("http://sim.test/drop-tx")
      .unwrap()
      .with_body(body);

    let err = if after_head {
      let resp = conn.send_request(req).await.expect("head arrives");
      tx.send(Bytes::from(vec![b'D'; 8 * 1024])).await.unwrap();
      data_seen_rx.await.unwrap();
      drop(tx);
      resp
        .into_body()
        .collect(64 * 1024)
        .await
        .expect_err("dropped sender must fail body")
    } else {
      let req_task = tokio::spawn({
        let c = conn.clone();
        async move { c.send_request(req).await }
      });
      tx.send(Bytes::from(vec![b'D'; 8 * 1024])).await.unwrap();
      data_seen_rx.await.unwrap();
      drop(tx);
      req_task
        .await
        .unwrap()
        .expect_err("dropped sender must fail request")
        .into_parts()
        .0
    };
    assert_eq!(err.kind(), ErrorKind::BodySource);
    assert_eq!(err.retry_class(), RetryClass::Unknown);

    conn.shutdown();
    drop(conn);
    assert!(driver_task.await.unwrap().is_ok());
    let report = server_task.await.unwrap();
    let s1 = report.streams.get(&StreamId::new(1).unwrap()).expect("s1");
    assert_eq!(s1.reset_code, Some(H2Error::Cancel));
    assert!(
      !s1.end_stream,
      "peer must never see END_STREAM when BodySender is dropped (after_head={after_head})"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn dropped_sender_resets_while_backpressured_without_write_timeout() {
  const ONE_MIB: usize = 1024 * 1024;
  let (c_end, s_end) = link(331, Plan::new().with_buffer(256 * 1024));
  let (shut_tx, shut_rx) = tokio::sync::oneshot::channel::<()>();
  let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

  let srv_limits = CoreLimits::for_server()
    .with_connection_window_size(65_535)
    .unwrap()
    .with_initial_window_size(65_535)
    .unwrap();

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::with_limits(s_end, srv_limits);
    // Never release inbound DATA so the peer stream window stays shut at 0.
    server.set_auto_release(false);
    let mut shut_tx = Some(shut_tx);
    let mut cancel_tx = Some(cancel_tx);
    let mut received = 0usize;
    server
      .run_script(|_peer, ev| {
        match ev {
          PeerEvent::Data { len, .. } => {
            received += len;
            if received >= 65_535
              && let Some(tx) = shut_tx.take()
            {
              let _ = tx.send(());
            }
          }
          PeerEvent::Reset {
            code: H2Error::Cancel,
            ..
          } => {
            if let Some(tx) = cancel_tx.take() {
              let _ = tx.send(());
            }
          }
          _ => {}
        }
        ScriptControl::Continue
      })
      .await;
    server.into_report()
  });

  // Disable `Wait::Write` so only channel failure detection can reclaim the slot.
  let opts = Options::client().with_timeouts(Timeouts::client().with_write(None).with_idle(None));
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let (mut tx, body) = Body::channel(64 * 1024);
  let req_task = tokio::spawn({
    let c = conn.clone();
    async move {
      c.send_request(
        Request::post("http://sim.test/backpressured-drop")
          .unwrap()
          .with_body(body),
      )
      .await
    }
  });

  // Push a 1 MiB chunk so the engine fills the 65,535-byte peer stream window and retains
  // > 32 KiB queued (`wants == false`, so `feed` stops pulling chunks).
  tx.send(Bytes::from(vec![b'B'; ONE_MIB])).await.unwrap();
  tokio::time::timeout(Duration::from_secs(5), shut_rx)
    .await
    .expect("peer stream window must fill to 0")
    .unwrap();
  assert_eq!(conn.stats().open(), 1);

  // Drop the sender without `finish()` while the peer does nothing.
  drop(tx);

  // `RST_STREAM(CANCEL)` must arrive immediately and `stats().open()` must fall to 0.
  tokio::time::timeout(Duration::from_secs(5), cancel_rx)
    .await
    .expect("dropped sender under backpressure must send RST_STREAM(CANCEL)")
    .unwrap();
  let err = tokio::time::timeout(Duration::from_secs(5), req_task)
    .await
    .expect("request future must resolve after sender drop")
    .unwrap()
    .expect_err("request must fail with BodySource")
    .into_parts()
    .0;
  assert_eq!(err.kind(), ErrorKind::BodySource);
  assert_eq!(err.retry_class(), RetryClass::Unknown);
  for _ in 0..8 {
    if conn.stats().open() == 0 {
      break;
    }
    tokio::task::yield_now().await;
  }
  assert_eq!(
    conn.stats().open(),
    0,
    "open stream count must drop to 0 while peer stays quiet"
  );

  conn.shutdown();
  drop(conn);
  assert!(driver_task.await.unwrap().is_ok());
  let report = server_task.await.unwrap();
  let s1 = report.streams.get(&StreamId::new(1).unwrap()).expect("s1");
  assert_eq!(s1.reset_code, Some(H2Error::Cancel));
  assert!(!s1.end_stream);
}

// =========================================================================
// 34. the_answer_comes_first
// =========================================================================

#[tokio::test(start_paused = true)]
async fn the_answer_comes_first() {
  for with_rst_no_error in [true, false] {
    for resp_len in [4 * 1024usize, 40 * 1024usize] {
      let expected_resp = common::pattern(resp_len + usize::from(with_rst_no_error), resp_len);
      let resp_for_srv = expected_resp.clone();
      let upload_total = 200 * 1024usize;
      let expected_up = common::pattern(340 + resp_len, upload_total);

      let (c_end, s_end) = link(34, Plan::new().with_buffer(256 * 1024));
      let opts = Options::client()
        .with_connection_window(512 * 1024)
        .with_stream_window(128 * 1024)
        .with_max_stream_window(256 * 1024);
      let opts_srv = opts.clone();

      let server_task = tokio::spawn(async move {
        let mut server = H2Server::new(s_end);
        let mut probe = ProbeState::new(&opts_srv);
        let mut answered = false;
        server
          .run_script(|peer, ev| {
            if probe.handle(peer, &ev) {
              return ScriptControl::Continue;
            }
            if let PeerEvent::Data {
              stream_id, total, ..
            } = ev
              && !answered
              && total >= 32 * 1024
            {
              answered = true;
              peer
                .send_response(stream_id, 200, &[], resp_for_srv.clone(), None)
                .unwrap();
              if with_rst_no_error {
                assert_eq!(peer.queued_out_bytes(stream_id), 0);
                peer.reset_stream(stream_id, H2Error::NoError).unwrap();
              }
            }
            ScriptControl::Continue
          })
          .await;
        probe.assert_verified();
        server.into_report()
      });

      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
      let driver_task = tokio::spawn(driver);

      let (mut tx, body) = Body::channel(64 * 1024);
      let req_task = tokio::spawn({
        let c = conn.clone();
        async move {
          c.send_request(
            Request::post("http://sim.test/early")
              .unwrap()
              .with_body(body),
          )
          .await
        }
      });

      // Send initial 32 KiB so the server answers mid-upload.
      tx.send(Bytes::from(expected_up[..32 * 1024].to_vec()))
        .await
        .unwrap();

      let resp = req_task.await.unwrap().expect("early answer must arrive");
      assert_eq!(resp.status(), StatusCode::OK);
      let got_resp = resp.into_body().collect(64 * 1024).await.unwrap();
      assert_eq!(got_resp, expected_resp);

      if with_rst_no_error {
        tokio::time::timeout(Duration::from_secs(5), tx.closed())
          .await
          .expect("RST_STREAM(NO_ERROR) must resolve BodySender::closed()");
        assert_eq!(
          tx.send(Bytes::from(b"after-stop".to_vec())).await,
          Err(Closed)
        );
      } else {
        // Without RST_STREAM(NO_ERROR), the upload continues to completion cleanly.
        let mut off = 32 * 1024;
        while off < upload_total {
          let end = (off + 32 * 1024).min(upload_total);
          tx.send(Bytes::from(expected_up[off..end].to_vec()))
            .await
            .expect("upload continues cleanly");
          off = end;
        }
        tx.finish(None);
      }

      assert_windows_whole(&conn, &opts).await;
      conn.shutdown();
      drop(conn);
      assert!(driver_task.await.unwrap().is_ok());
      let report = server_task.await.unwrap();
      let s1 = report.streams.get(&StreamId::new(1).unwrap()).expect("s1");
      if !with_rst_no_error {
        assert_eq!(s1.reset_code, None, "upload must finish without reset");
        assert!(s1.end_stream, "server must receive END_STREAM of upload");
        assert_eq!(s1.data, expected_up);
      }
    }
  }
}

// =========================================================================
// 35. a_request_comes_back_or_not
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_request_comes_back_or_not() {
  struct StaticSource(Option<Bytes>);

  impl BodySource for StaticSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      Poll::Ready(self.0.take().map(Ok))
    }
  }

  // 1. Refused by inbox push (`Full` and `Closed`): BOTH channel and source come back whole!
  {
    let (c_end, _s_end) = link(351, Plan::new());
    let opts = Options::client().with_max_queued(1);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut cx = Context::from_waker(Waker::noop());

    // Fill the single inbox slot without polling the driver.
    {
      let mut blocker =
        std::pin::pin!(conn.send_request(Request::get("http://sim.test/fill").unwrap()));
      assert!(blocker.as_mut().poll(&mut cx).is_pending());

      // Channel refused by Full push -> comes back and stays usable.
      let (mut tx, body) = Body::channel(1024);
      let err = conn
        .send_request(
          Request::post("http://sim.test/full-ch")
            .unwrap()
            .with_body(body),
        )
        .await
        .expect_err("full ch");
      let (e, back) = err.into_parts();
      assert_eq!(e.kind(), ErrorKind::PoolFull);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      let back = back.expect("channel comes back on Full push");
      tx.send(Bytes::from(b"still-works".to_vec())).await.unwrap();
      tx.finish(None);
      assert_eq!(back.into_body().collect(64).await.unwrap(), b"still-works");

      // Source refused by Full push -> comes back untouched!
      let err = conn
        .send_request(
          Request::post("http://sim.test/full-src")
            .unwrap()
            .with_body(Body::from_source(Box::new(StaticSource(Some(
              Bytes::from(b"src-intact".to_vec()),
            ))))),
        )
        .await
        .expect_err("full src");
      let (e, back) = err.into_parts();
      assert_eq!(e.kind(), ErrorKind::PoolFull);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      let back = back.expect("source comes back on Full push");
      assert_eq!(back.into_body().collect(64).await.unwrap(), b"src-intact");
    }

    // Closed inbox -> BOTH channel and source come back!
    drop(driver);

    let (mut tx2, body2) = Body::channel(1024);
    let (e, back) = conn
      .send_request(
        Request::post("http://sim.test/closed-ch")
          .unwrap()
          .with_body(body2),
      )
      .await
      .expect_err("closed ch")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Closed);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    let back = back.expect("channel comes back on Closed push");
    tx2.send(Bytes::from(b"c2".to_vec())).await.unwrap();
    tx2.finish(None);
    assert_eq!(back.into_body().collect(64).await.unwrap(), b"c2");

    let (e, back) = conn
      .send_request(
        Request::post("http://sim.test/closed-src")
          .unwrap()
          .with_body(Body::from_source(Box::new(StaticSource(Some(
            Bytes::from(b"s2".to_vec()),
          ))))),
      )
      .await
      .expect_err("closed src")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Closed);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    let back = back.expect("source comes back on Closed push");
    assert_eq!(back.into_body().collect(64).await.unwrap(), b"s2");
  }

  // 2. Refused by the engine (`shutdown` while draining): channel comes back, source does NOT.
  {
    let (c_end, s_end) = link(352, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Keep one stream open so `shutdown` moves engine to `Draining` (not `Closed`).
    {
      let mut open =
        std::pin::pin!(conn.send_request(Request::get("http://sim.test/hold").unwrap()));
      assert!(open.as_mut().poll(&mut cx).is_pending());
      let _ = Pin::new(&mut driver).poll(&mut cx);
      step_h2_server(&mut server, |_, _| ScriptControl::Continue);
      conn.shutdown();
      let _ = Pin::new(&mut driver).poll(&mut cx);

      let (mut tx, ch_body) = Body::channel(1024);
      let mut ch_req = std::pin::pin!(
        conn.send_request(
          Request::post("http://sim.test/eng-ch")
            .unwrap()
            .with_body(ch_body),
        )
      );
      let mut src_req = std::pin::pin!(
        conn.send_request(Request::post("http://sim.test/eng-src").unwrap().with_body(
          Body::from_source(Box::new(StaticSource(Some(Bytes::from(
            b"no-back".to_vec(),
          ))))),
        ))
      );
      assert!(ch_req.as_mut().poll(&mut cx).is_pending());
      assert!(src_req.as_mut().poll(&mut cx).is_pending());
      let _ = Pin::new(&mut driver).poll(&mut cx);

      let Poll::Ready(Err(ch_se)) = ch_req.as_mut().poll(&mut cx) else {
        panic!("engine must refuse ch_req");
      };
      let (e, back) = ch_se.into_parts();
      assert_eq!(e.kind(), ErrorKind::ShutDown);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      let back = back.expect("channel refused by engine before chunk comes back");
      tx.send(Bytes::from(b"eng-ok".to_vec())).await.unwrap();
      tx.finish(None);
      assert_eq!(back.into_body().collect(64).await.unwrap(), b"eng-ok");

      let Poll::Ready(Err(src_se)) = src_req.as_mut().poll(&mut cx) else {
        panic!("engine must refuse src_req");
      };
      let (e, back) = src_se.into_parts();
      assert_eq!(e.kind(), ErrorKind::ShutDown);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      assert!(
        back.is_none(),
        "source pump already created on push acceptance: does not come back on engine refusal"
      );
    }
    drop(driver);
  }

  // 3. Refused by REFUSED_STREAM and GOAWAY(0): channel before chunk -> back; channel after
  // chunk -> None; source (before or after) -> None.
  for mode in ["refused_stream", "goaway"] {
    for case in ["ch_before", "ch_after", "src_before", "src_after"] {
      let (c_end, s_end) = link(353, Plan::new());
      let server_task = tokio::spawn(async move {
        let mut server = H2Server::new(s_end);
        let mut acted = false;
        server
          .run_script(|peer, ev| {
            let trigger = match case {
              "ch_after" | "src_after" => matches!(ev, PeerEvent::Data { .. }),
              _ => matches!(
                ev,
                PeerEvent::Headers {
                  is_trailers: false,
                  ..
                }
              ),
            };
            if trigger && !acted {
              acted = true;
              let sid = match ev {
                PeerEvent::Headers { stream_id, .. } | PeerEvent::Data { stream_id, .. } => {
                  stream_id
                }
                _ => unreachable!(),
              };
              if mode == "refused_stream" {
                peer.reset_stream(sid, H2Error::RefusedStream).unwrap();
              } else {
                peer.send_raw(&raw_goaway(StreamId::ZERO, H2Error::NoError));
                return ScriptControl::FlushAndClose;
              }
            }
            ScriptControl::Continue
          })
          .await;
      });

      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
      let driver_task = tokio::spawn(driver);

      let mut keep_tx = None;
      let body = match case {
        "ch_before" => {
          let (tx, b) = Body::channel(1024);
          keep_tx = Some(tx);
          b
        }
        "ch_after" => {
          let (mut tx, b) = Body::channel(1024);
          tx.send(Bytes::from(b"chunk-1".to_vec())).await.unwrap();
          keep_tx = Some(tx);
          b
        }
        "src_before" => {
          struct NeverReady;
          impl BodySource for NeverReady {
            fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
              Poll::Pending
            }
          }
          Body::from_source(Box::new(NeverReady))
        }
        _ => {
          struct OneChunkThenPending(Option<Bytes>);
          impl BodySource for OneChunkThenPending {
            fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
              match self.0.take() {
                Some(b) => Poll::Ready(Some(Ok(b))),
                None => Poll::Pending,
              }
            }
          }
          Body::from_source(Box::new(OneChunkThenPending(Some(Bytes::from(
            b"src-chunk-1".to_vec(),
          )))))
        }
      };

      let err = conn
        .send_request(
          Request::post("http://sim.test/refuse")
            .unwrap()
            .with_body(body),
        )
        .await
        .expect_err("must be refused");
      let (e, back) = err.into_parts();
      assert_eq!(e.retry_class(), RetryClass::Unprocessed, "{mode}/{case}");

      if case == "ch_before" {
        let back = back.expect("channel before first chunk must come back");
        let mut tx = keep_tx.take().unwrap();
        tx.send(Bytes::from(b"retried".to_vec())).await.unwrap();
        tx.finish(None);
        assert_eq!(back.into_body().collect(64).await.unwrap(), b"retried");
      } else {
        assert!(
          back.is_none(),
          "{mode}/{case}: request must not come back once chunk taken or pump started"
        );
      }

      conn.shutdown();
      drop(conn);
      let _ = driver_task.await.unwrap();
      server_task.await.unwrap();
    }
  }
}

// =========================================================================
// 36. a_reader_that_does_not_wait_has_time
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_reader_that_does_not_wait_has_time() {
  // Subcases A (`data()`) and B (`collect()`): 65 s quiet while unread -> nothing; then reader
  // starts and gets a full 30 s before `Timeout(Body)` + `CANCEL`.
  for use_collect in [false, true] {
    let (c_end, s_end) = link(36, Plan::new());
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_body(Some(Duration::from_secs(30)))
        .with_idle(None),
    );
    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      server
        .run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            peer.send_response_head(sid, 200, &[], false).unwrap();
          }
          ScriptControl::Continue
        })
        .await;
      server.into_report()
    });

    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let driver_task = tokio::spawn(driver);

    let resp = conn
      .send_request(Request::get("http://sim.test/quiet").unwrap())
      .await
      .expect("head arrives");
    assert_eq!(resp.status(), StatusCode::OK);

    // 65 seconds with no DATA while nobody reads: stream stays alive.
    tokio::time::sleep(Duration::from_secs(65)).await;
    assert!(conn.is_open());

    let mut body = resp.into_body();
    if use_collect {
      let mut fut = std::pin::pin!(body.collect(64 * 1024));
      assert!(
        tokio::time::timeout(Duration::from_secs(29), &mut fut)
          .await
          .is_err(),
        "collect must still have time at 29 s"
      );
      let err = tokio::time::timeout(Duration::from_secs(2), &mut fut)
        .await
        .expect("collect must time out at 30 s")
        .expect_err("collect timeout err");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
      assert_eq!(err.retry_class(), RetryClass::Unknown);
    } else {
      let mut fut = std::pin::pin!(body.data());
      assert!(
        tokio::time::timeout(Duration::from_secs(29), &mut fut)
          .await
          .is_err(),
        "data() must still have time at 29 s"
      );
      let err = tokio::time::timeout(Duration::from_secs(2), &mut fut)
        .await
        .expect("data() must time out at 30 s")
        .expect("Some(Err)")
        .expect_err("data timeout err");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
      assert_eq!(err.retry_class(), RetryClass::Unknown);
    }

    conn.shutdown();
    drop(conn);
    assert!(driver_task.await.unwrap().is_ok());
    let report = server_task.await.unwrap();
    let s1 = report.streams.get(&StreamId::new(1).unwrap()).expect("s1");
    assert_eq!(s1.reset_code, Some(H2Error::Cancel));
  }

  // Subcase C: `Wait::Body` off -> 3 hours without DATA succeeds.
  {
    let (c_end, s_end) = link(361, Plan::new());
    let opts = Options::client().with_timeouts(Timeouts::client().with_body(None).with_idle(None));
    let (send_tx, send_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      let mut sid_opt = None;
      let mut send_rx = Some(send_rx);
      loop {
        tokio::select! {
          events = server.next_events() => {
            let mut eof = false;
            for ev in events {
              match ev {
                PeerEvent::StreamEnded(sid) => {
                  sid_opt = Some(sid);
                  server.send_response_head(sid, 200, &[], false).unwrap();
                  let _ = server.flush().await;
                }
                PeerEvent::Eof => eof = true,
                _ => {}
              }
            }
            if eof {
              break;
            }
          }
          Ok(()) = async {
            match send_rx.as_mut() {
              Some(rx) => rx.await,
              None => std::future::pending().await,
            }
          } => {
            send_rx = None;
            let sid = sid_opt.expect("stream open");
            server.push_data(sid, b"after-3-hours".to_vec(), true);
            let _ = server.flush().await;
          }
        }
      }
    });

    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let driver_task = tokio::spawn(driver);

    let resp = conn
      .send_request(Request::get("http://sim.test/hours").unwrap())
      .await
      .unwrap();
    let body = resp.into_body();
    let reader = tokio::spawn(async move { body.collect(64).await });

    tokio::time::sleep(Duration::from_secs(3 * 3600)).await;
    assert!(!reader.is_finished(), "must wait cleanly for 3 hours");
    let _ = send_tx.send(());

    let got = reader.await.unwrap().expect("arrives after 3 hours");
    assert_eq!(got, b"after-3-hours");

    conn.shutdown();
    drop(conn);
    assert!(driver_task.await.unwrap().is_ok());
    server_task.await.unwrap();
  }
}

// =========================================================================
// 37. an_upload_through_small_windows
// =========================================================================

#[tokio::test(start_paused = true)]
async fn an_upload_through_small_windows() {
  const TEN_MB: usize = 10 * 1024 * 1024;

  for (idx, use_source) in [false, true].into_iter().enumerate() {
    let seed = 370 + idx;
    let (c_end, s_end) = link(37 + idx as u64, Plan::new().with_buffer(128 * 1024));
    let opts = Options::client()
      .with_connection_window(512 * 1024)
      .with_stream_window(128 * 1024)
      .with_max_stream_window(256 * 1024);
    let opts_srv = opts.clone();
    // Peer opens BOTH windows one frame (16 KiB) at a time with threshold = 1.
    let srv_limits = CoreLimits::for_server()
      .with_connection_window_size(65_535)
      .unwrap()
      .with_initial_window_size(16_384)
      .unwrap()
      .with_connection_update_threshold(1)
      .with_stream_update_threshold(1);

    let server_task = tokio::spawn(async move {
      let mut server = H2Server::with_limits(s_end, srv_limits);
      server.set_auto_release(false);
      let mut probe = ProbeState::new(&opts_srv);
      let mut verifier = common::ByteStream::new(seed);
      let mut received = 0usize;
      let mut upload_sid: Option<StreamId> = None;

      server
        .run_script(|peer, ev| {
          if probe.handle(peer, &ev) {
            return ScriptControl::Continue;
          }
          match ev {
            PeerEvent::Headers {
              stream_id,
              is_trailers: false,
              ..
            } => {
              if peer.stream(stream_id).and_then(|s| s.path()) == Some("/upload") {
                upload_sid = Some(stream_id);
              }
            }
            PeerEvent::Data {
              stream_id,
              len,
              end_stream,
              ..
            } if upload_sid == Some(stream_id) => {
              let chunk = peer.take_stream_data(stream_id);
              verifier.verify(&chunk);
              received += chunk.len();
              if len > 0 {
                // Release strictly one frame at a time on both windows.
                let _ = peer.release_data(stream_id, len as u32);
              }
              if end_stream {
                assert_eq!(received, TEN_MB);
                peer
                  .send_response(stream_id, 200, &[], b"uploaded-10m".to_vec(), None)
                  .unwrap();
              }
            }
            PeerEvent::StreamEnded(sid) if upload_sid != Some(sid) => {
              peer
                .send_response(sid, 200, &[], b"ready".to_vec(), None)
                .unwrap();
            }
            _ => {}
          }
          ScriptControl::Continue
        })
        .await;
      assert_eq!(received, TEN_MB);
      probe.assert_verified();
    });

    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let driver_task = tokio::spawn(driver);

    // Complete handshake first so server's 16 KiB `INITIAL_WINDOW_SIZE` is active before upload.
    let ready = conn
      .send_request(Request::get("http://sim.test/ready").unwrap())
      .await
      .unwrap();
    assert_eq!(ready.into_body().collect(64).await.unwrap(), b"ready");

    let resp = if use_source {
      let produced = Arc::new(AtomicUsize::new(0));
      let source = PatternSource::new(seed, TEN_MB, 32 * 1024, Arc::clone(&produced));
      let resp = conn
        .send_request(
          Request::post("http://sim.test/upload")
            .unwrap()
            .with_body(Body::from_source(Box::new(source))),
        )
        .await
        .expect("source upload response");
      assert_eq!(produced.load(Ordering::SeqCst), TEN_MB);
      resp
    } else {
      let (mut tx, body) = Body::channel(64 * 1024);
      let req_fut = conn.send_request(
        Request::post("http://sim.test/upload")
          .unwrap()
          .with_body(body),
      );
      let up_fut = async move {
        let mut stream_gen = common::ByteStream::new(seed);
        let mut sent = 0usize;
        while sent < TEN_MB {
          let n = (TEN_MB - sent).min(32 * 1024);
          let mut buf = vec![0u8; n];
          stream_gen.fill(&mut buf);
          tx.send(Bytes::from(buf)).await.expect("small-win send");
          sent += n;
        }
        tx.finish(None);
      };
      let (res, ()) = tokio::join!(req_fut, up_fut);
      res.expect("channel upload response")
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"uploaded-10m");

    assert_windows_whole(&conn, &opts).await;
    conn.shutdown();
    drop(conn);
    assert!(driver_task.await.unwrap().is_ok());
    server_task.await.unwrap();
  }
}

#[tokio::test]
async fn orderly_client_close_flushes_and_lingers_without_reset() {
  use std::io::{Read, Write};
  use std::net::TcpListener;

  // 1. Over a boxed stream whose `poll_close` returns `Pending` twice before flushing the
  //    final bytes, an orderly client `shutdown()` must poll `poll_shutdown` to completion
  //    rather than dropping the stream after a single `Pending` call.
  {
    struct DelayedCloseEnd {
      inner: End,
      pending_closes_left: usize,
      close_completed: Arc<AtomicBool>,
      sleep: Option<Pin<Box<Sleep>>>,
    }

    impl AsyncRead for DelayedCloseEnd {
      fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for DelayedCloseEnd {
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

      fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_closes_left > 0 {
          if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
              return Poll::Pending;
            }
            this.sleep = None;
            this.pending_closes_left -= 1;
            if this.pending_closes_left > 0 {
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
        let res = Pin::new(&mut this.inner).poll_close(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
          this.close_completed.store(true, Ordering::SeqCst);
        }
        res
      }
    }

    let (c_end, s_end) = link(231, Plan::new());
    let close_completed = Arc::new(AtomicBool::new(false));
    let wrapped = DelayedCloseEnd {
      inner: c_end,
      pending_closes_left: 2,
      close_completed: Arc::clone(&close_completed),
      sleep: None,
    };
    let opts =
      Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(2))));
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let driver_task = tokio::spawn(driver);

    let server_task = tokio::spawn(async move {
      let mut server = H2Server::new(s_end);
      server
        .run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            peer
              .send_response(sid, 200, &[], b"ok".to_vec(), None)
              .unwrap();
          }
          ScriptControl::Continue
        })
        .await;
      server.into_report()
    });

    let resp = conn
      .send_request(Request::get("http://sim.test/delayed-close").unwrap())
      .await
      .expect("request ok");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    conn.shutdown();
    drop(conn);
    driver_task.await.unwrap().expect("driver ok");
    assert!(
      close_completed.load(Ordering::SeqCst),
      "orderly client close must poll poll_shutdown to completion"
    );
    let report = server_task.await.unwrap();
    assert!(
      report
        .goaways
        .iter()
        .any(|&(_, code)| code == H2Error::NoError),
      "server must receive client GOAWAY(NO_ERROR)"
    );
  }

  // 2. Over real loopback TCP: server sends trailing PINGs behind the response so unread
  //    bytes sit in the client's kernel receive buffer when the client shuts down. Once the
  //    server receives the client's GOAWAY and FIN it closes cleanly without observing a RST.
  {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server_thread = std::thread::spawn(move || {
      use h2_proto::{Connection, Event, HeaderField, Headers, InboundItem, Server};
      struct VecHeaders(Vec<(Vec<u8>, Vec<u8>)>);
      impl Headers for VecHeaders {
        fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
          for (k, v) in &self.0 {
            f(HeaderField::new(k, v));
          }
          Ok(())
        }
      }

      let (mut tcp, _) = listener.accept().expect("accept");
      tcp.set_nonblocking(true).unwrap();
      let mut conn = Connection::<Server>::new(CoreLimits::for_server());
      conn.start().unwrap();
      let mut tx = VecDeque::new();
      let mut saw_goaway = false;
      let mut read_eof_clean = false;
      let mut read_err: Option<io::ErrorKind> = None;
      let mut responded = false;
      let mut sent_trailing_noise = false;
      let mut buf = [0u8; 16 * 1024];

      let drain = |c: &mut Connection<Server>, out: &mut VecDeque<u8>| {
        while let Some(t) = c.poll_transmit() {
          let b = t.bytes();
          let n = b.len();
          out.extend(b.iter().copied());
          let _ = c.consume_transmit(n);
        }
      };

      drain(&mut conn, &mut tx);
      let deadline = std::time::Instant::now() + Duration::from_secs(5);
      while std::time::Instant::now() < deadline {
        drain(&mut conn, &mut tx);
        while !tx.is_empty() {
          let (front, _) = tx.as_slices();
          match tcp.write(front) {
            Ok(0) => break,
            Ok(n) => {
              tx.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
          }
        }
        match tcp.read(&mut buf) {
          Ok(0) => {
            read_eof_clean = true;
            let _ = conn.handle_eof();
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            break;
          }
          Ok(n) => {
            let mut pos = 0usize;
            while pos < n {
              let mut ended = Vec::new();
              let res = conn.handle_bytes(&buf[pos..n], |item| match item {
                InboundItem::HeadersComplete(hc) if hc.end_stream() => {
                  ended.push(hc.stream_id());
                }
                InboundItem::Data(d) if d.end_stream() => {
                  ended.push(d.stream_id());
                }
                _ => {}
              });
              while let Some(ev) = conn.poll_event() {
                if matches!(ev, Event::GoAway(_)) {
                  saw_goaway = true;
                }
              }
              for sid in ended {
                if !responded {
                  responded = true;
                  let hdrs = VecHeaders(vec![(b":status".to_vec(), b"200".to_vec())]);
                  conn.send_response(sid, &hdrs, true).unwrap();
                  if !sent_trailing_noise {
                    sent_trailing_noise = true;
                    for i in 0..8u8 {
                      let _ = conn.send_ping([i; 8]);
                    }
                  }
                }
              }
              match res {
                Ok(taken) => {
                  pos += taken;
                  if taken == 0 {
                    break;
                  }
                }
                Err(_) => break,
              }
            }
          }
          Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            std::thread::sleep(Duration::from_millis(1));
          }
          Err(e) => {
            read_err = Some(e.kind());
            break;
          }
        }
      }
      (saw_goaway, read_eof_clean, read_err)
    });

    let stream = common::connect_plain::<TokioNet>(addr).await;
    let opts =
      Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(2))));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let driver_task = tokio::spawn(driver);

    let resp = conn
      .send_request(Request::get(&format!("http://{addr}/linger")).unwrap())
      .await
      .expect("loopback request");
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    conn.shutdown();
    drop(conn);

    driver_task.await.unwrap().expect("driver ok");
    let (saw_goaway, read_eof_clean, read_err) = server_thread.join().unwrap();
    assert!(saw_goaway, "server must receive client GOAWAY");
    assert!(
      read_eof_clean && read_err.is_none(),
      "server must observe clean FIN without TCP reset (eof={read_eof_clean}, err={read_err:?})"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn announced_body_over_limit_preserves_response_head() {
  let (c_end, s_end) = link(230, Plan::new());
  let opts =
    Options::client().with_limits(fulmar_proto::Limits::client().with_max_body_bytes(Some(100)));

  let server_task = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          peer
            .send_response_head(
              sid,
              201,
              &[("content-length", "500"), ("x-marker", "kept")],
              false,
            )
            .unwrap();
          peer.push_data(sid, vec![b'x'; 500], true);
        }
        ScriptControl::Continue
      })
      .await;
  });

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let driver_task = tokio::spawn(driver);

  let err = conn
    .send_request(Request::get("http://sim.test/over-limit").unwrap())
    .await
    .expect_err("response over max_body_bytes must fail with Refused(Body)");
  assert_eq!(err.error().kind(), ErrorKind::Refused(Limit::Body));
  assert_eq!(err.error().retry_class(), RetryClass::Unknown);
  let head = err
    .error()
    .head()
    .expect("error must preserve the response head");
  assert_eq!(head.status(), StatusCode::CREATED);
  assert_eq!(head.fields().get("x-marker"), Some(b"kept".as_slice()));

  conn.shutdown();
  drop(conn);
  let drv_res = driver_task.await.unwrap();
  assert!(drv_res.is_ok(), "driver stays healthy: {drv_res:?}");
  server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn request_during_orderly_shutdown_fails_immediately_with_request() {
  let (c_end, s_end) = link(241, Plan::new());
  let opts =
    Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(10))));
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  // Hold `s_end` open without ever closing it so the client lingers in `ServerEnd::Discard`.
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Start orderly shutdown: driver writes GOAWAY, finishes `poll_shutdown`, and parks waiting on
  // `linger` (10 s) while peer stays silent.
  conn.shutdown();
  assert!(
    Pin::new(&mut driver).poll(&mut cx).is_pending(),
    "driver should be lingering for peer FIN"
  );
  assert!(!conn.is_open());
  assert_eq!(conn.free_streams(), 0);
  assert_eq!(conn.queued(), 0);

  // Submit a new request with a 50 ms deadline at t = 0 while driver is lingering.
  // It MUST fail immediately at 0 ms with `Closed` / `Unprocessed` and the original request
  // intact, without waiting for `linger` (10 s) or timing out (50 ms).
  let started = TokioInstant::now();
  let req = Request::get("http://sim.test/during-linger")
    .unwrap()
    .with_total_timeout(Duration::from_millis(50));
  let mut req_fut = std::pin::pin!(conn.send_request(req));
  let Poll::Ready(Err(se)) = req_fut.as_mut().poll(&mut cx) else {
    panic!("request submitted during orderly shutdown must fail on its first poll");
  };
  assert_eq!(started.elapsed(), Duration::ZERO);
  let (err, back) = se.into_parts();
  assert_eq!(err.kind(), ErrorKind::Closed);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back
      .expect("original request must be returned")
      .head()
      .path(),
    "/during-linger"
  );

  tokio::time::advance(Duration::from_secs(10)).await;
  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "clean poll_close + silent peer linger expiry must resolve Ok(()): {drv_res:?}"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn orderly_shutdown_with_nothing_open_resolves_ok_on_close_fault_or_linger() {
  struct FailingCloseEnd {
    inner: End,
    fail_close: bool,
    stall_close: bool,
    sleep: Option<Pin<Box<Sleep>>>,
  }

  impl AsyncRead for FailingCloseEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for FailingCloseEnd {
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

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      let this = self.get_mut();
      if this.fail_close {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      if this.stall_close {
        if let Some(sleep) = this.sleep.as_mut() {
          if sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
          }
        } else {
          let mut s = Box::pin(sleep_until(TokioInstant::now() + Duration::from_secs(60)));
          let _ = s.as_mut().poll(cx);
          this.sleep = Some(s);
          return Poll::Pending;
        }
      }
      Pin::new(&mut this.inner).poll_close(cx)
    }
  }

  // (a) `poll_close` returns `Err(BrokenPipe)` during orderly shutdown with nothing open -> Ok.
  {
    let (c_end, s_end) = link(242, Plan::new());
    let wrapped = FailingCloseEnd {
      inner: c_end,
      fail_close: true,
      stall_close: false,
      sleep: None,
    };
    let opts =
      Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(2))));
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    conn.shutdown();
    drop(conn);
    assert!(
      driver.await.is_ok(),
      "poll_close BrokenPipe with nothing open must resolve Ok"
    );
    srv.abort();
  }

  // (b) `poll_close` stalls past `linger` with nothing open -> Ok.
  {
    let (c_end, s_end) = link(243, Plan::new());
    let wrapped = FailingCloseEnd {
      inner: c_end,
      fail_close: false,
      stall_close: true,
      sleep: None,
    };
    let opts = Options::client()
      .with_timeouts(Timeouts::client().with_linger(Some(Duration::from_millis(200))));
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let srv = tokio::spawn(async move {
      let mut s = H2Server::new(s_end);
      s.run_script(|_, _| ScriptControl::Continue).await;
    });
    conn.shutdown();
    drop(conn);
    assert!(
      driver.await.is_ok(),
      "stalled poll_close past linger with nothing open must resolve Ok"
    );
    srv.abort();
  }

  // (c) `poll_write` fails while writing final `GOAWAY` in `Closing` with nothing open -> Ok.
  {
    let (c_end, s_end) = link(244, Plan::new());
    let arm_fail = Arc::new(AtomicBool::new(false));
    let wrapped = HalfFailEnd::new(c_end, Arc::clone(&arm_fail), true);
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake first.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Arm write failure right before sending final GOAWAY during shutdown with no open stream.
    arm_fail.store(true, Ordering::SeqCst);
    conn.shutdown();
    assert!(
      poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await.is_ok(),
      "failed final GOAWAY write with nothing open must resolve Ok"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn canceling_active_and_queued_together_keeps_connection_healthy() {
  let (c_end, s_end) = link(246, Plan::new());
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake so client learns peer MAX_CONCURRENT_STREAMS = 1.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(conn.free_streams(), 1);

  // Open active stream A (stream 1) and keep it open.
  let mut req_a = Box::pin(conn.send_request(Request::get("http://sim.test/active-a").unwrap()));
  assert!(req_a.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);
  assert_eq!(conn.free_streams(), 0);

  // Queue bodiless POST B while concurrency limit (1) is saturated.
  let mut req_b = Box::pin(conn.send_request(Request::post("http://sim.test/queued-b").unwrap()));
  assert!(req_b.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);
  assert_eq!(conn.queued(), 1);

  // Drop both requests before the next driver poll: both must clean up without leaking slots.
  drop(req_a);
  drop(req_b);

  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  assert_eq!(
    server
      .stream(StreamId::new(1).unwrap())
      .expect("stream 1")
      .reset_code,
    Some(H2Error::Cancel)
  );
  assert_eq!(conn.queued(), 0);
  assert_eq!(conn.free_streams(), 1);

  // Verify the connection remains healthy for the next real request.
  let mut req_c =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/after-cancel").unwrap()));
  assert!(req_c.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::StreamEnded(sid) = ev {
      peer
        .send_response(sid, 200, &[], b"ok-c".to_vec(), None)
        .unwrap();
    }
    ScriptControl::Continue
  });
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  let Poll::Ready(Ok(resp)) = req_c.as_mut().poll(&mut cx) else {
    panic!("follow-up request must succeed");
  };
  assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn deferred_failure_during_orderly_shutdown_resolves_before_linger() {
  let (c_end, s_end) = link(247, Plan::new());
  let limits = CoreLimits::for_server()
    .with_initial_window_size(16)
    .unwrap();
  let opts =
    Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(10))));
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  server.set_auto_release(false);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake so client sees peer INITIAL_WINDOW_SIZE = 16.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Open two POST streams whose 32-byte bodies exceed the 16-byte initial stream window and
  // whose trailers contain `content-length` (rejected by the protocol core during `fill`).
  let make_bad_post = |url: &str| {
    let mut bad_trailers = Fields::new();
    bad_trailers.append("content-length", b"0").unwrap();
    Request::post(url)
      .unwrap()
      .with_body(Body::full_with_trailers(
        Bytes::from(vec![b'a'; 32]),
        bad_trailers,
      ))
  };

  let mut req1 = Box::pin(conn.send_request(make_bad_post("http://sim.test/deferred-1")));
  let mut req2 = Box::pin(conn.send_request(make_bad_post("http://sim.test/deferred-2")));
  assert!(req1.as_mut().poll(&mut cx).is_pending());
  assert!(req2.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 2);

  // Begin graceful shutdown while both uploads are blocked on stream flow control.
  conn.shutdown();
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert!(req1.as_mut().poll(&mut cx).is_pending());
  assert!(req2.as_mut().poll(&mut cx).is_pending());

  // Grant stream send windows for both streams so the final `engine.fill` sends the remaining
  // DATA, fails both trailers deferred, resets both streams, and transitions directly to Closed
  // and into orderly shutdown (`linger = 10 s`). Keep the peer socket open and silent.
  server
    .grant_stream_window(StreamId::new(1).unwrap(), 64)
    .unwrap();
  server
    .grant_stream_window(StreamId::new(3).unwrap(), 64)
    .unwrap();
  server.flush().await.unwrap();

  let started = TokioInstant::now();
  assert!(
    Pin::new(&mut driver).poll(&mut cx).is_pending(),
    "driver should remain parked in linger waiting for silent peer FIN"
  );
  assert_eq!(started.elapsed(), Duration::ZERO);

  // Both ports MUST resolve immediately at 0 ms with the engine's original `InvalidMessage`
  // failure, without waiting for the 10 s `linger` timeout.
  for (label, fut) in [("req1", &mut req1), ("req2", &mut req2)] {
    let Poll::Ready(Err(se)) = fut.as_mut().poll(&mut cx) else {
      panic!("{label}: deferred failure must resolve immediately before linger");
    };
    assert_eq!(se.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(se.error().retry_class(), RetryClass::Unknown);
  }

  // Once the 10 s `linger` expires, the driver finishes cleanly with Ok(()).
  tokio::time::advance(Duration::from_secs(10)).await;
  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "orderly linger expiry should finish Ok: {drv_res:?}"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn shutdown_goaway_write_error_reported_after_early_response() {
  struct HoldReadUntilWriteFailEnd {
    inner: End,
    arm_fail: Arc<AtomicBool>,
    hold_read: Arc<AtomicBool>,
    error_after_read: bool,
    failed: bool,
    read_seen: bool,
  }

  impl AsyncRead for HoldReadUntilWriteFailEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.hold_read.load(Ordering::SeqCst) {
        return Poll::Pending;
      }
      if self.failed && self.read_seen && self.error_after_read {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
      if self.failed
        && let Poll::Ready(Ok(n)) = poll
        && n > 0
      {
        self.read_seen = true;
      }
      poll
    }
  }

  impl AsyncWrite for HoldReadUntilWriteFailEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if self.failed {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      if self.arm_fail.load(Ordering::SeqCst) {
        self.failed = true;
        self.hold_read.store(false, Ordering::SeqCst);
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  for mode in ["pending", "eof", "err"] {
    let (c_end, s_end) = link(248, Plan::new());
    let limits = CoreLimits::for_server()
      .with_initial_window_size(16)
      .unwrap();
    let arm_fail = Arc::new(AtomicBool::new(false));
    let hold_read = Arc::new(AtomicBool::new(false));
    let wrapped = HoldReadUntilWriteFailEnd {
      inner: c_end,
      arm_fail: Arc::clone(&arm_fail),
      hold_read: Arc::clone(&hold_read),
      error_after_read: mode == "err",
      failed: false,
      read_seen: false,
    };
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    server.set_auto_release(false);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so client learns peer INITIAL_WINDOW_SIZE = 16.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Open a POST whose 64-byte upload stalls behind the 16-byte stream window so the
    // send half remains open even after the server sends a complete early 413 response.
    let mut req = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/early-shutdown")
          .unwrap()
          .with_body(vec![b'u'; 64]),
      ),
    );
    assert!(req.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(server.streams().len(), 1);

    // Queue the early complete 413 response from the server before failing the client's
    // GOAWAY write; `hold_read` ensures the GOAWAY write fails first in round 0, and then
    // round 1 reads the 413 (`has_unfinished` becomes `false`) before hitting Pending/EOF/Err.
    server
      .send_response(StreamId::new(1).unwrap(), 413, &[], Vec::new(), None)
      .unwrap();
    server.flush().await.unwrap();
    if mode == "eof" {
      server.close().await.unwrap();
    }

    hold_read.store(true, Ordering::SeqCst);
    arm_fail.store(true, Ordering::SeqCst);
    conn.shutdown();

    let drv_err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("failed GOAWAY write during shutdown must fail the driver future");
    assert!(
      matches!(drv_err.kind(), ErrorKind::Closed | ErrorKind::Io),
      "{mode}: expected Closed or Io, got {drv_err:?}"
    );

    let Poll::Ready(Ok(resp)) = req.as_mut().poll(&mut cx) else {
      panic!("{mode}: already-complete early 413 response must still succeed");
    };
    assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
  }
}

#[tokio::test(start_paused = true)]
async fn channel_body_returned_on_refusal_stays_channel() {
  use fulmar_proto::BodyParts;

  // 1. Bounced off closed inbox (`Open::into_request` path).
  {
    let (c_end, s_end) = link(252, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let _server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    conn.shutdown();
    let (_tx, rx) = Body::channel(64 * 1024);
    let req = Request::post("http://sim.test/ch-closed")
      .unwrap()
      .with_body(rx);
    let mut fut = std::pin::pin!(conn.send_request(req));
    let _ = fut.as_mut().poll(&mut cx);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let Poll::Ready(Err(se)) = fut.as_mut().poll(&mut cx) else {
      panic!("request behind shutdown must fail");
    };
    let (_, returned) = se.into_parts();
    let returned = returned.expect("request must be returned");
    assert!(
      matches!(returned.into_body().into_parts(), BodyParts::Channel(_)),
      "returned channel body from Open::into_request must remain BodyParts::Channel"
    );
  }

  // 2. Refused by the engine (`Err(refused)` path: max_queued == 0 while stream slot is full).
  {
    let (c_end, s_end) = link(253, Plan::new());
    let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
    let opts = Options::client().with_max_queued(1);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Fill the 1 open stream (`r1`) and the 1 engine queue slot (`r2`), polling the driver
    // between them so `r2` does not hit the inbox cap before reaching the engine queue.
    let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/1").unwrap()));
    assert!(r1.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let mut r2 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/2").unwrap()));
    assert!(r2.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (_tx, rx) = Body::channel(64 * 1024);
    let req3 = Request::post("http://sim.test/ch-full")
      .unwrap()
      .with_body(rx);
    let mut r3 = std::pin::pin!(conn.send_request(req3));
    let _ = r3.as_mut().poll(&mut cx);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    let Poll::Ready(Err(se)) = r3.as_mut().poll(&mut cx) else {
      panic!("3rd request must be refused with PoolFull");
    };
    let (err, returned) = se.into_parts();
    assert_eq!(err.kind(), ErrorKind::PoolFull);
    let returned = returned.expect("refused request must be returned");
    assert!(
      matches!(returned.into_body().into_parts(), BodyParts::Channel(_)),
      "returned channel body from engine refusal must remain BodyParts::Channel"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn door_collect_resolves_immediately_before_linger() {
  let (c_end, s_end) = link(254, Plan::new());
  let opts =
    Options::client().with_timeouts(Timeouts::client().with_linger(Some(Duration::from_secs(10))));
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let payload = vec![b'd'; 20 * 1024];
  let first_half = payload[..10 * 1024].to_vec();
  let second_half = payload[10 * 1024..].to_vec();
  let mut req = std::pin::pin!(conn.send_request(Request::get("http://sim.test/collect").unwrap()));
  let _ = req.as_mut().poll(&mut cx);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::StreamEnded(sid) = ev {
      peer.send_response_head(sid, 200, &[], false).unwrap();
      peer.push_data(sid, first_half.clone(), false);
    }
    ScriptControl::Continue
  });
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let Poll::Ready(Ok(resp)) = req.as_mut().poll(&mut cx) else {
    panic!("response head must arrive");
  };
  // Poll `collect()` while the body is still open so it enqueues `Command::Collect`, then deliver
  // the rest of the body and `shutdown()` together so the connection hits orderly close
  // (`linger = 10s`) in the same turn while the peer socket stays open.
  let mut col = std::pin::pin!(resp.into_body().collect(64 * 1024));
  assert!(
    col.as_mut().poll(&mut cx).is_pending(),
    "unfinished streamed response body must enqueue Command::Collect"
  );
  server.push_data(StreamId::new(1).unwrap(), second_half, true);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  conn.shutdown();

  let started = TokioInstant::now();
  assert!(
    Pin::new(&mut driver).poll(&mut cx).is_pending(),
    "driver must stay parked in linger while peer keeps socket open"
  );
  assert_eq!(started.elapsed(), Duration::ZERO);

  let Poll::Ready(Ok(bytes)) = col.as_mut().poll(&mut cx) else {
    panic!("queued Collect must resolve immediately at the door before linger");
  };
  assert_eq!(bytes, payload);
  drop(server);
}

type EofHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

struct OnEofEnd {
  inner: End,
  on_eof: EofHook,
}

impl AsyncRead for OnEofEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
    if matches!(poll, Poll::Ready(Ok(0)))
      && let Some(hook) = self.on_eof.lock().unwrap().take()
    {
      hook();
    }
    poll
  }
}

impl AsyncWrite for OnEofEnd {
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

#[tokio::test(start_paused = true)]
async fn same_round_eof_after_shutdown_preserves_shutdown_for_queue_and_inbox() {
  type BoxedSend =
    Pin<Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>>;

  let (c_end, s_end) = link(255, Plan::new());
  let on_eof: EofHook = Arc::new(std::sync::Mutex::new(None));
  let wrapped = OnEofEnd {
    inner: c_end,
    on_eof: Arc::clone(&on_eof),
  };
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake with server stream cap = 1.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Fill the single active stream with `r1` and queue `r2` in the engine queue.
  let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/open").unwrap()));
  let mut r2 =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/queued-engine").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Enqueue `r3` and `shutdown()` between Step 1 (inbox drain) and Step 2 EOF in the same round.
  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  let r3_slot: Arc<std::sync::Mutex<Option<BoxedSend>>> = Arc::new(std::sync::Mutex::new(None));
  let r3_slot_hook = Arc::clone(&r3_slot);
  let conn_hook = conn.clone();
  *on_eof.lock().unwrap() = Some(Box::new(move || {
    let mut fut: BoxedSend = Box::pin(send_owned(
      conn_hook.clone(),
      Request::get("http://sim.test/queued-inbox").unwrap(),
    ));
    let mut noop = Context::from_waker(Waker::noop());
    assert!(fut.as_mut().poll(&mut noop).is_pending());
    conn_hook.shutdown();
    *r3_slot_hook.lock().unwrap() = Some(fut);
  }));

  drop(server);

  let Poll::Ready(Err(drv_err)) = Pin::new(&mut driver).poll(&mut cx) else {
    panic!("peer EOF with an open stream must fail the driver");
  };
  assert_eq!(drv_err.kind(), ErrorKind::Closed);

  let Poll::Ready(Err(se1)) = r1.as_mut().poll(&mut cx) else {
    panic!("open stream must fail on peer EOF");
  };
  assert_eq!(se1.error().kind(), ErrorKind::Closed);

  let Poll::Ready(Err(se2)) = r2.as_mut().poll(&mut cx) else {
    panic!("request waiting in engine queue must fail with ShutDown");
  };
  let (e2, back2) = se2.into_parts();
  assert_eq!(e2.kind(), ErrorKind::ShutDown);
  assert_eq!(e2.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back2
      .expect("engine-queued request must be returned")
      .head()
      .path(),
    "/queued-engine"
  );

  let mut r3 = r3_slot.lock().unwrap().take().expect("r3 must be queued");
  let Poll::Ready(Err(se3)) = r3.as_mut().poll(&mut cx) else {
    panic!("request waiting in inbox must fail with ShutDown");
  };
  let (e3, back3) = se3.into_parts();
  assert_eq!(e3.kind(), ErrorKind::ShutDown);
  assert_eq!(e3.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back3
      .expect("inbox-queued request must be returned")
      .head()
      .path(),
    "/queued-inbox"
  );
}

#[tokio::test(start_paused = true)]
async fn driver_drop_after_shutdown_preserves_shutdown_for_queue_and_inbox() {
  let (c_end, s_end) = link(256, Plan::new());
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/open").unwrap()));
  let mut r2 =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/drop-engine").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut r3 =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/drop-inbox").unwrap()));
  assert!(r3.as_mut().poll(&mut cx).is_pending());
  conn.shutdown();

  // Drop the driver before it polls again so `finish()` tears down both queues together.
  drop(driver);

  let Poll::Ready(Err(se1)) = r1.as_mut().poll(&mut cx) else {
    panic!("open stream must fail on driver drop");
  };
  assert_eq!(se1.error().kind(), ErrorKind::Closed);

  let Poll::Ready(Err(se2)) = r2.as_mut().poll(&mut cx) else {
    panic!("engine-queued request must fail with ShutDown on drop after shutdown()");
  };
  let (e2, back2) = se2.into_parts();
  assert_eq!(e2.kind(), ErrorKind::ShutDown);
  assert_eq!(e2.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back2
      .expect("engine-queued request must be returned")
      .head()
      .path(),
    "/drop-engine"
  );

  let Poll::Ready(Err(se3)) = r3.as_mut().poll(&mut cx) else {
    panic!("inbox-queued request must fail with ShutDown on drop after shutdown()");
  };
  let (e3, back3) = se3.into_parts();
  assert_eq!(e3.kind(), ErrorKind::ShutDown);
  assert_eq!(e3.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back3
      .expect("inbox-queued request must be returned")
      .head()
      .path(),
    "/drop-inbox"
  );
  drop(server);
}

/// Boxed stream wrapper that returns `ConnectionReset` from `poll_read` once armed,
/// or stalls/fails `poll_write` once armed (optionally after `allow_writes` writes).
struct FaultGateEnd {
  inner: End,
  arm_read_err: Arc<AtomicBool>,
  arm_write_pending: Arc<AtomicBool>,
  arm_write_err: Arc<AtomicBool>,
  allow_writes_after_arm: Arc<AtomicUsize>,
}

impl FaultGateEnd {
  fn new(inner: End) -> Self {
    Self {
      inner,
      arm_read_err: Arc::new(AtomicBool::new(false)),
      arm_write_pending: Arc::new(AtomicBool::new(false)),
      arm_write_err: Arc::new(AtomicBool::new(false)),
      allow_writes_after_arm: Arc::new(AtomicUsize::new(0)),
    }
  }
}

impl AsyncRead for FaultGateEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    if self.arm_read_err.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for FaultGateEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if self.arm_write_pending.load(Ordering::SeqCst) {
      return Poll::Pending;
    }
    if self.arm_write_err.load(Ordering::SeqCst) {
      let rem = self.allow_writes_after_arm.load(Ordering::SeqCst);
      if rem == 0 {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      self.allow_writes_after_arm.store(rem - 1, Ordering::SeqCst);
    }
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

#[tokio::test(start_paused = true)]
async fn zero_window_upload_after_early_response_fails_driver_on_eof_or_read_err() {
  for inject_read_err in [false, true] {
    let (c_end, s_end) = link(if inject_read_err { 259 } else { 258 }, Plan::new());
    let fault_end = FaultGateEnd::new(c_end);
    let arm_read_err = Arc::clone(&fault_end.arm_read_err);
    let limits = CoreLimits::for_server()
      .with_initial_window_size(0)
      .unwrap();
    let stream = NetStream::<TokioTcp>::boxed(fault_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake with server initial stream window = 0.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Send a Known-body POST: HEADERS go out, all DATA remains queued in the engine at window 0.
    let req = Request::post("http://sim.test/zero-win")
      .unwrap()
      .with_body("payload-stays-queued");
    let mut req_fut = std::pin::pin!(conn.send_request(req));
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Server answers with final 200 + END_STREAM (leaving port recv_ended=true, writes=false),
    // without opening the stream window or resetting the stream.
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
      {
        peer
          .send_response(stream_id, 200, &[], Vec::new(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);

    let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("early 200 response must arrive");
    };
    assert_eq!(resp.status(), StatusCode::OK);

    // Trigger read error or peer EOF while upload DATA is still queued in the engine.
    if inject_read_err {
      arm_read_err.store(true, Ordering::SeqCst);
    } else {
      drop(server);
    }
    let drv_err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("discarding queued upload octets on EOF/read error must fail ClientDriver");
    assert!(
      matches!(drv_err.kind(), ErrorKind::Closed | ErrorKind::Io),
      "expected Closed or Io, got {drv_err:?}"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn queued_empty_channel_with_trailers_returns_request_on_shutdown() {
  let (c_end, s_end) = link(260, Plan::new());
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Occupy the single stream slot so `r2` remains queued.
  let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/hold").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let (tx, body) = Body::channel(64 * 1024);
  let mut trailers = Fields::new();
  trailers.append("x-tr", b"kept").unwrap();
  tx.finish(Some(trailers));

  let mut r2 = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/empty-ch-tr")
        .unwrap()
        .with_body(body)
    )
  );
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  // Driver handles Open + feed(Poll::Ready(None)) while `r2` stays queued in the engine.
  let _ = Pin::new(&mut driver).poll(&mut cx);

  conn.shutdown();
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let Poll::Ready(Err(se)) = r2.as_mut().poll(&mut cx) else {
    panic!("queued empty channel request must fail with ShutDown");
  };
  let (err, back) = se.into_parts();
  assert_eq!(err.kind(), ErrorKind::ShutDown);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  let req = back.expect("empty channel with no chunks taken must return the original Request");
  assert_eq!(req.head().path(), "/empty-ch-tr");
  let fulmar_proto::BodyParts::Known { data, trailers } = req.into_body().into_parts() else {
    panic!("finished empty channel must come back as known body with trailers");
  };
  assert!(data.is_empty());
  assert_eq!(
    trailers.as_ref().and_then(|t| t.get("x-tr")),
    Some(b"kept".as_slice())
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn shutdown_beats_queued_channel_source_error_in_same_round() {
  let (c_end, s_end) = link(261, Plan::new());
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // `r1` occupies the single stream slot (so `shutdown` enters `Draining`, not `Closed`); `r2`
  // waits in the engine queue with an open channel.
  let mut r1 = std::pin::pin!(conn.send_request(Request::get("http://sim.test/hold").unwrap()));
  assert!(r1.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let (tx, body) = Body::channel(64 * 1024);
  let mut r2 = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/ch-race")
        .unwrap()
        .with_body(body)
    )
  );
  assert!(r2.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Push BOTH `shutdown()` and a channel failure before the next driver poll.
  conn.shutdown();
  tx.fail(Error::new(ErrorKind::BodySource, RetryClass::Unknown));
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let Poll::Ready(Err(se)) = r2.as_mut().poll(&mut cx) else {
    panic!("queued request must fail on shutdown");
  };
  let (err, back) = se.into_parts();
  assert_eq!(err.kind(), ErrorKind::ShutDown);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    back
      .expect("shutdown must win over same-round channel failure and return Request")
      .head()
      .path(),
    "/ch-race"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn trailer_write_failure_during_shutdown_fails_client_driver() {
  // Test both single-frame trailers and multi-frame CONTINUATION trailers spanning write_burst.
  for multi_burst in [false, true] {
    let (c_end, s_end) = link(if multi_burst { 263 } else { 262 }, Plan::new());
    let fault_end = FaultGateEnd::new(c_end);
    let arm_write_err = Arc::clone(&fault_end.arm_write_err);
    let allow_writes = Arc::clone(&fault_end.allow_writes_after_arm);
    let opts = Options::client().with_write_burst(16 * 1024);
    let limits = CoreLimits::for_server().with_max_header_list_size(128 * 1024);
    let stream = NetStream::<TokioTcp>::boxed(fault_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/trailer-fail")
          .unwrap()
          .with_body(body)
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    tx.send(Bytes::from(b"ok".to_vec())).await.unwrap();
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Server answers with early complete 200 OK while upload remains open.
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
      {
        peer
          .send_response(stream_id, 200, &[], Vec::new(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);

    let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("early 200 response must arrive");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Build trailers: either a single small HEADERS frame, or >32 KiB of trailers that split into
    // HEADERS + CONTINUATION frames exceeding the 16 KiB write_burst.
    let mut trailers = Fields::new();
    if multi_burst {
      for i in 0..48usize {
        let mut val = Vec::with_capacity(900);
        for j in 0..900usize {
          val.push(b'a' + ((i.wrapping_mul(31).wrapping_add(j)) % 26) as u8);
        }
        trailers
          .append(&format!("x-tr-{i:02}"), val.as_slice())
          .unwrap();
      }
      // Allow the first 16 KiB write burst through so the failure hits the trailing CONTINUATION.
      allow_writes.store(1, Ordering::SeqCst);
    } else {
      trailers.append("x-tr", b"final").unwrap();
    }
    tx.finish(Some(trailers));
    conn.shutdown();
    arm_write_err.store(true, Ordering::SeqCst);

    let err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("losing unexposed trailing HEADERS/CONTINUATION during shutdown must fail");
    assert_eq!(err.kind(), ErrorKind::Closed);
    drop(server);
  }
}

#[tokio::test(start_paused = true)]
async fn pending_trailer_write_followed_by_peer_eof_fails_client_driver() {
  let (c_end, s_end) = link(264, Plan::new());
  let fault_end = FaultGateEnd::new(c_end);
  let arm_write_pending = Arc::clone(&fault_end.arm_write_pending);
  let stream = NetStream::<TokioTcp>::boxed(fault_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let (mut tx, body) = Body::channel(64 * 1024);
  let mut req_fut = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/trailer-eof")
        .unwrap()
        .with_body(body)
    )
  );
  assert!(req_fut.as_mut().poll(&mut cx).is_pending());
  tx.send(Bytes::from(b"ok".to_vec())).await.unwrap();
  let _ = Pin::new(&mut driver).poll(&mut cx);

  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::Headers {
      stream_id,
      is_trailers: false,
      ..
    } = ev
    {
      peer
        .send_response(stream_id, 200, &[], Vec::new(), None)
        .unwrap();
    }
    ScriptControl::Continue
  });
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
    panic!("early 200 response must arrive");
  };
  assert_eq!(resp.status(), StatusCode::OK);
  drop(resp);
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Stall writes so trailing HEADERS enter `out` and retire the port without being exposed,
  // then close the peer before the trailers ever reach the wire.
  let mut trailers = Fields::new();
  trailers.append("x-tr", b"unexposed").unwrap();
  tx.finish(Some(trailers));
  arm_write_pending.store(true, Ordering::SeqCst);
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

  drop(server);
  let err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
    .await
    .expect_err("peer EOF while trailing HEADERS remain unexposed must fail ClientDriver");
  assert_eq!(err.kind(), ErrorKind::Closed);
}

#[tokio::test(start_paused = true)]
async fn canceling_active_and_queued_in_one_batch_emits_no_headers_for_queued() {
  let (c_end, s_end) = link(265, Plan::new());
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut seen_paths: Vec<String> = Vec::new();
  // Active stream A fills the concurrency limit of 1.
  let mut r_a = Box::pin(conn.send_request(Request::get("http://sim.test/active").unwrap()));
  assert!(r_a.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::Headers {
      stream_id,
      is_trailers: false,
      ..
    } = ev
      && let Some(path) = peer.stream(stream_id).and_then(|s| s.path())
    {
      seen_paths.push(path.to_owned());
    }
    ScriptControl::Continue
  });
  assert_eq!(seen_paths, vec!["/active".to_owned()]);

  // Queued bodyless POST B waits in the engine queue behind A.
  let mut r_b = Box::pin(conn.send_request(Request::post("http://sim.test/queued-post").unwrap()));
  assert!(r_b.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  assert_eq!(conn.stats().queued(), 1);

  // Drop A first, then B, BEFORE the next driver poll: both Cancel(A) and Cancel(B) are in the
  // inbox together, and Cancel(A) must not promote B before Cancel(B) runs.
  drop(r_a);
  drop(r_b);

  let _ = Pin::new(&mut driver).poll(&mut cx);
  conn.shutdown();
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |peer, ev| {
    if let PeerEvent::Headers {
      stream_id,
      is_trailers: false,
      ..
    } = ev
      && let Some(path) = peer.stream(stream_id).and_then(|s| s.path())
    {
      seen_paths.push(path.to_owned());
    }
    ScriptControl::Continue
  });
  let _ = Pin::new(&mut driver).poll(&mut cx);
  assert_eq!(
    seen_paths,
    vec!["/active".to_owned()],
    "already-cancelled queued POST B must never emit HEADERS onto the wire"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn batched_cancels_do_not_strand_waiting_refusal_retry() {
  fn collect_headers(srv: &mut H2Server, seen_paths: &mut Vec<String>) {
    step_h2_server(srv, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
        && let Some(path) = peer.stream(stream_id).and_then(|s| s.path())
      {
        seen_paths.push(path.to_owned());
      }
      ScriptControl::Continue
    });
  }

  for cancel_active_first in [true, false] {
    let (c_end, s_end) = link(if cancel_active_first { 266 } else { 267 }, Plan::new());
    let opts = Options::client().with_max_concurrent_streams(2);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let mut seen_paths: Vec<String> = Vec::new();

    // Active streams A and long-lived E fill concurrency limit 2.
    let mut r_a = Box::pin(conn.send_request(Request::get("http://sim.test/a").unwrap()));
    let mut r_e = std::pin::pin!(conn.send_request(Request::get("http://sim.test/e").unwrap()));
    assert!(r_a.as_mut().poll(&mut cx).is_pending());
    assert!(r_e.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    collect_headers(&mut server, &mut seen_paths);
    assert_eq!(seen_paths, vec!["/a".to_owned(), "/e".to_owned()]);

    // Queue refusal retries B then C behind active A and E.
    let mut req_b = Request::get("http://sim.test/b").unwrap();
    req_b.options_mut().set_after_refusal(true);
    let mut r_b = Box::pin(conn.send_request(req_b));
    assert!(r_b.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);

    let mut req_c = Request::get("http://sim.test/c").unwrap();
    req_c.options_mut().set_after_refusal(true);
    let mut r_c = std::pin::pin!(conn.send_request(req_c));
    assert!(r_c.as_mut().poll(&mut cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut cx);
    assert_eq!(conn.stats().queued(), 2);

    // Drop A and B in either order before a single driver poll while E remains active.
    if cancel_active_first {
      drop(r_a);
      drop(r_b);
    } else {
      drop(r_b);
      drop(r_a);
    }

    let _ = Pin::new(&mut driver).poll(&mut cx);
    collect_headers(&mut server, &mut seen_paths);

    assert_eq!(
      seen_paths,
      vec!["/a".to_owned(), "/e".to_owned(), "/c".to_owned()],
      "cancelling A and queued refusal B in one batch must open C while E stays active (cancel_active_first={cancel_active_first})"
    );
    assert_eq!(conn.stats().queued(), 0);
    drop(server);
  }
}

#[tokio::test(start_paused = true)]
async fn expired_refusal_retry_does_not_block_next_retry_ahead_of_ordinary_open() {
  fn collect_headers(srv: &mut H2Server, seen_paths: &mut Vec<String>) {
    step_h2_server(srv, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
        && let Some(path) = peer.stream(stream_id).and_then(|s| s.path())
      {
        seen_paths.push(path.to_owned());
      }
      ScriptControl::Continue
    });
  }

  let (c_end, s_end) = link(268, Plan::new());
  let opts = Options::client().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut seen_paths: Vec<String> = Vec::new();

  let mut r_a = Box::pin(conn.send_request(Request::get("http://sim.test/a").unwrap()));
  assert!(r_a.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  collect_headers(&mut server, &mut seen_paths);
  assert_eq!(seen_paths, vec!["/a".to_owned()]);

  // Queue refusal retry B (short total timeout) then refusal retry C (long total timeout).
  let mut req_b = Request::get("http://sim.test/b")
    .unwrap()
    .with_total_timeout(Duration::from_millis(200));
  req_b.options_mut().set_after_refusal(true);
  let mut r_b = std::pin::pin!(conn.send_request(req_b));
  assert!(r_b.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);

  let mut req_c = Request::get("http://sim.test/c")
    .unwrap()
    .with_total_timeout(Duration::from_secs(10));
  req_c.options_mut().set_after_refusal(true);
  let mut r_c = std::pin::pin!(conn.send_request(req_c));
  assert!(r_c.as_mut().poll(&mut cx).is_pending());
  let _ = Pin::new(&mut driver).poll(&mut cx);
  assert_eq!(conn.stats().queued(), 2);

  // Advance to B's deadline, then cancel A and submit ordinary D before one driver poll.
  tokio::time::advance(Duration::from_millis(250)).await;
  drop(r_a);
  let mut r_d = std::pin::pin!(conn.send_request(Request::get("http://sim.test/d").unwrap()));
  assert!(r_d.as_mut().poll(&mut cx).is_pending());

  let _ = Pin::new(&mut driver).poll(&mut cx);
  collect_headers(&mut server, &mut seen_paths);

  assert_eq!(
    seen_paths,
    vec!["/a".to_owned(), "/c".to_owned()],
    "expired refusal retry B must not prevent waiting refusal C from opening ahead of ordinary D"
  );
  let Poll::Ready(Err(se)) = r_b.as_mut().poll(&mut cx) else {
    panic!("expired refusal retry B must fail with Total timeout");
  };
  assert_eq!(se.error().kind(), ErrorKind::Timeout(Phase::Total));
  assert!(r_d.as_mut().poll(&mut cx).is_pending());
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn buffered_flush_failure_on_final_stream_bytes_fails_client_driver() {
  /// Boxed stream that buffers writes and either fails `poll_flush` immediately or parks
  /// `poll_flush` until released to fail.
  struct BufferedFlushFailEnd {
    inner: End,
    pending_out: VecDeque<u8>,
    hold_flush: Arc<AtomicBool>,
    fail_flush: Arc<AtomicBool>,
  }

  impl AsyncRead for BufferedFlushFailEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for BufferedFlushFailEnd {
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
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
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

  for defer_flush in [false, true] {
    let (c_end, s_end) = link(if defer_flush { 270 } else { 269 }, Plan::new());
    let hold_flush = Arc::new(AtomicBool::new(false));
    let fail_flush = Arc::new(AtomicBool::new(false));
    let end = BufferedFlushFailEnd {
      inner: c_end,
      pending_out: VecDeque::new(),
      hold_flush: Arc::clone(&hold_flush),
      fail_flush: Arc::clone(&fail_flush),
    };
    let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/flush-fail")
          .unwrap()
          .with_body(body)
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    tx.send(Bytes::from(b"head-part".to_vec())).await.unwrap();
    let _ = Pin::new(&mut driver).poll(&mut cx);

    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
      {
        peer
          .send_response(stream_id, 200, &[], Vec::new(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = Pin::new(&mut driver).poll(&mut cx);

    let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("early 200 response must arrive");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    let _ = Pin::new(&mut driver).poll(&mut cx);

    // Send final upload bytes + shutdown together so `poll_write` takes them and advances
    // `Closing -> Closed`, then fail `poll_flush` (immediately or after parking in `Flush`).
    tx.send(Bytes::from(b"final-tail".to_vec())).await.unwrap();
    tx.finish(None);
    conn.shutdown();
    if defer_flush {
      hold_flush.store(true, Ordering::SeqCst);
      assert!(
        Pin::new(&mut driver).poll(&mut cx).is_pending(),
        "driver must wait for pending final flush before closing"
      );
      fail_flush.store(true, Ordering::SeqCst);
      hold_flush.store(false, Ordering::SeqCst);
    } else {
      fail_flush.store(true, Ordering::SeqCst);
    }

    let err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("losing unflushed final stream bytes during shutdown must fail ClientDriver");
    assert_eq!(err.kind(), ErrorKind::Closed);
    drop(server);
  }
}

#[tokio::test(start_paused = true)]
async fn stalled_buffered_flush_before_closed_times_out_client_driver() {
  struct BufferedHoldEnd {
    inner: End,
    pending_out: VecDeque<u8>,
    hold_flush: Arc<AtomicBool>,
  }

  impl AsyncRead for BufferedHoldEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for BufferedHoldEnd {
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
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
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

  let opts = Options::client().with_keep_alive(None).with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(2)))
      .with_response_head(None)
      .with_body(None)
      .with_idle(None)
      .with_linger(Some(Duration::from_secs(10))),
  );

  // Part A: stalled buffered flush in `Stage::Open` times out at `timeouts().write()`.
  {
    let (c_end, s_end) = link(271, Plan::new());
    let hold_flush = Arc::new(AtomicBool::new(false));
    let end = BufferedHoldEnd {
      inner: c_end,
      pending_out: VecDeque::new(),
      hold_flush: Arc::clone(&hold_flush),
    };
    let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut driver = std::pin::pin!(driver);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/stall-open")
          .unwrap()
          .with_body(body)
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    hold_flush.store(true, Ordering::SeqCst);
    tx.send(Bytes::from(b"buffered-chunk".to_vec()))
      .await
      .unwrap();
    assert!(driver.as_mut().poll(&mut cx).is_pending());

    let t0 = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(driver.as_mut().poll(&mut cx).is_pending());

    let err = driver
      .await
      .expect_err("stalled buffered flush before Closed must hit write timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    let elapsed = tokio::time::Instant::now().duration_since(t0);
    assert!(
      elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(3),
      "expected 2s write timeout, elapsed = {elapsed:?}"
    );
    drop(tx);
    drop(server);
  }

  // Part B: remaining write-timeout budget is preserved when entering `ServerEnd::Flush`.
  {
    let (c_end, s_end) = link(272, Plan::new());
    let hold_flush = Arc::new(AtomicBool::new(false));
    let end = BufferedHoldEnd {
      inner: c_end,
      pending_out: VecDeque::new(),
      hold_flush: Arc::clone(&hold_flush),
    };
    let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut driver = std::pin::pin!(driver);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/stall-budget")
          .unwrap()
          .with_body(body)
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    tx.send(Bytes::from(b"head-part".to_vec())).await.unwrap();
    let _ = driver.as_mut().poll(&mut cx);

    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
      {
        peer
          .send_response(stream_id, 200, &[], Vec::new(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = driver.as_mut().poll(&mut cx);

    let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("early 200 response must arrive");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    let _ = driver.as_mut().poll(&mut cx);

    // Hold flush while final DATA(END_STREAM) is taken into the transport buffer at `t0`.
    let t0 = tokio::time::Instant::now();
    hold_flush.store(true, Ordering::SeqCst);
    tx.send(Bytes::from(b"final-tail".to_vec())).await.unwrap();
    tx.finish(None);
    assert!(driver.as_mut().poll(&mut cx).is_pending());

    // After 1.2s, peer sends GOAWAY(NO_ERROR) so the engine transitions to `Closed` and enters
    // `ServerEnd::Flush` with 800ms remaining on the 2s write deadline (not a fresh 2s or 10s
    // linger).
    tokio::time::advance(Duration::from_millis(1_200)).await;
    server.send_goaway(H2Error::NoError, &[]).unwrap();
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert!(driver.as_mut().poll(&mut cx).is_pending());

    let err = driver
      .await
      .expect_err("ServerEnd::Flush must expire on preserved write-timeout budget");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    let elapsed = tokio::time::Instant::now().duration_since(t0);
    assert!(
      elapsed >= Duration::from_secs(2) && elapsed < Duration::from_millis(2_500),
      "expected preserved 2s write deadline across ServerEnd::Flush, elapsed = {elapsed:?}"
    );
    drop(server);
  }

  // Part C: delayed wakeup after `ServerEnd::Flush` deadline expiry must still fail with
  // `Timeout(Phase::Write)` even if `poll_flush` would now succeed or make >= 1024 B progress.
  for late_success in [true, false] {
    let (c_end, s_end) = link(if late_success { 273 } else { 274 }, Plan::new());
    let hold_flush = Arc::new(AtomicBool::new(false));
    let end = BufferedHoldEnd {
      inner: c_end,
      pending_out: VecDeque::new(),
      hold_flush: Arc::clone(&hold_flush),
    };
    let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::new(s_end);
    let mut driver = std::pin::pin!(driver);
    let mut cx = Context::from_waker(Waker::noop());

    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = driver.as_mut().poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req_fut = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/stall-late-wake")
          .unwrap()
          .with_body(body)
      )
    );
    assert!(req_fut.as_mut().poll(&mut cx).is_pending());
    tx.send(Bytes::from(b"head-part".to_vec())).await.unwrap();
    let _ = driver.as_mut().poll(&mut cx);

    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::Headers {
        stream_id,
        is_trailers: false,
        ..
      } = ev
      {
        peer
          .send_response(stream_id, 200, &[], Vec::new(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    let _ = driver.as_mut().poll(&mut cx);

    let Poll::Ready(Ok(resp)) = req_fut.as_mut().poll(&mut cx) else {
      panic!("early 200 response must arrive");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    let _ = driver.as_mut().poll(&mut cx);

    hold_flush.store(true, Ordering::SeqCst);
    tx.send(Bytes::from(vec![b'w'; 2048])).await.unwrap();
    tx.finish(None);
    conn.shutdown();
    assert!(driver.as_mut().poll(&mut cx).is_pending());

    // Advance past the 2s write deadline before polling again; even if the transport unblocks on
    // this late poll, `ServerEnd::Flush` must report `Timeout(Phase::Write)` before polling flush.
    tokio::time::advance(Duration::from_millis(2_500)).await;
    if late_success {
      hold_flush.store(false, Ordering::SeqCst);
    }
    let Poll::Ready(Err(err)) = driver.as_mut().poll(&mut cx) else {
      panic!("delayed ServerEnd::Flush wakeup past deadline must fail with Timeout(Write)");
    };
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    drop(server);
  }
}
