#![cfg(feature = "tokio")]

//! Integration tests for the `fulmar-h2` client driver over `http-sim` and `hyper`.

mod common;

use fulmar_h2::{ClientConnection, KeepAlive, Options};
use fulmar_net::{Change, NetStream, SharedConnection};
use fulmar_proto::{
  Body, Bytes, ConnectInfo, ErrorKind, Fields, Limit, Method, Phase, Request, RetryClass,
  StatusCode, Timeouts, Version,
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
  task::{Context, Poll, Waker},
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

  // (e) Drop a request AFTER response HEADERS + partial DATA have arrived -> RST_STREAM(CANCEL).
  {
    let mut mid = std::pin::pin!(conn.send_request(Request::get("http://sim.test/mid").unwrap()));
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
    assert!(mid.as_mut().poll(&mut cx).is_pending());
    // Drop mid-body.
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let s3 = StreamId::new(3).unwrap();
  assert_eq!(server.stream(s3).unwrap().reset_code, Some(H2Error::Cancel));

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

  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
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

  for (label, res) in [("announced", r_ann), ("streamed", r_str)] {
    let Err(err) = res else {
      panic!("{label} must fail with Refused(Body)");
    };
    assert_eq!(err.error().kind(), ErrorKind::Refused(Limit::Body));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    let head = err
      .error()
      .head()
      .unwrap_or_else(|| panic!("{label} error must carry response head"));
    assert_eq!(head.status(), StatusCode::OK);
  }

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
            // Sleep briefly after seeing client FIN so a client that skipped linger and closed
            // with unread PINGs still in its recv queue would trigger RST before we drop `tcp`,
            // then close our side so a lingering client's `poll_discard` observes clean EOF.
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
                  // Queue trailing PING frames right behind the response so unread bytes
                  // sit in the client's kernel receive buffer when the client shuts down.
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
  // Hold `s_end` open without ever closing it so the client lingers in `OrderlyEnd::Discard`.
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Start orderly shutdown: driver writes GOAWAY, finishes `poll_shutdown`, and parks in
  // `OrderlyEnd::Discard` waiting on `linger` (10 s) while peer stays silent.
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

  // Also test the race where a request was pushed BEFORE `enter_orderly_shutdown` closed the
  // inbox (queued right behind `Command::Shutdown` in the same turn or raced into the inbox):
  // let driver finish its 10 s linger cleanly -> Ok(()).
  tokio::time::advance(Duration::from_secs(10)).await;
  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "clean poll_close + silent peer linger expiry must resolve Ok(()): {drv_res:?}"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn failed_or_stalled_orderly_shutdown_returns_driver_error() {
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

  // (a) `poll_close` returns `Err(BrokenPipe)` during orderly shutdown -> driver resolves Err.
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
    let err = driver
      .await
      .expect_err("poll_close BrokenPipe must fail driver future");
    assert!(
      matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io),
      "expected Closed or Io, got {err:?}"
    );
    srv.abort();
  }

  // (b) `poll_close` stalls past `linger` -> driver resolves Err(Timeout(Write)).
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
    let err = driver
      .await
      .expect_err("stalled poll_close past linger must fail driver future");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    srv.abort();
  }

  // (c) `poll_write` fails while writing final `GOAWAY` in `Closing` -> driver resolves Err.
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

    // Arm write failure right before sending final GOAWAY during shutdown.
    arm_fail.store(true, Ordering::SeqCst);
    conn.shutdown();
    let err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("failed final GOAWAY write in Closing must fail driver future");
    assert!(
      matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io),
      "expected Closed or Io, got {err:?}"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn canceling_active_before_queued_never_sends_queued_headers() {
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

  // Drop active stream A FIRST, then drop queued POST B SECOND, before polling the driver.
  // The driver must remove queued B before releasing active A so B's HEADERS never hit the wire.
  drop(req_a);
  drop(req_b);

  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  assert_eq!(
    server.streams().len(),
    1,
    "canceled queued POST B must never be opened or transmitted on the wire"
  );
  assert_eq!(
    server
      .stream(StreamId::new(1).unwrap())
      .expect("stream 1")
      .reset_code,
    Some(H2Error::Cancel)
  );
  assert!(server.stream(StreamId::new(3).unwrap()).is_none());
  assert_eq!(conn.queued(), 0);
  assert_eq!(conn.free_streams(), 1);

  // Verify the connection remains healthy and assigns stream 3 to the next real request.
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
  assert_eq!(
    server
      .stream(StreamId::new(3).unwrap())
      .expect("stream 3")
      .path(),
    Some("/after-cancel")
  );

  // Case 2: `[Open(C), Cancel(A), Cancel(B)]` in a single inbox batch — `Open(C)` runs before
  // `Cancel(A)` releases active A and settles; canceled queued B must be skipped via its gate
  // so only C opens on the next stream ID (stream 3), never B. Use a local client cap of 1
  // with server limit 2 so back-to-back `RST_STREAM(1)` + `HEADERS(3)` in one TCP write are
  // accepted by the server in a single `handle_bytes` call.
  {
    let (c_end, s_end) = link(255, Plan::new());
    let opts = Options::client().with_max_concurrent_streams(1);
    let limits = CoreLimits::for_server().with_max_concurrent_streams(2);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);

    // Handshake.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(conn.free_streams(), 1);

    let mut req_a2 =
      Box::pin(conn.send_request(Request::get("http://sim.test/active-a2").unwrap()));
    assert!(req_a2.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(server.streams().len(), 1);

    let mut req_b2 =
      Box::pin(conn.send_request(Request::post("http://sim.test/queued-b2").unwrap()));
    assert!(req_b2.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(conn.queued(), 1);

    // Push Open(C2), then Cancel(A2), then Cancel(B2) before polling the driver.
    let mut req_c2 =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/batch-c2").unwrap()));
    assert!(req_c2.as_mut().poll(&mut cx).is_pending());
    drop(req_a2);
    drop(req_b2);

    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |peer, ev| {
      if let PeerEvent::StreamEnded(sid) = ev
        && sid == StreamId::new(3).unwrap()
      {
        peer
          .send_response(sid, 200, &[], b"ok-c2".to_vec(), None)
          .unwrap();
      }
      ScriptControl::Continue
    });
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    let Poll::Ready(Ok(resp_c2)) = req_c2.as_mut().poll(&mut cx) else {
      panic!("req_c2 must succeed");
    };
    assert_eq!(resp_c2.status(), StatusCode::OK);
    assert_eq!(
      server
        .stream(StreamId::new(3).unwrap())
        .expect("stream 3")
        .path(),
      Some("/batch-c2"),
      "canceled queued B2 must be skipped in favor of live C2"
    );
    assert!(server.stream(StreamId::new(5).unwrap()).is_none());
  }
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

  let mut req1 = std::pin::pin!(conn.send_request(make_bad_post("http://sim.test/deferred-1")));
  let mut req2 = std::pin::pin!(conn.send_request(make_bad_post("http://sim.test/deferred-2")));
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
async fn queued_cancel_between_reads_never_sends_queued_headers() {
  type BoxedReqFut =
    Pin<Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>>;

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  struct DropOnSecondReadEnd {
    inner: End,
    arm: Arc<AtomicBool>,
    first_chunk_cap: Option<usize>,
    drop_slot: Arc<std::sync::Mutex<Option<BoxedReqFut>>>,
    reads_after_arm: usize,
  }

  impl AsyncRead for DropOnSecondReadEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.arm.load(Ordering::SeqCst) {
        if self.reads_after_arm == 0 {
          let cap = self.first_chunk_cap.unwrap_or(buf.len()).min(buf.len());
          let poll = Pin::new(&mut self.inner).poll_read(cx, &mut buf[..cap]);
          if let Poll::Ready(Ok(n)) = poll
            && n > 0
          {
            self.reads_after_arm = 1;
          }
          return poll;
        }
        if self.reads_after_arm == 1 {
          self.reads_after_arm = 2;
          let target = self.drop_slot.lock().unwrap().take();
          drop(target);
        }
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for DropOnSecondReadEnd {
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

  // Subcase A: B is dropped between read 1 (partial response) and read 2 (A's END_STREAM),
  // before `engine.receive` settles and promotes queued streams.
  {
    let (c_end, s_end) = link(249, Plan::new());
    let arm = Arc::new(AtomicBool::new(false));
    let drop_slot: Arc<std::sync::Mutex<Option<BoxedReqFut>>> =
      Arc::new(std::sync::Mutex::new(None));
    let wrapped = DropOnSecondReadEnd {
      inner: c_end,
      arm: Arc::clone(&arm),
      first_chunk_cap: Some(9),
      drop_slot: Arc::clone(&drop_slot),
      reads_after_arm: 0,
    };
    let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so client learns MAX_CONCURRENT_STREAMS = 1.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Open active stream A (stream 1) and queue bodiless POST B.
    let mut req_a =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/active-a").unwrap()));
    assert!(req_a.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let mut req_b: BoxedReqFut = Box::pin(send_owned(
      conn.clone(),
      Request::post("http://sim.test/queued-b").unwrap(),
    ));
    assert!(req_b.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(server.streams().len(), 1);
    assert_eq!(conn.queued(), 1);

    // Queue A's response (`HEADERS` + `DATA(END_STREAM)`), then arm the hook so `req_b` is
    // dropped after read 1 delivers the first 9 bytes and right before read 2 delivers END_STREAM.
    server
      .send_response(
        StreamId::new(1).unwrap(),
        200,
        &[],
        b"hello-a".to_vec(),
        None,
      )
      .unwrap();
    server.flush().await.unwrap();
    *drop_slot.lock().unwrap() = Some(req_b);
    arm.store(true, Ordering::SeqCst);

    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let Poll::Ready(Ok(resp_a)) = req_a.as_mut().poll(&mut cx) else {
      panic!("stream A response must arrive");
    };
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(resp_a.into_body().collect(64).await.unwrap(), b"hello-a");
    assert_eq!(
      server.streams().len(),
      1,
      "queued POST B dropped between reads must never appear on the wire"
    );
    assert!(server.stream(StreamId::new(3).unwrap()).is_none());
    assert_eq!(conn.queued(), 0);
    assert_eq!(conn.free_streams(), 1);
  }

  // Subcase B: A is a flow-control-blocked POST that gets an early 413 response; B is dropped
  // right before read 2 returns Pending, so `hand_over` -> `engine.release` must NOT promote B.
  {
    let (c_end, s_end) = link(250, Plan::new());
    let arm = Arc::new(AtomicBool::new(false));
    let drop_slot: Arc<std::sync::Mutex<Option<BoxedReqFut>>> =
      Arc::new(std::sync::Mutex::new(None));
    let wrapped = DropOnSecondReadEnd {
      inner: c_end,
      arm: Arc::clone(&arm),
      first_chunk_cap: None,
      drop_slot: Arc::clone(&drop_slot),
      reads_after_arm: 0,
    };
    let limits = CoreLimits::for_server()
      .with_max_concurrent_streams(1)
      .with_initial_window_size(16)
      .unwrap();
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    server.set_auto_release(false);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Active POST A (blocked upload) + queued bodiless POST B.
    let mut req_a = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/upload-a")
          .unwrap()
          .with_body(vec![b'a'; 64]),
      ),
    );
    assert!(req_a.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let mut req_b: BoxedReqFut = Box::pin(send_owned(
      conn.clone(),
      Request::post("http://sim.test/queued-b-handover").unwrap(),
    ));
    assert!(req_b.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(server.streams().len(), 1);
    assert_eq!(conn.queued(), 1);

    // Server sends early complete 413 response; read 1 delivers 413 (stream 1 still open in core
    // because upload half is open), read 2 drops `req_b` and returns Pending, then `hand_over`
    // releases stream 1. B must already be canceled before `hand_over` releases stream 1.
    server
      .send_response(StreamId::new(1).unwrap(), 413, &[], Vec::new(), None)
      .unwrap();
    server.flush().await.unwrap();
    *drop_slot.lock().unwrap() = Some(req_b);
    arm.store(true, Ordering::SeqCst);

    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let Poll::Ready(Ok(resp_a)) = req_a.as_mut().poll(&mut cx) else {
      panic!("early 413 response must arrive");
    };
    assert_eq!(resp_a.status(), StatusCode::CONTENT_TOO_LARGE);
    assert_eq!(
      server.streams().len(),
      1,
      "queued POST B dropped before hand_over release must never appear on the wire"
    );
    assert!(server.stream(StreamId::new(3).unwrap()).is_none());
    assert_eq!(conn.queued(), 0);
    assert_eq!(conn.free_streams(), 1);
  }
}

#[tokio::test(start_paused = true)]
async fn shutdown_goaway_write_error_not_masked_by_later_read_error() {
  struct WriteThenReadFailEnd {
    inner: End,
    arm_fail: Arc<AtomicBool>,
    write_failed: bool,
  }

  impl AsyncRead for WriteThenReadFailEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.write_failed {
        return Poll::Ready(Err(io::Error::other("later-read-failed")));
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for WriteThenReadFailEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if self.arm_fail.load(Ordering::SeqCst) {
        self.write_failed = true;
        return Poll::Ready(Err(io::Error::new(
          io::ErrorKind::BrokenPipe,
          "goaway-write-failed",
        )));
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

  let (c_end, s_end) = link(251, Plan::new());
  let arm_fail = Arc::new(AtomicBool::new(false));
  let wrapped = WriteThenReadFailEnd {
    inner: c_end,
    arm_fail: Arc::clone(&arm_fail),
    write_failed: false,
  };
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Open an in-flight request whose response remains unfinished (`has_unfinished == true`).
  let mut req =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/in-flight").unwrap()));
  assert!(req.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);

  // Fail the shutdown GOAWAY write with `BrokenPipe` (`ErrorKind::Closed`), then return a
  // distinct read error (`io::ErrorKind::Other` -> `ErrorKind::Io`) on the next read poll.
  arm_fail.store(true, Ordering::SeqCst);
  conn.shutdown();

  let drv_err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
    .await
    .expect_err("failed GOAWAY write must fail the driver future");
  assert_eq!(
    drv_err.kind(),
    ErrorKind::Closed,
    "saved shutdown GOAWAY write error must not be masked by later read error: {drv_err:?}"
  );
  let io_source = std::error::Error::source(&drv_err)
    .and_then(|src| src.downcast_ref::<io::Error>())
    .expect("driver error must carry io::Error source");
  assert_eq!(io_source.kind(), io::ErrorKind::BrokenPipe);

  let Poll::Ready(Err(_)) = req.as_mut().poll(&mut cx) else {
    panic!("unfinished request must resolve Err");
  };
}

#[tokio::test(start_paused = true)]
async fn max_queued_bound_preserved_across_reads_and_writes() {
  type BoxedReqFut =
    Pin<Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>>;

  enum PushOutcome {
    Accepted,
    Rejected {
      kind: ErrorKind,
      class: RetryClass,
      path: String,
    },
  }

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  struct PushDuringReadsEnd {
    inner: End,
    arm: Arc<AtomicBool>,
    conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>>,
    held_futs: Arc<std::sync::Mutex<Vec<BoxedReqFut>>>,
    over_cap_result: Arc<std::sync::Mutex<Option<PushOutcome>>>,
    reads_after_arm: usize,
  }

  impl AsyncRead for PushDuringReadsEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.arm.load(Ordering::SeqCst) {
        if self.reads_after_arm == 0 {
          let cap = 9usize.min(buf.len());
          let poll = Pin::new(&mut self.inner).poll_read(cx, &mut buf[..cap]);
          if let Poll::Ready(Ok(n)) = poll
            && n > 0
          {
            self.reads_after_arm = 1;
            let conn = self.conn_slot.lock().unwrap().clone().unwrap();
            let mut noop_cx = Context::from_waker(Waker::noop());
            let mut held = self.held_futs.lock().unwrap();
            for i in 0..2usize {
              let mut fut: BoxedReqFut = Box::pin(send_owned(
                conn.clone(),
                Request::get(&format!("http://sim.test/fill-{i}")).unwrap(),
              ));
              assert!(fut.as_mut().poll(&mut noop_cx).is_pending());
              held.push(fut);
            }
          }
          return poll;
        }
        if self.reads_after_arm == 1 {
          self.reads_after_arm = 2;
          let conn = self.conn_slot.lock().unwrap().clone().unwrap();
          let mut noop_cx = Context::from_waker(Waker::noop());
          let mut over = std::pin::pin!(send_owned(
            conn,
            Request::get("http://sim.test/over-cap").unwrap(),
          ));
          let outcome = match over.as_mut().poll(&mut noop_cx) {
            Poll::Pending | Poll::Ready(Ok(_)) => PushOutcome::Accepted,
            Poll::Ready(Err(se)) => {
              let (err, back) = se.into_parts();
              let path = back.map(|r| r.head().path().to_owned()).unwrap_or_default();
              PushOutcome::Rejected {
                kind: err.kind(),
                class: err.retry_class(),
                path,
              }
            }
          };
          *self.over_cap_result.lock().unwrap() = Some(outcome);
        }
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for PushDuringReadsEnd {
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

  let (c_end, s_end) = link(253, Plan::new());
  let arm = Arc::new(AtomicBool::new(false));
  let conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>> =
    Arc::new(std::sync::Mutex::new(None));
  let held_futs: Arc<std::sync::Mutex<Vec<BoxedReqFut>>> =
    Arc::new(std::sync::Mutex::new(Vec::new()));
  let over_cap_result: Arc<std::sync::Mutex<Option<PushOutcome>>> =
    Arc::new(std::sync::Mutex::new(None));

  let wrapped = PushDuringReadsEnd {
    inner: c_end,
    arm: Arc::clone(&arm),
    conn_slot: Arc::clone(&conn_slot),
    held_futs: Arc::clone(&held_futs),
    over_cap_result: Arc::clone(&over_cap_result),
    reads_after_arm: 0,
  };
  let opts = Options::client().with_max_queued(2);
  let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  *conn_slot.lock().unwrap() = Some(conn.clone());

  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Saturate concurrency = 1 with stream A and place 1 request B in `engine.queue`.
  let mut req_a = std::pin::pin!(conn.send_request(Request::get("http://sim.test/a").unwrap()));
  assert!(req_a.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut req_b = std::pin::pin!(conn.send_request(Request::get("http://sim.test/b").unwrap()));
  assert!(req_b.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(conn.queued(), 1);

  // Queue A's 200 response across two reads: read 1 fills the inbox to `max_queued = 2`,
  // and read 2 attempts a 3rd push which must be refused as `PoolFull` instead of bypassing
  // the inbox cap into `Owner::commands`.
  server
    .send_response(
      StreamId::new(1).unwrap(),
      200,
      &[],
      b"hello-cap".to_vec(),
      None,
    )
    .unwrap();
  server.flush().await.unwrap();
  arm.store(true, Ordering::SeqCst);

  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  let outcome = over_cap_result
    .lock()
    .unwrap()
    .take()
    .expect("read 2 must have attempted the 3rd push");
  let PushOutcome::Rejected { kind, class, path } = outcome else {
    panic!("3rd request exceeding max_queued=2 during reads must be rejected with PoolFull");
  };
  assert_eq!(kind, ErrorKind::PoolFull);
  assert_eq!(class, RetryClass::Unprocessed);
  assert_eq!(path, "/over-cap");

  held_futs.lock().unwrap().clear();
  *conn_slot.lock().unwrap() = None;
}

#[tokio::test(start_paused = true)]
async fn shutdown_goaway_write_error_not_masked_by_protocol_fault() {
  struct WriteFailThenInvalidFrameEnd {
    inner: End,
    arm_fail: Arc<AtomicBool>,
    write_failed: bool,
    injected: bool,
  }

  impl AsyncRead for WriteFailThenInvalidFrameEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.write_failed && !self.injected {
        self.injected = true;
        // Invalid SETTINGS ACK frame with non-zero payload length (1 byte) -> Protocol fault.
        let invalid = [0u8, 0, 1, 0x04, 0x01, 0, 0, 0, 0, 0];
        let n = invalid.len().min(buf.len());
        buf[..n].copy_from_slice(&invalid[..n]);
        return Poll::Ready(Ok(n));
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for WriteFailThenInvalidFrameEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if self.arm_fail.load(Ordering::SeqCst) {
        self.write_failed = true;
        return Poll::Ready(Err(io::Error::new(
          io::ErrorKind::BrokenPipe,
          "goaway-write-failed",
        )));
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

  let (c_end, s_end) = link(254, Plan::new());
  let arm_fail = Arc::new(AtomicBool::new(false));
  let wrapped = WriteFailThenInvalidFrameEnd {
    inner: c_end,
    arm_fail: Arc::clone(&arm_fail),
    write_failed: false,
    injected: false,
  };
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake and open one pending request.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let mut req =
    std::pin::pin!(conn.send_request(Request::get("http://sim.test/proto-after-err").unwrap()));
  assert!(req.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Fail shutdown GOAWAY write with BrokenPipe, then feed invalid frame bytes so `engine.receive`
  // returns a Protocol fault; driver must report the earlier GOAWAY write error, not Protocol.
  arm_fail.store(true, Ordering::SeqCst);
  conn.shutdown();

  let drv_err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
    .await
    .expect_err("failed GOAWAY write must fail the driver future");
  assert_eq!(
    drv_err.kind(),
    ErrorKind::Closed,
    "shutdown GOAWAY write error must not be masked by later Protocol fault: {drv_err:?}"
  );
  let io_source = std::error::Error::source(&drv_err)
    .and_then(|src| src.downcast_ref::<io::Error>())
    .expect("driver error must preserve io::Error source");
  assert_eq!(io_source.kind(), io::ErrorKind::BrokenPipe);

  let Poll::Ready(Err(_)) = req.as_mut().poll(&mut cx) else {
    panic!("unfinished request must resolve Err");
  };
}

#[tokio::test(start_paused = true)]
async fn deferred_open_failure_with_empty_body_and_trailers_returns_request() {
  let (c_end, s_end) = link(256, Plan::new());
  let limits = CoreLimits::for_server().with_max_header_list_size(128);
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake so client receives peer SETTINGS_MAX_HEADER_LIST_SIZE = 128.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Build a request with empty body + trailers (`end == false`, `body.is_empty() == true`)
  // whose headers exceed the peer's 128-byte header list limit so `open_next` queues a
  // deferred failure while `engine.finish` returns `Err(SendRefused::Gone)`.
  let pad = "a".repeat(256);
  let mut trailers = Fields::new();
  trailers.append("x-tr", b"kept").unwrap();
  let req = Request::post("https://api.example/oversized-head-with-trailers")
    .unwrap()
    .with_field("x-pad", pad.as_str())
    .unwrap()
    .with_body(Body::full_with_trailers(Bytes::new(), trailers));

  let mut req_fut = std::pin::pin!(conn.send_request(req));
  assert!(req_fut.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

  let Poll::Ready(Err(se)) = req_fut.as_mut().poll(&mut cx) else {
    panic!(
      "oversized head with empty body and trailers must fail immediately via deferred failure"
    );
  };
  let (err, returned) = se.into_parts();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  let back = returned.expect("deferred open failure must return the original request intact");
  assert_eq!(back.head().path(), "/oversized-head-with-trailers");
  assert_eq!(back.head().fields().get("x-pad"), Some(pad.as_bytes()));
  let mut body = back.into_body();
  assert!(body.data().await.is_none());
  assert_eq!(
    body.trailers().expect("trailers preserved").get("x-tr"),
    Some(b"kept".as_slice())
  );
  assert_eq!(server.streams().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn shutdown_from_waker_never_sends_queued_request_behind_full_batch() {
  use std::task::Wake;

  struct GateWritesEnd {
    inner: End,
    allow_write: Arc<AtomicBool>,
  }

  impl AsyncRead for GateWritesEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for GateWritesEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if !self.allow_write.load(Ordering::SeqCst) {
        return Poll::Pending;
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

  struct ShutdownOnWake {
    conn: ClientConnection,
    allow_write: Arc<AtomicBool>,
    fired: Arc<AtomicBool>,
  }

  impl Wake for ShutdownOnWake {
    fn wake(self: Arc<Self>) {
      self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
      if !self.fired.swap(true, Ordering::SeqCst) {
        self.conn.shutdown();
        self.allow_write.store(true, Ordering::SeqCst);
      }
    }
  }

  let (c_end, s_end) = link(257, Plan::new());
  let allow_write = Arc::new(AtomicBool::new(true));
  let wrapped = GateWritesEnd {
    inner: c_end,
    allow_write: Arc::clone(&allow_write),
  };
  let opts = Options::client().with_write_burst(16 * 1024);
  let limits = CoreLimits::for_server().with_max_concurrent_streams(10);
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::with_limits(s_end, limits);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake with spare stream concurrency (10) and writes allowed.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Open request A (stream 1) with a waker that synchronously calls `conn.shutdown()` and
  // unblocks writes when A's answer is handed over.
  let fired = Arc::new(AtomicBool::new(false));
  let a_waker = Waker::from(Arc::new(ShutdownOnWake {
    conn: conn.clone(),
    allow_write: Arc::clone(&allow_write),
    fired: Arc::clone(&fired),
  }));
  let mut a_cx = Context::from_waker(&a_waker);
  let mut req_a = std::pin::pin!(conn.send_request(Request::get("http://sim.test/a").unwrap()));
  assert!(req_a.as_mut().poll(&mut a_cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  assert_eq!(server.streams().len(), 1);

  // Block transport writes so filler request F fills the 16 KiB outbound batch, forcing
  // request B to stay queued despite spare stream concurrency.
  allow_write.store(false, Ordering::SeqCst);
  let mut req_f = std::pin::pin!(
    conn.send_request(
      Request::post("http://sim.test/fill")
        .unwrap()
        .with_body(vec![b'f'; 32 * 1024]),
    )
  );
  assert!(req_f.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

  let mut trailers = Fields::new();
  trailers.append("x-tr", b"kept").unwrap();
  let req_b_val = Request::post("http://sim.test/must-not-send")
    .unwrap()
    .with_field("x-keep", "yes")
    .unwrap()
    .with_body(Body::full_with_trailers(
      Bytes::from(b"never-wire".to_vec()),
      trailers,
    ));
  let mut req_b = std::pin::pin!(conn.send_request(req_b_val));
  assert!(req_b.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  assert_eq!(
    conn.queued(),
    1,
    "request B must be queued behind the full outbound batch"
  );

  // Answer request A: waking A's reply calls `conn.shutdown()` and unblocks writes before the
  // write phase drains F's batch in the same round. Request B must NOT be promoted and sent.
  server
    .send_response(
      StreamId::new(1).unwrap(),
      200,
      &[],
      b"answer-a".to_vec(),
      None,
    )
    .unwrap();
  server.flush().await.unwrap();

  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  assert!(
    fired.load(Ordering::SeqCst),
    "A's reply waker must have fired and called shutdown()"
  );

  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Request A succeeded cleanly.
  let Poll::Ready(Ok(resp_a)) = req_a.as_mut().poll(&mut cx) else {
    panic!("request A must resolve Ok");
  };
  assert_eq!(resp_a.status(), StatusCode::OK);
  assert_eq!(resp_a.into_body().collect(64).await.unwrap(), b"answer-a");

  // Request B must never reach the peer and must resolve ShutDown + Unprocessed with Request intact.
  let Poll::Ready(Err(se_b)) = req_b.as_mut().poll(&mut cx) else {
    panic!("queued request B must fail with ShutDown without being transmitted");
  };
  let (err_b, returned_b) = se_b.into_parts();
  assert_eq!(err_b.kind(), ErrorKind::ShutDown);
  assert_eq!(err_b.retry_class(), RetryClass::Unprocessed);
  let back_b = returned_b.expect("queued request B must return its original Request intact");
  assert_eq!(back_b.head().path(), "/must-not-send");
  assert_eq!(
    back_b.head().fields().get("x-keep"),
    Some(b"yes".as_slice())
  );
  let mut body_b = back_b.into_body();
  let mut payload_b = Vec::new();
  while let Some(chunk) = body_b.data().await {
    payload_b.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(payload_b, b"never-wire");
  assert_eq!(
    body_b.trailers().expect("trailers preserved").get("x-tr"),
    Some(b"kept".as_slice())
  );

  assert_eq!(
    server.streams().len(),
    2,
    "server must only see stream A and stream F, never queued stream B"
  );
  for st in server.streams().values() {
    assert_ne!(
      st.path(),
      Some("/must-not-send"),
      "queued request B HEADERS must never reach the peer after shutdown()"
    );
  }

  // Finish the already-open stream F and verify graceful shutdown completes cleanly.
  server
    .send_response(
      StreamId::new(3).unwrap(),
      200,
      &[],
      b"fill-ok".to_vec(),
      None,
    )
    .unwrap();
  server.flush().await.unwrap();
  let _ = server.close().await;

  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "graceful shutdown must finish Ok: {drv_res:?}"
  );

  let Poll::Ready(Ok(resp_f)) = req_f.as_mut().poll(&mut cx) else {
    panic!("already-open stream F must still complete Ok during graceful shutdown");
  };
  assert_eq!(resp_f.status(), StatusCode::OK);
  assert_eq!(resp_f.into_body().collect(64).await.unwrap(), b"fill-ok");
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn delayed_poll_after_shutdown_expires_drain_before_releasing_continue() {
  let (c_end, s_end) = link(258, Plan::new());
  let opts = Options::client().with_timeouts(
    Timeouts::client()
      .with_drain(Some(Duration::from_secs(1)))
      .with_continue_wait(Some(Duration::from_secs(2))),
  );
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Send an Expect: 100-continue POST so its headers reach the server while its body waits.
  let req = Request::post("http://sim.test/expect-100")
    .unwrap()
    .with_expect_continue(true)
    .with_body(vec![b'c'; 1024]);
  let mut req_fut = std::pin::pin!(conn.send_request(req));
  assert!(req_fut.as_mut().poll(&mut cx).is_pending());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let sid = StreamId::new(1).unwrap();
  assert_eq!(server.streams().len(), 1);
  assert!(
    server.stream(sid).unwrap().data.is_empty(),
    "body must remain held waiting for 100 Continue"
  );

  // Request shutdown at t = 0, then delay polling the driver past both drain (1 s) and
  // continue_wait (2 s). Drain must expire from t = 0 before continue_wait releases DATA.
  conn.shutdown();
  tokio::time::advance(Duration::from_millis(2_500)).await;

  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  let st = server.stream(sid).unwrap();
  assert!(
    st.data.is_empty(),
    "held upload body DATA must never be transmitted after drain expiry (got {} bytes)",
    st.data.len()
  );
  assert_eq!(
    st.reset_code,
    Some(H2Error::Cancel),
    "expired drain must reset the held stream with CANCEL"
  );

  let Poll::Ready(Err(se)) = req_fut.as_mut().poll(&mut cx) else {
    panic!("held stream must fail with Timeout(Drain)");
  };
  assert_eq!(se.error().kind(), ErrorKind::Timeout(Phase::Drain));
  assert_eq!(se.error().retry_class(), RetryClass::Unknown);

  let _ = server.close().await;
  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "shutdown after drain expiry must finish Ok: {drv_res:?}"
  );
  drop(server);
}

#[tokio::test(start_paused = true)]
async fn eof_after_inbox_take_reports_shutdown_for_waiting_inbox_request() {
  type BoxedReqFut =
    Pin<Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>>;

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  struct PushOpenAndShutdownBeforeEofEnd {
    inner: End,
    arm: Arc<AtomicBool>,
    fired: Arc<AtomicBool>,
    conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>>,
    held_fut: Arc<std::sync::Mutex<Option<BoxedReqFut>>>,
  }

  impl AsyncRead for PushOpenAndShutdownBeforeEofEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.arm.load(Ordering::SeqCst) && !self.fired.swap(true, Ordering::SeqCst) {
        let conn = self.conn_slot.lock().unwrap().clone().unwrap();
        let mut trailers = Fields::new();
        trailers.append("x-tr", b"kept").unwrap();
        let req = Request::post("http://sim.test/inbox-before-eof")
          .unwrap()
          .with_field("x-keep", "yes")
          .unwrap()
          .with_body(Body::full_with_trailers(
            Bytes::from(b"inbox-body".to_vec()),
            trailers,
          ));
        let mut fut: BoxedReqFut = Box::pin(send_owned(conn.clone(), req));
        let mut noop_cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut noop_cx).is_pending());
        *self.held_fut.lock().unwrap() = Some(fut);
        conn.shutdown();
        return Poll::Ready(Ok(0));
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for PushOpenAndShutdownBeforeEofEnd {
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

  let (c_end, s_end) = link(259, Plan::new());
  let arm = Arc::new(AtomicBool::new(false));
  let fired = Arc::new(AtomicBool::new(false));
  let conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>> =
    Arc::new(std::sync::Mutex::new(None));
  let held_fut: Arc<std::sync::Mutex<Option<BoxedReqFut>>> = Arc::new(std::sync::Mutex::new(None));

  let wrapped = PushOpenAndShutdownBeforeEofEnd {
    inner: c_end,
    arm: Arc::clone(&arm),
    fired: Arc::clone(&fired),
    conn_slot: Arc::clone(&conn_slot),
    held_fut: Arc::clone(&held_fut),
  };
  let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  *conn_slot.lock().unwrap() = Some(conn);

  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);
  let _ = Pin::new(&mut driver).poll(&mut cx);
  step_h2_server(&mut server, |_, _| ScriptControl::Continue);

  // Arm poll_read so after the inbox drain, Open + conn.shutdown() arrive right before EOF.
  arm.store(true, Ordering::SeqCst);
  let drv_res = poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
  assert!(
    drv_res.is_ok(),
    "idle clean EOF must finish driver Ok: {drv_res:?}"
  );
  assert!(fired.load(Ordering::SeqCst));

  let mut req_fut = held_fut
    .lock()
    .unwrap()
    .take()
    .expect("hook must have queued request");
  let Poll::Ready(Err(se)) = req_fut.as_mut().poll(&mut cx) else {
    panic!("waiting inbox request must resolve Err");
  };
  let (err, returned) = se.into_parts();
  assert_eq!(
    err.kind(),
    ErrorKind::ShutDown,
    "waiting inbox request with pending shutdown() must report ShutDown, not Closed: {err:?}"
  );
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  let back = returned.expect("waiting inbox request must return its original Request intact");
  assert_eq!(back.head().path(), "/inbox-before-eof");
  assert_eq!(back.head().fields().get("x-keep"), Some(b"yes".as_slice()));
  let mut body = back.into_body();
  let mut payload = Vec::new();
  while let Some(chunk) = body.data().await {
    payload.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(payload, b"inbox-body");
  assert_eq!(
    body.trailers().expect("trailers preserved").get("x-tr"),
    Some(b"kept".as_slice())
  );
  assert!(server.streams().is_empty());

  *conn_slot.lock().unwrap() = None;
}

#[tokio::test(start_paused = true)]
async fn queued_and_inbox_requests_both_get_shutdown_on_drop_or_eof() {
  type BoxedReqFut =
    Pin<Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>>;

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  fn build_tagged_post(path: &str, key: &str, body: &[u8], trailer: &str) -> Request {
    let mut trailers = Fields::new();
    trailers.append("x-t", trailer.as_bytes()).unwrap();
    Request::post(&format!("http://sim.test{path}"))
      .unwrap()
      .with_field("x-k", key)
      .unwrap()
      .with_body(Body::full_with_trailers(
        Bytes::from(body.to_vec()),
        trailers,
      ))
  }

  async fn assert_shutdown_returned(
    se: fulmar_proto::SendError,
    expected_path: &str,
    expected_key: &str,
    expected_body: &[u8],
    expected_trailer: &str,
  ) {
    let (err, returned) = se.into_parts();
    assert_eq!(
      err.kind(),
      ErrorKind::ShutDown,
      "{expected_path}: expected ShutDown, got {err:?}"
    );
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    let back = returned.expect("unencoded request must return its original Request intact");
    assert_eq!(back.head().path(), expected_path);
    assert_eq!(
      back.head().fields().get("x-k"),
      Some(expected_key.as_bytes())
    );
    let mut body = back.into_body();
    let mut payload = Vec::new();
    while let Some(chunk) = body.data().await {
      payload.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(payload, expected_body);
    assert_eq!(
      body.trailers().expect("trailers preserved").get("x-t"),
      Some(expected_trailer.as_bytes())
    );
  }

  // Case 1: drop `driver` immediately after `conn.shutdown()` while B is in `engine.queue`
  // and C is in `hub.inbox`.
  {
    let (c_end, s_end) = link(260, Plan::new());
    let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Open active request A and queue request B in `engine.queue`.
    let mut req_a = std::pin::pin!(conn.send_request(Request::get("http://sim.test/a").unwrap()));
    assert!(req_a.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    assert_eq!(server.streams().len(), 1);

    let mut req_b =
      std::pin::pin!(conn.send_request(build_tagged_post("/queued-b", "b", b"body-b", "tb")));
    assert!(req_b.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    assert_eq!(conn.queued(), 1);

    // Push request C into `hub.inbox`, request shutdown, and immediately drop `driver`.
    let mut req_c =
      std::pin::pin!(conn.send_request(build_tagged_post("/inbox-c", "c", b"body-c", "tc")));
    assert!(req_c.as_mut().poll(&mut cx).is_pending());
    conn.shutdown();
    drop(driver);

    let Poll::Ready(Err(se_b)) = req_b.as_mut().poll(&mut cx) else {
      panic!("engine-queued request B must resolve Err on driver drop");
    };
    assert_shutdown_returned(se_b, "/queued-b", "b", b"body-b", "tb").await;

    let Poll::Ready(Err(se_c)) = req_c.as_mut().poll(&mut cx) else {
      panic!("inbox-queued request C must resolve Err on driver drop");
    };
    assert_shutdown_returned(se_c, "/inbox-c", "c", b"body-c", "tc").await;

    let Poll::Ready(Err(se_a)) = req_a.as_mut().poll(&mut cx) else {
      panic!("active request A must resolve Err on driver drop");
    };
    assert_eq!(se_a.error().kind(), ErrorKind::Closed);
  }

  // Case 2: transport EOF during `poll_read` right after `Open(C)` + `conn.shutdown()` while
  // B is already in `engine.queue`.
  {
    struct PushCAndShutdownBeforeEofEnd {
      inner: End,
      arm: Arc<AtomicBool>,
      fired: Arc<AtomicBool>,
      conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>>,
      held_c: Arc<std::sync::Mutex<Option<BoxedReqFut>>>,
    }

    impl AsyncRead for PushCAndShutdownBeforeEofEnd {
      fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        if self.arm.load(Ordering::SeqCst) && !self.fired.swap(true, Ordering::SeqCst) {
          let conn = self.conn_slot.lock().unwrap().clone().unwrap();
          let mut fut: BoxedReqFut = Box::pin(send_owned(
            conn.clone(),
            build_tagged_post("/inbox-c", "c", b"body-c", "tc"),
          ));
          let mut noop_cx = Context::from_waker(Waker::noop());
          assert!(fut.as_mut().poll(&mut noop_cx).is_pending());
          *self.held_c.lock().unwrap() = Some(fut);
          conn.shutdown();
          return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for PushCAndShutdownBeforeEofEnd {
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

    let (c_end, s_end) = link(261, Plan::new());
    let arm = Arc::new(AtomicBool::new(false));
    let fired = Arc::new(AtomicBool::new(false));
    let conn_slot: Arc<std::sync::Mutex<Option<ClientConnection>>> =
      Arc::new(std::sync::Mutex::new(None));
    let held_c: Arc<std::sync::Mutex<Option<BoxedReqFut>>> = Arc::new(std::sync::Mutex::new(None));

    let wrapped = PushCAndShutdownBeforeEofEnd {
      inner: c_end,
      arm: Arc::clone(&arm),
      fired: Arc::clone(&fired),
      conn_slot: Arc::clone(&conn_slot),
      held_c: Arc::clone(&held_c),
    };
    let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    *conn_slot.lock().unwrap() = Some(conn.clone());

    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);
    let _ = Pin::new(&mut driver).poll(&mut cx);
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    // Open active request A and queue request B in `engine.queue`.
    let mut req_a = std::pin::pin!(conn.send_request(Request::get("http://sim.test/a").unwrap()));
    assert!(req_a.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    step_h2_server(&mut server, |_, _| ScriptControl::Continue);

    let mut req_b =
      std::pin::pin!(conn.send_request(build_tagged_post("/queued-b", "b", b"body-b", "tb")));
    assert!(req_b.as_mut().poll(&mut cx).is_pending());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    assert_eq!(conn.queued(), 1);

    arm.store(true, Ordering::SeqCst);
    let drv_err = poll_fn(|cx| Pin::new(&mut driver).poll(cx))
      .await
      .expect_err("EOF with active stream A must end driver with Closed");
    assert_eq!(drv_err.kind(), ErrorKind::Closed);
    assert!(fired.load(Ordering::SeqCst));

    let Poll::Ready(Err(se_b)) = req_b.as_mut().poll(&mut cx) else {
      panic!("engine-queued request B must resolve Err on EOF after shutdown()");
    };
    assert_shutdown_returned(se_b, "/queued-b", "b", b"body-b", "tb").await;

    let mut req_c = held_c.lock().unwrap().take().expect("hook queued C");
    let Poll::Ready(Err(se_c)) = req_c.as_mut().poll(&mut cx) else {
      panic!("inbox-queued request C must resolve Err on EOF after shutdown()");
    };
    assert_shutdown_returned(se_c, "/inbox-c", "c", b"body-c", "tc").await;

    let Poll::Ready(Err(se_a)) = req_a.as_mut().poll(&mut cx) else {
      panic!("active request A must resolve Err on EOF");
    };
    assert_eq!(se_a.error().kind(), ErrorKind::Closed);

    *conn_slot.lock().unwrap() = None;
  }
}
