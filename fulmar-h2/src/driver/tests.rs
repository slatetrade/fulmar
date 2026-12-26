//! Unit tests for the `fulmar-h2` client driver that access internal types, lock counting,
//! handle drop ordering, and the `panic_after` test hook.

use crate::{ClientConnection, driver::client::Command};
use fulmar_net::SharedConnection;
use fulmar_proto::{mux::Threads, pool::Shared};
use std::fmt;

fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}
fn assert_unpin<T: Unpin>() {}
fn assert_clone<T: Clone>() {}
fn assert_debug<T: fmt::Debug>() {}
fn assert_shared<T: Shared + SharedConnection>() {}
#[cfg(any(feature = "tokio", feature = "smol"))]
fn assert_driver<N: agnostic_net::Net>()
where
  crate::ClientDriver<N>:
    std::future::Future<Output = Result<(), fulmar_proto::Error>> + Send + Unpin + fmt::Debug,
{
}

#[test]
fn the_types() {
  assert_clone::<ClientConnection>();
  assert_send::<ClientConnection>();
  assert_sync::<ClientConnection>();
  assert_unpin::<ClientConnection>();
  assert_debug::<ClientConnection>();
  assert_shared::<ClientConnection>();
  assert!(
    std::mem::size_of::<Command<Threads>>() <= 32,
    "Command<Threads> is {} bytes, expected <= 32",
    std::mem::size_of::<Command<Threads>>()
  );

  #[cfg(feature = "tokio")]
  {
    assert_driver::<agnostic_net::tokio::Net>();
    tokio_type_and_debug_checks();
  }
  #[cfg(feature = "smol")]
  {
    assert_driver::<agnostic_net::smol::Net>();
  }
}

#[cfg(feature = "tokio")]
fn tokio_type_and_debug_checks() {
  use crate::Options;
  use fulmar_net::NetStream;
  use fulmar_proto::{Body, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Request, RetryClass};
  use std::task::{Context, Poll};

  struct DummySource;
  impl BodySource for DummySource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      Poll::Ready(None)
    }
  }

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .expect("rt");
  rt.block_on(async {
    let (c_end, _s_end) = http_sim::link(1, http_sim::Plan::new());
    let stream = NetStream::<agnostic_net::tokio::TcpStream>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) =
      ClientConnection::new::<agnostic_net::tokio::Net>(stream, &Options::client())
        .expect("client new");

    let secret_path = "SECRET-PATH-MARKER-991";
    let secret_val = "SECRET-HEADER-VALUE-773";
    let secret_body = "SECRET-BODY-PAYLOAD-559";

    // Send a request into the inbox (first poll) and check Debug output withholds secrets.
    {
      let req = Request::post(&format!("http://secret-host-441.example/{secret_path}"))
        .unwrap()
        .with_field("x-secret", secret_val)
        .unwrap()
        .with_body(secret_body);
      let mut fut = std::pin::pin!(conn.send_request(req));
      let mut cx = Context::from_waker(std::task::Waker::noop());
      assert!(fut.as_mut().poll(&mut cx).is_pending());

      let conn_dbg = format!("{conn:?} {conn:#?}");
      let drv_dbg = format!("{driver:?} {driver:#?}");
      for marker in [secret_path, secret_val, secret_body, "secret-host-441"] {
        assert!(
          !conn_dbg.contains(marker),
          "ClientConnection Debug leaked {marker}"
        );
        assert!(
          !drv_dbg.contains(marker),
          "ClientDriver Debug leaked {marker}"
        );
      }
    }

    // Upgrade request refused on first poll with InvalidMessage + Unprocessed + request back.
    let up = Request::get("http://example.test/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap();
    let err = conn.send_request(up).await.expect_err("upgrade refused");
    let (e, back) = err.into_parts();
    assert_eq!(e.kind(), ErrorKind::InvalidMessage);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(back.is_some());

    // Channel body refused on first poll with Internal + Unprocessed + request back.
    let (_tx, ch_body) = Body::channel(1024);
    let ch_req = Request::post("http://example.test/ch")
      .unwrap()
      .with_body(ch_body);
    let err = conn
      .send_request(ch_req)
      .await
      .expect_err("channel refused");
    let (e, back) = err.into_parts();
    assert_eq!(e.kind(), ErrorKind::Internal);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(back.is_some());

    // Source body refused on first poll with Internal + Unprocessed + request back.
    let src_req = Request::post("http://example.test/src")
      .unwrap()
      .with_body(Body::from_source(Box::new(DummySource)));
    let err = conn
      .send_request(src_req)
      .await
      .expect_err("source refused");
    let (e, back) = err.into_parts();
    assert_eq!(e.kind(), ErrorKind::Internal);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(back.is_some());

    drop(driver);
  });
}

#[cfg(feature = "tokio")]
mod tokio_unit {
  use crate::{ClientConnection, Options, driver::client::Handle};
  use fulmar_net::NetStream;
  use fulmar_proto::{
    ConnectInfo, ErrorKind, Phase, Request, RetryClass, StatusCode, Timeouts,
    mux::{Lock, Sharing},
  };
  use futures_util::{AsyncRead, AsyncWrite};
  use h2_proto::{H2Error, Limits as CoreLimits};
  use http_sim::{
    End, Plan,
    h2::{H2Server, PeerEvent, ScriptControl},
    link,
  };
  use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
      Arc, Mutex, PoisonError, TryLockError,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;

  // --- Counting Sharing implementation for `the_counts` ---

  static LOCK_COUNT: AtomicUsize = AtomicUsize::new(0);

  struct CountingLock<T>(Mutex<T>);

  impl<T> Lock<T> for CountingLock<T> {
    fn new(value: T) -> Self {
      Self(Mutex::new(value))
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
      LOCK_COUNT.fetch_add(1, Ordering::SeqCst);
      f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
      LOCK_COUNT.fetch_add(1, Ordering::SeqCst);
      match self.0.try_lock() {
        Ok(mut guard) => Some(f(&mut guard)),
        Err(TryLockError::Poisoned(err)) => Some(f(&mut err.into_inner())),
        Err(TryLockError::WouldBlock) => None,
      }
    }
  }

  enum CountingSharing {}

  impl Sharing for CountingSharing {
    type Ref<T: 'static> = Arc<T>;
    type Lock<T: 'static> = CountingLock<T>;
    type Flag = AtomicBool;
  }

  struct IoCounters {
    read_bytes_calls: AtomicUsize,
    write_calls: AtomicUsize,
  }

  impl IoCounters {
    fn new() -> Arc<Self> {
      Arc::new(Self {
        read_bytes_calls: AtomicUsize::new(0),
        write_calls: AtomicUsize::new(0),
      })
    }

    fn reset(&self) {
      self.read_bytes_calls.store(0, Ordering::SeqCst);
      self.write_calls.store(0, Ordering::SeqCst);
    }
  }

  struct CountingEnd {
    inner: End,
    counters: Arc<IoCounters>,
  }

  impl AsyncRead for CountingEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
      if let Poll::Ready(Ok(n)) = poll
        && n > 0
      {
        self
          .counters
          .read_bytes_calls
          .fetch_add(1, Ordering::SeqCst);
      }
      poll
    }
  }

  impl AsyncWrite for CountingEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
      if let Poll::Ready(Ok(n)) = poll
        && n > 0
      {
        self.counters.write_calls.fetch_add(1, Ordering::SeqCst);
      }
      poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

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

  #[tokio::test(start_paused = true)]
  async fn the_counts() {
    let (c_end, s_end) = link(7, Plan::new());
    let io_counters = IoCounters::new();
    let wrapped = CountingEnd {
      inner: c_end,
      counters: Arc::clone(&io_counters),
    };
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<CountingSharing>::new::<TokioNet>(stream, &Options::client()).expect("handle new");

    let mut server = H2Server::new(s_end);
    let (owner_waker, owner_woken) = FlagWaker::new();
    let mut owner_cx = Context::from_waker(&owner_waker);

    let step_server = |srv: &mut H2Server, resp_body: &[u8]| {
      let mut cx = Context::from_waker(Waker::noop());
      let mut fut = std::pin::pin!(srv.run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          peer
            .send_response(sid, 200, &[], resp_body.to_vec(), None)
            .expect("send_response");
        }
        ScriptControl::Continue
      }));
      let _ = fut.as_mut().poll(&mut cx);
    };

    // Complete handshake and one warm-up exchange first.
    let _ = owner.poll(&mut owner_cx);
    step_server(&mut server, b"warmup");
    let _ = owner.poll(&mut owner_cx);
    step_server(&mut server, b"warmup");

    {
      let mut warm = handle.send_request(Request::get("http://sim.test/warm").unwrap());
      let (cw, _) = FlagWaker::new();
      let mut ccx = Context::from_waker(&cw);
      assert!(Pin::new(&mut warm).poll(&mut ccx).is_pending());
      assert!(owner.poll(&mut owner_cx).is_pending());
      step_server(&mut server, b"warmup");
      assert!(owner.poll(&mut owner_cx).is_pending());
      let Poll::Ready(Ok(resp)) = Pin::new(&mut warm).poll(&mut ccx) else {
        panic!("warm exchange must complete");
      };
      assert_eq!(resp.status(), StatusCode::OK);
    }

    // 1. Single GET and single POST with 400 octets: 6 locks, 3 woken polls, 1 poll_fill, 1 poll_write.
    let resp_400 = vec![b'r'; 400];
    for (label, req) in [
      ("GET", Request::get("http://sim.test/one").unwrap()),
      (
        "POST-400",
        Request::post("http://sim.test/post")
          .unwrap()
          .with_body(vec![b'p'; 400]),
      ),
    ] {
      let _ = owner_woken.take();
      io_counters.reset();
      LOCK_COUNT.store(0, Ordering::SeqCst);

      let mut fut = handle.send_request(req);
      let (caller_waker, caller_woken) = FlagWaker::new();
      let mut caller_cx = Context::from_waker(&caller_waker);

      let mut woken_polls = 0usize;

      // Initial poll pushes into inbox and wakes owner.
      assert!(Pin::new(&mut fut).poll(&mut caller_cx).is_pending());
      assert!(owner_woken.take(), "{label}: push must wake owner");

      // Woken poll #1: owner drains inbox, writes head (+ body) in 1 poll_write, parks.
      woken_polls += 1;
      assert!(owner.poll(&mut owner_cx).is_pending());

      // Server receives request and sends 400-byte response, waking owner via socket.
      step_server(&mut server, &resp_400);
      assert!(owner_woken.take(), "{label}: socket must wake owner");

      // Woken poll #2: owner reads in 1 poll_fill, puts reply (waking caller), parks.
      woken_polls += 1;
      assert!(owner.poll(&mut owner_cx).is_pending());
      assert!(caller_woken.take(), "{label}: reply must wake caller");

      // Woken poll #3: caller polls and takes Ready(Ok(resp)).
      woken_polls += 1;
      let Poll::Ready(Ok(resp)) = Pin::new(&mut fut).poll(&mut caller_cx) else {
        panic!("{label}: expected ready response");
      };
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(1024).await.unwrap(), resp_400);

      let locks = LOCK_COUNT.load(Ordering::SeqCst);
      let reads = io_counters.read_bytes_calls.load(Ordering::SeqCst);
      let writes = io_counters.write_calls.load(Ordering::SeqCst);
      assert_eq!(locks, 6, "{label}: expected 6 locks, got {locks}");
      assert_eq!(
        woken_polls, 3,
        "{label}: expected 3 woken polls, got {woken_polls}"
      );
      assert_eq!(
        reads, 1,
        "{label}: expected 1 poll_fill with octets, got {reads}"
      );
      assert_eq!(writes, 1, "{label}: expected 1 poll_write, got {writes}");
    }

    // 2. 16 requests pushed before the owner is polled: at most 4 locks each, 1 poll_write.
    let _ = owner_woken.take();
    io_counters.reset();
    LOCK_COUNT.store(0, Ordering::SeqCst);

    let mut futs = Vec::with_capacity(16);
    let mut wakers = Vec::with_capacity(16);
    for i in 0..16usize {
      let mut fut = handle.send_request(Request::get(&format!("http://sim.test/b/{i}")).unwrap());
      let (w, f) = FlagWaker::new();
      let mut cx = Context::from_waker(&w);
      assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
      futs.push(fut);
      wakers.push((w, f));
    }

    // Owner takes all 16 in one batch and writes all 16 in ONE poll_write.
    assert!(owner.poll(&mut owner_cx).is_pending());
    assert_eq!(
      io_counters.write_calls.load(Ordering::SeqCst),
      1,
      "all 16 requests must leave in one poll_write"
    );

    step_server(&mut server, b"ok");
    assert!(owner.poll(&mut owner_cx).is_pending());

    for (fut, (w, _)) in futs.iter_mut().zip(wakers.iter()) {
      let mut cx = Context::from_waker(w);
      let Poll::Ready(Ok(resp)) = Pin::new(fut).poll(&mut cx) else {
        panic!("batched request must be ready");
      };
      assert_eq!(resp.status(), StatusCode::OK);
    }

    let total_locks = LOCK_COUNT.load(Ordering::SeqCst);
    assert!(
      total_locks <= 16 * 4,
      "16 batched requests used {total_locks} locks (> 64 = 4 each)"
    );
  }

  #[tokio::test(start_paused = true)]
  async fn the_last_handle_goes() {
    // 1. With an answer still under way: it arrives even past `drain`, then GOAWAY, then end.
    {
      let (c_end, s_end) = link(21, Plan::new());
      let opts = Options::client()
        .with_timeouts(Timeouts::client().with_drain(Some(Duration::from_millis(200))));
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (handle, mut owner) =
        Handle::<fulmar_proto::mux::Threads>::new::<TokioNet>(stream, &opts).expect("new");

      let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<()>();
      let (seen_req_tx, seen_req_rx) = tokio::sync::oneshot::channel::<()>();

      let server_task = tokio::spawn(async move {
        let mut server = H2Server::new(s_end);
        let mut req_sid = None;
        let mut notified = Some(seen_req_tx);
        let mut answer_rx = Some(answer_rx);

        loop {
          tokio::select! {
            events = server.next_events() => {
              let mut eof = false;
              for ev in events {
                if let PeerEvent::StreamEnded(sid) = ev {
                  req_sid = Some(sid);
                  if let Some(tx) = notified.take() {
                    let _ = tx.send(());
                  }
                } else if matches!(ev, PeerEvent::Eof) {
                  eof = true;
                }
              }
              if eof {
                break;
              }
            }
            Ok(()) = async {
              match answer_rx.as_mut() {
                Some(rx) => rx.await,
                None => std::future::pending().await,
              }
            } => {
              answer_rx = None;
              let sid = req_sid.expect("stream arrived");
              server.send_response(sid, 200, &[], b"arrived".to_vec(), None).unwrap();
              let _ = server.flush().await;
            }
          }
        }
        server.into_report()
      });

      let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| owner.poll(cx)).await });

      let req_fut = handle.send_request(Request::get("http://sim.test/slow").unwrap());
      let req_task = tokio::spawn(req_fut);
      seen_req_rx.await.expect("server saw request");

      // Drop the LAST handle while the request is still in flight.
      drop(handle);

      // Advance well past `drain` (200 ms): `drain` must NOT have started while a port is open.
      tokio::time::sleep(Duration::from_millis(500)).await;
      assert!(
        !req_task.is_finished(),
        "request must still wait for answer"
      );

      // Now let the server answer.
      let _ = answer_tx.send(());
      let resp = req_task.await.unwrap().expect("answer must arrive");
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"arrived");

      let drv_res = driver_task.await.unwrap();
      assert!(drv_res.is_ok(), "driver must end cleanly: {drv_res:?}");

      let report = server_task.await.unwrap();
      assert!(
        report
          .goaways
          .iter()
          .any(|&(_, code)| code == H2Error::NoError),
        "client must send GOAWAY(NO_ERROR) after last answer arrives"
      );
    }

    // 2. Without any open request: ends immediately with GOAWAY.
    {
      let (c_end, s_end) = link(22, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) =
        ClientConnection::new::<TokioNet>(stream, &Options::client()).expect("new");

      let server_task = tokio::spawn(async move {
        let mut server = H2Server::new(s_end);
        server.run_script(|_, _| ScriptControl::Continue).await;
        server.into_report()
      });
      let driver_task = tokio::spawn(driver);

      tokio::task::yield_now().await;
      drop(conn);

      let drv_res = driver_task.await.unwrap();
      assert!(
        drv_res.is_ok(),
        "idle last-handle drop ends Ok: {drv_res:?}"
      );
      let report = server_task.await.unwrap();
      assert!(
        report
          .goaways
          .iter()
          .any(|&(_, code)| code == H2Error::NoError)
      );
    }
  }

  /// Wrapper around `End` that can panic or run a hook when armed or on the N-th `poll_write`.
  struct HookEnd {
    inner: End,
    writes: Arc<AtomicUsize>,
    armed: Arc<AtomicBool>,
    hook: Option<Box<dyn FnOnce() + Send>>,
    panic_on_armed: bool,
  }

  impl HookEnd {
    fn new(inner: End, writes: Arc<AtomicUsize>, armed: Arc<AtomicBool>) -> Self {
      Self {
        inner,
        writes,
        armed,
        hook: None,
        panic_on_armed: false,
      }
    }
  }

  impl AsyncRead for HookEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for HookEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
      if self.armed.load(Ordering::SeqCst) {
        if let Some(hook) = self.hook.take() {
          hook();
        }
        if self.panic_on_armed {
          panic!("simulated stream panic on poll_write #{n}");
        }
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

  async fn spawn_100(
    conn: &ClientConnection,
    tag: &'static str,
  ) -> Vec<tokio::task::JoinHandle<Result<fulmar_proto::Response, fulmar_proto::SendError>>> {
    let mut handles = Vec::with_capacity(100);
    for i in 0..100usize {
      let c = conn.clone();
      handles.push(tokio::spawn(async move {
        let req = Request::get(&format!("http://sim.test/{tag}/{i}")).unwrap();
        tokio::time::timeout(Duration::from_secs(3600), c.send_request(req))
          .await
          .expect("caller must not hang")
      }));
    }
    // Yield so every spawned task performs its first poll and pushes into the inbox.
    for _ in 0..8 {
      tokio::task::yield_now().await;
    }
    handles
  }

  #[tokio::test(start_paused = true)]
  async fn everybody_is_answered() {
    fn opts_big_queue() -> Options {
      Options::client()
        .with_max_concurrent_streams(100)
        .with_max_queued(400)
    }
    fn srv_limits() -> CoreLimits {
      CoreLimits::for_server().with_max_concurrent_streams(100)
    }

    // Row 1: drop before its first poll — 100 in inbox -> Closed, Unprocessed with request.
    {
      let (c_end, _s_end) = link(101, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      let inbox_tasks = spawn_100(&conn, "r1-inbox").await;
      drop(driver);
      for h in inbox_tasks {
        let (err, req) = h.await.unwrap().expect_err("must fail").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
    }

    // Row 2a & 2b: drop in the middle, and drop on a plain thread.
    for on_plain_thread in [false, true] {
      let (c_end, s_end) = link(102, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      let mut server = H2Server::with_limits(s_end, srv_limits());

      let mut cx = Context::from_waker(Waker::noop());
      // Handshake
      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);

      // 100 open + 100 in engine queue
      let open_tasks = spawn_100(&conn, "r2-open").await;
      let queued_tasks = spawn_100(&conn, "r2-queued").await;
      // Poll driver to move first 100 onto wire and next 100 into engine queue.
      for _ in 0..4 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      // 100 sitting in inbox (driver NOT polled after this!)
      let inbox_tasks = spawn_100(&conn, "r2-inbox").await;

      if on_plain_thread {
        std::thread::spawn(move || drop(driver)).join().unwrap();
      } else {
        drop(driver);
      }

      for h in inbox_tasks {
        let (err, req) = h.await.unwrap().expect_err("inbox").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in queued_tasks {
        let (err, req) = h.await.unwrap().expect_err("queued").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in open_tasks {
        let (err, req) = h.await.unwrap().expect_err("open").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        if err.retry_class() == RetryClass::Unprocessed {
          assert!(req.is_some());
        }
      }
    }

    // Row 2c: drop after its runtime has gone (plain-thread check within 10 s real time).
    std::thread::spawn(|| {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
      let (driver, mut open_futs, mut queued_futs, mut inbox_futs, _conn) = rt.block_on(async {
        let (c_end, s_end) = link(103, Plan::new());
        let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
        let (conn, mut driver) =
          ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
        let mut server = H2Server::with_limits(s_end, srv_limits());
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut driver).poll(&mut cx);
        {
          let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
          let _ = f.as_mut().poll(&mut cx);
        }
        let _ = Pin::new(&mut driver).poll(&mut cx);

        let make_100 = |c: &ClientConnection, tag: &str, cx: &mut Context<'_>| {
          let mut v = Vec::with_capacity(100);
          for i in 0..100usize {
            let req = Request::get(&format!("http://sim.test/{tag}/{i}")).unwrap();
            let mut fut = Box::pin(send_owned(c.clone(), req));
            let _ = fut.as_mut().poll(cx);
            v.push(fut);
          }
          v
        };
        let open_futs = make_100(&conn, "r2c-open", &mut cx);
        let queued_futs = make_100(&conn, "r2c-queued", &mut cx);
        for _ in 0..4 {
          let _ = Pin::new(&mut driver).poll(&mut cx);
          let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
          let _ = f.as_mut().poll(&mut cx);
        }
        let inbox_futs = make_100(&conn, "r2c-inbox", &mut cx);
        (driver, open_futs, queued_futs, inbox_futs, conn)
      });
      // Destroy the runtime completely BEFORE dropping `driver`.
      drop(rt);
      let start = std::time::Instant::now();
      drop(driver);
      assert!(start.elapsed() < Duration::from_secs(10));

      let mut cx = Context::from_waker(Waker::noop());
      for f in &mut inbox_futs {
        let Poll::Ready(Err(se)) = f.as_mut().poll(&mut cx) else {
          panic!("inbox future must resolve after drop");
        };
        let (err, req) = se.into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for f in &mut queued_futs {
        let Poll::Ready(Err(se)) = f.as_mut().poll(&mut cx) else {
          panic!("queued future must resolve after drop");
        };
        let (err, req) = se.into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for f in &mut open_futs {
        let Poll::Ready(Err(se)) = f.as_mut().poll(&mut cx) else {
          panic!("open future must resolve after drop");
        };
        assert_eq!(se.error().kind(), ErrorKind::Closed);
      }
    })
    .join()
    .unwrap();

    // Row 3: peer close, peer reset, and GOAWAY followed by peer close.
    for mode in ["close", "reset", "goaway_close"] {
      let (c_end, s_end) = link(104, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      let mut server = H2Server::with_limits(s_end, srv_limits());
      let mut cx = Context::from_waker(Waker::noop());

      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);

      let open_tasks = spawn_100(&conn, "r3-open").await;
      let queued_tasks = spawn_100(&conn, "r3-queued").await;
      if mode == "reset" {
        // Stop reading on server before polling client writes so unread bytes stay in flight,
        // causing `drop(server)` to trigger a TCP reset (`ConnectionReset`).
        server.set_stop_reading(true);
      }
      for _ in 0..4 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        if mode != "reset" {
          let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
          let _ = f.as_mut().poll(&mut cx);
        }
      }

      match mode {
        "close" => {
          let _ = server.close().await;
          drop(server);
        }
        "reset" => {
          drop(server);
        }
        "goaway_close" => {
          let _ = server.send_goaway(H2Error::NoError, &[]);
          let _ = server.close().await;
          drop(server);
        }
        _ => {}
      }

      // Drive driver to completion, then verify inbox push fails Closed + Unprocessed.
      let _ = std::future::poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
      let inbox_tasks = spawn_100(&conn, "r3-inbox").await;

      for h in inbox_tasks {
        let (err, req) = h.await.unwrap().expect_err("r3 inbox").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in queued_tasks {
        let (err, req) = h.await.unwrap().expect_err("r3 queued").into_parts();
        assert!(matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io));
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in open_tasks {
        let (err, req) = h.await.unwrap().expect_err("r3 open").into_parts();
        assert!(matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io));
        if err.retry_class() == RetryClass::Unprocessed {
          assert!(req.is_some());
        }
      }
    }

    // Row 4: `shutdown` with a `drain` that runs out.
    {
      type BoxedReqFut = Pin<
        Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>,
      >;
      let (c_end, s_end) = link(106, Plan::new());
      let opts = opts_big_queue()
        .with_timeouts(Timeouts::client().with_drain(Some(Duration::from_millis(200))));
      let writes = Arc::new(AtomicUsize::new(0));
      let armed = Arc::new(AtomicBool::new(false));
      let late_inbox: Arc<Mutex<Vec<BoxedReqFut>>> = Arc::new(Mutex::new(Vec::new()));
      let late_inbox_hook = Arc::clone(&late_inbox);
      let conn_slot: Arc<Mutex<Option<ClientConnection>>> = Arc::new(Mutex::new(None));
      let conn_slot_hook = Arc::clone(&conn_slot);

      let mut hook_end = HookEnd::new(c_end, Arc::clone(&writes), Arc::clone(&armed));
      hook_end.hook = Some(Box::new(move || {
        let c = conn_slot_hook.lock().unwrap().clone().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut list = late_inbox_hook.lock().unwrap();
        for i in 0..100usize {
          let req = Request::get(&format!("http://sim.test/r4-inbox/{i}")).unwrap();
          let mut fut: BoxedReqFut = Box::pin(send_owned(c.clone(), req));
          let _ = fut.as_mut().poll(&mut cx);
          list.push(fut);
        }
      }));

      let stream = NetStream::<TokioTcp>::boxed(hook_end, ConnectInfo::new(None));
      let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).unwrap();
      *conn_slot.lock().unwrap() = Some(conn.clone());

      let mut server = H2Server::with_limits(s_end, srv_limits());
      let mut cx = Context::from_waker(Waker::noop());
      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);

      let open_tasks = spawn_100(&conn, "r4-open").await;
      let queued_tasks = spawn_100(&conn, "r4-queued").await;
      for _ in 0..4 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }

      conn.shutdown();
      let _ = Pin::new(&mut driver).poll(&mut cx);

      // Queued 100 fail with ShutDown, Unprocessed, with request.
      for h in queued_tasks {
        let (err, req) = h.await.unwrap().expect_err("r4 queued").into_parts();
        assert_eq!(err.kind(), ErrorKind::ShutDown);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }

      // Arm hook so step 6 (writing RST_STREAM on drain expiry) pushes 100 into inbox right before step 7 finish().
      armed.store(true, Ordering::SeqCst);
      tokio::time::advance(Duration::from_millis(250)).await;
      let res = std::future::poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
      assert!(res.is_ok(), "shutdown + drain expiry returns Ok: {res:?}");

      let mut inbox_futs = std::mem::take(&mut *late_inbox.lock().unwrap());
      assert_eq!(inbox_futs.len(), 100);
      for f in &mut inbox_futs {
        let Poll::Ready(Err(se)) = f.as_mut().poll(&mut cx) else {
          panic!("r4 inbox must be answered");
        };
        let (err, req) = se.into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in open_tasks {
        let (err, _) = h.await.unwrap().expect_err("r4 open").into_parts();
        assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Drain));
        assert_eq!(err.retry_class(), RetryClass::Unknown);
      }
    }

    // Row 5: stream panics in its 3rd poll_write -> inbox: Closed/Unprocessed, engine queue & open: Internal/Unknown.
    {
      type BoxedReqFut = Pin<
        Box<dyn Future<Output = Result<fulmar_proto::Response, fulmar_proto::SendError>> + Send>,
      >;
      let (c_end, s_end) = link(107, Plan::new());
      let writes = Arc::new(AtomicUsize::new(0));
      let armed = Arc::new(AtomicBool::new(false));
      let inbox_holder: Arc<Mutex<Vec<BoxedReqFut>>> = Arc::new(Mutex::new(Vec::new()));
      let inbox_holder_hook = Arc::clone(&inbox_holder);
      let conn_for_hook: Arc<Mutex<Option<ClientConnection>>> = Arc::new(Mutex::new(None));
      let conn_for_hook2 = Arc::clone(&conn_for_hook);

      let mut hook_end = HookEnd::new(c_end, Arc::clone(&writes), Arc::clone(&armed));
      hook_end.panic_on_armed = true;
      hook_end.hook = Some(Box::new(move || {
        let c = conn_for_hook2.lock().unwrap().clone().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut list = inbox_holder_hook.lock().unwrap();
        for i in 0..100usize {
          let req = Request::get(&format!("http://sim.test/r5-inbox/{i}")).unwrap();
          let mut fut: BoxedReqFut = Box::pin(send_owned(c.clone(), req));
          let _ = fut.as_mut().poll(&mut cx);
          list.push(fut);
        }
      }));

      let stream = NetStream::<TokioTcp>::boxed(hook_end, ConnectInfo::new(None));
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      *conn_for_hook.lock().unwrap() = Some(conn.clone());

      let mut server = H2Server::with_limits(s_end, srv_limits());
      let mut cx = Context::from_waker(Waker::noop());

      // Write #1: preface + SETTINGS.
      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }

      // Open 100 + queue 100 -> Write #2 sends SETTINGS ACK + open streams.
      let open_tasks = spawn_100(&conn, "r5-open").await;
      let queued_tasks = spawn_100(&conn, "r5-queued").await;
      let _ = Pin::new(&mut driver).poll(&mut cx);
      assert_eq!(
        writes.load(Ordering::SeqCst),
        2,
        "expected 2 writes before 3rd"
      );

      // Arm panic for the 3rd poll_write (answering peer PING).
      armed.store(true, Ordering::SeqCst);
      let _ = server.send_ping([1, 2, 3, 4, 5, 6, 7, 8]);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut d = driver;
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut d).poll(&mut cx);
      }));
      assert!(panicked.is_err(), "3rd poll_write must panic");
      assert_eq!(writes.load(Ordering::SeqCst), 3);

      let mut inbox_futs = std::mem::take(&mut *inbox_holder.lock().unwrap());
      assert_eq!(inbox_futs.len(), 100);
      for f in &mut inbox_futs {
        let Poll::Ready(Err(se)) = f.as_mut().poll(&mut cx) else {
          panic!("r5 inbox must be answered");
        };
        let (err, req) = se.into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      for h in queued_tasks {
        let (err, _) = h.await.unwrap().expect_err("r5 queued").into_parts();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert_eq!(err.retry_class(), RetryClass::Unknown);
      }
      for h in open_tasks {
        let (err, _) = h.await.unwrap().expect_err("r5 open").into_parts();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert_eq!(err.retry_class(), RetryClass::Unknown);
      }
    }

    // Row 6: panic in command processing via `panic_after` -> remaining commands: Closed/Unprocessed.
    {
      let (c_end, _s_end) = link(108, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (handle, mut owner) =
        Handle::<fulmar_proto::mux::Threads>::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      owner.panic_after = Some(100);

      let mut carried = Vec::with_capacity(100);
      let mut left_in_commands = Vec::with_capacity(100);
      let mut cx = Context::from_waker(Waker::noop());
      for i in 0..100usize {
        let mut f =
          handle.send_request(Request::get(&format!("http://sim.test/r6-a/{i}")).unwrap());
        let _ = Pin::new(&mut f).poll(&mut cx);
        carried.push(f);
      }
      for i in 0..100usize {
        let mut f =
          handle.send_request(Request::get(&format!("http://sim.test/r6-b/{i}")).unwrap());
        let _ = Pin::new(&mut f).poll(&mut cx);
        left_in_commands.push(f);
      }

      let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut o = owner;
        let mut cx = Context::from_waker(Waker::noop());
        let _ = o.poll(&mut cx);
      }));
      assert!(panicked.is_err(), "panic_after must trigger");

      for f in &mut carried {
        let Poll::Ready(Err(se)) = Pin::new(f).poll(&mut cx) else {
          panic!("r6 carried must be answered");
        };
        assert_eq!(se.error().kind(), ErrorKind::Internal);
        assert_eq!(se.error().retry_class(), RetryClass::Unknown);
      }
      for f in &mut left_in_commands {
        let Poll::Ready(Err(se)) = Pin::new(f).poll(&mut cx) else {
          panic!("r6 commands must be answered");
        };
        let (err, req) = se.into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn finish_publishes_closed_counters_before_answering_replies() {
    // Observes `Handle` counters on every lock acquisition inside `Owner::finish` after
    // `hub.inbox.close()` (call #1). The second lock acquisition is `Reply::put` inside
    // `finish_remaining`, at which point `is_open()` must already be `false` and both
    // `free_streams()` and `queued()` must already be `0`.
    thread_local! {
      static CHECK_IN_FINISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
      static FINISH_LOCK_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
      static SAW_STALE_ON_REPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
      static OBSERVED_HANDLE: std::cell::RefCell<Option<Handle<FinishOrderSharing>>> =
        const { std::cell::RefCell::new(None) };
    }

    struct FinishOrderLock<T>(Mutex<T>);

    impl<T> Lock<T> for FinishOrderLock<T> {
      fn new(value: T) -> Self {
        Self(Mutex::new(value))
      }

      fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        if CHECK_IN_FINISH.with(std::cell::Cell::get) {
          let call = FINISH_LOCK_CALLS.with(|c| {
            let n = c.get() + 1;
            c.set(n);
            n
          });
          // Call #1 is `hub.inbox.close()`. Call #2+ are `Reply::put` and `hub.change.with`.
          if call >= 2 {
            OBSERVED_HANDLE.with(|cell| {
              if let Some(h) = cell.borrow().as_ref()
                && (h.is_open() || h.free_streams() != 0 || h.queued() != 0)
              {
                SAW_STALE_ON_REPLY.with(|s| s.set(true));
              }
            });
          }
        }
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
      }

      fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        match self.0.try_lock() {
          Ok(mut guard) => Some(f(&mut guard)),
          Err(TryLockError::Poisoned(err)) => Some(f(&mut err.into_inner())),
          Err(TryLockError::WouldBlock) => None,
        }
      }
    }

    enum FinishOrderSharing {}

    impl Sharing for FinishOrderSharing {
      type Ref<T: 'static> = Arc<T>;
      type Lock<T: 'static> = FinishOrderLock<T>;
      type Flag = AtomicBool;
    }

    let (c_end, s_end) = link(209, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<FinishOrderSharing>::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so `is_open() == true` and `free_streams() > 0`.
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);
    assert!(handle.is_open());
    assert!(handle.free_streams() > 0);

    // Queue a request in the inbox so `Owner::finish` answers its reply via `Reply::put`.
    let mut fut = handle.send_request(Request::get("http://sim.test/closed-first").unwrap());
    assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());

    OBSERVED_HANDLE.with(|cell| *cell.borrow_mut() = Some(handle.clone()));
    FINISH_LOCK_CALLS.with(|c| c.set(0));
    SAW_STALE_ON_REPLY.with(|s| s.set(false));
    CHECK_IN_FINISH.with(|c| c.set(true));

    drop(owner);

    CHECK_IN_FINISH.with(|c| c.set(false));
    OBSERVED_HANDLE.with(|cell| *cell.borrow_mut() = None);

    assert!(
      FINISH_LOCK_CALLS.with(std::cell::Cell::get) >= 2,
      "expected finish() to close inbox and answer reply"
    );
    assert!(
      !SAW_STALE_ON_REPLY.with(std::cell::Cell::get),
      "Reply::put ran before closed hub counters were published"
    );

    let Poll::Ready(Err(se)) = Pin::new(&mut fut).poll(&mut cx) else {
      panic!("request must fail with Closed");
    };
    assert_eq!(se.error().kind(), ErrorKind::Closed);
  }

  #[tokio::test(start_paused = true)]
  async fn failed_body_enqueue_resolves_request_instead_of_stranding() {
    let (c_end, s_end) = link(240, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<fulmar_proto::mux::Threads>::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake.
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);

    // Keep an anchor stream open so the connection stays alive.
    let mut anchor = handle.send_request(Request::get("http://sim.test/anchor").unwrap());
    assert!(Pin::new(&mut anchor).poll(&mut cx).is_pending());
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }

    // Force `engine.send` to fail with `SendRefused::Gone` on the next POST body push.
    owner.engine.out.fail_next_push = true;
    let mut failing = handle.send_request(
      Request::post("http://sim.test/fail-body")
        .unwrap()
        .with_body("payload-that-fails-enqueue"),
    );
    assert!(Pin::new(&mut failing).poll(&mut cx).is_pending());
    assert!(owner.poll(&mut cx).is_pending());

    // The request future MUST resolve promptly with Err rather than stranding while the
    // anchor stream keeps the connection alive.
    let Poll::Ready(Err(se)) = Pin::new(&mut failing).poll(&mut cx) else {
      panic!("failed body enqueue must resolve the request future immediately");
    };
    assert_eq!(se.error().kind(), ErrorKind::Internal);
    assert_eq!(se.error().retry_class(), RetryClass::Unknown);

    // Complete the anchor stream to prove the connection and its remaining streams stay healthy.
    server
      .send_response(
        h2_proto::StreamId::new(1).unwrap(),
        200,
        &[],
        b"anchor-ok".to_vec(),
        None,
      )
      .unwrap();
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    assert!(owner.poll(&mut cx).is_pending());
    let Poll::Ready(Ok(resp)) = Pin::new(&mut anchor).poll(&mut cx) else {
      panic!("anchor stream must still complete");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"anchor-ok");
  }

  #[tokio::test(start_paused = true)]
  async fn finish_publishes_closed_counters_before_closing_inbox() {
    // Observes `Handle` admission counters on the VERY FIRST lock acquisition inside
    // `Owner::finish` (`hub.inbox.close()`) during an abrupt transport teardown.
    thread_local! {
      static CHECK_IN_ABRUPT_FINISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
      static ABRUPT_LOCK_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
      static SAW_STALE_ON_INBOX_CLOSE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
      static ABRUPT_HANDLE: std::cell::RefCell<Option<Handle<AbruptOrderSharing>>> =
        const { std::cell::RefCell::new(None) };
    }

    struct AbruptOrderLock<T>(Mutex<T>);

    impl<T> Lock<T> for AbruptOrderLock<T> {
      fn new(value: T) -> Self {
        Self(Mutex::new(value))
      }

      fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        if CHECK_IN_ABRUPT_FINISH.with(std::cell::Cell::get) {
          ABRUPT_LOCK_CALLS.with(|c| c.set(c.get() + 1));
          // Call #1 is `hub.inbox.close()`, followed by `Reply::put` and `hub.change.with`.
          ABRUPT_HANDLE.with(|cell| {
            if let Some(h) = cell.borrow().as_ref()
              && (h.is_open() || h.free_streams() != 0 || h.queued() != 0)
            {
              SAW_STALE_ON_INBOX_CLOSE.with(|s| s.set(true));
            }
          });
        }
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
      }

      fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        match self.0.try_lock() {
          Ok(mut guard) => Some(f(&mut guard)),
          Err(TryLockError::Poisoned(err)) => Some(f(&mut err.into_inner())),
          Err(TryLockError::WouldBlock) => None,
        }
      }
    }

    enum AbruptOrderSharing {}

    impl Sharing for AbruptOrderSharing {
      type Ref<T: 'static> = Arc<T>;
      type Lock<T: 'static> = AbruptOrderLock<T>;
      type Flag = AtomicBool;
    }

    struct FailOnArmEnd {
      inner: End,
      arm: Arc<AtomicBool>,
    }

    impl AsyncRead for FailOnArmEnd {
      fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        if self.arm.load(Ordering::SeqCst) {
          CHECK_IN_ABRUPT_FINISH.with(|c| c.set(true));
          return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for FailOnArmEnd {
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

    let (c_end, s_end) = link(245, Plan::new());
    let arm = Arc::new(AtomicBool::new(false));
    let wrapped = FailOnArmEnd {
      inner: c_end,
      arm: Arc::clone(&arm),
    };
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<AbruptOrderSharing>::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so `is_open() == true` and `free_streams() > 0`.
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);
    assert!(handle.is_open());
    assert!(handle.free_streams() > 0);

    // Open an active stream so abrupt transport failure runs `abrupt_end` -> `finish`.
    let mut fut = handle.send_request(Request::get("http://sim.test/abrupt-close-order").unwrap());
    assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
    assert!(owner.poll(&mut cx).is_pending());

    ABRUPT_HANDLE.with(|cell| *cell.borrow_mut() = Some(handle.clone()));
    ABRUPT_LOCK_CALLS.with(|c| c.set(0));
    SAW_STALE_ON_INBOX_CLOSE.with(|s| s.set(false));
    arm.store(true, Ordering::SeqCst);

    let Poll::Ready(Err(_)) = owner.poll(&mut cx) else {
      panic!("abrupt transport reset with active request must end driver with Err");
    };

    CHECK_IN_ABRUPT_FINISH.with(|c| c.set(false));
    ABRUPT_HANDLE.with(|cell| *cell.borrow_mut() = None);

    assert!(
      ABRUPT_LOCK_CALLS.with(std::cell::Cell::get) >= 3,
      "expected finish() to acquire inbox.close, Reply::put, and change locks"
    );
    assert!(
      !SAW_STALE_ON_INBOX_CLOSE.with(std::cell::Cell::get),
      "hub.inbox.close() ran before closed admission counters were published"
    );
    assert!(!handle.is_open());
    assert_eq!(handle.free_streams(), 0);
    assert_eq!(handle.queued(), 0);

    let Poll::Ready(Err(_)) = Pin::new(&mut fut).poll(&mut cx) else {
      panic!("in-flight request must resolve Err on abrupt teardown");
    };
  }

  #[tokio::test(start_paused = true)]
  async fn failed_body_enqueue_on_unencoded_queued_request_returns_unprocessed_request() {
    use fulmar_proto::{Body, Bytes, Fields};

    let (c_end, s_end) = link(252, Plan::new());
    let limits = CoreLimits::for_server().with_max_concurrent_streams(1);
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<fulmar_proto::mux::Threads>::new::<TokioNet>(stream, &Options::client()).unwrap();
    let mut server = H2Server::with_limits(s_end, limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so client learns MAX_CONCURRENT_STREAMS = 1.
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }

    // Saturate peer concurrency = 1 with an active anchor stream so the next request stays
    // queued (`!is_encoded`) when `send_for_driver` runs.
    let mut anchor = handle.send_request(Request::get("http://sim.test/anchor-unencoded").unwrap());
    assert!(Pin::new(&mut anchor).poll(&mut cx).is_pending());
    assert!(owner.poll(&mut cx).is_pending());
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    assert_eq!(server.streams().len(), 1);

    // Force `out.push` to fail while the new POST request is queued and unencoded.
    owner.engine.out.fail_next_push = true;
    let mut trailers = Fields::new();
    trailers.append("x-tr", b"kept").unwrap();
    let mut req = Request::post("https://api.example/queued-fail-body")
      .unwrap()
      .with_field("x-custom", "keep")
      .unwrap()
      .with_field("x-secret", "hush")
      .unwrap()
      .with_idempotent(true)
      .with_total_timeout(Duration::from_secs(9))
      .with_body(Body::full_with_trailers(
        Bytes::from(b"unencoded-body".to_vec()),
        trailers,
      ));
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-secret")
      .unwrap();

    let mut failing = handle.send_request(req);
    assert!(Pin::new(&mut failing).poll(&mut cx).is_pending());
    assert!(owner.poll(&mut cx).is_pending());

    let Poll::Ready(Err(se)) = Pin::new(&mut failing).poll(&mut cx) else {
      panic!("failed body enqueue on unencoded queued request must resolve immediately");
    };
    let (err, returned) = se.into_parts();
    assert_eq!(err.kind(), ErrorKind::Internal);
    assert_eq!(
      err.retry_class(),
      RetryClass::Unprocessed,
      "unencoded queued request must be classified Unprocessed"
    );
    let back = returned.expect("unencoded queued request must be returned intact");
    assert_eq!(back.head().path(), "/queued-fail-body");
    assert_eq!(
      back.head().fields().get("x-custom"),
      Some(b"keep".as_slice())
    );
    let secret = back
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "x-secret")
      .expect("secret header preserved");
    assert_eq!(secret.value(), b"hush");
    assert!(secret.is_sensitive());
    assert!(back.options().is_idempotent());
    assert_eq!(back.options().total_timeout(), Some(Duration::from_secs(9)));
    let mut back_body = back.into_body();
    let mut payload = Vec::new();
    while let Some(chunk) = back_body.data().await {
      payload.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(payload, b"unencoded-body");
    assert_eq!(
      back_body
        .trailers()
        .expect("trailers preserved")
        .get("x-tr"),
      Some(b"kept".as_slice())
    );

    // Complete the anchor stream to verify the connection stays healthy.
    server
      .send_response(
        h2_proto::StreamId::new(1).unwrap(),
        200,
        &[],
        b"anchor-ok".to_vec(),
        None,
      )
      .unwrap();
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    assert!(owner.poll(&mut cx).is_pending());
    let Poll::Ready(Ok(resp)) = Pin::new(&mut anchor).poll(&mut cx) else {
      panic!("anchor stream must still complete");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"anchor-ok");
  }

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }
}
