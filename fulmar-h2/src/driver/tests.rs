//! Unit tests for the `fulmar-h2` client driver that access internal types, lock counting,
//! handle drop ordering, and the `panic_after` test hook.

#[cfg(fulmar_loom)]
mod loom;

use crate::ClientConnection;
#[cfg(not(fulmar_loom))]
use crate::{
  BodyWriter, Exchange, Responder, Switch, Tunnel, UpgradeError,
  driver::{client::Command, server::ServerCommand},
};
use fulmar_net::SharedConnection;
#[cfg(not(fulmar_loom))]
use fulmar_proto::mux::Threads;
use fulmar_proto::pool::Shared;
use std::fmt;

fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}
fn assert_unpin<T: Unpin>() {}
fn assert_clone<T: Clone>() {}
fn assert_debug<T: fmt::Debug>() {}
fn assert_shared<T: Shared + SharedConnection>() {}
#[cfg(not(fulmar_loom))]
fn assert_duplex<T: fulmar_net::Duplex + Unpin + Send + 'static + fmt::Debug>() {}
#[cfg(not(fulmar_loom))]
fn assert_error<T: std::error::Error + Send + fmt::Debug + fmt::Display>() {}
#[cfg(all(any(feature = "tokio", feature = "smol"), not(fulmar_loom)))]
fn assert_driver<N: agnostic_net::Net>()
where
  crate::ClientDriver<N>:
    std::future::Future<Output = Result<(), fulmar_proto::Error>> + Send + Unpin + fmt::Debug,
{
}
#[cfg(all(any(feature = "tokio", feature = "smol"), not(fulmar_loom)))]
fn assert_server_conn<N: agnostic_net::Net>()
where
  crate::ServerConnection<N>: Send + Unpin + fmt::Debug,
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
  #[cfg(not(fulmar_loom))]
  {
    assert_send::<Exchange>();
    assert_debug::<Exchange>();
    assert_send::<Responder>();
    assert_debug::<Responder>();
    assert_send::<BodyWriter>();
    assert_debug::<BodyWriter>();
    assert_duplex::<Tunnel>();
    assert_send::<Switch>();
    assert_debug::<Switch>();
    assert_error::<UpgradeError>();
    assert!(
      std::mem::size_of::<Command<Threads>>() <= 32,
      "Command<Threads> is {} bytes, expected <= 32",
      std::mem::size_of::<Command<Threads>>()
    );
    assert!(
      std::mem::size_of::<ServerCommand<Threads>>() <= 32,
      "ServerCommand<Threads> is {} bytes, expected <= 32",
      std::mem::size_of::<ServerCommand<Threads>>()
    );
  }

  #[cfg(all(feature = "tokio", not(fulmar_loom)))]
  {
    assert_driver::<agnostic_net::tokio::Net>();
    assert_server_conn::<agnostic_net::tokio::Net>();
    tokio_type_and_debug_checks();
  }
  #[cfg(all(feature = "smol", not(fulmar_loom)))]
  {
    assert_driver::<agnostic_net::smol::Net>();
    assert_server_conn::<agnostic_net::smol::Net>();
  }
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
fn tokio_type_and_debug_checks() {
  use crate::Options;
  use fulmar_net::NetStream;
  use fulmar_proto::{ConnectInfo, ErrorKind, Request, RetryClass};
  use std::task::Context;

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

    drop(driver);

    // Server types: Debug must withhold request target, header values, and body payload.
    {
      use crate::ServerConnection;
      use fulmar_proto::{BodyLength, Response, StatusCode};
      use http_sim::h2::{H2Client, ScriptControl};

      let (c_end, s_end) = http_sim::link(2, http_sim::Plan::new());
      let mut client = H2Client::new(c_end);
      let stream =
        NetStream::<agnostic_net::tokio::TcpStream>::boxed(s_end, ConnectInfo::new(None));
      let mut srv =
        ServerConnection::<agnostic_net::tokio::Net>::new(stream, &Options::server()).unwrap();
      let mut cx = Context::from_waker(std::task::Waker::noop());

      let _ = client.send_request(
        "POST",
        "http",
        "secret-host-441.example",
        &format!("/{secret_path}"),
        &[("x-secret", secret_val)],
        secret_body.as_bytes().to_vec(),
        None,
      );
      {
        let mut f = std::pin::pin!(client.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let exchange = match srv.poll_next_request(&mut cx) {
        std::task::Poll::Ready(Ok(Some(ex))) => ex,
        other => panic!("expected request, got {other:?}"),
      };

      let srv_dbg = format!("{srv:?} {srv:#?}");
      let ex_dbg = format!("{exchange:?} {exchange:#?}");
      let (_req, responder) = exchange.into_parts();
      let resp_dbg = format!("{responder:?} {responder:#?}");
      let writer = responder
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .expect("start writer");
      let writer_dbg = format!("{writer:?} {writer:#?}");

      for marker in [secret_path, secret_val, secret_body, "secret-host-441"] {
        for (name, text) in [
          ("ServerConnection", &srv_dbg),
          ("Exchange", &ex_dbg),
          ("Responder", &resp_dbg),
          ("BodyWriter", &writer_dbg),
        ] {
          assert!(!text.contains(marker), "{name} Debug leaked {marker}");
        }
      }
      drop(writer);
      drop(srv);
    }
  });
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
mod tokio_unit {
  use crate::{ClientConnection, Options, driver::client::Handle};
  use fulmar_net::NetStream;
  use fulmar_proto::{
    Body, BodySource, Bytes, Closed, ConnectInfo, Error, ErrorKind, Phase, Request, Response,
    RetryClass, SendError, StatusCode, Timeouts,
    mux::{Lock, Sharing, Threads},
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

  // --- Counting Sharing implementation for `the_counts` and `server_the_counts` ---

  static LOCK_COUNTS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

  struct CountingLock<T, const SLOT: usize>(Mutex<T>);

  impl<T, const SLOT: usize> Lock<T> for CountingLock<T, SLOT> {
    fn new(value: T) -> Self {
      Self(Mutex::new(value))
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
      LOCK_COUNTS[SLOT].fetch_add(1, Ordering::SeqCst);
      f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
      LOCK_COUNTS[SLOT].fetch_add(1, Ordering::SeqCst);
      match self.0.try_lock() {
        Ok(mut guard) => Some(f(&mut guard)),
        Err(TryLockError::Poisoned(err)) => Some(f(&mut err.into_inner())),
        Err(TryLockError::WouldBlock) => None,
      }
    }
  }

  struct CountingSharing<const SLOT: usize>;

  impl<const SLOT: usize> Sharing for CountingSharing<SLOT> {
    type Ref<T: 'static> = Arc<T>;
    type Lock<T: 'static> = CountingLock<T, SLOT>;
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
      Handle::<CountingSharing<0>>::new::<TokioNet>(stream, &Options::client())
        .expect("handle new");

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
      LOCK_COUNTS[0].store(0, Ordering::SeqCst);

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

      let locks = LOCK_COUNTS[0].load(Ordering::SeqCst);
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
    LOCK_COUNTS[0].store(0, Ordering::SeqCst);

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

    let total_locks = LOCK_COUNTS[0].load(Ordering::SeqCst);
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

  struct PendingSource(Arc<AtomicBool>);

  impl BodySource for PendingSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      Poll::Pending
    }

    fn abandon(self: Box<Self>) {
      self.0.store(true, Ordering::SeqCst);
    }
  }

  type BoxedReqFut = Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send>>;
  type BoxedDataFut = Pin<Box<dyn Future<Output = Option<Result<Bytes, Error>>> + Send>>;
  type BoxedCollectFut = Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send>>;
  type BoxedSendFut = Pin<Box<dyn Future<Output = Result<(), Closed>> + Send>>;
  type BoxedClosedFut = Pin<Box<dyn Future<Output = ()> + Send>>;
  type CollectSlot = Arc<Mutex<Option<Result<Vec<u8>, Error>>>>;

  struct BodySleepers {
    data_fut: BoxedDataFut,
    collect_active_fut: BoxedCollectFut,
    collect_inbox_resp: Option<Response>,
    collect_inbox_fut: Option<BoxedCollectFut>,
    collect_inbox_ready: Option<Result<Vec<u8>, Error>>,
    ch_send_fut: BoxedSendFut,
    ch_closed_fut: BoxedClosedFut,
    ch_send_req_fut: BoxedReqFut,
    ch_closed_req_fut: BoxedReqFut,
    src_req_fut: BoxedReqFut,
    src_abandoned: Arc<AtomicBool>,
  }

  impl BodySleepers {
    fn arm_collect_inbox(&mut self, cx: &mut Context<'_>) {
      if let Some(resp) = self.collect_inbox_resp.take() {
        let mut fut: BoxedCollectFut = Box::pin(resp.into_body().collect(64 * 1024));
        assert!(
          fut.as_mut().poll(cx).is_pending(),
          "collect_inbox must stay pending until teardown"
        );
        self.collect_inbox_fut = Some(fut);
      }
    }

    fn take_collect_inbox_resp(&mut self) -> Response {
      self
        .collect_inbox_resp
        .take()
        .expect("collect_inbox_resp present")
    }

    fn assert_all_answered(
      &mut self,
      cx: &mut Context<'_>,
      label: &str,
      check_err: impl Fn(&Error, &str),
      check_collect_inbox_err: impl Fn(&Error, &str),
    ) {
      let Poll::Ready(Some(Err(e))) = self.data_fut.as_mut().poll(cx) else {
        panic!("{label}: data sleeper must resolve with error");
      };
      check_err(&e, "data");

      let Poll::Ready(Err(e)) = self.collect_active_fut.as_mut().poll(cx) else {
        panic!("{label}: active collect sleeper must resolve with error");
      };
      check_err(&e, "collect_active");

      if let Some(res) = self.collect_inbox_ready.take() {
        let Err(e) = res else {
          panic!("{label}: inbox collect sleeper must resolve with error");
        };
        check_collect_inbox_err(&e, "collect_inbox");
      } else if let Some(fut) = self.collect_inbox_fut.as_mut() {
        let Poll::Ready(Err(e)) = fut.as_mut().poll(cx) else {
          panic!("{label}: inbox collect sleeper must resolve with error");
        };
        check_collect_inbox_err(&e, "collect_inbox");
      }

      let Poll::Ready(Err(Closed)) = self.ch_send_fut.as_mut().poll(cx) else {
        panic!("{label}: BodySender::send must resolve with Closed");
      };
      let Poll::Ready(()) = self.ch_closed_fut.as_mut().poll(cx) else {
        panic!("{label}: BodySender::closed must resolve");
      };

      let Poll::Ready(Err(se)) = self.ch_send_req_fut.as_mut().poll(cx) else {
        panic!("{label}: ch_send request must resolve with error");
      };
      check_err(se.error(), "ch_send_req");

      let Poll::Ready(Err(se)) = self.ch_closed_req_fut.as_mut().poll(cx) else {
        panic!("{label}: ch_closed request must resolve with error");
      };
      check_err(se.error(), "ch_closed_req");

      let Poll::Ready(Err(se)) = self.src_req_fut.as_mut().poll(cx) else {
        panic!("{label}: pending-source request must resolve with error");
      };
      check_err(se.error(), "src_req");
      assert!(
        self.src_abandoned.load(Ordering::SeqCst),
        "{label}: pending BodySource must be abandoned"
      );
    }
  }

  fn setup_body_sleepers(
    make_req: &mut impl FnMut(Request) -> BoxedReqFut,
    poll_drv: &mut impl FnMut(&mut Context<'_>),
    server: &mut H2Server,
    cx: &mut Context<'_>,
  ) -> BodySleepers {
    server.set_auto_release(false);

    let step_heads = |srv: &mut H2Server, cx: &mut Context<'_>| {
      let mut f = std::pin::pin!(srv.run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev
          && let Some(st) = peer.stream(sid)
          && st.path().is_some_and(|p| p.starts_with("/sl/"))
        {
          peer.send_response_head(sid, 200, &[], false).unwrap();
        }
        ScriptControl::Continue
      }));
      let _ = f.as_mut().poll(cx);
    };

    let mut r_data = make_req(Request::get("http://sim.test/sl/data").unwrap());
    let mut r_col_act = make_req(Request::get("http://sim.test/sl/collect-active").unwrap());
    let mut r_col_inb = make_req(Request::get("http://sim.test/sl/collect-inbox").unwrap());
    assert!(r_data.as_mut().poll(cx).is_pending());
    assert!(r_col_act.as_mut().poll(cx).is_pending());
    assert!(r_col_inb.as_mut().poll(cx).is_pending());

    for _ in 0..4 {
      poll_drv(cx);
      step_heads(server, cx);
    }

    let Poll::Ready(Ok(resp_data)) = r_data.as_mut().poll(cx) else {
      panic!("sl/data head must arrive");
    };
    let Poll::Ready(Ok(resp_col_act)) = r_col_act.as_mut().poll(cx) else {
      panic!("sl/collect-active head must arrive");
    };
    let Poll::Ready(Ok(resp_col_inb)) = r_col_inb.as_mut().poll(cx) else {
      panic!("sl/collect-inbox head must arrive");
    };

    let mut data_fut: BoxedDataFut = Box::pin(async move {
      let mut b = resp_data.into_body();
      b.data().await
    });
    assert!(data_fut.as_mut().poll(cx).is_pending());

    let mut collect_active_fut: BoxedCollectFut =
      Box::pin(resp_col_act.into_body().collect(64 * 1024));
    assert!(collect_active_fut.as_mut().poll(cx).is_pending());

    // Open the quiet channel and pending-source requests first and flush their HEADERS onto the
    // link before `sl/ch-send` fills the peer stream window and link buffer.
    let (mut tx_closed, body_closed) = Body::channel(1024);
    let mut ch_closed_req_fut = make_req(
      Request::post("http://sim.test/sl/ch-closed")
        .unwrap()
        .with_body(body_closed),
    );
    assert!(ch_closed_req_fut.as_mut().poll(cx).is_pending());

    let src_abandoned = Arc::new(AtomicBool::new(false));
    let mut src_req_fut = make_req(Request::post("http://sim.test/sl/src").unwrap().with_body(
      Body::from_source(Box::new(PendingSource(Arc::clone(&src_abandoned)))),
    ));
    assert!(src_req_fut.as_mut().poll(cx).is_pending());

    for _ in 0..2 {
      poll_drv(cx);
      step_heads(server, cx);
    }

    // Channel whose sender blocks on `send` because the engine holds > 32 KiB behind the
    // un-released 65,535-byte peer stream window and the channel buffer (`most = 1`) is full.
    let (mut tx_send, body_send) = Body::channel(1);
    {
      let mut fill1 = std::pin::pin!(tx_send.send(Bytes::from(vec![b'x'; 128 * 1024])));
      assert!(matches!(fill1.as_mut().poll(cx), Poll::Ready(Ok(()))));
    }
    let mut ch_send_req_fut = make_req(
      Request::post("http://sim.test/sl/ch-send")
        .unwrap()
        .with_body(body_send),
    );
    assert!(ch_send_req_fut.as_mut().poll(cx).is_pending());

    for _ in 0..4 {
      poll_drv(cx);
      step_heads(server, cx);
    }

    // Channel is now empty while `engine` holds > 62 KiB -> `wants == false`. Fill channel once
    // (`bytes = 16 >= 1`), then the second `send` must park.
    {
      let mut fill2 = std::pin::pin!(tx_send.send(Bytes::from(vec![b'a'; 16])));
      assert!(matches!(fill2.as_mut().poll(cx), Poll::Ready(Ok(()))));
    }
    let mut ch_send_fut: BoxedSendFut =
      Box::pin(async move { tx_send.send(Bytes::from(vec![b'b'; 16])).await });
    assert!(
      ch_send_fut.as_mut().poll(cx).is_pending(),
      "ch_send_fut must park on full channel"
    );

    let mut ch_closed_fut: BoxedClosedFut = Box::pin(async move { tx_closed.closed().await });
    assert!(ch_closed_fut.as_mut().poll(cx).is_pending());

    BodySleepers {
      data_fut,
      collect_active_fut,
      collect_inbox_resp: Some(resp_col_inb),
      collect_inbox_fut: None,
      collect_inbox_ready: None,
      ch_send_fut,
      ch_closed_fut,
      ch_send_req_fut,
      ch_closed_req_fut,
      src_req_fut,
      src_abandoned,
    }
  }

  #[tokio::test(start_paused = true)]
  async fn everybody_is_answered() {
    fn opts_big_queue() -> Options {
      Options::client()
        .with_max_concurrent_streams(106)
        .with_max_queued(400)
    }
    fn srv_limits() -> CoreLimits {
      CoreLimits::for_server().with_max_concurrent_streams(106)
    }

    // Row 1: drop before its first poll — 100 in inbox + channel + pending source.
    {
      let (c_end, _s_end) = link(101, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      let inbox_tasks = spawn_100(&conn, "r1-inbox").await;

      let mut cx = Context::from_waker(Waker::noop());
      let (mut tx, ch_body) = Body::channel(1024);
      let mut ch_closed: BoxedClosedFut = Box::pin(async move { tx.closed().await });
      assert!(ch_closed.as_mut().poll(&mut cx).is_pending());
      let mut ch_req = std::pin::pin!(send_owned(
        conn.clone(),
        Request::post("http://sim.test/r1-ch")
          .unwrap()
          .with_body(ch_body),
      ));
      assert!(ch_req.as_mut().poll(&mut cx).is_pending());

      let abandoned = Arc::new(AtomicBool::new(false));
      let mut src_req = std::pin::pin!(send_owned(
        conn.clone(),
        Request::post("http://sim.test/r1-src")
          .unwrap()
          .with_body(Body::from_source(Box::new(PendingSource(Arc::clone(
            &abandoned,
          ))))),
      ));
      assert!(src_req.as_mut().poll(&mut cx).is_pending());

      drop(driver);
      for h in inbox_tasks {
        let (err, req) = h.await.unwrap().expect_err("must fail").into_parts();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
        assert!(req.is_some());
      }
      let Poll::Ready(Err(ch_se)) = ch_req.as_mut().poll(&mut cx) else {
        panic!("r1 channel must fail");
      };
      let (ch_err, ch_back) = ch_se.into_parts();
      assert_eq!(ch_err.kind(), ErrorKind::Closed);
      assert_eq!(ch_err.retry_class(), RetryClass::Unprocessed);
      drop(ch_back.expect("channel request returned before any chunk taken"));
      assert!(matches!(ch_closed.as_mut().poll(&mut cx), Poll::Ready(())));

      let Poll::Ready(Err(src_se)) = src_req.as_mut().poll(&mut cx) else {
        panic!("r1 pending source must fail");
      };
      assert_eq!(src_se.error().kind(), ErrorKind::Closed);
      assert_eq!(src_se.error().retry_class(), RetryClass::Unprocessed);
      assert!(abandoned.load(Ordering::SeqCst));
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

      let mut sleepers = setup_body_sleepers(
        &mut |req| Box::pin(send_owned(conn.clone(), req)),
        &mut |cx| {
          let _ = Pin::new(&mut driver).poll(cx);
        },
        &mut server,
        &mut cx,
      );

      // 100 open + 100 in engine queue
      let open_tasks = spawn_100(&conn, "r2-open").await;
      let queued_tasks = spawn_100(&conn, "r2-queued").await;
      // Poll driver to move first 100 onto wire and next 100 into engine queue.
      for _ in 0..4 {
        let _ = Pin::new(&mut driver).poll(&mut cx);
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      // 100 requests + 1 Collect sitting in inbox (driver NOT polled after this!)
      let inbox_tasks = spawn_100(&conn, "r2-inbox").await;
      sleepers.arm_collect_inbox(&mut cx);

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
      sleepers.assert_all_answered(
        &mut cx,
        if on_plain_thread { "r2b" } else { "r2a" },
        |e, _| assert_eq!(e.kind(), ErrorKind::Closed),
        |e, _| assert_eq!(e.kind(), ErrorKind::Closed),
      );
    }

    // Row 2c: drop after its runtime has gone (plain-thread check within 10 s real time).
    std::thread::spawn(|| {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
      let (driver, mut open_futs, mut queued_futs, mut inbox_futs, mut sleepers, _conn) = rt
        .block_on(async {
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

          let mut sleepers = setup_body_sleepers(
            &mut |req| Box::pin(send_owned(conn.clone(), req)),
            &mut |cx| {
              let _ = Pin::new(&mut driver).poll(cx);
            },
            &mut server,
            &mut cx,
          );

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
          sleepers.arm_collect_inbox(&mut cx);
          (driver, open_futs, queued_futs, inbox_futs, sleepers, conn)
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
      sleepers.assert_all_answered(
        &mut cx,
        "r2c",
        |e, _| assert_eq!(e.kind(), ErrorKind::Closed),
        |e, _| assert_eq!(e.kind(), ErrorKind::Closed),
      );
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

      let mut sleepers = setup_body_sleepers(
        &mut |req| Box::pin(send_owned(conn.clone(), req)),
        &mut |cx| {
          let _ = Pin::new(&mut driver).poll(cx);
        },
        &mut server,
        &mut cx,
      );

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

      sleepers.arm_collect_inbox(&mut cx);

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
      sleepers.assert_all_answered(
        &mut cx,
        mode,
        |e, _| assert!(matches!(e.kind(), ErrorKind::Closed | ErrorKind::Io)),
        |e, _| assert!(matches!(e.kind(), ErrorKind::Closed | ErrorKind::Io)),
      );
    }

    // Row 4: `shutdown` with a `drain` that runs out.
    {
      let (c_end, s_end) = link(106, Plan::new());
      let opts = opts_big_queue()
        .with_timeouts(Timeouts::client().with_drain(Some(Duration::from_millis(200))));
      let writes = Arc::new(AtomicUsize::new(0));
      let armed = Arc::new(AtomicBool::new(false));
      let late_inbox: Arc<Mutex<Vec<BoxedReqFut>>> = Arc::new(Mutex::new(Vec::new()));
      let late_inbox_hook = Arc::clone(&late_inbox);
      let late_collect_resp: Arc<Mutex<Option<Response>>> = Arc::new(Mutex::new(None));
      let late_collect_resp_hook = Arc::clone(&late_collect_resp);
      let late_collect_fut: Arc<Mutex<Option<BoxedCollectFut>>> = Arc::new(Mutex::new(None));
      let late_collect_fut_hook = Arc::clone(&late_collect_fut);
      let late_collect_ready: CollectSlot = Arc::new(Mutex::new(None));
      let late_collect_ready_hook = Arc::clone(&late_collect_ready);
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
        if let Some(resp) = late_collect_resp_hook.lock().unwrap().take() {
          let mut fut: BoxedCollectFut = Box::pin(resp.into_body().collect(64 * 1024));
          match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => *late_collect_ready_hook.lock().unwrap() = Some(res),
            Poll::Pending => *late_collect_fut_hook.lock().unwrap() = Some(fut),
          }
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

      let mut sleepers = setup_body_sleepers(
        &mut |req| Box::pin(send_owned(conn.clone(), req)),
        &mut |cx| {
          let _ = Pin::new(&mut driver).poll(cx);
        },
        &mut server,
        &mut cx,
      );
      *late_collect_resp.lock().unwrap() = Some(sleepers.take_collect_inbox_resp());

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

      // Arm hook so step 6 (writing RST_STREAM on drain expiry) pushes 100 + Collect into inbox
      // right before step 7 finish().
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
      sleepers.collect_inbox_fut = late_collect_fut.lock().unwrap().take();
      sleepers.collect_inbox_ready = late_collect_ready.lock().unwrap().take();
      assert!(sleepers.collect_inbox_fut.is_some() || sleepers.collect_inbox_ready.is_some());
      sleepers.assert_all_answered(
        &mut cx,
        "r4",
        |e, _| assert_eq!(e.kind(), ErrorKind::Timeout(Phase::Drain)),
        |e, _| {
          assert!(matches!(
            e.kind(),
            ErrorKind::Timeout(Phase::Drain) | ErrorKind::Closed
          ))
        },
      );
    }

    // Row 5: stream panics in `poll_write` -> inbox: Closed/Unprocessed, engine queue & open &
    // bodies: Internal/Unknown.
    {
      let (c_end, s_end) = link(107, Plan::new());
      let writes = Arc::new(AtomicUsize::new(0));
      let armed = Arc::new(AtomicBool::new(false));
      let inbox_holder: Arc<Mutex<Vec<BoxedReqFut>>> = Arc::new(Mutex::new(Vec::new()));
      let inbox_holder_hook = Arc::clone(&inbox_holder);
      let late_collect_resp: Arc<Mutex<Option<Response>>> = Arc::new(Mutex::new(None));
      let late_collect_resp_hook = Arc::clone(&late_collect_resp);
      let late_collect_fut: Arc<Mutex<Option<BoxedCollectFut>>> = Arc::new(Mutex::new(None));
      let late_collect_fut_hook = Arc::clone(&late_collect_fut);
      let late_collect_ready: CollectSlot = Arc::new(Mutex::new(None));
      let late_collect_ready_hook = Arc::clone(&late_collect_ready);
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
        if let Some(resp) = late_collect_resp_hook.lock().unwrap().take() {
          let mut fut: BoxedCollectFut = Box::pin(resp.into_body().collect(64 * 1024));
          match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => *late_collect_ready_hook.lock().unwrap() = Some(res),
            Poll::Pending => *late_collect_fut_hook.lock().unwrap() = Some(fut),
          }
        }
      }));

      let stream = NetStream::<TokioTcp>::boxed(hook_end, ConnectInfo::new(None));
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      *conn_for_hook.lock().unwrap() = Some(conn.clone());

      let mut server = H2Server::with_limits(s_end, srv_limits());
      let mut cx = Context::from_waker(Waker::noop());

      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }

      let mut sleepers = setup_body_sleepers(
        &mut |req| Box::pin(send_owned(conn.clone(), req)),
        &mut |cx| {
          let _ = Pin::new(&mut driver).poll(cx);
        },
        &mut server,
        &mut cx,
      );
      *late_collect_resp.lock().unwrap() = Some(sleepers.take_collect_inbox_resp());

      let open_tasks = spawn_100(&conn, "r5-open").await;
      let queued_tasks = spawn_100(&conn, "r5-queued").await;
      let _ = Pin::new(&mut driver).poll(&mut cx);
      let writes_before = writes.load(Ordering::SeqCst);
      assert!(writes_before >= 2);

      // Arm panic for the next poll_write (answering peer PING).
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
      assert!(panicked.is_err(), "armed poll_write must panic");
      assert_eq!(writes.load(Ordering::SeqCst), writes_before + 1);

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
      sleepers.collect_inbox_fut = late_collect_fut.lock().unwrap().take();
      sleepers.collect_inbox_ready = late_collect_ready.lock().unwrap().take();
      assert!(sleepers.collect_inbox_fut.is_some());
      sleepers.assert_all_answered(
        &mut cx,
        "r5",
        |e, _| {
          assert_eq!(e.kind(), ErrorKind::Internal);
          assert_eq!(e.retry_class(), RetryClass::Unknown);
        },
        |e, _| {
          assert_eq!(e.kind(), ErrorKind::Internal);
          assert_eq!(e.retry_class(), RetryClass::Unknown);
        },
      );
    }

    // Row 6: panic in command processing via `panic_after` -> remaining commands (including a
    // `Collect` sitting in `owner.commands`) and all open sleepers are answered.
    {
      let (c_end, s_end) = link(108, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (handle, mut owner) =
        Handle::<Threads>::new::<TokioNet>(stream, &opts_big_queue()).unwrap();
      let mut server = H2Server::with_limits(s_end, srv_limits());
      let mut cx = Context::from_waker(Waker::noop());

      let _ = owner.poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = owner.poll(&mut cx);

      let mut sleepers = setup_body_sleepers(
        &mut |req| Box::pin(handle.send_request(req)),
        &mut |cx| {
          let _ = owner.poll(cx);
        },
        &mut server,
        &mut cx,
      );

      owner.panic_after = Some(100);

      let mut carried = Vec::with_capacity(100);
      let mut left_in_commands = Vec::with_capacity(100);
      for i in 0..100usize {
        let mut f =
          handle.send_request(Request::get(&format!("http://sim.test/r6-a/{i}")).unwrap());
        let _ = Pin::new(&mut f).poll(&mut cx);
        carried.push(f);
      }
      // Put `Command::Collect` into the inbox behind the 100th command so it sits in
      // `owner.commands` when `panic_after` triggers.
      sleepers.arm_collect_inbox(&mut cx);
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
      sleepers.assert_all_answered(
        &mut cx,
        "r6",
        |e, _| {
          assert_eq!(e.kind(), ErrorKind::Internal);
          assert_eq!(e.retry_class(), RetryClass::Unknown);
        },
        |e, _| {
          assert_eq!(e.kind(), ErrorKind::Internal);
          assert_eq!(e.retry_class(), RetryClass::Unknown);
        },
      );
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

  // --- GateSharing for deterministic `InboundCell::push` refusal testing ---

  static GATE_REFUSE: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

  struct GateLock<const TAG: usize, T>(Mutex<T>);

  impl<const TAG: usize, T> Lock<T> for GateLock<TAG, T> {
    fn new(value: T) -> Self {
      Self(Mutex::new(value))
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
      f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
      let prev =
        GATE_REFUSE[TAG].try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
      if prev.is_ok() {
        return None;
      }
      match self.0.try_lock() {
        Ok(mut guard) => Some(f(&mut guard)),
        Err(TryLockError::Poisoned(err)) => Some(f(&mut err.into_inner())),
        Err(TryLockError::WouldBlock) => None,
      }
    }
  }

  enum GateSharing<const TAG: usize> {}

  impl<const TAG: usize> Sharing for GateSharing<TAG> {
    type Ref<T: 'static> = Arc<T>;
    type Lock<T: 'static> = GateLock<TAG, T>;
    type Flag = AtomicBool;
  }

  struct EofHookEnd {
    inner: End,
    on_eof: Option<Box<dyn FnOnce() + Send>>,
  }

  impl AsyncRead for EofHookEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
      if matches!(poll, Poll::Ready(Ok(0)))
        && let Some(hook) = self.on_eof.take()
      {
        hook();
      }
      poll
    }
  }

  impl AsyncWrite for EofHookEnd {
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

  fn unit_pattern(seed: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = (seed as u64)
      .wrapping_mul(0x9E37_79B9_7F4A_7C15)
      .wrapping_add(1);
    for _ in 0..len {
      x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
      out.push((x >> 56) as u8);
    }
    out
  }

  #[tokio::test(start_paused = true)]
  async fn the_last_octets_of_a_body_arrive_at_once() {
    let (c_end, s_end) = link(301, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (handle, mut owner) =
      Handle::<GateSharing<0>>::new::<TokioNet>(stream, &Options::client()).expect("new");
    let mut server = H2Server::new(s_end);
    let (owner_waker, owner_woken) = FlagWaker::new();
    let mut owner_cx = Context::from_waker(&owner_waker);
    let mut noop_cx = Context::from_waker(Waker::noop());

    let step = |srv: &mut H2Server, cx: &mut Context<'_>| {
      let mut f = std::pin::pin!(srv.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(cx);
    };

    // Handshake.
    let _ = owner.poll(&mut owner_cx);
    step(&mut server, &mut noop_cx);
    let _ = owner.poll(&mut owner_cx);
    step(&mut server, &mut noop_cx);

    for (refusals, path, sid_raw, tail) in [
      (1usize, "/one-refuse", 1u32, b"final-octets-1".as_slice()),
      (4usize, "/four-refuse", 3u32, b"final-octets-4".as_slice()),
    ] {
      GATE_REFUSE[0].store(0, Ordering::SeqCst);
      let mut req = handle.send_request(Request::get(&format!("http://sim.test{path}")).unwrap());
      assert!(Pin::new(&mut req).poll(&mut noop_cx).is_pending());
      let _ = owner.poll(&mut owner_cx);
      let sid = h2_proto::StreamId::new(sid_raw).unwrap();
      {
        let mut f = std::pin::pin!(server.run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(s) = ev {
            peer.send_response_head(s, 200, &[], false).unwrap();
            peer.push_data(s, b"first-part".to_vec(), false);
          }
          ScriptControl::Continue
        }));
        let _ = f.as_mut().poll(&mut noop_cx);
      }
      let _ = owner.poll(&mut owner_cx);
      let Poll::Ready(Ok(resp)) = Pin::new(&mut req).poll(&mut noop_cx) else {
        panic!("{path}: response head must arrive");
      };
      let mut body = resp.into_body();
      let first = body.data().await.expect("first chunk").expect("ok");
      assert_eq!(&first[..], b"first-part");

      // Reader now parks waiting for the final DATA, and server sends it with END_STREAM.
      server.push_data(sid, tail.to_vec(), true);
      step(&mut server, &mut noop_cx);

      // Simulate the reader holding the cell lock when the last DATA arrives.
      GATE_REFUSE[0].store(refusals, Ordering::SeqCst);
      let _ = owner_woken.take();
      let t0 = tokio::time::Instant::now();

      assert!(owner.poll(&mut owner_cx).is_pending());
      if refusals >= 4 {
        // All 4 rounds of one poll were refused: owner must self-wake (not park for 30 s)
        // and deliver on its very next poll at t = 0.
        assert!(
          owner_woken.take(),
          "owner must self-wake when refused push exhausts MAX_ROUNDS"
        );
        assert!(owner.poll(&mut owner_cx).is_pending());
      }
      assert_eq!(GATE_REFUSE[0].load(Ordering::SeqCst), 0);
      assert_eq!(
        tokio::time::Instant::now(),
        t0,
        "delivery must happen immediately at t = 0, never after a timer"
      );

      let Poll::Ready(Some(Ok(last))) = body.poll_data(&mut noop_cx) else {
        panic!("{path}: last octets must arrive at once");
      };
      assert_eq!(&last[..], tail);
      assert!(matches!(body.poll_data(&mut noop_cx), Poll::Ready(None)));
    }
  }

  #[tokio::test(start_paused = true)]
  async fn a_length_is_only_a_word() {
    let stream_window = 64 * 1024;
    let opts = Options::client()
      .with_stream_window(stream_window)
      .with_max_concurrent_streams(128);
    let srv_limits = CoreLimits::for_server().with_max_concurrent_streams(128);
    let (c_end, s_end) = link(302, Plan::new().with_buffer(256 * 1024));
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (handle, mut owner) = Handle::<Threads>::new::<TokioNet>(stream, &opts).expect("new");
    let mut server = H2Server::with_limits(s_end, srv_limits);
    let mut cx = Context::from_waker(Waker::noop());

    // Handshake.
    let _ = owner.poll(&mut cx);
    {
      let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);

    let one_gib = (1024u64 * 1024 * 1024).to_string();
    let two_gib = 2usize * 1024 * 1024 * 1024;

    let mut reqs = Vec::with_capacity(100);
    for i in 0..100usize {
      let mut fut = handle.send_request(Request::get(&format!("http://sim.test/lie/{i}")).unwrap());
      assert!(Pin::new(&mut fut).poll(&mut cx).is_pending());
      reqs.push(fut);
    }

    for _ in 0..8 {
      let _ = owner.poll(&mut cx);
      let mut f = std::pin::pin!(server.run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev {
          peer
            .send_response_head(sid, 200, &[("content-length", one_gib.as_str())], false)
            .unwrap();
        }
        ScriptControl::Continue
      }));
      let _ = f.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);

    let mut collectors = Vec::with_capacity(100);
    for mut fut in reqs {
      let Poll::Ready(Ok(resp)) = Pin::new(&mut fut).poll(&mut cx) else {
        panic!("announced response head must arrive");
      };
      let mut col = Box::pin(resp.into_body().collect(two_gib));
      assert!(col.as_mut().poll(&mut cx).is_pending());
      collectors.push(col);
    }

    // Drive owner so all 100 `Collect` commands are carried out.
    let _ = owner.poll(&mut cx);

    let caps = owner.ports().collecting_capacities();
    assert_eq!(caps.len(), 100, "all 100 collectors must be active");
    for (idx, cap) in caps.iter().enumerate() {
      assert_eq!(
        *cap, stream_window as usize,
        "collector {idx} reserved {cap} bytes, expected stream_window ({stream_window})"
      );
    }

    drop(collectors);
    drop(handle);
    drop(owner);
  }

  #[tokio::test(start_paused = true)]
  async fn an_answer_whose_connection_ends_behind_it() {
    // Subcase A: 100 KB, END_STREAM, and EOF in one read while reader holds the cell lock
    // (3 refused `cell.push` calls during `finish()`).
    {
      GATE_REFUSE[1].store(0, Ordering::SeqCst);
      let (c_end, s_end) = link(303, Plan::new().with_buffer(512 * 1024));
      let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let (handle, mut owner) =
        Handle::<GateSharing<1>>::new::<TokioNet>(stream, &Options::client()).expect("new");
      let mut server = H2Server::new(s_end);
      let mut cx = Context::from_waker(Waker::noop());

      let _ = owner.poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = owner.poll(&mut cx);

      let mut req = handle.send_request(Request::get("http://sim.test/eof-lock").unwrap());
      assert!(Pin::new(&mut req).poll(&mut cx).is_pending());
      let _ = owner.poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            peer.send_response_head(sid, 200, &[], false).unwrap();
            peer.push_data(sid, b"head".to_vec(), false);
          }
          ScriptControl::Continue
        }));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = owner.poll(&mut cx);
      let Poll::Ready(Ok(resp)) = Pin::new(&mut req).poll(&mut cx) else {
        panic!("head must arrive");
      };
      let mut body = resp.into_body();
      assert_eq!(&body.data().await.unwrap().unwrap()[..], b"head");

      // Queue 100 KB + END_STREAM + EOF all at once on the link.
      let payload = unit_pattern(17, 100_000);
      let sid = h2_proto::StreamId::new(1).unwrap();
      server.set_max_tx_buf(512 * 1024);
      server.push_data(sid, payload.clone(), true);
      let _ = server.close().await;
      drop(server);

      // Refuse the first 3 `cell.push` calls so `finish()` must retry with yield_now().
      GATE_REFUSE[1].store(3, Ordering::SeqCst);
      let _ = std::future::poll_fn(|cx| owner.poll(cx)).await;
      assert_eq!(GATE_REFUSE[1].load(Ordering::SeqCst), 0);

      let mut got = Vec::with_capacity(payload.len());
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.expect("answer must be whole behind EOF"));
      }
      assert_eq!(got, payload);
    }

    // Subcase B: 100 KB, END_STREAM, and EOF in one read while `Collect` lies in the inbox
    // (both before the turn starts and pushed right as EOF is read before `finish()`).
    for push_at_eof in [false, true] {
      let (c_end, s_end) = link(304, Plan::new().with_buffer(512 * 1024));
      let eof_resp: Arc<Mutex<Option<Response>>> = Arc::new(Mutex::new(None));
      let eof_resp_hook = Arc::clone(&eof_resp);
      let eof_col: Arc<Mutex<Option<BoxedCollectFut>>> = Arc::new(Mutex::new(None));
      let eof_col_hook = Arc::clone(&eof_col);
      let eof_ready: CollectSlot = Arc::new(Mutex::new(None));
      let eof_ready_hook = Arc::clone(&eof_ready);

      let wrapped = EofHookEnd {
        inner: c_end,
        on_eof: push_at_eof.then(|| {
          Box::new(move || {
            if let Some(resp) = eof_resp_hook.lock().unwrap().take() {
              let mut fut: BoxedCollectFut = Box::pin(resp.into_body().collect(256 * 1024));
              let mut cx = Context::from_waker(Waker::noop());
              match fut.as_mut().poll(&mut cx) {
                Poll::Ready(res) => *eof_ready_hook.lock().unwrap() = Some(res),
                Poll::Pending => *eof_col_hook.lock().unwrap() = Some(fut),
              }
            }
          }) as Box<dyn FnOnce() + Send>
        }),
      };

      let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
      let (conn, mut driver) =
        ClientConnection::new::<TokioNet>(stream, &Options::client()).expect("new");
      let mut server = H2Server::new(s_end);
      let mut cx = Context::from_waker(Waker::noop());

      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let mut f = std::pin::pin!(server.run_script(|_, _| ScriptControl::Continue));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);

      let prefix = unit_pattern(18, 4_000);
      let tail = unit_pattern(19, 96_000);
      let mut expected = prefix.clone();
      expected.extend_from_slice(&tail);

      let mut req = std::pin::pin!(send_owned(
        conn.clone(),
        Request::get("http://sim.test/eof-collect").unwrap(),
      ));
      assert!(req.as_mut().poll(&mut cx).is_pending());
      let _ = Pin::new(&mut driver).poll(&mut cx);
      {
        let prefix_clone = prefix.clone();
        let mut f = std::pin::pin!(server.run_script(|peer, ev| {
          if let PeerEvent::StreamEnded(sid) = ev {
            peer.send_response_head(sid, 200, &[], false).unwrap();
            peer.push_data(sid, prefix_clone.clone(), false);
          }
          ScriptControl::Continue
        }));
        let _ = f.as_mut().poll(&mut cx);
      }
      let _ = Pin::new(&mut driver).poll(&mut cx);
      let Poll::Ready(Ok(resp)) = req.as_mut().poll(&mut cx) else {
        panic!("head must arrive");
      };

      let sid = h2_proto::StreamId::new(1).unwrap();
      server.set_max_tx_buf(512 * 1024);
      server.push_data(sid, tail, true);
      let _ = server.close().await;
      drop(server);

      let mut direct_col: Option<BoxedCollectFut> = if push_at_eof {
        *eof_resp.lock().unwrap() = Some(resp);
        None
      } else {
        let mut fut: BoxedCollectFut = Box::pin(resp.into_body().collect(256 * 1024));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        Some(fut)
      };

      let _ = std::future::poll_fn(|cx| Pin::new(&mut driver).poll(cx)).await;
      let got = if push_at_eof {
        if let Some(res) = eof_ready.lock().unwrap().take() {
          res.expect("eof collect ready ok")
        } else {
          let mut col = eof_col.lock().unwrap().take().expect("eof collect created");
          let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
            panic!("collect (push_at_eof=true) must deliver whole 100 KB behind EOF");
          };
          got
        }
      } else {
        let mut col = direct_col.take().expect("direct collect");
        let Poll::Ready(Ok(got)) = col.as_mut().poll(&mut cx) else {
          panic!("collect (push_at_eof=false) must deliver whole 100 KB behind EOF");
        };
        got
      };
      assert_eq!(got, expected);
    }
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

  async fn send_owned(
    conn: ClientConnection,
    req: Request,
  ) -> Result<fulmar_proto::Response, fulmar_proto::SendError> {
    conn.send_request(req).await
  }

  // =========================================================================
  // Server driver unit tests: lock counts and sleeper teardown guarantees
  // =========================================================================

  fn step_h2_client(cli: &mut http_sim::h2::H2Client) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(cli.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  #[tokio::test(start_paused = true)]
  async fn server_the_counts() {
    use crate::driver::server::ServerConn;
    use http_sim::h2::H2Client;

    let (c_end, s_end) = link(107, Plan::new());
    let io_counters = IoCounters::new();
    let wrapped = CountingEnd {
      inner: s_end,
      counters: Arc::clone(&io_counters),
    };
    let stream = NetStream::<TokioTcp>::boxed(wrapped, ConnectInfo::new(None));
    let mut conn = ServerConn::<TokioNet, CountingSharing<1>>::new(stream, &Options::server())
      .expect("server new");
    let mut client = H2Client::new(c_end);

    let (owner_waker, owner_woken) = FlagWaker::new();
    let mut owner_cx = Context::from_waker(&owner_waker);

    // Complete handshake + one warm-up exchange, then park quiescent.
    step_h2_client(&mut client);
    assert!(conn.poll_next_request(&mut owner_cx).is_pending());
    step_h2_client(&mut client);
    assert!(conn.poll_next_request(&mut owner_cx).is_pending());

    {
      let warm_sid = client
        .send_request("GET", "http", "sim.test", "/warm", &[], Vec::new(), None)
        .unwrap();
      step_h2_client(&mut client);
      let Poll::Ready(Ok(Some(ex))) = conn.poll_next_request(&mut owner_cx) else {
        panic!("warm request must arrive");
      };
      let (_req, responder) = ex.into_parts();
      conn
        .respond(responder, Response::new(StatusCode::OK).with_body("warm"))
        .unwrap();
      assert!(conn.poll_next_request(&mut owner_cx).is_pending());
      step_h2_client(&mut client);
      assert_eq!(client.stream(warm_sid).unwrap().data, b"warm");
      assert!(conn.poll_next_request(&mut owner_cx).is_pending());
    }

    // 1. Spawned/async handler via `Responder::respond` for GET + 400-byte answer:
    //    4 locks, 3 woken polls, 1 poll_fill with octets, 1 poll_write.
    {
      let _ = owner_woken.take();
      io_counters.reset();
      LOCK_COUNTS[1].store(0, Ordering::SeqCst);

      let resp_400 = vec![b'a'; 400];
      let sid = client
        .send_request("GET", "http", "sim.test", "/one", &[], Vec::new(), None)
        .unwrap();
      step_h2_client(&mut client);
      assert!(owner_woken.take(), "socket read must wake owner");

      let mut woken_polls = 0usize;

      // Woken poll #1: owner reads GET in 1 read, yields Exchange without redundant park.
      woken_polls += 1;
      let Poll::Ready(Ok(Some(ex))) = conn.poll_next_request(&mut owner_cx) else {
        panic!("GET request must arrive");
      };
      // The accept loop immediately returns to `poll_next_request` and parks (lock #1).
      assert!(conn.poll_next_request(&mut owner_cx).is_pending());
      let _ = owner_woken.take();

      // Woken poll #2: handler runs `Responder::respond` (lock #2) and wakes owner.
      woken_polls += 1;
      let (_req, responder) = ex.into_parts();
      {
        let mut resp_fut = std::pin::pin!(
          responder.respond(Response::new(StatusCode::OK).with_body(resp_400.clone()))
        );
        let (hw, _) = FlagWaker::new();
        let mut hcx = Context::from_waker(&hw);
        assert!(matches!(
          resp_fut.as_mut().poll(&mut hcx),
          Poll::Ready(Ok(()))
        ));
      }
      assert!(owner_woken.take(), "responder push must wake owner");

      // Woken poll #3: owner drains inbox (lock #3), writes answer in 1 write, parks (lock #4).
      woken_polls += 1;
      assert!(conn.poll_next_request(&mut owner_cx).is_pending());

      let locks = LOCK_COUNTS[1].load(Ordering::SeqCst);
      let reads = io_counters.read_bytes_calls.load(Ordering::SeqCst);
      let writes = io_counters.write_calls.load(Ordering::SeqCst);
      assert_eq!(
        locks, 4,
        "expected 4 locks for Responder::respond, got {locks}"
      );
      assert_eq!(woken_polls, 3, "expected 3 woken polls, got {woken_polls}");
      assert_eq!(reads, 1, "expected 1 read with octets, got {reads}");
      assert_eq!(writes, 1, "expected 1 write, got {writes}");

      step_h2_client(&mut client);
      let st = client.stream(sid).expect("client stream");
      assert_eq!(st.status(), Some("200"));
      assert_eq!(st.data, resp_400);
      assert!(st.end_stream);
    }

    // 2. Direct on-task `ServerConnection::respond` for GET + 400-byte answer:
    //    1 lock (the final park), 1 woken poll, 1 read, 1 write.
    {
      let _ = owner_woken.take();
      io_counters.reset();
      LOCK_COUNTS[1].store(0, Ordering::SeqCst);

      let resp_400 = vec![b'b'; 400];
      let sid = client
        .send_request("GET", "http", "sim.test", "/direct", &[], Vec::new(), None)
        .unwrap();
      step_h2_client(&mut client);
      assert!(owner_woken.take(), "socket read must wake owner");

      // Woken poll #1: read GET, respond directly without lock, flush in 1 write, park (1 lock).
      let woken_polls = 1usize;
      let Poll::Ready(Ok(Some(ex))) = conn.poll_next_request(&mut owner_cx) else {
        panic!("direct GET request must arrive");
      };
      let (_req, responder) = ex.into_parts();
      conn
        .respond(
          responder,
          Response::new(StatusCode::OK).with_body(resp_400.clone()),
        )
        .unwrap();
      assert!(conn.poll_next_request(&mut owner_cx).is_pending());

      let locks = LOCK_COUNTS[1].load(Ordering::SeqCst);
      let reads = io_counters.read_bytes_calls.load(Ordering::SeqCst);
      let writes = io_counters.write_calls.load(Ordering::SeqCst);
      assert_eq!(
        locks, 1,
        "expected 1 lock for ServerConnection::respond, got {locks}"
      );
      assert_eq!(woken_polls, 1);
      assert_eq!(reads, 1, "expected 1 read with octets, got {reads}");
      assert_eq!(writes, 1, "expected 1 write, got {writes}");

      step_h2_client(&mut client);
      let st = client.stream(sid).expect("client stream");
      assert_eq!(st.status(), Some("200"));
      assert_eq!(st.data, resp_400);
      assert!(st.end_stream);
    }
  }

  type BoxedWatchFut = Pin<Box<dyn Future<Output = ()> + Send>>;
  type BoxedWriterSendFut = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;
  type BoxedRespFut = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;

  struct ServerSleepers {
    watch_port: Vec<BoxedWatchFut>,
    watch_inbox: Vec<BoxedWatchFut>,
    data_futs: Vec<BoxedDataFut>,
    collect_active: Vec<BoxedCollectFut>,
    collect_inbox: Vec<BoxedCollectFut>,
    writer_send: Vec<BoxedWriterSendFut>,
    ch_closed: Vec<BoxedClosedFut>,
    src_resp: Vec<BoxedRespFut>,
    src_abandoned: Vec<Arc<AtomicBool>>,
    kept_responders: Vec<crate::Responder>,
    stream_ids: Vec<h2_proto::StreamId>,
  }

  impl ServerSleepers {
    fn assert_all_resolved(&mut self, cx: &mut Context<'_>, label: &str) {
      for (i, fut) in self.watch_port.iter_mut().enumerate() {
        assert!(
          fut.as_mut().poll(cx).is_ready(),
          "{label}: watch_port[{i}] must resolve"
        );
      }
      for (i, fut) in self.watch_inbox.iter_mut().enumerate() {
        assert!(
          fut.as_mut().poll(cx).is_ready(),
          "{label}: watch_inbox[{i}] must resolve"
        );
      }
      for (i, fut) in self.data_futs.iter_mut().enumerate() {
        let Poll::Ready(Some(Err(_))) = fut.as_mut().poll(cx) else {
          panic!("{label}: data_futs[{i}] must resolve with Err");
        };
      }
      for (i, fut) in self.collect_active.iter_mut().enumerate() {
        let Poll::Ready(Err(_)) = fut.as_mut().poll(cx) else {
          panic!("{label}: collect_active[{i}] must resolve with Err");
        };
      }
      for (i, fut) in self.collect_inbox.iter_mut().enumerate() {
        let Poll::Ready(Err(_)) = fut.as_mut().poll(cx) else {
          panic!("{label}: collect_inbox[{i}] must resolve with Err");
        };
      }
      for (i, fut) in self.writer_send.iter_mut().enumerate() {
        let Poll::Ready(Err(e)) = fut.as_mut().poll(cx) else {
          panic!("{label}: writer_send[{i}] must resolve with Err");
        };
        assert_eq!(e.kind(), ErrorKind::Closed);
      }
      for (i, fut) in self.ch_closed.iter_mut().enumerate() {
        assert!(
          fut.as_mut().poll(cx).is_ready(),
          "{label}: ch_closed[{i}] must resolve"
        );
      }
      for (i, fut) in self.src_resp.iter_mut().enumerate() {
        let Poll::Ready(Err(_)) = fut.as_mut().poll(cx) else {
          panic!("{label}: src_resp[{i}] must resolve with Err");
        };
      }
      for (i, flag) in self.src_abandoned.iter().enumerate() {
        assert!(
          flag.load(Ordering::SeqCst),
          "{label}: src_abandoned[{i}] must be abandoned"
        );
      }
    }
  }

  fn open_server_sleepers(
    srv: &mut crate::ServerConnection<TokioNet>,
    client: &mut http_sim::h2::H2Client,
    count_each: usize,
    cx: &mut Context<'_>,
  ) -> ServerSleepers {
    use fulmar_proto::BodyLength;

    // Pause client reads so outbound response bodies quickly backpressure `BodyWriter::send`.
    let mut watch_port = Vec::with_capacity(count_each);
    let mut watch_inbox = Vec::with_capacity(count_each);
    let mut data_futs = Vec::with_capacity(count_each);
    let mut collect_active = Vec::with_capacity(count_each);
    let mut collect_inbox = Vec::with_capacity(count_each);
    let mut writer_send = Vec::with_capacity(count_each);
    let mut ch_closed = Vec::with_capacity(count_each);
    let mut src_resp = Vec::with_capacity(count_each);
    let mut src_abandoned = Vec::with_capacity(count_each);
    let mut kept_responders = Vec::new();
    let mut stream_ids = Vec::new();

    // Handshake first.
    step_h2_client(client);
    assert!(srv.poll_next_request(cx).is_pending());
    step_h2_client(client);
    assert!(srv.poll_next_request(cx).is_pending());

    let pull_one = |srv: &mut crate::ServerConnection<TokioNet>,
                    cli: &mut http_sim::h2::H2Client,
                    cx: &mut Context<'_>| {
      step_h2_client(cli);
      loop {
        match srv.poll_next_request(cx) {
          Poll::Ready(Ok(Some(ex))) => return ex,
          Poll::Pending => step_h2_client(cli),
          other => panic!("expected request, got {other:?}"),
        }
      }
    };

    // 1. `peer_closed` registered in port.
    for i in 0..count_each {
      let sid = client
        .send_request_head("POST", "http", "sim.test", &format!("/wp/{i}"), &[], false)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (_req, mut resp) = ex.into_parts();
      let mut f: BoxedWatchFut = Box::pin(async move {
        resp.peer_closed().await;
      });
      assert!(f.as_mut().poll(cx).is_pending());
      watch_port.push(f);
    }

    // 2. Request body `data()` sleepers.
    for i in 0..count_each {
      let sid = client
        .send_request_head("POST", "http", "sim.test", &format!("/d/{i}"), &[], false)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (req, resp) = ex.into_parts();
      kept_responders.push(resp);
      let mut f: BoxedDataFut = Box::pin(async move {
        let mut body = req.into_body();
        body.data().await
      });
      assert!(f.as_mut().poll(cx).is_pending());
      data_futs.push(f);
    }

    // 3. Request body `collect()` active in port.
    for i in 0..count_each {
      let sid = client
        .send_request_head("POST", "http", "sim.test", &format!("/ca/{i}"), &[], false)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (req, resp) = ex.into_parts();
      kept_responders.push(resp);
      let mut f: BoxedCollectFut = Box::pin(req.into_body().collect(64 * 1024));
      assert!(f.as_mut().poll(cx).is_pending());
      collect_active.push(f);
    }

    // 4. `BodySender::closed` sleepers.
    for i in 0..count_each {
      let sid = client
        .send_request_head("GET", "http", "sim.test", &format!("/cc/{i}"), &[], true)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (_req, resp) = ex.into_parts();
      let (mut tx, body) = Body::channel(1024);
      let mut r = std::pin::pin!(resp.respond(Response::new(StatusCode::OK).with_body(body)));
      assert!(matches!(r.as_mut().poll(cx), Poll::Ready(Ok(()))));
      let mut f: BoxedClosedFut = Box::pin(async move {
        tx.closed().await;
      });
      assert!(f.as_mut().poll(cx).is_pending());
      ch_closed.push(f);
    }

    // 5. `Responder::respond` with pending `BodySource`.
    for i in 0..count_each {
      let sid = client
        .send_request_head("GET", "http", "sim.test", &format!("/sr/{i}"), &[], true)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (_req, resp) = ex.into_parts();
      let abandoned = Arc::new(AtomicBool::new(false));
      let body = Body::from_source(Box::new(PendingSource(Arc::clone(&abandoned))));
      let mut f: BoxedRespFut =
        Box::pin(resp.respond(Response::new(StatusCode::OK).with_body(body)));
      assert!(f.as_mut().poll(cx).is_pending());
      src_resp.push(f);
      src_abandoned.push(abandoned);
    }

    // 6. `BodyWriter::send` sleepers blocked above `send_high_water`.
    // Pause client reading so the server's outbound flow-control window stays full.
    client.set_auto_release(false);
    for i in 0..count_each {
      let sid = client
        .send_request_head("GET", "http", "sim.test", &format!("/bw/{i}"), &[], true)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (_req, resp) = ex.into_parts();
      let mut start_fut = std::pin::pin!(resp.start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      ));
      let Poll::Ready(Ok(mut writer)) = start_fut.as_mut().poll(cx) else {
        panic!("start writer must be ready");
      };
      // First chunk (128 KiB) fills engine buffer (> 32 KiB) and channel high-water mark (1 KiB).
      {
        let mut s1 = std::pin::pin!(writer.send(Bytes::from(vec![b'w'; 128 * 1024])));
        assert!(matches!(s1.as_mut().poll(cx), Poll::Ready(Ok(()))));
      }
      // Poll server once so engine takes the first chunk and hits flow-control / hungry=false.
      let _ = srv.poll_next_request(cx);
      // Fill the channel itself past high-water mark, then the next send parks in `BodyWriter::send`.
      {
        let mut s2 = std::pin::pin!(writer.send(Bytes::from(vec![b'w'; 4096])));
        let _ = s2.as_mut().poll(cx);
      }
      let mut blocked: BoxedWriterSendFut =
        Box::pin(async move { writer.send(Bytes::from(vec![b'z'; 4096])).await });
      assert!(
        blocked.as_mut().poll(cx).is_pending(),
        "BodyWriter::send must park above send_high_water"
      );
      writer_send.push(blocked);
    }

    // Drain inbox so all above sleepers sit inside `ServerPorts`.
    let _ = srv.poll_next_request(cx);

    // 7. `peer_closed` still sitting in `inbox` (owner NOT polled after push).
    for i in 0..count_each {
      let sid = client
        .send_request_head("POST", "http", "sim.test", &format!("/wi/{i}"), &[], false)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (_req, mut resp) = ex.into_parts();
      let f: BoxedWatchFut = Box::pin(async move {
        resp.peer_closed().await;
      });
      watch_inbox.push(f);
    }

    // 8. Request body `collect()` still sitting in `inbox` (owner NOT polled after push).
    let mut pending_collect_reqs = Vec::with_capacity(count_each);
    for i in 0..count_each {
      let sid = client
        .send_request_head("POST", "http", "sim.test", &format!("/ci/{i}"), &[], false)
        .unwrap();
      stream_ids.push(sid);
      let ex = pull_one(srv, client, cx);
      let (req, resp) = ex.into_parts();
      kept_responders.push(resp);
      pending_collect_reqs.push(req);
    }

    // Poll inbox watchers and inbox collectors LAST without polling `srv` afterwards so they
    // genuinely sit inside `hub.inbox` at teardown time!
    for f in &mut watch_inbox {
      assert!(f.as_mut().poll(cx).is_pending());
    }
    for req in pending_collect_reqs {
      let mut f: BoxedCollectFut = Box::pin(req.into_body().collect(64 * 1024));
      assert!(f.as_mut().poll(cx).is_pending());
      collect_inbox.push(f);
    }

    ServerSleepers {
      watch_port,
      watch_inbox,
      data_futs,
      collect_active,
      collect_inbox,
      writer_send,
      ch_closed,
      src_resp,
      src_abandoned,
      kept_responders,
      stream_ids,
    }
  }

  #[tokio::test(start_paused = true)]
  async fn server_everybody_is_answered() {
    use crate::{ServerConnection, driver::server::ServerConn};
    use fulmar_proto::Limits;
    use http_sim::h2::H2Client;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn make_opts() -> Options {
      Options::server()
        .with_max_concurrent_streams(2048)
        .with_limits(Limits::server().with_send_high_water(1024))
    }
    let mut cx = Context::from_waker(Waker::noop());

    // Mode 1: dropped before first poll.
    {
      let (_c_end, s_end) = link(201, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      drop(srv);
    }

    // Mode 2: 100 sleepers of each kind, connection dropped mid-flight.
    {
      let (c_end, s_end) = link(202, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client()
          .with_max_concurrent_streams(2048)
          .with_max_local_streams(2048),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 100, &mut cx);
      drop(srv);
      sleepers.assert_all_resolved(&mut cx, "drop_mid_flight_100");
    }

    // Mode 3: connection dropped on a plain OS thread.
    {
      let (c_end, s_end) = link(203, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 8, &mut cx);
      std::thread::spawn(move || drop(srv))
        .join()
        .expect("drop thread");
      sleepers.assert_all_resolved(&mut cx, "drop_on_plain_thread");
    }

    // Mode 4: connection dropped when its runtime shuts down.
    {
      let mut sleepers = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()
          .expect("temp rt");
        let (sleepers, _client) = rt.block_on(async {
          let (c_end, s_end) = link(204, Plan::new());
          let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
          let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
          let mut client = H2Client::with_limits(
            c_end,
            CoreLimits::for_client().with_max_concurrent_streams(256),
          );
          let mut lcx = Context::from_waker(Waker::noop());
          let sleepers = open_server_sleepers(&mut srv, &mut client, 6, &mut lcx);
          // Move `srv` into a runtime task that stays parked until `drop(rt)` drops it.
          tokio::spawn(async move {
            let _ = srv.next_request().await;
          });
          (sleepers, client)
        });
        drop(rt);
        sleepers
      })
      .join()
      .expect("runtime shutdown thread");
      sleepers.assert_all_resolved(&mut cx, "drop_after_runtime_shutdown");
    }

    // Mode 5: peer closes abruptly (EOF).
    {
      let (c_end, s_end) = link(205, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 6, &mut cx);
      drop(client);
      while srv.poll_next_request(&mut cx).is_pending() {
        tokio::task::yield_now().await;
      }
      sleepers.assert_all_resolved(&mut cx, "peer_close_eof");
    }

    // Mode 6: peer resets every open stream.
    {
      let (c_end, s_end) = link(206, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 6, &mut cx);
      for &sid in &sleepers.stream_ids {
        let _ = client.reset_stream(sid, H2Error::Cancel);
      }
      step_h2_client(&mut client);
      let _ = srv.poll_next_request(&mut cx);
      sleepers.assert_all_resolved(&mut cx, "peer_reset");
      sleepers.kept_responders.clear();
      let _ = srv.poll_next_request(&mut cx);
      assert_eq!(srv.stats().open(), 0);
      assert_eq!(srv.stats().unread(), 0);
    }

    // Mode 7: `drain` timeout expires after `shutdown()`.
    {
      let (c_end, s_end) = link(207, Plan::new());
      let opts = make_opts().with_timeouts(
        Timeouts::server()
          .with_drain(Some(Duration::from_millis(120)))
          .with_write(Some(Duration::from_millis(120)))
          .with_linger(Some(Duration::from_millis(50))),
      );
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 4, &mut cx);
      srv.shutdown();
      let _ = srv.poll_next_request(&mut cx);
      tokio::time::advance(Duration::from_millis(300)).await;
      let mut ended = false;
      for _ in 0..8 {
        if srv.poll_next_request(&mut cx).is_ready() {
          ended = true;
          break;
        }
        tokio::time::advance(Duration::from_millis(50)).await;
      }
      assert!(ended, "drain timeout must end server connection");
      sleepers.assert_all_resolved(&mut cx, "drain_timeout");
    }

    // Mode 8: stream panics in `poll_write`.
    {
      let (c_end, s_end) = link(208, Plan::new());
      let writes = Arc::new(AtomicUsize::new(0));
      let armed = Arc::new(AtomicBool::new(false));
      let mut hook = HookEnd::new(s_end, Arc::clone(&writes), Arc::clone(&armed));
      hook.panic_on_armed = true;
      let stream = NetStream::<TokioTcp>::boxed(hook, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      let mut sleepers = open_server_sleepers(&mut srv, &mut client, 4, &mut cx);

      // Arm panic and push a response that forces a write on the next poll.
      armed.store(true, Ordering::SeqCst);
      if let Some(resp) = sleepers.kept_responders.pop() {
        let mut r = std::pin::pin!(resp.respond(Response::new(StatusCode::OK).with_body("boom")));
        let _ = r.as_mut().poll(&mut cx);
      }
      let caught = catch_unwind(AssertUnwindSafe(move || {
        let mut lcx = Context::from_waker(Waker::noop());
        let _ = srv.poll_next_request(&mut lcx);
      }));
      assert!(caught.is_err(), "stream panic must unwind");
      sleepers.assert_all_resolved(&mut cx, "stream_panic_in_poll_write");
    }

    // Mode 9: `owner.panic_after` triggers mid-drain, leaving `Watch` and `Collect` in `owner.commands`.
    {
      let (c_end, s_end) = link(209, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut conn = ServerConn::<TokioNet, Threads>::new(stream, &make_opts()).unwrap();
      let mut client = H2Client::with_limits(
        c_end,
        CoreLimits::for_client().with_max_concurrent_streams(256),
      );
      step_h2_client(&mut client);
      assert!(conn.poll_next_request(&mut cx).is_pending());
      step_h2_client(&mut client);
      assert!(conn.poll_next_request(&mut cx).is_pending());

      let mut exs = Vec::new();
      for i in 0..6usize {
        let _ = client
          .send_request_head("POST", "http", "sim.test", &format!("/cmd/{i}"), &[], false)
          .unwrap();
        step_h2_client(&mut client);
        let Poll::Ready(Ok(Some(ex))) = conn.poll_next_request(&mut cx) else {
          panic!("request {i} must arrive");
        };
        exs.push(ex);
      }

      let mut watch_futs: Vec<BoxedWatchFut> = Vec::new();
      let mut collect_futs: Vec<BoxedCollectFut> = Vec::new();
      for ex in exs {
        let (req, mut resp) = ex.into_parts();
        let mut cf: BoxedCollectFut = Box::pin(req.into_body().collect(64 * 1024));
        assert!(cf.as_mut().poll(&mut cx).is_pending());
        collect_futs.push(cf);
        let mut wf: BoxedWatchFut = Box::pin(async move {
          resp.peer_closed().await;
        });
        assert!(wf.as_mut().poll(&mut cx).is_pending());
        watch_futs.push(wf);
      }

      conn.owner.panic_after = Some(1);
      let caught = catch_unwind(AssertUnwindSafe(move || {
        let mut lcx = Context::from_waker(Waker::noop());
        let _ = conn.poll_next_request(&mut lcx);
      }));
      assert!(caught.is_err(), "panic_after must unwind");

      for (i, f) in watch_futs.iter_mut().enumerate() {
        assert!(
          f.as_mut().poll(&mut cx).is_ready(),
          "panic_after watch[{i}] must resolve"
        );
      }
      for (i, f) in collect_futs.iter_mut().enumerate() {
        let Poll::Ready(Err(e)) = f.as_mut().poll(&mut cx) else {
          panic!("panic_after collect[{i}] must resolve with Err");
        };
        assert_eq!(e.kind(), ErrorKind::Internal);
      }
    }
  }
}

#[cfg(not(fulmar_loom))]
#[test]
fn outbound_cell_batches_pushes() {
  use crate::driver::tunnel::{OUTBOUND_CAP, OUTBOUND_NOTIFY_AT, OutboundCell};
  use std::task::{Context, Poll, Waker};

  let mut cx = Context::from_waker(Waker::noop());

  // 1,000 writes of 10 octets and one flush: exactly one push.
  let cell = OutboundCell::<Threads>::new();
  let mut pushes = 0usize;
  for _ in 0..1_000 {
    let (poll, tell) = cell.poll_write(&mut cx, &[0x42; 10]);
    assert!(matches!(poll, Poll::Ready(Ok(10))));
    if tell {
      pushes += 1;
    }
  }
  assert_eq!(
    pushes, 0,
    "10,000 octets below 16 KiB must not push before flush"
  );
  let (flush_poll, tell) = cell.poll_flush();
  assert!(matches!(flush_poll, Poll::Ready(Ok(()))));
  if tell {
    pushes += 1;
  }
  assert_eq!(pushes, 1, "flush must produce exactly one push");
  let (flush_poll2, tell2) = cell.poll_flush();
  assert!(matches!(flush_poll2, Poll::Ready(Ok(()))));
  assert!(!tell2, "second flush before take must not push again");
  let taken = cell.take(true).expect("take");
  assert_eq!(taken.data.len(), 10_000);
  assert!(!taken.ended);

  // Without flush: notifies at exactly 16,384 octets.
  let cell2 = OutboundCell::<Threads>::new();
  let (p1, t1) = cell2.poll_write(&mut cx, &vec![0x11; OUTBOUND_NOTIFY_AT - 1]);
  assert!(matches!(p1, Poll::Ready(Ok(n)) if n == OUTBOUND_NOTIFY_AT - 1));
  assert!(!t1, "16,383 octets must not push");
  let (p2, t2) = cell2.poll_write(&mut cx, &[0x11]);
  assert!(matches!(p2, Poll::Ready(Ok(1))));
  assert!(t2, "16,384th octet must push");
  let taken2 = cell2.take(true).expect("take 16 KiB");
  assert_eq!(taken2.data.len(), OUTBOUND_NOTIFY_AT);

  // 64 KiB cap: 65,537th octet returns Pending and notifies once; room opens after take.
  let cell3 = OutboundCell::<Threads>::new();
  let (pf, tf) = cell3.poll_write(&mut cx, &vec![0x22; OUTBOUND_CAP]);
  assert!(matches!(pf, Poll::Ready(Ok(n)) if n == OUTBOUND_CAP));
  assert!(tf);
  let (pw, tw) = cell3.poll_write(&mut cx, &[0x33]);
  assert!(pw.is_pending());
  assert!(!tw, "already told owner");
  let taken3 = cell3.take(true).expect("take full");
  assert_eq!(taken3.data.len(), OUTBOUND_CAP);
  assert!(taken3.waker.is_some());
  let (pa, _) = cell3.poll_write(&mut cx, &[0x33]);
  assert!(matches!(pa, Poll::Ready(Ok(1))));
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
#[tokio::test(start_paused = true)]
async fn send_request_until_enforces_absolute_deadline_and_ignores_request_timeout() {
  use crate::Options;
  use agnostic_net::tokio::{Net as TokioNet, TcpStream as TokioTcp};
  use fulmar_net::{LazyTimer, NetStream};
  use fulmar_proto::{ConnectInfo, ErrorKind, Phase, Request, RetryClass, StatusCode};
  use http_sim::{
    Plan,
    h2::{H2Server, PeerEvent, ScriptControl},
    link,
  };
  use std::time::Duration;

  type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;

  let (c_end, s_end) = link(
    77,
    Plan::new().with_delays(Duration::from_millis(25)..Duration::from_millis(26)),
  );
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let srv = tokio::spawn(async move {
    let mut server = H2Server::new(s_end);
    server
      .run_script(|peer, ev| {
        if let PeerEvent::StreamEnded(sid) = ev
          && let Some(st) = peer.stream(sid)
          && st.path() == Some("/delayed")
        {
          // Answer only after caller's request timeout (50 ms) would have elapsed.
          let _ = peer.send_response(sid, 200, &[], b"ok".to_vec(), None);
        }
        ScriptControl::Continue
      })
      .await;
  });

  // 1. Already-expired `total` fails immediately with Timeout(Total) + Unprocessed and returns the
  //    request without touching the wire.
  let now = LazyTimer::<TokioRuntime>::now();
  let req = Request::get("http://sim.test/past")
    .unwrap()
    .with_total_timeout(Duration::from_secs(60));
  let (err, returned) = conn
    .send_request_until(req, Some(now))
    .await
    .unwrap_err()
    .into_parts();
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert!(returned.is_some());

  // 2. `total = None` ignores a very short `request.with_total_timeout(1 ms)`.
  let req_none = Request::get("http://sim.test/delayed")
    .unwrap()
    .with_total_timeout(Duration::from_millis(1));
  tokio::time::advance(Duration::from_millis(20)).await;
  let resp = conn.send_request_until(req_none, None).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

  // 3. Explicit `total` bounds a hanging response even when `request` sets a much longer timeout.
  {
    let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(250);
    let req_hang = Request::get("http://sim.test/hang")
      .unwrap()
      .with_total_timeout(Duration::from_secs(600));
    let mut fut = std::pin::pin!(conn.send_request_until(req_hang, Some(deadline)));
    tokio::select! {
      res = &mut fut => panic!("expected hang before deadline, got {res:?}"),
      () = tokio::time::sleep(Duration::from_millis(200)) => {}
    }
    let (err, _) = fut.await.unwrap_err().into_parts();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
  }

  conn.shutdown();
  drop(conn);
  let _ = drv.await;
  srv.abort();
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
#[tokio::test(start_paused = true)]
async fn idle_peer_fin_runs_poll_shutdown_before_drop() {
  use crate::Options;
  use agnostic_net::tokio::{Net as TokioNet, TcpStream as TokioTcp};
  use fulmar_net::NetStream;
  use fulmar_proto::ConnectInfo;
  use futures_util::io::{AsyncRead, AsyncWrite};
  use http_sim::{Plan, h2::H2Server, link};
  use std::{
    future::Future as _,
    io,
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  struct SpyCloseEnd {
    inner: http_sim::End,
    closed: Arc<AtomicBool>,
  }

  impl AsyncRead for SpyCloseEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for SpyCloseEnd {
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
      self.closed.store(true, Ordering::SeqCst);
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  let (c_end, s_end) = link(250, Plan::new());
  let closed = Arc::new(AtomicBool::new(false));
  let stream = NetStream::<TokioTcp>::boxed(
    SpyCloseEnd {
      inner: c_end,
      closed: Arc::clone(&closed),
    },
    ConnectInfo::new(None),
  );
  let (_conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let mut server = H2Server::new(s_end);
  let mut cx = Context::from_waker(Waker::noop());

  // Complete handshake on an idle connection, then let peer send FIN without GOAWAY.
  let _ = Pin::new(&mut driver).poll(&mut cx);
  {
    let mut srv = std::pin::pin!(server.run_script(|_, _| http_sim::h2::ScriptControl::Continue));
    let _ = srv.as_mut().poll(&mut cx);
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);
  server.close().await.unwrap();

  let res = driver.await;
  assert!(res.is_ok(), "idle peer FIN must resolve Ok: {res:?}");
  assert!(
    closed.load(Ordering::SeqCst),
    "plain drop behind idle peer FIN must call poll_shutdown (for TLS close_notify) before drop"
  );
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
#[tokio::test(start_paused = true)]
async fn server_closing_with_fatal_fault_uses_engine_write_clock() {
  use crate::{Options, ServerConnection};
  use agnostic_net::tokio::{Net as TokioNet, TcpStream as TokioTcp};
  use fulmar_net::NetStream;
  use fulmar_proto::{ConnectInfo, ErrorKind, Timeouts};
  use futures_util::io::{AsyncRead, AsyncWrite};
  use http_sim::{Plan, link};
  use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
  };

  struct StallWritesEnd {
    inner: http_sim::End,
    stall_writes: bool,
  }

  impl AsyncRead for StallWritesEnd {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for StallWritesEnd {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      if self.stall_writes {
        return Poll::Pending;
      }
      Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      if self.stall_writes {
        return Poll::Pending;
      }
      Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.inner).poll_close(cx)
    }
  }

  let (c_end, s_end) = link(251, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(
    StallWritesEnd {
      inner: s_end,
      stall_writes: true,
    },
    ConnectInfo::new(None),
  );
  let opts = Options::server().with_timeouts(
    Timeouts::server()
      .with_write(Some(Duration::from_secs(2)))
      .with_linger(Some(Duration::from_secs(1))),
  );
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();

  // Send a malformed HTTP/2 client preface so the server engine records a fatal Protocol fault
  // and enters `Closing` while writes stay stalled.
  use futures_util::io::AsyncWriteExt as _;
  let mut c_end = c_end;
  c_end.write_all(b"NOT A VALID H2 PREFACE!!").await.unwrap();
  c_end.flush().await.unwrap();

  let err = server
    .next_request()
    .await
    .expect_err("bad preface must yield Protocol fault once write clock expires");
  assert_eq!(err.kind(), ErrorKind::Protocol);
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
#[tokio::test(start_paused = true)]
async fn server_unlimited_linger_resolves_watch_and_late_collect() {
  use crate::{Options, ServerConnection};
  use agnostic_net::tokio::{Net as TokioNet, TcpStream as TokioTcp};
  use fulmar_net::NetStream;
  use fulmar_proto::{ConnectInfo, Response, StatusCode, Timeouts};
  use h2_proto::H2Error;
  use http_sim::{
    Plan,
    h2::{H2Client, ScriptControl},
    link,
  };
  use std::{
    future::Future as _,
    task::{Context, Poll, Waker},
  };

  let (c_end, s_end) = link(257, Plan::new());
  let mut client = H2Client::new(c_end);
  let stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  // Unlimited linger (`None`) while peer keeps its sending half open after server enters
  // `ServerEnd::Discard`.
  let opts = Options::server().with_timeouts(Timeouts::server().with_linger(None));
  let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
  let mut cx = Context::from_waker(Waker::noop());

  let step_client = |client: &mut H2Client, cx: &mut Context<'_>| {
    let mut f = std::pin::pin!(client.run_script(|_, _| ScriptControl::Continue));
    let _ = f.as_mut().poll(cx);
  };

  // Handshake and open two streaming POSTs (`end_stream = false`) so `Received` stays a cell.
  let sid1 = client
    .send_request_head("POST", "http", "sim.test", "/linger-watch-1", &[], false)
    .unwrap();
  let sid2 = client
    .send_request_head("POST", "http", "sim.test", "/linger-watch-2", &[], false)
    .unwrap();
  step_client(&mut client, &mut cx);
  let Poll::Ready(Ok(Some(exchange1))) = server.poll_next_request(&mut cx) else {
    panic!("server must yield first POST exchange");
  };
  let Poll::Ready(Ok(Some(exchange2))) = server.poll_next_request(&mut cx) else {
    panic!("server must yield second POST exchange");
  };
  let (_req1, mut responder1) = exchange1.into_parts();
  let (req2, mut responder2) = exchange2.into_parts();

  // Initiate server graceful shutdown and reset both streams from the client while keeping the
  // client transport open without sending FIN.
  server.shutdown();
  let _ = client.reset_stream(sid1, H2Error::Cancel);
  let _ = client.reset_stream(sid2, H2Error::Cancel);
  step_client(&mut client, &mut cx);

  // Enqueue `peer_closed()` on responder 1 BEFORE the server enters `ServerEnd::Shutdown`, then
  // advance graceful shutdown (GOAWAY + PING / PING ACK) into unlimited `linger`.
  let mut watch_before = std::pin::pin!(responder1.peer_closed());
  assert!(watch_before.as_mut().poll(&mut cx).is_pending());

  let _ = server.poll_next_request(&mut cx);
  step_client(&mut client, &mut cx);
  assert!(
    server.poll_next_request(&mut cx).is_pending(),
    "server with linger=None must remain pending while peer keeps socket open"
  );

  // Pre-shutdown `peer_closed()` MUST already be resolved instead of hanging on linger=None.
  assert!(
    watch_before.as_mut().poll(&mut cx).is_ready(),
    "queued Watch command must resolve at the door before unlimited linger"
  );

  // Late `peer_closed()`, `collect()`, and `respond()` submitted while lingering MUST all
  // resolve immediately once the server inbox is closed.
  {
    let mut watch_after = std::pin::pin!(responder2.peer_closed());
    assert!(
      watch_after.as_mut().poll(&mut cx).is_ready(),
      "late peer_closed() during unlimited linger must resolve immediately once inbox is closed"
    );
  }
  let mut late_collect = std::pin::pin!(req2.into_body().collect(64 * 1024));
  assert!(
    late_collect.as_mut().poll(&mut cx).is_ready(),
    "late collect() during unlimited linger must resolve immediately once inbox is closed"
  );
  let mut late_resp = std::pin::pin!(responder2.respond(Response::new(StatusCode::OK)));
  assert!(
    matches!(late_resp.as_mut().poll(&mut cx), Poll::Ready(Err(_))),
    "late respond() during unlimited linger must return Err immediately"
  );
  drop(client);
}
