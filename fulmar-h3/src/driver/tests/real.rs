//! Real-socket loopback tests for the HTTP/3 driver run on both `tokio` and `smol` via macro.

use super::{
  ClosedLog, EchoHandler, SERVER_NAME, ServerTask, TestCerts, make_certs, make_client_config,
  make_server_config, run_echo,
};
#[cfg(feature = "smol")]
use crate::driver::owner::PollMode;
use crate::{
  ClientConnection, ClientDriver, Connecting, Limits, ServerEndpoint, ServerOptions, Udp,
  driver::{
    owner::Owner,
    socket::bind_client_socket,
    udp::{
      SERVER_SOCKET_BUFFER_BYTES,
      sealed::{Udp as SealedUdp, UdpIo},
    },
  },
  engine::{Code, Engine, Server, ServerConfig, ShardId},
};
use core::{
  fmt,
  future::{Future, poll_fn},
  marker::PhantomData,
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Error, ErrorKind, Request, Response, RetryClass, StatusCode, Timeouts, Version, pool::Shared as _,
};
#[cfg(feature = "smol")]
use std::task::Wake;
use std::{
  io::{self, IoSliceMut},
  net::{Ipv4Addr, Ipv6Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  time::Instant,
};

#[derive(Clone, Default)]
struct Signal(Arc<Mutex<(bool, Vec<Waker>)>>);

impl Signal {
  fn notify(&self) {
    let wakers = {
      let mut g = self.0.lock().unwrap();
      g.0 = true;
      core::mem::take(&mut g.1)
    };
    for w in wakers {
      w.wake();
    }
  }

  async fn notified(&self) {
    let this = self.clone();
    poll_fn(move |cx| {
      let mut g = this.0.lock().unwrap();
      if g.0 {
        Poll::Ready(())
      } else {
        g.1.push(cx.waker().clone());
        Poll::Pending
      }
    })
    .await;
  }
}

#[cfg(feature = "smol")]
struct CountWaker(AtomicUsize);

#[cfg(feature = "smol")]
impl Wake for CountWaker {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
  fn wake_by_ref(self: &Arc<Self>) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
}

trait RealRuntime: Send + Sync + 'static {
  type Udp: Udp;
  type DialUdp: Udp;
  type Join<T: Send + 'static>: Future<Output = T> + Send + 'static;
  const MIN_WRITABLE_PARKS: usize;

  fn block_on<F: Future>(fut: F) -> F::Output;
  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
}

#[cfg(feature = "tokio")]
struct TokioJoin<T>(::tokio::task::JoinHandle<T>);

#[cfg(feature = "tokio")]
impl<T> Future for TokioJoin<T> {
  type Output = T;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
  }
}

#[cfg(feature = "tokio")]
enum TokioRt {}

#[cfg(feature = "tokio")]
impl RealRuntime for TokioRt {
  type Udp = crate::tokio::TokioUdp;
  type DialUdp = super::EnvUdp;
  type Join<T: Send + 'static> = TokioJoin<T>;
  // Synthetic `WouldBlock` outside `TokioSocket::try_io` leaves Tokio's cached `WRITABLE` bit
  // intact once epoll has fired, so `TokioSocket::poll_writable` may legally return `Ready`.
  const MIN_WRITABLE_PARKS: usize = 0;

  fn block_on<F: Future>(fut: F) -> F::Output {
    ::tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap()
      .block_on(fut)
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    TokioJoin(::tokio::spawn(fut))
  }

  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(::tokio::time::sleep(dur))
  }

  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    Box::pin(async move { ::tokio::time::timeout(dur, fut).await.ok() })
  }
}

#[cfg(feature = "smol")]
thread_local! {
  static SMOL_EXECUTOR: std::cell::RefCell<Option<Arc<::smol::Executor<'static>>>> =
    const { std::cell::RefCell::new(None) };
}

#[cfg(feature = "smol")]
struct SmolExecGuard {
  prev: Option<Arc<::smol::Executor<'static>>>,
}

#[cfg(feature = "smol")]
impl SmolExecGuard {
  fn enter(exec: Arc<::smol::Executor<'static>>) -> Self {
    let prev = SMOL_EXECUTOR.with(|cell| cell.borrow_mut().replace(exec));
    Self { prev }
  }
}

#[cfg(feature = "smol")]
impl Drop for SmolExecGuard {
  fn drop(&mut self) {
    SMOL_EXECUTOR.with(|cell| {
      *cell.borrow_mut() = self.prev.take();
    });
  }
}

#[cfg(feature = "smol")]
struct SmolWorkersGuard {
  stop: Signal,
  threads: Vec<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "smol")]
impl Drop for SmolWorkersGuard {
  fn drop(&mut self) {
    self.stop.notify();
    for t in self.threads.drain(..) {
      let _ = t.join();
    }
  }
}

#[cfg(feature = "smol")]
enum SmolRt {}

#[cfg(feature = "smol")]
impl RealRuntime for SmolRt {
  type Udp = crate::smol::SmolUdp;
  type DialUdp = crate::smol::SmolUdp;
  type Join<T: Send + 'static> = ::smol::Task<T>;
  const MIN_WRITABLE_PARKS: usize = 2;

  fn block_on<F: Future>(fut: F) -> F::Output {
    // Isolate each test on its own two-worker executor (matching `TokioRt`) so concurrent tests
    // such as `echo_50mb` do not contend on smol's single-threaded global executor.
    let exec: Arc<::smol::Executor<'static>> = Arc::new(::smol::Executor::new());
    let stop = Signal::default();
    let mut threads = Vec::with_capacity(2);
    for _ in 0..2 {
      let ex = Arc::clone(&exec);
      let st = stop.clone();
      threads.push(std::thread::spawn(move || {
        let _guard = SmolExecGuard::enter(Arc::clone(&ex));
        ::smol::block_on(ex.run(st.notified()));
      }));
    }
    let _workers = SmolWorkersGuard { stop, threads };
    let _guard = SmolExecGuard::enter(Arc::clone(&exec));
    ::smol::block_on(exec.run(fut))
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    SMOL_EXECUTOR.with(|cell| {
      if let Some(ex) = cell.borrow().as_ref() {
        ex.spawn(fut)
      } else {
        ::smol::spawn(fut)
      }
    })
  }

  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
      let _ = ::smol::Timer::after(dur).await;
    })
  }

  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    Box::pin(async move {
      ::smol::future::or(async move { Some(fut.await) }, async move {
        ::smol::Timer::after(dur).await;
        None
      })
      .await
    })
  }
}

fn spawn_echo_owner<R: RealRuntime, U: Udp>(
  bind_addr: SocketAddr,
  cfg: Arc<ServerConfig>,
) -> (SocketAddr, ClosedLog, Arc<AtomicBool>, R::Join<()>) {
  let std_sock = std::net::UdpSocket::bind(bind_addr).unwrap();
  let io = U::Socket::from_std(std_sock, SERVER_SOCKET_BUFFER_BYTES).unwrap();
  let addr = io.local_addr().unwrap();
  let now = LazyTimer::<<U as SealedUdp>::Runtime>::now();
  let engine = Engine::<Server>::new(cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
  let (mut handler, closed_events, _connected) = EchoHandler::new();
  let owner = Owner::<Server, U, fulmar_proto::mux::Threads>::new_test_server(
    engine,
    io,
    move |eng, ev, t| handler.on_event(eng, ev, t),
  );
  let stop = Arc::new(AtomicBool::new(false));
  let task = R::spawn(ServerTask::new(owner, stop.clone()));
  (addr, closed_events, stop, task)
}

async fn run_dial_idle_close<R: RealRuntime>() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let mut addrs: Vec<SocketAddr> = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
  if std::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).is_ok() {
    addrs.push(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
  }

  for bind_addr in addrs {
    let (server_addr, closed_events, stop, server_task) =
      spawn_echo_owner::<R, R::DialUdp>(bind_addr, s_cfg.clone());

    let (conn, driver) = Connecting::<R::DialUdp>::new(server_addr, SERVER_NAME, c_cfg.clone())
      .await
      .expect("handshake should succeed");

    let info = conn.info();
    assert_eq!(info.peer(), Some(server_addr));
    assert!(info.local().is_some());
    assert_eq!(info.local().unwrap().is_ipv6(), server_addr.is_ipv6());
    assert_eq!(info.version(), Some(Version::H3));
    let tls = info.tls().expect("TLS info present");
    assert_eq!(tls.peer_certificates().len(), 1);
    assert_eq!(
      tls.peer_certificates()[0].as_ref(),
      certs.server_leaf_der.as_slice()
    );

    let driver_task = R::spawn(driver);
    R::sleep(Duration::from_millis(50)).await;
    assert!(conn.stats().connections() >= 1);

    conn.shutdown();
    let res = driver_task.await;
    assert!(res.is_ok(), "clean shutdown should end driver Ok: {res:?}");

    // QUIC's RFC 9000 §10.2.2 draining period is 3 * PTO (9 * first_rtt + 75 ms, or 3,072 ms at
    // the 333 ms initial RTT) before `Engine` emits `Event::Closed`.
    for _ in 0..300 {
      if !closed_events.lock().unwrap().is_empty() {
        break;
      }
      R::sleep(Duration::from_millis(20)).await;
    }
    let closed = closed_events.lock().unwrap();
    assert!(
      closed
        .iter()
        .any(|e| e.code() == Some(Code::NO_ERROR.get())),
      "server must observe CONNECTION_CLOSE(0x0100), got {closed:?}"
    );
    drop(closed);
    stop.store(true, Ordering::Release);
    drop(server_task);
  }
}

async fn run_nobody_listens<R: RealRuntime>() {
  let certs = make_certs();
  let timeouts = Timeouts::client().with_connect(Some(Duration::from_secs(5)));
  let c_cfg = make_client_config(&certs, Limits::client(), timeouts, None);

  let dead_addr = {
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    sock.local_addr().unwrap()
  };

  let t0 = Instant::now();
  let err = Connecting::<R::Udp>::new(dead_addr, SERVER_NAME, c_cfg)
    .await
    .expect_err("dialing an unlistening port must fail");
  let elapsed = t0.elapsed();

  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    assert_eq!(
      err.kind(),
      ErrorKind::Connect,
      "Linux connected UDP reports ICMP Connect"
    );
    assert!(
      elapsed < Duration::from_secs(2),
      "expected ICMP failure before connect timeout on Linux, took {elapsed:?}"
    );
  }
  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  {
    assert!(
      matches!(
        err.kind(),
        ErrorKind::Timeout(fulmar_proto::Phase::Connect) | ErrorKind::Connect
      ),
      "expected Connect or Timeout(Connect), got {err:?} in {elapsed:?}"
    );
  }
}

async fn echo_50mb_over<R: RealRuntime, U: Udp>(certs: &TestCerts) -> Duration {
  let c_limits = Limits::client()
    .with_stream_window(8 * 1024 * 1024)
    .with_connection_window(16 * 1024 * 1024)
    .with_send_window(8 * 1024 * 1024)
    .with_common(fulmar_proto::Limits::client().with_max_body_bytes(Some(64 * 1024 * 1024)));
  let s_limits = Limits::server()
    .with_stream_window(8 * 1024 * 1024)
    .with_connection_window(16 * 1024 * 1024)
    .with_send_window(8 * 1024 * 1024)
    .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(64 * 1024 * 1024)));
  let c_cfg = make_client_config(certs, c_limits, Timeouts::client(), None);
  let s_cfg = make_server_config(certs, s_limits, Timeouts::server());

  let (server_addr, _closed, stop, srv_task) =
    spawn_echo_owner::<R, U>(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), s_cfg);

  let (conn, driver) = Connecting::<U>::new(server_addr, SERVER_NAME, c_cfg)
    .await
    .unwrap();
  let driver_task = R::spawn(driver);

  let t0 = Instant::now();
  run_echo(&conn, 50 * 1024 * 1024).await;
  let elapsed = t0.elapsed();

  conn.shutdown();
  assert!(driver_task.await.is_ok());
  stop.store(true, Ordering::Release);
  drop(srv_task);
  elapsed
}

async fn run_oversized_datagrams_do_not_starve_timer<R: RealRuntime>() {
  let certs = make_certs();
  let connect_limit = Duration::from_millis(80);
  let timeouts = Timeouts::client().with_connect(Some(connect_limit));
  let c_cfg = make_client_config(&certs, Limits::client(), timeouts, None);

  let flooder = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  flooder
    .set_read_timeout(Some(Duration::from_secs(2)))
    .unwrap();
  let peer_addr = flooder.local_addr().unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_bg = stop.clone();
  let initial_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
  let initial_bg = initial_at.clone();
  let sent_count = Arc::new(AtomicUsize::new(0));
  let sent_bg = sent_count.clone();

  let flood_thread = std::thread::spawn(move || {
    let mut rx = [0u8; 2_048];
    let Ok((_, client_addr)) = flooder.recv_from(&mut rx) else {
      return;
    };
    *initial_bg.lock().unwrap() = Some(Instant::now());
    let oversized = [0x42u8; 3_000];
    while !stop_bg.load(Ordering::Acquire) {
      if flooder.send_to(&oversized, client_addr).is_ok() {
        sent_bg.fetch_add(1, Ordering::Relaxed);
      }
      std::thread::yield_now();
    }
  });

  let err = Connecting::<R::Udp>::new(peer_addr, SERVER_NAME, c_cfg)
    .await
    .expect_err("connect timer must fire under oversized datagram flood");
  let done_at = Instant::now();
  stop.store(true, Ordering::Release);
  flood_thread.join().unwrap();

  assert_eq!(err.kind(), ErrorKind::Timeout(fulmar_proto::Phase::Connect));
  assert!(
    sent_count.load(Ordering::Relaxed) > 0,
    "flooder must have sent 3,000-octet datagrams during the attempt"
  );
  let started = initial_at
    .lock()
    .unwrap()
    .expect("flooder must receive Initial datagram");
  let late = done_at
    .saturating_duration_since(started)
    .saturating_sub(connect_limit);
  // Real-clock jitter on a busy host can delay an 80 ms wake-up by tens of
  // milliseconds; starvation under the flood would stall well past 250 ms.
  assert!(
    late <= Duration::from_millis(250),
    "connect timer fired {late:?} late under 3,000-octet flood (limit 250 ms)"
  );
}

async fn run_the_port_is_free<R: RealRuntime>() {
  let certs = make_certs();

  // Part 1: As soon as `shutdown` returns (including for a caller whose push is refused),
  // the exact UDP port can be rebound immediately.
  {
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = sock.local_addr().unwrap();
    let (mut ep, drivers) =
      ServerEndpoint::new::<R::Udp>(vec![sock], ServerOptions::new(certs.server.clone())).unwrap();
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

    let accept_task = R::spawn(async move {
      if let Some(mut conn) = ep.accept().await
        && let Ok(Some(ex)) = conn.next_request().await
      {
        let _ = ex
          .into_parts()
          .1
          .respond(Response::new(StatusCode::OK).with_body("live"))
          .await;
      }
      while ep.accept().await.is_some() {}
    });

    let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
    let (cli, cli_drv) = R::timeout(
      Duration::from_secs(5),
      Connecting::<R::Udp>::new(addr, SERVER_NAME, c_cfg),
    )
    .await
    .unwrap()
    .unwrap();
    let cli_drv_task = R::spawn(cli_drv);
    let resp = cli
      .send_request(Request::get("https://localhost/ok").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"live");
    drop(cli);
    let _ = R::timeout(Duration::from_secs(5), cli_drv_task).await;

    let left = R::timeout(Duration::from_secs(5), {
      let h = handle.clone();
      async move { h.shutdown(Some(Duration::from_millis(200))).await }
    })
    .await
    .unwrap();
    assert_eq!(left, 0);

    let rebound =
      std::net::UdpSocket::bind(addr).expect("port must be free the instant shutdown returns");
    drop(rebound);

    let left_late = R::timeout(Duration::from_secs(5), async move {
      handle.shutdown(None).await
    })
    .await
    .unwrap();
    assert_eq!(left_late, 0);
    let rebound2 =
      std::net::UdpSocket::bind(addr).expect("port must be free for late shutdown caller too");
    drop(rebound2);

    accept_task.await;
    for t in drv_tasks {
      t.await;
    }
  }

  // Part 2: A client dialing while the server is stopping is refused within ~1 RTT.
  {
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = sock.local_addr().unwrap();
    let (mut ep, drivers) =
      ServerEndpoint::new::<R::Udp>(vec![sock], ServerOptions::new(certs.server.clone())).unwrap();
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

    let hold_started = Signal::default();
    let release_hold = Signal::default();
    let hs = hold_started.clone();
    let rh = release_hold.clone();
    let accept_task = R::spawn(async move {
      if let Some(mut conn) = ep.accept().await
        && let Ok(Some(ex)) = conn.next_request().await
      {
        hs.notify();
        rh.notified().await;
        let _ = ex
          .into_parts()
          .1
          .respond(Response::new(StatusCode::OK).with_body("done"))
          .await;
      }
      while ep.accept().await.is_some() {}
    });

    let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
    let (cli1, cli1_drv) = R::timeout(
      Duration::from_secs(5),
      Connecting::<R::Udp>::new(addr, SERVER_NAME, c_cfg.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    let cli1_drv_task = R::spawn(cli1_drv);
    let r1 = R::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(Request::get("https://localhost/hold").unwrap())
          .await
      }
    });
    R::timeout(Duration::from_secs(5), async move {
      hold_started.notified().await;
    })
    .await
    .unwrap();

    let mut stop = Box::pin({
      let h = handle.clone();
      async move { h.shutdown(Some(Duration::from_secs(5))).await }
    });
    let first = poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    let stop_task = R::spawn(stop);
    // The owner may be in the middle of a round, and take a datagram before the order. That he has
    // stopped is seen by the connection that is there: it takes no new requests any more.
    R::timeout(Duration::from_secs(5), {
      let c = cli1.clone();
      async move {
        while c.is_open() {
          R::sleep(Duration::from_millis(1)).await;
        }
      }
    })
    .await
    .expect("the stop reaches the connections");

    let t0 = Instant::now();
    let dial = R::timeout(
      Duration::from_secs(2),
      Connecting::<R::Udp>::new(addr, SERVER_NAME, c_cfg),
    )
    .await
    .expect("dial during stop must not hang");
    let err = match dial {
      Ok(_) => panic!("dial during stop must be refused"),
      Err(err) => err,
    };
    assert_eq!(err.retry_class(), RetryClass::Unprocessed, "err: {err:?}");
    assert!(
      t0.elapsed() < Duration::from_millis(500),
      "refusal during stop took too long: {:?}",
      t0.elapsed()
    );

    release_hold.notify();
    assert!(r1.await.is_ok());
    drop(cli1);
    let _ = R::timeout(Duration::from_secs(5), cli1_drv_task).await;
    assert_eq!(
      R::timeout(Duration::from_secs(5), stop_task).await.unwrap(),
      0
    );
    accept_task.await;
    for t in drv_tasks {
      t.await;
    }
  }
}

#[cfg(feature = "smol")]
#[test]
fn nothing_waits_for_a_turn() {
  let certs = make_certs();
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let recv_std = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let recv_addr = recv_std.local_addr().unwrap();
  let io = <<crate::smol::SmolUdp as SealedUdp>::Socket as UdpIo>::from_std(
    recv_std,
    SERVER_SOCKET_BUFFER_BYTES,
  )
  .unwrap();

  // Queue 1,000 datagrams in the kernel socket buffer before the owner is ever polled.
  let sender = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let pkt = [0x40u8; 20];
  for _ in 0..1_000 {
    let _ = sender.send_to(&pkt, recv_addr);
  }

  let now = LazyTimer::<<crate::smol::SmolUdp as SealedUdp>::Runtime>::now();
  let engine = Engine::<Server>::new(s_cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
  let mut owner =
    Owner::<Server, crate::smol::SmolUdp, fulmar_proto::mux::Threads>::new_test_server(
      engine,
      io,
      |_, _, _| {},
    );

  let count = Arc::new(CountWaker(AtomicUsize::new(0)));
  let waker = Waker::from(count.clone());
  let mut cx = Context::from_waker(&waker);

  let poll = owner.poll(&mut cx, PollMode::Running);
  assert!(poll.is_pending());
  let taken = owner.datagrams_in();
  // MAX_ROUNDS = 4: each round reads up to SERVER_RECV_BATCH (32 on Linux recvmmsg, 1 otherwise).
  assert!(
    taken >= 4,
    "owner must take queued datagrams in one poll without a reactor turn, got {taken}"
  );
  #[cfg(target_os = "linux")]
  assert_eq!(
    taken, 128,
    "on Linux, one owner poll must take MAX_ROUNDS(4) * SERVER_RECV_BATCH(32) = 128 datagrams"
  );
  assert!(
    count.0.load(Ordering::Relaxed) >= 1,
    "owner hitting its round limit must self-wake for the remainder"
  );
}

#[derive(Default)]
struct BlockedStats {
  succeeded: AtomicUsize,
  phase: AtomicUsize,
  hold: AtomicBool,
  would_blocks: AtomicUsize,
  writable_polls: AtomicUsize,
  writable_pending: AtomicUsize,
}

struct BlockedUdp<U: Udp>(PhantomData<fn() -> U>);

impl<U: Udp> SealedUdp for BlockedUdp<U> {
  type Runtime = <U as SealedUdp>::Runtime;
  type Net = <U as SealedUdp>::Net;
  type Socket = BlockedSocket<<U as SealedUdp>::Socket>;
}

impl<U: Udp> Udp for BlockedUdp<U> {}

struct BlockedSocket<S: UdpIo> {
  inner: S,
  stats: Arc<BlockedStats>,
}

impl<S: UdpIo> UdpIo for BlockedSocket<S> {
  fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
    Ok(Self {
      inner: S::from_std(socket, buffer_bytes)?,
      stats: Arc::new(BlockedStats::default()),
    })
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    self.inner.local_addr()
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    self.inner.poll_recv(cx, bufs, meta)
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.stats.writable_polls.fetch_add(1, Ordering::Relaxed);
    let poll = self.inner.poll_writable(cx);
    if poll.is_pending() {
      self.stats.writable_pending.fetch_add(1, Ordering::Relaxed);
    }
    self.stats.hold.store(false, Ordering::Release);
    poll
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    // Trigger two separate `WouldBlock` windows separated by successful sends, holding each
    // window open until `Owner` actually calls `poll_writable` (so a `MAX_ROUNDS` yield cannot
    // skip `poll_writable`).
    let ok_so_far = self.stats.succeeded.load(Ordering::Relaxed);
    if self.stats.hold.load(Ordering::Acquire) {
      self.stats.would_blocks.fetch_add(1, Ordering::Relaxed);
      return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    if ok_so_far >= 2
      && self
        .stats
        .phase
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
      self.stats.hold.store(true, Ordering::Release);
      self.stats.would_blocks.fetch_add(1, Ordering::Relaxed);
      return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    if ok_so_far >= 6
      && self
        .stats
        .phase
        .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
      self.stats.hold.store(true, Ordering::Release);
      self.stats.would_blocks.fetch_add(1, Ordering::Relaxed);
      return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    let res = self.inner.try_send(transmit);
    match &res {
      Ok(()) => {
        self.stats.succeeded.fetch_add(1, Ordering::Relaxed);
      }
      Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
        self.stats.would_blocks.fetch_add(1, Ordering::Relaxed);
      }
      Err(_) => {}
    }
    res
  }

  fn max_send_segments(&self) -> usize {
    self.inner.max_send_segments()
  }

  fn receive_segments(&self) -> usize {
    self.inner.receive_segments()
  }

  fn may_fragment(&self) -> bool {
    self.inner.may_fragment()
  }
}

#[cfg(feature = "smol")]
#[test]
fn smol_repeated_writable_would_block_engages_backoff() {
  struct TimedBlockStats {
    succeeded: AtomicUsize,
    blocked_until: Mutex<Option<Instant>>,
    blocked_attempts: AtomicUsize,
  }

  enum TimedBlockUdp {}

  impl SealedUdp for TimedBlockUdp {
    type Runtime = <crate::smol::SmolUdp as SealedUdp>::Runtime;
    type Net = <crate::smol::SmolUdp as SealedUdp>::Net;
    type Socket = TimedBlockSocket;
  }

  impl Udp for TimedBlockUdp {}

  struct TimedBlockSocket {
    inner: <crate::smol::SmolUdp as SealedUdp>::Socket,
    stats: Arc<TimedBlockStats>,
  }

  impl UdpIo for TimedBlockSocket {
    fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
      Ok(Self {
        inner: <<crate::smol::SmolUdp as SealedUdp>::Socket as UdpIo>::from_std(
          socket,
          buffer_bytes,
        )?,
        stats: Arc::new(TimedBlockStats {
          succeeded: AtomicUsize::new(0),
          blocked_until: Mutex::new(None),
          blocked_attempts: AtomicUsize::new(0),
        }),
      })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
      self.inner.local_addr()
    }

    fn poll_recv(
      &self,
      cx: &mut Context<'_>,
      bufs: &mut [IoSliceMut<'_>],
      meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
      self.inner.poll_recv(cx, bufs, meta)
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      self.inner.poll_writable(cx)
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
      if self.stats.succeeded.load(Ordering::Relaxed) >= 2 {
        let now = Instant::now();
        let mut guard = self.stats.blocked_until.lock().unwrap();
        let until = *guard.get_or_insert_with(|| now + Duration::from_millis(30));
        if now < until {
          drop(guard);
          self.stats.blocked_attempts.fetch_add(1, Ordering::Relaxed);
          return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
      }
      let res = self.inner.try_send(transmit);
      if res.is_ok() {
        self.stats.succeeded.fetch_add(1, Ordering::Relaxed);
      }
      res
    }

    fn max_send_segments(&self) -> usize {
      self.inner.max_send_segments()
    }

    fn receive_segments(&self) -> usize {
      self.inner.receive_segments()
    }

    fn may_fragment(&self) -> bool {
      self.inner.may_fragment()
    }
  }

  SmolRt::block_on(async {
    let certs = make_certs();
    let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

    let (server_addr, _closed, stop, srv_task) = spawn_echo_owner::<SmolRt, crate::smol::SmolUdp>(
      SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
      s_cfg,
    );

    let std_sock = bind_client_socket(server_addr, None).unwrap();
    let inner =
      <<crate::smol::SmolUdp as SealedUdp>::Socket as UdpIo>::from_std(std_sock, 4_096).unwrap();
    let stats = Arc::new(TimedBlockStats {
      succeeded: AtomicUsize::new(0),
      blocked_until: Mutex::new(None),
      blocked_attempts: AtomicUsize::new(0),
    });
    let io = TimedBlockSocket {
      inner,
      stats: Arc::clone(&stats),
    };

    let (conn, driver) = SmolRt::timeout(
      Duration::from_secs(10),
      Connecting::<TimedBlockUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, io),
    )
    .await
    .expect("connect must not hang under sustained WouldBlock")
    .unwrap();
    let driver_task = SmolRt::spawn(driver);

    let echo_res = SmolRt::timeout(Duration::from_secs(10), async move {
      run_echo(&conn, 64 * 1024).await;
      conn.shutdown();
    })
    .await;
    assert!(echo_res.is_some(), "echo must finish after backoff window");
    assert!(
      SmolRt::timeout(Duration::from_secs(5), driver_task)
        .await
        .expect("driver shutdown must not hang")
        .is_ok()
    );

    let attempts = stats.blocked_attempts.load(Ordering::Relaxed);
    assert!(
      (2..=200).contains(&attempts),
      "30 ms sustained WouldBlock with 1 ms owner backoff must stay bounded (got {attempts} retries)"
    );

    stop.store(true, Ordering::Release);
    drop(srv_task);
  });
}

async fn run_blocked_sender_resumes_when_writable<R: RealRuntime>() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let (server_addr, _closed, stop, srv_task) =
    spawn_echo_owner::<R, R::Udp>(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), s_cfg);

  // Small requested send buffer on a real loopback UDP socket wrapped to exercise two distinct
  // `WouldBlock` -> `poll_writable` -> reactor-wakeup -> resume cycles (on Linux loopback,
  // `loopback_xmit` orphans skbs synchronously so `SO_SNDBUF` alone never sustains `EAGAIN`).
  let std_sock = bind_client_socket(server_addr, None).unwrap();
  let inner = <<R::Udp as SealedUdp>::Socket as UdpIo>::from_std(std_sock, 4_096).unwrap();
  let stats = Arc::new(BlockedStats::default());
  let io = BlockedSocket {
    inner,
    stats: Arc::clone(&stats),
  };

  let (conn, driver) = R::timeout(
    Duration::from_secs(10),
    Connecting::<BlockedUdp<R::Udp>>::with_socket(server_addr, SERVER_NAME, c_cfg, io),
  )
  .await
  .expect("connect must not stall after blocked send")
  .unwrap();
  let driver_task = R::spawn(driver);

  let echo_res = R::timeout(Duration::from_secs(10), async move {
    run_echo(&conn, 512 * 1024).await;
    conn.shutdown();
  })
  .await;
  assert!(echo_res.is_some(), "echo must complete after blocked sends");
  assert!(
    R::timeout(Duration::from_secs(5), driver_task)
      .await
      .expect("driver shutdown must not hang")
      .is_ok()
  );

  let would_blocks = stats.would_blocks.load(Ordering::Relaxed);
  let writable_polls = stats.writable_polls.load(Ordering::Relaxed);
  let writable_pending = stats.writable_pending.load(Ordering::Relaxed);
  assert!(
    would_blocks >= 2,
    "expected at least 2 blocked sends, got {would_blocks}"
  );
  assert!(
    writable_polls >= 2,
    "owner must ask poll_writable after blocked sends, got {writable_polls}"
  );
  assert!(
    writable_pending >= R::MIN_WRITABLE_PARKS,
    "poll_writable must park on the runtime reactor at least {} time(s), got {writable_pending}",
    R::MIN_WRITABLE_PARKS
  );

  stop.store(true, Ordering::Release);
  drop(srv_task);
}

fn assert_common_send_and_sync<U: Udp>() {
  fn assert_send<T: Send>() {}
  fn assert_sync<T: Sync>() {}
  fn assert_clone<T: Clone>() {}
  fn assert_debug<T: fmt::Debug>() {}
  fn assert_udp<T: Udp>() {}
  fn assert_connecting<
    U: Udp,
    T: Future<Output = Result<(ClientConnection, ClientDriver<U>), Error>> + Send,
  >() {
  }
  fn assert_driver<T: Future<Output = Result<(), Error>> + Send>() {}

  assert_udp::<U>();
  assert_connecting::<U, Connecting<U>>();
  assert_driver::<ClientDriver<U>>();
  assert_send::<ClientConnection>();
  assert_sync::<ClientConnection>();
  assert_clone::<ClientConnection>();
  assert_debug::<ClientConnection>();
  assert_debug::<Connecting<U>>();
  assert_debug::<ClientDriver<U>>();
}

macro_rules! real_socket_tests {
  ($mod_name:ident, $cfg_feat:literal, $rt:ty, $mod_path:ident) => {
    #[cfg(feature = $cfg_feat)]
    mod $mod_name {
      use super::*;

      #[test]
      fn dial_idle_close() {
        <$rt>::block_on(run_dial_idle_close::<$rt>());
      }

      #[test]
      fn nobody_listens() {
        <$rt>::block_on(run_nobody_listens::<$rt>());
      }

      #[test]
      fn echo_50mb() {
        <$rt>::block_on(async {
          let certs = make_certs();
          let elapsed = echo_50mb_over::<$rt, <$rt as RealRuntime>::Udp>(&certs).await;
          eprintln!(concat!(stringify!($mod_name), ": 50MB echo={:?}"), elapsed);
        });
      }

      #[test]
      fn send_and_sync() {
        fn assert_connecting<
          T: Future<
              Output = Result<(ClientConnection, ClientDriver<<$rt as RealRuntime>::Udp>), Error>,
            > + Send,
        >() {
        }
        fn assert_driver<T: Future<Output = Result<(), Error>> + Send>() {}
        fn assert_send<T: Send>() {}

        assert_common_send_and_sync::<<$rt as RealRuntime>::Udp>();
        assert_connecting::<crate::$mod_path::Connecting>();
        assert_driver::<crate::$mod_path::ClientDriver>();
        assert_send::<crate::$mod_path::H3>();
        assert_send::<crate::$mod_path::Dialing>();
        assert_send::<crate::$mod_path::Driver>();
      }

      #[test]
      fn oversized_datagrams_do_not_starve_timer() {
        <$rt>::block_on(run_oversized_datagrams_do_not_starve_timer::<$rt>());
      }

      #[test]
      fn the_port_is_free() {
        <$rt>::block_on(run_the_port_is_free::<$rt>());
      }

      #[test]
      fn blocked_sender_resumes_when_writable() {
        <$rt>::block_on(run_blocked_sender_resumes_when_writable::<$rt>());
      }
    }
  };
}

real_socket_tests!(tokio_rt, "tokio", TokioRt, tokio);
real_socket_tests!(smol_rt, "smol", SmolRt, smol);

#[cfg(feature = "smol")]
#[test]
fn smol_idle_close_server_drain_waits_for_three_pto() {
  enum SlowHandshakeUdp {}

  impl SealedUdp for SlowHandshakeUdp {
    type Runtime = <crate::smol::SmolUdp as SealedUdp>::Runtime;
    type Net = <crate::smol::SmolUdp as SealedUdp>::Net;
    type Socket = SlowHandshakeSocket;
  }

  impl Udp for SlowHandshakeUdp {}

  struct SlowHandshakeSocket {
    inner: <crate::smol::SmolUdp as SealedUdp>::Socket,
    flight_sent: AtomicBool,
    delay_done: AtomicBool,
    delay_timer: Mutex<Option<::smol::Timer>>,
  }

  impl UdpIo for SlowHandshakeSocket {
    fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
      Ok(Self {
        inner: <<crate::smol::SmolUdp as SealedUdp>::Socket as UdpIo>::from_std(
          socket,
          buffer_bytes,
        )?,
        flight_sent: AtomicBool::new(false),
        delay_done: AtomicBool::new(false),
        delay_timer: Mutex::new(None),
      })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
      self.inner.local_addr()
    }

    fn poll_recv(
      &self,
      cx: &mut Context<'_>,
      bufs: &mut [IoSliceMut<'_>],
      meta: &mut [quinn_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
      if self.flight_sent.load(Ordering::Acquire) && !self.delay_done.load(Ordering::Acquire) {
        let mut guard = self.delay_timer.lock().unwrap();
        let timer = guard.get_or_insert_with(|| ::smol::Timer::after(Duration::from_millis(300)));
        if Pin::new(timer).poll(cx).is_pending() {
          return Poll::Pending;
        }
        *guard = None;
        self.delay_done.store(true, Ordering::Release);
      }
      self.inner.poll_recv(cx, bufs, meta)
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      self.inner.poll_writable(cx)
    }

    fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
      let res = self.inner.try_send(transmit);
      if res.is_ok() {
        self.flight_sent.store(true, Ordering::Release);
      }
      res
    }

    fn max_send_segments(&self) -> usize {
      self.inner.max_send_segments()
    }

    fn receive_segments(&self) -> usize {
      self.inner.receive_segments()
    }

    fn may_fragment(&self) -> bool {
      self.inner.may_fragment()
    }
  }

  SmolRt::block_on(async {
    let certs = make_certs();
    let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

    let (server_addr, closed_events, stop, server_task) =
      spawn_echo_owner::<SmolRt, SlowHandshakeUdp>(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        s_cfg,
      );

    let (conn, driver) = Connecting::<crate::smol::SmolUdp>::new(server_addr, SERVER_NAME, c_cfg)
      .await
      .expect("handshake should succeed");
    let driver_task = SmolRt::spawn(driver);
    SmolRt::sleep(Duration::from_millis(50)).await;

    let shut_at = Instant::now();
    conn.shutdown();
    let res = driver_task.await;
    assert!(res.is_ok(), "clean shutdown should end driver Ok: {res:?}");
    let client_drain = shut_at.elapsed();

    // A 300 ms server-side handshake ACK delay yields 3 * PTO >= 2,775 ms while the client
    // drains in ~100 ms, so a 1,000 ms wait expires before `Event::Closed` arrives.
    for _ in 0..50 {
      if !closed_events.lock().unwrap().is_empty() {
        break;
      }
      SmolRt::sleep(Duration::from_millis(20)).await;
    }
    if client_drain < Duration::from_secs(1) {
      assert!(
        closed_events.lock().unwrap().is_empty(),
        "1,000 ms window should expire before server 3*PTO drain (client_drain={client_drain:?})"
      );
    }

    // Continuing past 3 * server_pto proves the client's CONNECTION_CLOSE(0x0100) was sent and
    // received by the server once QUIC finished draining.
    for _ in 0..250 {
      if !closed_events.lock().unwrap().is_empty() {
        break;
      }
      SmolRt::sleep(Duration::from_millis(20)).await;
    }
    let closed = closed_events.lock().unwrap();
    assert!(
      closed
        .iter()
        .any(|e| e.code() == Some(Code::NO_ERROR.get())),
      "server must observe CONNECTION_CLOSE(0x0100) after 3*PTO drain, got {closed:?}"
    );
    drop(closed);
    stop.store(true, Ordering::Release);
    drop(server_task);
  });
}

#[cfg(feature = "tokio")]
#[test]
fn with_and_without_offload() {
  TokioRt::block_on(async {
    let certs = make_certs();
    let offload_time = echo_50mb_over::<TokioRt, crate::tokio::TokioUdp>(&certs).await;
    let plain_time = echo_50mb_over::<TokioRt, super::NoOffloadUdp>(&certs).await;
    eprintln!(
      "with_and_without_offload: 50MB echo offload={offload_time:?}, no_offload={plain_time:?}"
    );
  });
}

#[cfg(all(target_os = "linux", feature = "tokio"))]
#[test]
fn a_closed_port() {
  use crate::{ClientOptions, H3, Never};
  use fulmar_net::{ClientPool, DialOptions, Lease, Protocol, Resolve, TlsClient};
  use fulmar_proto::{
    Origin,
    pool::{PoolLimits, Shared, Want},
  };
  use std::collections::VecDeque;

  struct SeqResolver {
    seq: Mutex<VecDeque<SocketAddr>>,
    fallback: SocketAddr,
  }

  impl Resolve for SeqResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      let addr = self
        .seq
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or(self.fallback);
      Box::pin(std::future::ready(Ok(vec![addr])))
    }
  }

  fn take_shared<P: Protocol<Exclusive = Never, Shared = ClientConnection>>(
    lease: Lease<P>,
  ) -> (ClientConnection, bool) {
    match lease {
      Lease::Shared { connection, reused } => (connection, reused),
      Lease::Exclusive { connection, .. } => match connection {},
    }
  }

  TokioRt::block_on(async {
    let certs = make_certs();
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

    let (s1_addr, _, s1_stop, s1_task) = spawn_echo_owner::<TokioRt, crate::tokio::TokioUdp>(
      SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
      s_cfg.clone(),
    );
    let (s2_addr, _, s2_stop, s2_task) = spawn_echo_owner::<TokioRt, crate::tokio::TokioUdp>(
      SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
      s_cfg,
    );

    let resolver = Arc::new(SeqResolver {
      seq: Mutex::new(VecDeque::from([s1_addr])),
      fallback: s2_addr,
    });
    let dial = DialOptions::new()
      .with_tls(TlsClient::from_config(certs.client.clone()))
      .with_resolver(resolver);
    let h3 = H3::<crate::tokio::TokioUdp>::new(dial, ClientOptions::default()).unwrap();
    let pool = ClientPool::<agnostic_lite::tokio::TokioRuntime, H3<crate::tokio::TokioUdp>>::new(
      h3,
      PoolLimits::default(),
      &Timeouts::client(),
    );
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Warm up on server 1.
    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let warm = conn1
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    let _ = warm.into_body().collect(64).await.unwrap();
    assert!(conn1.is_open());

    // Kill server 1 so its UDP port is closed and Linux returns ICMP Port Unreachable.
    s1_stop.store(true, Ordering::Release);
    s1_task.0.abort();
    let _ = s1_task.0.await;
    ::tokio::time::sleep(Duration::from_millis(30)).await;

    let t0 = Instant::now();
    let mut stalled = Vec::new();
    while conn1.is_open() && t0.elapsed() < Duration::from_secs(2) {
      let c = conn1.clone();
      stalled.push(::tokio::spawn(async move {
        let _ = c
          .send_request(Request::get("https://localhost/dead").unwrap())
          .await;
      }));
      ::tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let elapsed = t0.elapsed();
    assert!(
      !conn1.is_open(),
      "closed port must enter doubt within 2 s (elapsed={elapsed:?}, unreachable={})",
      conn1.stats().unreachable()
    );
    assert!(
      elapsed < Duration::from_secs(2),
      "closed port doubt took {elapsed:?} >= 2 s"
    );
    assert!(
      conn1.stats().unreachable() >= 1,
      "Linux must report ECONNREFUSED on closed port"
    );

    // New requests through the pool now go to server 2 and succeed.
    let (conn2, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused, "pool must dial server 2 once server 1 is in doubt");
    let resp = conn2
      .send_request(Request::get("https://localhost/elsewhere").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"");

    for h in stalled {
      h.abort();
    }
    conn2.shutdown();
    drop(conn1);
    drop(conn2);
    drop(pool);
    s2_stop.store(true, Ordering::Release);
    drop(s2_task);
  });
}
