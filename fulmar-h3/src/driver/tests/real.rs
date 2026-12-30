//! Real-socket loopback tests for the HTTP/3 driver run on both `tokio` and `smol` via macro.

use super::{
  ClosedLog, EchoHandler, SERVER_NAME, ServerTask, TestCerts, make_certs, make_client_config,
  make_server_config, run_echo,
};
use crate::{
  ClientConnection, ClientDriver, Connecting, Limits, ServerEndpoint, ServerOptions, Udp,
  driver::{
    owner::{Owner, PollMode},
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
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Error, ErrorKind, Request, Response, RetryClass, StatusCode, Timeouts, Version,
};
use std::{
  io,
  net::{Ipv4Addr, Ipv6Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::Wake,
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

struct CountWaker(AtomicUsize);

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
  /// Runs `f` with the runtime handle entered (if socket creation requires it) WITHOUT running
  /// the reactor.
  fn with_unpolled_context<R>(f: impl FnOnce() -> R) -> R;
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

  fn with_unpolled_context<R>(f: impl FnOnce() -> R) -> R {
    let rt = ::tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    let _guard = rt.enter();
    f()
  }
}

#[cfg(feature = "smol")]
enum SmolRt {}

#[cfg(feature = "smol")]
impl RealRuntime for SmolRt {
  type Udp = crate::smol::SmolUdp;
  type DialUdp = crate::smol::SmolUdp;
  type Join<T: Send + 'static> = ::smol::Task<T>;

  fn block_on<F: Future>(fut: F) -> F::Output {
    ::smol::block_on(fut)
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    ::smol::spawn(fut)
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

  fn with_unpolled_context<R>(f: impl FnOnce() -> R) -> R {
    f()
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

    for _ in 0..50 {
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
  assert!(
    late <= Duration::from_millis(20),
    "connect timer fired {late:?} late under 3,000-octet flood (limit 20 ms)"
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

    let stop_task = R::spawn({
      let h = handle.clone();
      async move { h.shutdown(Some(Duration::from_secs(5))).await }
    });
    R::sleep(Duration::from_millis(20)).await;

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

fn run_nothing_waits_for_a_turn<R: RealRuntime>() {
  R::with_unpolled_context(|| {
    let certs = make_certs();
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

    let recv_std = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let recv_addr = recv_std.local_addr().unwrap();
    let io =
      <<R::Udp as SealedUdp>::Socket as UdpIo>::from_std(recv_std, SERVER_SOCKET_BUFFER_BYTES)
        .unwrap();

    // Queue 1,000 datagrams in the kernel socket buffer before the owner is ever polled.
    let sender = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let pkt = [0x40u8; 20];
    for _ in 0..1_000 {
      let _ = sender.send_to(&pkt, recv_addr);
    }

    let now = LazyTimer::<<R::Udp as SealedUdp>::Runtime>::now();
    let engine = Engine::<Server>::new(s_cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
    let mut owner = Owner::<Server, R::Udp, fulmar_proto::mux::Threads>::new_test_server(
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
  });
}

async fn run_blocked_sender_resumes_when_writable<R: RealRuntime>() {
  let peer_std = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let peer_addr = peer_std.local_addr().unwrap();
  let peer_state = quinn_udp::UdpSocketState::new((&peer_std).into()).unwrap();
  let _ = peer_state.set_recv_buffer_size((&peer_std).into(), 2 * 1024 * 1024);
  peer_std.set_nonblocking(true).unwrap();
  let peer = Arc::new(peer_std);

  // Small send buffer so loopback skbs held in the peer's larger receive buffer fill `sk_wmem_alloc`.
  let sender_std = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let io = Arc::new(<<R::Udp as SealedUdp>::Socket as UdpIo>::from_std(sender_std, 4_096).unwrap());

  let payload = [0x5au8; 1_200];
  let tx = quinn_udp::Transmit {
    destination: peer_addr,
    ecn: None,
    contents: &payload,
    segment_size: None,
    src_ip: None,
  };

  // Run two full cycles to exercise both initial parking and re-arming after a previous wakeup.
  for cycle in 0..2u8 {
    let mut hit_would_block = false;
    for _ in 0..4_096 {
      match io.try_send(&tx) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          hit_would_block = true;
          break;
        }
        Err(err) => panic!("unexpected try_send error on cycle {cycle}: {err}"),
      }
    }

    #[cfg(target_os = "linux")]
    assert!(
      hit_would_block,
      "cycle {cycle}: expected small send buffer with unread peer to hit WouldBlock on Linux"
    );

    let drain_peer = Arc::clone(&peer);
    let drain_task = R::spawn(async move {
      R::sleep(Duration::from_millis(40)).await;
      let mut buf = [0u8; 2_048];
      let mut drained = 0usize;
      while let Ok((n, _)) = drain_peer.recv_from(&mut buf) {
        if n > 0 {
          drained += 1;
        }
      }
      drained
    });

    let saw_pending = Arc::new(AtomicBool::new(false));
    let saw_pending_bg = Arc::clone(&saw_pending);
    let io_wait = Arc::clone(&io);
    let waited = R::timeout(Duration::from_secs(3), async move {
      let mut first = true;
      poll_fn(|cx| {
        let poll = io_wait.poll_writable(cx);
        if first && poll.is_pending() {
          saw_pending_bg.store(true, Ordering::Relaxed);
        }
        first = false;
        poll
      })
      .await
    })
    .await
    .expect("poll_writable must wake once peer drains socket")
    .expect("poll_writable returned I/O error");
    let _ = waited;

    let drained = drain_task.await;
    if hit_would_block {
      assert!(
        drained > 0,
        "cycle {cycle}: late-reading peer must drain buffered datagrams"
      );
      #[cfg(target_os = "linux")]
      assert!(
        saw_pending.load(Ordering::Relaxed),
        "cycle {cycle}: poll_writable must park until the late-reading peer frees buffer space"
      );
    }

    // Resume sending with a sentinel datagram and verify the peer receives it.
    let sentinel = [0xa0u8.wrapping_add(cycle); 32];
    let sentinel_tx = quinn_udp::Transmit {
      destination: peer_addr,
      ecn: None,
      contents: &sentinel,
      segment_size: None,
      src_ip: None,
    };
    let mut sent = false;
    for _ in 0..10 {
      match io.try_send(&sentinel_tx) {
        Ok(()) => {
          sent = true;
          break;
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          let io_again = Arc::clone(&io);
          let _ = R::timeout(Duration::from_secs(1), async move {
            poll_fn(|cx| io_again.poll_writable(cx)).await
          })
          .await;
        }
        Err(err) => panic!("cycle {cycle}: resumed send failed: {err}"),
      }
    }
    assert!(sent, "cycle {cycle}: resumed send must succeed");

    let mut got_sentinel = false;
    let mut buf = [0u8; 2_048];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
      match peer.recv_from(&mut buf) {
        Ok((n, _)) if &buf[..n] == sentinel.as_slice() => {
          got_sentinel = true;
          break;
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          R::sleep(Duration::from_millis(5)).await;
        }
        Err(err) => panic!("cycle {cycle}: peer recv failed: {err}"),
      }
    }
    assert!(
      got_sentinel,
      "cycle {cycle}: peer did not receive resumed datagram"
    );
  }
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
      fn nothing_waits_for_a_turn() {
        run_nothing_waits_for_a_turn::<$rt>();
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
