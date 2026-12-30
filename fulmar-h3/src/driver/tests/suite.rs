//! Unit and simulation tests for the HTTP/3 UDP driver and socket owner loop.

use super::{
  EchoHandler, EnvUdp, NoOffloadUdp, SERVER_NAME, ServerTask, TestCerts, make_certs,
  make_client_config, make_server_config,
  sim::{CountingWaker, SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
  spawn_loopback_server,
};
use crate::{
  ClientConnection, ClientDriver, ClientOptions, Connecting, Limits, Udp,
  driver::{
    owner::Owner,
    socket::bind_client_socket,
    udp::{TokioUdp, sealed::UdpIo},
  },
  engine::{
    BodyRead, ClientConfig, Code, Engine, Event, RequestSettings, Server, ShardId, StreamKey,
  },
};
use core::{
  fmt,
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Method, Request, ResponseHead, Timeouts, Version,
};
use quic_sim::Plan;
use std::{
  collections::VecDeque,
  fs, io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  path::Path,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  time::Instant,
};

fn make_post(path: &str) -> fulmar_proto::RequestHead {
  Request::new(Method::POST, &format!("https://localhost{path}"))
    .unwrap()
    .into_parts()
    .0
}

fn make_get(path: &str) -> fulmar_proto::RequestHead {
  Request::new(Method::GET, &format!("https://localhost{path}"))
    .unwrap()
    .into_parts()
    .0
}

fn sim_addr(last_octet: u8, port: u16) -> SocketAddr {
  SocketAddr::from(([192, 0, 2, last_octet], port))
}

fn msg_size_error() -> io::Error {
  #[cfg(target_os = "linux")]
  let code = 90; // EMSGSIZE
  #[cfg(target_os = "macos")]
  let code = 40; // EMSGSIZE
  #[cfg(target_os = "windows")]
  let code = 10040; // WSAEMSGSIZE
  #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
  let code = 90;
  let err = io::Error::from_raw_os_error(code);
  assert!(
    quinn_udp::is_msg_size_err(&err),
    "raw errno {code} must satisfy quinn_udp::is_msg_size_err"
  );
  err
}

/// Streams a `total_bytes` POST echo over an already-connected `ClientConnection`, verifying that
/// every echoed byte matches the deterministic pattern.
async fn run_echo(conn: &ClientConnection, total_bytes: usize) {
  let chunk_size = 32 * 1024;
  struct EchoClientState {
    key: Option<StreamKey>,
    sent: usize,
    received: usize,
    total: usize,
    chunk_size: usize,
    writable: bool,
    mismatch: bool,
    failed: Option<Error>,
    done: bool,
    done_waker: Option<Waker>,
  }

  impl EchoClientState {
    fn byte_at(offset: usize) -> u8 {
      ((offset.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8
    }

    fn feed(&mut self, engine: &mut Engine<crate::engine::Client>, now: Instant) {
      let Some(key) = self.key else {
        return;
      };
      while self.writable && self.sent < self.total {
        let n = (self.total - self.sent).min(self.chunk_size);
        let mut buf = Vec::with_capacity(n);
        for i in 0..n {
          buf.push(Self::byte_at(self.sent + i));
        }
        match engine.send(now, key, Bytes::from(buf)) {
          Ok(true) => {
            self.sent += n;
          }
          Ok(false) => {
            self.sent += n;
            self.writable = false;
          }
          Err(_) => break,
        }
      }
      if self.sent == self.total {
        let _ = engine.finish(now, key, None);
      }
    }

    fn drain(&mut self, engine: &mut Engine<crate::engine::Client>, now: Instant) {
      let Some(key) = self.key else {
        return;
      };
      let mut chunks = VecDeque::new();
      loop {
        chunks.clear();
        match engine.read_body(now, key, 64 * 1024, &mut chunks) {
          Ok(read) => {
            for c in chunks.drain(..) {
              for &b in c.as_ref() {
                if b != Self::byte_at(self.received) {
                  self.mismatch = true;
                }
                self.received += 1;
              }
            }
            match read {
              BodyRead::Wait => break,
              BodyRead::More => {}
              BodyRead::End => {
                engine.release(now, key);
                self.done = true;
                if let Some(w) = self.done_waker.take() {
                  w.wake();
                }
                break;
              }
            }
          }
          Err(err) => {
            self.failed = Some(err);
            engine.release(now, key);
            self.done = true;
            if let Some(w) = self.done_waker.take() {
              w.wake();
            }
            break;
          }
        }
      }
    }
  }

  let state = Arc::new(Mutex::new(EchoClientState {
    key: None,
    sent: 0,
    received: 0,
    total: total_bytes,
    chunk_size,
    writable: true,
    mismatch: false,
    failed: None,
    done: false,
    done_waker: None,
  }));

  let obs_state = state.clone();
  assert!(conn.set_observer(move |engine, event, now| {
    let mut st = obs_state.lock().unwrap();
    let Some(key) = st.key else {
      return;
    };
    match event {
      Event::Head(k) if *k == key => {
        while let Some(resp) = engine.take_response(key) {
          if !resp.is_interim() {
            assert_eq!(resp.head().status(), fulmar_proto::StatusCode::OK);
          }
        }
        st.drain(engine, now);
      }
      Event::Readable(k) if *k == key => {
        st.drain(engine, now);
      }
      Event::Writable(k) if *k == key => {
        st.writable = true;
        st.feed(engine, now);
      }
      Event::Failed(k) if *k == key => {
        st.failed = engine.failure(key).map(|f| f.error().clone());
        engine.release(now, key);
        st.done = true;
        if let Some(w) = st.done_waker.take() {
          w.wake();
        }
      }
      _ => {}
    }
  }));

  let req_state = state.clone();
  assert!(conn.with_engine(move |engine, cid, now| {
    let mut st = req_state.lock().unwrap();
    let key = engine
      .request(
        now,
        cid,
        make_post("/echo"),
        BodyLength::Exact(total_bytes as u64),
        total_bytes == 0,
        RequestSettings::default(),
      )
      .unwrap();
    st.key = Some(key);
    st.feed(engine, now);
  }));

  core::future::poll_fn(|cx| {
    let mut st = state.lock().unwrap();
    if st.done {
      Poll::Ready(())
    } else {
      st.done_waker = Some(cx.waker().clone());
      Poll::Pending
    }
  })
  .await;

  let st = state.lock().unwrap();
  assert!(st.failed.is_none(), "echo failed: {:?}", st.failed);
  assert!(!st.mismatch, "echo payload corrupted");
  assert_eq!(st.received, total_bytes, "echo byte count mismatch");
}

/// Helper spawning a `SimUdp` echo server and pump on tokio's paused clock.
fn setup_sim_server(
  world: Arc<Mutex<SimWorld>>,
  server_addr: SocketAddr,
  s_cfg: Arc<crate::engine::ServerConfig>,
) -> (
  super::ClosedLog,
  Arc<AtomicUsize>,
  Arc<AtomicBool>,
  ::tokio::task::JoinHandle<()>,
) {
  let io = SimSocket::bind(world, server_addr);
  let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let engine = Engine::<Server>::new(s_cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
  let (mut handler, closed_events, connected_count) = EchoHandler::new();
  let owner = Owner::<Server, SimUdp, fulmar_proto::mux::Threads>::new_test_server(
    engine,
    io,
    move |eng, ev, t| handler.on_event(eng, ev, t),
  );
  let stop = Arc::new(AtomicBool::new(false));
  let task = ::tokio::spawn(ServerTask::new(owner, stop.clone()));
  (closed_events, connected_count, stop, task)
}

// ============================================================================
// 1. dial_idle_close
// ============================================================================

#[::tokio::test]
async fn dial_idle_close() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let mut addrs: Vec<SocketAddr> = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
  if std::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).is_ok() {
    addrs.push(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
  }

  for bind_addr in addrs {
    let (server_addr, closed_events, stop, server_task) =
      spawn_loopback_server::<EnvUdp>(bind_addr, s_cfg.clone());

    let (conn, driver) = Connecting::<EnvUdp>::new(server_addr, SERVER_NAME, c_cfg.clone())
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

    let driver_task = ::tokio::spawn(driver);
    ::tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(conn.stats().connections() >= 1);

    conn.shutdown();
    let res = driver_task.await.unwrap();
    assert!(res.is_ok(), "clean shutdown should end driver Ok: {res:?}");

    // Wait briefly for server to observe CONNECTION_CLOSE(0x0100).
    for _ in 0..50 {
      if !closed_events.lock().unwrap().is_empty() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(20)).await;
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
    server_task.abort();
  }
}

// ============================================================================
// 2. an_idle_connection_sleeps
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_idle_connection_sleeps() {
  let certs = make_certs();
  let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(120)));
  let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(120)));
  let c_cfg = make_client_config(&certs, Limits::client(), c_timeouts, None);
  let s_cfg = make_server_config(&certs, Limits::server(), s_timeouts);

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(2002, start);
  let server_addr = sim_addr(2, 443);
  let client_addr = sim_addr(10, 12002);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _conn_cnt, stop_srv, srv_task) =
    setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .unwrap();

  let counting = CountingWaker::new();
  let mut settle_end =
    LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() + Duration::from_secs(2);

  // Let handshake post-connect frames and PMTUD settle for 2 s of paused clock.
  {
    let sleep = ::tokio::time::sleep_until(settle_end.into());
    ::tokio::pin!(sleep);
    let mut last_wake = 0usize;
    let mut first = true;
    core::future::poll_fn(|cx| {
      counting.set_inner(cx.waker());
      let wrapped = Waker::from(counting.clone());
      let mut dcx = Context::from_waker(&wrapped);
      if first || counting.count() != last_wake {
        first = false;
        last_wake = counting.count();
        assert!(Pin::new(&mut driver).poll(&mut dcx).is_pending());
      }
      if sleep.as_mut().poll(cx).is_ready() {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }

  // Now observe one full minute of idle time on the paused clock.
  settle_end = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() + Duration::from_secs(60);
  let idle_sleep = ::tokio::time::sleep_until(settle_end.into());
  ::tokio::pin!(idle_sleep);

  let mut polls_in_minute = 0usize;
  let mut last_seen_wake = counting.count();
  let mut last_sock_wakes = world.lock().unwrap().endpoints[&client_addr].socket_wakes;

  core::future::poll_fn(|cx| {
    counting.set_inner(cx.waker());
    let wrapped = Waker::from(counting.clone());
    let mut dcx = Context::from_waker(&wrapped);

    let wakes_now = counting.count();
    if wakes_now != last_seen_wake {
      let sock_now = world.lock().unwrap().endpoints[&client_addr].socket_wakes;
      let _had_sock = sock_now != last_sock_wakes;
      last_sock_wakes = sock_now;
      last_seen_wake = wakes_now;

      let before_poll_wakes = counting.count();
      polls_in_minute += 1;
      let res = Pin::new(&mut driver).poll(&mut dcx);
      assert!(
        res.is_pending(),
        "idle driver should stay alive during 60s window"
      );
      // Must NEVER self-wake on an idle connection (would cause two polls in a row without socket/timer).
      assert_eq!(
        counting.count(),
        before_poll_wakes,
        "idle owner self-woke during poll #{polls_in_minute}"
      );
    }

    if idle_sleep.as_mut().poll(cx).is_ready() {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  })
  .await;

  eprintln!("an_idle_connection_sleeps: polls in 60s = {polls_in_minute}");
  assert!(
    polls_in_minute <= 4,
    "idle owner polled too often in 60s: {polls_in_minute}"
  );

  conn.shutdown();
  let res = driver.await;
  assert!(res.is_ok(), "clean shutdown after idle: {res:?}");
  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 3. no_wakeup_is_lost
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn no_wakeup_is_lost() {
  let seeds: u64 = std::env::var("H3_SEAM_SEEDS")
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(1_000);

  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  // Persistent worker thread pushing commands from another thread at arbitrary moments.
  type PushJob = (
    ClientConnection,
    usize,
    Arc<AtomicUsize>,
    std::sync::mpsc::Sender<()>,
  );
  let (job_tx, job_rx) = std::sync::mpsc::channel::<PushJob>();
  let worker = std::thread::spawn(move || {
    while let Ok((conn, count, ran, done_tx)) = job_rx.recv() {
      for _ in 0..count {
        let r = ran.clone();
        let _ = conn.with_engine(move |_eng, _cid, _now| {
          r.fetch_add(1, Ordering::AcqRel);
        });
        std::thread::yield_now();
      }
      let _ = done_tx.send(());
    }
  });

  for seed in 0..seeds {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(3000 + seed, start);
    let server_addr = sim_addr(3, 443);
    let client_addr = sim_addr(11, 20000 + (seed % 30000) as u16);

    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (_closed, _cnt, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, s_cfg.clone());

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    {
      let mut w = world.lock().unwrap();
      let c_slot = w.endpoints.get_mut(&client_addr).unwrap();
      c_slot.random_short_batch = true;
      c_slot.random_would_block_pct = 35;
      let s_slot = w.endpoints.get_mut(&server_addr).unwrap();
      s_slot.random_short_batch = true;
      s_slot.random_would_block_pct = 20;
    }

    let (conn, driver) = ::tokio::time::timeout(
      Duration::from_secs(30),
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock),
    )
    .await
    .unwrap_or_else(|_| panic!("seed {seed}: handshake hung"))
    .unwrap_or_else(|e| panic!("seed {seed}: handshake failed: {e:?}"));

    let driver_task = ::tokio::spawn(driver);

    let cmd_count = 3usize;
    let ran = Arc::new(AtomicUsize::new(0));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    job_tx
      .send((conn.clone(), cmd_count, ran.clone(), done_tx))
      .unwrap();

    // Run a small echo concurrently while the other thread pushes commands.
    let payload_len = 512 + ((seed as usize * 97) % 4096);
    ::tokio::time::timeout(Duration::from_secs(30), run_echo(&conn, payload_len))
      .await
      .unwrap_or_else(|_| panic!("seed {seed}: echo hung"));

    done_rx.recv().unwrap();

    // Ensure every cross-thread command arrived and ran before shutdown.
    let deadline = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() + Duration::from_secs(5);
    while ran.load(Ordering::Acquire) < cmd_count {
      assert!(
        LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() < deadline,
        "seed {seed}: cross-thread command wakeup lost ({}/{cmd_count})",
        ran.load(Ordering::Acquire)
      );
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    conn.shutdown();
    let res = ::tokio::time::timeout(Duration::from_secs(30), driver_task)
      .await
      .unwrap_or_else(|_| panic!("seed {seed}: driver shutdown hung"))
      .unwrap();
    assert!(res.is_ok(), "seed {seed}: driver error: {res:?}");

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }

  drop(job_tx);
  worker.join().unwrap();
}

// ============================================================================
// 4. a_round_that_only_paced_sets_the_timer
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_round_that_only_paced_sets_the_timer() {
  let certs = make_certs();
  let c_limits = Limits::client()
    .with_stream_window(16 * 1024 * 1024)
    .with_connection_window(32 * 1024 * 1024)
    .with_send_window(16 * 1024 * 1024);
  let s_limits = Limits::server()
    .with_stream_window(16 * 1024 * 1024)
    .with_connection_window(32 * 1024 * 1024)
    .with_send_window(16 * 1024 * 1024)
    .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(16 * 1024 * 1024)));
  let timeouts = Timeouts::client()
    .with_idle(Some(Duration::from_secs(120)))
    .with_response_head(Some(Duration::from_secs(120)))
    .with_body(Some(Duration::from_secs(120)))
    .with_write(Some(Duration::from_secs(120)));
  let s_timeouts = Timeouts::server()
    .with_idle(Some(Duration::from_secs(120)))
    .with_body(Some(Duration::from_secs(120)))
    .with_write(Some(Duration::from_secs(120)));

  let c_cfg = make_client_config(&certs, c_limits, timeouts, None);
  let s_cfg = make_server_config(&certs, s_limits, s_timeouts);

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(4004, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(Duration::from_millis(100)..Duration::from_millis(101)));

  let server_addr = sim_addr(4, 443);
  let client_addr = sim_addr(12, 14004);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  world
    .lock()
    .unwrap()
    .endpoints
    .get_mut(&client_addr)
    .unwrap()
    .record_send_times = true;

  let (conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();
  let driver_task = ::tokio::spawn(driver);

  let echo_start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let payload = 10 * 1024 * 1024;
  ::tokio::time::timeout(Duration::from_secs(300), run_echo(&conn, payload))
    .await
    .expect("10 MB paced echo must complete without stalling on missed pacing timer");
  let echo_elapsed =
    LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now().duration_since(echo_start);

  // Verify packets were paced (multiple distinct send timestamps) and no gap stalled for an
  // idle/PTO recovery timeout (every send gap during the transfer stays <= 2 s).
  let times = world.lock().unwrap().endpoints[&client_addr]
    .pacing_send_times
    .clone();
  assert!(
    times.len() > 100,
    "expected many transmitted packets, got {}",
    times.len()
  );
  let max_gap = times
    .windows(2)
    .map(|w| w[1].saturating_duration_since(w[0]))
    .max()
    .unwrap_or_default();
  eprintln!(
    "a_round_that_only_paced_sets_the_timer: 10MB virtual={echo_elapsed:?}, pkts={}, max_gap={max_gap:?}",
    times.len()
  );
  assert!(
    max_gap < Duration::from_secs(2),
    "packet stalled for {max_gap:?} (missed pacing timer)"
  );

  conn.shutdown();
  assert!(driver_task.await.unwrap().is_ok());
  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 5. an_event_in_the_last_fetch_is_seen
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_event_in_the_last_fetch_is_seen() {
  let certs = make_certs();
  let c_cfg = ClientConfig::new(
    ClientOptions::new(certs.client.clone())
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client())
      .with_keep_alive(None)
      .isolate_panics(true),
  )
  .unwrap();
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(5005, start);
  let server_addr = sim_addr(5, 443);
  let client_addr = sim_addr(13, 15005);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (_conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .unwrap();

  // Drive driver until idle so no datagram, timer, or event is pending.
  let settle = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() + Duration::from_secs(1);
  {
    let sleep = ::tokio::time::sleep_until(settle.into());
    ::tokio::pin!(sleep);
    core::future::poll_fn(|cx| {
      assert!(Pin::new(&mut driver).poll(cx).is_pending());
      if sleep.as_mut().poll(cx).is_ready() {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }

  // Arm a panic in `poll_transmit` with nothing else waiting, then poll ONCE.
  driver.test_prepare_last_fetch_panic();
  let mut cx = Context::from_waker(Waker::noop());
  let outcome = Pin::new(&mut driver).poll(&mut cx);
  match outcome {
    Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::Internal),
    other => panic!("expected Poll::Ready(Err(Internal)) in the very same poll, got {other:?}"),
  }

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 6. a_busy_owner_lets_others_run
// ============================================================================

#[::tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_busy_owner_lets_others_run() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(6006, start);
  let server_addr = sim_addr(6, 443);
  let client_addr = sim_addr(14, 16006);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();

  let driver_task = ::tokio::spawn(driver);

  // Flood the client socket with 2,000 stray datagrams (more than 4 rounds * 8 = 32 per poll),
  // forcing the owner to hit its 4-round yield ceiling repeatedly.
  {
    let mut w = world.lock().unwrap();
    let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let bogus = [0xffu8; 32];
    for _ in 0..2_000 {
      w.net.send(server_addr, client_addr, 0, None, &bogus);
    }
    let wakers = w.advance_to(now);
    drop(w);
    for wk in wakers {
      wk.wake();
    }
  }

  let sibling_ticks = Arc::new(AtomicUsize::new(0));
  let ticks = sibling_ticks.clone();
  let sibling = ::tokio::spawn(async move {
    for _ in 0..10 {
      ticks.fetch_add(1, Ordering::AcqRel);
      ::tokio::task::yield_now().await;
    }
  });

  sibling.await.unwrap();
  assert_eq!(
    sibling_ticks.load(Ordering::Acquire),
    10,
    "sibling task on same thread must make progress while owner drains datagrams"
  );

  // Connection stays usable after the flood too.
  run_echo(&conn, 1024).await;
  conn.shutdown();
  assert!(driver_task.await.unwrap().is_ok());
  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 7. nobody_listens
// ============================================================================

#[::tokio::test]
async fn nobody_listens() {
  let certs = make_certs();
  let timeouts = Timeouts::client().with_connect(Some(Duration::from_secs(5)));
  let c_cfg = make_client_config(&certs, Limits::client(), timeouts, None);

  let dead_addr = {
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    sock.local_addr().unwrap()
  };

  let t0 = std::time::Instant::now();
  let err = Connecting::<TokioUdp>::new(dead_addr, SERVER_NAME, c_cfg)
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
    // tokio's poll_recv_ready does not wake on Ready::ERROR (EPOLLERR alone), so Linux delivers
    // ECONNREFUSED on the first QUIC PTO retransmit (~1 s), well before the 5 s connect timeout.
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

// ============================================================================
// 8. the_socket_of_each_system
// ============================================================================

#[test]
fn the_socket_of_each_system() {
  let v4_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
  let s4 = bind_client_socket(v4_peer, None).unwrap();
  let l4 = s4.local_addr().unwrap();
  assert!(l4.is_ipv4());
  assert!(!l4.ip().is_unspecified());

  #[cfg(any(target_os = "linux", target_os = "android"))]
  assert_eq!(s4.peer_addr().unwrap(), v4_peer);
  #[cfg(not(any(target_os = "linux", target_os = "android")))]
  assert!(
    s4.peer_addr().is_err(),
    "non-Linux client socket must not be connected"
  );

  // Explicit `with_local_address` binds to the specified IP.
  let s4_explicit = bind_client_socket(v4_peer, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
  assert_eq!(
    s4_explicit.local_addr().unwrap().ip(),
    IpAddr::V4(Ipv4Addr::LOCALHOST)
  );

  // Explicit wildcard `0.0.0.0` still resolves to a concrete routed local IP.
  let s4_wild = bind_client_socket(v4_peer, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))).unwrap();
  let l4_wild = s4_wild.local_addr().unwrap();
  assert!(l4_wild.is_ipv4());
  assert!(
    !l4_wild.ip().is_unspecified(),
    "wildcard local_address must resolve to a concrete IP, got {l4_wild}"
  );

  // Mismatched address family is rejected (including wildcard of the wrong family).
  let mismatch = bind_client_socket(v4_peer, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
  assert!(mismatch.is_err());
  let mismatch_wild = bind_client_socket(v4_peer, Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
  assert!(mismatch_wild.is_err());

  if std::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).is_ok() {
    let v6_peer = SocketAddr::from((Ipv6Addr::LOCALHOST, 4433));
    let s6 = bind_client_socket(v6_peer, None).unwrap();
    let l6 = s6.local_addr().unwrap();
    assert!(l6.is_ipv6());
    assert!(!l6.ip().is_unspecified());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert_eq!(s6.peer_addr().unwrap(), v6_peer);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    assert!(s6.peer_addr().is_err());

    let s6_wild = bind_client_socket(v6_peer, Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))).unwrap();
    let l6_wild = s6_wild.local_addr().unwrap();
    assert!(l6_wild.is_ipv6());
    assert!(
      !l6_wild.ip().is_unspecified(),
      "wildcard IPv6 local_address must resolve to a concrete IP, got {l6_wild}"
    );
  }

  // Empirical probe on Windows: does quinn-udp `try_send` with a destination address succeed on
  // a connected socket?
  #[cfg(target_os = "windows")]
  {
    let receiver = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let dst = receiver.local_addr().unwrap();
    let sender = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    sender.connect(dst).unwrap();
    let state = quinn_udp::UdpSocketState::new((&sender).into()).unwrap();
    let tx = quinn_udp::Transmit {
      destination: dst,
      ecn: None,
      contents: b"win-connected-probe",
      segment_size: None,
      src_ip: None,
    };
    let res = state.try_send((&sender).into(), &tx);
    eprintln!("windows connected quinn-udp try_send(with destination): {res:?}");
  }
}

// ============================================================================
// 9. a_dropped_attempt & 10. a_dropped_driver
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_dropped_attempt() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  for drop_after_pendings in 0..6usize {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(9000 + drop_after_pendings as u64, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(11)));
    let server_addr = sim_addr(9, 443);
    let client_addr = sim_addr(15, 19000 + drop_after_pendings as u16);

    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (closed_events, connected_count, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, s_cfg.clone());

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    let mut attempt =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock);

    let mut pendings = 0usize;
    let mut completed = false;
    while pendings < drop_after_pendings {
      let mut polled_ready = false;
      core::future::poll_fn(|cx| match Pin::new(&mut attempt).poll(cx) {
        Poll::Ready(_) => {
          polled_ready = true;
          Poll::Ready(())
        }
        Poll::Pending => {
          pendings += 1;
          Poll::Ready(())
        }
      })
      .await;
      if polled_ready {
        completed = true;
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(15)).await;
    }

    drop(attempt);

    // Give the server a short RTT to receive the synchronous CONNECTION_CLOSE from Drop.
    ::tokio::time::sleep(Duration::from_millis(500)).await;
    if !completed && connected_count.load(Ordering::Acquire) > 0 {
      assert!(
        !closed_events.lock().unwrap().is_empty(),
        "drop_after_pendings={drop_after_pendings}: server connection must end promptly on attempt drop"
      );
    }

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

#[::tokio::test(start_paused = true)]
async fn a_dropped_driver() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  for drop_after_pendings in 0..5usize {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(9500 + drop_after_pendings as u64, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(11)));
    let server_addr = sim_addr(9, 444);
    let client_addr = sim_addr(16, 19500 + drop_after_pendings as u16);

    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (closed_events, _connected_count, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, s_cfg.clone());

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    let (conn, mut driver) =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
        .await
        .unwrap();

    // Queue a request so the driver has live activity across Pending polls.
    let _ = conn.with_engine(|engine, cid, now| {
      let _ = engine.request(
        now,
        cid,
        make_get("/drop-driver"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      );
    });

    for _ in 0..drop_after_pendings {
      core::future::poll_fn(|cx| {
        let _ = Pin::new(&mut driver).poll(cx);
        Poll::Ready(())
      })
      .await;
      ::tokio::time::sleep(Duration::from_millis(15)).await;
    }

    drop(driver);

    // `shutdown()` on a remaining handle after the driver dropped does nothing.
    conn.shutdown();
    drop(conn);

    // Server receives the synchronous CONNECTION_CLOSE(0x0100) within ~1 RTT (not 30 s idle!).
    ::tokio::time::sleep(Duration::from_millis(500)).await;
    let closed = closed_events.lock().unwrap();
    assert!(
      !closed.is_empty(),
      "drop_after_pendings={drop_after_pendings}: server connection must close at once when driver drops"
    );
    drop(closed);

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

// ============================================================================
// 11. a_full_socket
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_full_socket() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(11011, start);
  let server_addr = sim_addr(11, 443);
  let client_addr = sim_addr(17, 21011);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  world
    .lock()
    .unwrap()
    .endpoints
    .get_mut(&client_addr)
    .unwrap()
    .record_sent = true;

  let (conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();
  let driver_task = ::tokio::spawn(driver);

  // Block client socket for 40 ms, then unblock, while running a 64 KiB echo.
  {
    let mut w = world.lock().unwrap();
    w.set_writable(client_addr, false);
  }
  let world_unblock = world.clone();
  let unblocker = ::tokio::spawn(async move {
    for _ in 0..8 {
      ::tokio::time::sleep(Duration::from_millis(25)).await;
      let wk = world_unblock
        .lock()
        .unwrap()
        .set_writable(client_addr, true);
      if let Some(w) = wk {
        w.wake();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
      let _ = world_unblock
        .lock()
        .unwrap()
        .set_writable(client_addr, false);
    }
    let wk = world_unblock
      .lock()
      .unwrap()
      .set_writable(client_addr, true);
    if let Some(w) = wk {
      w.wake();
    }
  });

  run_echo(&conn, 64 * 1024).await;
  unblocker.await.unwrap();

  // Verify no staged packet was transmitted twice in succession (exact payload duplicate check).
  let sent_log = world.lock().unwrap().endpoints[&client_addr]
    .sent_log
    .clone();
  assert!(!sent_log.is_empty());
  for pair in sent_log.windows(2) {
    assert_ne!(
      pair[0].2, pair[1].2,
      "identical encrypted QUIC packet sent twice back-to-back (staged packet duplicated)"
    );
  }

  conn.shutdown();
  assert!(driver_task.await.unwrap().is_ok());
  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 12. the_errors_of_a_socket
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_errors_of_a_socket() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  // 12a. Send & recv unreachable errors during handshake -> ErrorKind::Connect immediately.
  let send_unreachables = [
    io::ErrorKind::ConnectionRefused,
    io::ErrorKind::NetworkUnreachable,
    io::ErrorKind::HostUnreachable,
    io::ErrorKind::AddrNotAvailable,
    io::ErrorKind::PermissionDenied,
  ];
  for (idx, kind) in send_unreachables.into_iter().enumerate() {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(12000 + idx as u64, start);
    let server_addr = sim_addr(12, 443);
    let client_addr = sim_addr(18, 22000 + idx as u16);
    let c_sock = SimSocket::bind(world.clone(), client_addr);
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&client_addr)
      .unwrap()
      .scripted_send_faults
      .push_back(SendFault::Error(io::Error::from(kind)));

    let err = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
      .await
      .expect_err("unreachable send error during handshake must fail");
    assert_eq!(err.kind(), ErrorKind::Connect, "send kind={kind:?}");
  }

  // 12b. Recv ConnectionRefused during handshake -> ErrorKind::Connect.
  {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(12100, start);
    let server_addr = sim_addr(12, 444);
    let client_addr = sim_addr(18, 22100);
    let c_sock = SimSocket::bind(world.clone(), client_addr);
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&client_addr)
      .unwrap()
      .scripted_recv_errs
      .push_back(io::Error::from(io::ErrorKind::ConnectionRefused));

    let err = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
      .await
      .expect_err("recv ConnectionRefused during handshake must fail");
    assert_eq!(err.kind(), ErrorKind::Connect);
  }

  // 12c. EMSGSIZE (send + recv), GSO disable fallback, transient send error, transient recv errors (< 16),
  // and 16 consecutive recv errors -> abort with H3_INTERNAL_ERROR & driver ends with ErrorKind::Io.
  {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(12200, start);
    let server_addr = sim_addr(12, 445);
    let client_addr = sim_addr(18, 22200);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (closed_events, _cnt, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, s_cfg.clone());

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&client_addr)
      .unwrap()
      .record_sent = true;

    let (conn, driver) =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
        .await
        .unwrap();
    let driver_task = ::tokio::spawn(driver);

    // Inject EMSGSIZE on send and recv, one transient send error, and 5 transient recv errors (< 16).
    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&client_addr).unwrap();
      slot
        .scripted_send_faults
        .push_back(SendFault::Error(msg_size_error()));
      slot
        .scripted_send_faults
        .push_back(SendFault::Error(io::Error::other("transient send")));
      slot.scripted_recv_errs.push_back(msg_size_error());
      for _ in 0..5 {
        slot
          .scripted_recv_errs
          .push_back(io::Error::other("transient recv"));
      }
      if let Some(wk) = slot.recv_waker.take() {
        drop(w);
        wk.wake();
      }
    }

    // Echo succeeds despite all transient errors; GSO fallback splits multi-segment batch cleanly.
    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&client_addr).unwrap();
      slot
        .scripted_send_faults
        .push_back(SendFault::GsoDisable(io::Error::other("gso eio")));
    }
    run_echo(&conn, 32 * 1024).await;

    // Verify after GSO disabled (max_send_segments == 1), single segments went out cleanly.
    assert_eq!(
      world.lock().unwrap().endpoints[&client_addr].max_send_segments,
      1
    );

    // Now inject 16 consecutive recv errors -> abort(H3_INTERNAL_ERROR) & driver ends with Io.
    {
      let mut w = world.lock().unwrap();
      let mut wake = None;
      for _ in 0..16 {
        if let Some(wk) = w.push_rx_error(client_addr, io::Error::other("fatal recv")) {
          wake = Some(wk);
        }
      }
      drop(w);
      if let Some(wk) = wake {
        wk.wake();
      }
    }

    let res = ::tokio::time::timeout(Duration::from_secs(10), driver_task)
      .await
      .expect("16 consecutive recv errors must end driver promptly")
      .unwrap();
    let err = res.expect_err("16 consecutive recv errors must return Err(Io)");
    assert_eq!(err.kind(), ErrorKind::Io);

    ::tokio::time::sleep(Duration::from_millis(200)).await;
    let closed = closed_events.lock().unwrap();
    assert!(
      closed
        .iter()
        .any(|e| e.code() == Some(Code::INTERNAL_ERROR.get())),
      "server must observe H3_INTERNAL_ERROR on 16-recv-error abort, got {closed:?}"
    );
    drop(closed);

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

// ============================================================================
// 13. the_socket_goes_first
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_socket_goes_first() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(13013, start);
  let server_addr = sim_addr(13, 443);
  let client_addr = sim_addr(19, 23013);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());

  // Custom server that sends 200 OK + 8 KiB body + FIN, then immediately closes connection.
  let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
  let srv_payload = payload.clone();
  let srv_io = SimSocket::bind(world.clone(), server_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let srv_owner = Owner::<Server, SimUdp, fulmar_proto::mux::Threads>::new_test_server(
    srv_engine,
    srv_io,
    move |eng, ev, now| {
      if let Event::Head(key) = ev
        && let Some(_req) = eng.take_request(*key)
      {
        let head = ResponseHead::new(fulmar_proto::StatusCode::OK);
        eng
          .respond(
            now,
            *key,
            &head,
            BodyLength::Exact(srv_payload.len() as u64),
            false,
          )
          .unwrap();
        let _ = eng
          .send(now, *key, Bytes::from(srv_payload.clone()))
          .unwrap();
        eng.finish(now, *key, None).unwrap();
        eng.release(now, *key);
        // Server closes gracefully after the answer is acknowledged.
        eng.shutdown(now, key.conn());
      }
    },
  );
  let stop_srv = Arc::new(AtomicBool::new(false));
  let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, stop_srv.clone()));

  let socket_dropped = Arc::new(AtomicBool::new(false));
  let c_sock = SimSocket::bind(world.clone(), client_addr).with_drop_flag(socket_dropped.clone());
  let (conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();

  let got_head = Arc::new(AtomicBool::new(false));
  let key_slot: Arc<Mutex<Option<StreamKey>>> = Arc::new(Mutex::new(None));
  let gh = got_head.clone();
  let ks = key_slot.clone();
  assert!(conn.set_observer(move |eng, ev, _now| {
    if let Event::Head(k) = ev {
      let _ = eng.take_response(*k);
      *ks.lock().unwrap() = Some(*k);
      gh.store(true, Ordering::Release);
    }
  }));

  let driver_task = ::tokio::spawn(driver);

  assert!(conn.with_engine(|eng, cid, now| {
    let _ = eng
      .request(
        now,
        cid,
        make_get("/hold-body"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
  }));

  // Wait for response head and for server close to drain QUIC.
  for _ in 0..200 {
    if got_head.load(Ordering::Acquire) && socket_dropped.load(Ordering::Acquire) {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(50)).await;
  }

  assert!(
    got_head.load(Ordering::Acquire),
    "response head must arrive"
  );
  assert!(
    socket_dropped.load(Ordering::Acquire),
    "UDP socket must be dropped as soon as QUIC reaches Stage::Closed"
  );
  assert!(
    !driver_task.is_finished(),
    "driver must remain alive while caller still holds unread response body"
  );

  // Now read the full buffered body and release the key -> driver finishes immediately!
  let read_out: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let ro = read_out.clone();
  let held_key = key_slot.lock().unwrap().unwrap();
  assert!(conn.with_engine(move |eng, _cid, now| {
    let mut chunks = VecDeque::new();
    let mut total = Vec::new();
    loop {
      chunks.clear();
      let r = eng
        .read_body(now, held_key, 16 * 1024, &mut chunks)
        .unwrap();
      for c in chunks.drain(..) {
        total.extend_from_slice(c.as_ref());
      }
      if r == BodyRead::End {
        break;
      }
    }
    *ro.lock().unwrap() = total;
    eng.release(now, held_key);
  }));

  let res = ::tokio::time::timeout(Duration::from_secs(5), driver_task)
    .await
    .expect("driver must end as soon as held exchange is released")
    .unwrap();
  assert!(
    res.is_err(),
    "connection closed with held exchange open -> Err"
  );
  assert_eq!(*read_out.lock().unwrap(), payload);

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 14. with_and_without_offload
// ============================================================================

async fn echo_50mb_over<U: Udp>(certs: &TestCerts) -> Duration {
  let c_limits = Limits::client()
    .with_stream_window(8 * 1024 * 1024)
    .with_connection_window(16 * 1024 * 1024)
    .with_send_window(8 * 1024 * 1024);
  let s_limits = Limits::server()
    .with_stream_window(8 * 1024 * 1024)
    .with_connection_window(16 * 1024 * 1024)
    .with_send_window(8 * 1024 * 1024)
    .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(64 * 1024 * 1024)));
  let c_cfg = make_client_config(certs, c_limits, Timeouts::client(), None);
  let s_cfg = make_server_config(certs, s_limits, Timeouts::server());

  let (server_addr, _closed, stop, srv_task) =
    spawn_loopback_server::<U>(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), s_cfg);

  let (conn, driver) = Connecting::<U>::new(server_addr, SERVER_NAME, c_cfg)
    .await
    .unwrap();
  let driver_task = ::tokio::spawn(driver);

  let t0 = std::time::Instant::now();
  run_echo(&conn, 50 * 1024 * 1024).await;
  let elapsed = t0.elapsed();

  conn.shutdown();
  assert!(driver_task.await.unwrap().is_ok());
  stop.store(true, Ordering::Release);
  srv_task.abort();
  elapsed
}

#[::tokio::test]
async fn with_and_without_offload() {
  let certs = make_certs();
  let offload_time = echo_50mb_over::<TokioUdp>(&certs).await;
  let plain_time = echo_50mb_over::<NoOffloadUdp>(&certs).await;
  eprintln!(
    "with_and_without_offload: 50MB echo offload={offload_time:?}, no_offload={plain_time:?}"
  );
}

// ============================================================================
// 15. there_is_one_clock
// ============================================================================

fn walk_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
  for entry in fs::read_dir(dir).unwrap() {
    let path = entry.unwrap().path();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if path.is_dir() {
      if name == "tests" {
        continue;
      }
      walk_rs_files(&path, out);
    } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
      && name != "testing.rs"
      && name != "tests.rs"
    {
      out.push(path);
    }
  }
}

#[::tokio::test(start_paused = true)]
async fn there_is_one_clock() {
  // Part A: under tokio's paused clock a 30 s idle timeout ends after 30 s of that clock.
  let certs = make_certs();
  let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(30)));
  let s_timeouts = Timeouts::server().with_idle(None);
  let c_cfg = make_client_config(&certs, Limits::client(), c_timeouts, None);
  let s_cfg = make_server_config(&certs, Limits::server(), s_timeouts);

  let wall_start = std::time::Instant::now();
  let paused_start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(15015, paused_start);
  let server_addr = sim_addr(15, 443);
  let client_addr = sim_addr(20, 25015);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (_conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();

  let res = driver.await;
  let virtual_elapsed =
    LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now().duration_since(paused_start);
  let wall_elapsed = wall_start.elapsed();
  assert!(res.is_ok(), "clean idle timeout ends driver Ok: {res:?}");
  assert!(
    virtual_elapsed >= Duration::from_secs(28) && virtual_elapsed < Duration::from_secs(33),
    "expected ~28s virtual time (30s idle minus 2s quiet margin), got {virtual_elapsed:?}"
  );
  assert!(
    wall_elapsed < Duration::from_secs(2),
    "paused-clock test must not sleep in real time (took {wall_elapsed:?})"
  );

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();

  // Part B: `Instant::now` stands nowhere in `fulmar-h3/src` outside tests.
  let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
  let mut files = Vec::new();
  walk_rs_files(&src_root, &mut files);
  assert!(!files.is_empty());
  for path in files {
    let text = fs::read_to_string(&path).unwrap();
    let mut in_cfg_test = false;
    let mut brace_depth = 0usize;
    for (idx, line) in text.lines().enumerate() {
      let code = line.split("//").next().unwrap_or("");
      if code.contains("#[cfg(test)]") {
        in_cfg_test = true;
        brace_depth = 0;
        continue;
      }
      if in_cfg_test {
        brace_depth += code.chars().filter(|&c| c == '{').count();
        brace_depth = brace_depth.saturating_sub(code.chars().filter(|&c| c == '}').count());
        if brace_depth == 0 && (code.contains('}') || code.contains(';')) {
          in_cfg_test = false;
        }
        continue;
      }
      assert!(
        !code.contains("Instant::now"),
        "{}:{} must not call Instant::now outside tests: {line}",
        path.display(),
        idx + 1
      );
    }
  }
}

// ============================================================================
// 16. send_and_sync
// ============================================================================

#[test]
fn send_and_sync() {
  fn assert_send<T: Send>() {}
  fn assert_sync<T: Sync>() {}
  fn assert_clone<T: Clone>() {}
  fn assert_debug<T: fmt::Debug>() {}
  fn assert_udp<T: Udp>() {}
  fn assert_connecting<
    T: Future<Output = Result<(ClientConnection, ClientDriver<TokioUdp>), Error>> + Send,
  >() {
  }
  fn assert_driver<T: Future<Output = Result<(), Error>> + Send>() {}

  assert_udp::<TokioUdp>();
  assert_connecting::<Connecting<TokioUdp>>();
  assert_connecting::<crate::tokio::Connecting>();
  assert_driver::<ClientDriver<TokioUdp>>();
  assert_driver::<crate::tokio::ClientDriver>();
  assert_send::<ClientConnection>();
  assert_sync::<ClientConnection>();
  assert_clone::<ClientConnection>();
  assert_debug::<ClientConnection>();
  assert_debug::<Connecting<TokioUdp>>();
  assert_debug::<ClientDriver<TokioUdp>>();
}

// ============================================================================
// 17. gso_fallback_stages_blocked_segments
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn gso_fallback_stages_blocked_segments() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(17017, start);
  let server_addr = sim_addr(17, 443);
  let client_addr = sim_addr(21, 27017);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, driver) = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
    .await
    .unwrap();
  let driver_task = ::tokio::spawn(driver);

  // Trigger a GSO disable on the first multi-segment transmit, let the first single segment go
  // out, then block with `WouldBlock` on the second segment until scheduled drain wakes the owner.
  {
    let mut w = world.lock().unwrap();
    let slot = w.endpoints.get_mut(&client_addr).unwrap();
    slot.gso_disable_on_multi = true;
    slot.block_after_gso_disable = Some(1);
    slot.record_sent = true;
  }

  ::tokio::time::timeout(Duration::from_secs(10), run_echo(&conn, 64 * 1024))
    .await
    .expect("echo must complete after GSO fallback stages blocked suffix");

  let (disabled, blocked_mid_split, sent_log) = {
    let w = world.lock().unwrap();
    let slot = &w.endpoints[&client_addr];
    (
      slot.max_send_segments == 1 && !slot.gso_disable_on_multi,
      slot.block_after_gso_disable.is_none() && slot.block_after_sends.is_none(),
      slot.sent_log.clone(),
    )
  };
  assert!(
    disabled && blocked_mid_split,
    "test must exercise GSO disable followed by mid-split WouldBlock"
  );
  for pair in sent_log.windows(2) {
    assert_ne!(
      pair[0].2, pair[1].2,
      "split GSO fallback must not duplicate an already-sent segment"
    );
  }

  conn.shutdown();
  assert!(driver_task.await.unwrap().is_ok());
  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 18. a_dropped_driver_flushes_staged_close
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_dropped_driver_flushes_staged_close() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(18018, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(11)));
  let server_addr = sim_addr(18, 443);
  let client_addr = sim_addr(22, 28018);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (closed_events, _cnt, stop_srv, srv_task) =
    setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .unwrap();

  // Make the client socket unwritable, request graceful shutdown, and poll the driver once so
  // `quinn-proto` encodes `CONNECTION_CLOSE` (clearing its pending-close flag) into `staged`.
  world.lock().unwrap().set_writable(client_addr, false);
  conn.shutdown();
  let mut cx = Context::from_waker(Waker::noop());
  assert!(
    Pin::new(&mut driver).poll(&mut cx).is_pending(),
    "driver must stay pending while CONNECTION_CLOSE is staged on WouldBlock"
  );

  // Restore writability without polling the driver again, then drop the driver.
  let _ = world.lock().unwrap().set_writable(client_addr, true);
  drop(driver);
  drop(conn);

  // Server must observe `CONNECTION_CLOSE(0x0100)` within ~1 RTT rather than waiting for idle.
  ::tokio::time::sleep(Duration::from_millis(500)).await;
  let closed = closed_events.lock().unwrap();
  assert!(
    closed
      .iter()
      .any(|e| e.code() == Some(Code::NO_ERROR.get())),
    "dropping driver must flush an already-staged CONNECTION_CLOSE, got {closed:?}"
  );
  drop(closed);

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 19. parking_retries_respect_fairness_budget
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn parking_retries_respect_fairness_budget() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(19019, start);
  let server_addr = sim_addr(19, 443);
  let client_addr = sim_addr(23, 29019);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .unwrap();

  // Stage an outbound packet while `poll_writable` spuriously reports ready on every park attempt,
  // with write backoff disabled so the cumulative 4-round fairness cap itself is exercised.
  driver.test_disable_write_backoff();
  {
    let mut w = world.lock().unwrap();
    let slot = w.endpoints.get_mut(&client_addr).unwrap();
    slot.writable = false;
    slot.spurious_writable = true;
    slot.try_send_calls = 0;
  }
  conn.shutdown();

  let counting = CountingWaker::new();
  let waker = Waker::from(counting.clone());
  let mut cx = Context::from_waker(&waker);
  assert!(
    Pin::new(&mut driver).poll(&mut cx).is_pending(),
    "driver must yield once cumulative rounds reach the fairness budget"
  );

  let sends = world.lock().unwrap().endpoints[&client_addr].try_send_calls;
  assert!(
    sends <= 4,
    "single poll must not bypass the 4-round fairness budget via parking retries (got {sends} sends)"
  );
  assert!(
    counting.count() >= 1,
    "driver must self-wake when yielding due to exhausted parking-retry budget"
  );

  {
    let mut w = world.lock().unwrap();
    let slot = w.endpoints.get_mut(&client_addr).unwrap();
    slot.spurious_writable = false;
    slot.writable = true;
  }
  assert!(driver.await.is_ok());

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 20. always_ready_poll_writable_backs_off
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn always_ready_poll_writable_backs_off() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  // Part A: with the write-backoff flag enabled, an always-ready `poll_writable` that blocks 100
  // times does at most 2 sends per poll, never self-wakes, and transmits within 2 ms of room
  // opening.
  {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(20020, start);
    let server_addr = sim_addr(20, 443);
    let client_addr = sim_addr(24, 30020);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (_closed, _cnt, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, s_cfg.clone());

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    let (conn, mut driver) =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
        .await
        .unwrap();

    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&client_addr).unwrap();
      slot.writable = false;
      slot.spurious_writable = true;
      slot.block_sends_remaining = Some(100);
      slot.try_send_calls = 0;
    }
    conn.shutdown();

    let counting = CountingWaker::new();
    let mut polls = 0usize;
    let mut last_seen_wake = 0usize;
    let mut first = true;
    let mut last_sends = 0usize;
    let mut last_sock_wakes = world.lock().unwrap().endpoints[&client_addr].socket_wakes;
    let mut last_remaining = None;
    let mut last_room_opened = None;
    let mut last_sent_after_open = None;

    let res = ::tokio::time::timeout(
      Duration::from_secs(5),
      core::future::poll_fn(|cx| {
        counting.set_inner(cx.waker());
        let wrapped = Waker::from(counting.clone());
        let mut dcx = Context::from_waker(&wrapped);

        if first || counting.count() != last_seen_wake {
          first = false;
          last_seen_wake = counting.count();
          let (before_sends, before_sock_wakes) = {
            let w = world.lock().unwrap();
            match w.endpoints.get(&client_addr) {
              Some(s) => (s.try_send_calls, s.socket_wakes),
              None => (last_sends, last_sock_wakes),
            }
          };
          let before_wakes = counting.count();
          polls += 1;
          let poll_res = Pin::new(&mut driver).poll(&mut dcx);
          {
            let w = world.lock().unwrap();
            if let Some(slot) = w.endpoints.get(&client_addr) {
              last_sends = slot.try_send_calls;
              last_sock_wakes = slot.socket_wakes;
              last_remaining = slot.block_sends_remaining;
              last_room_opened = slot.room_opened_at;
              last_sent_after_open = slot.sent_after_open_at;
            }
          }
          let sends_in_poll = last_sends - before_sends;
          assert!(
            sends_in_poll <= 2,
            "poll #{polls} attempted {sends_in_poll} sends (expected at most 2)"
          );
          if poll_res.is_pending() {
            // Subtract wakes fired by `SimSocket` delivering incoming datagrams inside `try_send`.
            let owner_self_wakes = counting
              .count()
              .saturating_sub(before_wakes)
              .saturating_sub(last_sock_wakes.saturating_sub(before_sock_wakes));
            assert_eq!(
              owner_self_wakes, 0,
              "poll #{polls} must not self-wake while backing off on blocked send"
            );
          }
          return poll_res;
        }
        Poll::Pending
      }),
    )
    .await
    .expect("driver must finish promptly once room opens after 100 blocks");
    assert!(res.is_ok(), "clean shutdown after backoff: {res:?}");

    assert_eq!(last_remaining, Some(0), "all 100 blocks must have occurred");
    let opened = last_room_opened.expect("room_opened_at recorded");
    let sent = last_sent_after_open.expect("packet sent once room opened");
    let delay = sent.saturating_duration_since(opened);
    assert!(
      delay <= Duration::from_millis(2),
      "packet must go out within 2 ms after room opens, took {delay:?}"
    );
    assert!(
      polls <= 115,
      "expected ~100 timer-paced polls for 100 blocks, got {polls}"
    );

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }

  // Part B (planted fault): without the write-backoff flag, an always-ready `poll_writable` spins
  // immediately at t = 0 with self-wakes and exceeds the bounded poll count.
  {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(20021, start);
    let server_addr = sim_addr(20, 444);
    let client_addr = sim_addr(24, 30021);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    let (conn, mut driver) =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
        .await
        .unwrap();

    driver.test_disable_write_backoff();
    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&client_addr).unwrap();
      slot.writable = false;
      slot.spurious_writable = true;
      slot.try_send_calls = 0;
    }
    conn.shutdown();

    let counting = CountingWaker::new();
    let waker = Waker::from(counting.clone());
    let mut cx = Context::from_waker(&waker);
    let mut self_wakes = 0usize;
    let mut polls = 0usize;
    while polls < 25 {
      let before = counting.count();
      polls += 1;
      assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
      if counting.count() > before {
        self_wakes += 1;
      }
    }
    assert_eq!(
      self_wakes, 25,
      "without the backoff flag every poll spins and self-wakes immediately"
    );

    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&client_addr).unwrap();
      slot.spurious_writable = false;
      slot.writable = true;
    }
    assert!(driver.await.is_ok());
    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

// ============================================================================
// 21. closing_discards_stale_staged_packets
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn closing_discards_stale_staged_packets() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(21021, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(11)));
  let server_addr = sim_addr(21, 443);
  let client_addr = sim_addr(25, 31021);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (closed_events, _cnt, stop_srv, srv_task) =
    setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  let (conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .unwrap();

  // Let client's handshake Finished and critical streams reach the server so both sides are Open.
  {
    let settle = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() + Duration::from_millis(50);
    let sleep = ::tokio::time::sleep_until(settle.into());
    ::tokio::pin!(sleep);
    core::future::poll_fn(|cx| {
      assert!(Pin::new(&mut driver).poll(cx).is_pending());
      if sleep.as_mut().poll(cx).is_ready() {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    })
    .await;
  }

  // Block the socket and stage a large non-close application packet (`is_close == false`).
  {
    let mut w = world.lock().unwrap();
    let slot = w.endpoints.get_mut(&client_addr).unwrap();
    slot.writable = false;
    slot.record_sent = true;
    slot.sent_log.clear();
  }
  let key_slot: Arc<Mutex<Option<StreamKey>>> = Arc::new(Mutex::new(None));
  let ks = key_slot.clone();
  assert!(conn.with_engine(move |eng, cid, now| {
    let key = eng
      .request(
        now,
        cid,
        make_post("/stale-staged"),
        BodyLength::Exact(4 * 1024),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = eng.send(now, key, Bytes::from(vec![0xabu8; 4 * 1024]));
    *ks.lock().unwrap() = Some(key);
  }));
  let mut cx = Context::from_waker(Waker::noop());
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
  assert!(
    world.lock().unwrap().endpoints[&client_addr]
      .sent_log
      .is_empty(),
    "application packet must remain staged while socket is unwritable"
  );

  // Transition to `Stage::Closing` while the non-close packet is still staged and the request is
  // still live; the owner records `had_open_at_end`, discards the stale application packet, and
  // stages `CONNECTION_CLOSE` instead.
  let held_key = key_slot.lock().unwrap().expect("request opened");
  assert!(conn.with_engine(|eng, cid, now| {
    eng.abort(now, cid, Code::NO_ERROR);
  }));
  assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());

  // Unblock socket and poll once so `CONNECTION_CLOSE` transmits while the socket is still live.
  let wk = world.lock().unwrap().set_writable(client_addr, true);
  if let Some(w) = wk {
    w.wake();
  }
  let _ = Pin::new(&mut driver).poll(&mut cx);

  // Verify the stale large application packet was discarded and only small close packet(s) went
  // out on the wire.
  let sent_log = world.lock().unwrap().endpoints[&client_addr]
    .sent_log
    .clone();
  assert!(
    !sent_log.is_empty(),
    "CONNECTION_CLOSE packet must be sent once writable"
  );
  assert!(
    sent_log.iter().all(|(_, _, bytes)| bytes.len() < 512),
    "stale staged application packet must be discarded on Stage::Closing, sent sizes: {:?}",
    sent_log.iter().map(|(_, _, b)| b.len()).collect::<Vec<_>>()
  );

  // Release the held request key now so `Event::Closed` fires and the driver ends with `Err`.
  assert!(conn.with_engine(move |eng, _cid, now| {
    eng.release(now, held_key);
  }));

  let res = ::tokio::time::timeout(Duration::from_secs(5), driver)
    .await
    .expect("driver must finish closing promptly");
  assert!(
    res.is_err(),
    "aborted connection with an open request must end Err"
  );

  ::tokio::time::sleep(Duration::from_millis(200)).await;
  let closed = closed_events.lock().unwrap();
  assert!(
    closed
      .iter()
      .any(|e| e.code() == Some(Code::NO_ERROR.get())),
    "server must observe CONNECTION_CLOSE(0x0100), got {closed:?}"
  );
  drop(closed);

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 22. connect_deadline_returns_without_waiting_for_drain
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn connect_deadline_returns_without_waiting_for_drain() {
  let certs = make_certs();
  let c_timeouts = Timeouts::client().with_connect(Some(Duration::from_millis(100)));
  let c_cfg = make_client_config(&certs, Limits::client(), c_timeouts, None);

  // Part A: silent peer with connect = 100 ms -> Timeout(Connect) before 200 ms.
  let fast_err = {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(22022, start);
    let server_addr = sim_addr(22, 443);
    let client_addr = sim_addr(26, 32022);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let c_sock = SimSocket::bind(world.clone(), client_addr);

    let err = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock)
      .await
      .expect_err("silent peer must time out at connect deadline");
    let elapsed = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now().duration_since(start);
    assert_eq!(err.kind(), ErrorKind::Timeout(fulmar_proto::Phase::Connect));
    assert_eq!(err.retry_class(), fulmar_proto::RetryClass::Unprocessed);
    assert!(
      elapsed < Duration::from_millis(200),
      "100 ms connect timeout must resolve before 200 ms, took {elapsed:?}"
    );
    stop_pump.store(true, Ordering::Release);
    pump_task.abort();
    err
  };

  // Part B (planted fault + exact Event::Closed equality): waiting for Event::Closed takes ~3.1 s
  // (red against < 200 ms) and produces the exact same error kind, retry class, and code.
  {
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(22023, start);
    let server_addr = sim_addr(22, 444);
    let client_addr = sim_addr(26, 32023);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let c_sock = SimSocket::bind(world.clone(), client_addr);

    let mut attempt =
      Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg.clone(), c_sock);
    attempt.test_wait_for_closed_on_connect();
    let slow_err = attempt
      .await
      .expect_err("planted-fault silent peer must time out");
    let slow_elapsed = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now().duration_since(start);
    assert!(
      slow_elapsed >= Duration::from_secs(2),
      "waiting for Event::Closed must overrun into 3x PTO drain, took {slow_elapsed:?}"
    );
    assert_eq!(fast_err.kind(), slow_err.kind());
    assert_eq!(fast_err.retry_class(), slow_err.retry_class());
    assert_eq!(fast_err.code(), slow_err.code());
    stop_pump.store(true, Ordering::Release);
    pump_task.abort();
  }

  // Part C: peer that answers once (first Initial/Handshake flight) and then stalls mid-handshake
  // -> client still returns Timeout(Connect) before 200 ms AND peer receives CONNECTION_CLOSE.
  {
    // Build a server certificate with extra SAN entries so the server's handshake flight spans
    // multiple datagrams; dropping everything after the first datagram lets the peer answer once
    // and then stall before handshake completion.
    let provider = super::fast_provider();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let mut roots = fulmar_tls::rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let mut sans = vec![SERVER_NAME.to_owned()];
    for i in 0..40 {
      sans.push(format!("handshake-padding-{i:02}.example.invalid"));
    }
    let mut leaf_params = rcgen::CertificateParams::new(sans).unwrap();
    leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let leaf_cert: fulmar_tls::rustls::pki_types::CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
    let identity =
      Arc::new(fulmar_tls::rustls::crypto::Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut client_tls = fulmar_tls::rustls::ClientConfig::builder(provider.clone())
      .with_root_certificates(Arc::new(roots))
      .with_no_client_auth()
      .unwrap();
    client_tls.alpn_protocols = vec![fulmar_tls::rustls::enums::ApplicationProtocol::Http3];

    let mut server_tls = fulmar_tls::rustls::ServerConfig::builder(provider)
      .with_no_client_auth()
      .with_single_cert(
        identity,
        fulmar_tls::rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
      )
      .unwrap();
    server_tls.alpn_protocols = vec![fulmar_tls::rustls::enums::ApplicationProtocol::Http3];

    let stall_c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(client_tls))
        .with_limits(Limits::client())
        .with_timeouts(c_timeouts)
        .with_keep_alive(None),
    )
    .unwrap();
    let stall_s_cfg = crate::engine::ServerConfig::new(
      crate::ServerOptions::new(Arc::new(server_tls))
        .with_limits(Limits::server())
        .with_timeouts(Timeouts::server()),
    )
    .unwrap();

    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(22024, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(11)));
    let server_addr = sim_addr(22, 445);
    let client_addr = sim_addr(26, 32024);
    let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
    let (closed_events, _cnt, stop_srv, srv_task) =
      setup_sim_server(world.clone(), server_addr, stall_s_cfg);
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&server_addr)
      .unwrap()
      .drop_outgoing_after = Some(1);

    let c_sock = SimSocket::bind(world.clone(), client_addr);
    let err = Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, stall_c_cfg, c_sock)
      .await
      .expect_err("stalled handshake must time out at connect deadline");
    let elapsed = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now().duration_since(start);
    assert_eq!(err.kind(), ErrorKind::Timeout(fulmar_proto::Phase::Connect));
    assert_eq!(err.retry_class(), fulmar_proto::RetryClass::Unprocessed);
    assert!(
      elapsed < Duration::from_millis(200),
      "stalled handshake must resolve before 200 ms, took {elapsed:?}"
    );
    assert_eq!(
      world.lock().unwrap().endpoints[&server_addr].drop_outgoing_after,
      Some(0),
      "server must have transmitted its initial reply before stalling"
    );

    // Server receives the client's handshake-space CONNECTION_CLOSE (APPLICATION_ERROR ->
    // ErrorKind::Connect) and finishes draining well before its 10 s connect / 30 s idle timers.
    ::tokio::time::sleep(Duration::from_secs(1)).await;
    let closed = closed_events.lock().unwrap();
    assert!(
      closed.iter().any(|e| e.kind() == ErrorKind::Connect),
      "stalled server must receive CONNECTION_CLOSE (ErrorKind::Connect), got {closed:?}"
    );
    drop(closed);

    stop_srv.store(true, Ordering::Release);
    stop_pump.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

// ============================================================================
// 23. oversized_datagrams_do_not_starve_timer
// ============================================================================

#[::tokio::test]
async fn oversized_datagrams_do_not_starve_timer() {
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
    *initial_bg.lock().unwrap() = Some(std::time::Instant::now());
    let oversized = [0x42u8; 3_000];
    while !stop_bg.load(Ordering::Acquire) {
      if flooder.send_to(&oversized, client_addr).is_ok() {
        sent_bg.fetch_add(1, Ordering::Relaxed);
      }
      std::thread::yield_now();
    }
  });

  let err = Connecting::<TokioUdp>::new(peer_addr, SERVER_NAME, c_cfg)
    .await
    .expect_err("connect timer must fire under oversized datagram flood");
  let done_at = std::time::Instant::now();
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

// ============================================================================
// 24. recv_errors_during_draining_preserve_closing_error
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn recv_errors_during_draining_preserve_closing_error() {
  let provider = super::fast_provider();

  // Trusted CA for server cert and server's client verifier.
  let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
  let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
  let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = fulmar_tls::rustls::RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();
  let roots = Arc::new(roots);

  let mut server_params = rcgen::CertificateParams::new([SERVER_NAME.to_owned()]).unwrap();
  server_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
  let server_cert: fulmar_tls::rustls::pki_types::CertificateDer<'static> =
    server_params.signed_by(&server_key, &ca).unwrap().into();
  let server_id =
    Arc::new(fulmar_tls::rustls::crypto::Identity::from_cert_chain(vec![server_cert]).unwrap());

  // Untrusted second CA signing the client's certificate so the server rejects it post-handshake.
  let mut other_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
  other_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
  let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
  let other_ca = rcgen::CertifiedIssuer::self_signed(other_params, other_key).unwrap();
  let mut client_params = rcgen::CertificateParams::new(["client.example".to_owned()]).unwrap();
  client_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
  let client_cert: fulmar_tls::rustls::pki_types::CertificateDer<'static> = client_params
    .signed_by(&client_key, &other_ca)
    .unwrap()
    .into();
  let client_id =
    Arc::new(fulmar_tls::rustls::crypto::Identity::from_cert_chain(vec![client_cert]).unwrap());

  let mut client_tls = fulmar_tls::rustls::ClientConfig::builder(provider.clone())
    .with_root_certificates(roots.clone())
    .with_client_auth_cert(
      client_id,
      fulmar_tls::rustls::pki_types::PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
    )
    .unwrap();
  client_tls.alpn_protocols = vec![fulmar_tls::rustls::enums::ApplicationProtocol::Http3];

  let verifier = fulmar_tls::rustls::server::WebPkiClientVerifier::builder(roots, &provider)
    .build()
    .unwrap();
  let mut server_tls = fulmar_tls::rustls::ServerConfig::builder(provider)
    .with_client_cert_verifier(Arc::new(verifier))
    .with_single_cert(
      server_id,
      fulmar_tls::rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
    )
    .unwrap();
  server_tls.alpn_protocols = vec![fulmar_tls::rustls::enums::ApplicationProtocol::Http3];

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(client_tls))
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client())
      .with_keep_alive(None),
  )
  .unwrap();
  let s_cfg = crate::engine::ServerConfig::new(
    crate::ServerOptions::new(Arc::new(server_tls))
      .with_limits(Limits::server())
      .with_timeouts(Timeouts::server()),
  )
  .unwrap();

  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(24024, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(Duration::from_millis(20)..Duration::from_millis(21)));
  let server_addr = sim_addr(24, 443);
  let client_addr = sim_addr(28, 34024);
  let (stop_pump, pump_task) = spawn_sim_pump(world.clone());
  let (_closed, _cnt, stop_srv, srv_task) = setup_sim_server(world.clone(), server_addr, s_cfg);

  let c_sock = SimSocket::bind(world.clone(), client_addr);
  // In TLS 1.3 the client finishes its handshake before the server rejects the client cert.
  let (conn, mut driver) =
    Connecting::<SimUdp>::with_socket(server_addr, SERVER_NAME, c_cfg, c_sock)
      .await
      .expect("TLS 1.3 client resolves Connecting before server verifies client cert");

  // Drive until the client receives the server's TLS alert and enters `Stage::Closing` while
  // still draining (driver still Pending).
  let closing = Arc::new(AtomicBool::new(false));
  let mut resolved: Option<Result<(), Error>> = None;
  for _ in 0..40 {
    let flag = closing.clone();
    let _ = conn.with_engine(move |eng, cid, _now| {
      if eng.stage(cid) == crate::engine::Stage::Closing {
        flag.store(true, Ordering::Release);
      }
    });
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(res) = Pin::new(&mut driver).poll(&mut cx) {
      resolved = Some(res);
      break;
    }
    if closing.load(Ordering::Acquire) {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  assert!(
    resolved.is_none() && closing.load(Ordering::Acquire),
    "client must be draining in Stage::Closing after server TLS rejection"
  );

  // Inject 16 consecutive receive errors while draining; the recorded TLS error must win over Io.
  {
    let mut w = world.lock().unwrap();
    let mut wake = None;
    for _ in 0..16 {
      if let Some(wk) = w.push_rx_error(client_addr, io::Error::other("drain recv fault")) {
        wake = Some(wk);
      }
    }
    drop(w);
    if let Some(wk) = wake {
      wk.wake();
    }
  }

  let err = ::tokio::time::timeout(Duration::from_secs(5), driver)
    .await
    .expect("driver must finish promptly after recv errors during draining")
    .expect_err("TLS client-cert rejection must fail driver");
  assert_eq!(
    err.kind(),
    ErrorKind::Tls,
    "16 recv errors during draining must preserve recorded Tls error, got {err:?}"
  );

  stop_srv.store(true, Ordering::Release);
  stop_pump.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}
