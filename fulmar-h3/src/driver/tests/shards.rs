//! Deterministic multi-shard simulation tests over `SimUdp` (`SimWorld` socket groups).

use super::{
  SERVER_NAME, TestCerts, make_certs, make_client_config,
  sim::{SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  Admit, Attempt, ClientConnection, Connecting, Driver, Limits, ServerEndpoint, ServerOptions,
  engine::Code,
};
use core::{
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Bytes, Error, ErrorKind, Phase, Request, Response, RetryClass, StatusCode, Timeouts,
};
use quic_sim::Plan;
use std::{
  collections::HashMap,
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

const PAUSED_LIMIT: Duration = Duration::from_secs(3600);
const ONE_WAY: Duration = Duration::from_millis(10);

fn sim_addr(last: u8, port: u16) -> SocketAddr {
  SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
}

async fn bounded<F: Future>(fut: F) -> F::Output {
  ::tokio::time::timeout(PAUSED_LIMIT, fut)
    .await
    .expect("test future hung past 1-hour paused timeout")
}

fn sim_send_raw(world: &Arc<Mutex<SimWorld>>, from: SocketAddr, to: SocketAddr, data: &[u8]) {
  let now = LazyTimer::<TokioRuntime>::now();
  let wakes = {
    let mut w = world.lock().unwrap();
    let mut wakes = w.advance_to(now);
    w.net.send(from, to, 0, None, data);
    if let Some(wk) = w.wake_pump() {
      wakes.push(wk);
    }
    wakes
  };
  for wk in wakes {
    wk.wake();
  }
}

/// Wrapper that pauses polling of a `Driver<SimUdp>` while `paused` is true, waking it when
/// resumed.
struct PausableDriver {
  inner: Driver<SimUdp>,
  paused: Arc<AtomicBool>,
  waker: Arc<Mutex<Option<Waker>>>,
}

impl PausableDriver {
  fn new(inner: Driver<SimUdp>) -> (Self, Arc<AtomicBool>, Arc<Mutex<Option<Waker>>>) {
    let paused = Arc::new(AtomicBool::new(false));
    let waker = Arc::new(Mutex::new(None));
    (
      Self {
        inner,
        paused: Arc::clone(&paused),
        waker: Arc::clone(&waker),
      },
      paused,
      waker,
    )
  }
}

impl Future for PausableDriver {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    if self.paused.load(Ordering::Acquire) {
      *self.waker.lock().unwrap() = Some(cx.waker().clone());
      if self.paused.load(Ordering::Acquire) {
        return Poll::Pending;
      }
    }
    Pin::new(&mut self.inner).poll(cx)
  }
}

struct ShardedSim {
  certs: TestCerts,
  world: Arc<Mutex<SimWorld>>,
  server_addr: SocketAddr,
  pump_stop: Arc<AtomicBool>,
  pump_task: ::tokio::task::JoinHandle<()>,
}

impl ShardedSim {
  fn start(
    seed: u64,
    shards: usize,
    plan: Plan,
    router: impl FnMut(SocketAddr, &[usize]) -> usize + Send + 'static,
    server_opts: impl FnOnce(&TestCerts) -> ServerOptions,
  ) -> (Self, ServerEndpoint, Vec<Driver<SimUdp>>) {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(seed, start);
    world.lock().unwrap().set_plan(plan);
    let server_addr = sim_addr(1, 443);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let sockets = SimSocket::bind_group(world.clone(), server_addr, shards, router);
    let opts = server_opts(&certs);
    let (ep, drivers) = ServerEndpoint::with_sockets::<SimUdp>(sockets, opts).unwrap();
    (
      Self {
        certs,
        world,
        server_addr,
        pump_stop,
        pump_task,
      },
      ep,
      drivers,
    )
  }

  async fn connect_at(
    &self,
    c_addr: SocketAddr,
    c_cfg: Arc<crate::engine::ClientConfig>,
  ) -> (
    ClientConnection,
    ::tokio::task::JoinHandle<Result<(), Error>>,
  ) {
    let cli_io = SimSocket::bind(self.world.clone(), c_addr);
    let (conn, drv) = bounded(Connecting::<SimUdp>::with_socket(
      self.server_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();
    (conn, ::tokio::spawn(drv))
  }

  fn stop_pump(&self) {
    self.pump_stop.store(true, Ordering::Release);
    self.pump_task.abort();
  }
}

fn pattern(tag: u8, len: usize) -> Bytes {
  Bytes::from(
    (0..len)
      .map(|i| tag.wrapping_add((i.wrapping_mul(31) ^ (i >> 5)) as u8))
      .collect::<Vec<u8>>(),
  )
}

// ============================================================================
// 1. a_client_moves_to_another_shard
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_client_moves_to_another_shard() {
  const BODY_LEN: usize = 100 * 1024;
  const CONCURRENT: usize = 10;
  const MOVES: usize = 20;

  let initial_addr = sim_addr(10, 20_000);
  let route_map: Arc<Mutex<HashMap<SocketAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
  route_map.lock().unwrap().insert(initial_addr, 0);
  let wrong_shard_datagrams = Arc::new(AtomicU64::new(0));

  let rm_router = Arc::clone(&route_map);
  let ws_router = Arc::clone(&wrong_shard_datagrams);
  let (env, mut ep, drivers) = ShardedSim::start(
    7_001,
    4,
    Plan::new().with_delay(ONE_WAY..ONE_WAY),
    move |from, live| {
      let chosen = rm_router
        .lock()
        .unwrap()
        .get(&from)
        .copied()
        .filter(|c| live.contains(c))
        .unwrap_or(live[0]);
      if chosen != 0 {
        ws_router.fetch_add(1, Ordering::AcqRel);
      }
      chosen
    },
    |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(
          Limits::server()
            .with_max_request_streams(64)
            .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024 * 1024))),
        )
        .isolate_panics(false)
    },
  );
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(::tokio::spawn).collect();

  let accept_task = ::tokio::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      assert_eq!(conn.shard().get(), 0);
      ::tokio::spawn(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          ::tokio::spawn(async move {
            let (req, responder) = ex.into_parts();
            let got = req
              .into_body()
              .collect(256 * 1024)
              .await
              .expect("server read body");
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body(Bytes::from(got)))
              .await;
          });
        }
      });
    }
  });

  let c_cfg = make_client_config(
    &env.certs,
    Limits::client().with_max_queued(64),
    Timeouts::client(),
    None,
  );
  let (cli, cli_drv) = env.connect_at(initial_addr, c_cfg).await;

  let moves_done = Arc::new(AtomicBool::new(false));
  let completed = Arc::new(AtomicUsize::new(0));
  let mut worker_tasks = Vec::with_capacity(CONCURRENT);
  for worker in 0..CONCURRENT {
    let cli = cli.clone();
    let done = Arc::clone(&moves_done);
    let completed = Arc::clone(&completed);
    worker_tasks.push(::tokio::spawn(async move {
      let mut seq = 0usize;
      while !done.load(Ordering::Acquire) || seq == 0 {
        let tag = ((worker * 17 + seq * 3) & 0xff) as u8;
        let payload = pattern(tag, BODY_LEN);
        let resp = cli
          .send_request(
            Request::post(&format!("https://localhost/m/{worker}/{seq}"))
              .unwrap()
              .with_body(payload.clone()),
          )
          .await
          .expect("echo request failed across migration");
        assert_eq!(resp.status(), StatusCode::OK);
        let echoed = resp
          .into_body()
          .collect(256 * 1024)
          .await
          .expect("echo body failed across migration");
        assert_eq!(echoed, payload.as_ref());
        completed.fetch_add(1, Ordering::Relaxed);
        seq += 1;
      }
    }));
  }

  let mut cur_ip = Ipv4Addr::new(192, 0, 2, 10);
  let mut cur_port = 20_000u16;
  let mut cur_addr = initial_addr;
  for step in 1..=MOVES {
    ::tokio::time::sleep(Duration::from_millis(200)).await;
    if step % 2 == 1 {
      cur_port = cur_port.wrapping_add(1);
    } else {
      cur_ip = Ipv4Addr::new(192, 0, 2, 20 + step as u8);
    }
    let next_addr = SocketAddr::from((cur_ip, cur_port));
    // Rotate through shards 1, 2, 3 so every move lands on a shard other than shard 0 and the
    // previous shard.
    let target_shard = ((step - 1) % 3) + 1;
    route_map.lock().unwrap().insert(next_addr, target_shard);
    env
      .world
      .lock()
      .unwrap()
      .net
      .move_address(cur_addr, next_addr);
    cur_addr = next_addr;
  }
  moves_done.store(true, Ordering::Release);

  for t in worker_tasks {
    bounded(t).await.unwrap();
  }
  assert!(completed.load(Ordering::Relaxed) >= CONCURRENT);

  // Let shard 0 park quietly with no active exchanges, then issue one fresh GET on the migrated
  // address: shard 0 must wake from `foreign` within ~1 RTT (20 ms) without waiting on a timer.
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  let wake_t0 = ::tokio::time::Instant::now();
  let probe = bounded(cli.send_request(Request::get("https://localhost/wake").unwrap()))
    .await
    .expect("post-migration probe failed");
  assert_eq!(probe.status(), StatusCode::OK);
  assert!(probe.into_body().collect(64).await.unwrap().is_empty());
  assert!(
    wake_t0.elapsed() < Duration::from_millis(100),
    "migrated request waited on a timer instead of waking from foreign inbox: {:?}",
    wake_t0.elapsed()
  );

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  // Drain any final ACK/close packets while all four shards are still running.
  ::tokio::time::sleep(Duration::from_millis(100)).await;

  let stats = handle.stats();
  let expected_foreign = wrong_shard_datagrams.load(Ordering::Acquire);
  assert!(expected_foreign > 0);
  assert_eq!(
    stats.foreign(),
    expected_foreign,
    "sum of foreign() must equal datagrams delivered to a wrong shard"
  );
  assert_eq!(stats.foreign_dropped(), 0);

  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(accept_task).await.unwrap();
  for t in drv_tasks {
    bounded(t).await.unwrap();
  }
  env.stop_pump();
}

// ============================================================================
// 2. an_inbox_that_is_full
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_inbox_that_is_full() {
  let c_addr = sim_addr(11, 21_000);
  let flood_addr = sim_addr(12, 21_001);

  let (env, mut ep, mut drivers) = ShardedSim::start(
    7_002,
    4,
    Plan::new().with_delay(ONE_WAY..ONE_WAY).with_mtu(65_535),
    move |from, live| {
      let want = if from == c_addr { 1 } else { 0 };
      if live.contains(&want) { want } else { live[0] }
    },
    |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
  );
  let handle = ep.handle();

  let drv3 = drivers.pop().unwrap();
  let drv2 = drivers.pop().unwrap();
  let drv1 = drivers.pop().unwrap();
  let drv0 = drivers.pop().unwrap();

  let (pausable_drv1, shard1_paused, shard1_waker) = PausableDriver::new(drv1);
  let drv_tasks = vec![
    ::tokio::spawn(drv0),
    ::tokio::spawn(pausable_drv1),
    ::tokio::spawn(drv2),
    ::tokio::spawn(drv3),
  ];

  let (req_arrived_tx, req_arrived_rx) = ::tokio::sync::oneshot::channel::<()>();
  let (release_resp_tx, release_resp_rx) = ::tokio::sync::oneshot::channel::<()>();
  let req_arrived_tx = Arc::new(Mutex::new(Some(req_arrived_tx)));
  let release_resp_rx = Arc::new(Mutex::new(Some(release_resp_rx)));

  let accept_task = ::tokio::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      assert_eq!(conn.shard().get(), 1);
      let arrived = Arc::clone(&req_arrived_tx);
      let release = Arc::clone(&release_resp_rx);
      ::tokio::spawn(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          let path = ex.request().head().path().to_owned();
          if path == "/held" {
            if let Some(tx) = arrived.lock().unwrap().take() {
              let _ = tx.send(());
            }
            let rx = release.lock().unwrap().take().unwrap();
            ::tokio::spawn(async move {
              let _ = rx.await;
              let _ = ex
                .into_parts()
                .1
                .respond(Response::new(StatusCode::OK).with_body("survived"))
                .await;
            });
          } else {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        }
      });
    }
  });

  let c_cfg = make_client_config(
    &env.certs,
    Limits::client(),
    Timeouts::client().with_response_head(Some(Duration::from_secs(30))),
    None,
  );
  let (cli, cli_drv) = env.connect_at(c_addr, c_cfg).await;

  // Record a genuine client 1-RTT short-header datagram carrying shard 1's DCID.
  {
    let mut w = env.world.lock().unwrap();
    w.endpoints.get_mut(&c_addr).unwrap().record_sent = true;
  }
  let warm = bounded(cli.send_request(Request::get("https://localhost/warm").unwrap()))
    .await
    .unwrap();
  assert_eq!(warm.status(), StatusCode::OK);
  assert_eq!(warm.into_body().collect(64).await.unwrap(), b"ok");

  let sample_datagram = {
    let mut w = env.world.lock().unwrap();
    let slot = w.endpoints.get_mut(&c_addr).unwrap();
    slot.record_sent = false;
    slot
      .sent_log
      .iter()
      .rev()
      .find(|(_, _, bytes)| bytes.first().is_some_and(|b| b & 0x80 == 0) && bytes.len() >= 20)
      .expect("captured 1-RTT datagram")
      .2
      .clone()
  };

  // Start an exchange on shard 1 and wait until the server has received and ACKed it.
  let held_req = ::tokio::spawn({
    let cli = cli.clone();
    async move {
      cli
        .send_request(Request::get("https://localhost/held").unwrap())
        .await
    }
  });
  bounded(req_arrived_rx).await.unwrap();
  ::tokio::time::sleep(Duration::from_millis(40)).await;

  // Pause shard 1 and record everything shard 0 transmits.
  shard1_paused.store(true, Ordering::Release);
  {
    let mut w = env.world.lock().unwrap();
    let slot0 = w.group_slot_mut(env.server_addr, 0).unwrap();
    slot0.sent_log.clear();
    slot0.record_sent = true;
  }

  // Flood 2,000 copies of the shard-1 datagram into shard 0.
  for _ in 0..2_000usize {
    sim_send_raw(&env.world, flood_addr, env.server_addr, &sample_datagram);
  }
  ::tokio::time::sleep(Duration::from_millis(80)).await;

  let stats_mid = handle.stats();
  assert_eq!(
    stats_mid.foreign_dropped(),
    976,
    "2,000 copies into a 1,024-slot foreign inbox must drop exactly 976"
  );
  assert_eq!(stats_mid.foreign(), 2_000);
  {
    let w = env.world.lock().unwrap();
    let sent0 = &w.groups.get(&env.server_addr).unwrap().members[0]
      .as_ref()
      .unwrap()
      .sent_log;
    assert!(
      sent0.is_empty(),
      "not one stateless reset may leave shard 0 when shard 1's inbox is full, saw {} packets",
      sent0.len()
    );
  }

  // Resume shard 1 and release the held response: the exchange completes cleanly.
  shard1_paused.store(false, Ordering::Release);
  if let Some(wk) = shard1_waker.lock().unwrap().take() {
    wk.wake();
  }
  let _ = release_resp_tx.send(());
  let held_resp = bounded(held_req)
    .await
    .unwrap()
    .expect("held exchange survived");
  assert_eq!(held_resp.status(), StatusCode::OK);
  assert_eq!(
    held_resp.into_body().collect(64).await.unwrap(),
    b"survived"
  );

  // Oversized 1,473-octet foreign datagram is dropped in Engine::one and never passed on.
  let before = handle.stats();
  let mut oversized = sample_datagram.clone();
  oversized.resize(1_473, 0xAA);
  sim_send_raw(&env.world, flood_addr, env.server_addr, &oversized);
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  let after = handle.stats();
  assert_eq!(
    after.foreign(),
    before.foreign(),
    "1,473-octet foreign datagram must not be passed on"
  );
  assert_eq!(
    after.foreign_dropped(),
    before.foreign_dropped() + 1,
    "1,473-octet foreign datagram must increment foreign_dropped"
  );

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(accept_task).await.unwrap();
  for t in drv_tasks {
    bounded(t).await.unwrap();
  }
  env.stop_pump();
}

// ============================================================================
// 3. a_shard_that_ends
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_shard_that_ends() {
  // Part A: one of four drivers panics (SendFault::Panic) with default stateless resets on.
  {
    let (env, mut ep, mut drivers) = ShardedSim::start(
      7_003,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| {
        let want = (from.port() as usize) % 4;
        if live.contains(&want) {
          want
        } else {
          live[(from.port() as usize) % live.len()]
        }
      },
      |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
    );
    let handle = ep.handle();
    let drv3 = drivers.pop().unwrap();
    let drv2 = drivers.pop().unwrap();
    let drv1 = drivers.pop().unwrap();
    let drv0 = drivers.pop().unwrap();

    let drv0_task = ::tokio::spawn(drv0);
    let drv1_task = ::tokio::spawn(drv1);
    let drv2_task = ::tokio::spawn(drv2);
    let drv3_task = ::tokio::spawn(drv3);

    let accept_task = ::tokio::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        ::tokio::spawn(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        });
      }
    });

    let c_cfg = make_client_config(
      &env.certs,
      Limits::client(),
      Timeouts::client().with_idle(Some(Duration::from_secs(30))),
      None,
    );

    // 10 clients on shard 1 (port % 4 == 1) + 1 trigger client on shard 1.
    let mut shard1_clients = Vec::with_capacity(10);
    for i in 0..10u16 {
      let addr = sim_addr(30, 22_001 + i * 4);
      shard1_clients.push(env.connect_at(addr, Arc::clone(&c_cfg)).await);
    }
    let (trigger_cli, trigger_drv) = env
      .connect_at(sim_addr(30, 22_041), Arc::clone(&c_cfg))
      .await;

    // 3 clients on shards 0, 2, 3.
    let (other0, other0_drv) = env
      .connect_at(sim_addr(31, 22_100), Arc::clone(&c_cfg))
      .await;
    let (other2, other2_drv) = env
      .connect_at(sim_addr(31, 22_102), Arc::clone(&c_cfg))
      .await;
    let (other3, other3_drv) = env
      .connect_at(sim_addr(31, 22_103), Arc::clone(&c_cfg))
      .await;
    ::tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(handle.stats().connections(), 14);

    // Trigger a panic inside shard 1's driver via SendFault::Panic.
    {
      let mut w = env.world.lock().unwrap();
      w.group_slot_mut(env.server_addr, 1)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Panic);
    }
    let _trigger_req = ::tokio::spawn({
      let c = trigger_cli.clone();
      async move {
        let _ = c
          .send_request(Request::get("https://localhost/panic").unwrap())
          .await;
      }
    });
    let panic_res = bounded(drv1_task).await;
    assert!(panic_res.unwrap_err().is_panic(), "shard 1 must panic");
    drop(trigger_cli);
    trigger_drv.abort();

    // Living connection count excludes the panicked shard's 11 connections.
    assert_eq!(
      handle.stats().connections(),
      3,
      "stats().connections() must count living shards only"
    );

    // Run 100 exchanges across the other shards concurrently with the 10 shard-1 clients
    // discovering the reset and redialing.
    let others_task = ::tokio::spawn({
      let others = [other0.clone(), other2.clone(), other3.clone()];
      async move {
        for i in 0..100usize {
          let r = others[i % 3]
            .send_request(Request::get(&format!("https://localhost/o/{i}")).unwrap())
            .await
            .expect("living shard exchange must not notice dead shard");
          assert_eq!(r.status(), StatusCode::OK);
          assert_eq!(r.into_body().collect(64).await.unwrap(), b"ok");
        }
      }
    });

    // 10 clients of shard 1 send a request each, 100 ms apart: each hears a stateless reset
    // within a round trip (~20 ms) and dials again.
    let mut redialed = Vec::with_capacity(10);
    for (idx, (cli, drv)) in shard1_clients.into_iter().enumerate() {
      ::tokio::time::sleep(Duration::from_millis(100)).await;
      let t0 = ::tokio::time::Instant::now();
      let err = bounded(cli.send_request(Request::get("https://localhost/after-panic").unwrap()))
        .await
        .expect_err("dead shard client must receive stateless reset");
      let elapsed = t0.elapsed();
      assert!(
        elapsed <= Duration::from_millis(60),
        "client {idx} waited {elapsed:?} for stateless reset (expected ~1 RTT = 20 ms)"
      );
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert!(
        matches!(
          err.error().retry_class(),
          RetryClass::Unknown | RetryClass::IdleClosed
        ),
        "unexpected retry class from stateless reset: {:?}",
        err.error()
      );
      drop(cli);
      let _ = bounded(drv).await;

      // Redial on a fresh address: `accept` still works and routes to a living shard.
      let (new_cli, new_drv) = env
        .connect_at(sim_addr(32, 23_000 + idx as u16), Arc::clone(&c_cfg))
        .await;
      let ok = bounded(new_cli.send_request(Request::get("https://localhost/redial").unwrap()))
        .await
        .expect("redialed client must succeed");
      assert_eq!(ok.status(), StatusCode::OK);
      assert_eq!(ok.into_body().collect(64).await.unwrap(), b"ok");
      redialed.push((new_cli, new_drv));
    }

    bounded(others_task).await.unwrap();

    for (cli, drv) in redialed {
      cli.shutdown();
      drop(cli);
      bounded(drv).await.unwrap().unwrap();
    }
    for (cli, drv) in [
      (other0, other0_drv),
      (other2, other2_drv),
      (other3, other3_drv),
    ] {
      cli.shutdown();
      drop(cli);
      bounded(drv).await.unwrap().unwrap();
    }

    // `shutdown(None)` resolves and includes the 11 connections cut off when shard 1 panicked.
    let left = bounded(handle.shutdown(None)).await;
    assert_eq!(left, 11);
    bounded(accept_task).await.unwrap();
    bounded(drv0_task).await.unwrap();
    bounded(drv2_task).await.unwrap();
    bounded(drv3_task).await.unwrap();
    env.stop_pump();
  }

  // Part B: with_secret (stateless resets withheld by default) -> client ends by idle timeout.
  {
    let (env, mut ep, mut drivers) = ShardedSim::start(
      7_004,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| {
        let want = (from.port() as usize) % 4;
        if live.contains(&want) { want } else { live[0] }
      },
      |c| {
        ServerOptions::new(c.server.clone())
          .with_secret([0x42u8; 32])
          .isolate_panics(false)
      },
    );
    let handle = ep.handle();
    let drv3 = drivers.pop().unwrap();
    let drv2 = drivers.pop().unwrap();
    let drv1 = drivers.pop().unwrap();
    let drv0 = drivers.pop().unwrap();
    let drv0_task = ::tokio::spawn(drv0);
    let drv1_task = ::tokio::spawn(drv1);
    let drv2_task = ::tokio::spawn(drv2);
    let drv3_task = ::tokio::spawn(drv3);

    let accept_task = ::tokio::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        ::tokio::spawn(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        });
      }
    });

    let c_cfg = make_client_config(
      &env.certs,
      Limits::client(),
      Timeouts::client()
        .with_idle(Some(Duration::from_secs(2)))
        .with_response_head(None),
      None,
    );
    let (cli, cli_drv) = env
      .connect_at(sim_addr(33, 24_001), Arc::clone(&c_cfg))
      .await;
    let (trig, trig_drv) = env
      .connect_at(sim_addr(33, 24_005), Arc::clone(&c_cfg))
      .await;
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    {
      let mut w = env.world.lock().unwrap();
      w.group_slot_mut(env.server_addr, 1)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Panic);
    }
    let _trig_req = ::tokio::spawn({
      let c = trig.clone();
      async move {
        let _ = c
          .send_request(Request::get("https://localhost/p").unwrap())
          .await;
      }
    });
    assert!(bounded(drv1_task).await.unwrap_err().is_panic());
    drop(trig);
    trig_drv.abort();

    let t0 = ::tokio::time::Instant::now();
    let err = bounded(cli.send_request(Request::get("https://localhost/wait-idle").unwrap()))
      .await
      .expect_err("client must fail after idle timeout");
    let elapsed = t0.elapsed();
    assert!(
      elapsed >= Duration::from_secs(1),
      "with_secret must withhold stateless resets so client waits for idle timeout, ended in {elapsed:?}"
    );
    assert_eq!(err.error().kind(), ErrorKind::Closed);
    assert!(
      matches!(
        err.error().retry_class(),
        RetryClass::Unknown | RetryClass::IdleClosed
      ),
      "unexpected retry class on idle timeout: {:?}",
      err.error()
    );
    assert!(
      handle.stats().resets_withheld() > 0,
      "living shards must record withheld stateless resets"
    );
    drop(cli);
    let drv_err = bounded(cli_drv)
      .await
      .unwrap()
      .expect_err("client driver must report idle timeout");
    assert_eq!(drv_err.kind(), ErrorKind::Timeout(Phase::Idle));

    let _ = bounded(handle.shutdown(None)).await;
    bounded(accept_task).await.unwrap();
    bounded(drv0_task).await.unwrap();
    bounded(drv2_task).await.unwrap();
    bounded(drv3_task).await.unwrap();
    env.stop_pump();
  }

  // Part C: driver dropped cleanly -> clients get CONNECTION_CLOSE.
  {
    let (env, mut ep, mut drivers) = ShardedSim::start(
      7_005,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| {
        let want = (from.port() as usize) % 4;
        if live.contains(&want) { want } else { live[0] }
      },
      |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
    );
    let handle = ep.handle();
    let drv3 = drivers.pop().unwrap();
    let drv2 = drivers.pop().unwrap();
    let drv1 = drivers.pop().unwrap();
    let drv0 = drivers.pop().unwrap();
    let (drop1_tx, drop1_rx) = ::tokio::sync::oneshot::channel::<()>();
    let drv0_task = ::tokio::spawn(drv0);
    let drv1_task = ::tokio::spawn(async move {
      ::tokio::select! {
        _ = drv1 => {}
        _ = drop1_rx => {}
      }
    });
    let drv2_task = ::tokio::spawn(drv2);
    let drv3_task = ::tokio::spawn(drv3);

    let (arrived_tx, arrived_rx) = ::tokio::sync::oneshot::channel::<()>();
    let arrived_tx = Arc::new(Mutex::new(Some(arrived_tx)));
    let accept_task = ::tokio::spawn({
      let arrived_tx = Arc::clone(&arrived_tx);
      async move {
        while let Some(mut conn) = ep.accept().await {
          let arrived_tx = Arc::clone(&arrived_tx);
          ::tokio::spawn(async move {
            while let Ok(Some(ex)) = conn.next_request().await {
              let (req, mut responder) = ex.into_parts();
              if req.head().path() == "/hold" {
                if let Some(tx) = arrived_tx.lock().unwrap().take() {
                  let _ = tx.send(());
                }
                ::tokio::spawn(async move {
                  responder.peer_closed().await;
                });
              } else {
                let _ = responder
                  .respond(Response::new(StatusCode::OK).with_body("ok"))
                  .await;
              }
            }
          });
        }
      }
    });

    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let (cli, cli_drv) = env.connect_at(sim_addr(34, 25_001), c_cfg).await;
    let held_req = ::tokio::spawn({
      let cli = cli.clone();
      async move {
        cli
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await
      }
    });
    bounded(arrived_rx).await.unwrap();
    assert_eq!(handle.stats().connections(), 1);

    let t0 = ::tokio::time::Instant::now();
    let _ = drop1_tx.send(());
    bounded(drv1_task).await.unwrap();
    assert_eq!(handle.stats().connections(), 0);

    let req_err = bounded(held_req)
      .await
      .unwrap()
      .expect_err("dropped shard must close in-flight request with CONNECTION_CLOSE");
    assert!(t0.elapsed() <= Duration::from_millis(100));
    assert_eq!(req_err.error().kind(), ErrorKind::Closed);
    assert_eq!(req_err.error().code(), Some(Code::NO_ERROR.get()));

    let drv_err = bounded(cli_drv)
      .await
      .unwrap()
      .expect_err("dropped shard must close client with CONNECTION_CLOSE");
    assert!(t0.elapsed() <= Duration::from_millis(100));
    assert_eq!(drv_err.kind(), ErrorKind::Closed);
    assert_eq!(drv_err.code(), Some(Code::NO_ERROR.get()));
    drop(cli);

    assert_eq!(bounded(handle.shutdown(None)).await, 1);
    bounded(accept_task).await.unwrap();
    bounded(drv0_task).await.unwrap();
    bounded(drv2_task).await.unwrap();
    bounded(drv3_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 4. a_place_is_free_again
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_place_is_free_again() {
  const MAX_PER_SHARD: usize = 8;
  const TOTAL_SEQUENTIAL: usize = 400;

  let (env, mut ep, drivers) = ShardedSim::start(
    7_006,
    4,
    Plan::new().with_delay(ONE_WAY..ONE_WAY),
    |from, live| live[(from.port() as usize) % live.len()],
    |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_connections(MAX_PER_SHARD))
        .isolate_panics(false)
    },
  );
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(::tokio::spawn).collect();

  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let mut seen_per_shard = [0usize; 4];

  for i in 0..TOTAL_SEQUENTIAL {
    let port = 30_000u16.wrapping_add(i as u16);
    let addr = sim_addr(40 + ((i / 100) as u8), port);
    let (cli, cli_drv) = env.connect_at(addr, Arc::clone(&c_cfg)).await;
    let mut sconn = bounded(ep.accept()).await.expect("connection accepted");
    let shard = usize::from(sconn.shard().get());
    assert_eq!(shard, (port as usize) % 4);
    seen_per_shard[shard] += 1;

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let _ = ex
        .into_parts()
        .1
        .respond(Response::new(StatusCode::OK).with_body("ok"))
        .await;
      assert!(sconn.next_request().await.unwrap().is_none());
    });

    let resp = bounded(cli.send_request(Request::get("https://localhost/p").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    cli.shutdown();
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    bounded(srv).await.unwrap();
    // Wait for QUIC drain on the server shard so the connection is gone before the next arrives.
    ::tokio::time::sleep(Duration::from_millis(80)).await;
  }

  assert_eq!(seen_per_shard, [100, 100, 100, 100]);
  assert_eq!(
    handle.stats().refused(),
    0,
    "no client may be refused when each is accepted, answered, and gone"
  );

  // Verify every shard still has all 8 places free by holding 32 simultaneous connections (8 each).
  let mut live_clients = Vec::with_capacity(MAX_PER_SHARD * 4);
  let mut live_sconns = Vec::with_capacity(MAX_PER_SHARD * 4);
  let mut per_shard = [0usize; 4];
  for i in 0..(MAX_PER_SHARD * 4) {
    let port = 40_000u16.wrapping_add(i as u16);
    let addr = sim_addr(50, port);
    let (cli, cli_drv) = env.connect_at(addr, Arc::clone(&c_cfg)).await;
    let sconn = bounded(ep.accept()).await.expect("slot must be free");
    per_shard[usize::from(sconn.shard().get())] += 1;
    live_clients.push((cli, cli_drv));
    live_sconns.push(sconn);
  }
  assert_eq!(per_shard, [8, 8, 8, 8]);
  assert_eq!(handle.stats().connections(), 32);
  assert_eq!(handle.stats().refused(), 0);

  for (cli, drv) in live_clients {
    cli.shutdown();
    drop(cli);
    bounded(drv).await.unwrap().unwrap();
  }
  drop(live_sconns);
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  drop(ep);
  for t in drv_tasks {
    bounded(t).await.unwrap();
  }
  env.stop_pump();
}

// ============================================================================
// 5. a_retry_token_works_everywhere
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_retry_token_works_everywhere() {
  for first_gone in [false, true] {
    let c_addr = sim_addr(60, 45_000 + u16::from(first_gone));
    let seen_packets = Arc::new(AtomicUsize::new(0));
    let seen_router = Arc::clone(&seen_packets);

    let (env, mut ep, mut drivers) = ShardedSim::start(
      7_007 + u64::from(first_gone),
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      move |_from, live| {
        let n = seen_router.fetch_add(1, Ordering::AcqRel);
        let want = if n == 0 { 0 } else { 1 };
        if live.contains(&want) { want } else { live[0] }
      },
      |c| {
        ServerOptions::new(c.server.clone())
          .with_admission(|attempt: &Attempt<'_>| {
            if attempt.is_validated() {
              Admit::Accept
            } else {
              Admit::Retry
            }
          })
          .isolate_panics(false)
      },
    );
    let handle = ep.handle();
    let drv3 = drivers.pop().unwrap();
    let drv2 = drivers.pop().unwrap();
    let drv1 = drivers.pop().unwrap();
    let drv0 = drivers.pop().unwrap();

    let (drop0_tx, drop0_rx) = ::tokio::sync::oneshot::channel::<()>();
    let mut drop0_tx = Some(drop0_tx);
    let mut drv0_task = Some(::tokio::spawn(async move {
      ::tokio::select! {
        _ = drv0 => {}
        _ = drop0_rx => {}
      }
    }));
    let drv1_task = ::tokio::spawn(drv1);
    let drv2_task = ::tokio::spawn(drv2);
    let drv3_task = ::tokio::spawn(drv3);

    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let cli_io = SimSocket::bind(env.world.clone(), c_addr);
    if first_gone {
      env
        .world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .hold_rx = true;
    }

    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));

    if first_gone {
      // Wait until shard 0 has emitted the Retry and it has arrived in `c_addr`'s held rx queue.
      loop {
        if handle.stats().retried() >= 1 {
          let has_retry = env
            .world
            .lock()
            .unwrap()
            .endpoints
            .get(&c_addr)
            .is_some_and(|s| !s.rx.is_empty());
          if has_retry {
            break;
          }
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      // End shard 0 before letting the client see the Retry and send its answered Initial to shard 1.
      if let Some(tx) = drop0_tx.take() {
        let _ = tx.send(());
      }
      if let Some(t) = drv0_task.take() {
        bounded(t).await.unwrap();
      }

      let wk = {
        let mut w = env.world.lock().unwrap();
        let slot = w.endpoints.get_mut(&c_addr).unwrap();
        slot.hold_rx = false;
        slot.recv_waker.take()
      };
      if let Some(wk) = wk {
        wk.wake();
      }
    }

    let (cli, cli_drv) = bounded(connect_task).await.unwrap().unwrap();
    let cli_drv_task = ::tokio::spawn(cli_drv);

    let mut sconn = bounded(ep.accept())
      .await
      .expect("Retry handshake accepted");
    let expected_shard = if first_gone { 1 } else { 0 };
    assert_eq!(
      sconn.shard().get(),
      expected_shard,
      "first_gone={first_gone}: expected connection on shard {expected_shard}"
    );
    assert_eq!(handle.stats().retried(), 1);
    if !first_gone {
      assert!(handle.stats().foreign() > 0);
    }

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let _ = ex
        .into_parts()
        .1
        .respond(Response::new(StatusCode::OK).with_body("retried"))
        .await;
    });

    let resp = bounded(cli.send_request(Request::get("https://localhost/r").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"retried");
    bounded(srv).await.unwrap();

    cli.shutdown();
    drop(cli);
    bounded(cli_drv_task).await.unwrap().unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    drop(ep);
    if let Some(t) = drv0_task.take() {
      bounded(t).await.unwrap();
    }
    drop(drop0_tx);
    bounded(drv1_task).await.unwrap();
    bounded(drv2_task).await.unwrap();
    bounded(drv3_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 6. a_session_works_everywhere
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_session_works_everywhere() {
  let c1_addr = sim_addr(70, 46_000);
  let c2_addr = sim_addr(70, 46_001);

  let (env, mut ep, drivers) = ShardedSim::start(
    7_009,
    4,
    Plan::new().with_delay(ONE_WAY..ONE_WAY),
    move |from, live| {
      let want = if from == c1_addr { 0 } else { 1 };
      if live.contains(&want) { want } else { live[0] }
    },
    |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
  );
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(::tokio::spawn).collect();

  // Share one `ClientConfig` (same TLS session cache) across both connections.
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);

  let (cli1, cli1_drv) = env.connect_at(c1_addr, Arc::clone(&c_cfg)).await;
  let mut sconn1 = bounded(ep.accept()).await.unwrap();
  assert_eq!(sconn1.shard().get(), 0);
  let srv1 = ::tokio::spawn(async move {
    let ex = sconn1.next_request().await.unwrap().unwrap();
    let _ = ex
      .into_parts()
      .1
      .respond(Response::new(StatusCode::OK).with_body("first"))
      .await;
  });
  let r1 = bounded(cli1.send_request(Request::get("https://localhost/1").unwrap()))
    .await
    .unwrap();
  assert_eq!(r1.into_body().collect(64).await.unwrap(), b"first");
  bounded(srv1).await.unwrap();
  // Wait for NewSessionTicket from shard 0 before closing client 1.
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  cli1.shutdown();
  drop(cli1);
  bounded(cli1_drv).await.unwrap().unwrap();

  let (cli2, cli2_drv) = env.connect_at(c2_addr, c_cfg).await;
  let mut sconn2 = bounded(ep.accept()).await.unwrap();
  assert_eq!(sconn2.shard().get(), 1);
  assert!(
    cli2.info().tls().expect("client tls").is_resumed(),
    "client must observe TLS resumption on shard 1"
  );
  assert!(
    sconn2.info().tls().expect("server tls").is_resumed(),
    "shard 1 must resume the TLS session ticket issued by shard 0"
  );
  let srv2 = ::tokio::spawn(async move {
    let ex = sconn2.next_request().await.unwrap().unwrap();
    let _ = ex
      .into_parts()
      .1
      .respond(Response::new(StatusCode::OK).with_body("resumed"))
      .await;
  });
  let r2 = bounded(cli2.send_request(Request::get("https://localhost/2").unwrap()))
    .await
    .unwrap();
  assert_eq!(r2.into_body().collect(64).await.unwrap(), b"resumed");
  bounded(srv2).await.unwrap();

  cli2.shutdown();
  drop(cli2);
  bounded(cli2_drv).await.unwrap().unwrap();
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  drop(ep);
  for t in drv_tasks {
    bounded(t).await.unwrap();
  }
  env.stop_pump();
}

// ============================================================================
// 7. shutdown_reaches_all
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn shutdown_reaches_all() {
  // Part A: open exchanges on all 4 shards; accept returns None behind the last connection and not
  // before; all are answered; shutdown(None) returns 0.
  {
    let (env, mut ep, drivers) = ShardedSim::start(
      7_010,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| live[(from.port() as usize) % live.len()],
      |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
    );
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(::tokio::spawn).collect();
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);

    // Connect 4 clients, one on each shard 0..4. Accept 3 now, leaving the 4th queued in `accept`.
    let mut clients = Vec::with_capacity(4);
    for shard in 0..4u16 {
      clients.push(
        env
          .connect_at(sim_addr(80, 48_000 + shard), Arc::clone(&c_cfg))
          .await,
      );
    }
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    let mut accepted = Vec::with_capacity(4);
    for _ in 0..3 {
      accepted.push(bounded(ep.accept()).await.expect("first 3 connections"));
    }

    // Start one open exchange on each of the 4 clients (including the 4th still queued in accept).
    let mut req_tasks = Vec::with_capacity(4);
    for (idx, (cli, _)) in clients.iter().enumerate() {
      let c = cli.clone();
      req_tasks.push(::tokio::spawn(async move {
        let r = c
          .send_request(Request::get(&format!("https://localhost/s/{idx}")).unwrap())
          .await
          .expect("open exchange must be answered during shutdown");
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.into_body().collect(64).await.unwrap(), b"answered");
      }));
    }
    ::tokio::time::sleep(Duration::from_millis(40)).await;

    // Begin graceful shutdown while all 4 exchanges are open and connection 4 is still unaccepted.
    let shut_task = ::tokio::spawn({
      let h = handle.clone();
      async move { h.shutdown(None).await }
    });
    ::tokio::time::sleep(Duration::from_millis(20)).await;

    // `accept()` must still yield the 4th connection, and `None` only behind it.
    let fourth = bounded(ep.accept())
      .await
      .expect("4th connection must still come out of accept before None");
    accepted.push(fourth);
    assert!(
      bounded(ep.accept()).await.is_none(),
      "accept must say None behind the last connection"
    );
    let mut shards_seen: Vec<u8> = accepted.iter().map(|c| c.shard().get()).collect();
    shards_seen.sort_unstable();
    assert_eq!(shards_seen, vec![0, 1, 2, 3]);

    // Answer all 4 open exchanges.
    let mut srv_tasks = Vec::with_capacity(4);
    for mut sconn in accepted {
      srv_tasks.push(::tokio::spawn(async move {
        let ex = sconn.next_request().await.unwrap().unwrap();
        let _ = ex
          .into_parts()
          .1
          .respond(Response::new(StatusCode::OK).with_body("answered"))
          .await;
        assert!(sconn.next_request().await.unwrap().is_none());
      }));
    }
    for t in req_tasks {
      bounded(t).await.unwrap();
    }
    for (cli, drv) in clients {
      cli.shutdown();
      drop(cli);
      bounded(drv).await.unwrap().unwrap();
    }
    for t in srv_tasks {
      bounded(t).await.unwrap();
    }
    assert_eq!(bounded(shut_task).await.unwrap(), 0);
    for t in drv_tasks {
      bounded(t).await.unwrap();
    }
    env.stop_pump();
  }

  // Part B: within = Some(Duration::ZERO) returns the sum across all 4 shards (1 + 2 + 3 + 4 = 10).
  {
    let (env, mut ep, drivers) = ShardedSim::start(
      7_011,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| live[(from.port() as usize) % live.len()],
      |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
    );
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(::tokio::spawn).collect();
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);

    let mut live_clients = Vec::new();
    let mut live_sconns = Vec::new();
    for shard in 0..4u16 {
      for k in 0..=(shard as usize) {
        let port = 50_000 + (k as u16) * 4 + shard;
        let pair = env.connect_at(sim_addr(81, port), Arc::clone(&c_cfg)).await;
        let sc = bounded(ep.accept()).await.unwrap();
        assert_eq!(sc.shard().get(), shard as u8);
        live_clients.push(pair);
        live_sconns.push(sc);
      }
    }
    assert_eq!(handle.stats().connections(), 10);

    let cut = bounded(handle.shutdown(Some(Duration::ZERO))).await;
    assert_eq!(
      cut, 10,
      "shutdown(Some(0)) must return the sum of cut connections across all four shards"
    );
    assert!(bounded(ep.accept()).await.is_none());
    for (cli, drv) in live_clients {
      drop(cli);
      let _ = bounded(drv).await;
    }
    drop(live_sconns);
    for t in drv_tasks {
      bounded(t).await.unwrap();
    }
    env.stop_pump();
  }

  // Part C: mixed shard states — shard 0 ended before, shard 1 dropped before first poll,
  // shard 2 live, shard 3 polled for the first time 1 s later: resolves at +1 s, not before.
  {
    let (env, mut ep, mut drivers) = ShardedSim::start(
      7_012,
      4,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |from, live| {
        let want = (from.port() as usize) % 4;
        if live.contains(&want) { want } else { live[0] }
      },
      |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
    );
    let handle = ep.handle();
    let drv3 = drivers.pop().unwrap();
    let drv2 = drivers.pop().unwrap();
    let drv1 = drivers.pop().unwrap();
    let drv0 = drivers.pop().unwrap();

    // Shard 1: dropped before its first poll.
    drop(drv1);

    // Shard 0: runs briefly with 1 client, then ends before shutdown.
    let (drop0_tx, drop0_rx) = ::tokio::sync::oneshot::channel::<()>();
    let drv0_task = ::tokio::spawn(async move {
      ::tokio::select! {
        _ = drv0 => {}
        _ = drop0_rx => {}
      }
    });
    // Shard 2: live.
    let drv2_task = ::tokio::spawn(drv2);

    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let (cli0, cli0_drv) = env.connect_at(sim_addr(82, 52_000), c_cfg).await;
    let sconn0 = bounded(ep.accept()).await.unwrap();
    assert_eq!(sconn0.shard().get(), 0);

    let _ = drop0_tx.send(());
    bounded(drv0_task).await.unwrap();
    drop(cli0);
    let _ = bounded(cli0_drv).await;
    drop(sconn0);

    // Shard 3: polled for the first time 1 second after shutdown begins.
    let drv3_task = ::tokio::spawn(async move {
      ::tokio::time::sleep(Duration::from_secs(1)).await;
      drv3.await;
    });

    let t0 = ::tokio::time::Instant::now();
    let left = bounded(handle.shutdown(None)).await;
    let elapsed = t0.elapsed();
    assert!(
      elapsed >= Duration::from_secs(1),
      "shutdown must wait until shard 3 is polled at +1s, resolved in {elapsed:?}"
    );
    assert_eq!(left, 1, "shutdown must include shard 0's cut connection");
    assert!(bounded(ep.accept()).await.is_none());

    bounded(drv2_task).await.unwrap();
    bounded(drv3_task).await.unwrap();
    env.stop_pump();
  }
}

#[cfg(feature = "tokio")]
#[test]
fn shard_init_panic_does_not_hang_shutdown() {
  let certs = make_certs();
  let s1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
  let s2 = s1.try_clone().unwrap();
  let (mut ep, mut drivers) = ServerEndpoint::new::<crate::tokio::TokioUdp>(
    vec![s1, s2],
    ServerOptions::new(certs.server.clone()),
  )
  .unwrap();
  let handle = ep.handle();
  let d1 = drivers.pop().unwrap();
  let d0 = drivers.pop().unwrap();

  // Build a Tokio runtime WITHOUT `.enable_io()` so `TokioUdp::from_std` panics inside `start()`.
  let rt = ::tokio::runtime::Builder::new_current_thread()
    .enable_time()
    .build()
    .unwrap();
  rt.block_on(async move {
    let h0 = ::tokio::spawn(d0);
    let h1 = ::tokio::spawn(d1);
    assert!(
      h0.await.unwrap_err().is_panic(),
      "shard 0 must panic in start() without I/O"
    );
    assert!(
      h1.await.unwrap_err().is_panic(),
      "shard 1 must panic in start() without I/O"
    );

    let left = ::tokio::time::timeout(Duration::from_secs(3), handle.shutdown(None))
      .await
      .expect("shutdown(None) hung after shards panicked during start()");
    assert_eq!(left, 0);
    let next = ::tokio::time::timeout(Duration::from_secs(3), ep.accept())
      .await
      .expect("accept() hung after shards panicked during start()");
    assert!(next.is_none());
  });
}

#[::tokio::test(start_paused = true)]
async fn shutdown_counts_unread_forwarded_datagrams_as_foreign_dropped() {
  let c_addr = sim_addr(90, 56_000);
  let flood_addr = sim_addr(91, 56_001);
  let (env, mut ep, mut drivers) = ShardedSim::start(
    7_020,
    2,
    Plan::new().with_delay(ONE_WAY..ONE_WAY),
    move |from, live| {
      if from == flood_addr {
        0
      } else if live.contains(&1) {
        1
      } else {
        live[0]
      }
    },
    |c| ServerOptions::new(c.server.clone()).isolate_panics(false),
  );
  let handle = ep.handle();
  let (drv1_pausable, shard1_paused, _shard1_waker) = PausableDriver::new(drivers.pop().unwrap());
  let drv0 = drivers.pop().unwrap();
  let drv0_task = ::tokio::spawn(drv0);
  let (stop1_tx, stop1_rx) = ::tokio::sync::oneshot::channel::<()>();
  let drv1_task = ::tokio::spawn(async move {
    ::tokio::select! {
      _ = drv1_pausable => {}
      _ = stop1_rx => {}
    }
  });

  let srv_task = ::tokio::spawn(async move {
    if let Some(mut sconn) = ep.accept().await {
      assert_eq!(sconn.shard().get(), 1);
      while let Ok(Some(ex)) = sconn.next_request().await {
        let (_req, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      }
    }
  });

  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let (cli, cli_drv) = env.connect_at(c_addr, c_cfg).await;

  {
    let mut w = env.world.lock().unwrap();
    w.endpoints.get_mut(&c_addr).unwrap().record_sent = true;
  }
  let warm = bounded(cli.send_request(Request::get("https://localhost/warm").unwrap()))
    .await
    .unwrap();
  assert_eq!(warm.status(), StatusCode::OK);
  assert_eq!(warm.into_body().collect(64).await.unwrap(), b"ok");

  let sample_datagram = {
    let mut w = env.world.lock().unwrap();
    let slot = w.endpoints.get_mut(&c_addr).unwrap();
    slot.record_sent = false;
    slot
      .sent_log
      .iter()
      .rev()
      .find(|(_, _, bytes)| bytes.first().is_some_and(|b| b & 0x80 == 0) && bytes.len() >= 20)
      .expect("captured 1-RTT datagram")
      .2
      .clone()
  };

  // Pause shard 1 so forwarded datagrams stay unread in shard 1's foreign inbox.
  shard1_paused.store(true, Ordering::Release);
  for _ in 0..5usize {
    sim_send_raw(&env.world, flood_addr, env.server_addr, &sample_datagram);
  }
  ::tokio::time::sleep(Duration::from_millis(80)).await;
  assert_eq!(handle.stats().foreign(), 5);
  assert_eq!(handle.stats().foreign_dropped(), 0);

  // Drop shard 1 while those 5 forwarded datagrams sit unread in its foreign inbox.
  let _ = stop1_tx.send(());
  bounded(drv1_task).await.unwrap();

  assert_eq!(
    handle.stats().foreign_dropped(),
    5,
    "unread forwarded datagrams closed at shard shutdown must count in foreign_dropped"
  );

  drop(cli);
  let _ = bounded(cli_drv).await;
  let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
  bounded(srv_task).await.unwrap();
  bounded(drv0_task).await.unwrap();
  env.stop_pump();
}
