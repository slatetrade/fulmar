//! Pool, path-doubt, proactive quiet-idle, and dial tests for HTTP/3 (`H3<U>`, `Dialing<U>`).

use super::{
  SERVER_NAME, ServerTask, TestCerts, fast_provider, make_certs, make_client_config,
  make_server_config,
  sim::{SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  Admit, ClientConnection, ClientOptions, Connecting, H3, Limits, Never, ServerOptions,
  driver::{
    owner::{Command, Hub, Owner},
    udp::{TokioUdp, sealed::UdpIo},
  },
  engine::{BodyRead, ClientConfig, Code, Engine, Event, Server, ServerConfig, ShardId, StreamKey},
};
use core::{
  future::{Future, poll_fn},
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::{
  Change, ClientPool, DialOptions, Family, LazyTimer, Lease, Protocol, ProxyOptions, Resolve,
  SharedConnection, TlsClient,
};
use fulmar_proto::{
  Body, BodyLength, Bytes, Error, ErrorKind, Origin, Phase, Request, ResponseHead, RetryClass,
  StatusCode, Timeouts, Version,
  pool::{PoolLimits, Shared, Want},
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::Identity,
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use quic_sim::Plan;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::{BTreeMap, HashMap, HashSet, VecDeque},
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
  },
  task::Wake,
  thread,
  time::Instant,
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

const PAUSED_LIMIT: Duration = Duration::from_secs(172_800);

fn sim_addr(last: u8, port: u16) -> SocketAddr {
  SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
}

async fn bounded<F: Future>(fut: F) -> F::Output {
  ::tokio::time::timeout(PAUSED_LIMIT, fut)
    .await
    .expect("test future hung past 1-hour paused timeout")
}

fn take_shared<P: Protocol<Exclusive = Never, Shared = ClientConnection>>(
  lease: Lease<P>,
) -> (ClientConnection, bool) {
  match lease {
    Lease::Shared { connection, reused } => (connection, reused),
    Lease::Exclusive { connection, .. } => match connection {},
  }
}

/// Lightweight std-only async latch.
#[derive(Clone, Default)]
struct Signal(Arc<Mutex<(bool, Vec<Waker>)>>);

impl Signal {
  fn set(&self) {
    let wakers = {
      let mut guard = self.0.lock().unwrap();
      guard.0 = true;
      std::mem::take(&mut guard.1)
    };
    for w in wakers {
      w.wake();
    }
  }

  fn is_set(&self) -> bool {
    self.0.lock().unwrap().0
  }
}

fn block_on_std<F: Future>(fut: F) -> F::Output {
  struct ThreadWake {
    ready: Mutex<bool>,
    cv: Condvar,
  }
  impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
      self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
      let mut guard = self.ready.lock().unwrap();
      *guard = true;
      self.cv.notify_one();
    }
  }
  let state = Arc::new(ThreadWake {
    ready: Mutex::new(false),
    cv: Condvar::new(),
  });
  let waker = Waker::from(Arc::clone(&state));
  let mut cx = Context::from_waker(&waker);
  let mut fut = std::pin::pin!(fut);
  loop {
    match fut.as_mut().poll(&mut cx) {
      Poll::Ready(out) => return out,
      Poll::Pending => {
        let mut guard = state.ready.lock().unwrap();
        while !*guard {
          guard = state.cv.wait(guard).unwrap();
        }
        *guard = false;
      }
    }
  }
}

struct ScriptedResolver {
  addrs: Mutex<VecDeque<io::Result<Vec<SocketAddr>>>>,
  fallback: Vec<SocketAddr>,
  calls: Arc<AtomicUsize>,
  hang: bool,
}

impl ScriptedResolver {
  fn fixed(addrs: Vec<SocketAddr>) -> (Arc<Self>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
      Arc::new(Self {
        addrs: Mutex::new(VecDeque::new()),
        fallback: addrs,
        calls: Arc::clone(&calls),
        hang: false,
      }),
      calls,
    )
  }

  fn sequence(
    seq: Vec<io::Result<Vec<SocketAddr>>>,
    fallback: Vec<SocketAddr>,
  ) -> (Arc<Self>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
      Arc::new(Self {
        addrs: Mutex::new(seq.into()),
        fallback,
        calls: Arc::clone(&calls),
        hang: false,
      }),
      calls,
    )
  }

  fn hanging() -> (Arc<Self>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
      Arc::new(Self {
        addrs: Mutex::new(VecDeque::new()),
        fallback: Vec::new(),
        calls: Arc::clone(&calls),
        hang: true,
      }),
      calls,
    )
  }
}

impl Resolve for ScriptedResolver {
  fn resolve(
    &self,
    _host: &str,
    _port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    self.calls.fetch_add(1, Ordering::SeqCst);
    if self.hang {
      return Box::pin(core::future::pending());
    }
    let next = self
      .addrs
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or_else(|| Ok(self.fallback.clone()));
    Box::pin(std::future::ready(next))
  }
}

/// Allocates unique simulated client sockets bound inside `world` and tracks every bound address.
struct SimSocketPool {
  world: Arc<Mutex<SimWorld>>,
  next_port: AtomicU16,
  bound_addrs: Arc<Mutex<Vec<SocketAddr>>>,
  dial_count: Arc<AtomicUsize>,
  drop_flags: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
  fail_targets: Arc<Mutex<HashMap<SocketAddr, io::ErrorKind>>>,
}

impl SimSocketPool {
  fn new(world: Arc<Mutex<SimWorld>>, base_port: u16) -> Arc<Self> {
    Arc::new(Self {
      world,
      next_port: AtomicU16::new(base_port),
      bound_addrs: Arc::new(Mutex::new(Vec::new())),
      dial_count: Arc::new(AtomicUsize::new(0)),
      drop_flags: Arc::new(Mutex::new(Vec::new())),
      fail_targets: Arc::new(Mutex::new(HashMap::new())),
    })
  }

  fn make_factory(
    self: &Arc<Self>,
  ) -> impl Fn(SocketAddr) -> io::Result<SimSocket> + Send + Sync + 'static {
    let this = Arc::clone(self);
    move |target: SocketAddr| {
      this.dial_count.fetch_add(1, Ordering::SeqCst);
      if let Some(&kind) = this.fail_targets.lock().unwrap().get(&target) {
        return Err(io::Error::from(kind));
      }
      let port = this.next_port.fetch_add(1, Ordering::SeqCst);
      let local = if target.is_ipv6() {
        SocketAddr::from((Ipv6Addr::LOCALHOST, port))
      } else {
        sim_addr(10, port)
      };
      this.bound_addrs.lock().unwrap().push(local);
      let flag = Arc::new(AtomicBool::new(false));
      this.drop_flags.lock().unwrap().push(Arc::clone(&flag));
      Ok(SimSocket::bind(Arc::clone(&this.world), local).with_drop_flag(flag))
    }
  }

  fn last_addr(&self) -> SocketAddr {
    *self
      .bound_addrs
      .lock()
      .unwrap()
      .last()
      .expect("at least one socket")
  }

  fn addr_at(&self, idx: usize) -> SocketAddr {
    self.bound_addrs.lock().unwrap()[idx]
  }
}

type ServerHub = <fulmar_proto::mux::Threads as fulmar_proto::mux::Sharing>::Ref<
  Hub<Server, fulmar_proto::mux::Threads>,
>;

type PathEchoServer = (
  Arc<Mutex<Vec<String>>>,
  Arc<Mutex<Vec<Error>>>,
  Arc<AtomicBool>,
  ::tokio::task::JoinHandle<()>,
);

/// Spawns a simulated `Engine<Server>` with a custom event callback and returns its hub too.
fn spawn_sim_server_hub(
  world: Arc<Mutex<SimWorld>>,
  addr: SocketAddr,
  cfg: Arc<ServerConfig>,
  on_event: impl FnMut(&mut Engine<Server>, &Event, Instant) + Send + 'static,
) -> (ServerHub, Arc<AtomicBool>, ::tokio::task::JoinHandle<()>) {
  let io = SimSocket::bind(world, addr);
  let now = LazyTimer::<TokioRuntime>::now();
  let engine = Engine::<Server>::new(cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
  let owner =
    Owner::<Server, SimUdp, fulmar_proto::mux::Threads>::new_test_server(engine, io, on_event);
  let hub = owner.hub().clone();
  let stop = Arc::new(AtomicBool::new(false));
  let task = ::tokio::spawn(ServerTask::new(owner, Arc::clone(&stop)));
  (hub, stop, task)
}

/// Runs `f` on a simulated server's `Engine<Server>` and wakes its owner loop immediately.
fn run_on_server(hub: &ServerHub, f: impl FnOnce(&mut Engine<Server>, Instant) + Send + 'static) {
  let _ = hub.inbox.push(
    Command::With(Box::new(move |eng, _, now| f(eng, now))),
    None,
  );
}

/// Spawns a simulated `Engine<Server>` with a custom event callback on `world`.
fn spawn_sim_server(
  world: Arc<Mutex<SimWorld>>,
  addr: SocketAddr,
  cfg: Arc<ServerConfig>,
  on_event: impl FnMut(&mut Engine<Server>, &Event, Instant) + Send + 'static,
) -> (Arc<AtomicBool>, ::tokio::task::JoinHandle<()>) {
  let (_, stop, task) = spawn_sim_server_hub(world, addr, cfg, on_event);
  (stop, task)
}

/// Simple simulated echo-or-path server that reads the whole request body before answering with
/// the request path (or echoing the body when non-empty).
fn spawn_path_echo_server(
  world: Arc<Mutex<SimWorld>>,
  addr: SocketAddr,
  cfg: Arc<ServerConfig>,
) -> PathEchoServer {
  let seen = Arc::new(Mutex::new(Vec::new()));
  let seen_bg = Arc::clone(&seen);
  let closed = Arc::new(Mutex::new(Vec::new()));
  let closed_bg = Arc::clone(&closed);

  struct St {
    path: String,
    body: Vec<u8>,
    rx_done: bool,
    tx_done: bool,
  }
  let mut streams: BTreeMap<StreamKey, St> = BTreeMap::new();

  let (stop, task) = spawn_sim_server(world, addr, cfg, move |eng, ev, now| match ev {
    Event::Closed(_, err) => {
      closed_bg.lock().unwrap().push(err.clone());
    }
    Event::Head(key) => {
      if let Some(req) = eng.take_request(*key) {
        let path = req.head().path_and_query().to_owned();
        seen_bg.lock().unwrap().push(path.clone());
        if req.is_end() {
          let payload = Bytes::from(path.into_bytes());
          let head = ResponseHead::new(StatusCode::OK);
          if eng
            .respond(
              now,
              *key,
              &head,
              BodyLength::Exact(payload.len() as u64),
              payload.is_empty(),
            )
            .is_ok()
            && !payload.is_empty()
          {
            let _ = eng.send(now, *key, payload);
            let _ = eng.finish(now, *key, None);
          }
          eng.release(now, *key);
        } else {
          streams.insert(
            *key,
            St {
              path,
              body: Vec::new(),
              rx_done: false,
              tx_done: false,
            },
          );
          if let Some(st) = streams.get_mut(key) {
            let mut chunks = VecDeque::new();
            while let Ok(read) = eng.read_body(now, *key, 64 * 1024, &mut chunks) {
              for c in chunks.drain(..) {
                st.body.extend_from_slice(&c);
              }
              match read {
                BodyRead::More => {}
                BodyRead::Wait => break,
                BodyRead::End => {
                  st.rx_done = true;
                  break;
                }
              }
            }
            if st.rx_done {
              let payload = if st.body.is_empty() {
                Bytes::from(st.path.as_bytes().to_vec())
              } else {
                Bytes::from(std::mem::take(&mut st.body))
              };
              let head = ResponseHead::new(StatusCode::OK);
              if eng
                .respond(
                  now,
                  *key,
                  &head,
                  BodyLength::Exact(payload.len() as u64),
                  payload.is_empty(),
                )
                .is_ok()
                && !payload.is_empty()
              {
                let _ = eng.send(now, *key, payload);
                let _ = eng.finish(now, *key, None);
              }
              st.tx_done = true;
            }
          }
          if streams.get(key).is_some_and(|st| st.tx_done) {
            eng.release(now, *key);
            streams.remove(key);
          }
        }
      }
    }
    Event::Readable(key) => {
      if let Some(st) = streams.get_mut(key) {
        let mut chunks = VecDeque::new();
        while let Ok(read) = eng.read_body(now, *key, 64 * 1024, &mut chunks) {
          for c in chunks.drain(..) {
            st.body.extend_from_slice(&c);
          }
          match read {
            BodyRead::More => {}
            BodyRead::Wait => break,
            BodyRead::End => {
              st.rx_done = true;
              break;
            }
          }
        }
        if st.rx_done && !st.tx_done {
          let payload = if st.body.is_empty() {
            Bytes::from(st.path.as_bytes().to_vec())
          } else {
            Bytes::from(std::mem::take(&mut st.body))
          };
          let head = ResponseHead::new(StatusCode::OK);
          if eng
            .respond(
              now,
              *key,
              &head,
              BodyLength::Exact(payload.len() as u64),
              payload.is_empty(),
            )
            .is_ok()
            && !payload.is_empty()
          {
            let _ = eng.send(now, *key, payload);
            let _ = eng.finish(now, *key, None);
          }
          st.tx_done = true;
        }
      }
      if streams.get(key).is_some_and(|st| st.tx_done) {
        eng.release(now, *key);
        streams.remove(key);
      }
    }
    Event::Failed(key) => {
      let _ = eng.failure(*key);
      eng.release(now, *key);
      streams.remove(key);
    }
    _ => {}
  });

  (seen, closed, stop, task)
}

async fn yield_rounds(n: usize) {
  for _ in 0..n {
    ::tokio::task::yield_now().await;
  }
}

async fn step_paused(ms: u64, rounds: usize) {
  ::tokio::time::sleep(Duration::from_millis(ms)).await;
  yield_rounds(rounds).await;
}

fn make_h3_sim(
  certs: &TestCerts,
  resolver: Arc<dyn Resolve>,
  socks: &Arc<SimSocketPool>,
  options: ClientOptions,
) -> H3<SimUdp> {
  let dial = DialOptions::new()
    .with_tls(TlsClient::from_config(certs.client.clone()))
    .with_resolver(resolver);
  H3::<SimUdp>::new(dial, options)
    .expect("H3::new")
    .with_socket_factory(socks.make_factory())
}

// =========================================================================
// 1-7. Pooled HTTP/2 parity tests on HTTP/3
// =========================================================================

#[::tokio::test(start_paused = true)]
async fn two_hundred_requests_and_a_hundred_streams() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(501, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(
      &certs,
      Limits::server().with_max_request_streams(100),
      Timeouts::server(),
    );

    let received = Arc::new(AtomicUsize::new(0));
    let peak_open = Arc::new(AtomicUsize::new(0));
    let saw_101_while_99 = Arc::new(AtomicBool::new(false));
    let rec_bg = Arc::clone(&received);
    let peak_bg = Arc::clone(&peak_open);
    let saw_bg = Arc::clone(&saw_101_while_99);

    let mut held: VecDeque<(StreamKey, Vec<u8>)> = VecDeque::new();
    let mut waiting_101 = false;

    let (srv_stop, srv_task) =
      spawn_sim_server(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          let n = rec_bg.fetch_add(1, Ordering::SeqCst) + 1;
          let path = req.head().path_and_query().as_bytes().to_vec();
          held.push_back((*key, path));
          peak_bg.fetch_max(held.len(), Ordering::SeqCst);

          if waiting_101 && n == 101 {
            assert!(held.len() >= 50 && held.len() <= 100);
            saw_bg.store(true, Ordering::SeqCst);
            waiting_101 = false;
          }

          let answer = |eng: &mut Engine<Server>, k: StreamKey, body: Vec<u8>| {
            let head = ResponseHead::new(StatusCode::OK);
            let payload = Bytes::from(body);
            if eng
              .respond(
                now,
                k,
                &head,
                BodyLength::Exact(payload.len() as u64),
                false,
              )
              .is_ok()
            {
              let _ = eng.send(now, k, payload);
              let _ = eng.finish(now, k, None);
            }
            eng.release(now, k);
          };

          if n == 100 && !waiting_101 && !saw_bg.load(Ordering::SeqCst) {
            // Answer half of the 100 held streams so quinn-proto replenishes MAX_STREAMS while
            // 50 streams remain open and request #101 enters concurrently.
            for _ in 0..50 {
              if let Some((k, body)) = held.pop_front() {
                answer(eng, k, body);
              }
            }
            waiting_101 = true;
          } else if saw_bg.load(Ordering::SeqCst) {
            while let Some((k, body)) = held.pop_front() {
              answer(eng, k, body);
              if n < 200 && held.len() >= 50 {
                break;
              }
            }
          }
        }
      });

    let socks = SimSocketPool::new(Arc::clone(&world), 20_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let mut tasks = Vec::with_capacity(200);
    for idx in 0..200usize {
      let pool = pool.clone();
      let origin = origin.clone();
      tasks.push(::tokio::spawn(async move {
        let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
        let path = format!("/r/{idx}");
        let resp = conn
          .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
          .await
          .expect("all 200 requests succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect(1024).await.unwrap();
        assert_eq!(body, path.as_bytes());
      }));
    }
    for t in tasks {
      t.await.unwrap();
    }

    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.stats().shared(), 1);
    assert_eq!(received.load(Ordering::SeqCst), 200);
    assert_eq!(peak_open.load(Ordering::SeqCst), 100);
    assert!(saw_101_while_99.load(Ordering::SeqCst));

    drop(pool);
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn a_goaway_under_load() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(502, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);

    // Server 1 allows 40 concurrent streams, sends GOAWAY once 40 arrive, and answers those 40.
    let s1_cfg = make_server_config(
      &certs,
      Limits::server().with_max_request_streams(40),
      Timeouts::server(),
    );
    let served1 = Arc::new(Mutex::new(HashSet::new()));
    let s1_bg = Arc::clone(&served1);
    let mut s1_held: Vec<(StreamKey, String)> = Vec::new();
    let mut s1_shut = false;

    let (s1_stop, s1_task) =
      spawn_sim_server(Arc::clone(&world), s1_addr, s1_cfg, move |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          let path = req.head().path_and_query().to_owned();
          if s1_shut {
            eng.reset(now, *key, Code::REQUEST_REJECTED);
            eng.release(now, *key);
            return;
          }
          s1_held.push((*key, path));
          if s1_held.len() >= 40 {
            s1_shut = true;
            eng.shutdown(now, key.conn());
            for (k, p) in s1_held.drain(..) {
              s1_bg.lock().unwrap().insert(p.clone());
              let head = ResponseHead::new(StatusCode::OK);
              let payload = Bytes::from(p.into_bytes());
              if eng
                .respond(
                  now,
                  k,
                  &head,
                  BodyLength::Exact(payload.len() as u64),
                  false,
                )
                .is_ok()
              {
                let _ = eng.send(now, k, payload);
                let _ = eng.finish(now, k, None);
              }
              eng.release(now, k);
            }
          }
        }
      });

    // Server 2 serves every retried request.
    let s2_cfg = make_server_config(
      &certs,
      Limits::server().with_max_request_streams(200),
      Timeouts::server(),
    );
    let (s2_seen, _, s2_stop, s2_task) =
      spawn_path_echo_server(Arc::clone(&world), s2_addr, s2_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 21_000);
    let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let mut tasks = Vec::with_capacity(200);
    for idx in 0..200usize {
      let pool = pool.clone();
      let origin = origin.clone();
      tasks.push(::tokio::spawn(async move {
        let path = format!("/go/{idx}");
        let req = Request::get(&format!("https://localhost{path}")).unwrap();
        let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
        match conn.send_request(req).await {
          Ok(resp) => {
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect(1024).await.unwrap();
            assert_eq!(body, path.as_bytes());
          }
          Err(send_err) => {
            assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
            let (_, maybe_req) = send_err.into_parts();
            let retry_req = *maybe_req.expect("Unprocessed failure must return Request");
            let (conn2, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
            let resp = conn2
              .send_request(retry_req)
              .await
              .expect("retried request succeeds");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect(1024).await.unwrap();
            assert_eq!(body, path.as_bytes());
          }
        }
      }));
    }
    for t in tasks {
      t.await.unwrap();
    }

    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
    let set1 = served1.lock().unwrap().clone();
    let set2: HashSet<String> = s2_seen.lock().unwrap().iter().cloned().collect();
    assert!(!set1.is_empty());
    assert!(!set2.is_empty());
    assert!(set1.is_disjoint(&set2), "no request may be served twice");
    assert_eq!(set1.len() + set2.len(), 200);

    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn a_connection_that_dies_while_idle() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(503, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);
    let s3_addr = sim_addr(3, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());

    // Server 1 answers 1 request then aborts when signalled.
    let kill_s1 = Arc::new(AtomicBool::new(false));
    let kill_s1_bg = Arc::clone(&kill_s1);
    let s1_conn = Arc::new(Mutex::new(None));
    let s1_conn_bg = Arc::clone(&s1_conn);
    let (s1_stop, s1_task) = spawn_sim_server(
      Arc::clone(&world),
      s1_addr,
      s_cfg.clone(),
      move |eng, ev, now| match ev {
        Event::Connected(cid) => {
          *s1_conn_bg.lock().unwrap() = Some(*cid);
        }
        Event::Head(key) => {
          if let Some(req) = eng.take_request(*key) {
            let path = req.head().path_and_query().as_bytes().to_vec();
            let head = ResponseHead::new(StatusCode::OK);
            let payload = Bytes::from(path);
            let _ = eng.respond(
              now,
              *key,
              &head,
              BodyLength::Exact(payload.len() as u64),
              false,
            );
            let _ = eng.send(now, *key, payload);
            let _ = eng.finish(now, *key, None);
            eng.release(now, *key);
          }
          if kill_s1_bg.load(Ordering::Acquire)
            && let Some(cid) = *s1_conn_bg.lock().unwrap()
          {
            eng.abort(now, cid, Code::NO_ERROR);
          }
        }
        _ => {}
      },
    );

    // Server 2 answers 1 request, then its idle timeout kills it silently (or network drops).
    let (s2_seen, _, s2_stop, s2_task) =
      spawn_path_echo_server(Arc::clone(&world), s2_addr, s_cfg.clone());
    let (_, _, s3_stop, s3_task) = spawn_path_echo_server(Arc::clone(&world), s3_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 22_000);
    let (resolver, _) =
      ScriptedResolver::sequence(vec![Ok(vec![s1_addr]), Ok(vec![s2_addr])], vec![s3_addr]);
    let h3 = make_h3_sim(
      &certs,
      resolver,
      &socks,
      ClientOptions::default()
        .with_timeouts(Timeouts::client().with_idle(Some(Duration::from_secs(5))))
        .with_keep_alive(None),
    );
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Connection 1 serves /1, then dies silently via idle/quiet timeout while idle.
    let (conn1, reused1) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused1);
    let resp = conn1
      .send_request(Request::get("https://localhost/1").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"/1");
    drop(conn1);
    assert_eq!(pool.stats().shared(), 1);

    // Advance past quiet (3 s) + QUIC drain so conn 1 ends while idle.
    kill_s1.store(true, Ordering::Release);
    for _ in 0..40 {
      if pool.stats().shared() == 0 && pool.stats().draining() == 0 {
        break;
      }
      step_paused(200, 10).await;
    }
    assert_eq!(pool.stats().shared(), 0);
    assert_eq!(pool.stats().draining(), 0);

    // Next checkout dials connection 2.
    let (conn2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused2);
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
    let resp2 = conn2
      .send_request(Request::get("https://localhost/2").unwrap())
      .await
      .unwrap();
    assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"/2");
    assert_eq!(s2_seen.lock().unwrap().len(), 1);

    // Let connection 2 stay idle for > 1 s (was_idle threshold), then kill server 2 and send a
    // request on idle conn 2 as the peer vanishes.
    step_paused(1_200, 10).await;
    s2_stop.store(true, Ordering::Release);
    s2_task.abort();
    {
      let mut w = world.lock().unwrap();
      if let Some(slot) = w.endpoints.get_mut(&socks.last_addr()) {
        slot.drop_outgoing_after = Some(0);
      }
    }
    let err = conn2
      .send_request(Request::get("https://localhost/race").unwrap())
      .await
      .expect_err("request on dead idle conn must fail");
    assert!(
      matches!(
        err.error().retry_class(),
        RetryClass::IdleClosed | RetryClass::Unprocessed
      ),
      "expected IdleClosed or Unprocessed, got {:?}",
      err.error().retry_class()
    );
    drop(conn2);

    for _ in 0..40 {
      if pool.stats().shared() == 0 && pool.stats().draining() == 0 {
        break;
      }
      step_paused(100, 10).await;
    }

    // Next checkout dials connection 3 and succeeds.
    let (conn3, reused3) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused3);
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 3);
    let resp3 = conn3
      .send_request(Request::get("https://localhost/3").unwrap())
      .await
      .unwrap();
    assert_eq!(resp3.into_body().collect(64).await.unwrap(), b"/3");

    drop(conn3);
    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s3_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s3_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn two_connections() {
  bounded(async {
    let certs = make_certs();
    let origin = Origin::parse("https://localhost:443").unwrap();
    let limits = PoolLimits::default().with_max_shared_per_origin(2);

    // Part A: max_shared_per_origin = 2 -> second connection dialled when first is full.
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(504, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s1_addr = sim_addr(1, 443);
      let s2_addr = sim_addr(2, 443);

      let s1_held_count = Arc::new(AtomicUsize::new(0));
      let s1_held_bg = Arc::clone(&s1_held_count);
      let held = Arc::new(Mutex::new(Vec::<(StreamKey, String)>::new()));
      let held_bg = Arc::clone(&held);

      let s1_cfg = make_server_config(
        &certs,
        Limits::server().with_max_request_streams(2),
        Timeouts::server(),
      );
      let (s1_hub, s1_stop, s1_task) =
        spawn_sim_server_hub(Arc::clone(&world), s1_addr, s1_cfg, move |eng, ev, now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
          {
            let path = req.head().path_and_query().to_owned();
            let mut h = held_bg.lock().unwrap();
            h.push((*key, path));
            s1_held_bg.store(h.len(), Ordering::SeqCst);
            let _ = now;
          }
        });

      let s2_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
      let (s2_seen, _, s2_stop, s2_task) =
        spawn_path_echo_server(Arc::clone(&world), s2_addr, s2_cfg);

      let socks = SimSocketPool::new(Arc::clone(&world), 23_000);
      let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, limits, &Timeouts::client());

      let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());

      let c1a = conn1.clone();
      let req1 = ::tokio::spawn(async move {
        let r = c1a
          .send_request(Request::get("https://localhost/a").unwrap())
          .await
          .unwrap();
        r.into_body().collect(64).await.unwrap()
      });
      let c1b = conn1.clone();
      let req2 = ::tokio::spawn(async move {
        let r = c1b
          .send_request(Request::get("https://localhost/b").unwrap())
          .await
          .unwrap();
        r.into_body().collect(64).await.unwrap()
      });
      for _ in 0..80 {
        if s1_held_count.load(Ordering::SeqCst) == 2 && conn1.free_streams() == 0 {
          break;
        }
        step_paused(5, 5).await;
      }
      assert_eq!(conn1.free_streams(), 0);

      let (conn2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      assert!(!reused2);
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
      let r3 = conn2
        .send_request(Request::get("https://localhost/c").unwrap())
        .await
        .unwrap();
      assert_eq!(r3.into_body().collect(64).await.unwrap(), b"/c");
      assert_eq!(s2_seen.lock().unwrap().len(), 1);
      assert_eq!(pool.stats().shared(), 2);

      let held_flush = Arc::clone(&held);
      run_on_server(&s1_hub, move |eng, now| {
        for (k, p) in held_flush.lock().unwrap().drain(..) {
          let payload = Bytes::from(format!("s1:{p}").into_bytes());
          let head = ResponseHead::new(StatusCode::OK);
          let _ = eng.respond(
            now,
            k,
            &head,
            BodyLength::Exact(payload.len() as u64),
            false,
          );
          let _ = eng.send(now, k, payload);
          let _ = eng.finish(now, k, None);
          eng.release(now, k);
        }
      });
      assert_eq!(req1.await.unwrap(), b"s1:/a");
      assert_eq!(req2.await.unwrap(), b"s1:/b");

      drop(conn1);
      drop(conn2);
      drop(pool);
      s1_stop.store(true, Ordering::Release);
      s2_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      s1_task.abort();
      s2_task.abort();
      pump_task.abort();
    }

    // Part B: second dial fails -> everyone waiting falls back into open first connection.
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(505, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s1_addr = sim_addr(1, 443);
      let dead_addr = sim_addr(9, 443);

      let release_s1 = Signal::default();
      let rel_bg = release_s1.clone();
      let s1_held_count = Arc::new(AtomicUsize::new(0));
      let s1_held_bg = Arc::clone(&s1_held_count);
      let s1_served = Arc::new(AtomicUsize::new(0));
      let s1_served_bg = Arc::clone(&s1_served);
      let held = Arc::new(Mutex::new(Vec::<(StreamKey, String)>::new()));
      let held_bg = Arc::clone(&held);

      let s1_cfg = make_server_config(
        &certs,
        Limits::server().with_max_request_streams(2),
        Timeouts::server(),
      );
      let (s1_hub, s1_stop, s1_task) =
        spawn_sim_server_hub(Arc::clone(&world), s1_addr, s1_cfg, move |eng, ev, now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
          {
            let path = req.head().path_and_query().to_owned();
            if rel_bg.is_set() {
              s1_served_bg.fetch_add(1, Ordering::SeqCst);
              let payload = Bytes::from(path.into_bytes());
              let head = ResponseHead::new(StatusCode::OK);
              let _ = eng.respond(
                now,
                *key,
                &head,
                BodyLength::Exact(payload.len() as u64),
                false,
              );
              let _ = eng.send(now, *key, payload);
              let _ = eng.finish(now, *key, None);
              eng.release(now, *key);
            } else {
              let mut h = held_bg.lock().unwrap();
              h.push((*key, path));
              s1_held_bg.store(h.len(), Ordering::SeqCst);
            }
          }
        });

      let socks = SimSocketPool::new(Arc::clone(&world), 24_000);
      let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![dead_addr]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs.client.clone()))
        .with_resolver(resolver)
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_millis(50))));
      let opts = ClientOptions::default()
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_millis(50))));
      let h3 = H3::<SimUdp>::new(dial, opts)
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, limits, &Timeouts::client());

      let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());

      let c1a = conn1.clone();
      let req1 = ::tokio::spawn(async move {
        let r = c1a
          .send_request(Request::get("https://localhost/h1").unwrap())
          .await
          .unwrap();
        r.into_body().collect(64).await.unwrap()
      });
      let c1b = conn1.clone();
      let req2 = ::tokio::spawn(async move {
        let r = c1b
          .send_request(Request::get("https://localhost/h2").unwrap())
          .await
          .unwrap();
        r.into_body().collect(64).await.unwrap()
      });
      for _ in 0..80 {
        if s1_held_count.load(Ordering::SeqCst) == 2 && conn1.free_streams() == 0 {
          break;
        }
        step_paused(5, 5).await;
      }
      assert_eq!(conn1.free_streams(), 0);

      let mut extra = Vec::with_capacity(5);
      for idx in 0..5usize {
        let pool = pool.clone();
        let origin = origin.clone();
        extra.push(::tokio::spawn(async move {
          let (c, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
          let path = format!("/q/{idx}");
          let r = c
            .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
            .await
            .unwrap();
          assert_eq!(r.into_body().collect(64).await.unwrap(), path.as_bytes());
        }));
      }

      step_paused(60, 20).await;
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);

      release_s1.set();
      let held_flush = Arc::clone(&held);
      let served_flush = Arc::clone(&s1_served);
      run_on_server(&s1_hub, move |eng, now| {
        for (k, p) in held_flush.lock().unwrap().drain(..) {
          served_flush.fetch_add(1, Ordering::SeqCst);
          let payload = Bytes::from(p.into_bytes());
          let head = ResponseHead::new(StatusCode::OK);
          let _ = eng.respond(
            now,
            k,
            &head,
            BodyLength::Exact(payload.len() as u64),
            false,
          );
          let _ = eng.send(now, k, payload);
          let _ = eng.finish(now, k, None);
          eng.release(now, k);
        }
      });
      assert_eq!(req1.await.unwrap(), b"/h1");
      assert_eq!(req2.await.unwrap(), b"/h2");
      for h in extra {
        h.await.unwrap();
      }
      assert_eq!(s1_served.load(Ordering::SeqCst), 7);

      drop(conn1);
      drop(pool);
      s1_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      s1_task.abort();
      pump_task.abort();
    }
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn an_old_connection_drains() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(506, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);

    let part1 = vec![b'A'; 4096];
    let part2 = vec![b'B'; 8192];
    let p1_srv = part1.clone();
    let p2_srv = part2.clone();
    let long_key = Arc::new(Mutex::new(None::<StreamKey>));
    let long_key_bg = Arc::clone(&long_key);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (s1_hub, s1_stop, s1_task) = spawn_sim_server_hub(
      Arc::clone(&world),
      s1_addr,
      s_cfg.clone(),
      move |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          if req.head().path_and_query() == "/long" {
            let head = ResponseHead::new(StatusCode::OK);
            let _ = eng.respond(now, *key, &head, BodyLength::Unknown, false);
            let _ = eng.send(now, *key, Bytes::from(p1_srv.clone()));
            eng.shutdown(now, key.conn());
            *long_key_bg.lock().unwrap() = Some(*key);
          } else {
            eng.reset(now, *key, Code::REQUEST_REJECTED);
            eng.release(now, *key);
          }
        }
      },
    );

    let (s2_seen, _, s2_stop, s2_task) = spawn_path_echo_server(Arc::clone(&world), s2_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 25_000);
    let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let long_resp = conn1
      .send_request(Request::get("https://localhost/long").unwrap())
      .await
      .unwrap();
    let mut long_body = long_resp.into_body();
    let mut got = Vec::new();
    while got.len() < part1.len() {
      let chunk = long_body.data().await.expect("part1").unwrap();
      got.extend_from_slice(&chunk);
    }
    assert_eq!(got, part1);

    for _ in 0..40 {
      if pool.stats().draining() == 1 {
        break;
      }
      step_paused(5, 10).await;
    }
    assert_eq!(pool.stats().draining(), 1);
    assert_eq!(pool.stats().shared(), 0);

    for i in 0..5usize {
      let (conn2, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let path = format!("/new/{i}");
      let resp = conn2
        .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), path.as_bytes());
    }
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
    assert_eq!(s2_seen.lock().unwrap().len(), 5);
    assert_eq!(pool.stats().draining(), 1);
    assert_eq!(pool.stats().shared(), 1);

    let long_key_fin = Arc::clone(&long_key);
    run_on_server(&s1_hub, move |eng, now| {
      if let Some(k) = long_key_fin.lock().unwrap().take() {
        let _ = eng.send(now, k, Bytes::from(p2_srv));
        let _ = eng.finish(now, k, None);
        eng.release(now, k);
      }
    });
    while let Some(chunk) = long_body.data().await {
      got.extend_from_slice(&chunk.unwrap());
    }
    let mut expected = part1;
    expected.extend_from_slice(&part2);
    assert_eq!(got, expected);

    drop(long_body);
    drop(conn1);

    for _ in 0..60 {
      if pool.stats().draining() == 0 {
        break;
      }
      step_paused(50, 10).await;
    }
    assert_eq!(pool.stats().draining(), 0);
    assert_eq!(pool.stats().shared(), 1);

    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn the_last_handle_ends_the_connection() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(507, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (_, closed, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 26_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let r1 = conn
      .send_request(Request::get("https://localhost/1").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"/1");

    // Dropping the pool leaves the checked-out handle usable.
    drop(pool);
    let r2 = conn
      .send_request(Request::get("https://localhost/2").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"/2");

    // Dropping the last handle must close gracefully with CONNECTION_CLOSE(0x0100).
    drop(conn);
    for _ in 0..40 {
      if !closed.lock().unwrap().is_empty() {
        break;
      }
      step_paused(25, 10).await;
    }
    let errs = closed.lock().unwrap();
    assert!(
      errs
        .iter()
        .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get())),
      "server must observe CONNECTION_CLOSE(0x0100), saw {errs:?}"
    );

    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[test]
fn a_runtime_that_goes_away() {
  let certs = make_certs();
  let s_cfg = make_server_config(
    &certs,
    Limits::server().with_max_request_streams(200),
    Timeouts::server(),
  );

  // Real loopback UDP server on its own OS thread holding requests open.
  let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  std_sock.set_nonblocking(true).unwrap();
  let server_addr = std_sock.local_addr().unwrap();
  let received_streams = Arc::new(AtomicUsize::new(0));
  let received_bg = Arc::clone(&received_streams);
  let stop_server = Arc::new(AtomicBool::new(false));
  let stop_bg = Arc::clone(&stop_server);

  let server_thread = thread::spawn(move || {
    let mut eng = Engine::<Server>::new(s_cfg, ShardId::new(0), true, Instant::now()).unwrap();
    let mut rx = vec![0u8; 65_535];
    let mut tx_buf = Vec::with_capacity(4096);
    while !stop_bg.load(Ordering::Acquire) {
      let now = Instant::now();
      while let Some(tx) = eng.poll_transmit(now, 1, &mut tx_buf) {
        let _ = std_sock.send_to(&tx_buf, tx.destination());
      }
      while let Some(ev) = eng.poll_event() {
        if let Event::Head(key) = ev
          && eng.take_request(key).is_some()
        {
          received_bg.fetch_add(1, Ordering::SeqCst);
        }
      }
      match std_sock.recv_from(&mut rx) {
        Ok((n, from)) => {
          let meta = crate::engine::RecvMeta::new(from);
          eng.handle_datagrams(Instant::now(), &meta, &rx[..n]);
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
          if eng.poll_timeout().is_some_and(|at| at <= Instant::now()) {
            eng.handle_timeout(Instant::now());
          }
          thread::sleep(Duration::from_millis(1));
        }
        Err(_) => break,
      }
    }
  });

  let rt = ::tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .expect("dedicated runtime");

  let conn = rt.block_on(async {
    let (resolver, _) = ScriptedResolver::fixed(vec![server_addr]);
    let dial = DialOptions::new()
      .with_tls(TlsClient::from_config(certs.client.clone()))
      .with_resolver(resolver);
    let h3 = H3::<TokioUdp>::new(dial, ClientOptions::default()).unwrap();
    let pool =
      ClientPool::<TokioRuntime, H3<TokioUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse(&format!("https://localhost:{}", server_addr.port())).unwrap();
    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    conn
  });

  let mut threads = Vec::with_capacity(100);
  for idx in 0..100usize {
    let conn = conn.clone();
    let port = server_addr.port();
    threads.push(thread::spawn(move || {
      let req = Request::get(&format!("https://localhost:{port}/wait/{idx}")).unwrap();
      block_on_std(conn.send_request(req))
    }));
  }

  let deadline = Instant::now() + Duration::from_secs(10);
  while received_streams.load(Ordering::SeqCst) < 100 {
    assert!(
      Instant::now() < deadline,
      "timed out waiting for 100 requests (saw {})",
      received_streams.load(Ordering::SeqCst)
    );
    thread::sleep(Duration::from_millis(5));
  }

  // Drop the runtime while all 100 plain OS threads wait.
  drop(rt);

  for (idx, handle) in threads.into_iter().enumerate() {
    let res = handle.join().expect("plain thread must not panic");
    let Err(send_err) = res else {
      panic!("request {idx} must fail when runtime shuts down");
    };
    assert_eq!(send_err.error().kind(), ErrorKind::Closed);
  }

  drop(conn);
  stop_server.store(true, Ordering::Release);
  server_thread.join().expect("server thread");
}

// =========================================================================
// 8-12. Path suspicion, doubt, ICMP, and old packets
// =========================================================================

#[::tokio::test(start_paused = true)]
async fn a_path_that_comes_back() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(508, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(5)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);

    // Server 1 allows 10 streams, holds requests until release_s1 is set, and counts every path.
    let release_s1 = Signal::default();
    let rel_bg = release_s1.clone();
    let s1_counts = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    let s1_counts_bg = Arc::clone(&s1_counts);
    let s1_held = Arc::new(Mutex::new(Vec::<(StreamKey, String)>::new()));
    let s1_held_bg = Arc::clone(&s1_held);

    let s1_cfg = make_server_config(
      &certs,
      Limits::server().with_max_request_streams(10),
      Timeouts::server(),
    );
    let (s1_hub, s1_stop, s1_task) =
      spawn_sim_server_hub(Arc::clone(&world), s1_addr, s1_cfg, move |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          let path = req.head().path_and_query().to_owned();
          if path == "/after" {
            let payload = Bytes::from(path.into_bytes());
            let head = ResponseHead::new(StatusCode::OK);
            let _ = eng.respond(
              now,
              *key,
              &head,
              BodyLength::Exact(payload.len() as u64),
              false,
            );
            let _ = eng.send(now, *key, payload);
            let _ = eng.finish(now, *key, None);
            eng.release(now, *key);
          } else {
            *s1_counts_bg
              .lock()
              .unwrap()
              .entry(path.clone())
              .or_insert(0) += 1;
            s1_held_bg.lock().unwrap().push((*key, path));
          }
        }
        if rel_bg.is_set() {
          let pending: Vec<(StreamKey, String)> = s1_held_bg.lock().unwrap().drain(..).collect();
          for (k, p) in pending {
            let payload = Bytes::from(p.into_bytes());
            let head = ResponseHead::new(StatusCode::OK);
            let _ = eng.respond(
              now,
              k,
              &head,
              BodyLength::Exact(payload.len() as u64),
              false,
            );
            let _ = eng.send(now, k, payload);
            let _ = eng.finish(now, k, None);
            eng.release(now, k);
          }
        }
      });

    let s2_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (s2_seen, _, s2_stop, s2_task) =
      spawn_path_echo_server(Arc::clone(&world), s2_addr, s2_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 27_000);
    let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Dial conn 1 with all 10 initial streams free.
    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let c1_addr = socks.last_addr();

    // Open first 9 requests and wait until server 1 sees all 9.
    let mut first_ten = Vec::new();
    for i in 0..9usize {
      let c = conn1.clone();
      first_ten.push(::tokio::spawn(async move {
        let path = format!("/first/{i}");
        let r = c
          .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
          .await
          .expect("open request must survive path doubt");
        let body = r.into_body().collect(64).await.unwrap();
        assert_eq!(body, path.as_bytes());
      }));
    }
    for _ in 0..80 {
      if s1_counts.lock().unwrap().len() == 9 && conn1.free_streams() == 1 {
        break;
      }
      step_paused(5, 5).await;
    }
    assert_eq!(s1_counts.lock().unwrap().len(), 9);
    assert_eq!(conn1.free_streams(), 1);

    // Refuse EVERY send on conn 1 starting from the send carrying the 10th request!
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c1_addr)
      .unwrap()
      .refuse_every = Some(1);

    // Submit the 10th request (opens onto stream 10!) AND 5 waiting requests (wait_queue).
    {
      let c = conn1.clone();
      first_ten.push(::tokio::spawn(async move {
        let r = c
          .send_request(Request::get("https://localhost/first/9").unwrap())
          .await
          .expect("10th request was opened and must survive path doubt");
        let body = r.into_body().collect(64).await.unwrap();
        assert_eq!(body, b"/first/9");
      }));
    }
    let mut waiting_five = Vec::new();
    for i in 0..5usize {
      let c = conn1.clone();
      waiting_five.push(::tokio::spawn(async move {
        let path = format!("/wait/{i}");
        c.send_request(Request::get(&format!("https://localhost{path}")).unwrap())
          .await
      }));
    }

    // All 5 waiting requests must come back AT ONCE as Closed, Unprocessed, no code.
    let mut returned_reqs = Vec::new();
    for h in waiting_five {
      let err = h
        .await
        .unwrap()
        .expect_err("waiting request must come back on doubt");
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert_eq!(err.error().code(), None);
      assert!(!conn1.is_open(), "is_open must be false while in doubt");
      let (_, req) = err.into_parts();
      returned_reqs.push(*req.expect("returned Request"));
    }

    // 5 new requests directly on conn 1 also come back immediately as Closed, Unprocessed, no code.
    for i in 0..5usize {
      let path = format!("/new/{i}");
      let err = conn1
        .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
        .await
        .expect_err("new request in doubt must be refused");
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert_eq!(err.error().code(), None);
      let (_, req) = err.into_parts();
      returned_reqs.push(*req.expect("returned Request"));
    }

    // Through the pool, all 10 (5 waiting + 5 new) are answered over a second connection!
    for req in returned_reqs {
      let expected = req.head().path_and_query().as_bytes().to_vec();
      let (conn2, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let r = conn2.send_request(req).await.expect("answered on conn 2");
      assert_eq!(r.into_body().collect(64).await.unwrap(), expected);
    }
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
    assert_eq!(s2_seen.lock().unwrap().len(), 10);

    // Keep refusing sends for 3 s, then restore conn 1's path and let server 1 answer!
    step_paused(3_000, 10).await;
    assert!(!conn1.is_open());

    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c1_addr)
      .unwrap()
      .refuse_every = None;
    release_s1.set();
    let s1_held_flush = Arc::clone(&s1_held);
    run_on_server(&s1_hub, move |eng, now| {
      let pending: Vec<(StreamKey, String)> = s1_held_flush.lock().unwrap().drain(..).collect();
      for (k, p) in pending {
        let payload = Bytes::from(p.into_bytes());
        let head = ResponseHead::new(StatusCode::OK);
        let _ = eng.respond(
          now,
          k,
          &head,
          BodyLength::Exact(payload.len() as u64),
          false,
        );
        let _ = eng.send(now, k, payload);
        let _ = eng.finish(now, k, None);
        eng.release(now, k);
      }
    });

    for t in first_ten {
      t.await.unwrap();
    }

    // Wait for conn 1 to say Open again!
    for _ in 0..60 {
      if conn1.is_open() {
        break;
      }
      step_paused(20, 10).await;
    }
    assert!(
      conn1.is_open(),
      "conn 1 must become Open again once path recovers"
    );

    // Verify server 1 saw each of the first 10 requests ONCE, and conn 1 takes requests again
    // (catches storing refusal permanently for a doubt!).
    {
      let counts = s1_counts.lock().unwrap();
      assert_eq!(counts.len(), 10, "server 1 must have seen all 10 requests");
      for (path, &cnt) in counts.iter() {
        assert_eq!(cnt, 1, "server 1 saw {path} {cnt} times");
      }
    }
    let after = conn1
      .send_request(Request::get("https://localhost/after").unwrap())
      .await
      .expect("conn 1 must accept requests again after recovery");
    assert_eq!(after.into_body().collect(64).await.unwrap(), b"/after");

    drop(conn1);
    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn one_refused_send() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(509, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(5)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let release_held = Signal::default();
    let rel_bg = release_held.clone();
    let held_count = Arc::new(AtomicUsize::new(0));
    let held_bg = Arc::clone(&held_count);
    let held = Arc::new(Mutex::new(Vec::<(StreamKey, String)>::new()));
    let held_srv = Arc::clone(&held);
    let mut upload_streams: BTreeMap<StreamKey, usize> = BTreeMap::new();

    let s_cfg = make_server_config(
      &certs,
      Limits::server()
        .with_max_request_streams(100)
        .with_stream_window(4 * 1024 * 1024)
        .with_connection_window(16 * 1024 * 1024),
      Timeouts::server(),
    );
    let (srv_hub, srv_stop, srv_task) =
      spawn_sim_server_hub(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, now| {
        match ev {
          Event::Head(key) => {
            if let Some(req) = eng.take_request(*key) {
              let path = req.head().path_and_query().to_owned();
              if path.starts_with("/upload") {
                upload_streams.insert(*key, 0);
                let mut chunks = VecDeque::new();
                while let Ok(read) = eng.read_body(now, *key, 64 * 1024, &mut chunks) {
                  for c in chunks.drain(..) {
                    *upload_streams.get_mut(key).unwrap() += c.len();
                  }
                  match read {
                    BodyRead::More => {}
                    BodyRead::Wait => break,
                    BodyRead::End => {
                      let total = upload_streams.remove(key).unwrap_or(0);
                      let payload = Bytes::from(total.to_string().into_bytes());
                      let head = ResponseHead::new(StatusCode::OK);
                      let _ = eng.respond(
                        now,
                        *key,
                        &head,
                        BodyLength::Exact(payload.len() as u64),
                        false,
                      );
                      let _ = eng.send(now, *key, payload);
                      let _ = eng.finish(now, *key, None);
                      eng.release(now, *key);
                      break;
                    }
                  }
                }
              } else if path == "/ok" || rel_bg.is_set() {
                let payload = Bytes::from(path.into_bytes());
                let head = ResponseHead::new(StatusCode::OK);
                let _ = eng.respond(
                  now,
                  *key,
                  &head,
                  BodyLength::Exact(payload.len() as u64),
                  false,
                );
                let _ = eng.send(now, *key, payload);
                let _ = eng.finish(now, *key, None);
                eng.release(now, *key);
              } else {
                let mut guard = held_srv.lock().unwrap();
                guard.push((*key, path));
                held_bg.store(guard.len(), Ordering::SeqCst);
              }
            }
          }
          Event::Readable(key) if upload_streams.contains_key(key) => {
            let mut chunks = VecDeque::new();
            while let Ok(read) = eng.read_body(now, *key, 64 * 1024, &mut chunks) {
              for c in chunks.drain(..) {
                *upload_streams.get_mut(key).unwrap() += c.len();
              }
              match read {
                BodyRead::More => {}
                BodyRead::Wait => break,
                BodyRead::End => {
                  let total = upload_streams.remove(key).unwrap_or(0);
                  let payload = Bytes::from(total.to_string().into_bytes());
                  let head = ResponseHead::new(StatusCode::OK);
                  let _ = eng.respond(
                    now,
                    *key,
                    &head,
                    BodyLength::Exact(payload.len() as u64),
                    false,
                  );
                  let _ = eng.send(now, *key, payload);
                  let _ = eng.finish(now, *key, None);
                  eng.release(now, *key);
                  break;
                }
              }
            }
          }
          _ => {}
        }
        if rel_bg.is_set() {
          let pending: Vec<(StreamKey, String)> = held_srv.lock().unwrap().drain(..).collect();
          for (k, p) in pending {
            let payload = Bytes::from(p.into_bytes());
            let head = ResponseHead::new(StatusCode::OK);
            let _ = eng.respond(
              now,
              k,
              &head,
              BodyLength::Exact(payload.len() as u64),
              false,
            );
            let _ = eng.send(now, k, payload);
            let _ = eng.finish(now, k, None);
            eng.release(now, k);
          }
        }
      });

    let socks = SimSocketPool::new(Arc::clone(&world), 28_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(
      &certs,
      resolver,
      &socks,
      ClientOptions::default().with_limits(
        Limits::client()
          .with_stream_window(4 * 1024 * 1024)
          .with_connection_window(16 * 1024 * 1024)
          .with_send_window(8 * 1024 * 1024),
      ),
    );
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let c_addr = socks.last_addr();

    // 100 open + 5 waiting, inject ONE refused send of each of the 4 Local kinds.
    let mut tasks = Vec::with_capacity(105);
    for i in 0..105usize {
      let c = conn.clone();
      tasks.push(::tokio::spawn(async move {
        let path = format!("/h/{i}");
        let r = c
          .send_request(Request::get(&format!("https://localhost{path}")).unwrap())
          .await
          .expect("single refused send must not fail any request");
        assert_eq!(r.into_body().collect(64).await.unwrap(), path.as_bytes());
      }));
    }
    for _ in 0..80 {
      if held_count.load(Ordering::SeqCst) == 100 && conn.queued() == 5 {
        break;
      }
      step_paused(5, 5).await;
    }
    assert_eq!(held_count.load(Ordering::SeqCst), 100);
    assert_eq!(conn.queued(), 5);

    for kind in [
      io::ErrorKind::NetworkUnreachable,
      io::ErrorKind::HostUnreachable,
      io::ErrorKind::AddrNotAvailable,
      io::ErrorKind::PermissionDenied,
    ] {
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Error(io::Error::from(kind)));
      // Trigger a real send (QUIC PING) so the single fault hits, then wait for PING ACK to clear suspicion.
      assert!(conn.with_engine(|eng, cid, _| eng.test_ping(cid)));
      step_paused(60, 15).await;
      assert!(
        world
          .lock()
          .unwrap()
          .endpoints
          .get(&c_addr)
          .unwrap()
          .scripted_send_faults
          .is_empty(),
        "scripted send fault {kind:?} must have been hit"
      );
      assert!(
        conn.is_open(),
        "is_open must remain true after one {kind:?}"
      );
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
    }

    release_held.set();
    let held_flush = Arc::clone(&held);
    run_on_server(&srv_hub, move |eng, now| {
      let pending: Vec<(StreamKey, String)> = held_flush.lock().unwrap().drain(..).collect();
      for (k, p) in pending {
        let payload = Bytes::from(p.into_bytes());
        let head = ResponseHead::new(StatusCode::OK);
        let _ = eng.respond(
          now,
          k,
          &head,
          BodyLength::Exact(payload.len() as u64),
          false,
        );
        let _ = eng.send(now, k, payload);
        let _ = eng.finish(now, k, None);
        eng.release(now, k);
      }
    });
    for t in tasks {
      t.await.unwrap();
    }
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);

    // 1 MB upload with every 10th send refused -> completes cleanly, stays open, no new dial!
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c_addr)
      .unwrap()
      .refuse_every = Some(10);
    let payload = vec![0x42u8; 1024 * 1024];
    let upload_req = Request::post("https://localhost/upload")
      .unwrap()
      .with_body(Body::from(payload));
    let up_resp = {
      let up_fut = conn.send_request(upload_req);
      let mut up_pin = std::pin::pin!(up_fut);
      loop {
        if let Ok(res) = ::tokio::time::timeout(Duration::from_millis(20), &mut up_pin).await {
          break res.expect("1 MB upload must succeed with every 10th send refused");
        }
        assert!(conn.is_open(), "is_open must stay true during leaky upload");
        assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
      }
    };
    assert_eq!(
      up_resp.into_body().collect(64).await.unwrap(),
      (1024 * 1024usize).to_string().as_bytes()
    );
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c_addr)
      .unwrap()
      .refuse_every = None;

    // 1,000 ICMP-caused receive errors do not close the connection; because ICMP feeds path doubt
    // (two refusals -> doubt), the connection stays alive, recovers once the live path answers a
    // probe, and serves requests without dialing a second connection.
    let icmp_kinds = [
      io::ErrorKind::ConnectionRefused,
      io::ErrorKind::HostUnreachable,
      io::ErrorKind::NetworkUnreachable,
      io::ErrorKind::PermissionDenied,
    ];
    for i in 0..1_000usize {
      let waker = world
        .lock()
        .unwrap()
        .push_rx_error(c_addr, io::Error::from(icmp_kinds[i % icmp_kinds.len()]));
      if let Some(w) = waker {
        w.wake();
      }
      if i % 64 == 63 {
        yield_rounds(4).await;
      }
    }
    step_paused(60, 15).await;
    assert!(conn.is_open());
    let ok = conn
      .send_request(Request::get("https://localhost/ok").unwrap())
      .await
      .expect("connection alive after 1,000 ICMP recv errors");
    assert_eq!(ok.into_body().collect(64).await.unwrap(), b"/ok");
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);

    drop(conn);
    drop(pool);
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn a_path_that_answers_no() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(510, start);
    // 10 ms one-way => 20 ms RTT.
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (_, _, s1_stop, s1_task) =
      spawn_path_echo_server(Arc::clone(&world), s1_addr, s_cfg.clone());
    let (s2_seen, _, s2_stop, s2_task) = spawn_path_echo_server(Arc::clone(&world), s2_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 29_000);
    let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Warmup so min_rtt = 20 ms is measured, then let trailing ACKs settle.
    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let w = conn1
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(w.into_body().collect(64).await.unwrap(), b"/warm");
    step_paused(50, 10).await;
    let c1_addr = socks.last_addr();

    // Hole + every second send refused, starting with a refused send at t0 (refuse, take, refuse, ...).
    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&c1_addr).unwrap();
      slot.drop_outgoing_after = Some(0);
      slot.refuse_every = Some(2);
      slot.refuse_every_count = 1;
    }

    let t0 = LazyTimer::<TokioRuntime>::now();
    let mut in_flight = Vec::new();
    let mut doubt_at: Option<Instant> = None;

    for i in 0..20usize {
      let c = conn1.clone();
      in_flight.push(::tokio::spawn(async move {
        let _ = c
          .send_request(Request::get(&format!("https://localhost/no/{i}")).unwrap())
          .await;
      }));
      yield_rounds(6).await;
      if !conn1.is_open() {
        doubt_at = Some(LazyTimer::<TokioRuntime>::now());
        break;
      }
      step_paused(5, 6).await;
    }

    let doubt_at = doubt_at.expect("connection must enter doubt on a path that answers no");
    let elapsed = doubt_at.saturating_duration_since(t0);
    assert!(
      elapsed >= Duration::from_millis(45),
      "must not enter doubt before rtt + 25 ms (45 ms) after first taken packet; entered at {elapsed:?}"
    );
    assert!(
      elapsed <= Duration::from_millis(80),
      "must enter doubt within 80 ms of first refused send; entered at {elapsed:?}"
    );

    // Next checkout through the pool dials connection 2.
    let (conn2, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    assert!(!reused);
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
    let r = conn2
      .send_request(Request::get("https://localhost/fresh").unwrap())
      .await
      .unwrap();
    assert_eq!(r.into_body().collect(64).await.unwrap(), b"/fresh");
    assert_eq!(s2_seen.lock().unwrap().len(), 1);

    for h in in_flight {
      h.abort();
    }
    drop(conn1);
    drop(conn2);
    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn an_old_packet_is_no_sign_of_life() {
  bounded(async {
    let certs = make_certs();

    // Case A: 200 packets lie in socket -> 1st send + PING refused -> hole behind -> stall 50 ms -> still !is_open.
    // Then path recovers -> open 1 RTT after first packet that reaches the server.
    for keep_refusing in [false, true] {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(511 + u64::from(keep_refusing), start);
      // 500 us each way => 1 ms RTT.
      world
        .lock()
        .unwrap()
        .set_plan(Plan::new().with_delay(Duration::from_micros(500)..Duration::from_micros(500)));
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);

      let s_cfg = make_server_config(
        &certs,
        Limits::server().with_max_request_streams(256),
        Timeouts::server(),
      );
      let (srv_stop, srv_task) =
        spawn_sim_server(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
          {
            let head = ResponseHead::new(StatusCode::OK);
            let body = if req.head().path_and_query() == "/flood" {
              // 256 KiB generates ~200+ UDP packets!
              Bytes::from(vec![b'x'; 256 * 1024])
            } else {
              Bytes::from(b"ok".to_vec())
            };
            let _ = eng.respond(
              now,
              *key,
              &head,
              BodyLength::Exact(body.len() as u64),
              false,
            );
            let _ = eng.send(now, *key, body);
            let _ = eng.finish(now, *key, None);
            eng.release(now, *key);
          }
        });

      let socks = SimSocketPool::new(Arc::clone(&world), 30_000 + u16::from(keep_refusing) * 100);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(
        &certs,
        resolver,
        &socks,
        ClientOptions::default().with_limits(
          Limits::client()
            .with_stream_window(1024 * 1024)
            .with_connection_window(4 * 1024 * 1024),
        ),
      );
      let pool =
        ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
      let origin = Origin::parse("https://localhost:443").unwrap();

      let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      // Warmup with one 256 KiB flood so server congestion window opens and min_rtt = 1 ms is measured.
      let warm = conn
        .send_request(Request::get("https://localhost/flood").unwrap())
        .await
        .unwrap();
      assert_eq!(
        warm.into_body().collect(512 * 1024).await.unwrap().len(),
        256 * 1024
      );
      step_paused(20, 10).await;
      let c_addr = socks.last_addr();

      // Hold client RX, then send a 256 KiB flood so ~200 server response datagrams pile up in the socket.
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .hold_rx = true;
      let c_flood = conn.clone();
      let flood_task = ::tokio::spawn(async move {
        let _ = c_flood
          .send_request(Request::get("https://localhost/flood").unwrap())
          .await;
      });
      step_paused(5, 10).await;

      let queued_rx = world
        .lock()
        .unwrap()
        .endpoints
        .get(&c_addr)
        .unwrap()
        .rx
        .len();
      assert!(
        queued_rx >= 50,
        "expected buffered old packets in socket, got {queued_rx}"
      );

      // Submit `/trig`, install send faults, and release `hold_rx` synchronously before yielding so
      // `Owner::round` reads old packets (keeping `d.empty == false`) while the first send fails!
      let c_trig = conn.clone();
      let trig = ::tokio::spawn(async move {
        let _ = c_trig
          .send_request(Request::get("https://localhost/trig").unwrap())
          .await;
      });
      {
        let mut w = world.lock().unwrap();
        if let Some(slot) = w.endpoints.get_mut(&c_addr) {
          if keep_refusing {
            slot.refuse_every = Some(1);
          } else {
            slot
              .scripted_send_faults
              .push_back(SendFault::Error(io::Error::from(
                io::ErrorKind::HostUnreachable,
              )));
            slot
              .scripted_send_faults
              .push_back(SendFault::Error(io::Error::from(
                io::ErrorKind::HostUnreachable,
              )));
            slot.drop_outgoing_after = Some(0);
          }
          slot.hold_rx = false;
        }
        // A dead path drops new server packets too (e.g. server PTO retransmissions for `/flood`),
        // leaving only the ~200 old packets already queued in the client's socket.
        if !keep_refusing && let Some(srv_slot) = w.endpoints.get_mut(&s_addr) {
          srv_slot.drop_outgoing_after = Some(0);
        }
      }

      yield_rounds(20).await;
      step_paused(50, 20).await;

      assert!(
        !conn.is_open(),
        "old packets must never clear suspicion/doubt (keep_refusing={keep_refusing})"
      );

      // Now bring the path back!
      {
        let mut w = world.lock().unwrap();
        let slot = w.endpoints.get_mut(&c_addr).unwrap();
        slot.refuse_every = None;
        slot.drop_outgoing_after = None;
        slot.scripted_send_faults.clear();
        if let Some(srv_slot) = w.endpoints.get_mut(&s_addr) {
          srv_slot.drop_outgoing_after = None;
        }
      }
      for _ in 0..80 {
        if conn.is_open() {
          break;
        }
        step_paused(25, 10).await;
      }
      assert!(
        conn.is_open(),
        "connection must become Open again after path returns (keep_refusing={keep_refusing})"
      );

      trig.abort();
      flood_task.abort();
      drop(conn);
      drop(pool);
      srv_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      srv_task.abort();
      pump_task.abort();
    }
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn icmp_changes_nothing() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(513, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (_, _, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 31_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let c_addr = socks.last_addr();

    // Inject multiple ConnectionRefused send and recv errors on an open connection.
    for _ in 0..10 {
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Error(io::Error::from(
          io::ErrorKind::ConnectionRefused,
        )));
    }
    for _ in 0..20 {
      if let Some(w) = world
        .lock()
        .unwrap()
        .push_rx_error(c_addr, io::Error::from(io::ErrorKind::ConnectionRefused))
      {
        w.wake();
      }
    }

    let r = conn
      .send_request(Request::get("https://localhost/icmp").unwrap())
      .await
      .expect("ICMP errors must not disturb open connection");
    assert_eq!(r.into_body().collect(64).await.unwrap(), b"/icmp");
    assert!(conn.is_open());

    drop(conn);
    drop(pool);
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

// =========================================================================
// 13-16. Pool visibility, every end, slow readers, and quiet timeout
// =========================================================================

#[::tokio::test(start_paused = true)]
async fn it_is_written_before_it_is_answered() {
  bounded(async {
    let certs = make_certs();
    let origin = Origin::parse("https://localhost:443").unwrap();

    // 1. Doubt
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(514, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);
      let hold_seen = Arc::new(AtomicBool::new(false));
      let hold_seen_bg = Arc::clone(&hold_seen);
      let s_cfg = make_server_config(
        &certs,
        Limits::server().with_max_request_streams(1),
        Timeouts::server(),
      );
      let (srv_stop, srv_task) =
        spawn_sim_server(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, _now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
            && req.head().path_and_query() == "/hold"
          {
            hold_seen_bg.store(true, Ordering::Release);
          }
        });
      let socks = SimSocketPool::new(Arc::clone(&world), 32_000);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let conn = h3.dial(&origin).await.unwrap();
      let c_addr = socks.last_addr();
      let c_hold = conn.clone();
      let hold_task = ::tokio::spawn(async move {
        let _ = c_hold
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await;
      });
      for _ in 0..40 {
        if hold_seen.load(Ordering::Acquire) && conn.free_streams() == 0 {
          break;
        }
        step_paused(5, 5).await;
      }
      assert!(hold_seen.load(Ordering::Acquire) && conn.free_streams() == 0);
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .refuse_every = Some(1);
      let c_q = conn.clone();
      let q_task = ::tokio::spawn(async move {
        c_q
          .send_request(Request::get("https://localhost/q").unwrap())
          .await
      });
      for _ in 0..20 {
        if conn.queued() == 1 {
          break;
        }
        yield_rounds(2).await;
      }
      assert_eq!(conn.queued(), 1);
      assert!(conn.with_engine(|eng, cid, _| eng.test_ping(cid)));
      let err = q_task
        .await
        .unwrap()
        .expect_err("queued request must fail on doubt");
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(
        !conn.is_open(),
        "is_open must already be false on doubt answer"
      );

      hold_task.abort();
      drop(conn);
      srv_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      srv_task.abort();
      pump_task.abort();
    }

    // 2. GOAWAY
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(515, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);
      let hold_conn = Arc::new(Mutex::new(None));
      let hold_conn_bg = Arc::clone(&hold_conn);
      let s_cfg = make_server_config(
        &certs,
        Limits::server().with_max_request_streams(1),
        Timeouts::server(),
      );
      let (srv_hub, srv_stop, srv_task) =
        spawn_sim_server_hub(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, _now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
            && req.head().path_and_query() == "/hold"
          {
            *hold_conn_bg.lock().unwrap() = Some(key.conn());
          }
        });
      let socks = SimSocketPool::new(Arc::clone(&world), 32_100);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let conn = h3.dial(&origin).await.unwrap();
      let c_hold = conn.clone();
      let hold_task = ::tokio::spawn(async move {
        let _ = c_hold
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await;
      });
      for _ in 0..40 {
        if hold_conn.lock().unwrap().is_some() && conn.free_streams() == 0 {
          break;
        }
        step_paused(5, 5).await;
      }
      let srv_cid = hold_conn.lock().unwrap().expect("server saw /hold");
      let c_go = conn.clone();
      let go_task = ::tokio::spawn(async move {
        c_go
          .send_request(Request::get("https://localhost/go").unwrap())
          .await
      });
      for _ in 0..20 {
        if conn.queued() == 1 {
          break;
        }
        yield_rounds(2).await;
      }
      assert_eq!(conn.queued(), 1);
      run_on_server(&srv_hub, move |eng, now| eng.shutdown(now, srv_cid));
      let err = go_task
        .await
        .unwrap()
        .expect_err("queued request must fail on GOAWAY");
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(
        !conn.is_open(),
        "is_open must already be false on GOAWAY answer"
      );

      hold_task.abort();
      drop(conn);
      srv_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      srv_task.abort();
      pump_task.abort();
    }

    // 3. quiet, 4. connection end, 5. dropped owner, 6. closed inbox
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(516, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);
      let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
      let (_, _, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);

      // 3. quiet
      let c_cfg_quiet = make_client_config(
        &certs,
        Limits::client(),
        Timeouts::client().with_idle(Some(Duration::from_secs(3))),
        None,
      );
      let (conn_q, drv_q) = Connecting::<SimUdp>::with_socket(
        s_addr,
        SERVER_NAME,
        c_cfg_quiet,
        SimSocket::bind(Arc::clone(&world), sim_addr(10, 32_200)),
      )
      .await
      .unwrap();
      let drv_q_task = ::tokio::spawn(drv_q);
      step_paused(1_600, 10).await;
      let err = conn_q
        .send_request(Request::get("https://localhost/quiet").unwrap())
        .await
        .expect_err("request after quiet must fail");
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(!conn_q.is_open(), "is_open must be false after quiet");
      let _ = drv_q_task.await;

      // 4 & 6. connection end + closed inbox
      let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
      let (conn_e, drv_e) = Connecting::<SimUdp>::with_socket(
        s_addr,
        SERVER_NAME,
        c_cfg.clone(),
        SimSocket::bind(Arc::clone(&world), sim_addr(10, 32_201)),
      )
      .await
      .unwrap();
      let drv_e_task = ::tokio::spawn(drv_e);
      conn_e.shutdown();
      let _ = drv_e_task.await;
      let err = conn_e
        .send_request(Request::get("https://localhost/closed").unwrap())
        .await
        .expect_err("request on closed inbox must fail");
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(!conn_e.is_open(), "is_open must be false on closed inbox");

      // 5. dropped owner
      let (conn_d, drv_d) = Connecting::<SimUdp>::with_socket(
        s_addr,
        SERVER_NAME,
        c_cfg,
        SimSocket::bind(Arc::clone(&world), sim_addr(10, 32_202)),
      )
      .await
      .unwrap();
      let c_wait = conn_d.clone();
      let req_task = ::tokio::spawn(async move {
        c_wait
          .send_request(Request::get("https://localhost/drop").unwrap())
          .await
      });
      yield_rounds(3).await;
      drop(drv_d);
      let err = req_task
        .await
        .unwrap()
        .expect_err("dropped owner answers caller");
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(!conn_d.is_open(), "is_open must be false on dropped owner");

      srv_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      srv_task.abort();
      pump_task.abort();
    }
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn the_pool_hears_of_every_end() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(517, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    // Server supports /hold (never answers until GOAWAY/abort), /goaway, /peer-close, /reset.
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (srv_stop, srv_task) =
      spawn_sim_server(Arc::clone(&world), s_addr, s_cfg.clone(), |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          match req.head().path_and_query() {
            "/goaway" => {
              eng.shutdown(now, key.conn());
              let head = ResponseHead::new(StatusCode::OK);
              let _ = eng.respond(now, *key, &head, BodyLength::Exact(2), false);
              let _ = eng.send(now, *key, Bytes::from(b"ok".to_vec()));
              let _ = eng.finish(now, *key, None);
              eng.release(now, *key);
            }
            "/peer-close" => {
              eng.abort(now, key.conn(), Code::NO_ERROR);
            }
            "/hold" => {}
            _ => {
              let head = ResponseHead::new(StatusCode::OK);
              let _ = eng.respond(now, *key, &head, BodyLength::Exact(2), false);
              let _ = eng.send(now, *key, Bytes::from(b"ok".to_vec()));
              let _ = eng.finish(now, *key, None);
              eng.release(now, *key);
            }
          }
        }
      });

    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client().with_idle(Some(Duration::from_secs(4))),
      None,
    );

    // Helper: collect all poll_change transitions until Ended, verifying Ended happens once.
    async fn expect_ended(conn: &ClientConnection) -> Vec<Change> {
      let mut seen = Vec::new();
      loop {
        let ch = poll_fn(|cx| conn.poll_change(cx)).await;
        seen.push(ch);
        if ch == Change::Ended {
          break;
        }
      }
      // After Ended, poll_change must stay Pending forever.
      let mut cx = Context::from_waker(Waker::noop());
      assert!(
        conn.poll_change(&mut cx).is_pending(),
        "Ended must only be said once"
      );
      seen
    }

    let mut port = 33_000u16;
    let mut connect_one = |cfg: Arc<ClientConfig>| {
      let p = port;
      port += 1;
      let addr = sim_addr(10, p);
      let w = Arc::clone(&world);
      async move {
        let (c, d) =
          Connecting::<SimUdp>::with_socket(s_addr, SERVER_NAME, cfg, SimSocket::bind(w, addr))
            .await
            .unwrap();
        (c, d, addr)
      }
    };

    // 1. owner dropped
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      drop(d);
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
    }

    // 2. owner task aborted
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      yield_rounds(3).await;
      t.abort();
      let _ = t.await;
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
    }

    // 3. owner panics (SendFault::Panic)
    {
      let (c, d, c_addr) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Panic);
      let _ = c
        .send_request(Request::get("https://localhost/panic").unwrap())
        .await;
      let _ = t.await;
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
    }

    // 4. GOAWAY (socket outlives open state -> NotOpen then Ended!)
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      let watcher = ::tokio::spawn({
        let c = c.clone();
        async move { expect_ended(&c).await }
      });
      yield_rounds(3).await;
      let _ = c
        .send_request(Request::get("https://localhost/goaway").unwrap())
        .await;
      let changes = watcher.await.unwrap();
      assert_eq!(changes.last(), Some(&Change::Ended));
      assert!(changes.contains(&Change::NotOpen) || changes == vec![Change::Ended]);
      let _ = t.await;
    }

    // 5. peer close
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      let _ = c
        .send_request(Request::get("https://localhost/peer-close").unwrap())
        .await;
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
      let _ = t.await;
    }

    // 6. quiet
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
      let _ = t.await;
    }

    // 7. silence (idle timeout with open held request)
    {
      let (c, d, c_addr) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      let c_req = c.clone();
      let req = ::tokio::spawn(async move {
        let _ = c_req
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await;
      });
      step_paused(20, 10).await;
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .drop_outgoing_after = Some(0);
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
      let _ = req.await;
      let _ = t.await;
    }

    // 8. shutdown (while request open -> NotOpen before Ended)
    {
      let (c, d, _) = connect_one(c_cfg.clone()).await;
      let t = ::tokio::spawn(d);
      let c_req = c.clone();
      let req = ::tokio::spawn(async move {
        let _ = c_req
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await;
      });
      step_paused(20, 10).await;
      c.shutdown();
      let first = poll_fn(|cx| c.poll_change(cx)).await;
      assert_eq!(
        first,
        Change::NotOpen,
        "shutdown with active request reports NotOpen first"
      );
      req.abort();
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
      let _ = t.await;
    }

    // 9. stateless reset (second server with same secret? Use a fresh server with random secret
    // so server sends a stateless reset? Instead, inject a short-header packet? Wait: simpler -
    // test via a second server bound at the same address? Even simpler: stateless reset via
    // server restart with same secret + stateless_resets(true)!)
    {
      let secret = [0xABu8; 32];
      let sr_addr = sim_addr(5, 443);
      let s_cfg1 = ServerConfig::new(
        ServerOptions::new(certs.server.clone())
          .with_secret(secret)
          .with_stateless_resets(true)
          .isolate_panics(false),
      )
      .unwrap();
      let (sr1_stop, sr1_task) =
        spawn_sim_server(Arc::clone(&world), sr_addr, s_cfg1.clone(), |_, _, _| {});
      let (c, d) = Connecting::<SimUdp>::with_socket(
        sr_addr,
        SERVER_NAME,
        c_cfg.clone(),
        SimSocket::bind(Arc::clone(&world), sim_addr(10, 33_500)),
      )
      .await
      .unwrap();
      let t = ::tokio::spawn(d);
      // Restart server with the same secret and stateless_resets(true) -> next client packet gets stateless reset!
      sr1_stop.store(true, Ordering::Release);
      sr1_task.abort();
      let _ = sr1_task.await;
      let (sr2_stop, sr2_task) =
        spawn_sim_server(Arc::clone(&world), sr_addr, s_cfg1, |_, _, _| {});
      let _ = c
        .send_request(Request::get("https://localhost/reset").unwrap())
        .await;
      let changes = expect_ended(&c).await;
      assert_eq!(changes.last(), Some(&Change::Ended));
      let _ = t.await;
      sr2_stop.store(true, Ordering::Release);
      sr2_task.abort();
    }

    // 10. 17 times for ONE origin through ClientPool -> 18th dial is allowed!
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 34_000);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(
        &certs,
        resolver,
        &socks,
        ClientOptions::default()
          .with_timeouts(Timeouts::client().with_idle(Some(Duration::from_secs(3))))
          .with_keep_alive(None),
      );
      let pool =
        ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
      let origin = Origin::parse("https://localhost:443").unwrap();

      for round in 0..17usize {
        let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
        match round % 3 {
          0 => {
            let _ = conn
              .send_request(Request::get("https://localhost/goaway").unwrap())
              .await;
          }
          1 => {
            let _ = conn
              .send_request(Request::get("https://localhost/peer-close").unwrap())
              .await;
          }
          _ => {
            conn.shutdown();
          }
        }
        drop(conn);
        for _ in 0..40 {
          if pool.stats().shared() == 0 && pool.stats().draining() == 0 {
            break;
          }
          step_paused(50, 10).await;
        }
      }
      assert_eq!(pool.stats().draining(), 0);
      let (conn18, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      assert!(!reused);
      let r = conn18
        .send_request(Request::get("https://localhost/ok18").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"ok");
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 18);
      drop(conn18);
      drop(pool);
    }

    // 11. last handle ends connection + 12. runtime ends (checked in a_runtime_that_goes_away too).
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn a_reader_does_not_hold_a_place() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(518, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    // Server sends 24 KiB (> 16 KiB inline threshold, so streamed!), then aborts the connection
    // once the body has been handed to QUIC so the client loses the connection while readers are
    // still reading slowly!
    let body_payload = vec![0x5Au8; 24 * 1024];
    let body_srv = body_payload.clone();
    let mut abort_keys: HashSet<StreamKey> = HashSet::new();
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (srv_stop, srv_task) =
      spawn_sim_server(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, now| {
        if let Event::Head(key) = ev
          && let Some(req) = eng.take_request(*key)
        {
          let head = ResponseHead::new(StatusCode::OK);
          if req.head().path_and_query() == "/final" {
            let _ = eng.respond(now, *key, &head, BodyLength::Exact(2), false);
            let _ = eng.send(now, *key, Bytes::from(b"ok".to_vec()));
            let _ = eng.finish(now, *key, None);
            eng.release(now, *key);
          } else {
            let payload = Bytes::from(body_srv.clone());
            let _ = eng.respond(
              now,
              *key,
              &head,
              BodyLength::Exact(payload.len() as u64),
              false,
            );
            let _ = eng.send(now, *key, payload);
            let _ = eng.finish(now, *key, None);
            // Hold release until Event::Sent fires so we abort right after client ACKs all 24 KiB.
            abort_keys.insert(*key);
          }
        }
        if let Event::Sent(key) = ev
          && abort_keys.remove(key)
        {
          eng.release(now, *key);
          eng.abort(now, key.conn(), Code::INTERNAL_ERROR);
        }
      });

    let socks = SimSocketPool::new(Arc::clone(&world), 35_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let pool =
      ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());
    let origin = Origin::parse("https://localhost:443").unwrap();

    // 17 connections in a row, each lost while a slow reader holds the response body open!
    let mut slow_bodies = Vec::with_capacity(17);
    for i in 0..17usize {
      let (conn, _) = take_shared(
        ::tokio::time::timeout(Duration::from_secs(5), pool.checkout(&origin, Want::new()))
          .await
          .expect("checkout must not wait on slow readers")
          .unwrap(),
      );
      let resp = conn
        .send_request(Request::get(&format!("https://localhost/slow/{i}")).unwrap())
        .await
        .unwrap();
      let mut body = resp.into_body();
      // Read just the first chunk (at most 1 KiB of progress), leaving the rest unread!
      let mut got = Vec::new();
      if let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
      }
      drop(conn);
      // Let connection close and QUIC drain while `body` stays alive in `slow_bodies`.
      for _ in 0..40 {
        if pool.stats().shared() == 0 && pool.stats().draining() == 0 {
          break;
        }
        step_paused(50, 10).await;
      }
      assert_eq!(
        pool.stats().draining(),
        0,
        "Ended must clear draining immediately when socket closes (iter {i})"
      );
      slow_bodies.push((body, got));
    }

    // 18th checkout dials AT ONCE even though all 17 slow readers are still open!
    let (conn18, reused) = take_shared(
      ::tokio::time::timeout(Duration::from_secs(1), pool.checkout(&origin, Want::new()))
        .await
        .expect("18th checkout must dial at once")
        .unwrap(),
    );
    assert!(!reused);
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 18);
    let r18 = conn18
      .send_request(Request::get("https://localhost/final").unwrap())
      .await
      .unwrap();
    assert_eq!(r18.into_body().collect(64).await.unwrap(), b"ok");

    // Every one of the 17 slow readers still receives ALL 24 KiB that had arrived!
    for (idx, (mut body, mut got)) in slow_bodies.into_iter().enumerate() {
      while let Some(chunk) = body.data().await {
        ::tokio::time::advance(Duration::from_secs(60)).await;
        got.extend_from_slice(&chunk.expect("slow reader must get all arrived bytes"));
      }
      assert_eq!(got.len(), body_payload.len(), "reader {idx} byte count");
      assert_eq!(got, body_payload, "reader {idx} contents");
    }

    drop(conn18);
    drop(pool);
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn quiet_and_gone() {
  bounded(async {
    let certs = make_certs();
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Helper: run a server with given idle timeout and client with given idle timeout.
    async fn setup_pair(
      certs: &TestCerts,
      seed: u64,
      base_port: u16,
      our_idle: Option<Duration>,
      server_idle: Option<Duration>,
    ) -> (
      Arc<Mutex<SimWorld>>,
      Arc<SimSocketPool>,
      ClientPool<TokioRuntime, H3<SimUdp>>,
      Arc<Mutex<Vec<Error>>>,
      Arc<AtomicBool>,
      ::tokio::task::JoinHandle<()>,
      Arc<AtomicBool>,
      ::tokio::task::JoinHandle<()>,
    ) {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(seed, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);
      let s_cfg = make_server_config(
        certs,
        Limits::server(),
        Timeouts::server().with_idle(server_idle),
      );
      let (_, closed, srv_stop, srv_task) =
        spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);
      let socks = SimSocketPool::new(Arc::clone(&world), base_port);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(
        certs,
        resolver,
        &socks,
        ClientOptions::default()
          .with_timeouts(Timeouts::client().with_idle(our_idle))
          .with_keep_alive(None),
      );
      let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(
        h3,
        PoolLimits::default(),
        &Timeouts::client().with_idle(None),
      );
      (
        world, socks, pool, closed, srv_stop, srv_task, pump_stop, pump_task,
      )
    }

    // Row 1: our 30 s, server 10 s -> ends after 8 s; req at 7.9 s reused, req at 8.1 s dials.
    {
      let (_w, socks, pool, closed, s_stop, s_task, p_stop, p_task) = setup_pair(
        &certs,
        520,
        36_000,
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(10)),
      )
      .await;
      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let r = c1
        .send_request(Request::get("https://localhost/0").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"/0");
      drop(c1);
      step_paused(50, 10).await;

      // 7.9 s: still open and reused!
      step_paused(7_800, 10).await;
      let (c1_again, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      assert!(reused, "row 1: must still reuse at 7.9 s");
      let r = c1_again
        .send_request(Request::get("https://localhost/79").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"/79");
      drop(c1_again);
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
      step_paused(50, 10).await;

      // Now stay quiet for 8.1 s: quiet closes it at 8.0 s, server sees 0x0100, and 8.1 s dials!
      step_paused(8_100, 20).await;
      let (c2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      assert!(!reused2, "row 1: must dial after 8.1 s quiet");
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
      let r = c2
        .send_request(Request::get("https://localhost/81").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"/81");
      assert!(
        closed
          .lock()
          .unwrap()
          .iter()
          .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get())),
        "row 1: server must see CONNECTION_CLOSE(0x0100)"
      );
      drop(c2);
      drop(pool);
      s_stop.store(true, Ordering::Release);
      p_stop.store(true, Ordering::Release);
      s_task.abort();
      p_task.abort();
    }

    // Row 2: our 30 s, server none -> ends after 28 s.
    {
      let (_w, socks, pool, closed, s_stop, s_task, p_stop, p_task) =
        setup_pair(&certs, 521, 36_100, Some(Duration::from_secs(30)), None).await;
      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let _ = c1
        .send_request(Request::get("https://localhost/0").unwrap())
        .await
        .unwrap();
      step_paused(50, 10).await;
      step_paused(27_700, 10).await;
      assert!(c1.is_open(), "row 2: still open at 27.8 s");
      step_paused(500, 20).await;
      assert!(!c1.is_open(), "row 2: must end by 28.2 s");
      step_paused(200, 20).await;
      assert!(
        closed
          .lock()
          .unwrap()
          .iter()
          .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get())),
        "row 2: server must see CONNECTION_CLOSE(0x0100)"
      );
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
      drop(c1);
      drop(pool);
      s_stop.store(true, Ordering::Release);
      p_stop.store(true, Ordering::Release);
      s_task.abort();
      p_task.abort();
    }

    // Row 3: our 3 s, server 30 s -> ends after 1.5 s.
    {
      let (_w, _socks, pool, closed, s_stop, s_task, p_stop, p_task) = setup_pair(
        &certs,
        522,
        36_200,
        Some(Duration::from_secs(3)),
        Some(Duration::from_secs(30)),
      )
      .await;
      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let _ = c1
        .send_request(Request::get("https://localhost/0").unwrap())
        .await
        .unwrap();
      step_paused(50, 10).await;
      step_paused(1_300, 10).await;
      assert!(c1.is_open(), "row 3: still open at 1.4 s");
      step_paused(300, 20).await;
      assert!(!c1.is_open(), "row 3: must end at 1.5 s");
      step_paused(200, 20).await;
      assert!(
        closed
          .lock()
          .unwrap()
          .iter()
          .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get())),
        "row 3: server must see CONNECTION_CLOSE(0x0100)"
      );
      drop(c1);
      drop(pool);
      s_stop.store(true, Ordering::Release);
      p_stop.store(true, Ordering::Release);
      s_task.abort();
      p_task.abort();
    }

    // Row 4: none / none -> still there after a day.
    {
      let (_w, _socks, pool, _closed, s_stop, s_task, p_stop, p_task) =
        setup_pair(&certs, 523, 36_300, None, None).await;
      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let _ = c1
        .send_request(Request::get("https://localhost/0").unwrap())
        .await
        .unwrap();
      ::tokio::time::sleep(Duration::from_secs(86_400)).await;
      yield_rounds(20).await;
      assert!(c1.is_open(), "row 4: must remain open after a day");
      let r = c1
        .send_request(Request::get("https://localhost/day").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"/day");
      drop(c1);
      drop(pool);
      s_stop.store(true, Ordering::Release);
      p_stop.store(true, Ordering::Release);
      s_task.abort();
      p_task.abort();
    }

    // Row 5: our 30 s, server 30 s, request open (and cancelled 20 s after last packet!).
    // Must stay open while active, then end 28 s after last packet (= 8 s after cancel, NOT 28 s).
    {
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(524, start);
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
      let s_addr = sim_addr(1, 443);
      let closed = Arc::new(Mutex::new(Vec::new()));
      let closed_bg = Arc::clone(&closed);
      let s_cfg = make_server_config(
        &certs,
        Limits::server(),
        Timeouts::server().with_idle(Some(Duration::from_secs(30))),
      );
      let (srv_stop, srv_task) = spawn_sim_server(
        Arc::clone(&world),
        s_addr,
        s_cfg,
        move |eng, ev, now| match ev {
          Event::Closed(_, err) => closed_bg.lock().unwrap().push(err.clone()),
          Event::Head(key) => {
            let _ = eng.take_request(*key);
            // Hold open without answering; release once the client cancels or the connection ends.
          }
          Event::Failed(key) => {
            eng.release(now, *key);
          }
          _ => {}
        },
      );
      let socks = SimSocketPool::new(Arc::clone(&world), 36_400);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let h3 = make_h3_sim(
        &certs,
        resolver,
        &socks,
        ClientOptions::default()
          .with_timeouts(
            Timeouts::client()
              .with_idle(Some(Duration::from_secs(30)))
              .with_response_head(None),
          )
          .with_keep_alive(None),
      );
      let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(
        h3,
        PoolLimits::default(),
        &Timeouts::client().with_idle(None),
      );

      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let c_addr = socks.last_addr();
      let c1_req = c1.clone();
      let mut req_task = ::tokio::spawn(async move {
        c1_req
          .send_request(Request::get("https://localhost/hold").unwrap())
          .await
      });
      step_paused(100, 10).await;
      // Block incoming packets after server ACKed the request so `last_heard_at` freezes at ~0.1 s
      // while the connection itself is kept open by the active exchange.
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .hold_rx = true;

      // Advance 20 s: request is still open, so `quiet` must NOT fire!
      step_paused(20_000, 10).await;
      assert!(
        c1.is_open(),
        "row 5: must stay open while exchange is active"
      );

      // Cancel the exchange at t = 20.1 s. The unacked cancel frame puts the connection into
      // silence doubt after 3 s (t = 23.1 s), while `quiet` itself must not close the connection
      // until 28.1 s (= 8 s after cancel, measured from `last_heard_at`, NOT 48.1 s).
      req_task.abort();
      let _ = (&mut req_task).await;
      step_paused(2_500, 10).await;
      assert!(c1.is_open(), "row 5: still open at 22.6 s before silence");
      step_paused(5_000, 10).await;
      assert!(
        closed.lock().unwrap().is_empty(),
        "row 5: quiet must not close before 27.6 s"
      );
      step_paused(700, 20).await;
      assert!(
        !c1.is_open(),
        "row 5: must close at 28 s after last_heard_at (not cancel time)"
      );

      // Wait for the server's QUIC draining period (~3 * PTO) to finish and emit Event::Closed(0x0100).
      if let Some(slot) = world.lock().unwrap().endpoints.get_mut(&c_addr) {
        slot.hold_rx = false;
      }
      for _ in 0..40 {
        if closed
          .lock()
          .unwrap()
          .iter()
          .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get()))
        {
          break;
        }
        step_paused(100, 10).await;
      }
      assert!(
        closed
          .lock()
          .unwrap()
          .iter()
          .any(|e| e.kind() == ErrorKind::Closed && e.code() == Some(Code::NO_ERROR.get())),
        "row 5: server must see CONNECTION_CLOSE(0x0100)"
      );
      drop(c1);
      drop(pool);
      srv_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      srv_task.abort();
      pump_task.abort();
    }

    // Row 6: our 30 s, server 30 s, network becomes a hole from 1 s on, requests go at 27 s and
    // every second after -> silence doubt stops sending new requests after 3 s (at ~30 s, 29 s
    // after 1 s), next checkout dials immediately, and the requests already on conn 1 fail
    // together at QUIC's idle timeout (~57 s, 56 s after 1 s).
    {
      let (world, socks, pool, _closed, s_stop, s_task, p_stop, p_task) = setup_pair(
        &certs,
        525,
        36_500,
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(30)),
      )
      .await;
      let (c1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let _ = c1
        .send_request(Request::get("https://localhost/0").unwrap())
        .await
        .unwrap();
      let c1_addr = socks.last_addr();

      // Advance to 1 s and make network a hole.
      step_paused(1_000, 10).await;
      let t_hole = LazyTimer::<TokioRuntime>::now();
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c1_addr)
        .unwrap()
        .drop_outgoing_after = Some(0);

      // Advance to 27 s (26 s after hole), then send 1 request per second until conn 1 doubts.
      step_paused(26_000, 10).await;
      let mut sent_tasks = Vec::new();
      let mut doubt_time: Option<Instant> = None;
      for sec in 27..=65usize {
        if !c1.is_open() {
          doubt_time = Some(LazyTimer::<TokioRuntime>::now());
          break;
        }
        let (checked, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
        assert!(
          reused,
          "row 6: request at {sec} s must still be given conn 1"
        );
        let req = Request::get(&format!("https://localhost/s/{sec}"))
          .unwrap()
          .with_limit_for(fulmar_proto::Wait::ResponseHead, None);
        sent_tasks.push(::tokio::spawn(
          async move { checked.send_request(req).await },
        ));
        step_paused(1_000, 10).await;
      }

      let doubt_time = doubt_time.expect("row 6: connection must enter silence doubt after 3 s");
      let since_hole = doubt_time.saturating_duration_since(t_hole);
      assert!(
        since_hole >= Duration::from_secs(28) && since_hole <= Duration::from_secs(31),
        "row 6: expected silence doubt ~29 s after hole (at 30 s), got {since_hole:?}"
      );
      assert!(
        (2..=4).contains(&sent_tasks.len()),
        "row 6: expected ~3 requests before silence doubt, got {}",
        sent_tasks.len()
      );

      // Next checkout immediately dials a fresh connection while conn 1 is in doubt.
      let (c2, reused2) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      assert!(!reused2);
      assert_eq!(socks.dial_count.load(Ordering::SeqCst), 2);
      let ok = c2
        .send_request(Request::get("https://localhost/ok").unwrap())
        .await
        .unwrap();
      assert_eq!(ok.into_body().collect(64).await.unwrap(), b"/ok");

      // The requests already open on conn 1 still fail together at QUIC's 30 s idle timeout.
      for h in sent_tasks {
        assert!(
          h.await.unwrap().is_err(),
          "row 6: all hole requests must fail together"
        );
      }
      let end_since_hole = LazyTimer::<TokioRuntime>::now().saturating_duration_since(t_hole);
      assert!(
        end_since_hole >= Duration::from_secs(55) && end_since_hole <= Duration::from_secs(58),
        "row 6: expected QUIC idle end ~56 s after hole (at 57 s), got {end_since_hole:?}"
      );

      drop(c1);
      drop(c2);
      drop(pool);
      s_stop.store(true, Ordering::Release);
      p_stop.store(true, Ordering::Release);
      s_task.abort();
      p_task.abort();
    }
  })
  .await;
}

// =========================================================================
// 17-20. Dial table, one_address_is_dead, heard, whose_tls
// =========================================================================

#[::tokio::test(start_paused = true)]
async fn the_dial() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(526, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));

    // 1. http origin -> InvalidMessage, Unprocessed, at once, resolver NOT asked.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_000);
      let (resolver, calls) = ScriptedResolver::fixed(vec![sim_addr(1, 443)]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("http://example.com:80").unwrap())
        .await
        .expect_err("http refused");
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::ZERO
      );
      assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // 2. host for which there can be no certificate -> InvalidMessage, Unprocessed, resolver NOT asked.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_050);
      let (resolver, calls) = ScriptedResolver::fixed(vec![sim_addr(1, 443)]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("https://ex~ample.com:443").unwrap())
        .await
        .expect_err("invalid ServerName refused");
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::ZERO
      );
      assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // 3. proxy before it -> OtherVersion, Unprocessed, at once, resolver NOT asked.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_100);
      let (resolver, calls) = ScriptedResolver::fixed(vec![sim_addr(1, 443)]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs.client.clone()))
        .with_resolver(resolver)
        .with_proxy(ProxyOptions::new("http://127.0.0.1:8080").unwrap());
      let h3 = H3::<SimUdp>::new(dial, ClientOptions::default())
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("proxied origin refused");
      assert_eq!(err.kind(), ErrorKind::OtherVersion);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::ZERO
      );
      assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // 4. at_most below H3 -> OtherVersion, Unprocessed, at once, resolver NOT asked.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_150);
      let (resolver, calls) = ScriptedResolver::fixed(vec![sim_addr(1, 443)]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let origin = Origin::parse("https://localhost:443").unwrap();
      for v in [Version::Http11, Version::H2] {
        let err = h3
          .connect(&origin, v)
          .await
          .expect_err("at_most below H3 refused");
        assert_eq!(err.kind(), ErrorKind::OtherVersion);
        assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      }
      assert_eq!(calls.load(Ordering::SeqCst), 0);
      assert!(!h3.only_exclusive(&origin));
    }

    // 5. lookup fails, gives empty, or nothing of the family -> Resolve, Unprocessed.
    for (case, addrs, family, local_ip) in [
      (
        "error",
        Err(io::Error::new(io::ErrorKind::NotFound, "nxdomain")),
        Family::Any,
        None,
      ),
      ("empty", Ok(vec![]), Family::Any, None),
      (
        "wrong_family",
        Ok(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 443))]),
        Family::Ipv4,
        None,
      ),
      (
        "wrong_local_family",
        Ok(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 443))]),
        Family::Any,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
      ),
    ] {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_200);
      let (resolver, _) = ScriptedResolver::sequence(vec![addrs], vec![]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs.client.clone()))
        .with_resolver(resolver)
        .with_family(family);
      let mut opts = ClientOptions::default();
      if let Some(ip) = local_ip {
        opts = opts.with_local_address(ip);
      }
      let h3 = H3::<SimUdp>::new(dial, opts)
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err(case);
      assert_eq!(err.kind(), ErrorKind::Resolve, "case {case}");
      assert_eq!(err.retry_class(), RetryClass::Unprocessed, "case {case}");
    }

    // 6. lookup hangs -> Timeout(Resolve), Unprocessed, after 5 s.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_300);
      let (resolver, _) = ScriptedResolver::hanging();
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("resolve timeout");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Resolve));
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::from_secs(5)
      );
    }

    // 7. no route to 1 address -> Connect at once; to 3 addresses -> Connect after 20 ms!
    for (n, expected_ms) in [(1usize, 0u64), (3usize, 20u64)] {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_400 + n as u16 * 10);
      let addrs: Vec<SocketAddr> = (1..=n).map(|i| sim_addr(50 + i as u8, 443)).collect();
      for &a in &addrs {
        socks
          .fail_targets
          .lock()
          .unwrap()
          .insert(a, io::ErrorKind::NetworkUnreachable);
      }
      let (resolver, _) = ScriptedResolver::fixed(addrs);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("no route");
      assert_eq!(err.kind(), ErrorKind::Connect);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::from_millis(expected_ms),
        "n={n} addresses"
      );
    }

    // 8. all are silent (4 addresses!) -> Timeout(Connect), Unprocessed, after 10 s (NOT 40 s!).
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_500);
      let addrs = vec![
        sim_addr(61, 443),
        sim_addr(62, 443),
        sim_addr(63, 443),
        sim_addr(64, 443),
      ];
      let (resolver, _) = ScriptedResolver::fixed(addrs);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("all silent");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Connect));
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert_eq!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0),
        Duration::from_secs(10)
      );
    }

    // 9. nobody listens (1 address, ICMP ConnectionRefused after 1 RTT) -> Connect, Unprocessed.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 37_600);
      let dead = sim_addr(70, 443);
      let (resolver, _) = ScriptedResolver::fixed(vec![dead]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let t0 = LazyTimer::<TokioRuntime>::now();
      let dial_fut = h3.dial(&Origin::parse("https://localhost:443").unwrap());
      let mut dial_task = ::tokio::spawn(dial_fut);
      step_paused(20, 5).await;
      let c_addr = socks.last_addr();
      if let Some(w) = world
        .lock()
        .unwrap()
        .push_rx_error(c_addr, io::Error::from(io::ErrorKind::ConnectionRefused))
      {
        w.wake();
      }
      let err = (&mut dial_task).await.unwrap().expect_err("ICMP refused");
      assert_eq!(err.kind(), ErrorKind::Connect);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert!(
        LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0) < Duration::from_secs(1)
      );
    }

    // 10. wrong certificate (also after no-route first address!) -> Tls, Unprocessed!
    {
      let other_certs = make_certs(); // distinct CA
      let bad_addr = sim_addr(71, 443);
      let bad_cfg = make_server_config(&other_certs, Limits::server(), Timeouts::server());
      let (b_stop, b_task) = spawn_sim_server(Arc::clone(&world), bad_addr, bad_cfg, |_, _, _| {});

      let no_route = sim_addr(72, 443);
      let socks = SimSocketPool::new(Arc::clone(&world), 37_700);
      socks
        .fail_targets
        .lock()
        .unwrap()
        .insert(no_route, io::ErrorKind::HostUnreachable);
      let (resolver, _) = ScriptedResolver::fixed(vec![no_route, bad_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("wrong cert must report Tls over earlier no-route");
      assert_eq!(err.kind(), ErrorKind::Tls);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);

      b_stop.store(true, Ordering::Release);
      b_task.abort();
    }

    // 11. server has no `h3` ALPN (0x0178) -> OtherVersion, Unprocessed!
    {
      let no_h3_addr = sim_addr(73, 443);
      let mut srv_tls = (*certs.server).clone();
      srv_tls.alpn_protocols = vec![ApplicationProtocol::from(b"not-h3".as_slice())];
      let s_cfg =
        ServerConfig::new(ServerOptions::new(Arc::new(srv_tls)).isolate_panics(false)).unwrap();
      let (nh_stop, nh_task) =
        spawn_sim_server(Arc::clone(&world), no_h3_addr, s_cfg, |_, _, _| {});

      let socks = SimSocketPool::new(Arc::clone(&world), 37_800);
      let (resolver, _) = ScriptedResolver::fixed(vec![no_h3_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("non-h3 server must yield OtherVersion");
      assert_eq!(err.kind(), ErrorKind::OtherVersion);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);

      nh_stop.store(true, Ordering::Release);
      nh_task.abort();
    }

    // 12. Attempt ends by its own `connect` of 1 s -> next address starts AT ONCE (despite long attempt_delay)!
    {
      let silent = sim_addr(74, 443);
      let live = sim_addr(75, 443);
      let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
      let (_, _, l_stop, l_task) = spawn_path_echo_server(Arc::clone(&world), live, s_cfg);

      let socks = SimSocketPool::new(Arc::clone(&world), 37_900);
      let (resolver, _) = ScriptedResolver::fixed(vec![silent, live]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs.client.clone()))
        .with_resolver(resolver)
        .with_attempt_delay(Duration::from_secs(5))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(10))));
      let opts = ClientOptions::default()
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(1))));
      let h3 = H3::<SimUdp>::new(dial, opts)
        .unwrap()
        .with_socket_factory(socks.make_factory());

      let t0 = LazyTimer::<TokioRuntime>::now();
      let conn = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect("second address must connect right after first times out at 1 s");
      let elapsed = LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0);
      assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(2),
        "expected connect right after 1 s attempt timeout, got {elapsed:?}"
      );
      drop(conn);
      l_stop.store(true, Ordering::Release);
      l_task.abort();
    }

    // 13. Dial dropped at EVERY Pending: no driver, no socket left behind!
    {
      let s_addr = sim_addr(76, 443);
      let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
      let (_, _, l_stop, l_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);

      for max_polls in 0..8usize {
        let socks = SimSocketPool::new(Arc::clone(&world), 38_000 + max_polls as u16 * 10);
        let (resolver, _) = ScriptedResolver::fixed(vec![sim_addr(77, 443), s_addr]);
        let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
        {
          let mut fut = Box::pin(h3.dial(&Origin::parse("https://localhost:443").unwrap()));
          let mut cx = Context::from_waker(Waker::noop());
          for _ in 0..max_polls {
            if fut.as_mut().poll(&mut cx).is_ready() {
              break;
            }
            ::tokio::time::advance(Duration::from_millis(5)).await;
          }
          drop(fut);
        }
        for flag in socks.drop_flags.lock().unwrap().iter() {
          assert!(
            flag.load(Ordering::Acquire),
            "every socket must be dropped when Dialing is dropped after {max_polls} polls"
          );
        }
      }

      l_stop.store(true, Ordering::Release);
      l_task.abort();
    }

    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn one_address_is_dead() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(527, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(5)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));

    // Server 1 accepts the Initial (handshake stays open because we drop its replies, OR we let
    // server 1 start handshaking and stall its packets so server 1 sees our CONNECTION_CLOSE on drop!).
    let s1_addr = sim_addr(81, 443);
    let s2_addr = sim_addr(82, 443);

    let s1_cfg = make_server_config(
      &certs,
      Limits::server(),
      Timeouts::server().with_connect(Some(Duration::from_secs(60))),
    );
    let s1_io = SimSocket::bind(Arc::clone(&world), s1_addr);
    // Drop server 1's outgoing packets so attempt 1 never finishes handshake, while server 1 still
    // receives attempt 1's Initial and later sees attempt 1's abort close packet!
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&s1_addr)
      .unwrap()
      .drop_outgoing_after = Some(0);
    let s1_eng =
      Engine::<Server>::new(s1_cfg.clone(), ShardId::new(0), s1_io.may_fragment(), start).unwrap();
    let s1_owner = Owner::<Server, SimUdp, fulmar_proto::mux::Threads>::new_test_server(
      s1_eng,
      s1_io,
      |_eng, _ev, _now| {},
    );
    let s1_hub = s1_owner.hub().clone();
    let s1_stop = Arc::new(AtomicBool::new(false));
    let s1_task = ::tokio::spawn(ServerTask::new(s1_owner, Arc::clone(&s1_stop)));

    let (_, _, s2_stop, s2_task) = spawn_path_echo_server(Arc::clone(&world), s2_addr, s1_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 38_500);
    let (resolver, _) = ScriptedResolver::fixed(vec![s1_addr, s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());

    let t0 = LazyTimer::<TokioRuntime>::now();
    let conn = h3
      .dial(&Origin::parse("https://localhost:443").unwrap())
      .await
      .expect("second address wins after 250 ms attempt_delay");
    let elapsed = LazyTimer::<TokioRuntime>::now().saturating_duration_since(t0);
    assert!(
      elapsed >= Duration::from_millis(250) && elapsed < Duration::from_millis(500),
      "expected connect shortly behind 250 ms delay, got {elapsed:?}"
    );
    assert_eq!(conn.info().peer(), Some(s2_addr));

    // Wait for server 1 to observe the aborted attempt's close packet (far before its 60 s connect timeout).
    for _ in 0..100 {
      let st = s1_hub.load_stats();
      if st.handshakes_failed() >= 1 && st.connections() == 0 {
        break;
      }
      step_paused(50, 10).await;
    }
    let st = s1_hub.load_stats();
    assert!(
      st.handshakes_failed() >= 1 && st.connections() == 0,
      "server of first address must observe end of aborted attempt: {st:?}"
    );
    assert!(
      socks.drop_flags.lock().unwrap()[0].load(Ordering::Acquire),
      "losing attempt's socket must be dropped"
    );

    drop(conn);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn heard() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(528, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(5)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let origin = Origin::parse("https://localhost:443").unwrap();

    // 1. Silent peer -> heard() stays false.
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 39_000);
      let (resolver, _) = ScriptedResolver::fixed(vec![sim_addr(91, 443)]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let mut dialing = h3.dial(&origin);
      assert!(!dialing.heard());
      let mut cx = Context::from_waker(Waker::noop());
      assert!(Pin::new(&mut dialing).poll(&mut cx).is_pending());
      step_paused(100, 5).await;
      assert!(Pin::new(&mut dialing).poll(&mut cx).is_pending());
      assert!(!dialing.heard(), "silent peer must keep heard() == false");
    }

    // 2. Retry packet -> heard() becomes true!
    {
      let retry_addr = sim_addr(92, 443);
      let s_cfg = ServerConfig::new(
        ServerOptions::new(certs.server.clone())
          .with_admission(|att: &crate::Attempt<'_>| {
            if att.is_validated() {
              Admit::Ignore
            } else {
              Admit::Retry
            }
          })
          .isolate_panics(false),
      )
      .unwrap();
      let (r_stop, r_task) = spawn_sim_server(Arc::clone(&world), retry_addr, s_cfg, |_, _, _| {});

      let socks = SimSocketPool::new(Arc::clone(&world), 39_100);
      let (resolver, _) = ScriptedResolver::fixed(vec![retry_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let mut dialing = h3.dial(&origin);
      let mut cx = Context::from_waker(Waker::noop());
      assert!(Pin::new(&mut dialing).poll(&mut cx).is_pending());
      for _ in 0..20 {
        step_paused(5, 5).await;
        let _ = Pin::new(&mut dialing).poll(&mut cx);
        if dialing.heard() {
          break;
        }
      }
      assert!(dialing.heard(), "Retry packet must set heard() == true");
      r_stop.store(true, Ordering::Release);
      r_task.abort();
    }

    // 3. Version Negotiation packet -> heard() becomes true!
    {
      let vn_addr = sim_addr(93, 443);
      let socks = SimSocketPool::new(Arc::clone(&world), 39_200);
      let (resolver, _) = ScriptedResolver::fixed(vec![vn_addr]);
      let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
      let mut dialing = h3.dial(&origin);
      let mut cx = Context::from_waker(Waker::noop());
      assert!(Pin::new(&mut dialing).poll(&mut cx).is_pending());
      let c_addr = socks.last_addr();
      assert!(!dialing.heard());

      // Craft a QUIC Version Negotiation packet (RFC 9000 §17.2.1: long header, version = 0,
      // supported version = 0x0000_0001) addressed to c_addr.
      let vn_pkt = vec![
        0x80, 0x00, 0x00, 0x00, 0x00, // Long header, Version = 0
        0x00, // DCID len = 0
        0x00, // SCID len = 0
        0x00, 0x00, 0x00, 0x01, // Supported version = QUIC v1
      ];
      {
        let mut w = world.lock().unwrap();
        w.net.send(vn_addr, c_addr, 0, None, &vn_pkt);
        if let Some(wk) = w.wake_pump() {
          wk.wake();
        }
      }
      for _ in 0..20 {
        step_paused(5, 5).await;
        if Pin::new(&mut dialing).poll(&mut cx).is_ready() || dialing.heard() {
          break;
        }
      }
      assert!(
        dialing.heard(),
        "Version Negotiation packet must set heard() == true"
      );
    }

    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn whose_tls() {
  bounded(async {
    // ClientConfig::new refuses ClientOptions::default() (no TLS) by the name `tls`.
    let no_tls_err = ClientConfig::new(ClientOptions::default()).unwrap_err();
    assert_eq!(no_tls_err.option(), "tls");
    assert!(ClientOptions::default().tls().is_none());

    let certs_good = make_certs();
    let certs_wrong = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(529, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(&certs_good, Limits::server(), Timeouts::server());
    let (_, _, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);
    let origin = Origin::parse("https://localhost:443").unwrap();

    // 1. TLS in `options` only -> succeeds (and peer_certificates follows `dial.peer_certificates()`).
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 39_400);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let dial = DialOptions::new()
        .with_resolver(resolver)
        .with_peer_certificates(false);
      let opts = ClientOptions::new(certs_good.client.clone());
      assert!(opts.tls().is_some());
      let h3 = H3::<SimUdp>::new(dial, opts)
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let conn = h3.dial(&origin).await.expect("options TLS succeeds");
      assert!(conn.info().tls().unwrap().peer_certificates().is_empty());
      drop(conn);
    }

    // 2. TLS in `dial` only -> succeeds (with peer_certificates = true).
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 39_410);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs_good.client.clone()))
        .with_peer_certificates(true)
        .with_resolver(resolver);
      let h3 = H3::<SimUdp>::new(dial, ClientOptions::default())
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let conn = h3.dial(&origin).await.expect("dial TLS succeeds");
      assert_eq!(conn.info().tls().unwrap().peer_certificates().len(), 1);
      drop(conn);
    }

    // 3. Neither -> TlsClient::default_roots (rejects self-signed test CA with ErrorKind::Tls).
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 39_420);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let dial = DialOptions::new().with_resolver(resolver);
      let h3 = H3::<SimUdp>::new(dial, ClientOptions::default())
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let err = h3
        .dial(&origin)
        .await
        .expect_err("default roots must reject self-signed cert");
      assert_eq!(err.kind(), ErrorKind::Tls);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    }

    // 4. Both (`options` has good CA, `dial` has wrong CA) -> `options` wins!
    {
      let socks = SimSocketPool::new(Arc::clone(&world), 39_430);
      let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(certs_wrong.client.clone()))
        .with_resolver(resolver);
      let h3 = H3::<SimUdp>::new(dial, ClientOptions::new(certs_good.client.clone()))
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let conn = h3
        .dial(&origin)
        .await
        .expect("options TLS must override dial TLS");
      let r = conn
        .send_request(Request::get("https://localhost/ok").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"/ok");
      drop(conn);
    }

    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

// =========================================================================
// 21. Property test: the_pool_on_two_networks (S1..S8 over 1,000 seeds)
// =========================================================================

struct SeedRng(u64);

impl SeedRng {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95)
  }

  fn next_u64(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range(&mut self, n: usize) -> usize {
    (self.next_u64() as usize) % n
  }
}

#[derive(Clone, Copy)]
enum NetMode {
  Up,
  RefuseAll,
  Hole,
  NoNo,
  Leaky,
}

#[::tokio::test(start_paused = true)]
async fn the_pool_on_two_networks() {
  bounded(async {
    let seeds: u64 = std::env::var("H3_SEAM_SEEDS")
      .ok()
      .and_then(|v| v.parse().ok())
      .unwrap_or(1_000);

    // Build certificates ONCE across all seeds so 1,000 seeds run quickly.
    let provider = fast_provider();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let mut cli_tls = RustlsClientConfig::builder(provider.clone())
      .with_root_certificates(Arc::new(roots))
      .with_no_client_auth()
      .unwrap();
    cli_tls.alpn_protocols = vec![ApplicationProtocol::Http3];
    let cli_tls = Arc::new(cli_tls);

    let mut leaf_params = CertificateParams::new([SERVER_NAME.to_owned()]).unwrap();
    leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());
    let mut srv_tls = RustlsServerConfig::builder(provider)
      .with_no_client_auth()
      .with_single_cert(
        identity,
        PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
      )
      .unwrap();
    srv_tls.alpn_protocols = vec![ApplicationProtocol::Http3];
    let srv_tls = Arc::new(srv_tls);

    let origin = Origin::parse("https://localhost:443").unwrap();

    for seed in 0..seeds {
      let mut rng = SeedRng::new(seed);
      let start = LazyTimer::<TokioRuntime>::now();
      let world = SimWorld::new(seed.wrapping_add(10_000), start);
      world
        .lock()
        .unwrap()
        .set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(5)));
      let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));

      let tc_ms = [300u64, 500, 800][rng.range(3)];
      let ts_ms = [200u64, 400, 800][rng.range(3)];
      let eff_ms = tc_ms.min(ts_ms);
      let margin_ms = 2_000u64.min(eff_ms / 2);

      let s0_addr = sim_addr(1, 443);
      let s1_addr = sim_addr(2, 443);

      let acts = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
      let make_srv = |addr: SocketAddr, srv_acts: Arc<Mutex<HashMap<String, usize>>>| {
        let s_cfg = ServerConfig::new(
          ServerOptions::new(srv_tls.clone())
            .with_limits(Limits::server().with_max_request_streams(8))
            .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_millis(ts_ms))))
            .isolate_panics(false),
        )
        .unwrap();
        spawn_sim_server(Arc::clone(&world), addr, s_cfg, move |eng, ev, now| {
          if let Event::Head(key) = ev
            && let Some(req) = eng.take_request(*key)
          {
            let path = req.head().path_and_query().to_owned();
            let count = {
              let mut map = srv_acts.lock().unwrap();
              let entry = map.entry(path.clone()).or_insert(0);
              *entry += 1;
              *entry
            };
            assert_eq!(count, 1, "seed={seed} S1: server acted on {path} twice");
            let payload = Bytes::from(path.into_bytes());
            let head = ResponseHead::new(StatusCode::OK);
            if eng
              .respond(now, *key, &head, BodyLength::Exact(payload.len() as u64), false)
              .is_ok()
            {
              let _ = eng.send(now, *key, payload);
              let _ = eng.finish(now, *key, None);
            }
            eng.release(now, *key);
          }
        })
      };

      let (s0_stop, s0_task) = make_srv(s0_addr, Arc::clone(&acts));
      let (s1_stop, s1_task) = make_srv(s1_addr, Arc::clone(&acts));

      // Net 0 degrades mid-seed while net 1 stays up (with optional single refused send).
      let net0_mode = [
        NetMode::Up,
        NetMode::RefuseAll,
        NetMode::Hole,
        NetMode::NoNo,
        NetMode::Leaky,
      ][rng.range(5)];
      let net1_single_fault = rng.range(3) == 0;

      let socks = SimSocketPool::new(Arc::clone(&world), 40_000);
      // First dial tries s0 (net 0); subsequent dials go to s1 (net 1, always up).
      let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s0_addr])], vec![s1_addr]);
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(cli_tls.clone()))
        .with_resolver(resolver);
      let opts = ClientOptions::default()
        .with_timeouts(
          Timeouts::client()
            .with_idle(Some(Duration::from_millis(tc_ms)))
            .with_response_head(Some(Duration::from_millis(eff_ms * 3))),
        )
        .with_keep_alive(None);
      let h3 = H3::<SimUdp>::new(dial, opts)
        .unwrap()
        .with_socket_factory(socks.make_factory());
      let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(
        h3,
        PoolLimits::default().with_max_draining_per_origin(3),
        &Timeouts::client().with_idle(None),
      );

      // Establish connection 0 on net 0 with one warmup request.
      let (c0, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
      let r0 = c0
        .send_request(Request::get("https://localhost/w0").unwrap())
        .await
        .expect("seed warmup");
      assert_eq!(r0.into_body().collect(64).await.unwrap(), b"/w0");
      let c0_addr = socks.addr_at(0);

      // Optionally stay quiet past `quiet` to exercise S6 before fault injection.
      let slept_past_quiet = rng.range(4) == 0;
      if slept_past_quiet {
        let wait_ms = eff_ms.saturating_sub(margin_ms).saturating_add(40);
        step_paused(wait_ms, 10).await;
      } else {
        let mut w = world.lock().unwrap();
        if let Some(slot) = w.endpoints.get_mut(&c0_addr) {
          match net0_mode {
            NetMode::Up => {}
            NetMode::RefuseAll => slot.refuse_every = Some(1),
            NetMode::Hole => slot.drop_outgoing_after = Some(0),
            NetMode::NoNo => {
              slot.drop_outgoing_after = Some(0);
              slot.refuse_every = Some(2);
            }
            NetMode::Leaky => slot.refuse_every = Some(5),
          }
        }
      }
      drop(c0);

      // Run 4 callers, each with fulmar-http's one repeat on Unprocessed from a reused connection!
      let mut caller_tasks = Vec::with_capacity(4);
      for i in 0..4usize {
        let pool = pool.clone();
        let origin = origin.clone();
        let world = Arc::clone(&world);
        let socks = Arc::clone(&socks);
        let delay_ms = (rng.range(4) as u64) * 15;
        caller_tasks.push(::tokio::spawn(async move {
          if delay_ms > 0 {
            ::tokio::time::sleep(Duration::from_millis(delay_ms)).await;
          }
          let path = format!("/req/{i}");
          let mut req = Some(Request::get(&format!("https://localhost{path}")).unwrap());
          let mut last_unprocessed = false;
          for attempt in 0..2usize {
            let t_chk = LazyTimer::<TokioRuntime>::now();
            let (conn, reused) = take_shared(
              ::tokio::time::timeout(Duration::from_secs(5), pool.checkout(&origin, Want::new()))
                .await
                .unwrap_or_else(|_| panic!("seed={seed} S5: checkout waited too long"))
                .unwrap(),
            );
            assert!(
              LazyTimer::<TokioRuntime>::now().saturating_duration_since(t_chk)
                < Duration::from_secs(2),
              "seed={seed} S5: dial stalled"
            );
            // Inject at most one single refused send on net 1 when testing S7.
            if net1_single_fault && i == 0 && attempt == 1 && socks.dial_count.load(Ordering::SeqCst) >= 2 {
              let c1_addr = socks.addr_at(1);
              if let Some(slot) = world.lock().unwrap().endpoints.get_mut(&c1_addr) {
                slot.scripted_send_faults.push_back(SendFault::Error(io::Error::from(
                  io::ErrorKind::HostUnreachable,
                )));
              }
            }
            let r = req.take().unwrap();
            match conn.send_request(r).await {
              Ok(resp) => {
                let body = resp.into_body().collect(64).await.unwrap();
                assert_eq!(body, path.as_bytes(), "seed={seed}: body mismatch");
                return;
              }
              Err(send_err) => {
                if send_err.error().retry_class() == RetryClass::Unprocessed {
                  last_unprocessed = true;
                  if reused && attempt == 0 {
                    let (_, returned) = send_err.into_parts();
                    req = returned.map(|b| *b);
                    if req.is_some() {
                      continue;
                    }
                  }
                } else {
                  // S8: a silent-hole request may fail with Unknown/IdleClosed, never Unprocessed.
                  return;
                }
              }
            }
          }
          assert!(
            !last_unprocessed,
            "seed={seed} S3: Unprocessed must not be the caller's last word on a working second network"
          );
        }));
      }

      // S2: every caller returns promptly.
      for h in caller_tasks {
        ::tokio::time::timeout(Duration::from_secs(10), h)
          .await
          .unwrap_or_else(|_| panic!("seed={seed} S2: caller hung"))
          .unwrap();
      }

      // S7: when net 0 was Leaky (working path refusing 1 in 5) and we didn't sleep past quiet,
      // connection 0 must have stayed open and no second dial occurred!
      if !slept_past_quiet && matches!(net0_mode, NetMode::Leaky) && pool.stats().shared() == 1 {
        assert_eq!(
          socks.dial_count.load(Ordering::SeqCst),
          1,
          "seed={seed} S7: leaky working path must not trigger extra dial"
        );
      }

      drop(pool);
      s0_stop.store(true, Ordering::Release);
      s1_stop.store(true, Ordering::Release);
      pump_stop.store(true, Ordering::Release);
      s0_task.abort();
      s1_task.abort();
      pump_task.abort();
    }
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn client_stats_publishes_answers_dropped() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9_201, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));

    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(2, 50_201);
    let s_cfg = make_server_config(
      &certs,
      Limits::server(),
      Timeouts::server().with_idle(Some(Duration::from_secs(60))),
    );
    let (s_stop, s_task) = spawn_sim_server(Arc::clone(&world), s_addr, s_cfg, |_, _, _| {});

    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client().with_idle(Some(Duration::from_secs(60))),
      None,
    );
    let c_io = SimSocket::bind(Arc::clone(&world), c_addr);
    let (conn, drv) = Connecting::<SimUdp>::with_socket(s_addr, SERVER_NAME, c_cfg, c_io)
      .await
      .unwrap();
    let drv_task = ::tokio::spawn(drv);
    assert_eq!(conn.stats().answers_dropped(), 0);

    // Block client socket sends and space unknown-CID short-header packets past quinn-proto's
    // 20 ms stateless-reset rate limit so answers fill the 64-slot queue and drop.
    {
      let mut w = world.lock().unwrap();
      if let Some(slot) = w.endpoints.get_mut(&c_addr) {
        slot.writable = false;
      }
    }
    for i in 0..100u64 {
      let wakes = {
        let now = LazyTimer::<TokioRuntime>::now();
        let mut w = world.lock().unwrap();
        let mut wakes = w.advance_to(now);
        let mut pkt = [0x40u8; 64];
        pkt[1..9].copy_from_slice(&(i + 1).to_be_bytes());
        w.net.send(s_addr, c_addr, 0, None, &pkt);
        if let Some(wk) = w.wake_pump() {
          wakes.push(wk);
        }
        wakes
      };
      for wk in wakes {
        wk.wake();
      }
      ::tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
      conn.stats().answers_dropped() >= 20,
      "client stats must publish dropped stateless-reset answers, got {}",
      conn.stats().answers_dropped()
    );

    let write_wk = {
      let mut w = world.lock().unwrap();
      w.endpoints.get_mut(&c_addr).and_then(|slot| {
        slot.writable = true;
        slot.write_waker.take()
      })
    };
    if let Some(wk) = write_wk {
      wk.wake();
    }

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    s_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn a_server_that_thinks_for_a_minute() {
  use crate::ServerEndpoint;
  use fulmar_proto::Response;

  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9_301, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let srv_io = SimSocket::bind(Arc::clone(&world), s_addr);
    let s_opts = ServerOptions::new(certs.server.clone()).with_timeouts(
      Timeouts::server()
        .with_idle(Some(Duration::from_secs(120)))
        .with_request_head(Some(Duration::from_secs(90)))
        .with_write(Some(Duration::from_secs(90))),
    );
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(srv_io, s_opts).unwrap();
    let ep_handle = ep.handle();
    let srv_drv_task = ::tokio::spawn(srv_drv);
    let accept_task = ::tokio::spawn(async move {
      while let Some(mut sc) = ep.accept().await {
        ::tokio::spawn(async move {
          while let Ok(Some(ex)) = sc.next_request().await {
            ::tokio::spawn(async move {
              let (req, responder) = ex.into_parts();
              if req.head().path() == "/think" {
                ::tokio::time::sleep(Duration::from_secs(60)).await;
                let _ = responder
                  .respond(Response::new(StatusCode::OK).with_body("thought"))
                  .await;
              } else {
                let _ = responder
                  .respond(Response::new(StatusCode::OK).with_body("ok"))
                  .await;
              }
            });
          }
        });
      }
    });

    let socks = SimSocketPool::new(Arc::clone(&world), 31_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let c_opts = ClientOptions::default()
      .with_keep_alive(Some(Duration::from_secs(15)))
      .with_timeouts(
        Timeouts::client()
          .with_idle(Some(Duration::from_secs(120)))
          .with_response_head(Some(Duration::from_secs(90))),
      );
    let h3 = make_h3_sim(&certs, resolver, &socks, c_opts);
    let pool = ClientPool::<TokioRuntime, H3<SimUdp>>::new(
      h3,
      PoolLimits::default(),
      &Timeouts::client().with_idle(Some(Duration::from_secs(120))),
    );
    let origin = Origin::parse("https://localhost:443").unwrap();

    // Warmup exchange so handshake/SETTINGS settle before counting datagrams.
    let (conn, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let w = conn
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(w.into_body().collect(64).await.unwrap(), b"ok");
    step_paused(100, 10).await;
    let c_addr = socks.last_addr();

    // Fire the 60-second thinking request.
    let req_conn = conn.clone();
    let slow_task = ::tokio::spawn(async move {
      let resp = req_conn
        .send_request(Request::get("https://localhost/think").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      resp.into_body().collect(64).await.unwrap()
    });
    // Wait for the request and its QUIC ACK to settle, then start recording client datagrams.
    step_paused(200, 10).await;
    {
      let mut w = world.lock().unwrap();
      let slot = w.endpoints.get_mut(&c_addr).unwrap();
      slot.sent_log.clear();
      slot.record_sent = true;
    }

    // Step across the full 60-second server think time: connection stays open, pool reuses it
    // without a second dial, and only keep-alive PINGs leave the client.
    for sec in 0..60u32 {
      assert!(
        conn.is_open(),
        "connection must stay open at second {sec} while server thinks"
      );
      if sec == 30 {
        let (again, reused) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
        assert!(
          reused,
          "pool must reuse open connection while server thinks"
        );
        assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);
        drop(again);
      }
      step_paused(1_000, 4).await;
    }

    let sent_during_think = world
      .lock()
      .unwrap()
      .endpoints
      .get(&c_addr)
      .unwrap()
      .sent_log
      .len();
    assert!(
      (3..=5).contains(&sent_during_think),
      "expected only 15 s keep-alive packets during 60 s think time, got {sent_during_think}"
    );
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);

    let body = ::tokio::time::timeout(Duration::from_secs(5), slow_task)
      .await
      .expect("slow response did not arrive after 60 seconds")
      .unwrap();
    assert_eq!(body, b"thought");

    conn.shutdown();
    drop(conn);
    drop(pool);
    let _ = ep_handle.shutdown(Some(Duration::from_secs(2))).await;
    srv_drv_task.abort();
    accept_task.abort();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn what_a_refused_send_says() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9_302, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (_, _, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);
    let c_addr = sim_addr(10, 31_100);
    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client().with_idle(Some(Duration::from_secs(60))),
      None,
    );
    let c_io = SimSocket::bind(Arc::clone(&world), c_addr);
    let (conn, drv) = Connecting::<SimUdp>::with_socket(s_addr, SERVER_NAME, c_cfg, c_io)
      .await
      .unwrap();
    let drv_task = ::tokio::spawn(drv);
    let w = conn
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(w.into_body().collect(64).await.unwrap(), b"/warm");
    step_paused(60, 10).await;

    // 1. Every local + ICMP unreachable kind increments `stats.unreachable()`.
    let unreachable_kinds = [
      io::ErrorKind::ConnectionRefused,
      io::ErrorKind::NetworkDown,
      io::ErrorKind::NetworkUnreachable,
      io::ErrorKind::HostUnreachable,
      io::ErrorKind::AddrNotAvailable,
      io::ErrorKind::PermissionDenied,
    ];
    let mut expected_unreachable = 0u64;
    for (i, kind) in unreachable_kinds.into_iter().enumerate() {
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Error(io::Error::from(kind)));
      let r = conn
        .send_request(Request::get(&format!("https://localhost/u/{i}")).unwrap())
        .await
        .unwrap();
      assert_eq!(r.status(), StatusCode::OK);
      step_paused(80, 10).await;
      expected_unreachable += 1;
      assert_eq!(
        conn.stats().unreachable(),
        expected_unreachable,
        "send error {kind:?} must count as unreachable"
      );
      assert!(conn.is_open(), "single {kind:?} on working path stays open");
    }

    // 2. EMSGSIZE counts as MTU (not unreachable, no doubt).
    #[cfg(target_os = "linux")]
    let emsgsize_code = 90;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let emsgsize_code = 40;
    #[cfg(windows)]
    let emsgsize_code = 10040;
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", windows)))]
    let emsgsize_code = 90;
    let mtu_err = io::Error::from_raw_os_error(emsgsize_code);
    assert!(quinn_udp::is_msg_size_err(&mtu_err));
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c_addr)
      .unwrap()
      .scripted_send_faults
      .push_back(SendFault::Error(mtu_err));
    let r = conn
      .send_request(Request::get("https://localhost/mtu").unwrap())
      .await
      .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    step_paused(80, 10).await;
    assert_eq!(
      conn.stats().unreachable(),
      expected_unreachable,
      "EMSGSIZE must not count as unreachable"
    );
    assert!(conn.is_open());

    // 3. Every other send error kind counts as `Other` (no unreachable increment, no doubt).
    let other_kinds = [
      io::ErrorKind::InvalidInput,
      io::ErrorKind::OutOfMemory,
      io::ErrorKind::BrokenPipe,
      io::ErrorKind::Interrupted,
      io::ErrorKind::TimedOut,
      io::ErrorKind::Other,
    ];
    for (i, kind) in other_kinds.into_iter().enumerate() {
      world
        .lock()
        .unwrap()
        .endpoints
        .get_mut(&c_addr)
        .unwrap()
        .scripted_send_faults
        .push_back(SendFault::Error(io::Error::from(kind)));
      let r = conn
        .send_request(Request::get(&format!("https://localhost/o/{i}")).unwrap())
        .await
        .unwrap();
      assert_eq!(r.status(), StatusCode::OK);
      step_paused(80, 10).await;
      assert_eq!(
        conn.stats().unreachable(),
        expected_unreachable,
        "send error {kind:?} must count as Other"
      );
      assert!(conn.is_open());
    }

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn network_changed() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9_303, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s1_addr = sim_addr(1, 443);
    let s2_addr = sim_addr(2, 443);

    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let (_, _, s1_stop, s1_task) =
      spawn_path_echo_server(Arc::clone(&world), s1_addr, s_cfg.clone());
    let (s2_seen, _, s2_stop, s2_task) = spawn_path_echo_server(Arc::clone(&world), s2_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 31_200);
    let (resolver, _) = ScriptedResolver::sequence(vec![Ok(vec![s1_addr])], vec![s2_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let h3_handle = h3.clone();
    let pool = Arc::new(ClientPool::<TokioRuntime, H3<SimUdp>>::new(
      h3,
      PoolLimits::default(),
      &Timeouts::client(),
    ));
    let origin = Origin::parse("https://localhost:443").unwrap();

    let (conn1, _) = take_shared(pool.checkout(&origin, Want::new()).await.unwrap());
    let w = conn1
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(w.into_body().collect(64).await.unwrap(), b"/warm");
    step_paused(50, 10).await;
    assert_eq!(socks.dial_count.load(Ordering::SeqCst), 1);

    // Drop outgoing packets on old connection so it stays in doubt after network_changed().
    let c1_addr = socks.last_addr();
    world
      .lock()
      .unwrap()
      .endpoints
      .get_mut(&c1_addr)
      .unwrap()
      .drop_outgoing_after = Some(0);

    h3_handle.network_changed();
    yield_rounds(6).await;
    assert!(
      !conn1.is_open(),
      "H3::network_changed must mark existing connection in doubt at once"
    );

    // Two concurrent requests immediately behind network_changed must coalesce into ONE new dial.
    let p1 = Arc::clone(&pool);
    let p2 = Arc::clone(&pool);
    let o1 = origin.clone();
    let o2 = origin.clone();
    let t1 = ::tokio::spawn(async move {
      let (c, _) = take_shared(p1.checkout(&o1, Want::new()).await.unwrap());
      let r = c
        .send_request(Request::get("https://localhost/a").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    let t2 = ::tokio::spawn(async move {
      let (c, _) = take_shared(p2.checkout(&o2, Want::new()).await.unwrap());
      let r = c
        .send_request(Request::get("https://localhost/b").unwrap())
        .await
        .unwrap();
      r.into_body().collect(64).await.unwrap()
    });
    let (b1, b2) = (t1.await.unwrap(), t2.await.unwrap());
    assert_eq!(b1, b"/a");
    assert_eq!(b2, b"/b");
    assert_eq!(
      socks.dial_count.load(Ordering::SeqCst),
      2,
      "two concurrent requests behind network_changed must share one new dial"
    );
    assert_eq!(s2_seen.lock().unwrap().len(), 2);

    drop(conn1);
    drop(pool);
    s1_stop.store(true, Ordering::Release);
    s2_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    s1_task.abort();
    s2_task.abort();
    pump_task.abort();
  })
  .await;
}

#[::tokio::test(start_paused = true)]
async fn the_list_does_not_grow() {
  bounded(async {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9_304, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let s_addr = sim_addr(1, 443);

    let s_cfg = make_server_config(
      &certs,
      Limits::server().with_max_connections(256),
      Timeouts::server().with_idle(Some(Duration::from_secs(5))),
    );
    let (_, _, srv_stop, srv_task) = spawn_path_echo_server(Arc::clone(&world), s_addr, s_cfg);

    let socks = SimSocketPool::new(Arc::clone(&world), 32_000);
    let (resolver, _) = ScriptedResolver::fixed(vec![s_addr]);
    let h3 = make_h3_sim(&certs, resolver, &socks, ClientOptions::default());
    let origin = Origin::parse("https://localhost:443").unwrap();

    for i in 0..1_000usize {
      let conn = h3.dial(&origin).await.unwrap();
      let len = h3.test_hubs_len();
      assert!(
        len <= 8,
        "dead hub entries must be pruned on dial; len={len} at iteration {i}"
      );
      conn.shutdown();
      drop(conn);
      step_paused(20, 4).await;
    }
    for _ in 0..50 {
      h3.network_changed();
      if h3.test_hubs_len() == 0 {
        break;
      }
      step_paused(100, 10).await;
    }
    h3.network_changed();
    assert_eq!(
      h3.test_hubs_len(),
      0,
      "all dead hub entries must be pruned after shutdown"
    );

    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  })
  .await;
}
