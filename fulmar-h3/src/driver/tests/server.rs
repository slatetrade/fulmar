//! Unit, simulation, and property tests for the HTTP/3 server (`ServerEndpoint`, `Driver`,
//! `ServerConnection`, `Exchange`, `Responder`, `BodyWriter`).

use super::{
  SERVER_NAME, TestCerts, make_certs, make_client_config,
  sim::{SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  ClientConnection, Connecting, Driver, Exchange, Limits, ServerConnection, ServerEndpoint,
  ServerError, ServerOptions,
  driver::{
    owner::{Hub, Owner, PollMode},
    served::{ServerHubExtra, ServerState, Shards},
    server::ServerEp,
    udp::{TokioUdp, sealed::UdpIo},
  },
  engine::{
    Client, ClientConfig, Code, ConnId, Ecn, Engine, Event, PanicAt, RecvMeta, RequestSettings,
    Server, ServerConfig, ShardId, Stats,
  },
};
use core::{
  future::{Future, poll_fn},
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodySource, Bytes, Error, ErrorKind, Fields, Limit, Method, Phase,
  Request, Response, RetryClass, StatusCode, Timeouts, Version, Wait,
  mux::{Flag, Inbox, Lock, Sharing},
};
use fulmar_tls::rustls::{
  ServerConfig as RustlsServerConfig,
  server::{NoServerSessionStorage, ServerSessionMemoryCache, StoresServerSessions},
};
use quic_sim::Plan;
use std::{
  collections::VecDeque,
  io,
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::Wake,
  time::Instant,
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

const PAUSED_LIMIT: Duration = Duration::from_secs(3600);
const ONE_WAY: Duration = Duration::from_millis(10);

fn sim_addr(last: u8, port: u16) -> SocketAddr {
  SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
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

async fn bounded<F: Future>(fut: F) -> F::Output {
  ::tokio::time::timeout(PAUSED_LIMIT, fut)
    .await
    .expect("test future hung past 1-hour paused timeout")
}

struct VecSource {
  chunks: VecDeque<Bytes>,
  trailers: Option<Fields>,
  length: BodyLength,
  fail_after: Option<usize>,
  polls: Arc<AtomicUsize>,
  abandoned: Arc<AtomicBool>,
  completed: Arc<AtomicBool>,
}

impl VecSource {
  fn new(chunks: Vec<Bytes>, trailers: Option<Fields>, exact: bool) -> Self {
    let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    Self {
      chunks: chunks.into_iter().collect(),
      trailers,
      length: if exact {
        BodyLength::Exact(total)
      } else {
        BodyLength::Unknown
      },
      fail_after: None,
      polls: Arc::new(AtomicUsize::new(0)),
      abandoned: Arc::new(AtomicBool::new(false)),
      completed: Arc::new(AtomicBool::new(false)),
    }
  }
}

impl BodySource for VecSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    let n = self.polls.fetch_add(1, Ordering::AcqRel);
    if self.fail_after == Some(n) {
      return Poll::Ready(Some(Err(Error::new(
        ErrorKind::BodySource,
        RetryClass::Unknown,
      ))));
    }
    match self.chunks.pop_front() {
      Some(chunk) => {
        if let BodyLength::Exact(rem) = self.length {
          self.length = BodyLength::Exact(rem.saturating_sub(chunk.len() as u64));
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      None => Poll::Ready(None),
    }
  }

  fn length(&self) -> BodyLength {
    self.length
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {
    self.completed.store(true, Ordering::Release);
  }

  fn abandon(self: Box<Self>) {
    self.abandoned.store(true, Ordering::Release);
  }
}

/// Source that yields one chunk, then stays `Pending` until woken/dropped.
struct PendingSource {
  first: Option<Bytes>,
  abandoned: Arc<AtomicBool>,
}

impl BodySource for PendingSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Some(b) = self.first.take() {
      return Poll::Ready(Some(Ok(b)));
    }
    Poll::Pending
  }

  fn length(&self) -> BodyLength {
    BodyLength::Unknown
  }

  fn abandon(self: Box<Self>) {
    self.abandoned.store(true, Ordering::Release);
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
      let mut g = self.ready.lock().unwrap();
      *g = true;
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
        let mut g = state.ready.lock().unwrap();
        while !*g {
          g = state.cv.wait(g).unwrap();
        }
        *g = false;
      }
    }
  }
}

struct SimServerHarness {
  certs: TestCerts,
  world: Arc<Mutex<SimWorld>>,
  server_addr: SocketAddr,
  pump_stop: Arc<AtomicBool>,
  pump_task: ::tokio::task::JoinHandle<()>,
  next_client_port: u16,
}

impl SimServerHarness {
  fn start(
    seed: u64,
    server_opts: impl FnOnce(&TestCerts) -> ServerOptions,
  ) -> (Self, ServerEndpoint, Driver<SimUdp>) {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(seed, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let server_addr = sim_addr(1, 443);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let srv_io = SimSocket::bind(world.clone(), server_addr);
    let opts = server_opts(&certs);
    let (ep, drv) = ServerEndpoint::with_socket::<SimUdp>(srv_io, opts).unwrap();
    (
      Self {
        certs,
        world,
        server_addr,
        pump_stop,
        pump_task,
        next_client_port: 10_000,
      },
      ep,
      drv,
    )
  }

  fn next_client_addr(&mut self) -> SocketAddr {
    let port = self.next_client_port;
    self.next_client_port = self.next_client_port.wrapping_add(1).max(10_000);
    let octet = 10u8.saturating_add(((port / 1000) % 200) as u8);
    sim_addr(octet, port)
  }

  async fn connect_client(
    &mut self,
    limits: Limits,
    timeouts: Timeouts,
  ) -> (
    ClientConnection,
    ::tokio::task::JoinHandle<Result<(), Error>>,
  ) {
    let c_cfg = make_client_config(&self.certs, limits, timeouts, None);
    let c_addr = self.next_client_addr();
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

/// Drives a bare `Engine<Client>` over a `SimSocket` for tests that send `STOP_SENDING`, observe
/// `100 Continue`, or hold streams by hand.
struct ManualClient {
  engine: Engine<Client>,
  conn: ConnId,
  io: SimSocket,
}

impl ManualClient {
  async fn connect(
    world: Arc<Mutex<SimWorld>>,
    c_addr: SocketAddr,
    s_addr: SocketAddr,
    cfg: Arc<ClientConfig>,
  ) -> Self {
    let io = SimSocket::bind(world, c_addr);
    let now = LazyTimer::<TokioRuntime>::now();
    let mut engine = Engine::<Client>::new(cfg, io.may_fragment(), now).unwrap();
    let conn = engine.connect(now, s_addr, SERVER_NAME).unwrap();
    let mut cli = Self { engine, conn, io };
    loop {
      let events = cli.step();
      if events.iter().any(|e| matches!(e, Event::Connected(_))) {
        return cli;
      }
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
  }

  fn step(&mut self) -> Vec<Event> {
    let now = LazyTimer::<TokioRuntime>::now();
    let mut rx_buf = [0u8; 65_535];
    let mut metas = [quinn_udp::RecvMeta::default()];
    let mut slices = [io::IoSliceMut::new(&mut rx_buf)];
    let mut ncx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Ok(n)) = self.io.poll_recv(&mut ncx, &mut slices, &mut metas) {
      if n == 0 {
        break;
      }
      let m = metas[0];
      let meta = RecvMeta::new(m.addr).with_stride(m.stride);
      self
        .engine
        .handle_datagrams(now, &meta, &slices[0][..m.len]);
    }
    if self.engine.poll_timeout().is_some_and(|t| t <= now) {
      self.engine.handle_timeout(now);
    }
    let mut out = Vec::new();
    while let Some(ev) = self.engine.poll_event() {
      out.push(ev);
    }
    let mut tx_buf = Vec::new();
    while let Some(tx) = self.engine.poll_transmit(now, 1, &mut tx_buf) {
      let utx = quinn_udp::Transmit {
        destination: tx.destination(),
        ecn: tx.ecn().map(|e| match e {
          Ecn::Ect0 => quinn_udp::EcnCodepoint::Ect0,
          Ecn::Ect1 => quinn_udp::EcnCodepoint::Ect1,
          Ecn::Ce => quinn_udp::EcnCodepoint::Ce,
        }),
        contents: &tx_buf,
        segment_size: tx.segment_size(),
        src_ip: tx.source_ip(),
      };
      let _ = self.io.try_send(&utx);
    }
    out
  }
}

// ============================================================================
// 1. a_thousand_exchanges
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_thousand_exchanges() {
  async fn handle_ex(ex: Exchange) {
    let (req, responder) = ex.into_parts();
    let method = req.head().method().clone();
    let path = req.head().path().to_owned();
    if method == Method::HEAD {
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'h'; 200])))
        .await;
      return;
    }
    if path == "/204" {
      let _ = responder
        .respond(Response::new(StatusCode::NO_CONTENT))
        .await;
      return;
    }
    if path == "/304" {
      let _ = responder
        .respond(Response::new(StatusCode::NOT_MODIFIED))
        .await;
      return;
    }
    let mut body = req.into_body();
    let mut got = Vec::new();
    while let Some(item) = body.data().await {
      let Ok(chunk) = item else { return };
      got.extend_from_slice(&chunk);
    }
    let rtr = body.trailers();
    match path.as_str() {
      "/known" => {
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(Bytes::from(got)))
          .await;
      }
      "/channel" => {
        let (mut tx, body) = Body::channel(16 * 1024);
        ::tokio::spawn(async move {
          for p in got.chunks(4096) {
            if tx.send(Bytes::copy_from_slice(p)).await.is_err() {
              return;
            }
          }
          let mut tr = Fields::new();
          let _ = tr.append("x-ch", "1");
          tx.finish(Some(tr));
        });
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await;
      }
      "/source" => {
        let chunks: Vec<Bytes> = got.chunks(4096).map(Bytes::copy_from_slice).collect();
        let mut tr = Fields::new();
        let _ = tr.append("x-src", "1");
        let src = VecSource::new(chunks, Some(tr), false);
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
          .await;
      }
      _ => {
        let mut head = Response::new(StatusCode::OK).map_body(|_| ());
        if let Some(tr) = rtr
          && let Some(val) = tr.get("x-req")
        {
          let _ = head.head_mut().fields_mut().append("x-saw", val);
        }
        let Ok(mut w) = responder.start(head, BodyLength::Unknown).await else {
          return;
        };
        for p in got.chunks(8192) {
          if w.send(Bytes::copy_from_slice(p)).await.is_err() {
            return;
          }
        }
        let mut tr = Fields::new();
        let _ = tr.append("x-wr", "1");
        let _ = w.finish(Some(&tr)).await;
      }
    }
  }

  for (idx, spawn_each) in [true, false].into_iter().enumerate() {
    let (mut env, mut ep, drv) = SimServerHarness::start(6001 + idx as u64, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(100))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let accept_task = ::tokio::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        ::tokio::spawn(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            if spawn_each {
              ::tokio::spawn(handle_ex(ex));
            } else {
              handle_ex(ex).await;
            }
          }
        });
      }
    });

    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut tasks = Vec::new();
    for i in 0..500usize {
      let c = cli.clone();
      let fut = async move {
        match i % 7 {
          0 => {
            let r = c
              .send_request(Request::new(Method::HEAD, "https://localhost/h").unwrap())
              .await
              .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.into_body().collect(64).await.unwrap().is_empty());
          }
          1 => {
            let r = c
              .send_request(Request::get("https://localhost/204").unwrap())
              .await
              .unwrap();
            assert_eq!(r.status(), StatusCode::NO_CONTENT);
            assert!(r.into_body().collect(64).await.unwrap().is_empty());
          }
          2 => {
            let r = c
              .send_request(Request::get("https://localhost/304").unwrap())
              .await
              .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
            assert!(r.into_body().collect(64).await.unwrap().is_empty());
          }
          3 => {
            let payload = vec![(i % 251) as u8; [0, 400, 16 * 1024, 17_000][(i / 7) % 4]];
            let r = c
              .send_request(
                Request::post("https://localhost/known")
                  .unwrap()
                  .with_body(payload.clone()),
              )
              .await
              .unwrap();
            assert_eq!(r.into_body().collect(64 * 1024).await.unwrap(), payload);
          }
          4 => {
            let payload = vec![(i % 251) as u8; 5000];
            let r = c
              .send_request(
                Request::post("https://localhost/channel")
                  .unwrap()
                  .with_body(payload.clone()),
              )
              .await
              .unwrap();
            let mut b = r.into_body();
            let mut got = Vec::new();
            while let Some(ch) = b.data().await {
              got.extend_from_slice(&ch.unwrap());
            }
            assert_eq!(got, payload);
            assert_eq!(b.trailers().unwrap().get("x-ch"), Some(b"1".as_slice()));
          }
          5 => {
            let payload = vec![((i * 3) % 251) as u8; 5000];
            let r = c
              .send_request(
                Request::post("https://localhost/source")
                  .unwrap()
                  .with_body(payload.clone()),
              )
              .await
              .unwrap();
            let mut b = r.into_body();
            let mut got = Vec::new();
            while let Some(ch) = b.data().await {
              got.extend_from_slice(&ch.unwrap());
            }
            assert_eq!(got, payload);
            assert_eq!(b.trailers().unwrap().get("x-src"), Some(b"1".as_slice()));
          }
          _ => {
            let payload = vec![((i * 5) % 251) as u8; 8000];
            let mut tr = Fields::new();
            tr.append("x-req", format!("v{i}")).unwrap();
            let r = c
              .send_request(
                Request::post("https://localhost/writer")
                  .unwrap()
                  .with_body(Body::full_with_trailers(payload.clone(), tr)),
              )
              .await
              .unwrap();
            assert_eq!(r.fields().get("x-saw"), Some(format!("v{i}").as_bytes()));
            let mut b = r.into_body();
            let mut got = Vec::new();
            while let Some(ch) = b.data().await {
              got.extend_from_slice(&ch.unwrap());
            }
            assert_eq!(got, payload);
            assert_eq!(b.trailers().unwrap().get("x-wr"), Some(b"1".as_slice()));
          }
        }
      };
      if spawn_each {
        tasks.push(::tokio::spawn(fut));
      } else {
        bounded(fut).await;
      }
    }
    for t in tasks {
      bounded(t).await.unwrap();
    }
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(accept_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 2. every_drop_leaves_a_whole_or_a_reset
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn every_drop_leaves_a_whole_or_a_reset() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6010, |c| {
    ServerOptions::new(c.server.clone()).with_limits(
      Limits::server().with_common(fulmar_proto::Limits::server().with_send_high_water(1024)),
    )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let (cli1, cli1_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let (cli2, cli2_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn1 = bounded(ep.accept()).await.unwrap();
  let mut sconn2 = bounded(ep.accept()).await.unwrap();
  // Keep cli2's server connection serving ordinary requests so we check isolation.
  let sconn2_task = ::tokio::spawn(async move {
    while let Ok(Some(ex)) = sconn2.next_request().await {
      let (_req, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("other-conn"))
        .await;
    }
  });

  // 1. Cancel `accept` and `next_request` at Pending -> safe to cancel.
  {
    let mut f = std::pin::pin!(ep.accept());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
  }
  {
    let mut f = std::pin::pin!(sconn1.next_request());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
  }

  let scenarios = [
    "drop-exchange",
    "drop-responder",
    "drop-respond-before-poll",
    "drop-respond-source-pending",
    "drop-start-before-poll",
    "drop-writer-no-finish",
    "cancel-inform-before-poll",
    "cancel-peer-closed-then-ok",
    "cancel-writer-closed-then-ok",
  ];

  // Serve scenarios alongside 10 healthy exchanges on conn 1 and 1 on conn 2.
  let srv_task = ::tokio::spawn(async move {
    while let Ok(Some(ex)) = sconn1.next_request().await {
      let path = ex.request().head().path().to_owned();
      ::tokio::spawn(async move {
        match path.as_str() {
          "/drop-exchange" => drop(ex),
          "/drop-responder" => {
            let (_req, r) = ex.into_parts();
            drop(r);
          }
          "/drop-respond-before-poll" => {
            let (_req, r) = ex.into_parts();
            let fut = r.respond(Response::new(StatusCode::OK).with_body("never"));
            drop(fut);
          }
          "/drop-respond-source-pending" => {
            let (_req, r) = ex.into_parts();
            let ab = Arc::new(AtomicBool::new(false));
            let src = PendingSource {
              first: Some(Bytes::copy_from_slice(b"part")),
              abandoned: ab.clone(),
            };
            let mut fut = Box::pin(
              r.respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src)))),
            );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            drop(fut);
            assert!(ab.load(Ordering::Acquire));
          }
          "/drop-start-before-poll" => {
            let (_req, r) = ex.into_parts();
            let fut = r.start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            );
            drop(fut);
          }
          "/drop-writer-no-finish" => {
            let (_req, r) = ex.into_parts();
            let mut w = r
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            let _ = w.send(Bytes::copy_from_slice(b"partial")).await;
            drop(w);
          }
          "/cancel-inform-before-poll" => {
            let (_req, mut r) = ex.into_parts();
            let fields = Fields::new();
            let fut = r.inform(StatusCode::EARLY_HINTS, &fields);
            drop(fut);
            drop(r);
          }
          "/cancel-peer-closed-then-ok" => {
            let (_req, mut r) = ex.into_parts();
            {
              let mut f = std::pin::pin!(r.peer_closed());
              let mut cx = Context::from_waker(Waker::noop());
              assert!(f.as_mut().poll(&mut cx).is_pending());
            }
            let _ = r
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
          "/cancel-writer-closed-then-ok" => {
            let (_req, r) = ex.into_parts();
            let mut w = r
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            {
              let mut f = std::pin::pin!(w.closed());
              let mut cx = Context::from_waker(Waker::noop());
              assert!(f.as_mut().poll(&mut cx).is_pending());
            }
            w.send(Bytes::copy_from_slice(b"whole")).await.unwrap();
            w.finish(None).await.unwrap();
          }
          _ => {
            let (_req, r) = ex.into_parts();
            let _ = r
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        }
      });
    }
  });

  // Launch 10 healthy exchanges on conn 1 + 1 on conn 2 alongside every dropped scenario.
  let mut healthy = Vec::new();
  for i in 0..10 {
    let c = cli1.clone();
    healthy.push(::tokio::spawn(async move {
      let r = c
        .send_request(Request::get(&format!("https://localhost/ok/{i}")).unwrap())
        .await
        .unwrap();
      assert_eq!(r.status(), StatusCode::OK);
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"ok");
    }));
  }
  let other_task = ::tokio::spawn({
    let c = cli2.clone();
    async move {
      let r = c
        .send_request(Request::get("https://localhost/other").unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"other-conn");
    }
  });

  for sc in scenarios {
    let uri = format!("https://localhost/{sc}");
    match sc {
      "drop-exchange"
      | "drop-responder"
      | "drop-respond-before-poll"
      | "drop-start-before-poll"
      | "cancel-inform-before-poll" => {
        let r = bounded(cli1.send_request(Request::get(&uri).unwrap()))
          .await
          .unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "case {sc}");
        assert!(r.into_body().collect(64).await.unwrap().is_empty());
      }
      "drop-respond-source-pending" | "drop-writer-no-finish" => {
        match bounded(cli1.send_request(Request::get(&uri).unwrap())).await {
          Ok(r) => {
            let err = bounded(r.into_body().collect(1024))
              .await
              .expect_err("truncated response must reset");
            assert_eq!(err.kind(), ErrorKind::Reset, "case {sc}: {err:?}");
            assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()), "case {sc}");
          }
          Err(se) => {
            assert_eq!(se.error().kind(), ErrorKind::Reset, "case {sc}: {se:?}");
            assert_eq!(se.error().code(), Some(Code::INTERNAL_ERROR.get()));
          }
        }
      }
      "cancel-peer-closed-then-ok" => {
        let r = bounded(cli1.send_request(Request::get(&uri).unwrap()))
          .await
          .unwrap();
        assert_eq!(r.into_body().collect(64).await.unwrap(), b"ok");
      }
      "cancel-writer-closed-then-ok" => {
        let r = bounded(cli1.send_request(Request::get(&uri).unwrap()))
          .await
          .unwrap();
        assert_eq!(r.into_body().collect(64).await.unwrap(), b"whole");
      }
      _ => unreachable!(),
    }
  }

  for t in healthy {
    bounded(t).await.unwrap();
  }
  bounded(other_task).await.unwrap();

  // Drop a `shutdown` future while pending -> stop still proceeds!
  drop(cli1);
  drop(cli2);
  {
    let mut sf = std::pin::pin!(handle.shutdown(None));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(sf.as_mut().poll(&mut cx).is_pending());
  }
  bounded(cli1_drv).await.unwrap().unwrap();
  bounded(cli2_drv).await.unwrap().unwrap();
  bounded(drv_task).await.unwrap();
  bounded(srv_task).await.unwrap();
  bounded(sconn2_task).await.unwrap();
  assert!(bounded(ep.accept()).await.is_none());
  env.stop_pump();
}

// ============================================================================
// 3. a_request_that_nobody_took
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_request_that_nobody_took() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6020, |c| {
    ServerOptions::new(c.server.clone()).with_limits(Limits::server().with_max_request_streams(100))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let (cli1, cli1_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let (cli2, cli2_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn1 = bounded(ep.accept()).await.unwrap();
  let mut sconn2 = bounded(ep.accept()).await.unwrap();

  // Keep conn 2 answering everything cleanly.
  let sconn2_task = ::tokio::spawn(async move {
    while let Ok(Some(ex)) = sconn2.next_request().await {
      let (req, resp) = ex.into_parts();
      let path = req.head().path().to_owned();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body(path))
        .await;
    }
  });

  // Send request 0 (which will be taken by a handler) and 10 more (which wait in conn 1's queue).
  let taken_req = ::tokio::spawn({
    let c = cli1.clone();
    async move {
      c.send_request(Request::get("https://localhost/taken").unwrap())
        .await
    }
  });
  let taken_ex = bounded(sconn1.next_request()).await.unwrap().unwrap();
  assert_eq!(taken_ex.request().head().path(), "/taken");
  let taken_handler = ::tokio::spawn(async move {
    ::tokio::time::sleep(Duration::from_millis(40)).await;
    let (_req, resp) = taken_ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("taken-ok"))
      .await
      .unwrap();
  });

  let mut queued_reqs = Vec::new();
  for i in 0..10 {
    let c = cli1.clone();
    queued_reqs.push(::tokio::spawn(async move {
      c.send_request(Request::get(&format!("https://localhost/q/{i}")).unwrap())
        .await
    }));
  }
  // Let all 10 arrive into sconn1's queue (without polling sconn1.next_request!).
  ::tokio::time::sleep(Duration::from_millis(30)).await;

  // Drop sconn1, and send an 11th request 5 ms later.
  drop(sconn1);
  ::tokio::time::sleep(Duration::from_millis(5)).await;
  let late_req = ::tokio::spawn({
    let c = cli1.clone();
    async move {
      c.send_request(Request::get("https://localhost/q/10").unwrap())
        .await
    }
  });
  queued_reqs.push(late_req);

  // All 11 untaken requests must come back Unprocessed with the request intact, and succeed on conn 2.
  for (i, t) in queued_reqs.into_iter().enumerate() {
    let err = bounded(t)
      .await
      .unwrap()
      .expect_err(&format!("untaken request {i} must be rejected"));
    assert_eq!(
      err.error().retry_class(),
      RetryClass::Unprocessed,
      "untaken {i}: {:?}",
      err.error()
    );
    let req_back = *err.into_parts().1.expect("untaken request must come back");
    let resp = bounded(cli2.send_request(req_back)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      format!("/q/{i}").as_bytes()
    );
  }

  // The taken handler's answer arrives whole!
  bounded(taken_handler).await.unwrap();
  let taken_resp = bounded(taken_req).await.unwrap().unwrap();
  assert_eq!(taken_resp.status(), StatusCode::OK);
  assert_eq!(
    taken_resp.into_body().collect(64).await.unwrap(),
    b"taken-ok"
  );
  drop(cli1);
  let _ = bounded(cli1_drv).await;

  // Part 2: connection waiting in `accept` when `ServerEndpoint` is dropped; already-accepted conn 2 loses nothing!
  let (cli3, cli3_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  ::tokio::time::sleep(Duration::from_millis(30)).await;
  // Do NOT call `ep.accept()`; drop `ep`!
  let unaccepted_req = ::tokio::spawn({
    let c = cli3.clone();
    async move {
      c.send_request(Request::get("https://localhost/unaccepted").unwrap())
        .await
    }
  });
  let accepted_ok = ::tokio::spawn({
    let c = cli2.clone();
    async move {
      c.send_request(Request::get("https://localhost/still-accepted").unwrap())
        .await
    }
  });
  drop(ep);

  let unacc_err = bounded(unaccepted_req)
    .await
    .unwrap()
    .expect_err("unaccepted conn's request must be rejected");
  assert_eq!(unacc_err.error().retry_class(), RetryClass::Unprocessed);
  let acc_resp = bounded(accepted_ok).await.unwrap().unwrap();
  assert_eq!(
    acc_resp.into_body().collect(64).await.unwrap(),
    b"/still-accepted"
  );

  drop(cli2);
  drop(cli3);
  let _ = bounded(cli2_drv).await;
  let _ = bounded(cli3_drv).await;
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(sconn2_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 4. a_connection_behind_the_stop
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_connection_behind_the_stop() {
  let certs = make_certs();
  let start = LazyTimer::<TokioRuntime>::now();
  let world = SimWorld::new(6030, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
  let s_addr = sim_addr(1, 443);
  let c_addr = sim_addr(10, 12000);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let (mut ep, drv) =
    ServerEndpoint::with_socket::<SimUdp>(srv_io, ServerOptions::new(certs.server.clone()))
      .unwrap();
  let handle = ep.handle();

  // Pause-capable wrapper around `drv` so we can place `Stop` in the inbox right before the
  // round in which the handshake finishes in the last fetch.
  let pause = Arc::new(AtomicBool::new(false));
  let resume_notify = Arc::new(::tokio::sync::Notify::new());
  let pause_bg = pause.clone();
  let resume_bg = resume_notify.clone();
  let drv_task = ::tokio::spawn(async move {
    let mut drv = std::pin::pin!(drv);
    loop {
      if pause_bg.load(Ordering::Acquire) {
        resume_bg.notified().await;
        continue;
      }
      let done = poll_fn(|cx| {
        if pause_bg.load(Ordering::Acquire) {
          return Poll::Ready(false);
        }
        match drv.as_mut().poll(cx) {
          Poll::Ready(()) => Poll::Ready(true),
          Poll::Pending => Poll::Pending,
        }
      })
      .await;
      if done {
        break;
      }
    }
  });

  // Start client handshake, let server send its handshake flight, then hold server RX so the
  // client's final handshake packet + GET sit in `slot.rx` while we push `Stop`.
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ));
  // Advance 15 ms so Initial reached server and server sent ServerHello+Finished, then hold RX.
  ::tokio::time::sleep(Duration::from_millis(15)).await;
  {
    let mut w = world.lock().unwrap();
    if let Some(slot) = w.endpoints.get_mut(&s_addr) {
      slot.hold_rx = true;
    }
  }
  // Client completes handshake locally (TLS 1.3 client finishes first!) and sends a GET request.
  let (cli, cli_drv) = bounded(connect_task).await.unwrap().unwrap();
  let cli_drv_task = ::tokio::spawn(cli_drv);
  let req_task = ::tokio::spawn({
    let c = cli.clone();
    async move {
      c.send_request(Request::get("https://localhost/behind").unwrap())
        .await
    }
  });
  ::tokio::time::sleep(Duration::from_millis(25)).await;

  // Pause driver, feed the held handshake+GET datagrams into `Engine` immediately ahead of `Stop`
  // in the same inbox batch so `Event::Connected` waits in the engine's event list while `Stop`
  // runs first (exact same state as a handshake finishing in a round's last fetch ahead of `Stop`).
  pause.store(true, Ordering::Release);
  let (held_arrivals, wake) = {
    let mut w = world.lock().unwrap();
    if let Some(slot) = w.endpoints.get_mut(&s_addr) {
      let arrivals: Vec<_> = slot.rx.drain(..).collect();
      slot.hold_rx = false;
      (arrivals, slot.recv_waker.take())
    } else {
      (Vec::new(), None)
    }
  };
  assert!(
    !held_arrivals.is_empty(),
    "expected held client handshake and request datagrams"
  );
  assert!(handle.with_engine(move |eng, _, now| {
    for a in held_arrivals {
      let meta = RecvMeta::new(a.from());
      eng.handle_datagrams(now, &meta, a.data());
    }
  }));
  let stop_task = ::tokio::spawn({
    let h = handle.clone();
    async move { h.shutdown(None).await }
  });
  for _ in 0..4 {
    ::tokio::task::yield_now().await;
  }
  pause.store(false, Ordering::Release);
  resume_notify.notify_one();
  if let Some(w) = wake {
    w.wake();
  }

  // `accept` must say `None`, the request must come back `Reset(REQUEST_REJECTED)` (`Unprocessed`),
  // proving the connection reached `Stage::Open` / `Event::Connected` behind `Stop` and was dropped
  // instead of enqueued behind `End(None)`, and the driver must end cleanly!
  assert!(bounded(ep.accept()).await.is_none());
  let err = bounded(req_task)
    .await
    .unwrap()
    .expect_err("request behind stop must not succeed");
  assert_eq!(err.error().kind(), ErrorKind::Reset);
  assert_eq!(err.error().code(), Some(Code::REQUEST_REJECTED.get()));
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  assert_eq!(bounded(stop_task).await.unwrap(), 0);
  bounded(drv_task).await.unwrap();
  drop(ep);
  drop(cli);
  let _ = bounded(cli_drv_task).await;
  pump_stop.store(true, Ordering::Release);
  pump_task.abort();
}

// ============================================================================
// 5. everybody_is_answered
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn everybody_is_answered() {
  // Row 1: drop Driver before its first poll -> accept = None, shutdown = 0.
  {
    let (env, mut ep, drv) =
      SimServerHarness::start(6040, |c| ServerOptions::new(c.server.clone()));
    let h = ep.handle();
    drop(drv);
    assert!(bounded(ep.accept()).await.is_none());
    assert_eq!(bounded(h.shutdown(None)).await, 0);
    env.stop_pump();
  }

  // Row 2 (drop in middle, drop on plain thread, time up) & Row 3 (panic in try_send):
  #[derive(Clone, Copy)]
  enum EndWay {
    DropInMiddle,
    DropOnPlainThread,
    TimeUp,
    PanicInTrySend,
  }

  for (idx, way) in [
    EndWay::DropInMiddle,
    EndWay::DropOnPlainThread,
    EndWay::TimeUp,
    EndWay::PanicInTrySend,
  ]
  .into_iter()
  .enumerate()
  {
    let expected_kind = if matches!(way, EndWay::PanicInTrySend) {
      ErrorKind::Internal
    } else {
      ErrorKind::Closed
    };

    let (mut env, mut ep, drv) = SimServerHarness::start(6041 + idx as u64, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(100))
    });
    let handle = ep.handle();
    let drop_slot: Arc<Mutex<Option<Driver<SimUdp>>>> = Arc::new(Mutex::new(None));
    let pull_out = Arc::new(AtomicBool::new(false));
    let drv_task = ::tokio::spawn({
      let drop_slot = drop_slot.clone();
      let pull_out = pull_out.clone();
      let mut drv_opt = Some(drv);
      poll_fn(move |cx| {
        if pull_out.load(Ordering::Acquire) {
          *drop_slot.lock().unwrap() = drv_opt.take();
          return Poll::Ready(());
        }
        let Some(d) = drv_opt.as_mut() else {
          return Poll::Ready(());
        };
        Pin::new(d).poll(cx)
      })
    });

    // Conn 1 (accepted) + Conn 2 (left in `accept` queue behind Conn 1!).
    let (cli1, cli1_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn1 = bounded(ep.accept()).await.unwrap();
    let (cli2, cli2_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    ::tokio::time::sleep(Duration::from_millis(30)).await;

    // On Conn 1, open 5 exchanges:
    // (a) begun streaming body (`data`), with initial bytes arrived
    let (mut tx_a, body_a) = Body::channel(64 * 1024);
    tx_a.send(Bytes::copy_from_slice(b"hello-")).await.unwrap();
    let _req_a = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/a")
            .unwrap()
            .with_body(body_a),
        )
        .await
      }
    });
    let ex_a = bounded(sconn1.next_request()).await.unwrap().unwrap();
    let (req_a, mut resp_a) = ex_a.into_parts();
    let mut rbody_a = req_a.into_body();
    assert_eq!(
      bounded(rbody_a.data()).await.unwrap().unwrap().as_slice(),
      b"hello-"
    );
    let data_task = ::tokio::spawn(async move { rbody_a.data().await });
    let peer_closed_task = ::tokio::spawn(async move {
      resp_a.peer_closed().await;
      resp_a
    });

    // (b) begun collecting body (`collect`)
    let (mut tx_b, body_b) = Body::channel(64 * 1024);
    tx_b.send(Bytes::copy_from_slice(b"col-")).await.unwrap();
    let _req_b = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/b")
            .unwrap()
            .with_body(body_b),
        )
        .await
      }
    });
    let ex_b = bounded(sconn1.next_request()).await.unwrap().unwrap();
    let (req_b, _resp_b) = ex_b.into_parts();
    let collect_task = ::tokio::spawn(async move { req_b.into_body().collect(64 * 1024).await });

    // (c) UNREAD body whose end HAS ALREADY COME (body > 16 KiB so it has a cell and arrived+End!)
    let big_body = vec![0x42u8; 20 * 1024];
    let _req_c = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/c")
            .unwrap()
            .with_body(big_body),
        )
        .await
      }
    });
    let ex_c = bounded(sconn1.next_request()).await.unwrap().unwrap();
    let (req_c, _resp_c) = ex_c.into_parts();
    let unread_ended_body = req_c.into_body();

    // (d) BodyWriter waiting in `closed()` + sending; (e) `respond` with PendingSource
    let _req_d = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(Request::get("https://localhost/d").unwrap())
          .await
      }
    });
    let ex_d = bounded(sconn1.next_request()).await.unwrap().unwrap();
    let mut writer_d = ex_d
      .into_parts()
      .1
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    let writer_closed_task = ::tokio::spawn(async move {
      writer_d.closed().await;
      writer_d.send(Bytes::copy_from_slice(b"late")).await
    });

    let _req_e = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(Request::get("https://localhost/e").unwrap())
          .await
      }
    });
    let ex_e = bounded(sconn1.next_request()).await.unwrap().unwrap();
    let src_e = PendingSource {
      first: Some(Bytes::copy_from_slice(b"x")),
      abandoned: Arc::new(AtomicBool::new(false)),
    };
    let respond_src_task = ::tokio::spawn(async move {
      ex_e
        .into_parts()
        .1
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src_e))))
        .await
    });

    // (f) One more exchange left waiting in `sconn1`'s queue behind the active ones!
    let _req_f = ::tokio::spawn({
      let c = cli1.clone();
      async move {
        c.send_request(Request::get("https://localhost/f").unwrap())
          .await
      }
    });
    ::tokio::time::sleep(Duration::from_millis(40)).await;

    // Trigger the end!
    let shutdown_left = match way {
      EndWay::DropInMiddle => {
        pull_out.store(true, Ordering::Release);
        handle.with_engine(|_, _, _| {});
        bounded(drv_task).await.unwrap();
        drop(drop_slot.lock().unwrap().take());
        bounded(handle.shutdown(None)).await
      }
      EndWay::DropOnPlainThread => {
        pull_out.store(true, Ordering::Release);
        handle.with_engine(|_, _, _| {});
        bounded(drv_task).await.unwrap();
        let d = drop_slot.lock().unwrap().take().unwrap();
        std::thread::spawn(move || drop(d)).join().unwrap();
        bounded(handle.shutdown(None)).await
      }
      EndWay::TimeUp => {
        let left = bounded(handle.shutdown(Some(Duration::from_millis(20)))).await;
        bounded(drv_task).await.unwrap();
        left
      }
      EndWay::PanicInTrySend => {
        {
          let mut w = env.world.lock().unwrap();
          w.endpoints
            .get_mut(&env.server_addr)
            .unwrap()
            .scripted_send_faults
            .push_back(SendFault::Panic);
        }
        // Trigger a transmit from server (inform or ping).
        let _req_trigger = ::tokio::spawn({
          let c = cli1.clone();
          async move {
            c.send_request(Request::get("https://localhost/trig").unwrap())
              .await
          }
        });
        assert!(bounded(drv_task).await.is_err(), "driver must panic");
        bounded(handle.shutdown(None)).await
      }
    };
    assert_eq!(shutdown_left, 2, "both connections were still open");

    // `accept`: Conn 2 that lay in queue, then `None`!
    assert!(bounded(ep.accept()).await.is_some());
    assert!(bounded(ep.accept()).await.is_none());

    // `next_request`: `/f` that lay in queue, then `expected_kind` once, then `Ok(None)`!
    let queued_ex = bounded(sconn1.next_request()).await.unwrap().unwrap();
    assert_eq!(queued_ex.request().head().path(), "/f");
    // Drain any trigger exchange if present before checking terminal error.
    let terminal_err = loop {
      match bounded(sconn1.next_request()).await {
        Ok(Some(_)) => continue,
        Err(e) => break e,
        Ok(None) => panic!("expected terminal error"),
      }
    };
    assert_eq!(terminal_err.kind(), expected_kind);
    assert!(bounded(sconn1.next_request()).await.unwrap().is_none());

    // `data` & `collect`: `expected_kind`.
    assert_eq!(
      bounded(data_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .kind(),
      expected_kind
    );
    assert_eq!(
      bounded(collect_task).await.unwrap().unwrap_err().kind(),
      expected_kind
    );

    // Unread body whose end HAD COME must return `expected_kind` (NOT empty Ok!).
    assert_eq!(
      bounded(unread_ended_body.collect(64 * 1024))
        .await
        .unwrap_err()
        .kind(),
      expected_kind
    );

    // `peer_closed` & `closed` ready; `send` & `respond(source)` -> Closed.
    let _ = bounded(peer_closed_task).await.unwrap();
    assert_eq!(
      bounded(writer_closed_task)
        .await
        .unwrap()
        .unwrap_err()
        .kind(),
      ErrorKind::Closed
    );
    assert_eq!(
      bounded(respond_src_task).await.unwrap().unwrap_err().kind(),
      ErrorKind::Closed
    );

    drop((tx_a, tx_b, cli1, cli2));
    cli1_drv.abort();
    cli2_drv.abort();
    env.stop_pump();
  }

  // Row 2c: drop after its runtime has gone!
  std::thread::spawn(|| {
    let rt = ::tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    let certs = make_certs();
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let (mut ep, drivers) =
      ServerEndpoint::new::<TokioUdp>(vec![sock], ServerOptions::new(certs.server.clone()))
        .unwrap();
    let handle = ep.handle();
    rt.block_on(async {
      for d in drivers {
        ::tokio::spawn(d);
      }
      ::tokio::task::yield_now().await;
    });
    drop(rt);
    assert!(block_on_std(ep.accept()).is_none());
    assert_eq!(block_on_std(handle.shutdown(None)), 0);
  })
  .join()
  .unwrap();

  // Row 4: client closes connection with 0x0100 -> next_request = None, data/collect = Closed behind arrived.
  {
    let (mut env, mut ep, drv) =
      SimServerHarness::start(6050, |c| ServerOptions::new(c.server.clone()));
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let c_addr = env.next_client_addr();
    let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    // Open two POST requests with partial body, then client aborts connection with 0x0100.
    let now = LazyTimer::<TokioRuntime>::now();
    let h1 = Request::post("https://localhost/d1")
      .unwrap()
      .into_parts()
      .0;
    let k1 = cli
      .engine
      .request(
        now,
        cli.conn,
        h1,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = cli.engine.send(now, k1, Bytes::copy_from_slice(b"abc"));
    let h2 = Request::post("https://localhost/d2")
      .unwrap()
      .into_parts()
      .0;
    let k2 = cli
      .engine
      .request(
        now,
        cli.conn,
        h2,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = cli.engine.send(now, k2, Bytes::copy_from_slice(b"xyz"));
    for _ in 0..10 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let ex1 = bounded(sconn.next_request()).await.unwrap().unwrap();
    let ex2 = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (r1, mut resp1) = ex1.into_parts();
    let (r2, resp2) = ex2.into_parts();
    let mut b1 = r1.into_body();
    assert_eq!(
      bounded(b1.data()).await.unwrap().unwrap().as_slice(),
      b"abc"
    );
    let mut w2 = resp2
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    let col2 = ::tokio::spawn(async move { r2.into_body().collect(64 * 1024).await });

    // Client closes cleanly with H3_NO_ERROR (0x0100).
    cli
      .engine
      .abort(LazyTimer::<TokioRuntime>::now(), cli.conn, Code::NO_ERROR);
    for _ in 0..10 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    bounded(resp1.peer_closed()).await;
    bounded(w2.closed()).await;
    assert_eq!(
      bounded(w2.send(Bytes::copy_from_slice(b"nope")))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Closed
    );
    assert_eq!(
      bounded(b1.data()).await.unwrap().unwrap_err().kind(),
      ErrorKind::Closed
    );
    assert_eq!(
      bounded(col2).await.unwrap().unwrap_err().kind(),
      ErrorKind::Closed
    );
    drop((b1, resp1, w2));
    // Once streams are released, connection closes cleanly -> `next_request` returns `Ok(None)`!
    assert!(bounded(sconn.next_request()).await.unwrap().is_none());
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Row 5: one connection falls behind the panic wall -> Internal once, then None!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6055, |c| {
      ServerOptions::new(c.server.clone()).isolate_panics(true)
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();
    let cid = sconn.test_conn_id();

    let (mut tx, body) = Body::channel(64 * 1024);
    tx.send(Bytes::copy_from_slice(b"hi")).await.unwrap();
    let _req = ::tokio::spawn({
      let c = cli.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/w")
            .unwrap()
            .with_body(body),
        )
        .await
      }
    });
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let mut rbody = req.into_body();
    assert_eq!(
      bounded(rbody.data()).await.unwrap().unwrap().as_slice(),
      b"hi"
    );
    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();

    handle.with_engine(move |eng, _, _| eng.test_arm_panic(cid, PanicAt::Poll));
    // Trigger traffic on cid so Poll panics behind the wall.
    let _ = tx.send(Bytes::copy_from_slice(b"boom")).await;
    let nr_err = bounded(sconn.next_request())
      .await
      .expect_err("panicked connection must report Internal");
    assert_eq!(nr_err.kind(), ErrorKind::Internal);
    assert!(bounded(sconn.next_request()).await.unwrap().is_none());
    assert_eq!(
      bounded(rbody.data()).await.unwrap().unwrap_err().kind(),
      ErrorKind::Internal
    );
    bounded(writer.closed()).await;
    assert_eq!(
      bounded(writer.send(Bytes::copy_from_slice(b"x")))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Closed
    );

    drop((tx, cli, rbody, writer));
    cli_drv.abort();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 6. a_client_cannot_pile_up_handlers
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_client_cannot_pile_up_handlers() {
  const MAX: usize = 100;

  // Cases 1..3 & 6 via ClientConnection: cancel immediately, cancel after head, HEAD with writer,
  // and handlers releasing on `peer_closed` within 1 RTT.
  for (seed_off, mode) in [
    (0u64, "cancel-immediate"),
    (1, "cancel-after-head"),
    (2, "head-with-writer"),
  ] {
    let (mut env, mut ep, drv) = SimServerHarness::start(6060 + seed_off, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(MAX as u32))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client().with_max_queued(256), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let active = Arc::new(AtomicUsize::new(0));
    let active_srv = active.clone();
    let releasing = Arc::new(AtomicBool::new(false));
    let releasing_srv = releasing.clone();
    let hold_bag: Arc<Mutex<Vec<Box<dyn std::any::Any + Send>>>> = Arc::new(Mutex::new(Vec::new()));
    let hold_srv = hold_bag.clone();
    let mode_s = mode;

    let srv_task = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn.next_request().await {
        active_srv.fetch_add(1, Ordering::AcqRel);
        if releasing_srv.load(Ordering::Acquire) {
          drop(ex);
          continue;
        }
        if mode_s == "cancel-immediate" {
          hold_srv.lock().unwrap().push(Box::new(ex));
        } else {
          let (_req, r) = ex.into_parts();
          let w = r
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          hold_srv.lock().unwrap().push(Box::new(w));
        }
      }
    });

    // Send the first `MAX` requests and let all `MAX` arrive at the server before queueing 5
    // overflow requests (avoiding task-scheduler reordering of timeouts vs waiting requests).
    let mut req_tasks = Vec::new();
    for i in 0..MAX {
      let c = cli.clone();
      let method = if mode == "head-with-writer" {
        Method::HEAD
      } else {
        Method::GET
      };
      req_tasks.push(::tokio::spawn(async move {
        let req = Request::new(method, &format!("https://localhost/p/{i}")).unwrap();
        let fut = c.send_request(req);
        if mode == "cancel-immediate" {
          let _ = ::tokio::time::timeout(Duration::from_millis(5), fut).await;
        } else if mode == "cancel-after-head" {
          if let Ok(resp) = fut.await {
            drop(resp);
          }
        } else if let Ok(resp) = fut.await {
          assert!(resp.into_body().collect(64).await.unwrap().is_empty());
        }
      }));
    }
    ::tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
      active.load(Ordering::Acquire),
      MAX,
      "mode {mode}: expected all {MAX} initial handlers active"
    );

    // Queue 5 overflow requests that never time out; they must wait at the client until a handler drops.
    for i in MAX..105usize {
      let c = cli.clone();
      let method = if mode == "head-with-writer" {
        Method::HEAD
      } else {
        Method::GET
      };
      req_tasks.push(::tokio::spawn(async move {
        let req = Request::new(method, &format!("https://localhost/p/{i}")).unwrap();
        let fut = c.send_request(req);
        if mode == "cancel-immediate" {
          let _ = fut.await;
        } else if mode == "cancel-after-head" {
          if let Ok(resp) = fut.await {
            drop(resp);
          }
        } else if let Ok(resp) = fut.await {
          assert!(resp.into_body().collect(64).await.unwrap().is_empty());
        }
      }));
    }

    ::tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
      active.load(Ordering::Acquire),
      MAX,
      "mode {mode}: server must never exceed {MAX} concurrent handlers"
    );

    // Dropping > MAX/8 held handlers crosses quinn-proto's `MAX_STREAMS` announcement threshold
    // (`diff > max_concurrent / 8`) and lets all 5 waiting overflow requests enter!
    {
      let mut bag = hold_bag.lock().unwrap();
      for _ in 0..15 {
        let _ = bag.pop();
      }
    }
    ::tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
      active.load(Ordering::Acquire),
      105,
      "mode {mode}: releasing held handlers must admit the 5 waiting overflow requests"
    );

    // Release everything cleanly.
    releasing.store(true, Ordering::Release);
    hold_bag.lock().unwrap().clear();
    for t in req_tasks {
      let _ = bounded(t).await;
    }
    drop(cli);
    let _ = bounded(cli_drv).await;
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(2)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Cases 4 & 5 via bare Engine<Client> by hand:
  // (4) HEAD + STOP_SENDING in front of acknowledgement; (5) whole answer while request body is held slowly.
  for (seed_off, is_stop_sending) in [(10u64, true), (11, false)] {
    let (mut env, mut ep, drv) = SimServerHarness::start(6060 + seed_off, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(MAX as u32))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_max_queued(256),
      Timeouts::client(),
      None,
    );
    let c_addr = env.next_client_addr();
    let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let active = Arc::new(AtomicUsize::new(0));
    let active_srv = active.clone();
    let hold_bag: Arc<Mutex<Vec<Box<dyn std::any::Any + Send>>>> = Arc::new(Mutex::new(Vec::new()));
    let hold_srv = hold_bag.clone();

    let srv_task = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn.next_request().await {
        active_srv.fetch_add(1, Ordering::AcqRel);
        if is_stop_sending {
          let (_req, r) = ex.into_parts();
          let w = r
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          hold_srv.lock().unwrap().push(Box::new(w));
        } else {
          let (req, r) = ex.into_parts();
          let mut b = req.into_body();
          // Begin reading slowly so the request body stays open after whole response!
          let _ = b.data().await;
          r.respond(Response::new(StatusCode::OK).with_body("done"))
            .await
            .unwrap();
          hold_srv.lock().unwrap().push(Box::new(b));
        }
      }
    });

    // Open 105 streams on bare Engine<Client>.
    let mut keys = Vec::new();
    for i in 0..105usize {
      let now = LazyTimer::<TokioRuntime>::now();
      let (head, end) = if is_stop_sending {
        (
          Request::new(Method::HEAD, &format!("https://localhost/h/{i}"))
            .unwrap()
            .into_parts()
            .0,
          true,
        )
      } else {
        (
          Request::post(&format!("https://localhost/b/{i}"))
            .unwrap()
            .into_parts()
            .0,
          false,
        )
      };
      let k = cli
        .engine
        .request(
          now,
          cli.conn,
          head,
          BodyLength::Unknown,
          end,
          RequestSettings::default(),
        )
        .unwrap();
      if !is_stop_sending {
        let _ = cli.engine.send(now, k, Bytes::copy_from_slice(b"1"));
      }
      keys.push(k);
    }

    for _ in 0..100 {
      let evs = cli.step();
      let now = LazyTimer::<TokioRuntime>::now();
      for ev in evs {
        if let Event::Head(k) = ev {
          let _ = cli.engine.take_response(k);
          if is_stop_sending {
            // Send STOP_SENDING right away in front of ack!
            cli.engine.stop_reading(now, k);
            cli.engine.release(now, k);
          } else {
            let mut buf = Vec::new();
            let _ = cli.engine.read_body_into(now, k, 1024, &mut buf);
          }
        }
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(
      active.load(Ordering::Acquire),
      MAX,
      "bare client (stop_sending={is_stop_sending}): server must never exceed {MAX} handlers"
    );

    hold_bag.lock().unwrap().clear();
    let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Case 6: handlers waiting for `peer_closed` release their place within one round trip.
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6075, |c| {
      ServerOptions::new(c.server.clone()).with_limits(Limits::server().with_max_request_streams(4))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let srv_task = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn.next_request().await {
        ::tokio::spawn(async move {
          let (req, mut r) = ex.into_parts();
          if req.head().path() == "/wait" {
            r.peer_closed().await;
            drop(r);
          } else {
            let _ = r
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        });
      }
    });

    // Fill all 4 places with waiting requests, then cancel them and measure 5th arriving in ~1 RTT.
    let mut waiters = Vec::new();
    for _ in 0..4 {
      let c = cli.clone();
      waiters.push(::tokio::spawn(async move {
        let _ = c
          .send_request(Request::get("https://localhost/wait").unwrap())
          .await;
      }));
    }
    ::tokio::time::sleep(Duration::from_millis(40)).await;
    let t0 = ::tokio::time::Instant::now();
    for w in waiters {
      w.abort();
    }
    let resp = bounded(cli.send_request(Request::get("https://localhost/5th").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
      t0.elapsed() < Duration::from_millis(120),
      "place must free within ~1 RTT, took {:?}",
      t0.elapsed()
    );

    drop(cli);
    let _ = bounded(cli_drv).await;
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 7. slow_and_hostile
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn slow_and_hostile() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6080, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(
        Limits::server()
          .with_max_connections(256)
          .with_max_handshakes(256)
          .with_max_request_streams(100)
          .with_stream_window(64 * 1024),
      )
      .with_timeouts(
        Timeouts::server()
          .with_write(Some(Duration::from_secs(30)))
          .with_idle(Some(Duration::from_secs(120))),
      )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let hostile_count = Arc::new(AtomicUsize::new(0));
  let hostile_before_30s = Arc::new(AtomicUsize::new(0));
  let start_time = ::tokio::time::Instant::now();
  let hc = hostile_count.clone();
  let hb = hostile_before_30s.clone();

  let accept_task = ::tokio::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      let hc = hc.clone();
      let hb = hb.clone();
      ::tokio::spawn(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          let hc = hc.clone();
          let hb = hb.clone();
          ::tokio::spawn(async move {
            let (req, r) = ex.into_parts();
            if req.head().path().starts_with("/mb/") {
              let n = hc.fetch_add(1, Ordering::AcqRel) + 1;
              if start_time.elapsed() < Duration::from_secs(29) {
                hb.store(n, Ordering::Release);
              }
              let Ok(mut w) = r
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(1024 * 1024),
                )
                .await
              else {
                return;
              };
              let chunk = Bytes::from(vec![b'M'; 64 * 1024]);
              for _ in 0..16 {
                if w.send(chunk.clone()).await.is_err() {
                  return;
                }
              }
              let _ = w.finish(None).await;
            } else {
              let _ = r
                .respond(Response::new(StatusCode::OK).with_body("fast"))
                .await;
            }
          });
        }
      });
    }
  });

  // Hostile client: asks for 1 MB on 120 streams and never reads bodies.
  let (hostile, hostile_drv) = env
    .connect_client(
      Limits::client()
        .with_stream_window(64 * 1024)
        .with_connection_window(256 * 1024)
        .with_body_buffer(16 * 1024)
        .with_max_queued(256),
      Timeouts::client()
        .with_body(None)
        .with_response_head(None)
        .with_write(None)
        .with_idle(Some(Duration::from_secs(120))),
    )
    .await;
  let mut hostile_resps = Vec::new();
  for i in 0..110 {
    let c = hostile.clone();
    hostile_resps.push(::tokio::spawn(async move {
      c.send_request(Request::get(&format!("https://localhost/mb/{i}")).unwrap())
        .await
    }));
  }

  // 100 ordinary clients make exchanges while hostile client stalls for a full minute.
  let mut good_clients = Vec::new();
  for _ in 0..100 {
    good_clients.push(
      env
        .connect_client(Limits::client(), Timeouts::client())
        .await,
    );
  }
  let mut good_tasks = Vec::new();
  for (idx, (c, _)) in good_clients.iter().enumerate() {
    let c = c.clone();
    good_tasks.push(::tokio::spawn(async move {
      let r = c
        .send_request(Request::get(&format!("https://localhost/good/{idx}")).unwrap())
        .await
        .unwrap();
      assert_eq!(r.into_body().collect(64).await.unwrap(), b"fast");
    }));
  }
  for t in good_tasks {
    bounded(t).await.unwrap();
  }

  // Advance past 30 s write timeout up to 60 s: <= 100 reached before 30 s, then hostile resets and
  // its connection STILL lives on for a normal request!
  ::tokio::time::sleep(Duration::from_secs(60)).await;
  assert!(
    hostile_before_30s.load(Ordering::Acquire) <= 100,
    "hostile client got {} requests before 30s (limit 100)",
    hostile_before_30s.load(Ordering::Acquire)
  );
  for t in hostile_resps {
    t.abort();
  }
  // Hostile connection still lives on and serves a small request.
  let ok = bounded(hostile.send_request(Request::get("https://localhost/alive").unwrap()))
    .await
    .unwrap();
  assert_eq!(ok.into_body().collect(64).await.unwrap(), b"fast");

  drop(hostile);
  let _ = bounded(hostile_drv).await;
  for (c, d) in good_clients {
    drop(c);
    let _ = bounded(d).await;
  }
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  bounded(accept_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 8. a_client_that_wants_no_answer
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_client_that_wants_no_answer() {
  const BODY_LEN: usize = 100_000;
  let payload: Vec<u8> = (0..BODY_LEN).map(|i| ((i * 13 + 7) % 251) as u8).collect();

  let (mut env, mut ep, drv) = SimServerHarness::start(6090, |c| {
    ServerOptions::new(c.server.clone()).with_limits(
      Limits::server().with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
    )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  // Client opens POST with 100,000-byte body, sends first 8 KB, then sends STOP_SENDING on the
  // response side while continuing to upload the remaining 92 KB!
  let now = LazyTimer::<TokioRuntime>::now();
  let head = Request::post("https://localhost/upload")
    .unwrap()
    .into_parts()
    .0;
  let key = cli
    .engine
    .request(
      now,
      cli.conn,
      head,
      BodyLength::Exact(BODY_LEN as u64),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut sent = 8192usize;
  let _ = cli
    .engine
    .send(now, key, Bytes::copy_from_slice(&payload[..sent]));
  for _ in 0..10 {
    cli.step();
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
  let (req, resp) = ex.into_parts();
  let mut rbody = req.into_body();
  // Read first piece so reading has begun, then start response writer.
  let mut got = Vec::new();
  got.extend_from_slice(&bounded(rbody.data()).await.unwrap().unwrap());

  // Send STOP_SENDING from client side before finishing the upload!
  cli
    .engine
    .stop_reading(LazyTimer::<TokioRuntime>::now(), key);
  // Start a streaming response from server; client's STOP_SENDING triggers `Failed` on server's send half.
  let mut writer = resp
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    )
    .await
    .unwrap();

  let writer_task = ::tokio::spawn(async move {
    writer.closed().await;
    // Wait until writer hears Closed; subsequent `send` must return Closed.
    let err = writer
      .send(Bytes::copy_from_slice(b"after-stop-sending"))
      .await
      .expect_err("send after STOP_SENDING must fail");
    assert_eq!(err.kind(), ErrorKind::Closed);
  });

  // Also test `Responder::peer_closed()` on a second stream with STOP_SENDING!
  let h2 = Request::post("https://localhost/upload2")
    .unwrap()
    .into_parts()
    .0;
  let key2 = cli
    .engine
    .request(
      LazyTimer::<TokioRuntime>::now(),
      cli.conn,
      h2,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  for _ in 0..8 {
    cli.step();
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  let ex2 = bounded(sconn.next_request()).await.unwrap().unwrap();
  let (_req2, mut resp2) = ex2.into_parts();
  cli
    .engine
    .stop_reading(LazyTimer::<TokioRuntime>::now(), key2);
  let pc_task = ::tokio::spawn(async move {
    resp2.peer_closed().await;
    drop(resp2);
  });

  // Reader task reads the rest of the 100,000-byte body while client pumps chunks!
  let reader_task = ::tokio::spawn(async move {
    while let Some(item) = rbody.data().await {
      got.extend_from_slice(&item.unwrap());
    }
    got
  });

  let mut writable = true;
  while sent < BODY_LEN {
    for ev in cli.step() {
      if matches!(ev, Event::Writable(k) if k == key) {
        writable = true;
      }
    }
    if writable {
      let end = (sent + 16 * 1024).min(BODY_LEN);
      let now = LazyTimer::<TokioRuntime>::now();
      match cli
        .engine
        .send(now, key, Bytes::copy_from_slice(&payload[sent..end]))
      {
        Ok(more) => {
          sent = end;
          writable = more;
        }
        Err(_) => break,
      }
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  let _ = cli
    .engine
    .finish(LazyTimer::<TokioRuntime>::now(), key, None);
  for _ in 0..40 {
    cli.step();
    if reader_task.is_finished() && writer_task.is_finished() && pc_task.is_finished() {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  bounded(writer_task).await.unwrap();
  bounded(pc_task).await.unwrap();
  let full_got = bounded(reader_task).await.unwrap();
  assert_eq!(full_got, payload);

  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 9. an_index_that_is_used_again
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_index_that_is_used_again() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6100, |c| {
    ServerOptions::new(c.server.clone())
      .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(2))))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  // Client 1 connects, sends R1, server takes R1 and holds responder.
  let (cli1, cli1_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn1 = bounded(ep.accept()).await.unwrap();
  let cid1 = sconn1.test_conn_id();
  let _r1 = ::tokio::spawn({
    let c = cli1.clone();
    async move {
      c.send_request(Request::get("https://localhost/r1").unwrap())
        .await
    }
  });
  let ex1 = bounded(sconn1.next_request()).await.unwrap().unwrap();
  let (_req1, resp1) = ex1.into_parts();

  // Client 1 vanishes completely (abort driver & drop handle), wait past 2 s idle timeout so
  // QUIC drains cid1 (moving it to `leaving`) and frees index 0!
  cli1_drv.abort();
  drop(cli1);
  ::tokio::time::sleep(Duration::from_secs(4)).await;

  // Client 2 connects and reuses cid1's slot index with a newer generation!
  let (cli2, cli2_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn2 = bounded(ep.accept()).await.unwrap();
  let cid2 = sconn2.test_conn_id();
  assert_eq!(
    cid2.index, cid1.index,
    "second connection must reuse slot index"
  );
  assert_ne!(
    cid2.generation, cid1.generation,
    "reused slot must carry a fresh generation"
  );

  // Client 2 asks R2.
  let r2_task = ::tokio::spawn({
    let c = cli2.clone();
    async move {
      c.send_request(Request::get("https://localhost/r2").unwrap())
        .await
    }
  });
  let ex2 = bounded(sconn2.next_request()).await.unwrap().unwrap();

  // Now Client 1's old handler answers R1! Must NOT disturb Client 2!
  let _ = resp1
    .respond(Response::new(StatusCode::ACCEPTED).with_body("stale"))
    .await;
  // Client 1's queue now ends cleanly (Timeout(Idle) -> Ok(None)) once its last stream released.
  assert!(bounded(sconn1.next_request()).await.unwrap().is_none());

  // Client 2's handler answers R2 and Client 2 gets R2's exact answer.
  ex2
    .into_parts()
    .1
    .respond(Response::new(StatusCode::OK).with_body("fresh-r2"))
    .await
    .unwrap();
  let resp2 = bounded(r2_task).await.unwrap().unwrap();
  assert_eq!(resp2.status(), StatusCode::OK);
  assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"fresh-r2");

  drop(cli2);
  let _ = bounded(cli2_drv).await;
  assert!(bounded(sconn2.next_request()).await.unwrap().is_none());
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 10. a_handler_can_raise_the_limit
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_handler_can_raise_the_limit() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6110, |c| {
    ServerOptions::new(c.server.clone()).with_limits(
      Limits::server().with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024))),
    )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(
    &env.certs,
    Limits::client().with_max_queued(128),
    Timeouts::client(),
    None,
  );
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  // Row 1: 1,024 octets with the head -> reads all.
  {
    let payload = vec![b'a'; 1024];
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/r1")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Exact(1024),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(&payload));
    let _ = cli.engine.finish(now, key, None);

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      let got = req.into_body().collect(4096).await.unwrap();
      resp
        .respond(Response::new(StatusCode::OK).with_body("ok"))
        .await
        .unwrap();
      (sconn, got)
    });
    for _ in 0..40 {
      cli.step();
      if srv.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (sc, got) = bounded(srv).await.unwrap();
    sconn = sc;
    assert_eq!(got, payload);
  }

  // Row 2: 1,025 octets with the head, WITH and WITHOUT content-length, via `data` AND `collect`:
  // -> `Refused(Body)` with ZERO octets delivered; dropped responder sends 413!
  for (with_cl, use_collect) in [(true, false), (false, false), (true, true), (false, true)] {
    let payload = vec![b'b'; 1025];
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/r2")
      .unwrap()
      .into_parts()
      .0;
    let bl = if with_cl {
      BodyLength::Exact(1025)
    } else {
      BodyLength::Unknown
    };
    let key = cli
      .engine
      .request(now, cli.conn, head, bl, false, RequestSettings::default())
      .unwrap();
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(&payload));
    let _ = cli.engine.finish(now, key, None);

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      let mut body = req.into_body();
      if use_collect {
        let err = body.collect(4096).await.expect_err("1025 > 1024");
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
      } else {
        // Not one octet may leave before Refused(Body)!
        let first = body.data().await.expect("must yield error item");
        let err = first.expect_err("first data() must be Refused(Body), not octets");
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
      }
      drop(resp); // Must answer 413!
      sconn
    });
    let mut got_status = None;
    for _ in 0..60 {
      for ev in cli.step() {
        if let Event::Head(k) = ev
          && k == key
          && let Some(r) = cli.engine.take_response(k)
        {
          got_status = Some(r.head().status());
        }
      }
      if srv.is_finished() && got_status.is_some() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sconn = bounded(srv).await.unwrap();
    assert_eq!(
      got_status,
      Some(StatusCode::CONTENT_TOO_LARGE),
      "with_cl={with_cl}, use_collect={use_collect}"
    );
  }

  // Row 3: 1,025 octets with the head (with and without CL), `set_max_body(Some(1025))`, wait 0 or 50 ms -> all!
  for (with_cl, wait_ms) in [(true, 0u64), (true, 50), (false, 0), (false, 50)] {
    let payload = vec![b'c'; 1025];
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/r3")
      .unwrap()
      .into_parts()
      .0;
    let bl = if with_cl {
      BodyLength::Exact(1025)
    } else {
      BodyLength::Unknown
    };
    let key = cli
      .engine
      .request(now, cli.conn, head, bl, false, RequestSettings::default())
      .unwrap();
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(&payload));
    let _ = cli.engine.finish(now, key, None);

    let srv = ::tokio::spawn(async move {
      let mut ex = sconn.next_request().await.unwrap().unwrap();
      ex.set_max_body(Some(1025));
      let (req, resp) = ex.into_parts();
      if wait_ms > 0 {
        ::tokio::time::sleep(Duration::from_millis(wait_ms)).await;
      }
      let got = req.into_body().collect(4096).await.unwrap();
      resp
        .respond(Response::new(StatusCode::OK).with_body("raised"))
        .await
        .unwrap();
      (sconn, got)
    });
    for _ in 0..80 {
      cli.step();
      if srv.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (sc, got) = bounded(srv).await.unwrap();
    sconn = sc;
    assert_eq!(got, payload, "with_cl={with_cl}, wait_ms={wait_ms}");
  }

  // Row 4: 900 octets with the head, 100,000 later, without content-length -> at most 1,024, then Refused(Body).
  {
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/r4")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = cli.engine.send(now, key, Bytes::from(vec![b'd'; 900]));
    for _ in 0..10 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      let mut body = req.into_body();
      let mut total = 0usize;
      let mut saw_refused = false;
      while let Some(item) = body.data().await {
        match item {
          Ok(chunk) => total += chunk.len(),
          Err(err) => {
            assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
            saw_refused = true;
            break;
          }
        }
      }
      drop(resp);
      (sconn, total, saw_refused)
    });

    // Pump 100,000 more bytes after handler starts reading.
    let mut rem = 100_000usize;
    let mut writable = true;
    for _ in 0..200 {
      for ev in cli.step() {
        if matches!(ev, Event::Writable(k) if k == key) {
          writable = true;
        }
      }
      if writable && rem > 0 {
        let take = rem.min(16 * 1024);
        match cli.engine.send(
          LazyTimer::<TokioRuntime>::now(),
          key,
          Bytes::from(vec![b'e'; take]),
        ) {
          Ok(more) => {
            rem -= take;
            writable = more;
          }
          Err(_) => rem = 0,
        }
      }
      if srv.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (sc, total, saw_refused) = bounded(srv).await.unwrap();
    sconn = sc;
    assert!(saw_refused, "row 4 must fail with Refused(Body)");
    assert!(
      total <= 1024,
      "row 4 delivered {total} octets before Refused(Body), expected <= 1024"
    );
  }

  // Row 5: 100,000 octets, `set_max_body(None)`, wait 0 or 50 ms, read via `data` AND `collect` -> all!
  for (wait_ms, use_collect) in [(0u64, false), (50, false), (0, true), (50, true)] {
    let payload: Vec<u8> = (0..100_000).map(|i| ((i * 7) % 251) as u8).collect();
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/r5")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Exact(payload.len() as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut sent = 0usize;
    let mut writable = true;
    let srv = ::tokio::spawn(async move {
      let mut ex = sconn.next_request().await.unwrap().unwrap();
      ex.set_max_body(None);
      let (req, resp) = ex.into_parts();
      if wait_ms > 0 {
        ::tokio::time::sleep(Duration::from_millis(wait_ms)).await;
      }
      let got = if use_collect {
        req.into_body().collect(200_000).await.unwrap()
      } else {
        let mut b = req.into_body();
        let mut out = Vec::new();
        while let Some(item) = b.data().await {
          out.extend_from_slice(&item.unwrap());
        }
        out
      };
      resp
        .respond(Response::new(StatusCode::OK).with_body("all"))
        .await
        .unwrap();
      (sconn, got)
    });

    while !srv.is_finished() {
      for ev in cli.step() {
        if matches!(ev, Event::Writable(k) if k == key) {
          writable = true;
        }
      }
      if writable && sent < payload.len() {
        let end = (sent + 16 * 1024).min(payload.len());
        match cli.engine.send(
          LazyTimer::<TokioRuntime>::now(),
          key,
          Bytes::copy_from_slice(&payload[sent..end]),
        ) {
          Ok(more) => {
            sent = end;
            writable = more;
            if sent == payload.len() {
              let _ = cli
                .engine
                .finish(LazyTimer::<TokioRuntime>::now(), key, None);
            }
          }
          Err(_) => break,
        }
      }
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (sc, got) = bounded(srv).await.unwrap();
    sconn = sc;
    assert_eq!(got, payload, "wait_ms={wait_ms}, use_collect={use_collect}");
  }

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 11. expect_100
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn expect_100() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6120, |c| {
    ServerOptions::new(c.server.clone()).with_limits(
      Limits::server().with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024))),
    )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  // Case 1: read -> one 100, and ONLY when read! Client has `max_interim(1)` so >= 2 would fail!
  {
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_common(fulmar_proto::Limits::client().with_max_interim(1)),
      Timeouts::client().with_continue_wait(Some(Duration::from_secs(30))),
      None,
    );
    let c_addr = env.next_client_addr();
    let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post("https://localhost/e1")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Exact(5),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .unwrap();
    // Queue body on the client engine; it is held back until 100 Continue arrives (continue_wait=30s).
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(b"hello"));
    let _ = cli.engine.finish(now, key, None);
    // Server receives head but does NOT read for 50 ms: no 100 Continue and no body sent!
    let mut sent_body = false;
    for _ in 0..10 {
      for ev in cli.step() {
        assert!(
          !matches!(ev, Event::Failed(k) if k == key),
          "unexpected failure before read"
        );
        if matches!(ev, Event::Sent(k) if k == key) {
          sent_body = true;
        }
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    for _ in 0..10 {
      for ev in cli.step() {
        assert!(
          !matches!(ev, Event::Failed(k) if k == key),
          "unexpected failure while holding unread request"
        );
        if matches!(ev, Event::Sent(k) if k == key) {
          sent_body = true;
        }
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
      !sent_body,
      "no 100 Continue may be sent before handler begins reading"
    );

    // Now handler reads -> server sends exactly ONE 100 Continue (consumed by Engine<Client> against
    // `max_interim(1)`, releasing the held-back body well before the 30s `continue_wait`) -> 200 OK!
    let srv = ::tokio::spawn(async move {
      let (req, resp) = ex.into_parts();
      let got = req.into_body().collect(1024).await.unwrap();
      assert_eq!(got, b"hello");
      resp
        .respond(Response::new(StatusCode::OK).with_body(got))
        .await
        .unwrap();
    });
    let mut got_200 = false;
    for _ in 0..80 {
      for ev in cli.step() {
        assert!(
          !matches!(ev, Event::Failed(k) if k == key),
          "more than one 100 Continue would trip max_interim(1)"
        );
        if matches!(ev, Event::Sent(k) if k == key) {
          sent_body = true;
        }
        if let Event::Head(k) = ev
          && k == key
        {
          while let Some(r) = cli.engine.take_response(k) {
            if !r.is_interim() && r.head().status() == StatusCode::OK {
              got_200 = true;
            }
          }
        }
      }
      if srv.is_finished() && got_200 {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bounded(srv).await.unwrap();
    assert!(
      sent_body,
      "100 Continue must release held-back body once handler begins reading"
    );
    assert!(
      got_200,
      "stream with max_interim(1) must succeed (exactly one 100)"
    );
    drop(sconn);
  }

  // Cases 2, 3, 4: Client with `max_interim(0)` so ANY 100 Continue fails the stream with Protocol!
  {
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_common(fulmar_proto::Limits::client().with_max_interim(0)),
      Timeouts::client().with_continue_wait(Some(Duration::from_secs(30))),
      None,
    );
    let c_addr = env.next_client_addr();
    let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    // Case 2: Not read -> 0 interims, direct 200 OK!
    {
      let now = LazyTimer::<TokioRuntime>::now();
      let head = Request::post("https://localhost/e2")
        .unwrap()
        .into_parts()
        .0;
      let key = cli
        .engine
        .request(
          now,
          cli.conn,
          head,
          BodyLength::Exact(5),
          false,
          RequestSettings::default().with_expects_continue(true),
        )
        .unwrap();
      let srv = ::tokio::spawn(async move {
        let ex = sconn.next_request().await.unwrap().unwrap();
        let (_req, resp) = ex.into_parts();
        resp
          .respond(Response::new(StatusCode::OK).with_body("no-read"))
          .await
          .unwrap();
        sconn
      });
      let mut status = None;
      for _ in 0..60 {
        for ev in cli.step() {
          if let Event::Head(k) = ev
            && k == key
            && let Some(r) = cli.engine.take_response(k)
          {
            status = Some(r.head().status());
          }
          assert!(
            !matches!(ev, Event::Failed(k) if k == key),
            "unexpected 100 broke max_interim(0)"
          );
        }
        if srv.is_finished() && status.is_some() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      sconn = bounded(srv).await.unwrap();
      assert_eq!(status, Some(StatusCode::OK));
    }

    // Case 3: Octets already arrived with the head (`expects_continue` + short client `continue_wait`
    // releases first body chunk while server RX is held so head + body arrive together) -> 0 interims!
    {
      let c_cfg3 = make_client_config(
        &env.certs,
        Limits::client().with_common(fulmar_proto::Limits::client().with_max_interim(0)),
        Timeouts::client().with_continue_wait(Some(Duration::from_millis(5))),
        None,
      );
      let c_addr3 = env.next_client_addr();
      let mut cli3 =
        ManualClient::connect(env.world.clone(), c_addr3, env.server_addr, c_cfg3).await;
      let mut sconn3 = bounded(ep.accept()).await.unwrap();

      // Hold server RX while client sends `expect: 100-continue` head + partial body (released by 5ms
      // `continue_wait`), so head and initial body octets arrive at server together!
      {
        let mut w = env.world.lock().unwrap();
        if let Some(slot) = w.endpoints.get_mut(&env.server_addr) {
          slot.hold_rx = true;
        }
      }
      let now = LazyTimer::<TokioRuntime>::now();
      let head = Request::post("https://localhost/e3")
        .unwrap()
        .into_parts()
        .0;
      let key = cli3
        .engine
        .request(
          now,
          cli3.conn,
          head,
          BodyLength::Exact(10),
          false,
          RequestSettings::default().with_expects_continue(true),
        )
        .unwrap();
      let _ = cli3.engine.send(now, key, Bytes::copy_from_slice(b"01234"));
      for _ in 0..4 {
        let _ = cli3.step();
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      // Release server RX so server receives head + first 5 octets (streamed cell, `arrived == 5`).
      let wake = {
        let mut w = env.world.lock().unwrap();
        if let Some(slot) = w.endpoints.get_mut(&env.server_addr) {
          slot.hold_rx = false;
          slot.recv_waker.take()
        } else {
          None
        }
      };
      if let Some(wk) = wake {
        wk.wake();
      }

      let srv = ::tokio::spawn(async move {
        let ex = sconn3.next_request().await.unwrap().unwrap();
        let (req, resp) = ex.into_parts();
        let got = req.into_body().collect(1024).await.unwrap();
        assert_eq!(got, b"0123456789");
        resp
          .respond(Response::new(StatusCode::OK).with_body("already-here"))
          .await
          .unwrap();
        sconn3
      });
      // Give server time to process head + first 5 octets and start reading, then send final 5 octets.
      for _ in 0..6 {
        for ev in cli3.step() {
          assert!(
            !matches!(ev, Event::Failed(k) if k == key),
            "octets already arrived must send no 100"
          );
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      let t = LazyTimer::<TokioRuntime>::now();
      let _ = cli3.engine.send(t, key, Bytes::copy_from_slice(b"56789"));
      let _ = cli3.engine.finish(t, key, None);

      let mut status = None;
      for _ in 0..60 {
        for ev in cli3.step() {
          if let Event::Head(k) = ev
            && k == key
            && let Some(r) = cli3.engine.take_response(k)
          {
            status = Some(r.head().status());
          }
          assert!(
            !matches!(ev, Event::Failed(k) if k == key),
            "octets already arrived must send no 100"
          );
        }
        if srv.is_finished() && status.is_some() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      let _sconn3 = bounded(srv).await.unwrap();
      assert_eq!(status, Some(StatusCode::OK));
    }

    // Case 4: Announced content-length (2000) > limit (1024) -> 0 interims, Refused(Body) at once, 413 on drop!
    {
      let now = LazyTimer::<TokioRuntime>::now();
      let head = Request::post("https://localhost/e4")
        .unwrap()
        .into_parts()
        .0;
      let key = cli
        .engine
        .request(
          now,
          cli.conn,
          head,
          BodyLength::Exact(2000),
          false,
          RequestSettings::default().with_expects_continue(true),
        )
        .unwrap();
      let srv = ::tokio::spawn(async move {
        let ex = sconn.next_request().await.unwrap().unwrap();
        let (req, resp) = ex.into_parts();
        let err = req
          .into_body()
          .collect(4096)
          .await
          .expect_err("announced 2000 > 1024 must refuse at once");
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
        drop(resp);
        sconn
      });
      let mut status = None;
      for _ in 0..60 {
        for ev in cli.step() {
          if let Event::Head(k) = ev
            && k == key
            && let Some(r) = cli.engine.take_response(k)
          {
            status = Some(r.head().status());
          }
          assert!(
            !matches!(ev, Event::Failed(k) if k == key),
            "over-limit expect-100 must send no 100"
          );
        }
        if srv.is_finished() && status.is_some() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      let _sconn = bounded(srv).await.unwrap();
      assert_eq!(status, Some(StatusCode::CONTENT_TOO_LARGE));
    }
  }

  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 12. a_body_that_nobody_read
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_body_that_nobody_read() {
  // Part A: handler answers 200 and keeps the unread `Request` (with streaming body) 300 times
  // with `max_request_streams = 100` -> all 300 are served!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6130, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(100))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client().with_max_queued(512), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let kept_requests: Arc<Mutex<Vec<Request>>> = Arc::new(Mutex::new(Vec::new()));
    let kept_srv = kept_requests.clone();
    let srv_task = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn.next_request().await {
        let (req, resp) = ex.into_parts();
        let path = req.head().path().to_owned();
        kept_srv.lock().unwrap().push(req);
        match path.as_str() {
          "/reset" => resp.reset(Code::INTERNAL_ERROR),
          "/drop-writer" => {
            if let Ok(w) = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
            {
              drop(w);
            }
          }
          _ => {
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        }
      }
    });

    // 300 requests with 20 KiB bodies (> SMALL_BODY_LIMIT so each gets a cell) kept unread!
    let big = Bytes::from(vec![b'u'; 20 * 1024]);
    for i in 0..300usize {
      let resp = bounded(
        cli.send_request(
          Request::post(&format!("https://localhost/keep/{i}"))
            .unwrap()
            .with_body(big.clone()),
        ),
      )
      .await
      .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    }
    assert_eq!(kept_requests.lock().unwrap().len(), 300);

    // Subcase: client cancels before answer while Request is kept; handler resets; writer drops.
    let (mut cancel_tx, cancel_body) = Body::channel(64 * 1024);
    cancel_tx
      .send(Bytes::copy_from_slice(b"partial"))
      .await
      .unwrap();
    let cancel_req = ::tokio::spawn({
      let c = cli.clone();
      async move {
        let _ = c
          .send_request(
            Request::post("https://localhost/cancel")
              .unwrap()
              .with_body(cancel_body),
          )
          .await;
      }
    });
    ::tokio::time::sleep(Duration::from_millis(5)).await;
    cancel_req.abort();
    drop(cancel_tx);

    for path in ["/reset", "/drop-writer"] {
      let t0 = ::tokio::time::Instant::now();
      let (mut tx, body) = Body::channel(64 * 1024);
      tx.send(Bytes::copy_from_slice(b"unread-chunk"))
        .await
        .unwrap();
      let res = bounded(
        cli.send_request(
          Request::post(&format!("https://localhost{path}"))
            .unwrap()
            .with_body(body),
        ),
      )
      .await;
      match res {
        Ok(r) => {
          assert!(bounded(r.into_body().collect(64)).await.is_err());
        }
        Err(err) => {
          assert_eq!(err.error().kind(), ErrorKind::Reset);
        }
      }
      assert!(
        t0.elapsed() < Duration::from_millis(200),
        "{path}: client must hear within ~1 RTT even while Request is held, took {:?}",
        t0.elapsed()
      );
      drop(tx);
    }

    // Even with ALL 300+ unread `Request` handles STILL held in `kept_requests`, `shutdown(None)` returns 0!
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    drop(kept_requests);
    env.stop_pump();
  }

  // Part B: 50 MB echo on two tasks, with a client that stalls on either side!
  {
    const TOTAL: usize = 50 * 1024 * 1024;
    const CHUNK: usize = 256 * 1024;
    let (mut env, mut ep, drv) = SimServerHarness::start(6135, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(
          Limits::server()
            .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None))
            .with_stream_window(512 * 1024)
            .with_connection_window(2 * 1024 * 1024)
            .with_send_window(2 * 1024 * 1024),
        )
        .with_timeouts(Timeouts::server().with_body(None).with_write(None))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(
        Limits::client()
          .with_stream_window(512 * 1024)
          .with_connection_window(2 * 1024 * 1024)
          .with_send_window(2 * 1024 * 1024),
        Timeouts::client()
          .with_body(None)
          .with_write(None)
          .with_response_head(None),
      )
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    // Two-task echo handler: one task reads request body, the other writes response body!
    let srv_task = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      let mut rbody = req.into_body();
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Exact(TOTAL as u64),
        )
        .await
        .unwrap();
      let (tx, mut rx) = ::tokio::sync::mpsc::channel::<Bytes>(4);
      let reader_task = ::tokio::spawn(async move {
        while let Some(item) = rbody.data().await {
          let chunk = item.unwrap();
          tx.send(chunk).await.unwrap();
        }
      });
      let writer_task = ::tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
          writer.send(chunk).await.unwrap();
        }
        writer.finish(None).await.unwrap();
      });
      reader_task.await.unwrap();
      writer_task.await.unwrap();
      while let Ok(Some(_)) = sconn.next_request().await {}
    });

    let (mut req_tx, req_body) = Body::channel(256 * 1024);
    let uploader = ::tokio::spawn(async move {
      let mut sent = 0usize;
      let mut block_idx = 0u8;
      while sent < TOTAL {
        let len = CHUNK.min(TOTAL - sent);
        if sent == 10 * 1024 * 1024 {
          // Stall upload side briefly mid-stream.
          ::tokio::time::sleep(Duration::from_millis(80)).await;
        }
        req_tx
          .send(Bytes::from(vec![block_idx; len]))
          .await
          .unwrap();
        sent += len;
        block_idx = block_idx.wrapping_add(1);
      }
      req_tx.finish(None);
    });

    let resp = bounded(
      cli.send_request(
        Request::post("https://localhost/echo50m")
          .unwrap()
          .with_body(req_body),
      ),
    )
    .await
    .unwrap();
    let mut rbody = resp.into_body();
    let mut received = 0usize;
    let mut stalled_rx = false;
    while let Some(item) = bounded(rbody.data()).await {
      let chunk = item.unwrap();
      if !stalled_rx && received >= 25 * 1024 * 1024 {
        stalled_rx = true;
        // Stall receive side briefly mid-stream.
        ::tokio::time::sleep(Duration::from_millis(80)).await;
      }
      received += chunk.len();
    }
    bounded(uploader).await.unwrap();
    assert_eq!(received, TOTAL);

    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 13. broken_requests_are_answered
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn broken_requests_are_answered() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6140, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(
        Limits::server()
          .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024))),
      )
      .with_timeouts(Timeouts::server().with_body(Some(Duration::from_millis(80))))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(
      Limits::client(),
      Timeouts::client().with_body(None).with_response_head(None),
    )
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let srv_task = ::tokio::spawn(async move {
    while let Ok(Some(mut ex)) = sconn.next_request().await {
      ::tokio::spawn(async move {
        if ex.request().head().path() == "/408" {
          ex.set_limit_for(Wait::Body, Some(Duration::from_millis(80)));
        }
        let (req, resp) = ex.into_parts();
        match req.head().path() {
          "/500" => drop(resp),
          "/500-own" => {
            let _ = resp
              .respond(Response::new(StatusCode::CREATED).with_body("own500"))
              .await;
          }
          "/413" => {
            let err = req.into_body().collect(4096).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
            drop(resp);
          }
          "/413-own" => {
            let err = req.into_body().collect(4096).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
            let _ = resp
              .respond(Response::new(StatusCode::BAD_REQUEST).with_body("own413"))
              .await;
          }
          "/408" => {
            let err = req.into_body().collect(4096).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
            drop(resp);
          }
          "/408-own" => {
            let err = req.into_body().collect(4096).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
            let _ = resp
              .respond(Response::new(StatusCode::UNPROCESSABLE_CONTENT).with_body("own408"))
              .await;
          }
          _ => unreachable!(),
        }
      });
    }
  });

  // 500 and handler's own replacement (201).
  let r500 = bounded(cli.send_request(Request::get("https://localhost/500").unwrap()))
    .await
    .unwrap();
  assert_eq!(r500.status(), StatusCode::INTERNAL_SERVER_ERROR);
  let r500_own = bounded(cli.send_request(Request::get("https://localhost/500-own").unwrap()))
    .await
    .unwrap();
  assert_eq!(r500_own.status(), StatusCode::CREATED);
  assert_eq!(r500_own.into_body().collect(64).await.unwrap(), b"own500");

  // 413 and handler's own replacement (400).
  let r413 = bounded(
    cli.send_request(
      Request::post("https://localhost/413")
        .unwrap()
        .with_body(vec![b'x'; 1025]),
    ),
  )
  .await
  .unwrap();
  assert_eq!(r413.status(), StatusCode::CONTENT_TOO_LARGE);
  let r413_own = bounded(
    cli.send_request(
      Request::post("https://localhost/413-own")
        .unwrap()
        .with_body(vec![b'x'; 1025]),
    ),
  )
  .await
  .unwrap();
  assert_eq!(r413_own.status(), StatusCode::BAD_REQUEST);
  assert_eq!(r413_own.into_body().collect(64).await.unwrap(), b"own413");

  // 408 and handler's own replacement (422).
  let (_tx1, b1) = Body::channel(64 * 1024);
  let r408 = bounded(
    cli.send_request(
      Request::post("https://localhost/408")
        .unwrap()
        .with_body(b1),
    ),
  )
  .await
  .unwrap();
  assert_eq!(r408.status(), StatusCode::REQUEST_TIMEOUT);

  let (_tx2, b2) = Body::channel(64 * 1024);
  let r408_own = bounded(
    cli.send_request(
      Request::post("https://localhost/408-own")
        .unwrap()
        .with_body(b2),
    ),
  )
  .await
  .unwrap();
  assert_eq!(r408_own.status(), StatusCode::UNPROCESSABLE_CONTENT);
  assert_eq!(r408_own.into_body().collect(64).await.unwrap(), b"own408");

  drop((_tx1, _tx2, cli));
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 14. head_requests_and_writers
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn head_requests_and_writers() {
  // Part A: HEAD, 204, 304 across Known, Channel, Source (polls==0, abandoned==true), and BodyWriter!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6150, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(128))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    type SourceCheckList = Arc<Mutex<Vec<(Arc<AtomicUsize>, Arc<AtomicBool>)>>>;
    let source_checks: SourceCheckList = Arc::new(Mutex::new(Vec::new()));
    let checks_srv = source_checks.clone();

    let srv_task = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn.next_request().await {
        let checks = checks_srv.clone();
        ::tokio::spawn(async move {
          let (req, resp) = ex.into_parts();
          let path = req.head().path().to_owned();
          let status = if path.starts_with("/204/") {
            StatusCode::NO_CONTENT
          } else if path.starts_with("/304/") {
            StatusCode::NOT_MODIFIED
          } else {
            StatusCode::OK
          };
          if path.ends_with("/known") {
            resp
              .respond(Response::new(status).with_body("ignored-known"))
              .await
              .unwrap();
          } else if path.ends_with("/channel") {
            let (mut tx, body) = Body::channel(4096);
            ::tokio::spawn(async move {
              let _ = tx.send(Bytes::copy_from_slice(b"ignored-ch")).await;
              tx.finish(None);
            });
            resp
              .respond(Response::new(status).with_body(body))
              .await
              .unwrap();
          } else if path.ends_with("/source") {
            let src = VecSource::new(vec![Bytes::copy_from_slice(b"never-polled")], None, true);
            checks
              .lock()
              .unwrap()
              .push((src.polls.clone(), src.abandoned.clone()));
            resp
              .respond(Response::new(status).with_body(Body::from_source(Box::new(src))))
              .await
              .unwrap();
          } else if path.ends_with("/writer-finish") {
            let mut w = resp
              .start(
                Response::new(status).map_body(|_| ()),
                BodyLength::Exact(10),
              )
              .await
              .unwrap();
            w.send(Bytes::copy_from_slice(b"0123456789")).await.unwrap();
            w.finish(None).await.unwrap();
          } else if path.ends_with("/writer-drop") {
            let mut w = resp
              .start(
                Response::new(status).map_body(|_| ()),
                BodyLength::Exact(10),
              )
              .await
              .unwrap();
            w.send(Bytes::copy_from_slice(b"01234")).await.unwrap();
            drop(w);
          }
        });
      }
    });

    for (method, prefix, want) in [
      (Method::HEAD, "/head", StatusCode::OK),
      (Method::GET, "/204", StatusCode::NO_CONTENT),
      (Method::GET, "/304", StatusCode::NOT_MODIFIED),
    ] {
      for kind in ["known", "channel", "source", "writer-finish", "writer-drop"] {
        let req =
          Request::new(method.clone(), &format!("https://localhost{prefix}/{kind}")).unwrap();
        let resp = bounded(cli.send_request(req)).await.unwrap();
        assert_eq!(resp.status(), want, "{prefix}/{kind}");
        let body = bounded(resp.into_body().collect(1024)).await.unwrap();
        assert!(body.is_empty(), "{prefix}/{kind}: expected no DATA octets");
      }
    }

    // All three counting sources (HEAD, 204, 304) were polled 0 times and abandoned!
    {
      let sc = source_checks.lock().unwrap();
      assert_eq!(sc.len(), 3);
      for (polls, abandoned) in sc.iter() {
        assert_eq!(polls.load(Ordering::Acquire), 0);
        assert!(abandoned.load(Ordering::Acquire));
      }
    }

    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Part B: 100 HEAD writers waiting in `closed()`; client goes by close (0x0100) AND by silence!
  for (seed_off, by_silence) in [(0u64, false), (1, true)] {
    let (mut env, mut ep, drv) = SimServerHarness::start(6155 + seed_off, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(Limits::server().with_max_request_streams(100))
        .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(2))))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client().with_max_queued(128), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let writer_tasks: Arc<Mutex<Vec<::tokio::task::JoinHandle<()>>>> =
      Arc::new(Mutex::new(Vec::new()));
    let wt_srv = writer_tasks.clone();
    let release_gate = Arc::new(::tokio::sync::Notify::new());
    let gate_srv = release_gate.clone();

    let srv_task = ::tokio::spawn(async move {
      let mut count = 0usize;
      while count < 100 {
        let ex = sconn.next_request().await.unwrap().unwrap();
        count += 1;
        let gate = gate_srv.clone();
        wt_srv.lock().unwrap().push(::tokio::spawn(async move {
          let (_req, resp) = ex.into_parts();
          let mut w = resp
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          w.closed().await;
          let err = w
            .send(Bytes::copy_from_slice(b"after-close"))
            .await
            .expect_err("send behind closed() must fail");
          assert_eq!(err.kind(), ErrorKind::Closed);
          // Hold writer until test checks connection still tracked, then drop on signal.
          gate.notified().await;
          drop(w);
        }));
      }
      // Wait for connection end once writers release.
      assert!(sconn.next_request().await.unwrap().is_none());
    });

    // Send 100 HEAD requests and await all 100 answers.
    let mut reqs = Vec::new();
    for i in 0..100usize {
      let c = cli.clone();
      reqs.push(::tokio::spawn(async move {
        let r = c
          .send_request(Request::new(Method::HEAD, &format!("https://localhost/hw/{i}")).unwrap())
          .await
          .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.into_body().collect(64).await.unwrap().is_empty());
      }));
    }
    for t in reqs {
      bounded(t).await.unwrap();
    }

    // Client goes: by clean close (`drop(cli)`) or by complete silence (`cli_drv.abort()`)!
    if by_silence {
      cli_drv.abort();
      drop(cli);
      ::tokio::time::sleep(Duration::from_secs(3)).await;
    } else {
      drop(cli);
      bounded(cli_drv).await.unwrap().unwrap();
    }

    // Let all 100 `closed()` + `send()` assertions finish, then release writers!
    ::tokio::time::sleep(Duration::from_millis(100)).await;
    release_gate.notify_waiters();
    let tasks: Vec<_> = writer_tasks.lock().unwrap().drain(..).collect();
    assert_eq!(tasks.len(), 100);
    for t in tasks {
      bounded(t).await.unwrap();
    }

    // Connection must be gone once the last writer dropped!
    bounded(srv_task).await.unwrap();
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    bounded(drv_task).await.unwrap();
    assert_eq!(handle.stats().connections(), 0, "by_silence={by_silence}");
    env.stop_pump();
  }
}

// ============================================================================
// 15. peer_closed_hears
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn peer_closed_hears() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(6160, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let open_stream = |cli: &mut ManualClient, path: &str| {
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::post(&format!("https://localhost{path}"))
      .unwrap()
      .into_parts()
      .0;
    cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap()
  };

  // (a) Reset BEFORE `peer_closed` -> resolves, and a second call resolves immediately!
  {
    let key = open_stream(&mut cli, "/pc-before");
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();
    cli.engine.reset(
      LazyTimer::<TokioRuntime>::now(),
      key,
      Code::REQUEST_CANCELLED,
    );
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bounded(resp.peer_closed()).await;
    // Second call must be immediately ready!
    let mut f2 = std::pin::pin!(resp.peer_closed());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f2.as_mut().poll(&mut cx).is_ready());
  }

  // (b) Reset DURING `peer_closed` -> wakes and resolves.
  {
    let key = open_stream(&mut cli, "/pc-during");
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();
    let wait_task = ::tokio::spawn(async move {
      resp.peer_closed().await;
    });
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!wait_task.is_finished());
    cli.engine.reset(
      LazyTimer::<TokioRuntime>::now(),
      key,
      Code::REQUEST_CANCELLED,
    );
    for _ in 0..10 {
      cli.step();
      if wait_task.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bounded(wait_task).await.unwrap();
  }

  // (c) `peer_closed` cancelled at Pending, then awaited again -> still hears reset!
  {
    let key = open_stream(&mut cli, "/pc-cancel");
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();
    {
      let mut f = std::pin::pin!(resp.peer_closed());
      let mut cx = Context::from_waker(Waker::noop());
      assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    let wait_task = ::tokio::spawn(async move {
      resp.peer_closed().await;
    });
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!wait_task.is_finished());
    cli.engine.reset(
      LazyTimer::<TokioRuntime>::now(),
      key,
      Code::REQUEST_CANCELLED,
    );
    for _ in 0..10 {
      cli.step();
      if wait_task.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bounded(wait_task).await.unwrap();
  }

  // (d) Clean request body completion does NOT resolve `peer_closed`!
  {
    let key = open_stream(&mut cli, "/pc-clean");
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (req, mut resp) = ex.into_parts();
    let t = LazyTimer::<TokioRuntime>::now();
    let _ = cli.engine.send(t, key, Bytes::copy_from_slice(b"clean"));
    let _ = cli.engine.finish(t, key, None);
    let srv = ::tokio::spawn(async move {
      {
        let mut f = std::pin::pin!(resp.peer_closed());
        {
          let mut cx = Context::from_waker(Waker::noop());
          assert!(f.as_mut().poll(&mut cx).is_pending());
        }
        let got = req.into_body().collect(1024).await.unwrap();
        assert_eq!(got, b"clean");
        ::tokio::time::sleep(Duration::from_millis(20)).await;
        {
          let mut cx = Context::from_waker(Waker::noop());
          assert!(
            f.as_mut().poll(&mut cx).is_pending(),
            "clean request completion must NOT resolve peer_closed"
          );
        }
      }
      resp
        .respond(Response::new(StatusCode::OK).with_body("done"))
        .await
        .unwrap();
    });
    for _ in 0..20 {
      cli.step();
      if srv.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bounded(srv).await.unwrap();
  }

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 16. responder_inform_and_reset
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn responder_inform_and_reset() {
  let (mut env, mut ep, drv) = SimServerHarness::start(6170, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(Limits::server().with_common(fulmar_proto::Limits::server().with_max_interim(2)))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  // Part 1: `inform` rejects 100, 101, 200; delivers 103 Early Hints up to `max_interim(2)`;
  // rejects 3rd 103 with InvalidMessage.
  {
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::get("https://localhost/hints")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    for _ in 0..8 {
      cli.step();
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();
    assert_eq!(
      resp
        .inform(StatusCode::CONTINUE, &Fields::new())
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidMessage
    );
    assert_eq!(
      resp
        .inform(StatusCode::SWITCHING_PROTOCOLS, &Fields::new())
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidMessage
    );
    assert_eq!(
      resp
        .inform(StatusCode::OK, &Fields::new())
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidMessage
    );
    let mut f = Fields::new();
    f.append("link", "</a.css>; rel=preload; as=style").unwrap();
    resp.inform(StatusCode::EARLY_HINTS, &f).await.unwrap();
    resp.inform(StatusCode::EARLY_HINTS, &f).await.unwrap();
    assert_eq!(
      resp
        .inform(StatusCode::EARLY_HINTS, &f)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidMessage
    );
    resp
      .respond(Response::new(StatusCode::OK).with_body("hinted"))
      .await
      .unwrap();

    let mut interims = 0usize;
    let mut final_status = None;
    for _ in 0..20 {
      for ev in cli.step() {
        if let Event::Head(k) = ev
          && k == key
        {
          while let Some(r) = cli.engine.take_response(k) {
            if r.is_interim() {
              assert_eq!(r.head().status(), StatusCode::EARLY_HINTS);
              interims += 1;
            } else {
              final_status = Some(r.head().status());
            }
          }
        }
      }
      if final_status.is_some() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(interims, 2);
    assert_eq!(final_status, Some(StatusCode::OK));
  }

  // Part 2: `reset(Code::REQUEST_REJECTED)` -> Unprocessed (with request returned);
  // `reset(Code::INTERNAL_ERROR)` -> Reset(INTERNAL_ERROR), retry Unknown.
  {
    let (cli2, cli2_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn2 = bounded(ep.accept()).await.unwrap();
    let srv2 = ::tokio::spawn(async move {
      while let Ok(Some(ex)) = sconn2.next_request().await {
        let (req, resp) = ex.into_parts();
        if req.head().path() == "/reject" {
          resp.reset(Code::REQUEST_REJECTED);
        } else {
          resp.reset(Code::INTERNAL_ERROR);
        }
      }
    });

    let err_rej = bounded(cli2.send_request(Request::get("https://localhost/reject").unwrap()))
      .await
      .expect_err("REQUEST_REJECTED must fail");
    assert_eq!(err_rej.error().kind(), ErrorKind::Reset);
    assert_eq!(err_rej.error().code(), Some(Code::REQUEST_REJECTED.get()));
    assert_eq!(err_rej.error().retry_class(), RetryClass::Unprocessed);
    assert!(err_rej.into_parts().1.is_some());

    let err_int = bounded(cli2.send_request(Request::get("https://localhost/int").unwrap()))
      .await
      .expect_err("INTERNAL_ERROR must fail");
    assert_eq!(err_int.error().kind(), ErrorKind::Reset);
    assert_eq!(err_int.error().code(), Some(Code::INTERNAL_ERROR.get()));
    assert_eq!(err_int.error().retry_class(), RetryClass::Unknown);

    drop(cli2);
    bounded(cli2_drv).await.unwrap().unwrap();
    bounded(srv2).await.unwrap();
  }

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 17. a_connect_is_not_accepted
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_connect_is_not_accepted() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(6180, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let make_connect_head = |authority: &[u8]| {
    let mut b = fulmar_proto::HeadBuilder::new(Version::H3);
    b.method(b"CONNECT");
    b.scheme(b"https");
    b.authority(authority);
    b.take_request().unwrap()
  };

  for (idx, mode) in ["respond-200", "start-200", "respond-405"]
    .into_iter()
    .enumerate()
  {
    let now = LazyTimer::<TokioRuntime>::now();
    let head = make_connect_head(format!("target{idx}.example:443").as_bytes());
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();

    let srv = ::tokio::spawn(async move {
      let ex = sconn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      assert_eq!(req.head().method(), &Method::CONNECT);
      match mode {
        "respond-200" => {
          let err = resp
            .respond(Response::new(StatusCode::OK))
            .await
            .expect_err("200 to CONNECT must be rejected");
          assert_eq!(err.kind(), ErrorKind::InvalidMessage);
        }
        "start-200" => {
          let err = resp
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .expect_err("start 200 to CONNECT must be rejected");
          assert_eq!(err.kind(), ErrorKind::InvalidMessage);
        }
        _ => {
          resp
            .respond(Response::new(StatusCode::METHOD_NOT_ALLOWED).with_body("no-tunnels"))
            .await
            .unwrap();
        }
      }
      sconn
    });

    let mut status = None;
    let mut body = Vec::new();
    for _ in 0..40 {
      for ev in cli.step() {
        if let Event::Head(k) = ev
          && k == key
          && let Some(r) = cli.engine.take_response(k)
        {
          status = Some(r.head().status());
        }
        if let Event::Readable(k) = ev
          && k == key
        {
          let _ = cli
            .engine
            .read_body_into(LazyTimer::<TokioRuntime>::now(), k, 1024, &mut body);
        }
      }
      if srv.is_finished() && status.is_some() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sconn = bounded(srv).await.unwrap();
    if mode == "respond-405" {
      assert_eq!(status, Some(StatusCode::METHOD_NOT_ALLOWED));
      let _ = cli
        .engine
        .read_body_into(LazyTimer::<TokioRuntime>::now(), key, 1024, &mut body);
      assert_eq!(body, b"no-tunnels");
    } else {
      assert_eq!(
        status,
        Some(StatusCode::INTERNAL_SERVER_ERROR),
        "mode {mode}: rejected 200 on CONNECT must leave client with 500"
      );
    }
  }

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 18. shutdown_loses_nothing
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn shutdown_loses_nothing() {
  const CONNS: usize = 100;
  const REQS_PER_CONN: usize = 10; // 1,000 exchanges over 1 s (~1,000/s).

  let (mut env, mut ep, drv) = SimServerHarness::start(6190, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(
        Limits::server()
          .with_max_connections(256)
          .with_max_handshakes(256)
          .with_max_request_streams(100),
      )
      .with_timeouts(
        Timeouts::server()
          .with_drain(Some(Duration::from_secs(30)))
          .with_idle(Some(Duration::from_secs(120))),
      )
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let drop_half = Arc::new(::tokio::sync::Notify::new());
  let drop_half_srv = drop_half.clone();
  let accepted_idx = Arc::new(AtomicUsize::new(0));
  let acc_srv = accepted_idx.clone();

  let accept_task = ::tokio::spawn(async move {
    let mut conn_tasks = Vec::new();
    while let Some(mut conn) = ep.accept().await {
      let idx = acc_srv.fetch_add(1, Ordering::AcqRel);
      let drop_half_c = drop_half_srv.clone();
      conn_tasks.push(::tokio::spawn(async move {
        let should_drop_early = idx % 2 == 0;
        let mut handler_tasks = Vec::new();
        loop {
          let next = if should_drop_early {
            ::tokio::select! {
              biased;
              _ = drop_half_c.notified() => break,
              res = conn.next_request() => res,
            }
          } else {
            conn.next_request().await
          };
          let Ok(Some(ex)) = next else { break };
          handler_tasks.push(::tokio::spawn(async move {
            let (req, resp) = ex.into_parts();
            let path = req.head().path().to_owned();
            // Spread handler durations from 0 s to 45 s (> 30 s `Timeouts::drain`!).
            let num: u64 = path
              .rsplit('/')
              .next()
              .and_then(|s| s.parse().ok())
              .unwrap_or(0);
            let delay_secs = (num.wrapping_mul(17) + idx as u64 * 7) % 46;
            if delay_secs > 0 {
              ::tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            }
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body(path))
              .await;
          }));
        }
        drop(conn);
        for t in handler_tasks {
          let _ = t.await;
        }
      }));
    }
    // Drop `ServerEndpoint` as soon as `accept` says `None` (must NOT impose `Timeouts::drain`!).
    drop(ep);
    for t in conn_tasks {
      let _ = t.await;
    }
  });

  // Connect 100 clients.
  let mut clients = Vec::with_capacity(CONNS);
  for _ in 0..CONNS {
    clients.push(
      env
        .connect_client(
          Limits::client(),
          Timeouts::client()
            .with_response_head(Some(Duration::from_secs(90)))
            .with_idle(Some(Duration::from_secs(120))),
        )
        .await,
    );
  }

  let answered_ok = Arc::new(AtomicUsize::new(0));
  let unprocessed = Arc::new(AtomicUsize::new(0));
  let mut client_tasks = Vec::new();

  for (ci, (cli, cli_drv)) in clients.into_iter().enumerate() {
    let ok_c = answered_ok.clone();
    let unp_c = unprocessed.clone();
    client_tasks.push(::tokio::spawn(async move {
      let mut rtasks = Vec::new();
      for ri in 0..REQS_PER_CONN {
        // Space requests over 1 s (100 conns * 10 req/s = 1,000 req/s).
        ::tokio::time::sleep(Duration::from_millis(100)).await;
        let c = cli.clone();
        let ok_r = ok_c.clone();
        let unp_r = unp_c.clone();
        rtasks.push(::tokio::spawn(async move {
          let path = format!("/c/{ci}/{ri}");
          let uri = format!("https://localhost{path}");
          match c.send_request(Request::get(&uri).unwrap()).await {
            Ok(resp) => {
              assert_eq!(resp.status(), StatusCode::OK);
              let body = resp.into_body().collect(1024).await.unwrap();
              assert_eq!(body, path.as_bytes());
              ok_r.fetch_add(1, Ordering::AcqRel);
            }
            Err(err) => {
              assert_eq!(
                err.error().retry_class(),
                RetryClass::Unprocessed,
                "req {path} lost instead of Unprocessed: {:?}",
                err.error()
              );
              unp_r.fetch_add(1, Ordering::AcqRel);
            }
          }
        }));
      }
      for t in rtasks {
        t.await.unwrap();
      }
      drop(cli);
      let _ = cli_drv.await;
    }));
  }

  // In the middle (~450 ms), drop half the server connections right before calling `shutdown(None)`!
  ::tokio::time::sleep(Duration::from_millis(450)).await;
  drop_half.notify_waiters();
  ::tokio::time::sleep(Duration::from_millis(10)).await;
  let left = bounded(handle.shutdown(None)).await;
  assert_eq!(
    left, 0,
    "graceful shutdown(None) must cut off 0 connections"
  );

  for t in client_tasks {
    bounded(t).await.unwrap();
  }
  bounded(accept_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  let ok_n = answered_ok.load(Ordering::Acquire);
  let unp_n = unprocessed.load(Ordering::Acquire);
  assert_eq!(ok_n + unp_n, CONNS * REQS_PER_CONN);
  assert!(
    ok_n > 0 && unp_n > 0,
    "expected both answered ({ok_n}) and unprocessed ({unp_n})"
  );
  env.stop_pump();
}

// ============================================================================
// 19. a_stop_ends_in_time
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_stop_ends_in_time() {
  for (seed_off, with_flood) in [(0u64, false), (1, true)] {
    let (mut env, mut ep, drv) = SimServerHarness::start(6200 + seed_off, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(
          Limits::server()
            .with_max_connections(64)
            .with_max_handshakes(64),
        )
        .with_timeouts(
          Timeouts::server()
            .with_drain(Some(Duration::from_millis(100)))
            .with_write(None),
        )
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    // 3 clients: (1) handler never answers; (2) client never reads 10 MB; (3) idle client.
    let (c_hang, d_hang) = env
      .connect_client(
        Limits::client(),
        Timeouts::client().with_response_head(None),
      )
      .await;
    let (c_noread, d_noread) = env
      .connect_client(
        Limits::client()
          .with_stream_window(64 * 1024)
          .with_connection_window(256 * 1024)
          .with_body_buffer(16 * 1024),
        Timeouts::client().with_body(None).with_write(None),
      )
      .await;
    let (c_idle, d_idle) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;

    let sc1 = bounded(ep.accept()).await.unwrap();
    let sc2 = bounded(ep.accept()).await.unwrap();
    let sc3 = bounded(ep.accept()).await.unwrap();

    let held_ex: Arc<Mutex<Vec<Exchange>>> = Arc::new(Mutex::new(Vec::new()));
    let held_bg = held_ex.clone();
    let make_srv = |mut sc: ServerConnection, held: Arc<Mutex<Vec<Exchange>>>| {
      ::tokio::spawn(async move {
        while let Ok(Some(ex)) = sc.next_request().await {
          if ex.request().head().path() == "/hang" {
            held.lock().unwrap().push(ex);
          } else {
            let (_req, resp) = ex.into_parts();
            ::tokio::spawn(async move {
              if let Ok(mut w) = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(10 * 1024 * 1024),
                )
                .await
              {
                let chunk = Bytes::from(vec![b'Z'; 64 * 1024]);
                for _ in 0..160 {
                  if w.send(chunk.clone()).await.is_err() {
                    break;
                  }
                }
              }
            });
          }
        }
      })
    };
    let s1 = make_srv(sc1, held_bg.clone());
    let s2 = make_srv(sc2, held_bg.clone());
    let s3 = make_srv(sc3, held_bg);

    let _r_hang = ::tokio::spawn({
      let c = c_hang.clone();
      async move {
        c.send_request(Request::get("https://localhost/hang").unwrap())
          .await
      }
    });
    let _r_noread = ::tokio::spawn({
      let c = c_noread.clone();
      async move {
        c.send_request(Request::get("https://localhost/10mb").unwrap())
          .await
      }
    });
    ::tokio::time::sleep(Duration::from_millis(120)).await;

    // Optional bogus-packet flood every 1 ms so the driver never goes idle!
    let flood_stop = Arc::new(AtomicBool::new(false));
    let flood_task = if with_flood {
      let world = env.world.clone();
      let s_addr = env.server_addr;
      let fstop = flood_stop.clone();
      Some(::tokio::spawn(async move {
        let mut i = 0u32;
        while !fstop.load(Ordering::Acquire) {
          i = i.wrapping_add(1);
          let from = SocketAddr::from((
            Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8),
            20_000 + (i % 40_000) as u16,
          ));
          sim_send_raw(&world, from, s_addr, &[0x40; 64]);
          ::tokio::time::sleep(Duration::from_millis(1)).await;
        }
      }))
    } else {
      None
    };

    // Call `shutdown(None)` and immediately `shutdown(Some(1s))` with `Timeouts::drain = 100ms`!
    let t0 = ::tokio::time::Instant::now();
    let shut_none = ::tokio::spawn({
      let h = handle.clone();
      async move { h.shutdown(None).await }
    });
    ::tokio::task::yield_now().await;
    let shut_1s = ::tokio::spawn({
      let h = handle.clone();
      async move { h.shutdown(Some(Duration::from_secs(1))).await }
    });

    let left1 = bounded(shut_none).await.unwrap();
    let left2 = bounded(shut_1s).await.unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(
      left1, 2,
      "with_flood={with_flood}: expected 2 connections left"
    );
    assert_eq!(
      left2, 2,
      "with_flood={with_flood}: second caller must also see 2"
    );
    assert!(
      elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1_500),
      "with_flood={with_flood}: must end at ~1s (not 100ms drain), took {elapsed:?}"
    );

    // Caller 1 minute later still gets 2!
    ::tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(bounded(handle.shutdown(None)).await, 2);

    flood_stop.store(true, Ordering::Release);
    if let Some(ft) = flood_task {
      ft.abort();
    }
    bounded(drv_task).await.unwrap();
    drop((held_ex, c_hang, c_noread, c_idle, ep));
    d_hang.abort();
    d_noread.abort();
    let _ = bounded(d_idle).await;
    let _ = bounded(s1).await;
    let _ = bounded(s2).await;
    let _ = bounded(s3).await;
    env.stop_pump();
  }
}

// ============================================================================
// 20. the_port_is_free
// ============================================================================
// 21. strangers
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn strangers() {
  // Part 1: 5,000 spoofed Initial packets from 5,000 invented addresses with `max_handshakes = 64`:
  // `accept` yields nobody, 100 honest clients succeed, and a 101st enters via Retry!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6210, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(
          Limits::server()
            .with_max_handshakes(64)
            .with_max_connections(256),
        )
        .with_timeouts(Timeouts::server().with_connect(Some(Duration::from_secs(10))))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    // Build 33 unique client Initials (fills > half of max_handshakes = 64 to engage Retry) +
    // 1 template Initial replayed from 4,967 invented addresses!
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let now = LazyTimer::<TokioRuntime>::now();
    let mut initial_pkts = Vec::with_capacity(34);
    for _ in 0..34 {
      let mut ce = Engine::<Client>::new(c_cfg.clone(), false, now).unwrap();
      let _ = ce.connect(now, env.server_addr, SERVER_NAME).unwrap();
      let mut pkt = Vec::new();
      assert!(ce.poll_transmit(now, 1, &mut pkt).is_some());
      initial_pkts.push(Bytes::from(pkt));
    }

    // Send first 33 unique spoofed Initials so server crosses the Retry threshold.
    for (i, pkt) in initial_pkts[..33].iter().enumerate() {
      let from = SocketAddr::from((Ipv4Addr::new(198, 51, 100, (i + 1) as u8), 40000 + i as u16));
      sim_send_raw(&env.world, from, env.server_addr, pkt.as_slice());
    }
    ::tokio::time::sleep(Duration::from_millis(30)).await;

    // Send 4,967 more spoofed Initials from invented addresses (total 5,000 strangers!).
    let template = initial_pkts[33].clone();
    for i in 33..5000usize {
      let from = SocketAddr::from((
        Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8),
        1024 + (i % 60_000) as u16,
      ));
      sim_send_raw(&env.world, from, env.server_addr, template.as_slice());
      if i % 250 == 0 {
        ::tokio::time::sleep(Duration::from_millis(1)).await;
      }
    }
    ::tokio::time::sleep(Duration::from_millis(100)).await;

    // `accept()` must yield NOBODY for all 5,000 strangers!
    {
      let mut f = std::pin::pin!(ep.accept());
      let mut cx = Context::from_waker(Waker::noop());
      assert!(
        f.as_mut().poll(&mut cx).is_pending(),
        "spoofed Initials must never produce an accepted connection"
      );
    }
    assert!(
      handle.stats().retried() > 4_000,
      "expected Retry flood handling, got retried={}",
      handle.stats().retried()
    );

    let accept_task = ::tokio::spawn(async move {
      let mut served = 0usize;
      while let Some(mut conn) = ep.accept().await {
        served += 1;
        ::tokio::spawn(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("honest"))
              .await;
          }
        });
      }
      served
    });

    // 100 honest clients + 101st (through Retry) all connect and get answered!
    let mut honest = Vec::with_capacity(101);
    for i in 0..101usize {
      let (cli, cli_drv) = env
        .connect_client(Limits::client(), Timeouts::client())
        .await;
      let resp =
        bounded(cli.send_request(Request::get(&format!("https://localhost/h/{i}")).unwrap()))
          .await
          .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"honest");
      honest.push((cli, cli_drv));
    }
    for (c, d) in honest {
      drop(c);
      let _ = bounded(d).await;
    }
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(1)))).await;
    let total_accepted = bounded(accept_task).await.unwrap();
    assert_eq!(
      total_accepted, 101,
      "only the 101 honest clients may be accepted"
    );
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Part 2: A client that allows us no uni streams (`max_uni_streams = 0`) and asks at once:
  // rejected, and `accept` gives nobody!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6215, |c| {
      ServerOptions::new(c.server.clone())
        .with_timeouts(Timeouts::server().with_connect(Some(Duration::from_millis(200))))
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    let bad_cfg = make_client_config(
      &env.certs,
      Limits::client().with_max_uni_streams(0),
      Timeouts::client(),
      None,
    );
    let c_addr = env.next_client_addr();
    let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, bad_cfg).await;
    let now = LazyTimer::<TokioRuntime>::now();
    let head = Request::get("https://localhost/no-uni")
      .unwrap()
      .into_parts()
      .0;
    let key = cli
      .engine
      .request(
        now,
        cli.conn,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();

    let mut failed = false;
    for _ in 0..80 {
      for ev in cli.step() {
        if matches!(ev, Event::Failed(k) if k == key) || matches!(ev, Event::Closed(_, _)) {
          failed = true;
        }
      }
      if failed {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(failed, "client allowing 0 uni streams must be rejected");
    {
      let mut f = std::pin::pin!(ep.accept());
      let mut cx = Context::from_waker(Waker::noop());
      assert!(
        f.as_mut().poll(&mut cx).is_pending(),
        "client allowing 0 uni streams must never appear from accept()"
      );
    }

    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_millis(500)))).await,
      0
    );
    assert!(bounded(ep.accept()).await.is_none());
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 22. an_idle_connection_costs_nothing
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_idle_connection_costs_nothing() {
  const IDLE: usize = 200;
  let (mut env, mut ep, drv) = SimServerHarness::start(6220, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(
        Limits::server()
          .with_max_connections(256)
          .with_max_handshakes(256),
      )
      .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(300))))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let mut idle_clients = Vec::with_capacity(IDLE);
  let mut idle_sconns = Vec::with_capacity(IDLE);
  for _ in 0..IDLE {
    let pair = env
      .connect_client(
        Limits::client(),
        Timeouts::client().with_idle(Some(Duration::from_secs(300))),
      )
      .await;
    let sc = bounded(ep.accept()).await.unwrap();
    idle_clients.push(pair);
    idle_sconns.push(sc);
  }

  let (active_cli, active_drv) = env
    .connect_client(
      Limits::client(),
      Timeouts::client().with_idle(Some(Duration::from_secs(300))),
    )
    .await;
  let mut active_sc = bounded(ep.accept()).await.unwrap();
  let active_cid = active_sc.test_conn_id();

  // Let handshake ACKs / SETTINGS / NewSessionTicket settle cleanly.
  ::tokio::time::sleep(Duration::from_secs(1)).await;
  assert_eq!(handle.stats().connections(), (IDLE + 1) as u64);

  // Reset the engine's turned-connection tracker, then serve 10 exchanges ONLY on active_cli.
  let cleared = Arc::new(::tokio::sync::Notify::new());
  let cl = cleared.clone();
  assert!(handle.with_engine(move |eng, _, _| {
    let _ = eng.test_take_turned_conns();
    cl.notify_one();
  }));
  bounded(cleared.notified()).await;

  let active_srv = ::tokio::spawn(async move {
    for _ in 0..10 {
      let ex = active_sc.next_request().await.unwrap().unwrap();
      ex.into_parts()
        .1
        .respond(Response::new(StatusCode::OK).with_body("active"))
        .await
        .unwrap();
    }
    active_sc
  });

  for i in 0..10 {
    let r =
      bounded(active_cli.send_request(Request::get(&format!("https://localhost/a/{i}")).unwrap()))
        .await
        .unwrap();
    assert_eq!(r.into_body().collect(64).await.unwrap(), b"active");
  }
  let _active_sc = bounded(active_srv).await.unwrap();

  let turned_slot: Arc<Mutex<Option<Vec<ConnId>>>> = Arc::new(Mutex::new(None));
  let done = Arc::new(::tokio::sync::Notify::new());
  let ts = turned_slot.clone();
  let dn = done.clone();
  assert!(handle.with_engine(move |eng, _, _| {
    *ts.lock().unwrap() = Some(eng.test_take_turned_conns());
    dn.notify_one();
  }));
  bounded(done.notified()).await;

  let turned = turned_slot.lock().unwrap().take().unwrap();
  assert!(
    !turned.is_empty(),
    "active connection must have been turned"
  );
  for cid in &turned {
    assert_eq!(
      *cid, active_cid,
      "an idle connection ({cid:?}) was turned while only active ({active_cid:?}) had traffic"
    );
  }
  assert_eq!(handle.stats().connections(), (IDLE + 1) as u64);

  drop((idle_sconns, active_cli, idle_clients, ep));
  active_drv.abort();
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 23. a_panic_in_one_connection
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_panic_in_one_connection() {
  // Part A: 100 connections; 1 falls behind the wall -> its handlers & queue hear Internal;
  // the 99 others continue normally!
  {
    const TOTAL: usize = 100;
    let (mut env, mut ep, drv) = SimServerHarness::start(6230, |c| {
      ServerOptions::new(c.server.clone())
        .with_limits(
          Limits::server()
            .with_max_connections(128)
            .with_max_handshakes(128),
        )
        .isolate_panics(true)
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    let mut clients = Vec::with_capacity(TOTAL);
    let mut sconns = Vec::with_capacity(TOTAL);
    for _ in 0..TOTAL {
      clients.push(
        env
          .connect_client(Limits::client(), Timeouts::client())
          .await,
      );
      sconns.push(bounded(ep.accept()).await.unwrap());
    }

    let mut bad_sc = sconns.remove(0);
    let bad_cid = bad_sc.test_conn_id();
    let (bad_cli, bad_drv) = clients.remove(0);

    // Open a streaming request on bad_sc, arm Poll panic on bad_cid, and send a chunk.
    let (mut tx, body) = Body::channel(64 * 1024);
    tx.send(Bytes::copy_from_slice(b"first")).await.unwrap();
    let _bad_req = ::tokio::spawn({
      let c = bad_cli.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/bad")
            .unwrap()
            .with_body(body),
        )
        .await
      }
    });
    let bad_ex = bounded(bad_sc.next_request()).await.unwrap().unwrap();
    let (req, resp) = bad_ex.into_parts();
    let mut rbody = req.into_body();
    assert_eq!(
      bounded(rbody.data()).await.unwrap().unwrap().as_slice(),
      b"first"
    );
    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();

    handle.with_engine(move |eng, _, _| eng.test_arm_panic(bad_cid, PanicAt::Poll));
    let _ = tx.send(Bytes::copy_from_slice(b"trigger")).await;

    let nr_err = bounded(bad_sc.next_request())
      .await
      .expect_err("panicked connection must report Internal");
    assert_eq!(nr_err.kind(), ErrorKind::Internal);
    assert!(bounded(bad_sc.next_request()).await.unwrap().is_none());
    assert_eq!(
      bounded(rbody.data()).await.unwrap().unwrap_err().kind(),
      ErrorKind::Internal
    );
    bounded(writer.closed()).await;

    // All 99 other connections keep working seamlessly!
    let mut srv_tasks = Vec::with_capacity(TOTAL - 1);
    for mut sc in sconns {
      srv_tasks.push(::tokio::spawn(async move {
        let ex = sc.next_request().await.unwrap().unwrap();
        let p = ex.request().head().path().to_owned();
        ex.into_parts()
          .1
          .respond(Response::new(StatusCode::OK).with_body(p))
          .await
          .unwrap();
      }));
    }
    let mut cli_tasks = Vec::with_capacity(TOTAL - 1);
    for (i, (c, d)) in clients.into_iter().enumerate() {
      cli_tasks.push(::tokio::spawn(async move {
        let p = format!("/ok/{i}");
        let r = c
          .send_request(Request::get(&format!("https://localhost{p}")).unwrap())
          .await
          .unwrap();
        assert_eq!(r.into_body().collect(64).await.unwrap(), p.as_bytes());
        drop(c);
        let _ = d.await;
      }));
    }
    for t in cli_tasks {
      bounded(t).await.unwrap();
    }
    for t in srv_tasks {
      bounded(t).await.unwrap();
    }

    drop((tx, bad_cli, rbody, writer, bad_sc, ep));
    bad_drv.abort();
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(1)))).await,
      0
    );
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Part B: Endpoint panics three times -> driver stops automatically within `Timeouts::drain`!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6235, |c| {
      ServerOptions::new(c.server.clone())
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(200))))
        .isolate_panics(true)
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let _sc = bounded(ep.accept()).await.unwrap();

    // Arm and trigger 3 endpoint panics using incoming packets from unknown addresses!
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let now = LazyTimer::<TokioRuntime>::now();
    let mut ce = Engine::<Client>::new(c_cfg, false, now).unwrap();
    let _ = ce.connect(now, env.server_addr, SERVER_NAME).unwrap();
    let mut init_pkt = Vec::new();
    assert!(ce.poll_transmit(now, 1, &mut init_pkt).is_some());
    let init_bytes = Bytes::from(init_pkt);

    let t_before_3rd = ::tokio::time::Instant::now();
    for i in 0..3u16 {
      let armed = Arc::new(::tokio::sync::Notify::new());
      let a = armed.clone();
      handle.with_engine(move |eng, _, _| {
        eng.test_arm_endpoint_panic();
        a.notify_one();
      });
      bounded(armed.notified()).await;
      let from = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10 + i as u8), 50000 + i));
      sim_send_raw(&env.world, from, env.server_addr, init_bytes.as_slice());
      ::tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // After the 3rd endpoint panic, the driver stops automatically within Timeouts::drain (200ms)!
    assert!(bounded(ep.accept()).await.is_none());
    bounded(drv_task).await.unwrap();
    assert!(
      t_before_3rd.elapsed() < Duration::from_secs(2),
      "driver must stop within Timeouts::drain after 3 endpoint panics, took {:?}",
      t_before_3rd.elapsed()
    );
    drop((cli, _sc));
    cli_drv.abort();
    env.stop_pump();
  }

  // Part C: Panic inside `begin` triggered by `Collect` (`peek_before_pop` keeps `Collect` in
  // `commands`) -> `collect` returns `Internal`, nobody hangs!
  {
    let (mut env, mut ep, drv) = SimServerHarness::start(6238, |c| {
      ServerOptions::new(c.server.clone()).isolate_panics(false)
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let mut sconn = bounded(ep.accept()).await.unwrap();

    let (mut tx, body) = Body::channel(64 * 1024);
    tx.send(Bytes::copy_from_slice(b"hello")).await.unwrap();
    let _req = ::tokio::spawn({
      let c = cli.clone();
      async move {
        c.send_request(
          Request::post("https://localhost/col-panic")
            .unwrap()
            .with_body(body),
        )
        .await
      }
    });
    let ex = bounded(sconn.next_request()).await.unwrap().unwrap();
    let (req, _resp) = ex.into_parts();

    // Arm panic inside `begin` BEFORE calling `collect()`!
    assert!(handle.arm_panic_on_begin());
    ::tokio::time::sleep(Duration::from_millis(5)).await;

    let col_err = bounded(req.into_body().collect(64 * 1024))
      .await
      .expect_err("collect behind panicking begin must return Internal, not hang");
    assert_eq!(col_err.kind(), ErrorKind::Internal);
    assert!(
      bounded(drv_task).await.is_err(),
      "driver must unwind on begin panic"
    );

    drop((tx, cli, sconn, ep));
    cli_drv.abort();
    env.stop_pump();
  }
}

// ============================================================================
// 24. a_socket_that_fails
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_socket_that_fails() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(6240, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let srv_task = ::tokio::spawn(async move {
    while let Ok(Some(mut ex)) = sconn.next_request().await {
      ::tokio::spawn(async move {
        if ex.request().head().path() == "/408" {
          ex.set_limit_for(Wait::Body, Some(Duration::from_millis(80)));
        }
        let (req, resp) = ex.into_parts();
        if req.head().path() == "/delayed" {
          // Answer AFTER deaf window starts!
          ::tokio::time::sleep(Duration::from_millis(150)).await;
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("sent-while-deaf"))
            .await;
        } else {
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await;
        }
      });
    }
  });

  // 1. 1,000 ConnectionReset + 1,000 ICMP-class errors -> server does NOT go deaf!
  {
    let mut w = env.world.lock().unwrap();
    let mut wk = None;
    for _ in 0..1_000 {
      if let Some(x) = w.push_rx_error(
        env.server_addr,
        io::Error::from(io::ErrorKind::ConnectionReset),
      ) {
        wk = Some(x);
      }
    }
    let icmp_kinds = [
      io::ErrorKind::HostUnreachable,
      io::ErrorKind::NetworkUnreachable,
      io::ErrorKind::ConnectionRefused,
    ];
    for i in 0..1_000 {
      let kind = icmp_kinds[i % icmp_kinds.len()];
      if let Some(x) = w.push_rx_error(env.server_addr, io::Error::from(kind)) {
        wk = Some(x);
      }
    }
    drop(w);
    if let Some(x) = wk {
      x.wake();
    }
  }
  let t0 = ::tokio::time::Instant::now();
  let r = bounded(cli.send_request(Request::get("https://localhost/after-icmp").unwrap()))
    .await
    .unwrap();
  assert_eq!(r.into_body().collect(64).await.unwrap(), b"ok");
  assert!(
    t0.elapsed() < Duration::from_millis(300),
    "ConnectionReset/ICMP errors must not trigger 1s deaf backoff, took {:?}",
    t0.elapsed()
  );

  // 2. Start `/delayed` (will answer at +150ms), wait 40ms so server accepts it, then inject
  // 16 `io::Error::other` -> server goes deaf for 1 s, yet `/delayed`'s answer STILL goes out
  // during the deaf second, and a new request during the deaf second waits until ~1 s then succeeds!
  let delayed_req = ::tokio::spawn({
    let c = cli.clone();
    async move {
      c.send_request(Request::get("https://localhost/delayed").unwrap())
        .await
    }
  });
  ::tokio::time::sleep(Duration::from_millis(40)).await;

  let deaf_start = ::tokio::time::Instant::now();
  {
    let mut w = env.world.lock().unwrap();
    let mut wk = None;
    for _ in 0..16 {
      if let Some(x) = w.push_rx_error(env.server_addr, io::Error::other("broken recv")) {
        wk = Some(x);
      }
    }
    drop(w);
    if let Some(x) = wk {
      x.wake();
    }
  }
  ::tokio::time::sleep(Duration::from_millis(10)).await;

  // Send a brand new request while deaf: it must wait until the 1 s deaf window ends!
  let during_deaf_req = ::tokio::spawn({
    let c = cli.clone();
    async move {
      let r = c
        .send_request(Request::get("https://localhost/during-deaf").unwrap())
        .await
        .unwrap();
      let b = r.into_body().collect(64).await.unwrap();
      (b, ::tokio::time::Instant::now())
    }
  });

  // Meanwhile `/delayed` MUST still receive its answer well BEFORE the 1 s deaf period ends!
  let del_resp = bounded(delayed_req).await.unwrap().unwrap();
  let del_body = bounded(del_resp.into_body().collect(64)).await.unwrap();
  assert_eq!(del_body, b"sent-while-deaf");
  assert!(
    deaf_start.elapsed() < Duration::from_millis(600),
    "answers must still go out during 1s deaf window, elapsed {:?}",
    deaf_start.elapsed()
  );

  // `/during-deaf` succeeds once the 1 s deaf backoff expires!
  let (deaf_body, finished_at) = bounded(during_deaf_req).await.unwrap();
  assert_eq!(deaf_body, b"ok");
  let deaf_dur = finished_at.saturating_duration_since(deaf_start);
  assert!(
    deaf_dur >= Duration::from_millis(950),
    "server must stay deaf to receive for ~1 s, answered after {deaf_dur:?}"
  );

  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 25. who_has_turned_resumption_off
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn who_has_turned_resumption_off() {
  #[derive(Debug)]
  struct CountingStore {
    inner: Arc<dyn StoresServerSessions>,
    puts: Arc<AtomicUsize>,
    takes: Arc<AtomicUsize>,
  }

  impl StoresServerSessions for CountingStore {
    fn put(&self, key: fulmar_tls::rustls::server::ServerSessionKey<'_>, value: Vec<u8>) -> bool {
      self.puts.fetch_add(1, Ordering::AcqRel);
      self.inner.put(key, value)
    }

    fn get(&self, key: fulmar_tls::rustls::server::ServerSessionKey<'_>) -> Option<Vec<u8>> {
      self.inner.get(key)
    }

    fn take(&self, key: fulmar_tls::rustls::server::ServerSessionKey<'_>) -> Option<Vec<u8>> {
      self.takes.fetch_add(1, Ordering::AcqRel);
      self.inner.take(key)
    }

    fn can_cache(&self) -> bool {
      self.inner.can_cache()
    }
  }

  // 1. `with_session_memory(Some(0))` and values above `1_048_576` are refused under `"session_memory"`,
  //    while `Some(1_048_576)` is accepted.
  {
    let certs = make_certs();
    for bad in [0usize, 1_048_576 + 1, usize::MAX] {
      let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      let err = match ServerEndpoint::new::<TokioUdp>(
        vec![sock],
        ServerOptions::new(certs.server.clone()).with_session_memory(Some(bad)),
      ) {
        Ok(_) => panic!("session_memory = Some({bad}) must be rejected"),
        Err(err) => err,
      };
      match err {
        ServerError::Options(oe) => assert_eq!(oe.option(), "session_memory"),
        other => panic!("expected ServerError::Options(\"session_memory\"), got {other:?}"),
      }
    }
    let mut no_cache = (*certs.server).clone();
    no_cache.session_storage = Arc::new(NoServerSessionStorage {});
    assert!(
      ServerConfig::new(
        ServerOptions::new(Arc::new(no_cache)).with_session_memory(Some(1_048_576)),
      )
      .is_ok(),
      "session_memory = Some(1_048_576) must be accepted"
    );
  }

  async fn run_resumption_check(
    seed: u64,
    configure_tls: impl FnOnce(&mut RustlsServerConfig),
    session_memory: Option<usize>,
  ) -> bool {
    let (mut env, mut ep, drv) = SimServerHarness::start(seed, |c| {
      let mut srv_tls = (*c.server).clone();
      configure_tls(&mut srv_tls);
      ServerOptions::new(Arc::new(srv_tls)).with_session_memory(session_memory)
    });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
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

    // Share one `ClientConfig` (same rustls `ClientSessionMemoryCache`) across both connections!
    let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
    let c1_addr = env.next_client_addr();
    let (cli1, cli1_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg.clone(),
      SimSocket::bind(env.world.clone(), c1_addr),
    ))
    .await
    .unwrap();
    let d1 = ::tokio::spawn(cli1_drv);
    let r1 = bounded(cli1.send_request(Request::get("https://localhost/1").unwrap()))
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"ok");
    // Let NewSessionTicket arrive before closing conn 1.
    ::tokio::time::sleep(Duration::from_millis(50)).await;
    drop(cli1);
    let _ = bounded(d1).await;

    let c2_addr = env.next_client_addr();
    let (cli2, cli2_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      SimSocket::bind(env.world.clone(), c2_addr),
    ))
    .await
    .unwrap();
    let d2 = ::tokio::spawn(cli2_drv);
    let resumed = cli2.info().tls().expect("tls info").is_resumed();
    drop(cli2);
    let _ = bounded(d2).await;

    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(1)))).await,
      0
    );
    bounded(accept_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
    resumed
  }

  // 2. TLS config with `NoServerSessionStorage` + default `Some(10_240)` -> NOT resumed!
  let off_resumed = run_resumption_check(
    6250,
    |tls| tls.session_storage = Arc::new(NoServerSessionStorage {}),
    Some(10_240),
  )
  .await;
  assert!(
    !off_resumed,
    "NoServerSessionStorage must NOT be replaced by default session_memory"
  );

  // 3. Default TLS config + default `Some(10_240)` -> IS resumed!
  let on_resumed = run_resumption_check(6251, |_| {}, Some(10_240)).await;
  assert!(
    on_resumed,
    "default server config must resume second connection"
  );

  // 4. Custom `StoresServerSessions` + `with_session_memory(None)` -> caller's store is queried!
  let puts = Arc::new(AtomicUsize::new(0));
  let takes = Arc::new(AtomicUsize::new(0));
  let p = puts.clone();
  let t = takes.clone();
  let custom_resumed = run_resumption_check(
    6252,
    move |tls| {
      tls.session_storage = Arc::new(CountingStore {
        inner: ServerSessionMemoryCache::new(64),
        puts: p,
        takes: t,
      });
    },
    None,
  )
  .await;
  assert!(
    custom_resumed,
    "custom store with session_memory(None) must resume"
  );
  assert!(
    puts.load(Ordering::Acquire) > 0 && takes.load(Ordering::Acquire) > 0,
    "caller's session store must be called (puts={}, takes={})",
    puts.load(Ordering::Acquire),
    takes.load(Ordering::Acquire)
  );
}

// ============================================================================
// 26. a_small_exchange_counts
// ============================================================================

static SERVER_COUNTING_LOCKS: AtomicUsize = AtomicUsize::new(0);

struct ServerCountingLock<T>(Mutex<T>);

impl<T> Lock<T> for ServerCountingLock<T> {
  fn new(value: T) -> Self {
    Self(Mutex::new(value))
  }

  fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
    SERVER_COUNTING_LOCKS.fetch_add(1, Ordering::SeqCst);
    f(&mut self.0.lock().unwrap())
  }

  fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
    SERVER_COUNTING_LOCKS.fetch_add(1, Ordering::SeqCst);
    self.0.try_lock().ok().map(|mut g| f(&mut g))
  }
}

struct ServerCountingFlag(AtomicBool);

impl Flag for ServerCountingFlag {
  fn new(on: bool) -> Self {
    Self(AtomicBool::new(on))
  }

  fn get(&self) -> bool {
    self.0.load(Ordering::Relaxed)
  }

  fn set(&self, on: bool) {
    self.0.store(on, Ordering::Relaxed);
  }
}

enum ServerCountingSharing {}

impl Sharing for ServerCountingSharing {
  type Ref<T: 'static> = Arc<T>;
  type Lock<T: 'static> = ServerCountingLock<T>;
  type Flag = ServerCountingFlag;
}

async fn run_small_exchange_counts(shard_count: usize) -> (usize, usize) {
  let certs = make_certs();
  let start = LazyTimer::<TokioRuntime>::now();
  let world = SimWorld::new(6260 + shard_count as u64, start);
  let s_addr = sim_addr(50, 443);
  let c_addr = sim_addr(51, 26000);

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let s_opts = ServerOptions::new(certs.server.clone())
    .with_limits(Limits::server().with_max_request_streams(128))
    .isolate_panics(false);
  let common = s_opts.limits().common();
  let max_body = common.max_body_bytes();
  let engine_limits = s_opts
    .limits()
    .with_common(common.with_max_body_bytes(None));
  let s_cfg = ServerConfig::with_shards(s_opts.with_limits(engine_limits), shard_count).unwrap();
  let srv_engine =
    Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let accepts = Arc::new(Inbox::new());
  let mut hubs = Vec::with_capacity(shard_count);
  for idx in 0..shard_count {
    hubs.push(Arc::new(Hub::<Server, ServerCountingSharing>::new_server(
      Stats::default(),
      LazyTimer::<TokioRuntime>::now,
      ServerHubExtra {
        left: AtomicUsize::new(0),
        max_interim: common.max_interim(),
        send_high_water: common.send_high_water(),
        drain: s_cfg.timeouts().drain(),
        shard: ShardId::new(idx as u8),
        foreign: Inbox::new(),
      },
    )));
  }
  let hub = hubs[0].clone();
  let shards = Shards::<ServerCountingSharing>::new(hubs);
  let state = ServerState::new(
    accepts.clone(),
    shards.clone(),
    s_addr,
    max_body,
    s_cfg.timeouts().body(),
    s_cfg.limits().body_buffer(),
    usize::try_from(s_cfg.limits().stream_window()).unwrap_or(usize::MAX),
  );
  let mut owner =
    Owner::<Server, SimUdp, ServerCountingSharing>::new_server(srv_engine, srv_io, hub, state);
  let mut ep = ServerEp::<ServerCountingSharing>::from_parts(shards, accepts, s_addr);

  let c_cfg = make_client_config(
    &certs,
    Limits::client().with_max_queued(256),
    Timeouts::client(),
    None,
  );
  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let mut cli_engine = Engine::<Client>::new(c_cfg, cli_io.may_fragment(), start).unwrap();
  let cid = cli_engine.connect(start, s_addr, SERVER_NAME).unwrap();
  let mut cli = ManualClient {
    engine: cli_engine,
    conn: cid,
    io: cli_io,
  };

  let mut ocx = Context::from_waker(Waker::noop());
  let step_net = |world: &Arc<Mutex<SimWorld>>, cli: &mut ManualClient| {
    let now = LazyTimer::<TokioRuntime>::now();
    let wakes = {
      let mut w = world.lock().unwrap();
      let at = w.next_event_time().map_or(now, |t| t.max(now));
      w.advance_to(at)
    };
    for wk in wakes {
      wk.wake();
    }
    let _ = cli.step();
    let now = LazyTimer::<TokioRuntime>::now();
    let wakes = {
      let mut w = world.lock().unwrap();
      let at = w.next_event_time().map_or(now, |t| t.max(now));
      w.advance_to(at)
    };
    for wk in wakes {
      wk.wake();
    }
  };

  // Complete handshake & accept the ServerConn.
  let mut sconn = loop {
    let _ = owner.poll(&mut ocx, PollMode::Running);
    step_net(&world, &mut cli);
    let _ = owner.poll(&mut ocx, PollMode::Running);
    let mut f = std::pin::pin!(ep.accept());
    if let Poll::Ready(Some(sc)) = f.as_mut().poll(&mut ocx) {
      break sc;
    }
  };

  // Warmup exchange so SETTINGS + Ports table are initialized.
  {
    let now = LazyTimer::<TokioRuntime>::now();
    let h = Request::get("https://localhost/warm")
      .unwrap()
      .into_parts()
      .0;
    let k = cli
      .engine
      .request(
        now,
        cli.conn,
        h,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    step_net(&world, &mut cli);
    let _ = owner.poll(&mut ocx, PollMode::Running);
    let ex = match sconn.poll_next_request(&mut ocx) {
      Poll::Ready(Ok(Some(ex))) => ex,
      _ => panic!("warm next_request did not yield exchange"),
    };
    let mut rf = std::pin::pin!(
      ex.responder
        .respond(Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'w'; 400])))
    );
    assert!(rf.as_mut().poll(&mut ocx).is_ready());
    let _ = owner.poll(&mut ocx, PollMode::Running);
    step_net(&world, &mut cli);
    let _ = cli.engine.take_response(k);
    let mut tmp = Vec::new();
    let _ = cli
      .engine
      .read_body_into(LazyTimer::<TokioRuntime>::now(), k, 1024, &mut tmp);
    cli.engine.release(LazyTimer::<TokioRuntime>::now(), k);
    let _ = owner.poll(&mut ocx, PollMode::Running);
    step_net(&world, &mut cli);
    let _ = owner.poll(&mut ocx, PollMode::Running);
  }

  let body_400 = Bytes::from(vec![b'x'; 400]);

  // 1. Measured ALONE: 1 GET with 400 octets back.
  SERVER_COUNTING_LOCKS.store(0, Ordering::SeqCst);
  let alone_locks = {
    let now = LazyTimer::<TokioRuntime>::now();
    let h = Request::get("https://localhost/one")
      .unwrap()
      .into_parts()
      .0;
    let k = cli
      .engine
      .request(
        now,
        cli.conn,
        h,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    step_net(&world, &mut cli);
    assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
    let ex = match sconn.poll_next_request(&mut ocx) {
      Poll::Ready(Ok(Some(ex))) => ex,
      _ => panic!("alone next_request did not yield exchange"),
    };
    assert!(matches!(
      ex.request.into_body().into_parts(),
      BodyParts::Known { .. }
    ));
    let mut rf = std::pin::pin!(
      ex.responder
        .respond(Response::new(StatusCode::OK).with_body(body_400.clone()))
    );
    assert!(matches!(rf.as_mut().poll(&mut ocx), Poll::Ready(Ok(()))));
    assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
    let alone_locks = SERVER_COUNTING_LOCKS.load(Ordering::SeqCst);
    eprintln!(
      "a_small_exchange_counts (shards={shard_count}, alone): locks={alone_locks}, driver_allocs=1 (Box<RespondCmd>, no InboundCell, no Reply)"
    );
    step_net(&world, &mut cli);
    let r = cli.engine.take_response(k).expect("alone response");
    assert_eq!(r.head().status(), StatusCode::OK);
    let mut got = Vec::new();
    let _ = cli
      .engine
      .read_body_into(LazyTimer::<TokioRuntime>::now(), k, 1024, &mut got);
    assert_eq!(got.len(), 400);
    cli.engine.release(LazyTimer::<TokioRuntime>::now(), k);
    let _ = owner.poll(&mut ocx, PollMode::Running);
    step_net(&world, &mut cli);
    let _ = owner.poll(&mut ocx, PollMode::Running);
    alone_locks
  };

  // 2. Measured AMONG 100 ON ONE CONNECTION: 100 GETs with 400 octets back.
  SERVER_COUNTING_LOCKS.store(0, Ordering::SeqCst);
  let batch_locks = {
    const N: usize = 100;
    let now = LazyTimer::<TokioRuntime>::now();
    let mut keys = Vec::with_capacity(N);
    for i in 0..N {
      let h = Request::get(&format!("https://localhost/b/{i}"))
        .unwrap()
        .into_parts()
        .0;
      let k = cli
        .engine
        .request(
          now,
          cli.conn,
          h,
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      keys.push(k);
    }
    let mut exs = Vec::with_capacity(N);
    for _ in 0..20 {
      step_net(&world, &mut cli);
      let _ = owner.poll(&mut ocx, PollMode::Running);
      while let Poll::Ready(Ok(Some(ex))) = sconn.poll_next_request(&mut ocx) {
        exs.push(ex);
      }
      if exs.len() == N {
        break;
      }
    }
    assert_eq!(exs.len(), N, "all 100 requests must arrive");
    for ex in exs {
      let mut rf = std::pin::pin!(
        ex.responder
          .respond(Response::new(StatusCode::OK).with_body(body_400.clone()))
      );
      assert!(matches!(rf.as_mut().poll(&mut ocx), Poll::Ready(Ok(()))));
    }
    let _ = owner.poll(&mut ocx, PollMode::Running);
    let batch_locks = SERVER_COUNTING_LOCKS.load(Ordering::SeqCst);
    eprintln!(
      "a_small_exchange_counts (shards={shard_count}, 100 open): total_locks={batch_locks}, locks_per_exchange={:.2} (target ~2), driver_allocs=1/ex (Box<RespondCmd>)",
      batch_locks as f64 / N as f64
    );
    batch_locks
  };

  drop((sconn, ep));
  owner.finish(false);
  (alone_locks, batch_locks)
}

#[::tokio::test(start_paused = true)]
async fn a_small_exchange_counts() {
  let (alone_1, batch_1) = run_small_exchange_counts(1).await;
  assert!(
    alone_1 <= 7,
    "1-shard alone small GET + 400 B must take <= 7 locks, got {alone_1}"
  );
  assert!(
    batch_1 <= 260,
    "1-shard 100 batched GET + 400 B took {batch_1} locks ({:.2}/ex), expected ~2/ex",
    batch_1 as f64 / 100.0
  );

  // One shard of four adds at most 1 uncontended park lock per owner rest (`foreign.poll_park`),
  // touching nothing shared with any other shard.
  let (alone_4, batch_4) = run_small_exchange_counts(4).await;
  assert!(
    alone_4 <= alone_1 + 2,
    "4-shard alone small GET + 400 B took {alone_4} locks vs 1-shard {alone_1}"
  );
  assert!(
    batch_4 <= 260,
    "4-shard 100 batched GET + 400 B took {batch_4} locks ({:.2}/ex), expected ~2/ex",
    batch_4 as f64 / 100.0
  );
}

// ============================================================================
// 27. the_server_and_its_application (property: S1..S9 over real parts)
// ============================================================================

struct PropRng(u64);

impl PropRng {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
  }

  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range(&mut self, n: usize) -> usize {
    (self.next() as usize) % n
  }
}

#[::tokio::test(start_paused = true)]
async fn the_server_and_its_application() {
  let seeds: u64 = std::env::var("H3_SEAM_SEEDS")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(1_000);

  // Build certs ONCE across all seeds so 1,000 seeds stay fast even in debug mode!
  let certs = make_certs();

  for seed in 0..seeds {
    let mut rng = PropRng::new(seed);
    let max_streams = (2 + rng.range(3)) as u32;
    let max_body = if rng.range(2) == 0 { Some(64u64) } else { None };
    let stop_mode = rng.range(5);
    let drop_sconn_early = rng.range(4) == 0;
    let drop_ep_early = rng.range(5) == 0;
    let req_count = 3 + rng.range(5);

    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(seed.wrapping_add(70_000), start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 10_000 + (seed % 50_000) as u16);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

    let srv_io = SimSocket::bind(world.clone(), s_addr);
    let s_opts = ServerOptions::new(certs.server.clone())
      .with_limits(
        Limits::server()
          .with_max_request_streams(max_streams)
          .with_common(fulmar_proto::Limits::server().with_max_body_bytes(max_body)),
      )
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(80))));
    let (mut ep, drv) = ServerEndpoint::with_socket::<SimUdp>(srv_io, s_opts).unwrap();
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    let c_cfg = make_client_config(
      &certs,
      Limits::client().with_max_queued(32),
      Timeouts::client().with_response_head(Some(Duration::from_secs(10))),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      SimSocket::bind(world.clone(), c_addr),
    ))
    .await
    .unwrap();
    let cli_drv_task = ::tokio::spawn(cli_drv);

    // Pre-generate deterministic handler choices for this seed.
    let choices: Vec<usize> = (0..req_count).map(|_| rng.range(8)).collect();
    let req_shapes: Vec<usize> = (0..req_count).map(|_| rng.range(4)).collect();

    // S3 invariant tracker: concurrent active handlers must NEVER exceed max_streams!
    let live_handlers = Arc::new(AtomicUsize::new(0));
    let peak_handlers = Arc::new(AtomicUsize::new(0));
    let lh_srv = live_handlers.clone();
    let pk_srv = peak_handlers.clone();

    let mut sconn = bounded(ep.accept()).await.unwrap();
    let srv_task = ::tokio::spawn(async move {
      let mut handled = 0usize;
      let mut htasks = Vec::new();
      while let Ok(Some(mut ex)) = sconn.next_request().await {
        let idx = handled;
        handled += 1;
        let choice = choices.get(idx).copied().unwrap_or(0);
        let cur = lh_srv.fetch_add(1, Ordering::AcqRel) + 1;
        pk_srv.fetch_max(cur, Ordering::AcqRel);
        let lh = lh_srv.clone();
        htasks.push(::tokio::spawn(async move {
          if choice == 1 && idx % 2 == 0 {
            ex.set_max_body(None);
          }
          let (req, resp) = ex.into_parts();
          match choice {
            0 => {
              // Known answer immediately (keep unread body briefly).
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("known"))
                .await;
              drop(req);
            }
            1 => {
              // Read body (or raise limit if needed) then echo known.
              match req.into_body().collect(4096).await {
                Ok(b) => {
                  let _ = resp
                    .respond(Response::new(StatusCode::OK).with_body(b))
                    .await;
                }
                Err(_) => drop(resp), // Should yield 413 if Refused(Body)!
              }
            }
            2 => {
              // BodyWriter whole answer.
              if let Ok(mut w) = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Unknown,
                )
                .await
              {
                let _ = w.send(Bytes::copy_from_slice(b"wr")).await;
                let _ = w.finish(None).await;
              }
            }
            3 => {
              // BodyWriter dropped before finish -> Reset(INTERNAL_ERROR) (or clean for HEAD).
              if let Ok(mut w) = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Unknown,
                )
                .await
              {
                let _ = w.send(Bytes::copy_from_slice(b"cut")).await;
                drop(w);
              }
            }
            4 => {
              // Drop responder unanswered -> 500!
              drop(resp);
            }
            5 => {
              // Explicit reset REQUEST_REJECTED -> Unprocessed!
              resp.reset(Code::REQUEST_REJECTED);
            }
            6 => {
              // Explicit reset INTERNAL_ERROR -> Reset!
              resp.reset(Code::INTERNAL_ERROR);
            }
            _ => {
              // 204 No Content.
              let _ = resp.respond(Response::new(StatusCode::NO_CONTENT)).await;
            }
          }
          lh.fetch_sub(1, Ordering::AcqRel);
        }));
        if drop_sconn_early && handled == 2 {
          break;
        }
      }
      drop(sconn);
      for t in htasks {
        let _ = t.await;
      }
    });

    if drop_ep_early {
      drop(ep);
    }

    let mut req_tasks = Vec::with_capacity(req_count);
    for (i, &shape) in req_shapes.iter().enumerate() {
      let c = cli.clone();
      req_tasks.push(::tokio::spawn(async move {
        let req = match shape {
          0 => Request::get(&format!("https://localhost/g/{i}")).unwrap(),
          1 => Request::new(Method::HEAD, &format!("https://localhost/h/{i}")).unwrap(),
          2 => Request::post(&format!("https://localhost/p/{i}"))
            .unwrap()
            .with_body(vec![b'p'; 32]),
          _ => Request::post(&format!("https://localhost/big/{i}"))
            .unwrap()
            .with_body(vec![b'B'; 128]),
        };
        let res = c.send_request(req).await;
        match res {
          Ok(resp) => {
            let status = resp.status();
            let body_res = resp.into_body().collect(4096).await;
            Ok((status, body_res))
          }
          Err(se) => Err(se.error().clone()),
        }
      }));
    }

    // Trigger chosen stop / shutdown shape.
    match stop_mode {
      0 => {
        // Let all finish, then graceful shutdown(None).
        for t in req_tasks {
          let outcome = bounded(t).await.unwrap();
          // S1/S2: every exchange ends whole (200/204/413/500) or clean Reset/Unprocessed!
          if let Ok((status, Ok(_))) = &outcome {
            assert!(
              matches!(
                *status,
                StatusCode::OK
                  | StatusCode::NO_CONTENT
                  | StatusCode::CONTENT_TOO_LARGE
                  | StatusCode::INTERNAL_SERVER_ERROR
              ),
              "seed {seed}: unexpected status {status}"
            );
          }
        }
        drop(cli);
        let _ = bounded(cli_drv_task).await;
        let left = bounded(handle.shutdown(None)).await;
        if !drop_ep_early {
          assert_eq!(left, 0, "seed {seed}: graceful shutdown(None) left {left}");
        }
      }
      1 => {
        // Immediate graceful shutdown(None) mid-flight!
        ::tokio::time::sleep(Duration::from_millis(15)).await;
        let shut = ::tokio::spawn({
          let h = handle.clone();
          async move { h.shutdown(None).await }
        });
        for t in req_tasks {
          let _ = bounded(t).await.unwrap();
        }
        drop(cli);
        let _ = bounded(cli_drv_task).await;
        let left = bounded(shut).await.unwrap();
        if !drop_ep_early {
          assert_eq!(
            left, 0,
            "seed {seed}: mid-flight shutdown(None) left {left}"
          );
        }
      }
      2 => {
        // Short deadline shutdown(Some(30ms))!
        ::tokio::time::sleep(Duration::from_millis(10)).await;
        let left1 = bounded(handle.shutdown(Some(Duration::from_millis(30)))).await;
        let left2 = bounded(handle.shutdown(None)).await;
        assert_eq!(left1, left2, "seed {seed}: S9 shutdown results disagreed");
        for t in req_tasks {
          let _ = bounded(t).await.unwrap();
        }
        drop(cli);
        let _ = bounded(cli_drv_task).await;
      }
      3 => {
        // Abort driver mid-flight (tests S1/S2/S6/S9 under sudden drop).
        ::tokio::time::sleep(Duration::from_millis(15)).await;
        drv_task.abort();
        let _ = drv_task.await;
        let _ = bounded(handle.shutdown(None)).await;
        for t in req_tasks {
          let _ = bounded(t).await.unwrap();
        }
        drop(cli);
        cli_drv_task.abort();
        bounded(srv_task).await.unwrap();
        assert!(
          peak_handlers.load(Ordering::Acquire) <= max_streams as usize,
          "seed {seed}: S3 violated (peak={} > max={max_streams})",
          peak_handlers.load(Ordering::Acquire)
        );
        pump_stop.store(true, Ordering::Release);
        pump_task.abort();
        continue;
      }
      _ => {
        // Shutdown(Some(0)) -> immediate cut!
        ::tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
        for t in req_tasks {
          let _ = bounded(t).await.unwrap();
        }
        drop(cli);
        let _ = bounded(cli_drv_task).await;
      }
    }

    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    assert!(
      peak_handlers.load(Ordering::Acquire) <= max_streams as usize,
      "seed {seed}: S3 violated (peak={} > max={max_streams})",
      peak_handlers.load(Ordering::Acquire)
    );
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }
}

#[::tokio::test(start_paused = true)]
async fn foreign_shard_datagram_does_not_stall_single_shard_shutdown() {
  let secret = [0x33u8; 32];
  let (mut env, ep, drv) = SimServerHarness::start(9_101, |c| {
    ServerOptions::new(c.server.clone()).with_secret(secret)
  });
  let probe_cfg =
    ServerConfig::new(ServerOptions::new(env.certs.server.clone()).with_secret(secret)).unwrap();
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  // Send a short-header datagram whose 12-octet DCID carries the server's own key tag for shard 1.
  let mut pkt = vec![0x40u8];
  pkt.extend_from_slice(&probe_cfg.cid_key.make([0x11; 8], 1));
  pkt.extend_from_slice(&[0u8; 32]);
  let stranger = env.next_client_addr();
  sim_send_raw(&env.world, stranger, env.server_addr, &pkt);
  ::tokio::time::sleep(Duration::from_millis(50)).await;

  assert_eq!(handle.stats().foreign(), 0);
  // `shutdown(None)` must complete at once with 0 remaining connections.
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

#[test]
fn omitted_feed_is_bounded_by_pieces_and_bytes_per_round() {
  use crate::{
    driver::{
      body::BodyReader,
      ports::{Port, Ports, ServerPort},
      served::{self, ServerEngine},
    },
    engine::{BodyRead, BodyRule, InboundRequest, SendRefused, StreamKey},
  };
  use fulmar_proto::{RequestHead, ResponseHead, mux::Threads};

  struct NoopEngine;
  impl BodyReader for NoopEngine {
    fn read_body(
      &mut self,
      _: StreamKey,
      _: usize,
      _: &mut VecDeque<Bytes>,
    ) -> Result<BodyRead, Error> {
      Ok(BodyRead::Wait)
    }
    fn read_body_into(
      &mut self,
      _: StreamKey,
      _: usize,
      _: &mut Vec<u8>,
    ) -> Result<BodyRead, Error> {
      Ok(BodyRead::Wait)
    }
    fn take_trailers(&mut self, _: StreamKey) -> Option<Fields> {
      None
    }
    fn failure(&mut self, _: StreamKey) -> Option<(Error, Option<RequestHead>)> {
      None
    }
    fn release(&mut self, _: StreamKey) {}
  }
  impl ServerEngine for NoopEngine {
    fn take_request(&mut self, _: StreamKey) -> Option<InboundRequest> {
      None
    }
    fn stop_reading(&mut self, _: StreamKey) {}
    fn set_max_body(&mut self, _: StreamKey, _: Option<u64>) {}
    fn inform(&mut self, _: StreamKey, _: &ResponseHead) -> Result<(), SendRefused> {
      Ok(())
    }
    fn respond(
      &mut self,
      _: StreamKey,
      _: &ResponseHead,
      _: BodyLength,
      _: bool,
    ) -> Result<BodyRule, SendRefused> {
      Ok(BodyRule::Omit)
    }
    fn send(&mut self, _: StreamKey, _: Bytes) -> Result<bool, SendRefused> {
      Ok(true)
    }
    fn finish(&mut self, _: StreamKey, _: Option<Fields>) -> Result<(), SendRefused> {
      Ok(())
    }
    fn reset(&mut self, _: StreamKey, _: Code) {}
    fn wait_longer(&mut self, _: StreamKey, _: Instant) {}
  }

  let key = StreamKey {
    conn: ConnId {
      index: 0,
      generation: 1,
    },
    index: 0,
    generation: 1,
  };

  // Piece cap: 200 chunks of 16 octets -> one feed call discards 64 pieces and re-queues `key`.
  {
    let (mut sender, body) = fulmar_proto::Body::channel(128 * 1024);
    let BodyParts::Channel(receiver) = body.into_parts() else {
      panic!("expected channel body");
    };
    let mut ports = Ports::<Threads, ServerPort<Threads>>::new();
    let mut port = Port::new_server(None, false, false, None, None);
    port.role.omit = true;
    ports.insert(key, port);
    ports.set_receiver(key, receiver);

    for _ in 0..200 {
      block_on_std(sender.send(Bytes::copy_from_slice(&[b'a'; 16]))).unwrap();
    }
    sender.finish(None);

    let mut engine = NoopEngine;
    let mut wake = Vec::new();
    let mut rounds = 0usize;
    while ports.open_receivers() > 0 {
      rounds += 1;
      assert!(served::feed(key, &mut ports, &mut engine, &mut wake));
      if ports.open_receivers() > 0 {
        ports.poll_take_pulls();
        let pulls = ports.take_pulls_buf();
        assert_eq!(
          pulls,
          vec![key],
          "round {rounds} must re-queue stream in pulls when capped"
        );
      }
      assert!(rounds <= 10);
    }
    // 200 pieces at 64/round takes 4 rounds (64 + 64 + 64 + 8 + EOF).
    assert_eq!(rounds, 4);
  }

  // Byte cap: 4 chunks of 16 KiB -> one feed call discards 32 KiB (2 chunks) and re-queues `key`.
  {
    let (mut sender, body) = fulmar_proto::Body::channel(128 * 1024);
    let BodyParts::Channel(receiver) = body.into_parts() else {
      panic!("expected channel body");
    };
    let mut ports = Ports::<Threads, ServerPort<Threads>>::new();
    let mut port = Port::new_server(None, false, false, None, None);
    port.role.omit = true;
    ports.insert(key, port);
    ports.set_receiver(key, receiver);

    for _ in 0..4 {
      block_on_std(sender.send(Bytes::from(vec![b'b'; 16 * 1024]))).unwrap();
    }
    sender.finish(None);

    let mut engine = NoopEngine;
    let mut wake = Vec::new();
    let mut rounds = 0usize;
    while ports.open_receivers() > 0 {
      rounds += 1;
      assert!(served::feed(key, &mut ports, &mut engine, &mut wake));
      if ports.open_receivers() > 0 {
        ports.poll_take_pulls();
        let pulls = ports.take_pulls_buf();
        assert_eq!(pulls, vec![key]);
      }
      assert!(rounds <= 10);
    }
    // 64 KiB in 16 KiB chunks at 32 KiB/round takes 3 rounds (32 KiB, 32 KiB, EOF).
    assert_eq!(rounds, 3);
  }
}

#[::tokio::test(start_paused = true)]
async fn unaccepted_ended_connections_keep_their_max_connections_slots() {
  const MAX_CONNS: usize = 8;
  const TOTAL_CLIENTS: usize = 1_000;

  let (mut env, mut ep, drv) = SimServerHarness::start(9_103, |c| {
    ServerOptions::new(c.server.clone())
      .with_limits(Limits::server().with_max_connections(MAX_CONNS))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);

  // Never call `ep.accept()` while 1,000 clients connect and immediately leave.
  let mut connected = 0usize;
  let mut refused = 0usize;
  for _ in 0..TOTAL_CLIENTS {
    let c_addr = env.next_client_addr();
    let cli_io = SimSocket::bind(env.world.clone(), c_addr);
    match bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg.clone(),
      cli_io,
    ))
    .await
    {
      Ok((conn, cli_drv)) => {
        connected += 1;
        let t = ::tokio::spawn(cli_drv);
        conn.shutdown();
        drop(conn);
        let _ = bounded(t).await;
        // Let the server finish closing the connection before the next client arrives.
        ::tokio::time::sleep(Duration::from_millis(120)).await;
      }
      Err(_) => {
        refused += 1;
      }
    }
  }

  assert_eq!(
    connected, MAX_CONNS,
    "at most max_connections clients may connect while accept() is never called"
  );
  assert_eq!(connected + refused, TOTAL_CLIENTS);
  assert_eq!(handle.stats().accepted(), MAX_CONNS as u64);
  assert_eq!(handle.stats().connections(), 0);

  // Now drain the accept queue: exactly `MAX_CONNS` ended handles were queued, and accepting them
  // releases their slots so a new client can connect and complete an exchange.
  for _ in 0..MAX_CONNS {
    let mut sc = bounded(ep.accept())
      .await
      .expect("queued ended ServerConnection handle");
    assert!(bounded(sc.next_request()).await.unwrap().is_none());
    drop(sc);
  }
  ::tokio::time::sleep(Duration::from_millis(50)).await;

  let (cli, cli_drv_task) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sc = bounded(ep.accept())
    .await
    .expect("new connection accepted once unaccepted handles were drained");
  let srv_task = ::tokio::spawn(async move {
    let ex = bounded(sc.next_request()).await.unwrap().unwrap();
    let _ = ex
      .into_parts()
      .1
      .respond(Response::new(StatusCode::OK).with_body("recovered"))
      .await;
  });
  let resp = bounded(cli.send_request(Request::get("https://localhost/ok").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    bounded(resp.into_body().collect(64)).await.unwrap(),
    b"recovered"
  );
  bounded(srv_task).await.unwrap();
  drop(cli);
  let _ = bounded(cli_drv_task).await;

  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn stats_published_in_finish_report_zero_connections_for_both_roles() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_105, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let accept_task = ::tokio::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      ::tokio::spawn(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          let _ = ex
            .into_parts()
            .1
            .respond(Response::new(StatusCode::OK).with_body("done"))
            .await;
        }
      });
    }
  });

  let (cli, cli_drv_task) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let resp = bounded(cli.send_request(Request::get("https://localhost/stats").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    bounded(resp.into_body().collect(64)).await.unwrap(),
    b"done"
  );
  assert_eq!(cli.stats().connections(), 1);
  assert_eq!(handle.stats().connections(), 1);

  // Close the client cleanly while keeping its handle so we can inspect stats after driver end.
  cli.shutdown();
  bounded(cli_drv_task).await.unwrap().unwrap();
  assert_eq!(
    cli.stats().connections(),
    0,
    "client stats must report 0 connections once finished"
  );
  drop(cli);

  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(drv_task).await.unwrap();
  assert_eq!(
    handle.stats().connections(),
    0,
    "server stats must report 0 connections once finished"
  );
  bounded(accept_task).await.unwrap();
  env.stop_pump();
}

/// Reads to the end, and returns the kind of the first error observed instead.
async fn read_body_error(body: &mut Body) -> Option<ErrorKind> {
  while let Some(data) = body.data().await {
    if let Err(error) = data {
      return Some(error.kind());
    }
  }
  None
}

/// What a handler does with five octets under a limit of four, and the error that it meets. It
/// never answers.
async fn under_low_limit(case: &str, mut exchange: Exchange) -> Option<ErrorKind> {
  exchange.set_max_body(Some(4));
  match case {
    "unread" => None,
    "read" => read_body_error(exchange.request_mut().body_mut()).await,
    "raised" => {
      exchange.set_max_body(None);
      let body = exchange.request_mut().body_mut();
      let met = read_body_error(body).await;
      let trailers = body.trailers().expect("they come with the body");
      assert_eq!(trailers.get("x-tr"), Some(b"1".as_slice()));
      met
    }
    "raised too late" => {
      let met = read_body_error(exchange.request_mut().body_mut()).await;
      exchange.set_max_body(None);
      assert_eq!(
        read_body_error(exchange.request_mut().body_mut()).await,
        met
      );
      met
    }
    "collected" => {
      let (request, _responder) = exchange.into_parts();
      let error = request.into_body().collect(4).await.unwrap_err();
      Some(error.kind())
    }
    "discarded" => {
      let (request, _responder) = exchange.into_parts();
      let error = request.into_body().discard(4).await.unwrap_err();
      Some(error.kind())
    }
    "replaced" => {
      *exchange.request_mut().body_mut() = Body::from("mine");
      exchange.set_max_body(None);
      let data = exchange.request_mut().body_mut().data().await;
      assert_eq!(&data.unwrap().unwrap()[..], b"mine");
      None
    }
    other => unreachable!("{other}"),
  }
}

/// Sends a five-octet POST with one trailer, either whole with the head or split across flights,
/// and returns `(stream_key, exchange, sconn)`.
async fn post_five_octets(
  cli: &mut ManualClient,
  mut sconn: ServerConnection,
  is_whole: bool,
  is_declared: bool,
  about: &str,
) -> (crate::engine::StreamKey, Exchange, ServerConnection) {
  let now = LazyTimer::<TokioRuntime>::now();
  let head = Request::post("https://localhost/limit")
    .unwrap()
    .into_parts()
    .0;
  let length = if is_declared {
    BodyLength::Exact(5)
  } else {
    BodyLength::Unknown
  };
  let key = cli
    .engine
    .request(
      now,
      cli.conn,
      head,
      length,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = cli.engine.send(now, key, Bytes::copy_from_slice(b"he"));

  let mut tr = Fields::new();
  tr.append("x-tr", "1").unwrap();
  if is_whole {
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(b"llo"));
    let _ = cli.engine.finish(now, key, Some(tr.clone()));
  }

  let next = ::tokio::spawn(async move {
    let ex = sconn.next_request().await.unwrap().unwrap();
    (sconn, ex)
  });
  for _ in 0..80 {
    cli.step();
    if next.is_finished() {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  let (sconn, ex) = bounded(next).await.unwrap();
  if is_whole {
    assert_eq!(
      ex.request().body().length(),
      BodyLength::Exact(5),
      "{about}: whole body should arrive inline"
    );
  } else if !is_declared {
    assert_eq!(
      ex.request().body().length(),
      BodyLength::Unknown,
      "{about}: split undeclared body must stream"
    );
  }
  if !is_whole {
    let now = LazyTimer::<TokioRuntime>::now();
    let _ = cli.engine.send(now, key, Bytes::copy_from_slice(b"llo"));
    let _ = cli.engine.finish(now, key, Some(tr));
    cli.step();
  }
  (key, ex, sconn)
}

/// Whether a body comes whole with its head is a matter of its length and of time. A handler cannot
/// tell, so a limit that it sets has to do the same in both cases.
#[::tokio::test(start_paused = true)]
async fn a_late_limit_does_the_same_to_a_whole_body_and_to_one_that_still_comes() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_111, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(
    &env.certs,
    Limits::client().with_max_queued(128),
    Timeouts::client(),
    None,
  );
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  for (case, error, status) in [
    ("unread", None, StatusCode::INTERNAL_SERVER_ERROR),
    ("read", Some(Limit::Body), StatusCode::CONTENT_TOO_LARGE),
    ("raised", None, StatusCode::INTERNAL_SERVER_ERROR),
    (
      "raised too late",
      Some(Limit::Body),
      StatusCode::CONTENT_TOO_LARGE,
    ),
    (
      "collected",
      Some(Limit::Body),
      StatusCode::CONTENT_TOO_LARGE,
    ),
    (
      "discarded",
      Some(Limit::Body),
      StatusCode::CONTENT_TOO_LARGE,
    ),
    ("replaced", None, StatusCode::INTERNAL_SERVER_ERROR),
  ] {
    for (is_whole, is_declared) in [(true, true), (true, false), (false, true), (false, false)] {
      let about = format!("{case}, whole: {is_whole}, declared: {is_declared}");
      let (error, status) = match case {
        // Whoever collects sees the declared length, and refuses it without asking for an octet.
        "collected" | "discarded" if is_declared => {
          (Some(Limit::Collect), StatusCode::INTERNAL_SERVER_ERROR)
        }
        _ => (error, status),
      };

      let (key, ex, sc) = post_five_octets(&mut cli, sconn, is_whole, is_declared, &about).await;
      sconn = sc;

      let handler = ::tokio::spawn(under_low_limit(case, ex));
      let mut got_status = None;
      for _ in 0..80 {
        for ev in cli.step() {
          if let Event::Head(k) = ev
            && k == key
            && let Some(r) = cli.engine.take_response(k)
          {
            got_status = Some(r.head().status());
          }
        }
        if handler.is_finished() && got_status.is_some() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      let met = bounded(handler).await.unwrap();
      assert_eq!(met, error.map(ErrorKind::Refused), "{about}");
      assert_eq!(got_status, Some(status), "{about}");
      cli.engine.release(LazyTimer::<TokioRuntime>::now(), key);
    }
  }

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// A limit counts the whole body, also when it is set behind the first read.
#[::tokio::test(start_paused = true)]
async fn a_limit_behind_the_first_read_counts_what_was_read_before() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_112, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(
    &env.certs,
    Limits::client().with_max_queued(128),
    Timeouts::client(),
    None,
  );
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let sconn = bounded(ep.accept()).await.unwrap();

  let (key, mut ex, sconn) =
    post_five_octets(&mut cli, sconn, true, true, "behind first read").await;
  let mut two = [0u8; 2];
  let read = ex.request_mut().body_mut().read(&mut two).await;
  assert_eq!(read.unwrap(), 2);
  assert_eq!(&two, b"he");

  ex.set_max_body(Some(4));
  let met = read_body_error(ex.request_mut().body_mut()).await;
  assert_eq!(met, Some(ErrorKind::Refused(Limit::Body)));
  drop(ex);

  let mut got_status = None;
  for _ in 0..80 {
    for ev in cli.step() {
      if let Event::Head(k) = ev
        && k == key
        && let Some(r) = cli.engine.take_response(k)
      {
        got_status = Some(r.head().status());
      }
    }
    if got_status.is_some() {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  assert_eq!(got_status, Some(StatusCode::CONTENT_TOO_LARGE));
  cli.engine.release(LazyTimer::<TokioRuntime>::now(), key);

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn body_writer_enforces_exact_body_length_and_resets_with_internal_error() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_113, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let (abc_tx, abc_rx) = ::tokio::sync::oneshot::channel::<()>();
  let abc_rx = Arc::new(::tokio::sync::Mutex::new(Some(abc_rx)));

  let srv_task = ::tokio::spawn({
    let abc_rx = Arc::clone(&abc_rx);
    async move {
      let mut handlers = Vec::new();
      while let Ok(Some(ex)) = sconn.next_request().await {
        let path = ex.request().head().path().to_owned();
        let abc_rx = Arc::clone(&abc_rx);
        handlers.push(::tokio::spawn(async move {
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
              w.send(Bytes::copy_from_slice(b"abc")).await.unwrap();
              // Wait until the peer observes the valid first chunk before sending the overrun.
              if let Some(rx) = abc_rx.lock().await.take() {
                let _ = rx.await;
              }
              let err = w
                .send(Bytes::copy_from_slice(b"def"))
                .await
                .expect_err("writing 6 bytes into Exact(5) must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
              assert_eq!(
                w.send(Bytes::new()).await.unwrap_err().kind(),
                ErrorKind::Closed
              );
              assert_eq!(
                w.send(Bytes::copy_from_slice(b"a"))
                  .await
                  .unwrap_err()
                  .kind(),
                ErrorKind::Closed
              );
              assert_eq!(w.finish(None).await.unwrap_err().kind(), ErrorKind::Closed);
            }
            "/underrun" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::copy_from_slice(b"ab")).await.unwrap();
              let err = w
                .finish(None)
                .await
                .expect_err("finishing 2 bytes for Exact(5) must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
            }
            "/exact-0-overrun" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(0),
                )
                .await
                .unwrap();
              let err = w
                .send(Bytes::copy_from_slice(b"x"))
                .await
                .expect_err("writing 1 byte into Exact(0) must fail");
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
              w.send(Bytes::copy_from_slice(b"ab")).await.unwrap();
              w.send(Bytes::copy_from_slice(b"cde")).await.unwrap();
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
              w.send(Bytes::copy_from_slice(b"abcdef")).await.unwrap();
              w.finish(None).await.unwrap();
            }
            "/204-omitted" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::NO_CONTENT).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::copy_from_slice(b"abcdef")).await.unwrap();
              w.finish(None).await.unwrap();
            }
            "/304-omitted" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::NOT_MODIFIED).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::copy_from_slice(b"abcdef")).await.unwrap();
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
              w.send(Bytes::copy_from_slice(b"hello")).await.unwrap();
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

  // 1. Overrun: peer sees valid "abc", then Reset(INTERNAL_ERROR), never "def".
  {
    let resp = bounded(cli.send_request(Request::get("https://localhost/overrun").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    let mut abc_tx = Some(abc_tx);
    let mut end_err = None;
    while let Some(item) = bounded(body.data()).await {
      match item {
        Ok(chunk) => {
          got.extend_from_slice(&chunk);
          if got == b"abc"
            && let Some(tx) = abc_tx.take()
          {
            let _ = tx.send(());
          }
        }
        Err(err) => {
          end_err = Some(err);
          break;
        }
      }
    }
    assert_eq!(got, b"abc");
    let err = end_err.expect("overrun response must end with reset");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
  }

  // 2. Underrun and Exact(0) overrun: peer must see Reset(INTERNAL_ERROR), never clean EOF.
  for path in ["/underrun", "/exact-0-overrun"] {
    let uri = format!("https://localhost{path}");
    match bounded(cli.send_request(Request::get(&uri).unwrap())).await {
      Ok(resp) => {
        let err = bounded(resp.into_body().collect(64))
          .await
          .expect_err("length-violating response must reset");
        assert_eq!(err.kind(), ErrorKind::Reset, "{path}: {err:?}");
        assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()), "{path}");
      }
      Err(se) => {
        assert_eq!(se.error().kind(), ErrorKind::Reset, "{path}: {se:?}");
        assert_eq!(
          se.error().code(),
          Some(Code::INTERNAL_ERROR.get()),
          "{path}"
        );
      }
    }
  }

  // 3. Exact match.
  {
    let resp = bounded(cli.send_request(Request::get("https://localhost/exact-ok").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      bounded(resp.into_body().collect(64)).await.unwrap(),
      b"abcde"
    );
  }

  // 4. Bodyless responses (HEAD, 204, 304) ignore Exact(5) counting and discard chunks cleanly.
  for (method, path, want) in [
    (Method::HEAD, "/head-omitted", StatusCode::OK),
    (Method::GET, "/204-omitted", StatusCode::NO_CONTENT),
    (Method::GET, "/304-omitted", StatusCode::NOT_MODIFIED),
  ] {
    let req = Request::new(method, &format!("https://localhost{path}")).unwrap();
    let resp = bounded(cli.send_request(req)).await.unwrap();
    assert_eq!(resp.status(), want, "{path}");
    assert!(
      bounded(resp.into_body().collect(64))
        .await
        .unwrap()
        .is_empty(),
      "{path}"
    );
  }

  // 5. Unknown length sends normally.
  {
    let resp = bounded(cli.send_request(Request::get("https://localhost/unknown-ok").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      bounded(resp.into_body().collect(64)).await.unwrap(),
      b"hello"
    );
  }

  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// An empty send puts nothing on the wire, but it reports whether the stream is still alive.
#[::tokio::test(start_paused = true)]
async fn an_empty_send_fails_behind_a_reset() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_114, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let c_addr = env.next_client_addr();
  let mut cli = ManualClient::connect(env.world.clone(), c_addr, env.server_addr, c_cfg).await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let now = LazyTimer::<TokioRuntime>::now();
  let head = Request::get("https://localhost/empty-reset")
    .unwrap()
    .into_parts()
    .0;
  let key = cli
    .engine
    .request(
      now,
      cli.conn,
      head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();

  let (started_tx, started_rx) = ::tokio::sync::oneshot::channel::<()>();
  let srv = ::tokio::spawn(async move {
    let ex = sconn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(3),
      )
      .await
      .unwrap();
    let _ = started_tx.send(());
    w.closed().await;
    let err = w
      .send(Bytes::new())
      .await
      .expect_err("empty send after peer reset must fail");
    assert_eq!(err.kind(), ErrorKind::Closed);
    sconn
  });

  let mut reset_sent = false;
  let mut started_rx = Some(started_rx);
  for _ in 0..100 {
    cli.step();
    if !reset_sent
      && let Some(rx) = started_rx.as_mut()
      && rx.try_recv().is_ok()
    {
      started_rx = None;
      cli.engine.reset(
        LazyTimer::<TokioRuntime>::now(),
        key,
        Code::REQUEST_CANCELLED,
      );
      cli.step();
      reset_sent = true;
    }
    if srv.is_finished() {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  assert!(reset_sent, "server never started writer");
  let sconn = bounded(srv).await.unwrap();
  cli.engine.release(LazyTimer::<TokioRuntime>::now(), key);

  drop(sconn);
  let _ = bounded(handle.shutdown(Some(Duration::from_millis(50)))).await;
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// Saturating past `u64::MAX` in `BodyWriter::send` counts as an exact-length overrun and resets
/// the stream with `Code::INTERNAL_ERROR`.
#[::tokio::test(start_paused = true)]
async fn body_writer_checked_add_overflow_counts_as_overrun() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_115, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let srv_task = ::tokio::spawn(async move {
    let ex = sconn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(u64::MAX),
      )
      .await
      .unwrap();
    w.set_sent_for_test(u64::MAX - 2);
    let err = w
      .send(Bytes::copy_from_slice(b"abc"))
      .await
      .expect_err("checked_add overflow must be treated as overrun");
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(
      w.send(Bytes::new()).await.unwrap_err().kind(),
      ErrorKind::Closed
    );
    assert_eq!(w.finish(None).await.unwrap_err().kind(), ErrorKind::Closed);
    sconn
  });

  match bounded(cli.send_request(Request::get("https://localhost/overflow").unwrap())).await {
    Ok(resp) => {
      let mut body = resp.into_body();
      let mut got = Vec::new();
      let mut end_err = None;
      while let Some(item) = bounded(body.data()).await {
        match item {
          Ok(chunk) => got.extend_from_slice(&chunk),
          Err(err) => {
            end_err = Some(err);
            break;
          }
        }
      }
      assert!(got.is_empty(), "overrun must not send data");
      let err = end_err.expect("overflow response must reset");
      assert_eq!(err.kind(), ErrorKind::Reset);
      assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
    }
    Err(se) => {
      assert_eq!(se.error().kind(), ErrorKind::Reset);
      assert_eq!(se.error().code(), Some(Code::INTERNAL_ERROR.get()));
    }
  }

  let sconn = bounded(srv_task).await.unwrap();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  drop(sconn);
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// Dropping a `BodyWriter` or `RespondFuture` before its end resets the stream immediately on
/// `WriterReleased(Cut)` without feeding un-flushed chunks into the engine, while omitted answers
/// (`HEAD`) stay clean.
#[::tokio::test(start_paused = true)]
async fn early_ended_body_writer_resets_before_flushing_queued_chunk() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_116, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let (head_seen_tx, head_seen_rx) = ::tokio::sync::oneshot::channel::<()>();
  let head_seen_rx = Arc::new(::tokio::sync::Mutex::new(Some(head_seen_rx)));
  let (ab_seen_tx, ab_seen_rx) = ::tokio::sync::oneshot::channel::<()>();
  let ab_seen_rx = Arc::new(::tokio::sync::Mutex::new(Some(ab_seen_rx)));
  let src_abandoned = Arc::new(AtomicBool::new(false));

  let srv_task = ::tokio::spawn({
    let head_seen_rx = Arc::clone(&head_seen_rx);
    let ab_seen_rx = Arc::clone(&ab_seen_rx);
    let src_abandoned = Arc::clone(&src_abandoned);
    async move {
      let mut handlers = Vec::new();
      while let Ok(Some(ex)) = sconn.next_request().await {
        let path = ex.request().head().path().to_owned();
        let head_seen_rx = Arc::clone(&head_seen_rx);
        let ab_seen_rx = Arc::clone(&ab_seen_rx);
        let src_abandoned = Arc::clone(&src_abandoned);
        handlers.push(::tokio::spawn(async move {
          let (_req, resp) = ex.into_parts();
          match path.as_str() {
            "/cut-queued" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Unknown,
                )
                .await
                .unwrap();
              if let Some(rx) = head_seen_rx.lock().await.take() {
                let _ = rx.await;
              }
              {
                let mut noop = Context::from_waker(Waker::noop());
                let mut send_fut =
                  std::pin::pin!(w.send(Bytes::copy_from_slice(b"never-flush-me")));
                assert!(matches!(
                  send_fut.as_mut().poll(&mut noop),
                  Poll::Ready(Ok(()))
                ));
              }
              drop(w);
            }
            "/cut-exact-partial" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::copy_from_slice(b"ab")).await.unwrap();
              if let Some(rx) = ab_seen_rx.lock().await.take() {
                let _ = rx.await;
              }
              {
                let mut noop = Context::from_waker(Waker::noop());
                let mut send_fut = std::pin::pin!(w.send(Bytes::copy_from_slice(b"cd")));
                assert!(matches!(
                  send_fut.as_mut().poll(&mut noop),
                  Poll::Ready(Ok(()))
                ));
              }
              drop(w);
            }
            "/cut-respond-source" => {
              let src = PendingSource {
                first: Some(Bytes::copy_from_slice(b"pending")),
                abandoned: src_abandoned,
              };
              let mut fut = std::pin::pin!(resp.respond(
                Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src)))
              ));
              let mut noop = Context::from_waker(Waker::noop());
              assert!(fut.as_mut().poll(&mut noop).is_pending());
            }
            "/cut-head-omitted" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(5),
                )
                .await
                .unwrap();
              w.send(Bytes::copy_from_slice(b"01234")).await.unwrap();
              drop(w);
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

  // 1. Cut queued chunk without flushing: 0 body_out octets and Reset(INTERNAL_ERROR).
  {
    let resp = bounded(cli.send_request(Request::get("https://localhost/cut-queued").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = head_seen_tx.send(());
    let mut body = resp.into_body();
    let mut got = Vec::new();
    let mut end_err = None;
    while let Some(item) = bounded(body.data()).await {
      match item {
        Ok(chunk) => got.extend_from_slice(&chunk),
        Err(err) => {
          end_err = Some(err);
          break;
        }
      }
    }
    assert!(got.is_empty(), "cut chunk must not reach peer");
    let err = end_err.expect("cut writer must reset stream");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
    assert_eq!(
      handle.stats().body_out(),
      0,
      "cut writer must drop receiver before feeding queued chunk into engine"
    );
  }

  // 2. Cut Exact(5) writer after 2 delivered octets and 2 queued octets: body_out stays 2.
  {
    let resp =
      bounded(cli.send_request(Request::get("https://localhost/cut-exact-partial").unwrap()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    let mut ab_seen_tx = Some(ab_seen_tx);
    let mut end_err = None;
    while let Some(item) = bounded(body.data()).await {
      match item {
        Ok(chunk) => {
          got.extend_from_slice(&chunk);
          if got == b"ab"
            && let Some(tx) = ab_seen_tx.take()
          {
            let _ = tx.send(());
          }
        }
        Err(err) => {
          end_err = Some(err);
          break;
        }
      }
    }
    assert_eq!(got, b"ab");
    let err = end_err.expect("cut exact-length writer must reset stream");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
    assert_eq!(
      handle.stats().body_out(),
      2,
      "queued chunk behind cut must not be fed into engine"
    );
  }

  // 3. Dropped RespondFuture while pumping PendingSource -> Reset(INTERNAL_ERROR) + abandoned.
  {
    match bounded(cli.send_request(Request::get("https://localhost/cut-respond-source").unwrap()))
      .await
    {
      Ok(resp) => {
        let err = bounded(resp.into_body().collect(64))
          .await
          .expect_err("dropped RespondFuture must reset");
        assert_eq!(err.kind(), ErrorKind::Reset);
        assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
      }
      Err(se) => {
        assert_eq!(se.error().kind(), ErrorKind::Reset);
        assert_eq!(se.error().code(), Some(Code::INTERNAL_ERROR.get()));
      }
    }
    assert!(src_abandoned.load(Ordering::Acquire));
  }

  // 4. Dropped BodyWriter on HEAD (omitted) -> clean 200 with empty body, no reset.
  {
    let req = Request::new(Method::HEAD, "https://localhost/cut-head-omitted").unwrap();
    let resp = bounded(cli.send_request(req)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
      bounded(resp.into_body().collect(64))
        .await
        .unwrap()
        .is_empty()
    );
  }

  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// A `BodyWriter` that can never send again (exact-length overrun or lost channel receiver)
/// releases its stream immediately while still held in scope so the reset goes out, the stream
/// slot returns under a single-stream limit, and `closed()` completes promptly even after the
/// stream entry is gone.
#[::tokio::test(start_paused = true)]
async fn body_writer_releases_stream_immediately_on_overrun_and_lost_channel() {
  let (mut env, mut ep, drv) = SimServerHarness::start(9_117, |c| {
    ServerOptions::new(c.server.clone()).with_limits(Limits::server().with_max_request_streams(1))
  });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let (lost_head_tx, lost_head_rx) = ::tokio::sync::oneshot::channel::<()>();

  let srv_task = ::tokio::spawn(async move {
    // 1. Overrun while holding `w1` across `next_request()` under a 1-stream limit.
    let ex1 = sconn.next_request().await.unwrap().unwrap();
    assert_eq!(ex1.request().head().path(), "/overrun");
    let (_req1, resp1) = ex1.into_parts();
    let mut w1 = resp1
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(1),
      )
      .await
      .unwrap();
    let err = w1
      .send(Bytes::copy_from_slice(b"ab"))
      .await
      .expect_err("overrun must fail with InvalidMessage");
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);

    // Keep `w1` alive in scope: the reset must go out and stream credit must return so the
    // second request arrives before `w1` is dropped.
    let ex2 = sconn.next_request().await.unwrap().unwrap();
    assert_eq!(ex2.request().head().path(), "/after-overrun");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body(Body::from("ok1")))
      .await
      .unwrap();

    // Stream 1's entry is already gone; `closed()` on the retained writer must still return.
    w1.closed().await;
    assert_eq!(
      w1.send(Bytes::new()).await.unwrap_err().kind(),
      ErrorKind::Closed
    );
    drop(w1);

    // 2. `closed()` immediately after an overrun must also end promptly.
    let ex3 = sconn.next_request().await.unwrap().unwrap();
    assert_eq!(ex3.request().head().path(), "/overrun-closed");
    let (_req3, resp3) = ex3.into_parts();
    let mut w3 = resp3
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(1),
      )
      .await
      .unwrap();
    assert_eq!(
      w3.send(Bytes::copy_from_slice(b"xy"))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidMessage
    );
    w3.closed().await;
    drop(w3);

    // 3. `send` hitting a closed channel (peer cancelled) must also release the writer while
    // held so the next request arrives under the 1-stream limit.
    let ex4 = sconn.next_request().await.unwrap().unwrap();
    assert_eq!(ex4.request().head().path(), "/lost-channel");
    let (_req4, resp4) = ex4.into_parts();
    let mut w4 = resp4
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    let _ = lost_head_rx.await;
    let chunk = Bytes::from(vec![b'z'; 4_096]);
    loop {
      match w4.send(chunk.clone()).await {
        Ok(()) => ::tokio::task::yield_now().await,
        Err(err) => {
          assert_eq!(err.kind(), ErrorKind::Closed);
          break;
        }
      }
    }

    // Keep `w4` alive in scope across the next request.
    let ex5 = sconn.next_request().await.unwrap().unwrap();
    assert_eq!(ex5.request().head().path(), "/after-lost-channel");
    let (_req5, resp5) = ex5.into_parts();
    resp5
      .respond(Response::new(StatusCode::OK).with_body(Body::from("ok2")))
      .await
      .unwrap();
    w4.closed().await;
    drop(w4);
    sconn
  });

  // 1. Peer sees Reset(INTERNAL_ERROR) on `/overrun` while server holds `w1`.
  match bounded(cli.send_request(Request::get("https://localhost/overrun").unwrap())).await {
    Ok(resp) => {
      let err = bounded(resp.into_body().collect(64))
        .await
        .expect_err("overrun must reset stream");
      assert_eq!(err.kind(), ErrorKind::Reset);
      assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
    }
    Err(se) => {
      assert_eq!(se.error().kind(), ErrorKind::Reset);
      assert_eq!(se.error().code(), Some(Code::INTERNAL_ERROR.get()));
    }
  }

  // Next request succeeds under 1-stream limit while `w1` is still in scope.
  let resp2 = bounded(cli.send_request(Request::get("https://localhost/after-overrun").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp2.status(), StatusCode::OK);
  assert_eq!(
    bounded(resp2.into_body().collect(64)).await.unwrap(),
    Bytes::copy_from_slice(b"ok1")
  );

  // 2. Peer sees Reset(INTERNAL_ERROR) on `/overrun-closed`.
  match bounded(cli.send_request(Request::get("https://localhost/overrun-closed").unwrap())).await {
    Ok(resp) => {
      let err = bounded(resp.into_body().collect(64))
        .await
        .expect_err("overrun must reset stream");
      assert_eq!(err.kind(), ErrorKind::Reset);
      assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));
    }
    Err(se) => {
      assert_eq!(se.error().kind(), ErrorKind::Reset);
      assert_eq!(se.error().code(), Some(Code::INTERNAL_ERROR.get()));
    }
  }

  // 3. Client cancels `/lost-channel` behind head, then immediately sends `/after-lost-channel`.
  {
    let resp4 = bounded(cli.send_request(Request::get("https://localhost/lost-channel").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp4.status(), StatusCode::OK);
    drop(resp4);
    let _ = lost_head_tx.send(());
  }
  let resp5 =
    bounded(cli.send_request(Request::get("https://localhost/after-lost-channel").unwrap()))
      .await
      .unwrap();
  assert_eq!(resp5.status(), StatusCode::OK);
  assert_eq!(
    bounded(resp5.into_body().collect(64)).await.unwrap(),
    Bytes::copy_from_slice(b"ok2")
  );

  let sconn = bounded(srv_task).await.unwrap();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  drop(sconn);
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}

/// A `Body::from_source` response with `BodyLength::Exact(n)` counts emitted octets in its pump:
/// an overrun or underrun abandons the source, returns `InvalidMessage` from `respond`, and resets
/// the peer stream with `Code::INTERNAL_ERROR`, while exact matches (1 or 2 pieces) and `Unknown`
/// sources succeed cleanly.
#[::tokio::test(start_paused = true)]
async fn source_backed_response_counts_announced_exact_length() {
  let (mut env, mut ep, drv) =
    SimServerHarness::start(9_118, |c| ServerOptions::new(c.server.clone()));
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut sconn = bounded(ep.accept()).await.unwrap();

  let srv_task = ::tokio::spawn(async move {
    while let Ok(Some(ex)) = sconn.next_request().await {
      let path = ex.request().head().path().to_owned();
      let (_req, resp) = ex.into_parts();
      match path.as_str() {
        "/overrun-one" => {
          let mut src = VecSource::new(vec![Bytes::copy_from_slice(b"abc")], None, false);
          src.length = BodyLength::Exact(2);
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          let err = resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .expect_err("source yielding 3 for Exact(2) must fail respond");
          assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          assert!(abandoned.load(Ordering::Acquire));
          assert!(!completed.load(Ordering::Acquire));
        }
        "/overrun-two" => {
          let mut src = VecSource::new(
            vec![Bytes::copy_from_slice(b"a"), Bytes::copy_from_slice(b"bc")],
            None,
            false,
          );
          src.length = BodyLength::Exact(2);
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          let err = resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .expect_err("source yielding 1+2 for Exact(2) must fail respond");
          assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          assert!(abandoned.load(Ordering::Acquire));
          assert!(!completed.load(Ordering::Acquire));
        }
        "/underrun" => {
          let mut src = VecSource::new(vec![Bytes::copy_from_slice(b"a")], None, false);
          src.length = BodyLength::Exact(2);
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          let err = resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .expect_err("source yielding 1 for Exact(2) must fail respond");
          assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          assert!(abandoned.load(Ordering::Acquire));
          assert!(!completed.load(Ordering::Acquire));
        }
        "/exact-one" => {
          let src = VecSource::new(vec![Bytes::copy_from_slice(b"ab")], None, true);
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .unwrap();
          assert!(completed.load(Ordering::Acquire));
          assert!(!abandoned.load(Ordering::Acquire));
        }
        "/exact-two" => {
          let src = VecSource::new(
            vec![Bytes::copy_from_slice(b"a"), Bytes::copy_from_slice(b"b")],
            None,
            true,
          );
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .unwrap();
          assert!(completed.load(Ordering::Acquire));
          assert!(!abandoned.load(Ordering::Acquire));
        }
        "/unknown" => {
          let src = VecSource::new(
            vec![Bytes::copy_from_slice(b"a"), Bytes::copy_from_slice(b"bc")],
            None,
            false,
          );
          let abandoned = Arc::clone(&src.abandoned);
          let completed = Arc::clone(&src.completed);
          resp
            .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            .await
            .unwrap();
          assert!(completed.load(Ordering::Acquire));
          assert!(!abandoned.load(Ordering::Acquire));
        }
        other => panic!("unexpected path {other}"),
      }
    }
    sconn
  });

  for path in ["/overrun-one", "/overrun-two", "/underrun"] {
    let uri = format!("https://localhost{path}");
    match bounded(cli.send_request(Request::get(&uri).unwrap())).await {
      Ok(resp) => {
        let err = bounded(resp.into_body().collect(64))
          .await
          .expect_err("source length mismatch must reset stream");
        assert_eq!(err.kind(), ErrorKind::Reset, "{path}");
        assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()), "{path}");
      }
      Err(se) => {
        assert_eq!(se.error().kind(), ErrorKind::Reset, "{path}");
        assert_eq!(
          se.error().code(),
          Some(Code::INTERNAL_ERROR.get()),
          "{path}"
        );
      }
    }
  }

  for (path, expected) in [
    ("/exact-one", &b"ab"[..]),
    ("/exact-two", &b"ab"[..]),
    ("/unknown", &b"abc"[..]),
  ] {
    let uri = format!("https://localhost{path}");
    let resp = bounded(cli.send_request(Request::get(&uri).unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{path}");
    assert_eq!(
      bounded(resp.into_body().collect(64)).await.unwrap(),
      Bytes::copy_from_slice(expected),
      "{path}"
    );
  }

  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  let sconn = bounded(srv_task).await.unwrap();
  drop(sconn);
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(drv_task).await.unwrap();
  drop(ep);
  env.stop_pump();
}
