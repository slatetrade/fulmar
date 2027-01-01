//! Client request-sending, streamed body, cancellation, backpressure, and shutdown tests for H4b.

use super::{
  SERVER_NAME, ServerTask, make_certs, make_client_config, make_server_config,
  sim::{SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  ClientConnection, ClientDriver, ClientOptions, Connecting, Limits,
  driver::{
    body::Received,
    client::Handle,
    owner::{Command, Owner, OwnerDone, PollMode},
    udp::{TokioUdp, sealed::UdpIo},
  },
  engine::{BodyRead, Client, ClientConfig, Code, Engine, Event, Server, ShardId, StreamKey},
};
use core::{
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodySource, Bytes, Error, ErrorKind, Fields, Limit, Method, Phase,
  Request, ResponseHead, RetryClass, StatusCode, Timeouts, Version, Wait,
  mux::{Flag, Lock, Sharing, Threads},
  pool::Lane,
};
use http_semantics::priority::Priority;
use std::{
  collections::{BTreeMap, VecDeque},
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::Wake,
  time::Instant,
};

const PAUSED_LIMIT: Duration = Duration::from_secs(3600);
const WALL_LIMIT: Duration = Duration::from_secs(10);

fn sim_addr(last: u8, port: u16) -> SocketAddr {
  SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
}

async fn bounded<F: Future>(fut: F) -> F::Output {
  ::tokio::time::timeout(PAUSED_LIMIT, fut)
    .await
    .expect("test future hung past 1-hour paused timeout")
}

type ReceivedMap = Arc<Mutex<BTreeMap<String, (Vec<u8>, Option<Fields>, bool)>>>;
type RequestFn =
  Box<dyn FnMut(&mut Engine<Server>, StreamKey, Request, Instant) -> ServerAction + Send + 'static>;

/// Configurable server handler over `Engine<Server>` for H4b simulation tests.
struct ScriptedServer {
  streams: BTreeMap<StreamKey, ServerStream>,
  on_request: RequestFn,
  active_streams: Arc<AtomicUsize>,
  received_bodies: ReceivedMap,
}

struct ServerStream {
  path: String,
  rx_buf: Vec<u8>,
  rx_trailers: Option<Fields>,
  rx_done: bool,
  rx_clean: bool,
  tx_chunks: VecDeque<Bytes>,
  tx_trailers: Option<Fields>,
  tx_end: bool,
  tx_done: bool,
  tx_writable: bool,
  tx_hold: bool,
  echo_body: bool,
  hold_head: bool,
  close_conn_after_tx: Option<Code>,
  read_request_body: bool,
}

enum ServerAction {
  /// Respond immediately with status, optional explicit content-length, body chunks, optional trailers.
  Respond {
    status: StatusCode,
    content_length: BodyLength,
    chunks: Vec<Bytes>,
    trailers: Option<Fields>,
    stop_reading: bool,
    close_conn_after: Option<Code>,
  },
  /// Echo the full request body (and trailers) back once request ends.
  EchoAfterBody {
    with_content_length: bool,
    extra_trailers: Option<Fields>,
  },
  /// Respond immediately with 200 OK + body while continuing to read (or stopping) the request body.
  AnswerEarly {
    body: Bytes,
    stop_reading: bool,
    read_body: bool,
  },
  /// Hold the stream open without answering yet (for drop / shutdown / failure tests).
  Hold { read_body: bool },
  /// Reset the stream immediately with `code`.
  Reset(Code),
  /// Send GOAWAY and reset the stream with `code` (or hold).
  GoAwayAndReset(Code),
  /// Respond with head + initial body, then hold further response bytes (for slow-body / BodyLate).
  HeadThenHold {
    head: ResponseHead,
    length: BodyLength,
    initial: Vec<Bytes>,
    read_body: bool,
  },
}

impl ScriptedServer {
  fn new(
    on_request: impl FnMut(&mut Engine<Server>, StreamKey, Request, Instant) -> ServerAction
    + Send
    + 'static,
  ) -> (Self, Arc<AtomicUsize>, ReceivedMap) {
    let active_streams = Arc::new(AtomicUsize::new(0));
    let received_bodies = Arc::new(Mutex::new(BTreeMap::new()));
    (
      Self {
        streams: BTreeMap::new(),
        on_request: Box::new(on_request),
        active_streams: active_streams.clone(),
        received_bodies: received_bodies.clone(),
      },
      active_streams,
      received_bodies,
    )
  }

  fn record_stream(received_bodies: &ReceivedMap, st: &ServerStream) {
    received_bodies.lock().unwrap().insert(
      st.path.clone(),
      (st.rx_buf.clone(), st.rx_trailers.clone(), st.rx_clean),
    );
  }

  fn finish_stream_record(&self, st: &ServerStream) {
    Self::record_stream(&self.received_bodies, st);
  }

  fn pump_tx(&mut self, engine: &mut Engine<Server>, key: StreamKey, now: Instant) {
    let Some(st) = self.streams.get_mut(&key) else {
      return;
    };
    if st.tx_hold || st.tx_done {
      return;
    }
    while st.tx_writable {
      let Some(chunk) = st.tx_chunks.pop_front() else {
        break;
      };
      match engine.send(now, key, chunk) {
        Ok(more) => st.tx_writable = more,
        Err(_) => {
          st.tx_done = true;
          break;
        }
      }
    }
    if st.tx_chunks.is_empty() && st.tx_end && !st.tx_done {
      let trailers = st.tx_trailers.take();
      let _ = engine.finish(now, key, trailers);
      st.tx_done = true;
      if let Some(code) = st.close_conn_after_tx.take() {
        engine.abort(now, key.conn(), code);
      }
    }
  }

  fn pump_rx(&mut self, engine: &mut Engine<Server>, key: StreamKey, now: Instant) {
    let Some(st) = self.streams.get_mut(&key) else {
      return;
    };
    if st.rx_done || !st.read_request_body {
      return;
    }
    loop {
      let mut chunks = VecDeque::new();
      match engine.read_body(now, key, 64 * 1024, &mut chunks) {
        Ok(read) => {
          for c in chunks {
            st.rx_buf.extend_from_slice(&c);
          }
          match read {
            BodyRead::Wait => break,
            BodyRead::More => {}
            BodyRead::End => {
              st.rx_trailers = engine.take_trailers(key);
              st.rx_done = true;
              st.rx_clean = true;
              Self::record_stream(&self.received_bodies, st);
              if st.echo_body {
                let len = st.rx_buf.len();
                let head = ResponseHead::new(StatusCode::OK);
                let bl = if st.hold_head {
                  BodyLength::Exact(len as u64)
                } else {
                  BodyLength::Unknown
                };
                let is_empty = len == 0 && st.tx_trailers.is_none();
                let _ = engine.respond(now, key, &head, bl, is_empty);
                if !is_empty {
                  for piece in st.rx_buf.chunks(32 * 1024) {
                    st.tx_chunks.push_back(Bytes::copy_from_slice(piece));
                  }
                  st.tx_end = true;
                  st.tx_hold = false;
                } else {
                  st.tx_done = true;
                }
              }
              break;
            }
          }
        }
        Err(_) => {
          st.rx_done = true;
          st.rx_clean = false;
          Self::record_stream(&self.received_bodies, st);
          break;
        }
      }
    }
  }

  fn maybe_release(&mut self, engine: &mut Engine<Server>, key: StreamKey, now: Instant) {
    let done = self
      .streams
      .get(&key)
      .is_some_and(|st| st.rx_done && st.tx_done);
    if done {
      if let Some(st) = self.streams.remove(&key) {
        self.finish_stream_record(&st);
      }
      engine.release(now, key);
      self.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
  }

  fn on_event(&mut self, engine: &mut Engine<Server>, event: &Event, now: Instant) {
    match event {
      Event::Head(key) => {
        let Some(inbound) = engine.take_request(*key) else {
          return;
        };
        let is_end = inbound.is_end();
        let req_head = inbound.into_head();
        let path = req_head.path_and_query().to_owned();
        let req = Request::from_parts(req_head, Body::empty(), Default::default());
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        let action = (self.on_request)(engine, *key, req, now);
        match action {
          ServerAction::Respond {
            status,
            content_length,
            chunks,
            trailers,
            stop_reading,
            close_conn_after,
          } => {
            let head = ResponseHead::new(status);
            let immediate_end = chunks.is_empty() && trailers.is_none();
            let _ = engine.respond(now, *key, &head, content_length, immediate_end);
            if stop_reading && !is_end {
              engine.stop_reading(now, *key);
            }
            let st = ServerStream {
              path,
              rx_buf: Vec::new(),
              rx_trailers: None,
              rx_done: is_end || stop_reading,
              rx_clean: is_end,
              tx_chunks: chunks.into_iter().collect(),
              tx_trailers: trailers,
              tx_end: true,
              tx_done: immediate_end,
              tx_writable: true,
              tx_hold: false,
              echo_body: false,
              hold_head: false,
              close_conn_after_tx: close_conn_after,
              read_request_body: !stop_reading,
            };
            if immediate_end && let Some(code) = close_conn_after {
              engine.abort(now, key.conn(), code);
            }
            self.streams.insert(*key, st);
            self.pump_rx(engine, *key, now);
            self.pump_tx(engine, *key, now);
            self.maybe_release(engine, *key, now);
          }
          ServerAction::EchoAfterBody {
            with_content_length,
            extra_trailers,
          } => {
            let st = ServerStream {
              path,
              rx_buf: Vec::new(),
              rx_trailers: None,
              rx_done: false,
              rx_clean: false,
              tx_chunks: VecDeque::new(),
              tx_trailers: extra_trailers,
              tx_end: false,
              tx_done: false,
              tx_writable: true,
              tx_hold: true,
              echo_body: true,
              hold_head: with_content_length,
              close_conn_after_tx: None,
              read_request_body: true,
            };
            self.streams.insert(*key, st);
            self.pump_rx(engine, *key, now);
            self.pump_tx(engine, *key, now);
            self.maybe_release(engine, *key, now);
          }
          ServerAction::AnswerEarly {
            body,
            stop_reading,
            read_body,
          } => {
            let head = ResponseHead::new(StatusCode::OK);
            let immediate_end = body.is_empty();
            let _ = engine.respond(
              now,
              *key,
              &head,
              BodyLength::Exact(body.len() as u64),
              immediate_end,
            );
            if stop_reading && !is_end {
              engine.stop_reading(now, *key);
            }
            let mut chunks = VecDeque::new();
            if !body.is_empty() {
              chunks.push_back(body);
            }
            let st = ServerStream {
              path,
              rx_buf: Vec::new(),
              rx_trailers: None,
              rx_done: is_end || stop_reading,
              rx_clean: is_end,
              tx_chunks: chunks,
              tx_trailers: None,
              tx_end: true,
              tx_done: immediate_end,
              tx_writable: true,
              tx_hold: false,
              echo_body: false,
              hold_head: false,
              close_conn_after_tx: None,
              read_request_body: read_body && !stop_reading,
            };
            self.streams.insert(*key, st);
            self.pump_tx(engine, *key, now);
            self.pump_rx(engine, *key, now);
            self.maybe_release(engine, *key, now);
          }
          ServerAction::Hold { read_body } => {
            let st = ServerStream {
              path,
              rx_buf: Vec::new(),
              rx_trailers: None,
              rx_done: is_end,
              rx_clean: is_end,
              tx_chunks: VecDeque::new(),
              tx_trailers: None,
              tx_end: false,
              tx_done: false,
              tx_writable: true,
              tx_hold: true,
              echo_body: false,
              hold_head: false,
              close_conn_after_tx: None,
              read_request_body: read_body,
            };
            self.streams.insert(*key, st);
            self.pump_rx(engine, *key, now);
          }
          ServerAction::Reset(code) => {
            engine.reset(now, *key, code);
            engine.release(now, *key);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
          }
          ServerAction::GoAwayAndReset(code) => {
            engine.shutdown(now, key.conn());
            engine.reset(now, *key, code);
            engine.release(now, *key);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
          }
          ServerAction::HeadThenHold {
            head,
            length,
            initial,
            read_body,
          } => {
            let _ = engine.respond(now, *key, &head, length, false);
            let st = ServerStream {
              path,
              rx_buf: Vec::new(),
              rx_trailers: None,
              rx_done: is_end,
              rx_clean: is_end,
              tx_chunks: initial.into_iter().collect(),
              tx_trailers: None,
              tx_end: false,
              tx_done: false,
              tx_writable: true,
              tx_hold: false,
              echo_body: false,
              hold_head: false,
              close_conn_after_tx: None,
              read_request_body: read_body,
            };
            self.streams.insert(*key, st);
            self.pump_tx(engine, *key, now);
            self.pump_rx(engine, *key, now);
          }
        }
      }
      Event::Readable(key) => {
        self.pump_rx(engine, *key, now);
        self.pump_tx(engine, *key, now);
        self.maybe_release(engine, *key, now);
      }
      Event::Writable(key) => {
        if let Some(st) = self.streams.get_mut(key) {
          st.tx_writable = true;
        }
        self.pump_tx(engine, *key, now);
        self.maybe_release(engine, *key, now);
      }
      Event::Failed(key) => {
        let _ = engine.failure(*key);
        if let Some(mut st) = self.streams.remove(key) {
          st.rx_done = true;
          st.rx_clean = false;
          self.finish_stream_record(&st);
          self.active_streams.fetch_sub(1, Ordering::AcqRel);
        }
        engine.release(now, *key);
      }
      Event::Stopped(key) => {
        if let Some(st) = self.streams.get_mut(key) {
          st.tx_done = true;
          st.tx_chunks.clear();
        }
        self.maybe_release(engine, *key, now);
      }
      _ => {}
    }
  }
}

struct SimPair {
  conn: ClientConnection,
  driver_task: ::tokio::task::JoinHandle<Result<(), Error>>,
  server_stop: Arc<AtomicBool>,
  server_task: ::tokio::task::JoinHandle<()>,
  pump_stop: Arc<AtomicBool>,
  pump_task: ::tokio::task::JoinHandle<()>,
  active_streams: Arc<AtomicUsize>,
  received_bodies: ReceivedMap,
}

impl SimPair {
  async fn shutdown_all(self) {
    drop(self.conn);
    let _ = bounded(self.driver_task).await;
    self.server_stop.store(true, Ordering::Release);
    self.pump_stop.store(true, Ordering::Release);
    self.server_task.abort();
    self.pump_task.abort();
  }
}

async fn spawn_sim_pair(
  seed: u64,
  c_limits: Limits,
  c_timeouts: Timeouts,
  s_limits: Limits,
  s_timeouts: Timeouts,
  isolate_client_panics: bool,
  on_request: impl FnMut(&mut Engine<Server>, StreamKey, Request, Instant) -> ServerAction
  + Send
  + 'static,
) -> SimPair {
  let certs = make_certs();
  let c_cfg = ClientConfig::new(
    ClientOptions::new(certs.client.clone())
      .with_limits(c_limits)
      .with_timeouts(c_timeouts)
      .with_keep_alive(None)
      .isolate_panics(isolate_client_panics),
  )
  .unwrap();
  let s_cfg = make_server_config(&certs, s_limits, s_timeouts);
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(seed, start);
  let server_addr = sim_addr(1, 443);
  let client_addr = sim_addr(2, 20_000 + (seed as u16 % 10_000));
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), server_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, active_streams, received_bodies) = ScriptedServer::new(on_request);
  let srv_owner =
    Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |eng, ev, now| {
      handler.on_event(eng, ev, now)
    });
  let server_stop = Arc::new(AtomicBool::new(false));
  let server_task = ::tokio::spawn(ServerTask::new(srv_owner, server_stop.clone()));

  let cli_io = SimSocket::bind(world.clone(), client_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    server_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .expect("handshake succeeds");
  let driver_task = ::tokio::spawn(driver);

  SimPair {
    conn,
    driver_task,
    server_stop,
    server_task,
    pump_stop,
    pump_task,
    active_streams,
    received_bodies,
  }
}

/// Simple deterministic `BodySource` emitting `chunks`, optional trailers, or failing on a chunk.
struct VecBodySource {
  chunks: VecDeque<Result<Bytes, Error>>,
  trailers: Option<Fields>,
  length: BodyLength,
  yield_between: bool,
  yielded_last: bool,
}

impl VecBodySource {
  fn from_chunks(chunks: Vec<Bytes>, trailers: Option<Fields>, exact: bool) -> Self {
    let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    Self {
      chunks: chunks.into_iter().map(Ok).collect(),
      trailers,
      length: if exact {
        BodyLength::Exact(total)
      } else {
        BodyLength::Unknown
      },
      yield_between: false,
      yielded_last: false,
    }
  }

  fn with_yield_between(mut self) -> Self {
    self.yield_between = true;
    self
  }
}

impl BodySource for VecBodySource {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if self.yield_between && !self.yielded_last && !self.chunks.is_empty() {
      self.yielded_last = true;
      cx.waker().wake_by_ref();
      return Poll::Pending;
    }
    self.yielded_last = false;
    match self.chunks.pop_front() {
      Some(Ok(chunk)) => {
        if let BodyLength::Exact(rem) = self.length {
          self.length = BodyLength::Exact(rem.saturating_sub(chunk.len() as u64));
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      Some(Err(err)) => {
        self.length = BodyLength::Unknown;
        Poll::Ready(Some(Err(err)))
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
}

/// Counting waker that increments a shared counter whenever woken.
struct CountWake(Arc<AtomicUsize>);

impl Wake for CountWake {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.fetch_add(1, Ordering::AcqRel);
  }
}

fn counting_waker() -> (Waker, Arc<AtomicUsize>) {
  let count = Arc::new(AtomicUsize::new(0));
  (Waker::from(Arc::new(CountWake(count.clone()))), count)
}

// ============================================================================
// 1. exchanges_of_every_shape
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn exchanges_of_every_shape() {
  let pair = spawn_sim_pair(
    101,
    Limits::client(),
    Timeouts::client(),
    Limits::server().with_max_request_streams(100),
    Timeouts::server(),
    false,
    |_eng, _key, req, _now| {
      let path = req.head().path_and_query().to_owned();
      if req.head().method() == &Method::HEAD {
        return ServerAction::Respond {
          status: StatusCode::OK,
          content_length: BodyLength::Exact(12_345),
          chunks: Vec::new(),
          trailers: None,
          stop_reading: false,
          close_conn_after: None,
        };
      }
      if let Some(rest) = path.strip_prefix("/ans/") {
        let mut parts = rest.split('/');
        let size: usize = parts.next().unwrap().parse().unwrap();
        let with_cl = parts.next().unwrap() == "cl";
        let with_tr = parts.next().unwrap() == "tr";
        let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let mut chunks = Vec::new();
        for piece in payload.chunks(32 * 1024) {
          chunks.push(Bytes::copy_from_slice(piece));
        }
        let trailers = if with_tr {
          let mut f = Fields::new();
          f.append("x-digest", format!("len-{size}")).unwrap();
          Some(f)
        } else {
          None
        };
        return ServerAction::Respond {
          status: StatusCode::OK,
          content_length: if with_cl {
            BodyLength::Exact(size as u64)
          } else {
            BodyLength::Unknown
          },
          chunks,
          trailers,
          stop_reading: false,
          close_conn_after: None,
        };
      }
      if path.starts_with("/echo") {
        let with_tr = path.contains("tr");
        let extra_trailers = if with_tr {
          let mut f = Fields::new();
          f.append("x-echo-trailer", "yes").unwrap();
          Some(f)
        } else {
          None
        };
        return ServerAction::EchoAfterBody {
          with_content_length: !with_tr,
          extra_trailers,
        };
      }
      ServerAction::Respond {
        status: StatusCode::OK,
        content_length: BodyLength::Exact(0),
        chunks: Vec::new(),
        trailers: None,
        stop_reading: false,
        close_conn_after: None,
      }
    },
  )
  .await;

  // HEAD request
  {
    let req = Request::new(Method::HEAD, "https://localhost/head").unwrap();
    let resp = bounded(pair.conn.send_request(req)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.info().unwrap().version(), Some(Version::H3));
    let body = bounded(resp.into_body().collect(64)).await.unwrap();
    assert!(body.is_empty());
  }

  // GET answers of sizes: 0, 400, 16 KiB, 16 KiB + 1, 5 MB, with/without CL and trailers.
  let sizes = [0usize, 400, 16 * 1024, 16 * 1024 + 1, 5 * 1024 * 1024];
  for &size in &sizes {
    for (with_cl, with_tr) in [(true, false), (false, true)] {
      let uri = format!(
        "https://localhost/ans/{size}/{}/{}",
        if with_cl { "cl" } else { "nocl" },
        if with_tr { "tr" } else { "notr" }
      );
      let resp = bounded(pair.conn.send_request(Request::get(&uri).unwrap()))
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let mut body = resp.into_body();
      let mut got = Vec::with_capacity(size);
      while let Some(chunk) = bounded(body.data()).await {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got.len(), size);
      let expected: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
      assert_eq!(got, expected);
      let trailers = body.trailers();
      if with_tr {
        assert_eq!(
          trailers.unwrap().get("x-digest"),
          Some(format!("len-{size}").as_bytes())
        );
      } else {
        assert!(trailers.is_none());
      }
    }
  }

  // POST with nothing, known octets, channel, and BodySource (with and without trailers).
  {
    let resp = bounded(
      pair
        .conn
        .send_request(Request::post("https://localhost/echo/empty").unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(bounded(resp.into_body().collect(64)).await.unwrap(), b"");
  }
  {
    let payload = vec![0x42u8; 20_000];
    let mut tr = Fields::new();
    tr.append("x-req-tr", "known").unwrap();
    let req = Request::post("https://localhost/echo/known-tr")
      .unwrap()
      .with_body(Body::full_with_trailers(payload.clone(), tr));
    let resp = bounded(pair.conn.send_request(req)).await.unwrap();
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(c) = bounded(body.data()).await {
      got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, payload);
    assert_eq!(
      body.trailers().unwrap().get("x-echo-trailer"),
      Some(b"yes".as_slice())
    );
    let rec = pair
      .received_bodies
      .lock()
      .unwrap()
      .get("/echo/known-tr")
      .cloned()
      .unwrap();
    assert_eq!(rec.1.unwrap().get("x-req-tr"), Some(b"known".as_slice()));
  }
  {
    let (mut tx, body) = Body::channel(32 * 1024);
    let req = Request::post("https://localhost/echo/channel")
      .unwrap()
      .with_body(body);
    let send_task = ::tokio::spawn(async move {
      let mut sent = Vec::new();
      for i in 0u8..8 {
        let chunk = vec![i.wrapping_mul(17); 8192];
        sent.extend_from_slice(&chunk);
        tx.send(Bytes::from(chunk)).await.unwrap();
      }
      let mut tr = Fields::new();
      tr.append("x-ch-tr", "done").unwrap();
      tx.finish(Some(tr));
      sent
    });
    let resp = bounded(pair.conn.send_request(req)).await.unwrap();
    let got = bounded(resp.into_body().collect(128 * 1024)).await.unwrap();
    let sent = bounded(send_task).await.unwrap();
    assert_eq!(got, sent);
  }
  {
    let chunks: Vec<Bytes> = (0u8..6).map(|i| Bytes::from(vec![i + 1; 12_000])).collect();
    let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let mut tr = Fields::new();
    tr.append("x-src-tr", "ok").unwrap();
    let src = VecBodySource::from_chunks(chunks, Some(tr), false).with_yield_between();
    let req = Request::post("https://localhost/echo/source")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    let resp = bounded(pair.conn.send_request(req)).await.unwrap();
    let got = bounded(resp.into_body().collect(128 * 1024)).await.unwrap();
    assert_eq!(got, expected);
  }

  pair.shutdown_all().await;
}

// ============================================================================
// 2. a_drop_at_every_pending
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  let pair = spawn_sim_pair(
    102,
    Limits::client().with_body_buffer(8 * 1024),
    Timeouts::client(),
    Limits::server().with_max_request_streams(100),
    Timeouts::server(),
    false,
    |_eng, _key, req, _now| {
      let path = req.head().path_and_query().to_owned();
      if path.starts_with("/bg/") {
        return ServerAction::Respond {
          status: StatusCode::OK,
          content_length: BodyLength::Exact(1024),
          chunks: vec![Bytes::from(vec![0xAB; 1024])],
          trailers: None,
          stop_reading: false,
          close_conn_after: None,
        };
      }
      if path.starts_with("/big/") {
        let chunks: Vec<Bytes> = (0..16).map(|i| Bytes::from(vec![i as u8; 4096])).collect();
        return ServerAction::Respond {
          status: StatusCode::OK,
          content_length: BodyLength::Exact(16 * 4096),
          chunks,
          trailers: None,
          stop_reading: false,
          close_conn_after: None,
        };
      }
      ServerAction::EchoAfterBody {
        with_content_length: true,
        extra_trailers: None,
      }
    },
  )
  .await;

  async fn run_ten_bg(conn: &ClientConnection, tag: &str) {
    let mut handles = Vec::new();
    for i in 0..10 {
      let c = conn.clone();
      let uri = format!("https://localhost/bg/{tag}-{i}");
      handles.push(::tokio::spawn(async move {
        let resp = c.send_request(Request::get(&uri).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect(4096).await.unwrap();
        assert_eq!(bytes.len(), 1024);
      }));
    }
    for h in handles {
      bounded(h).await.unwrap();
    }
  }

  // Drop send_request (Known, Channel, Source) at Pending #1 and #2 alongside 10 background exchanges.
  for drop_after in [1usize, 2] {
    // Known body send_request dropped
    {
      let bg_tag = format!("known-{drop_after}");
      let bg = run_ten_bg(&pair.conn, &bg_tag);
      let mut fut = Box::pin(
        pair.conn.send_request(
          Request::post("https://localhost/echo/drop-known")
            .unwrap()
            .with_body(vec![1u8; 32 * 1024]),
        ),
      );
      let (w, _) = counting_waker();
      let mut cx = Context::from_waker(&w);
      for _ in 0..drop_after {
        if fut.as_mut().poll(&mut cx).is_ready() {
          break;
        }
        ::tokio::task::yield_now().await;
      }
      drop(fut);
      bg.await;
    }

    // Channel body send_request dropped: verify BodySender::closed() resolves!
    {
      let (mut tx, body) = Body::channel(8 * 1024);
      let bg_tag = format!("ch-{drop_after}");
      let bg = run_ten_bg(&pair.conn, &bg_tag);
      let mut fut = Box::pin(
        pair.conn.send_request(
          Request::post("https://localhost/echo/drop-ch")
            .unwrap()
            .with_body(body),
        ),
      );
      let (w, _) = counting_waker();
      let mut cx = Context::from_waker(&w);
      for _ in 0..drop_after {
        if fut.as_mut().poll(&mut cx).is_ready() {
          break;
        }
        ::tokio::task::yield_now().await;
      }
      drop(fut);
      bounded(tx.closed()).await;
      bg.await;
    }

    // Source body send_request dropped
    {
      let src = VecBodySource::from_chunks(
        (0..8).map(|i| Bytes::from(vec![i; 8192])).collect(),
        None,
        false,
      )
      .with_yield_between();
      let bg_tag = format!("src-{drop_after}");
      let bg = run_ten_bg(&pair.conn, &bg_tag);
      let mut fut = Box::pin(
        pair.conn.send_request(
          Request::post("https://localhost/echo/drop-src")
            .unwrap()
            .with_body(Body::from_source(Box::new(src))),
        ),
      );
      let (w, _) = counting_waker();
      let mut cx = Context::from_waker(&w);
      for _ in 0..drop_after {
        if fut.as_mut().poll(&mut cx).is_ready() {
          break;
        }
        ::tokio::task::yield_now().await;
      }
      drop(fut);
      bg.await;
    }
  }

  // Drop response body during data(), read(), collect(), and Body::channel response drop notifying sender.
  {
    // data() dropped mid-stream
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/big/data-drop").unwrap()),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    let _ = bounded(body.data()).await;
    drop(body);
    run_ten_bg(&pair.conn, "after-data-drop").await;

    // read() dropped mid-stream
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/big/read-drop").unwrap()),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    let mut buf = [0u8; 512];
    let _ = bounded(body.read(&mut buf)).await.unwrap();
    drop(body);
    run_ten_bg(&pair.conn, "after-read-drop").await;

    // collect() dropped at Pending
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/big/collect-drop").unwrap()),
    )
    .await
    .unwrap();
    let mut collect_fut = Box::pin(resp.into_body().collect(128 * 1024));
    let (w, _) = counting_waker();
    let mut cx = Context::from_waker(&w);
    let _ = collect_fut.as_mut().poll(&mut cx);
    drop(collect_fut);
    run_ten_bg(&pair.conn, "after-collect-drop").await;

    // Channel upload whose response body is dropped mid-stream -> sender hears via closed()!
    let (mut tx, req_body) = Body::channel(8 * 1024);
    let resp = bounded(
      pair.conn.send_request(
        Request::post("https://localhost/big/ch-body-drop")
          .unwrap()
          .with_body(req_body),
      ),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    let _ = bounded(body.data()).await;
    drop(body);
    bounded(tx.closed()).await;
    run_ten_bg(&pair.conn, "after-ch-body-drop").await;
  }

  // Give one round trip for all server resets to arrive and confirm zero leaked server streams.
  ::tokio::time::sleep(Duration::from_millis(200)).await;
  assert_eq!(
    pair.active_streams.load(Ordering::Acquire),
    0,
    "all dropped streams must end cleanly at the server"
  );

  pair.shutdown_all().await;
}

// ============================================================================
// 3. everybody_is_answered
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn everybody_is_answered() {
  const N: usize = 100;

  // --- Row 1: drop before first poll (100 callers in inbox) ---
  {
    let certs = make_certs();
    let c_cfg = make_client_config(
      &certs,
      Limits::client().with_max_queued(256),
      Timeouts::client(),
      None,
    );
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(201, start);
    let s_addr = sim_addr(10, 443);
    let c_addr = sim_addr(11, 20101);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let srv_io = SimSocket::bind(world.clone(), s_addr);
    let srv_engine =
      Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
    let (mut h, _, _) = ScriptedServer::new(|_, _, _, _| ServerAction::Hold { read_body: true });
    let srv_owner =
      Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |e, ev, t| {
        h.on_event(e, ev, t)
      });
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));

    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();

    // Do NOT poll `driver`! Spawn 100 callers that queue into inbox, then drop `driver`.
    let mut tasks = Vec::with_capacity(N);
    for i in 0..N {
      let c = conn.clone();
      tasks.push(::tokio::spawn(async move {
        c.send_request(Request::get(&format!("https://localhost/r1/{i}")).unwrap())
          .await
      }));
    }
    ::tokio::task::yield_now().await;
    drop(driver);

    for t in tasks {
      let err = bounded(t).await.unwrap().expect_err("must fail");
      let (e, req) = err.into_parts();
      assert_eq!(e.kind(), ErrorKind::Closed);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      assert!(req.is_some(), "Unprocessed must return request");
    }
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }

  // Helper to run Rows 2, 3, 4, 5, 6 across all 4 columns (100 callers per column).
  #[derive(Clone, Copy)]
  enum EndMode {
    DropInMiddle,
    DropOnPlainThread,
    PeerCloseNoError,
    ShutdownDrainTimeout,
    SocketSendPanic,
    WallServePanic,
  }

  async fn run_row(mode: EndMode, seed: u64) {
    let drain_time = Duration::from_millis(200);
    let c_timeouts = Timeouts::client()
      .with_drain(Some(drain_time))
      .with_response_head(None)
      .with_body(None)
      .with_write(None);
    let s_timeouts = Timeouts::server()
      .with_drain(Some(Duration::from_secs(30)))
      .with_response_head(None)
      .with_body(None)
      .with_write(None);

    // Server allows 100 streams for in-flight + 100 streams for data/collect/send,
    // and we put 100 more in wait_queue by capping server max_request_streams = 200!
    // Column breakdown:
    // - 100 with answer under way (Hold)
    // - 100 data/collect/send/closed (HeadThenHold: 25 data, 25 collect, 25 send, 25 closed)
    //   Total active open streams = 200 (fills max_request_streams = 200!)
    // - 100 waiting for a stream (wait_queue!)
    // - 100 in the inbox (pushed right before / during finish!)
    let s_limits = Limits::server()
      .with_max_request_streams(200)
      .with_stream_window(16 * 1024);
    let c_limits = Limits::client().with_max_queued(512).with_body_buffer(4096);

    let certs = make_certs();
    let isolate = matches!(mode, EndMode::WallServePanic);
    let c_cfg = ClientConfig::new(
      ClientOptions::new(certs.client.clone())
        .with_limits(c_limits)
        .with_timeouts(c_timeouts)
        .with_keep_alive(None)
        .isolate_panics(isolate),
    )
    .unwrap();
    let s_cfg = make_server_config(&certs, s_limits, s_timeouts);

    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(seed, start);
    let s_addr = sim_addr(20, 443);
    let c_addr = sim_addr(21, 21_000 + (seed as u16 % 1000));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

    let (srv_cmd_tx, mut srv_cmd_rx) = ::tokio::sync::mpsc::unbounded_channel::<
      Box<dyn FnOnce(&mut Engine<Server>, Instant) + Send>,
    >();
    let srv_conn_id: Arc<Mutex<Option<crate::engine::ConnId>>> = Arc::new(Mutex::new(None));
    let srv_conn_id_c = srv_conn_id.clone();
    let srv_data_keys: Arc<Mutex<Vec<StreamKey>>> = Arc::new(Mutex::new(Vec::new()));
    let srv_data_keys_c = srv_data_keys.clone();
    let srv_io = SimSocket::bind(world.clone(), s_addr);
    let mut srv_engine =
      Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
    let (mut handler, _, _) = ScriptedServer::new(move |_eng, key, req, _now| {
      *srv_conn_id_c.lock().unwrap() = Some(key.conn());
      let path = req.head().path_and_query();
      if path.starts_with("/stream/") {
        if path.starts_with("/stream/d") {
          srv_data_keys_c.lock().unwrap().push(key);
        }
        return ServerAction::HeadThenHold {
          head: ResponseHead::new(StatusCode::OK),
          length: BodyLength::Unknown,
          initial: vec![Bytes::copy_from_slice(b"part1")],
          read_body: false,
        };
      }
      ServerAction::Hold { read_body: false }
    });
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = srv_stop.clone();
    let srv_task = ::tokio::spawn(async move {
      let mut rx_buf = vec![0u8; 65_535];
      let mut tx_buf = Vec::with_capacity(4096);
      while !srv_stop_c.load(Ordering::Acquire) {
        {
          let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
          while let Ok(f) = srv_cmd_rx.try_recv() {
            f(&mut srv_engine, now);
          }
          let mut metas = [quinn_udp::RecvMeta::default()];
          let mut slices = [std::io::IoSliceMut::new(&mut rx_buf)];
          let mut ncx = Context::from_waker(Waker::noop());
          while let Poll::Ready(Ok(n)) = srv_io.poll_recv(&mut ncx, &mut slices, &mut metas) {
            if n == 0 {
              break;
            }
            let m = metas[0];
            let meta = crate::engine::RecvMeta::new(m.addr).with_stride(m.stride);
            srv_engine.handle_datagrams(now, &meta, &slices[0][..m.len]);
          }
          if srv_engine.poll_timeout().is_some_and(|at| at <= now) {
            srv_engine.handle_timeout(now);
          }
          while let Some(ev) = srv_engine.poll_event() {
            handler.on_event(&mut srv_engine, &ev, now);
          }
          while let Some(tx) = srv_engine.poll_transmit(now, 1, &mut tx_buf) {
            let utx = quinn_udp::Transmit {
              destination: tx.destination(),
              ecn: None,
              contents: &tx_buf,
              segment_size: tx.segment_size(),
              src_ip: tx.source_ip(),
            };
            let _ = srv_io.try_send(&utx);
          }
        }
        ::tokio::time::sleep(Duration::from_millis(1)).await;
      }
    });

    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();

    // Hold driver in a controllable wrapper for drop tests, or spawn it.
    let driver_holder: Arc<Mutex<Option<ClientDriver<SimUdp>>>> = Arc::new(Mutex::new(None));
    let stop_driver_poll = Arc::new(AtomicBool::new(false));

    struct PausableDriver {
      driver: Option<ClientDriver<SimUdp>>,
      park_into: Arc<Mutex<Option<ClientDriver<SimUdp>>>>,
      stop: Arc<AtomicBool>,
    }
    impl Future for PausableDriver {
      type Output = Result<(), Error>;
      fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.stop.load(Ordering::Acquire) {
          *this.park_into.lock().unwrap() = this.driver.take();
          return Poll::Ready(Ok(()));
        }
        match this.driver.as_mut() {
          Some(d) => Pin::new(d).poll(cx),
          None => Poll::Ready(Ok(())),
        }
      }
    }

    let driver_task = ::tokio::spawn(PausableDriver {
      driver: Some(driver),
      park_into: driver_holder.clone(),
      stop: stop_driver_poll.clone(),
    });

    // Column D (100 streams: 25 data, 25 collect, 25 send, 25 closed) -> all open on server (100 streams).
    let mut data_tasks = Vec::new();
    let mut collect_tasks = Vec::new();
    let mut send_tasks = Vec::new();
    let mut closed_tasks = Vec::new();

    for i in 0..25 {
      let c = conn.clone();
      let resp =
        bounded(c.send_request(Request::get(&format!("https://localhost/stream/d{i}")).unwrap()))
          .await
          .unwrap();
      let mut body = resp.into_body();
      let first = bounded(body.data()).await.unwrap().unwrap();
      assert_eq!(&first[..], b"part1");
      data_tasks.push(::tokio::spawn(async move {
        let mut rest = Vec::new();
        while let Some(item) = body.data().await {
          match item {
            Ok(b) => rest.extend_from_slice(&b),
            Err(e) => return Err(e),
          }
        }
        Ok(rest)
      }));
    }
    for i in 0..25 {
      let c = conn.clone();
      let resp =
        bounded(c.send_request(Request::get(&format!("https://localhost/stream/c{i}")).unwrap()))
          .await
          .unwrap();
      let mut body = resp.into_body();
      let first = bounded(body.data()).await.unwrap().unwrap();
      assert_eq!(&first[..], b"part1");
      collect_tasks.push(::tokio::spawn(async move { body.collect(64 * 1024).await }));
    }
    for i in 0..25 {
      let c = conn.clone();
      let (mut tx, body) = Body::channel(4096);
      // Fill channel so next send blocks.
      tx.send(Bytes::from(vec![b'x'; 8192])).await.unwrap();
      let req = Request::post(&format!("https://localhost/stream/s{i}"))
        .unwrap()
        .with_body(body);
      let resp = bounded(c.send_request(req)).await.unwrap();
      let _body = resp.into_body();
      send_tasks.push(::tokio::spawn(async move {
        let _keep = _body;
        // Keep sending until Closed.
        loop {
          if tx.send(Bytes::from(vec![b'y'; 8192])).await.is_err() {
            return;
          }
        }
      }));
    }
    for i in 0..25 {
      let c = conn.clone();
      let (mut tx, body) = Body::channel(4096);
      let req = Request::post(&format!("https://localhost/stream/w{i}"))
        .unwrap()
        .with_body(body);
      let resp = bounded(c.send_request(req)).await.unwrap();
      let _body = resp.into_body();
      closed_tasks.push(::tokio::spawn(async move {
        let _keep = _body;
        tx.closed().await;
      }));
    }

    // Column C (100 with answer under way: opens streams 100..200, filling all 200 server streams!).
    let mut inflight_tasks = Vec::with_capacity(N);
    for i in 0..N {
      let c = conn.clone();
      inflight_tasks.push(::tokio::spawn(async move {
        c.send_request(Request::get(&format!("https://localhost/hold/{i}")).unwrap())
          .await
      }));
    }
    // Let all 100 inflight requests open on the engine (now stats.streams() == 200).
    ::tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(conn.stats().streams(), 200);

    // Column B (100 waiting for a stream in engine.wait_queue!).
    let mut waiting_tasks = Vec::with_capacity(N);
    for i in 0..N {
      let c = conn.clone();
      waiting_tasks.push(::tokio::spawn(async move {
        c.send_request(Request::get(&format!("https://localhost/wait/{i}")).unwrap())
          .await
      }));
    }
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(conn.stats().queued(), 100);

    // Trigger the chosen end mode!
    // For Column A (100 in the inbox), queue them right before/as the end fires (or after pausing driver for drops).
    let mut inbox_tasks = Vec::with_capacity(N);
    match mode {
      EndMode::DropInMiddle => {
        stop_driver_poll.store(true, Ordering::Release);
        conn.with_engine(|_, _, _| {}); // wake driver once to park it
        let _ = bounded(driver_task).await;
        let drv = driver_holder.lock().unwrap().take().unwrap();
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
        ::tokio::task::yield_now().await;
        drop(drv);
      }
      EndMode::DropOnPlainThread => {
        stop_driver_poll.store(true, Ordering::Release);
        conn.with_engine(|_, _, _| {});
        let _ = bounded(driver_task).await;
        let drv = driver_holder.lock().unwrap().take().unwrap();
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
        ::tokio::task::yield_now().await;
        std::thread::spawn(move || drop(drv)).join().unwrap();
      }
      EndMode::PeerCloseNoError => {
        let cid = srv_conn_id.lock().unwrap().expect("server has conn id");
        srv_cmd_tx
          .send(Box::new(move |eng, now| {
            eng.abort(now, cid, Code::NO_ERROR);
          }))
          .unwrap();
        // Wait for driver to observe PeerClosed(0x0100) and finish.
        let _ = bounded(driver_task).await;
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
      }
      EndMode::ShutdownDrainTimeout => {
        conn.shutdown();
        // Queue 100 inbox requests right after shutdown (processed as refused or closed).
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
        let _ = bounded(driver_task).await;
      }
      EndMode::SocketSendPanic => {
        // Arm a panic on the 3rd try_send of the client socket.
        {
          let mut w = world.lock().unwrap();
          let slot = w.endpoints.get_mut(&c_addr).unwrap();
          slot
            .scripted_send_faults
            .push_back(SendFault::Error(std::io::Error::other("s1")));
          slot
            .scripted_send_faults
            .push_back(SendFault::Error(std::io::Error::other("s2")));
          slot.scripted_send_faults.push_back(SendFault::Panic);
        }
        // Trigger 3+ client QUIC ACK transmissions by sending small chunks on held data streams.
        let keys: Vec<StreamKey> = srv_data_keys
          .lock()
          .unwrap()
          .iter()
          .copied()
          .take(6)
          .collect();
        for k in keys {
          let _ = srv_cmd_tx.send(Box::new(move |eng, now| {
            let _ = eng.send(now, k, Bytes::copy_from_slice(b"ping"));
          }));
          ::tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let join_res = bounded(driver_task).await;
        assert!(join_res.is_err(), "driver task must have panicked");
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
      }
      EndMode::WallServePanic => {
        // Arm H3a's panic switch inside the connection wall (`PanicAt::Poll`) and trigger a
        // server packet so `handle_datagrams` -> `turn()` hits the wall immediately while Open.
        conn.with_engine(|eng, cid, _now| {
          eng.test_arm_panic(cid, crate::engine::PanicAt::Poll);
        });
        ::tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(&k) = srv_data_keys.lock().unwrap().first() {
          let _ = srv_cmd_tx.send(Box::new(move |eng, now| {
            let _ = eng.send(now, k, Bytes::copy_from_slice(b"wake"));
          }));
        }
        let drv_res = bounded(driver_task).await.unwrap();
        assert!(drv_res.is_err());
        for i in 0..N {
          let c = conn.clone();
          inbox_tasks.push(::tokio::spawn(async move {
            c.send_request(Request::get(&format!("https://localhost/inbox/{i}")).unwrap())
              .await
          }));
        }
      }
    }

    // Verify ALL 4 columns return with the exact expected kind, class, code, and request return!
    let (exp_inbox_kind, exp_inbox_code) = match mode {
      EndMode::DropInMiddle
      | EndMode::DropOnPlainThread
      | EndMode::SocketSendPanic
      | EndMode::WallServePanic => (ErrorKind::Closed, None),
      EndMode::PeerCloseNoError => (ErrorKind::Closed, Some(Code::NO_ERROR.get())),
      EndMode::ShutdownDrainTimeout => (ErrorKind::ShutDown, None),
    };
    for t in inbox_tasks {
      let (e, req) = bounded(t).await.unwrap().expect_err("inbox").into_parts();
      assert_eq!(e.kind(), exp_inbox_kind);
      assert_eq!(e.retry_class(), RetryClass::Unprocessed);
      if exp_inbox_code.is_some() {
        assert_eq!(e.code(), exp_inbox_code);
      }
      assert!(req.is_some());
    }

    let (exp_wait_kind, exp_wait_class, exp_wait_code) = match mode {
      EndMode::DropInMiddle | EndMode::DropOnPlainThread => {
        (ErrorKind::Closed, RetryClass::Unprocessed, None)
      }
      EndMode::PeerCloseNoError => (
        ErrorKind::Closed,
        RetryClass::Unprocessed,
        Some(Code::NO_ERROR.get()),
      ),
      EndMode::ShutdownDrainTimeout => (ErrorKind::ShutDown, RetryClass::Unprocessed, None),
      EndMode::SocketSendPanic | EndMode::WallServePanic => {
        (ErrorKind::Internal, RetryClass::Unknown, None)
      }
    };
    for t in waiting_tasks {
      let (e, req) = bounded(t).await.unwrap().expect_err("wait").into_parts();
      assert_eq!(e.kind(), exp_wait_kind);
      assert_eq!(e.retry_class(), exp_wait_class);
      if exp_wait_code.is_some() {
        assert_eq!(e.code(), exp_wait_code);
      }
      assert_eq!(req.is_some(), exp_wait_class == RetryClass::Unprocessed);
    }

    let (exp_fly_kind, exp_fly_code) = match mode {
      EndMode::DropInMiddle | EndMode::DropOnPlainThread => (ErrorKind::Closed, None),
      EndMode::PeerCloseNoError => (ErrorKind::Closed, Some(Code::NO_ERROR.get())),
      EndMode::ShutdownDrainTimeout => (ErrorKind::Timeout(Phase::Drain), None),
      EndMode::SocketSendPanic | EndMode::WallServePanic => (ErrorKind::Internal, None),
    };
    for t in inflight_tasks {
      let (e, req) = bounded(t)
        .await
        .unwrap()
        .expect_err("inflight")
        .into_parts();
      assert_eq!(e.kind(), exp_fly_kind);
      assert_eq!(e.retry_class(), RetryClass::Unknown);
      if exp_fly_code.is_some() {
        assert_eq!(e.code(), exp_fly_code);
      }
      if matches!(mode, EndMode::SocketSendPanic | EndMode::WallServePanic) {
        assert!(req.is_none());
      }
    }

    for t in data_tasks {
      let e = bounded(t).await.unwrap().expect_err("data");
      assert_eq!(e.kind(), exp_fly_kind);
      assert_eq!(e.retry_class(), RetryClass::Unknown);
    }
    for t in collect_tasks {
      let e = bounded(t).await.unwrap().expect_err("collect");
      assert_eq!(e.kind(), exp_fly_kind);
      assert_eq!(e.retry_class(), RetryClass::Unknown);
    }
    for t in send_tasks {
      bounded(t).await.unwrap();
    }
    for t in closed_tasks {
      bounded(t).await.unwrap();
    }

    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }

  for (idx, mode) in [
    EndMode::DropInMiddle,
    EndMode::DropOnPlainThread,
    EndMode::PeerCloseNoError,
    EndMode::ShutdownDrainTimeout,
    EndMode::SocketSendPanic,
    EndMode::WallServePanic,
  ]
  .into_iter()
  .enumerate()
  {
    run_row(mode, 210 + idx as u64).await;
  }

  // Row 2 variant: driver dropped after its tokio runtime has gone (plain thread, 10s wall timeout).
  let wall_handle = std::thread::spawn(|| {
    let rt = ::tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    let (conn, driver, srv_stop, pump_stop) = rt.block_on(async {
      let certs = make_certs();
      let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
      let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
      let start = Instant::now();
      let world = SimWorld::new(299, start);
      let s_addr = sim_addr(29, 443);
      let c_addr = sim_addr(28, 22999);
      let (pump_stop, _pump_task) = spawn_sim_pump(world.clone());
      let srv_io = SimSocket::bind(world.clone(), s_addr);
      let srv_engine =
        Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
      let (mut h, _, _) = ScriptedServer::new(|_, _, _, _| ServerAction::Hold { read_body: true });
      let srv_owner =
        Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |e, ev, t| {
          h.on_event(e, ev, t)
        });
      let srv_stop = Arc::new(AtomicBool::new(false));
      let _srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));
      let cli_io = SimSocket::bind(world.clone(), c_addr);
      let (conn, driver) = Connecting::<SimUdp>::with_socket(s_addr, SERVER_NAME, c_cfg, cli_io)
        .await
        .unwrap();
      (conn, driver, srv_stop, pump_stop)
    });
    // Shut down the runtime completely before dropping `driver`!
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    drop(rt);
    // Push a request while driver is alive, then drop driver with NO runtime alive!
    let mut fut =
      core::pin::pin!(conn.send_request(Request::get("https://localhost/no-rt").unwrap()));
    let (w, _) = counting_waker();
    let mut cx = Context::from_waker(&w);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    drop(driver);
    let Poll::Ready(Err(send_err)) = fut.as_mut().poll(&mut cx) else {
      panic!("request must resolve immediately after driver drop with no runtime");
    };
    let (e, req) = send_err.into_parts();
    assert_eq!(e.kind(), ErrorKind::Closed);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(req.is_some());
  });
  let wall_start = Instant::now();
  wall_handle.join().unwrap();
  assert!(wall_start.elapsed() < WALL_LIMIT);
}

// ============================================================================
// 4. a_reader_that_takes_between_two_steps
// ============================================================================

#[::tokio::test]
async fn a_reader_that_takes_between_two_steps() {
  const TOTAL: usize = 5 * 1024 * 1024;
  let certs = make_certs();
  let c_cfg = make_client_config(
    &certs,
    Limits::client().with_body_buffer(1024),
    Timeouts::client(),
    None,
  );
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
  let start = Instant::now();
  let world = SimWorld::new(301, start);
  let s_addr = sim_addr(30, 443);
  let c_addr = sim_addr(31, 20301);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
  let srv_chunks: Vec<Bytes> = payload
    .chunks(32 * 1024)
    .map(Bytes::copy_from_slice)
    .collect();
  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _, _) =
    ScriptedServer::new(move |_eng, _key, _req, _now| ServerAction::Respond {
      status: StatusCode::OK,
      content_length: BodyLength::Exact(TOTAL as u64),
      chunks: srv_chunks.clone(),
      trailers: None,
      stop_reading: false,
      close_conn_after: None,
    });
  let srv_owner =
    Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |e, ev, t| {
      handler.on_event(e, ev, t)
    });
  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let (conn, driver) = ::tokio::time::timeout(
    WALL_LIMIT,
    Connecting::<SimUdp>::with_socket(s_addr, SERVER_NAME, c_cfg, cli_io),
  )
  .await
  .unwrap()
  .unwrap();

  let owner_polls = Arc::new(AtomicUsize::new(0));
  struct PollCountingDriver {
    driver: ClientDriver<SimUdp>,
    polls: Arc<AtomicUsize>,
  }
  impl Future for PollCountingDriver {
    type Output = Result<(), Error>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      let this = self.get_mut();
      this.polls.fetch_add(1, Ordering::Relaxed);
      Pin::new(&mut this.driver).poll(cx)
    }
  }
  let driver_task = ::tokio::spawn(PollCountingDriver {
    driver,
    polls: owner_polls.clone(),
  });

  let resp = ::tokio::time::timeout(
    WALL_LIMIT,
    conn.send_request(Request::get("https://localhost/5mb").unwrap()),
  )
  .await
  .unwrap()
  .unwrap();
  let mut body = resp.into_body();

  // Reader on a dedicated OS thread!
  let reader_handle = std::thread::spawn(move || {
    let rt = ::tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      let mut got = Vec::with_capacity(TOTAL);
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
      }
      got
    })
  });

  let got = ::tokio::task::spawn_blocking(move || reader_handle.join().unwrap())
    .await
    .unwrap();
  assert_eq!(got.len(), TOTAL);
  assert_eq!(got, payload);

  let polls = owner_polls.load(Ordering::Relaxed);
  let rooms = conn.test_room_commands();
  let datagrams = world
    .lock()
    .unwrap()
    .endpoints
    .get(&c_addr)
    .map_or(0, |s| s.datagrams_delivered);
  let max_expected_polls = 2 * (rooms + datagrams + 32);
  assert!(
    polls <= max_expected_polls,
    "owner polled {polls} times for {rooms} rooms + {datagrams} datagrams (limit {max_expected_polls})"
  );

  drop(conn);
  let _ = ::tokio::time::timeout(WALL_LIMIT, driver_task).await;
  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 5. a_small_exchange_counts
// ============================================================================

static COUNTING_LOCKS: AtomicUsize = AtomicUsize::new(0);

struct CountingLock<T>(Mutex<T>);

impl<T> Lock<T> for CountingLock<T> {
  fn new(value: T) -> Self {
    Self(Mutex::new(value))
  }

  fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
    COUNTING_LOCKS.fetch_add(1, Ordering::SeqCst);
    f(&mut self.0.lock().unwrap())
  }

  fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
    COUNTING_LOCKS.fetch_add(1, Ordering::SeqCst);
    self.0.try_lock().ok().map(|mut g| f(&mut g))
  }
}

struct CountingFlag(AtomicBool);

impl Flag for CountingFlag {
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

enum CountingSharing {}

impl Sharing for CountingSharing {
  type Ref<T: 'static> = Arc<T>;
  type Lock<T: 'static> = CountingLock<T>;
  type Flag = CountingFlag;
}

#[::tokio::test(start_paused = true)]
async fn a_small_exchange_counts() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(401, start);
  let s_addr = sim_addr(40, 443);
  let c_addr = sim_addr(41, 20401);

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let mut srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _, _) = ScriptedServer::new(|_eng, _key, _req, _now| ServerAction::Respond {
    status: StatusCode::OK,
    content_length: BodyLength::Exact(400),
    chunks: vec![Bytes::from(vec![b'r'; 400])],
    trailers: None,
    stop_reading: false,
    close_conn_after: None,
  });

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let mut cli_engine = Engine::<Client>::new(c_cfg.clone(), cli_io.may_fragment(), start).unwrap();
  let cid = cli_engine.connect(start, s_addr, SERVER_NAME).unwrap();
  let mut owner =
    Owner::<Client, SimUdp, CountingSharing>::new_client(cli_engine, cid, cli_io, c_cfg);

  let step_net_and_server =
    |srv_eng: &mut Engine<Server>, srv_io: &SimSocket, handler: &mut ScriptedServer| {
      let mut tx_buf = Vec::new();
      let mut rx_buf = [0u8; 65_535];
      for _ in 0..8 {
        let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
        let wake_list = {
          let mut w = world.lock().unwrap();
          let next = w.next_event_time();
          let at = next.map_or(now, |t| t.max(now));
          w.advance_to(at)
        };
        for wk in wake_list {
          wk.wake();
        }
        let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
        // Server receive
        let mut metas = [quinn_udp::RecvMeta::default()];
        let mut slices = [std::io::IoSliceMut::new(&mut rx_buf)];
        let mut ncx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(n)) =
          crate::driver::udp::sealed::UdpIo::poll_recv(srv_io, &mut ncx, &mut slices, &mut metas)
        {
          if n == 0 {
            break;
          }
          let m = metas[0];
          let meta = crate::engine::RecvMeta::new(m.addr).with_stride(m.stride);
          srv_eng.handle_datagrams(now, &meta, &slices[0][..m.len]);
        }
        while let Some(ev) = srv_eng.poll_event() {
          handler.on_event(srv_eng, &ev, now);
        }
        while let Some(tx) = srv_eng.poll_transmit(now, 1, &mut tx_buf) {
          let utx = quinn_udp::Transmit {
            destination: tx.destination(),
            ecn: None,
            contents: &tx_buf,
            segment_size: tx.segment_size(),
            src_ip: tx.source_ip(),
          };
          let _ = crate::driver::udp::sealed::UdpIo::try_send(srv_io, &utx);
        }
        // Advance network once more so server packets reach client socket.
        let wake_list = {
          let mut w = world.lock().unwrap();
          let next = w.next_event_time();
          let at = next.map_or(now, |t| t.max(now));
          w.advance_to(at)
        };
        for wk in wake_list {
          wk.wake();
        }
      }
    };

  // Drive handshake to Connected.
  let (ow, _) = counting_waker();
  let mut ocx = Context::from_waker(&ow);
  let info = loop {
    match owner.poll(
      &mut ocx,
      PollMode::Connecting {
        local_addr: c_addr,
        peer: s_addr,
        peer_certificates: true,
      },
    ) {
      Poll::Ready(OwnerDone::Connected(info)) => break info,
      Poll::Ready(OwnerDone::Closed(res)) => panic!("handshake failed: {res:?}"),
      Poll::Pending => {
        step_net_and_server(&mut srv_engine, &srv_io, &mut handler);
      }
    }
  };

  let handle = Handle::<CountingSharing>::from_owner_hub(owner.hub().clone(), info);

  // Warmup exchange so SETTINGS + Ports table are initialized.
  {
    let mut warm = handle.send_request(Request::get("https://localhost/warm").unwrap());
    let (cw, _) = counting_waker();
    let mut ccx = Context::from_waker(&cw);
    assert!(Pin::new(&mut warm).poll(&mut ccx).is_pending());
    assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
    step_net_and_server(&mut srv_engine, &srv_io, &mut handler);
    assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
    let Poll::Ready(Ok(resp)) = Pin::new(&mut warm).poll(&mut ccx) else {
      panic!("warm exchange must succeed");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    // Drain any ACK / handshake follow-ups cleanly.
    step_net_and_server(&mut srv_engine, &srv_io, &mut handler);
    assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
  }

  // Measured GET with 400 octets back:
  // Exact 6 locks: push(1), take(2), park(3), put(4), park(5), poll_take(6).
  // Caller woken once (1), no InboundCell created (`BodyParts::Known`).
  COUNTING_LOCKS.store(0, Ordering::SeqCst);
  let (caller_waker, caller_wakes) = counting_waker();
  let mut caller_cx = Context::from_waker(&caller_waker);

  let mut fut = handle.send_request(Request::get("https://localhost/small").unwrap());
  // 1. Caller pushes Open into inbox (lock #1).
  assert!(Pin::new(&mut fut).poll(&mut caller_cx).is_pending());
  assert_eq!(caller_wakes.load(Ordering::Acquire), 0);

  // 2. Owner takes Open (lock #2), sends request, parks (lock #3).
  assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());

  // 3. Server responds with 200 OK + 400 B + FIN in one datagram.
  step_net_and_server(&mut srv_engine, &srv_io, &mut handler);

  // 4. Owner receives response, puts inline Body::full into Reply (lock #4, wakes caller ONCE),
  //    parks (lock #5).
  assert!(owner.poll(&mut ocx, PollMode::Running).is_pending());
  assert_eq!(
    caller_wakes.load(Ordering::Acquire),
    1,
    "caller must be woken exactly once"
  );

  // 5. Caller takes answer from Reply (lock #6).
  let Poll::Ready(Ok(resp)) = Pin::new(&mut fut).poll(&mut caller_cx) else {
    panic!("small exchange must resolve");
  };
  let locks = COUNTING_LOCKS.load(Ordering::SeqCst);
  assert_eq!(
    locks, 6,
    "small GET + 400 B response must take exactly 6 locks, got {locks}"
  );
  assert_eq!(resp.status(), StatusCode::OK);
  // Verify NO InboundCell was created (inline Known body!).
  let BodyParts::Known { data, trailers } = resp.into_body().into_parts() else {
    panic!("small complete answer must travel inline without InboundCell");
  };
  assert_eq!(data.len(), 400);
  assert!(trailers.is_none());
  assert_eq!(caller_wakes.load(Ordering::Acquire), 1);

  drop(handle);
  owner.finish(false);
}

// ============================================================================
// 6. a_reader_that_stops
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_reader_that_stops() {
  const BIG_BODY: usize = 512 * 1024;
  let pair = spawn_sim_pair(
    501,
    Limits::client()
      .with_body_buffer(16 * 1024)
      .with_stream_window(32 * 1024)
      .with_connection_window(4 * 1024 * 1024),
    Timeouts::client().with_body(None),
    Limits::server()
      .with_max_request_streams(128)
      .with_send_window(4 * 1024 * 1024),
    Timeouts::server().with_write(None),
    false,
    |_eng, _key, req, _now| {
      let path = req.head().path_and_query();
      if path == "/slow" {
        let chunks: Vec<Bytes> = (0..(BIG_BODY / 16_384))
          .map(|i| Bytes::from(vec![(i % 251) as u8; 16_384]))
          .collect();
        ServerAction::Respond {
          status: StatusCode::OK,
          content_length: BodyLength::Exact(BIG_BODY as u64),
          chunks,
          trailers: None,
          stop_reading: false,
          close_conn_after: None,
        }
      } else {
        ServerAction::Respond {
          status: StatusCode::OK,
          content_length: BodyLength::Exact(256),
          chunks: vec![Bytes::from(vec![0x55; 256])],
          trailers: None,
          stop_reading: false,
          close_conn_after: None,
        }
      }
    },
  )
  .await;

  // Start the slow reader and stop reading immediately after receiving the response head.
  let slow_resp = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/slow").unwrap()),
  )
  .await
  .unwrap();
  let mut slow_body = slow_resp.into_body();

  // Wait so QUIC fills the stream window + body_buffer and stops reading.
  ::tokio::time::sleep(Duration::from_millis(200)).await;
  let bytes_while_stopped = pair.conn.stats().body_in();
  assert!(
    bytes_while_stopped < BIG_BODY as u64,
    "engine must stop reading when reader stops (read {bytes_while_stopped} / {BIG_BODY})"
  );

  // 99 other streams must complete cleanly while the 1 reader is stopped!
  let mut others = Vec::new();
  for i in 0..99 {
    let c = pair.conn.clone();
    others.push(::tokio::spawn(async move {
      let resp = c
        .send_request(Request::get(&format!("https://localhost/fast/{i}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let b = resp.into_body().collect(1024).await.unwrap();
      assert_eq!(b.len(), 256);
    }));
  }
  for h in others {
    bounded(h).await.unwrap();
  }

  // Now resume the stopped reader: all 512 KiB must arrive cleanly with a single Room wakeup.
  assert_eq!(pair.conn.test_room_commands(), 0);
  let first = bounded(slow_body.data()).await.unwrap().unwrap();
  assert!(!first.is_empty());
  let mut got = first.to_vec();
  while let Some(chunk) = bounded(slow_body.data()).await {
    got.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(got.len(), BIG_BODY);
  assert!(
    pair.conn.test_room_commands() >= 1,
    "stopped reader must send Room when resuming"
  );

  pair.shutdown_all().await;
}

// ============================================================================
// 7. a_reader_that_keeps_up_never_wakes_the_owner
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_reader_that_keeps_up_never_wakes_the_owner() {
  const SIZE: usize = 50 * 1024 * 1024;
  // Large body_buffer so an actively draining reader never fills the cell to 0 room.
  let pair = spawn_sim_pair(
    601,
    Limits::client()
      .with_body_buffer(2 * 1024 * 1024)
      .with_stream_window(4 * 1024 * 1024)
      .with_connection_window(8 * 1024 * 1024),
    Timeouts::client(),
    Limits::server().with_send_window(8 * 1024 * 1024),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| {
      let chunk = Bytes::from(vec![0x77; 64 * 1024]);
      let chunks = vec![chunk; SIZE / (64 * 1024)];
      ServerAction::Respond {
        status: StatusCode::OK,
        content_length: BodyLength::Exact(SIZE as u64),
        chunks,
        trailers: None,
        stop_reading: false,
        close_conn_after: None,
      }
    },
  )
  .await;

  let resp = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/50mb").unwrap()),
  )
  .await
  .unwrap();
  let mut body = resp.into_body();
  let mut total = 0usize;
  while let Some(chunk) = bounded(body.data()).await {
    total += chunk.unwrap().len();
  }
  assert_eq!(total, SIZE);
  assert_eq!(
    pair.conn.test_room_commands(),
    0,
    "a reader that keeps up must never wake the owner with Room"
  );

  pair.shutdown_all().await;
}

// ============================================================================
// 8. collect_wakes_twice
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn collect_wakes_twice() {
  const N: usize = 500_000;
  let pair = spawn_sim_pair(
    701,
    Limits::client().with_stream_window(2 * 1024 * 1024),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |_eng, _key, req, _now| {
      let with_cl = !req.head().path_and_query().contains("nocl");
      let payload: Vec<u8> = (0..N).map(|i| (i % 251) as u8).collect();
      let chunks: Vec<Bytes> = payload
        .chunks(32 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
      ServerAction::Respond {
        status: StatusCode::OK,
        content_length: if with_cl {
          BodyLength::Exact(N as u64)
        } else {
          BodyLength::Unknown
        },
        chunks,
        trailers: None,
        stop_reading: false,
        close_conn_after: None,
      }
    },
  )
  .await;

  // Measure caller wakeups across send_request + body.collect(N + 1):
  // Wakeup 1: head ready. Wakeup 2: collected vector ready.
  let (waker, wakes) = counting_waker();
  let mut cx = Context::from_waker(&waker);
  let mut send_fut = Box::pin(
    pair
      .conn
      .send_request(Request::get("https://localhost/500k").unwrap()),
  );
  let resp = loop {
    if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
      break res.unwrap();
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  };
  drop(send_fut);
  let wakes_after_head = wakes.load(Ordering::Acquire);
  assert_eq!(wakes_after_head, 1, "head must wake caller once");

  let mut collect_fut = core::pin::pin!(resp.into_body().collect(N + 1));
  let vec = loop {
    if let Poll::Ready(res) = collect_fut.as_mut().poll(&mut cx) {
      break res.unwrap();
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  };
  assert_eq!(vec.len(), N);
  assert_eq!(
    vec.capacity(),
    N,
    "collected vector must be allocated once at exact content-length without growing"
  );
  let total_wakes = wakes.load(Ordering::Acquire);
  assert_eq!(
    total_wakes, 2,
    "collect of 500 KB must wake caller twice (head + end), got {total_wakes}"
  );

  // Exact limit checks at n - 1, n, n + 1 (both with and without content-length).
  for suffix in ["cl", "nocl"] {
    for (limit, expect_ok) in [(N - 1, false), (N, true), (N + 1, true)] {
      let resp = bounded(
        pair
          .conn
          .send_request(Request::get(&format!("https://localhost/500k-{suffix}")).unwrap()),
      )
      .await
      .unwrap();
      let res = bounded(resp.into_body().collect(limit)).await;
      if expect_ok {
        assert_eq!(res.unwrap().len(), N);
      } else {
        let err = res.expect_err("limit n - 1 must fail");
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Collect));
      }
    }
  }

  pair.shutdown_all().await;
}

// ============================================================================
// 9. a_length_is_only_a_word
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_length_is_only_a_word() {
  const ONE_GIB: u64 = 1024 * 1024 * 1024;
  const TWO_GIB: usize = 2 * 1024 * 1024 * 1024;
  const STREAM_WIN: u64 = 64 * 1024;

  let pair = spawn_sim_pair(
    801,
    Limits::client()
      .with_stream_window(STREAM_WIN)
      .with_connection_window(8 * 1024 * 1024),
    Timeouts::client().with_body(None),
    Limits::server().with_max_request_streams(128),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| ServerAction::HeadThenHold {
      head: ResponseHead::new(StatusCode::OK),
      length: BodyLength::Exact(ONE_GIB),
      initial: Vec::new(),
      read_body: false,
    },
  )
  .await;

  // 100 answers announce 1 GiB each and send nothing.
  // Collecting with limit 2 GiB must cap each upfront reserve at stream_window (64 KiB -> ~6.4 MiB total),
  // never 100 GiB.
  let mut tasks = Vec::new();
  for i in 0..100 {
    let c = pair.conn.clone();
    tasks.push(::tokio::spawn(async move {
      let resp = c
        .send_request(Request::get(&format!("https://localhost/lie/{i}")).unwrap())
        .await
        .unwrap();
      resp.into_body().collect(TWO_GIB).await
    }));
  }
  ::tokio::time::sleep(Duration::from_millis(200)).await;
  // Close cleanly so all 100 collectors return (having allocated at most stream_window each).
  pair.conn.shutdown();
  for t in tasks {
    let res = bounded(t).await.unwrap();
    assert!(res.is_err());
  }

  pair.shutdown_all().await;
}

// ============================================================================
// 10 & 11. a_channel_moves_by_itself, a_source_moves_with_its_reader
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_channel_moves_by_itself() {
  const TEN_MB: usize = 10 * 1024 * 1024;
  let pair = spawn_sim_pair(
    901,
    Limits::client().with_send_window(4 * 1024 * 1024),
    Timeouts::client().with_body(None),
    Limits::server()
      .with_stream_window(4 * 1024 * 1024)
      .with_connection_window(8 * 1024 * 1024)
      .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| ServerAction::AnswerEarly {
      body: Bytes::from(vec![b'a'; 32 * 1024]),
      stop_reading: false,
      read_body: true,
    },
  )
  .await;

  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = Request::post("https://localhost/ch-10mb")
    .unwrap()
    .with_body(req_body);
  let resp = bounded(pair.conn.send_request(req)).await.unwrap();
  // Hold response WITHOUT reading its body!
  let _held_resp = resp;

  let chunk = Bytes::from(vec![0x33; 64 * 1024]);
  for _ in 0..(TEN_MB / (64 * 1024)) {
    bounded(tx.send(chunk.clone())).await.unwrap();
  }
  tx.finish(None);

  // Wait until server receives all 10 MB even though nobody read `_held_resp`.
  bounded(async {
    loop {
      if pair
        .received_bodies
        .lock()
        .unwrap()
        .get("/ch-10mb")
        .is_some_and(|(b, _, clean)| b.len() == TEN_MB && *clean)
      {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await;

  drop(_held_resp);
  pair.shutdown_all().await;
}

#[::tokio::test(start_paused = true)]
async fn a_source_moves_with_its_reader() {
  const TEN_MB: usize = 10 * 1024 * 1024;
  let pair = spawn_sim_pair(
    902,
    Limits::client().with_send_window(4 * 1024 * 1024),
    Timeouts::client().with_body(None),
    Limits::server()
      .with_stream_window(4 * 1024 * 1024)
      .with_connection_window(8 * 1024 * 1024)
      .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| ServerAction::HeadThenHold {
      head: ResponseHead::new(StatusCode::OK),
      length: BodyLength::Unknown,
      initial: vec![Bytes::from(vec![b'b'; 32 * 1024])],
      read_body: true,
    },
  )
  .await;

  let produced = Arc::new(AtomicUsize::new(0));
  struct TrackedSource {
    remaining: usize,
    produced: Arc<AtomicUsize>,
  }
  impl BodySource for TrackedSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.remaining == 0 {
        return Poll::Ready(None);
      }
      let n = self.remaining.min(64 * 1024);
      self.remaining -= n;
      self.produced.fetch_add(n, Ordering::AcqRel);
      Poll::Ready(Some(Ok(Bytes::from(vec![0x44; n]))))
    }
  }

  let src = TrackedSource {
    remaining: TEN_MB,
    produced: produced.clone(),
  };
  let req = Request::post("https://localhost/src-10mb")
    .unwrap()
    .with_body(Body::from_source(Box::new(src)));
  let resp = bounded(pair.conn.send_request(req)).await.unwrap();
  let mut body = resp.into_body();

  // While nobody polls `body`, the source stops moving!
  ::tokio::time::sleep(Duration::from_millis(200)).await;
  let paused_at = produced.load(Ordering::Acquire);
  assert!(
    paused_at < TEN_MB,
    "BodySource must stop moving while nobody polls the response body (produced {paused_at})"
  );
  ::tokio::time::sleep(Duration::from_millis(200)).await;
  assert_eq!(
    produced.load(Ordering::Acquire),
    paused_at,
    "BodySource must not advance while response body is unpolled"
  );

  // Polling the response body drives the pump until all 10 MB arrive at the server!
  let (w, _) = counting_waker();
  let mut cx = Context::from_waker(&w);
  bounded(async {
    loop {
      let _ = body.poll_data(&mut cx);
      if pair
        .received_bodies
        .lock()
        .unwrap()
        .get("/src-10mb")
        .is_some_and(|(b, _, clean)| b.len() == TEN_MB && *clean)
      {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
  })
  .await;
  assert_eq!(produced.load(Ordering::Acquire), TEN_MB);

  drop(body);
  pair.shutdown_all().await;
}

// ============================================================================
// 12 & 13. a_source_that_fails, a_sender_that_is_dropped
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_source_that_fails() {
  // Case A: normal upload fails mid-way -> H3_REQUEST_CANCELLED, BodySource, never clean end.
  // Case B: 32 KiB waiting and server's window shut with Wait::Write off -> reset goes in SAME round.
  for shut_window in [false, true] {
    let s_limits = if shut_window {
      Limits::server()
        .with_stream_window(16 * 1024)
        .with_connection_window(128 * 1024)
    } else {
      Limits::server()
    };
    let pair = spawn_sim_pair(
      1001 + u64::from(shut_window),
      Limits::client(),
      Timeouts::client().with_write(None),
      s_limits,
      Timeouts::server(),
      false,
      move |_eng, _key, _req, _now| ServerAction::Hold {
        read_body: !shut_window,
      },
    )
    .await;

    let fail_now = Arc::new(AtomicBool::new(!shut_window));
    let fail_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
    struct FailingSource {
      sent_chunks: usize,
      fail_now: Arc<AtomicBool>,
      waker_slot: Arc<Mutex<Option<Waker>>>,
    }
    impl BodySource for FailingSource {
      fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
        if self.sent_chunks < 4 {
          self.sent_chunks += 1;
          return Poll::Ready(Some(Ok(Bytes::from(vec![0x99; 16 * 1024]))));
        }
        if self.fail_now.load(Ordering::Acquire) {
          return Poll::Ready(Some(Err(Error::new(ErrorKind::Io, RetryClass::Unknown))));
        }
        *self.waker_slot.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
      }
    }

    let src = FailingSource {
      sent_chunks: 0,
      fail_now: fail_now.clone(),
      waker_slot: fail_waker.clone(),
    };
    let req = Request::post("https://localhost/fail-src")
      .unwrap()
      .with_limit_for(Wait::Write, None)
      .with_body(Body::from_source(Box::new(src)));
    let task = ::tokio::spawn({
      let c = pair.conn.clone();
      async move { c.send_request(req).await }
    });

    if shut_window {
      // Wait for 32+ KiB to queue behind the shut server window so `wants == false`.
      ::tokio::time::sleep(Duration::from_millis(100)).await;
      fail_now.store(true, Ordering::Release);
      if let Some(w) = fail_waker.lock().unwrap().take() {
        w.wake();
      }
    }

    let (err, returned_req) = bounded(task)
      .await
      .unwrap()
      .expect_err("must fail")
      .into_parts();
    assert_eq!(err.kind(), ErrorKind::BodySource);
    assert!(returned_req.is_none());

    ::tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(pair.active_streams.load(Ordering::Acquire), 0);
    if let Some((_, _, clean)) = pair.received_bodies.lock().unwrap().get("/fail-src") {
      assert!(
        !clean,
        "failed source must never produce a clean end at server"
      );
    }

    pair.shutdown_all().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn a_sender_that_is_dropped() {
  for shut_window in [false, true] {
    let s_limits = if shut_window {
      Limits::server()
        .with_stream_window(16 * 1024)
        .with_connection_window(128 * 1024)
    } else {
      Limits::server()
    };
    let pair = spawn_sim_pair(
      1101 + u64::from(shut_window),
      Limits::client(),
      Timeouts::client().with_write(None),
      s_limits,
      Timeouts::server(),
      false,
      move |_eng, _key, _req, _now| ServerAction::Hold {
        read_body: !shut_window,
      },
    )
    .await;

    let (mut tx, body) = Body::channel(64 * 1024);
    let req = Request::post("https://localhost/drop-sender")
      .unwrap()
      .with_limit_for(Wait::Write, None)
      .with_body(body);
    let task = ::tokio::spawn({
      let c = pair.conn.clone();
      async move { c.send_request(req).await }
    });

    for _ in 0..4 {
      bounded(tx.send(Bytes::from(vec![0x88; 16 * 1024])))
        .await
        .unwrap();
    }
    if shut_window {
      // Let engine queue >= 32 KiB behind the shut server window so `wants == false` and
      // `poll_failed` must detect the dropped sender immediately without Wait::Write.
      ::tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(tx);

    let (err, _) = bounded(task)
      .await
      .unwrap()
      .expect_err("must fail")
      .into_parts();
    assert_eq!(err.kind(), ErrorKind::BodySource);

    ::tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(pair.active_streams.load(Ordering::Acquire), 0);
    if let Some((_, _, clean)) = pair.received_bodies.lock().unwrap().get("/drop-sender") {
      assert!(
        !clean,
        "dropped sender must never produce a clean end at server"
      );
    }

    pair.shutdown_all().await;
  }
}

// ============================================================================
// 14. the_answer_comes_first
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_answer_comes_first() {
  for with_stop_sending in [true, false] {
    let pair = spawn_sim_pair(
      1201 + u64::from(with_stop_sending),
      Limits::client(),
      Timeouts::client(),
      Limits::server(),
      Timeouts::server(),
      false,
      move |_eng, _key, _req, _now| ServerAction::AnswerEarly {
        body: Bytes::copy_from_slice(b"early-final-answer"),
        stop_reading: with_stop_sending,
        read_body: !with_stop_sending,
      },
    )
    .await;

    let (mut tx, body) = Body::channel(32 * 1024);
    let req = Request::post("https://localhost/early")
      .unwrap()
      .with_body(body);
    let resp = bounded(pair.conn.send_request(req)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ans = bounded(resp.into_body().collect(1024)).await.unwrap();
    assert_eq!(ans, b"early-final-answer");

    if with_stop_sending {
      // Server sent STOP_SENDING: `closed()` resolves!
      bounded(tx.closed()).await;
    } else {
      // Server did NOT send STOP_SENDING: upload continues to completion behind the complete answer!
      for _ in 0..4 {
        bounded(tx.send(Bytes::from(vec![b'u'; 8192])))
          .await
          .unwrap();
      }
      tx.finish(None);
      bounded(async {
        loop {
          if pair
            .received_bodies
            .lock()
            .unwrap()
            .get("/early")
            .is_some_and(|(b, _, clean)| b.len() == 4 * 8192 && *clean)
          {
            break;
          }
          ::tokio::time::sleep(Duration::from_millis(10)).await;
        }
      })
      .await;
    }

    pair.shutdown_all().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn last_handle_drops_behind_finish_with_trailers() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(
    &certs,
    Limits::server()
      .with_stream_window(16 * 1024)
      .with_connection_window(128 * 1024),
    Timeouts::server(),
  );
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(1203, start);
  let server_addr = sim_addr(12, 443);
  let client_addr = sim_addr(13, 21_203);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), server_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _active_streams, received_bodies) =
    ScriptedServer::new(|_eng, _key, _req, _now| ServerAction::AnswerEarly {
      body: Bytes::copy_from_slice(b"early-final"),
      stop_reading: false,
      read_body: true,
    });
  let order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
  let order_srv = order.clone();
  let recv_srv = received_bodies.clone();
  let mut req_recorded = false;
  let srv_owner =
    Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |eng, ev, now| {
      handler.on_event(eng, ev, now);
      if !req_recorded
        && recv_srv
          .lock()
          .unwrap()
          .get("/early-drop")
          .is_some_and(|(_, _, clean)| *clean)
      {
        req_recorded = true;
        order_srv.lock().unwrap().push("request_complete");
      }
      if matches!(ev, Event::Closed(..)) {
        order_srv.lock().unwrap().push("conn_closed");
      }
    });
  let server_stop = Arc::new(AtomicBool::new(false));
  let server_task = ::tokio::spawn(ServerTask::new(srv_owner, server_stop.clone()));

  let cli_io = SimSocket::bind(world.clone(), client_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    server_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .expect("handshake succeeds");
  let driver_task = ::tokio::spawn(driver);

  let (mut tx, body) = Body::channel(64 * 1024);
  let req = Request::post("https://localhost/early-drop")
    .unwrap()
    .with_body(body);
  let resp = bounded(conn.send_request(req)).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let ans = bounded(resp.into_body().collect(1024)).await.unwrap();
  assert_eq!(ans, b"early-final");

  let mut expected = Vec::with_capacity(4 * 8_192);
  for i in 0..4usize {
    let chunk = vec![(i as u8).wrapping_add(b'a'); 8_192];
    expected.extend_from_slice(&chunk);
    bounded(tx.send(Bytes::from(chunk))).await.unwrap();
  }
  let mut trailers = Fields::new();
  trailers.append("x-checksum", "sha-ok").unwrap();
  tx.finish(Some(trailers));
  // Drop the last ClientConnection handle directly behind finish.
  drop(conn);

  bounded(driver_task)
    .await
    .unwrap()
    .expect("connection closes cleanly once released upload finishes");

  // Wait for the peer to observe the connection close behind the completed upload.
  bounded(async {
    loop {
      if order.lock().unwrap().contains(&"conn_closed") {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
  })
  .await;

  let guard = received_bodies.lock().unwrap();
  let (got_body, got_trailers, got_clean) = guard
    .get("/early-drop")
    .expect("server must receive request stream");
  assert_eq!(got_body, &expected);
  assert_eq!(
    got_trailers.as_ref().and_then(|f| f.get("x-checksum")),
    Some(b"sha-ok".as_slice())
  );
  assert!(*got_clean, "server must observe clean FIN");
  drop(guard);

  assert_eq!(
    order.lock().unwrap().as_slice(),
    &["request_complete", "conn_closed"],
    "connection must close only after the server received every octet, trailers, and FIN"
  );

  server_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  server_task.abort();
  pump_task.abort();
}

// ============================================================================
// 15. the_request_comes_back
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_request_comes_back() {
  fn build_rich_request(body: Body) -> Request {
    let mut req = Request::put("https://localhost/rich?a=1")
      .unwrap()
      .with_field("x-normal", "val1")
      .unwrap()
      .with_field("authorization", "secret-token")
      .unwrap()
      .with_idempotent(true)
      .with_retry(false)
      .with_lane(Lane::Urgent)
      .with_expect_continue(true)
      .with_priority(Priority::new(2, true).unwrap())
      .with_limit_for(Wait::Body, Some(Duration::from_secs(7)))
      .with_max_body(Some(4096))
      .with_body(body);
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("authorization")
      .unwrap();
    req
  }

  fn assert_rich_request(req: Request, expect_known: Option<(&[u8], Option<&str>)>) {
    assert_eq!(req.head().method(), &Method::PUT);
    assert_eq!(req.head().path_and_query(), "/rich?a=1");
    assert_eq!(
      req.head().fields().get("x-normal"),
      Some(b"val1".as_slice())
    );
    let auth = req
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "authorization")
      .unwrap();
    assert_eq!(auth.value(), b"secret-token");
    assert!(
      auth.is_sensitive(),
      "sensitive mark must survive round-trip"
    );
    assert!(req.options().is_idempotent());
    assert!(!req.options().retries());
    assert_eq!(req.options().lane(), Lane::Urgent);
    assert!(req.options().expects_continue());
    assert_eq!(
      req.options().priority(),
      Some(Priority::new(2, true).unwrap())
    );
    assert_eq!(
      req.options().limit_for(Wait::Body),
      Some(Some(Duration::from_secs(7)))
    );
    assert_eq!(req.options().max_body(), Some(Some(4096)));

    if let Some((expected_data, expected_tr)) = expect_known {
      let BodyParts::Known { data, trailers } = req.into_body().into_parts() else {
        panic!("expected Known body back");
      };
      assert_eq!(&data[..], expected_data);
      assert_eq!(
        trailers.as_ref().and_then(|t| t.get("x-tr")),
        expected_tr.map(str::as_bytes)
      );
    }
  }

  let pair = spawn_sim_pair(
    1301,
    Limits::client().with_max_queued(2),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |_eng, _key, req, _now| {
      let path = req.head().path_and_query();
      if path.contains("reject") {
        return ServerAction::Reset(Code::REQUEST_REJECTED);
      }
      if path.contains("fallback") {
        return ServerAction::Reset(Code::VERSION_FALLBACK);
      }
      ServerAction::Hold { read_body: true }
    },
  )
  .await;

  // 1. InvalidMessage (`protocol()` set via `with_upgrade`) -> returns request whole (Known & Source).
  {
    let mut tr = Fields::new();
    tr.append("x-tr", "k1").unwrap();
    let req = build_rich_request(Body::full_with_trailers(
      Bytes::copy_from_slice(b"hello"),
      tr,
    ))
    .with_upgrade("websocket")
    .unwrap();
    let (e, back) = bounded(pair.conn.send_request(req))
      .await
      .expect_err("upgrade refused")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::InvalidMessage);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert_rich_request(*back.unwrap(), Some((b"hello", Some("k1"))));
  }

  // 2. Engine past-deadline refusal -> returns Known and Channel request whole!
  {
    let mut tr = Fields::new();
    tr.append("x-tr", "k2").unwrap();
    let req = build_rich_request(Body::full_with_trailers(
      Bytes::copy_from_slice(b"world"),
      tr,
    ));
    let past = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() - Duration::from_secs(1);
    let (e, back) = bounded(pair.conn.send_request_until(req, Some(past)))
      .await
      .expect_err("past deadline")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert_rich_request(*back.unwrap(), Some((b"world", Some("k2"))));
  }
  {
    let (mut tx, body) = Body::channel(4096);
    tx.send(Bytes::copy_from_slice(b"ch-data")).await.unwrap();
    tx.finish(None);
    let req = build_rich_request(body);
    let past = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() - Duration::from_secs(1);
    let (e, back) = bounded(pair.conn.send_request_until(req, Some(past)))
      .await
      .expect_err("past deadline channel")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    let back = *back.unwrap();
    assert_eq!(back.head().method(), &Method::PUT);
    let bytes = bounded(back.into_body().collect(1024)).await.unwrap();
    assert_eq!(bytes, b"ch-data");
  }

  // 3. Server H3_REQUEST_REJECTED on Known body -> returns request whole; on Channel AFTER chunk -> None.
  {
    let req = Request::post("https://localhost/reject")
      .unwrap()
      .with_body(b"retry-me".as_slice());
    let (e, back) = bounded(pair.conn.send_request(req))
      .await
      .expect_err("rejected")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Reset);
    assert_eq!(e.code(), Some(Code::REQUEST_REJECTED.get()));
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    let back = *back.unwrap();
    let BodyParts::Known { data, .. } = back.into_body().into_parts() else {
      panic!("expected Known body back");
    };
    assert_eq!(&data[..], b"retry-me");
  }
  {
    // Channel with a chunk already taken -> after reset, request does NOT come back (`None`).
    let (mut tx, body) = Body::channel(4096);
    tx.send(Bytes::copy_from_slice(b"already-sent"))
      .await
      .unwrap();
    let req = Request::post("https://localhost/reject")
      .unwrap()
      .with_body(body);
    let (e, back) = bounded(pair.conn.send_request(req))
      .await
      .expect_err("rejected after chunk")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::Reset);
    assert!(
      back.is_none(),
      "channel with chunk taken must not return request"
    );
    drop(tx);
  }

  // 4. After shutdown (inbox Closed) -> Source returns WHOLE too!
  pair.conn.shutdown();
  let _ = bounded(pair.driver_task).await;
  {
    let src = VecBodySource::from_chunks(vec![Bytes::copy_from_slice(b"src-ok")], None, true);
    let req = build_rich_request(Body::from_source(Box::new(src)));
    let (e, back) = bounded(pair.conn.send_request(req))
      .await
      .expect_err("closed")
      .into_parts();
    assert_eq!(e.kind(), ErrorKind::ShutDown);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    let back = *back.unwrap();
    assert_eq!(back.head().method(), &Method::PUT);
    let bytes = bounded(back.into_body().collect(1024)).await.unwrap();
    assert_eq!(bytes, b"src-ok");
  }

  pair.server_stop.store(true, Ordering::Release);
  pair.pump_stop.store(true, Ordering::Release);
  pair.server_task.abort();
  pair.pump_task.abort();
}

// ============================================================================
// 16. a_request_that_comes_too_late
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_request_that_comes_too_late() {
  // 1. After GOAWAY: `Closed` with `0x0100`, `Unprocessed`, with request.
  {
    let pair = spawn_sim_pair(
      1401,
      Limits::client(),
      Timeouts::client(),
      Limits::server(),
      Timeouts::server(),
      false,
      |_eng, _key, req, _now| {
        if req.head().path_and_query() == "/goaway" {
          ServerAction::GoAwayAndReset(Code::REQUEST_REJECTED)
        } else {
          ServerAction::Hold { read_body: true }
        }
      },
    )
    .await;

    // Keep one stream open so connection stays in Draining after GOAWAY.
    let _hold = ::tokio::spawn({
      let c = pair.conn.clone();
      async move {
        c.send_request(Request::get("https://localhost/keep").unwrap())
          .await
      }
    });
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/goaway").unwrap()),
    )
    .await;
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    let (e, req) = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-goaway").unwrap()),
    )
    .await
    .expect_err("refused after GOAWAY")
    .into_parts();
    assert_eq!(e.kind(), ErrorKind::Closed);
    assert_eq!(e.code(), Some(Code::NO_ERROR.get()));
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(req.is_some());

    pair.shutdown_all().await;
  }

  // 2. After peer close with 0x0110 (`H3_VERSION_FALLBACK`): `OtherVersion`, `Unprocessed`, with request.
  {
    let pair = spawn_sim_pair(
      1402,
      Limits::client(),
      Timeouts::client(),
      Limits::server(),
      Timeouts::server(),
      false,
      |_eng, _key, _req, _now| ServerAction::Respond {
        status: StatusCode::OK,
        content_length: BodyLength::Exact(0),
        chunks: Vec::new(),
        trailers: None,
        stop_reading: false,
        close_conn_after: Some(Code::VERSION_FALLBACK),
      },
    )
    .await;

    let _ = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/trigger-fallback").unwrap()),
    )
    .await;
    let _ = bounded(pair.driver_task).await;

    // Driver has ended and handle is kept: request gets OtherVersion, Unprocessed, with request!
    let (e, req) = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-fallback").unwrap()),
    )
    .await
    .expect_err("refused after 0x0110")
    .into_parts();
    assert_eq!(e.kind(), ErrorKind::OtherVersion);
    assert_eq!(e.code(), Some(Code::VERSION_FALLBACK.get()));
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(req.is_some());

    pair.server_stop.store(true, Ordering::Release);
    pair.pump_stop.store(true, Ordering::Release);
    pair.server_task.abort();
    pair.pump_task.abort();
  }

  // 3. After `shutdown` (both while draining and after driver ended and handle is kept): `ShutDown`, `Unprocessed`, with request.
  {
    let pair = spawn_sim_pair(
      1403,
      Limits::client(),
      Timeouts::client(),
      Limits::server(),
      Timeouts::server(),
      false,
      |_eng, _key, _req, _now| ServerAction::Hold { read_body: true },
    )
    .await;

    let _hold = ::tokio::spawn({
      let c = pair.conn.clone();
      async move {
        c.send_request(Request::get("https://localhost/keep").unwrap())
          .await
      }
    });
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    pair.conn.shutdown();
    ::tokio::time::sleep(Duration::from_millis(10)).await;

    let (e, req) = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-shutdown-1").unwrap()),
    )
    .await
    .expect_err("refused while draining")
    .into_parts();
    assert_eq!(e.kind(), ErrorKind::ShutDown);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(req.is_some());

    // Wait for driver to finish, keep handle, send another request.
    let _ = bounded(pair.driver_task).await;
    let (e, req) = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-shutdown-2").unwrap()),
    )
    .await
    .expect_err("refused after driver ended")
    .into_parts();
    assert_eq!(e.kind(), ErrorKind::ShutDown);
    assert_eq!(e.retry_class(), RetryClass::Unprocessed);
    assert!(req.is_some());

    pair.server_stop.store(true, Ordering::Release);
    pair.pump_stop.store(true, Ordering::Release);
    pair.server_task.abort();
    pair.pump_task.abort();
  }
}

// ============================================================================
// 17. a_held_cell
// ============================================================================

struct CellHoldGate {
  armed: AtomicBool,
  entered: Mutex<bool>,
  entered_cv: Condvar,
  release: Mutex<bool>,
  release_cv: Condvar,
}

static HELD_CELL_GATE: std::sync::OnceLock<CellHoldGate> = std::sync::OnceLock::new();

fn held_cell_gate() -> &'static CellHoldGate {
  HELD_CELL_GATE.get_or_init(|| CellHoldGate {
    armed: AtomicBool::new(false),
    entered: Mutex::new(false),
    entered_cv: Condvar::new(),
    release: Mutex::new(false),
    release_cv: Condvar::new(),
  })
}

#[::tokio::test]
async fn a_held_cell() {
  // Custom `Sharing` lock pauses ONE reader thread inside the cell's `Mutex` while `try_with`
  // immediately returns `None`, proving the owner serves 99 other streams without blocking.
  let gate = held_cell_gate();
  gate.armed.store(false, Ordering::Release);
  *gate.entered.lock().unwrap() = false;
  *gate.release.lock().unwrap() = false;

  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(
    &certs,
    Limits::server().with_max_request_streams(128),
    Timeouts::server(),
  );
  let start = Instant::now();
  let world = SimWorld::new(1501, start);
  let s_addr = sim_addr(50, 443);
  let c_addr = sim_addr(51, 20501);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let send_held_rest = Arc::new(AtomicBool::new(false));
  let send_held_rest_srv = send_held_rest.clone();
  let held_key_slot: Arc<Mutex<Option<StreamKey>>> = Arc::new(Mutex::new(None));
  let held_key_srv = held_key_slot.clone();

  let (mut handler, _, _) = ScriptedServer::new(move |_eng, key, req, _now| {
    if req.head().path_and_query() == "/held" {
      *held_key_srv.lock().unwrap() = Some(key);
      ServerAction::HeadThenHold {
        head: ResponseHead::new(StatusCode::OK),
        length: BodyLength::Unknown,
        initial: vec![Bytes::copy_from_slice(b"first")],
        read_body: false,
      }
    } else {
      ServerAction::Respond {
        status: StatusCode::OK,
        content_length: BodyLength::Exact(128),
        chunks: vec![Bytes::from(vec![0x66; 128])],
        trailers: None,
        stop_reading: false,
        close_conn_after: None,
      }
    }
  });
  let srv_owner =
    Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |eng, ev, now| {
      handler.on_event(eng, ev, now);
      if send_held_rest_srv.swap(false, Ordering::AcqRel)
        && let Some(k) = *held_key_slot.lock().unwrap()
      {
        let _ = eng.send(now, k, Bytes::copy_from_slice(b"-second"));
        let _ = eng.finish(now, k, None);
      }
    });
  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));

  struct HeldLock<T> {
    inner: Mutex<T>,
  }
  impl<T> Lock<T> for HeldLock<T> {
    fn new(value: T) -> Self {
      Self {
        inner: Mutex::new(value),
      }
    }
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
      let mut g = self.inner.lock().unwrap();
      let r = f(&mut g);
      // If armed on this reader thread, hold the mutex until released!
      let gate = held_cell_gate();
      if gate.armed.swap(false, Ordering::AcqRel) {
        {
          let mut e = gate.entered.lock().unwrap();
          *e = true;
          gate.entered_cv.notify_all();
        }
        let mut rel = gate.release.lock().unwrap();
        while !*rel {
          rel = gate.release_cv.wait(rel).unwrap();
        }
      }
      r
    }
    fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
      self.inner.try_lock().ok().map(|mut g| f(&mut g))
    }
  }
  enum HeldSharing {}
  impl Sharing for HeldSharing {
    type Ref<T: 'static> = Arc<T>;
    type Lock<T: 'static> = HeldLock<T>;
    type Flag = CountingFlag;
  }

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let mut cli_engine = Engine::<Client>::new(c_cfg.clone(), cli_io.may_fragment(), start).unwrap();
  let cid = cli_engine.connect(start, s_addr, SERVER_NAME).unwrap();
  let mut owner = Owner::<Client, SimUdp, HeldSharing>::new_client(cli_engine, cid, cli_io, c_cfg);

  // Handshake to Connected.
  let info = ::tokio::time::timeout(
    WALL_LIMIT,
    std::future::poll_fn(|cx| {
      match owner.poll(
        cx,
        PollMode::Connecting {
          local_addr: c_addr,
          peer: s_addr,
          peer_certificates: true,
        },
      ) {
        Poll::Ready(OwnerDone::Connected(info)) => Poll::Ready(info),
        Poll::Ready(OwnerDone::Closed(res)) => panic!("handshake failed: {res:?}"),
        Poll::Pending => Poll::Pending,
      }
    }),
  )
  .await
  .unwrap();

  let handle = Handle::<HeldSharing>::from_owner_hub(owner.hub().clone(), info);
  let owner_task = ::tokio::spawn(std::future::poll_fn(move |cx| {
    match owner.poll(cx, PollMode::Running) {
      Poll::Ready(_) => Poll::Ready(()),
      Poll::Pending => Poll::Pending,
    }
  }));

  // Open stream 0 ("/held"), read initial "first" chunk so cell exists.
  let resp = ::tokio::time::timeout(
    WALL_LIMIT,
    handle.send_request(Request::get("https://localhost/held").unwrap()),
  )
  .await
  .unwrap()
  .unwrap();
  let mut held_body = resp.into_body();
  let first = ::tokio::time::timeout(WALL_LIMIT, held_body.data())
    .await
    .unwrap()
    .unwrap()
    .unwrap();
  assert_eq!(&first[..], b"first");

  // Spawn a dedicated OS thread that takes the cell lock and pauses INSIDE the lock!
  gate.armed.store(true, Ordering::Release);
  let reader_thread = std::thread::spawn(move || {
    let rt = ::tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      let mut got = Vec::new();
      while let Some(c) = held_body.data().await {
        got.extend_from_slice(&c.unwrap());
      }
      got
    })
  });

  // Wait until the reader thread is definitely holding the cell's lock.
  ::tokio::task::spawn_blocking(|| {
    let gate = held_cell_gate();
    let mut e = gate.entered.lock().unwrap();
    while !*e {
      e = gate.entered_cv.wait(e).unwrap();
    }
  })
  .await
  .unwrap();

  // Trigger server to send "-second" + FIN to `/held` WHILE the cell lock is held,
  // AND serve 99 other streams cleanly!
  send_held_rest.store(true, Ordering::Release);
  let mut others = Vec::new();
  for i in 0..99 {
    let h = handle.clone();
    others.push(::tokio::spawn(async move {
      let r = h
        .send_request(Request::get(&format!("https://localhost/other/{i}")).unwrap())
        .await
        .unwrap();
      let b = r.into_body().collect(1024).await.unwrap();
      assert_eq!(b.len(), 128);
    }));
  }
  for t in others {
    ::tokio::time::timeout(WALL_LIMIT, t)
      .await
      .unwrap()
      .unwrap();
  }

  // Now release the held cell lock: the 100th stream must finish immediately!
  {
    let mut rel = gate.release.lock().unwrap();
    *rel = true;
    gate.release_cv.notify_all();
  }
  let rest = ::tokio::time::timeout(
    WALL_LIMIT,
    ::tokio::task::spawn_blocking(move || reader_thread.join().unwrap()),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(rest, b"-second");

  drop(handle);
  let _ = ::tokio::time::timeout(WALL_LIMIT, owner_task).await;
  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 18. late_bodies
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn late_bodies() {
  let body_timeout = Duration::from_secs(10);
  let pair = spawn_sim_pair(
    1601,
    Limits::client(),
    Timeouts::client()
      .with_body(Some(body_timeout))
      .with_idle(Some(Duration::from_secs(120))),
    Limits::server(),
    Timeouts::server().with_idle(Some(Duration::from_secs(120))),
    false,
    |_eng, _key, _req, _now| ServerAction::HeadThenHold {
      head: ResponseHead::new(StatusCode::OK),
      length: BodyLength::Unknown,
      initial: vec![Bytes::copy_from_slice(b"head-chunk")],
      read_body: false,
    },
  )
  .await;

  // 1. With a reader waiting immediately -> fails with Timeout(Body) at ~10 s.
  {
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-with-reader").unwrap()),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    assert_eq!(
      &bounded(body.data()).await.unwrap().unwrap()[..],
      b"head-chunk"
    );
    let t0 = ::tokio::time::Instant::now();
    let err = bounded(body.data())
      .await
      .unwrap()
      .expect_err("body timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    let elapsed = t0.elapsed();
    assert!(
      elapsed >= Duration::from_secs(9) && elapsed <= Duration::from_secs(12),
      "expected ~10s body timeout, took {elapsed:?}"
    );
  }

  // 2. Without a reader for 25 s (2.5x body_timeout) -> stays alive via wait_longer!
  //    Then reader starts waiting -> gets the FULL 10 s from when it started waiting!
  {
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-no-reader").unwrap()),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    assert_eq!(
      &bounded(body.data()).await.unwrap().unwrap()[..],
      b"head-chunk"
    );
    // Do not poll `body` for 25 s (> 2 * body_timeout).
    ::tokio::time::sleep(Duration::from_secs(25)).await;
    // Now start waiting: must NOT fail immediately, must wait full ~10 s!
    let t0 = ::tokio::time::Instant::now();
    let err = bounded(body.data())
      .await
      .unwrap()
      .expect_err("body timeout after read");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    let elapsed = t0.elapsed();
    assert!(
      elapsed >= Duration::from_secs(9) && elapsed <= Duration::from_secs(12),
      "expected full ~10s after starting to read, took {elapsed:?}"
    );
  }

  // 3. Reader waits half of the time (5 s), stops polling? Wait: "with one that has waited half of the time":
  //    Server stalls for 5 s with NO reader, then reader starts waiting -> when the original 10 s
  //    BodyLate fires 5 s later, reader has only waited 5 s (< 10 s), so owner calls wait_longer(t)
  //    and reader gets its remaining 5 s (total ~10 s of actual waiting)!
  {
    let resp = bounded(
      pair
        .conn
        .send_request(Request::get("https://localhost/late-half").unwrap()),
    )
    .await
    .unwrap();
    let mut body = resp.into_body();
    assert_eq!(
      &bounded(body.data()).await.unwrap().unwrap()[..],
      b"head-chunk"
    );
    ::tokio::time::sleep(Duration::from_secs(5)).await;
    let t0 = ::tokio::time::Instant::now();
    let err = bounded(body.data())
      .await
      .unwrap()
      .expect_err("body timeout after half wait");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    let elapsed = t0.elapsed();
    assert!(
      elapsed >= Duration::from_secs(9) && elapsed <= Duration::from_secs(12),
      "reader that began at 5s must still get full 10s (got {elapsed:?})"
    );
  }

  pair.shutdown_all().await;
}

// ============================================================================
// 19. an_answer_whose_connection_ends_behind_it
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_answer_whose_connection_ends_behind_it() {
  const SIZE: usize = 100 * 1024;
  const FIRST_PART: usize = 84 * 1024;
  let payload: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();

  for use_collect in [false, true] {
    let certs = make_certs();
    let c_cfg = make_client_config(
      &certs,
      Limits::client().with_body_buffer(16 * 1024),
      Timeouts::client(),
      None,
    );
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(1701 + u64::from(use_collect), start);
    let s_addr = sim_addr(58, 443);
    let c_addr = sim_addr(59, 20701 + u16::from(use_collect));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

    let (cmd_tx, mut cmd_rx) = ::tokio::sync::mpsc::unbounded_channel::<
      Box<dyn FnOnce(&mut Engine<Server>, Instant) + Send>,
    >();
    let stream_key: Arc<Mutex<Option<StreamKey>>> = Arc::new(Mutex::new(None));
    let stream_key_srv = stream_key.clone();
    let first_part = payload[..FIRST_PART].to_vec();
    let tail_part = payload[FIRST_PART..].to_vec();

    let srv_io = SimSocket::bind(world.clone(), s_addr);
    let mut srv_engine =
      Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
    let (mut handler, _, _) = ScriptedServer::new(move |_eng, key, _req, _now| {
      *stream_key_srv.lock().unwrap() = Some(key);
      let initial: Vec<Bytes> = first_part
        .chunks(16 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
      ServerAction::HeadThenHold {
        head: ResponseHead::new(StatusCode::OK),
        length: BodyLength::Exact(SIZE as u64),
        initial,
        read_body: false,
      }
    });
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = srv_stop.clone();
    let srv_task = ::tokio::spawn(async move {
      let mut rx_buf = vec![0u8; 65_535];
      let mut tx_buf = Vec::with_capacity(4096);
      while !srv_stop_c.load(Ordering::Acquire) {
        {
          let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
          while let Ok(f) = cmd_rx.try_recv() {
            f(&mut srv_engine, now);
          }
          let mut metas = [quinn_udp::RecvMeta::default()];
          let mut slices = [std::io::IoSliceMut::new(&mut rx_buf)];
          let mut ncx = Context::from_waker(Waker::noop());
          while let Poll::Ready(Ok(n)) = srv_io.poll_recv(&mut ncx, &mut slices, &mut metas) {
            if n == 0 {
              break;
            }
            let m = metas[0];
            let meta = crate::engine::RecvMeta::new(m.addr).with_stride(m.stride);
            srv_engine.handle_datagrams(now, &meta, &slices[0][..m.len]);
          }
          if srv_engine.poll_timeout().is_some_and(|at| at <= now) {
            srv_engine.handle_timeout(now);
          }
          while let Some(ev) = srv_engine.poll_event() {
            handler.on_event(&mut srv_engine, &ev, now);
          }
          while let Some(tx) = srv_engine.poll_transmit(now, 1, &mut tx_buf) {
            let utx = quinn_udp::Transmit {
              destination: tx.destination(),
              ecn: None,
              contents: &tx_buf,
              segment_size: tx.segment_size(),
              src_ip: tx.source_ip(),
            };
            let _ = srv_io.try_send(&utx);
          }
        }
        ::tokio::time::sleep(Duration::from_millis(1)).await;
      }
    });

    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();
    let driver_task = ::tokio::spawn(driver);

    // 1. Send GET and receive final head; slow reader does NOT read the body yet.
    //    First 16 KiB fills the cell (`is_stopped = true`); remaining 68 KiB buffers in QUIC.
    let resp = bounded(conn.send_request(Request::get("https://localhost/100kb-close").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Hold client RX so final 16 KiB + FIN + CONNECTION_CLOSE arrive in ONE batch!
    {
      let mut w = world.lock().unwrap();
      if let Some(slot) = w.endpoints.get_mut(&c_addr) {
        slot.hold_rx = true;
      }
    }
    let key = stream_key.lock().unwrap().expect("server accepted stream");
    let tail_bytes = Bytes::from(tail_part);
    cmd_tx
      .send(Box::new(move |eng, now| {
        let _ = eng.send(now, key, tail_bytes);
        let _ = eng.finish(now, key, None);
      }))
      .unwrap();
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    cmd_tx
      .send(Box::new(move |eng, now| {
        eng.abort(now, key.conn(), Code::NO_ERROR);
      }))
      .unwrap();
    ::tokio::time::sleep(Duration::from_millis(20)).await;

    // Release the entire batch (tail + FIN + CONNECTION_CLOSE) at once!
    let wake_cli = {
      let mut w = world.lock().unwrap();
      if let Some(slot) = w.endpoints.get_mut(&c_addr) {
        slot.hold_rx = false;
        slot.recv_waker.take()
      } else {
        None
      }
    };
    if let Some(wk) = wake_cli {
      wk.wake();
    }
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    // Connection has already ended behind the answer: a new request is refused `Unprocessed`.
    let (after_err, back) =
      bounded(conn.send_request(Request::get("https://localhost/after-close").unwrap()))
        .await
        .expect_err("connection already ended behind the answer")
        .into_parts();
    assert_eq!(after_err.kind(), ErrorKind::Closed);
    assert_eq!(after_err.code(), Some(Code::NO_ERROR.get()));
    assert_eq!(after_err.retry_class(), RetryClass::Unprocessed);
    assert!(back.is_some());

    // Now the slow reader reads the entire 100 KB whole!
    let got = if use_collect {
      bounded(resp.into_body().collect(SIZE + 1024))
        .await
        .unwrap()
    } else {
      let mut body = resp.into_body();
      let mut out = Vec::with_capacity(SIZE);
      while let Some(chunk) = bounded(body.data()).await {
        out.extend_from_slice(&chunk.unwrap());
      }
      out
    };
    assert_eq!(got.len(), SIZE);
    assert_eq!(got, payload);

    drop(conn);
    let _ = bounded(driver_task).await;
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }
}

// ============================================================================
// 20. the_last_handle_goes
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_last_handle_goes() {
  // Case 1: with an answer still under way (taking longer than drain timeout):
  // answer arrives whole, then the owner shuts down and ends cleanly (`Ok(())`).
  {
    let certs = make_certs();
    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client().with_drain(Some(Duration::from_millis(100))),
      None,
    );
    let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
    let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let world = SimWorld::new(1802, start);
    let s_addr = sim_addr(62, 443);
    let c_addr = sim_addr(63, 20802);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

    let srv_io = SimSocket::bind(world.clone(), s_addr);
    let srv_engine =
      Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
    let (mut h, _, _) = ScriptedServer::new(|_, _, _, _| ServerAction::Respond {
      status: StatusCode::OK,
      content_length: BodyLength::Exact(128 * 1024),
      chunks: vec![Bytes::from(vec![0x5a; 128 * 1024])],
      trailers: None,
      stop_reading: false,
      close_conn_after: None,
    });
    let srv_owner =
      Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |e, ev, t| {
        h.on_event(e, ev, t)
      });
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));

    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();
    let driver_task = ::tokio::spawn(driver);

    // Add 300 ms one-way latency (> 100 ms drain!) after handshake.
    world.lock().unwrap().set_plan(
      quic_sim::Plan::new().with_delay(Duration::from_millis(300)..Duration::from_millis(300)),
    );

    let resp = bounded(conn.send_request(Request::get("https://localhost/slow-drain").unwrap()))
      .await
      .unwrap();
    let body = resp.into_body();
    // Drop the last handle BEFORE reading the 128 KiB body (which takes > 300 ms > 100 ms drain)!
    drop(conn);
    ::tokio::time::sleep(Duration::from_millis(250)).await;
    let got = bounded(body.collect(256 * 1024)).await.unwrap();
    assert_eq!(got.len(), 128 * 1024);

    // Once the body completes, the owner immediately shuts down and ends cleanly (`Ok(())`).
    let res = bounded(driver_task).await.unwrap();
    assert!(
      res.is_ok(),
      "driver must close cleanly after last body finishes: {res:?}"
    );
    srv_stop.store(true, Ordering::Release);
    pump_stop.store(true, Ordering::Release);
    srv_task.abort();
    pump_task.abort();
  }

  // Case 2: without any open exchange -> closes at once cleanly (`Ok(())`).
  {
    let pair = spawn_sim_pair(
      1803,
      Limits::client(),
      Timeouts::client(),
      Limits::server(),
      Timeouts::server(),
      false,
      |_eng, _key, _req, _now| ServerAction::Hold { read_body: true },
    )
    .await;
    let t0 = ::tokio::time::Instant::now();
    drop(pair.conn);
    let res = bounded(pair.driver_task).await.unwrap();
    assert!(res.is_ok(), "clean close without open streams: {res:?}");
    assert!(
      t0.elapsed() < Duration::from_secs(2),
      "idle drop must shut down promptly"
    );
    pair.server_stop.store(true, Ordering::Release);
    pair.pump_stop.store(true, Ordering::Release);
    pair.server_task.abort();
    pair.pump_task.abort();
  }
}

// ============================================================================
// 21. the_types
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_types() {
  fn assert_send<T: Send>() {}
  fn assert_sync<T: Sync>() {}
  fn assert_debug<T: core::fmt::Debug>() {}

  assert_send::<ClientConnection>();
  assert_sync::<ClientConnection>();
  assert_debug::<ClientConnection>();
  assert_send::<ClientDriver<TokioUdp>>();
  assert_debug::<ClientDriver<TokioUdp>>();
  assert_send::<Connecting<TokioUdp>>();
  assert_debug::<Connecting<TokioUdp>>();
  assert_send::<Received<Client, Threads>>();

  assert!(
    core::mem::size_of::<Command<Client, Threads>>() <= 40,
    "Command<Client, Threads> is {} bytes (limit 40)",
    core::mem::size_of::<Command<Client, Threads>>()
  );

  // Marker test for Debug: no header value, URI path, or body leaks into Debug output.
  let secret = "SUPER_SECRET_H3_MARKER_991827";
  let pair = spawn_sim_pair(
    1901,
    Limits::client(),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| ServerAction::Hold { read_body: true },
  )
  .await;

  let req = Request::post(&format!("https://localhost/{secret}"))
    .unwrap()
    .with_field("x-secret", secret)
    .unwrap()
    .with_body(secret.as_bytes().to_vec())
    .with_upgrade("websocket")
    .unwrap();
  let send_err = bounded(pair.conn.send_request(req))
    .await
    .expect_err("upgrade refused");

  let dbg_conn = format!("{:?}", pair.conn);
  let dbg_err = format!("{:?}", send_err);
  assert!(
    !dbg_conn.contains(secret),
    "ClientConnection Debug leaked secret"
  );
  assert!(!dbg_err.contains(secret), "SendError Debug leaked secret");

  pair.shutdown_all().await;
}

// ============================================================================
// 22. open_requests_fail_on_closing_without_waiting_for_drain
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn open_requests_fail_on_closing_without_waiting_for_drain() {
  let certs = make_certs();
  let c_cfg = make_client_config(
    &certs,
    Limits::client(),
    Timeouts::client()
      .with_response_head(None)
      .with_body(None)
      .with_write(None),
    None,
  );
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(2201, start);
  // 500 ms one-way delay -> 1 s RTT -> QUIC 3*PTO draining lasts >= 3 s.
  world.lock().unwrap().set_plan(
    quic_sim::Plan::new().with_delay(Duration::from_millis(500)..Duration::from_millis(500)),
  );
  let s_addr = sim_addr(70, 443);
  let c_addr = sim_addr(71, 22201);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let (cmd_tx, mut cmd_rx) = ::tokio::sync::mpsc::unbounded_channel::<
    Box<dyn FnOnce(&mut Engine<Server>, Instant) + Send>,
  >();
  let srv_conn_id: Arc<Mutex<Option<crate::engine::ConnId>>> = Arc::new(Mutex::new(None));
  let srv_conn_id_c = srv_conn_id.clone();

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let mut srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _, _) = ScriptedServer::new(move |_eng, key, req, _now| {
    *srv_conn_id_c.lock().unwrap() = Some(key.conn());
    match req.head().path_and_query() {
      "/stream-data" | "/stream-collect" => ServerAction::HeadThenHold {
        head: ResponseHead::new(StatusCode::OK),
        length: BodyLength::Unknown,
        initial: vec![Bytes::copy_from_slice(b"part1")],
        read_body: false,
      },
      _ => ServerAction::Hold { read_body: false },
    }
  });

  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_stop_c = srv_stop.clone();
  let srv_task = ::tokio::spawn(async move {
    let mut rx_buf = vec![0u8; 65_535];
    let mut tx_buf = Vec::with_capacity(4096);
    while !srv_stop_c.load(Ordering::Acquire) {
      {
        let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
        while let Ok(f) = cmd_rx.try_recv() {
          f(&mut srv_engine, now);
        }
        let mut metas = [quinn_udp::RecvMeta::default()];
        let mut slices = [std::io::IoSliceMut::new(&mut rx_buf)];
        let mut ncx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(n)) = srv_io.poll_recv(&mut ncx, &mut slices, &mut metas) {
          if n == 0 {
            break;
          }
          let m = metas[0];
          let meta = crate::engine::RecvMeta::new(m.addr).with_stride(m.stride);
          srv_engine.handle_datagrams(now, &meta, &slices[0][..m.len]);
        }
        if srv_engine.poll_timeout().is_some_and(|at| at <= now) {
          srv_engine.handle_timeout(now);
        }
        while let Some(ev) = srv_engine.poll_event() {
          handler.on_event(&mut srv_engine, &ev, now);
        }
        while let Some(tx) = srv_engine.poll_transmit(now, 1, &mut tx_buf) {
          let utx = quinn_udp::Transmit {
            destination: tx.destination(),
            ecn: None,
            contents: &tx_buf,
            segment_size: tx.segment_size(),
            src_ip: tx.source_ip(),
          };
          let _ = srv_io.try_send(&utx);
        }
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
  });

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .unwrap();
  let driver_task = ::tokio::spawn(driver);

  // Open 4 active operations: waiting for head, streaming data, collecting body, and uploading.
  let data_resp =
    bounded(conn.send_request(Request::get("https://localhost/stream-data").unwrap()))
      .await
      .unwrap();
  let mut data_body = data_resp.into_body();
  let first_chunk = bounded(data_body.data()).await.unwrap().unwrap();
  assert_eq!(first_chunk.as_ref(), b"part1");
  let data_task = ::tokio::spawn(async move {
    while let Some(res) = data_body.data().await {
      res?;
    }
    Ok::<(), Error>(())
  });

  let collect_resp =
    bounded(conn.send_request(Request::get("https://localhost/stream-collect").unwrap()))
      .await
      .unwrap();
  let collect_task =
    ::tokio::spawn(async move { collect_resp.into_body().collect(64 * 1024).await });

  let head_task = ::tokio::spawn({
    let c = conn.clone();
    async move {
      c.send_request(Request::get("https://localhost/hold-head").unwrap())
        .await
    }
  });

  let (mut sender, upload_body) = Body::channel(4096);
  let upload_req_task = ::tokio::spawn({
    let c = conn.clone();
    async move {
      let req = Request::post("https://localhost/hold-upload")
        .unwrap()
        .with_body(upload_body);
      c.send_request(req).await
    }
  });
  let upload_closed_task = ::tokio::spawn(async move {
    sender.closed().await;
  });

  // Let head and upload requests reach the server.
  ::tokio::time::sleep(Duration::from_millis(700)).await;
  let sid = srv_conn_id.lock().unwrap().expect("server accepted conn");

  // Server sends CONNECTION_CLOSE(GENERAL_PROTOCOL_ERROR); all 4 open operations must fail
  // as soon as the close arrives (~500 ms), without waiting for the 3*PTO drain (>= 3 s).
  let t_abort = ::tokio::time::Instant::now();
  cmd_tx
    .send(Box::new(move |eng, now| {
      eng.abort(now, sid, Code::GENERAL_PROTOCOL_ERROR);
    }))
    .unwrap();

  let (head_err, _) = bounded(head_task)
    .await
    .unwrap()
    .expect_err("head request must fail")
    .into_parts();
  let data_err = bounded(data_task)
    .await
    .unwrap()
    .expect_err("streaming body must fail");
  let collect_err = bounded(collect_task)
    .await
    .unwrap()
    .expect_err("collecting body must fail");
  bounded(upload_closed_task).await.unwrap();
  let (upload_err, _) = bounded(upload_req_task)
    .await
    .unwrap()
    .expect_err("upload request must fail")
    .into_parts();
  let req_elapsed = t_abort.elapsed();

  for (label, err) in [
    ("head", head_err),
    ("data", data_err),
    ("collect", collect_err),
    ("upload", upload_err),
  ] {
    assert_eq!(err.kind(), ErrorKind::Closed, "{label}: {err:?}");
    assert_eq!(
      err.code(),
      Some(Code::GENERAL_PROTOCOL_ERROR.get()),
      "{label}: {err:?}"
    );
  }
  assert!(
    req_elapsed < Duration::from_millis(900),
    "open requests must fail on Stage::Closing (~500 ms), took {req_elapsed:?}"
  );

  // Owner drains for 3*PTO and then finishes with the same error.
  let driver_err = bounded(driver_task)
    .await
    .unwrap()
    .expect_err("driver must fail with peer close error");
  let driver_elapsed = t_abort.elapsed();
  assert_eq!(driver_err.kind(), ErrorKind::Closed);
  assert_eq!(driver_err.code(), Some(Code::GENERAL_PROTOCOL_ERROR.get()));
  assert!(
    driver_elapsed >= Duration::from_secs(2),
    "driver drain should outlive prompt request failure (req={req_elapsed:?}, driver={driver_elapsed:?})"
  );

  drop(conn);
  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 23. draining_recv_errors_preserve_body_and_closing_error
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn draining_recv_errors_preserve_body_and_closing_error() {
  const SIZE: usize = 28 * 1024;
  let payload: Vec<u8> = (0..SIZE).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
  let first_part = payload[..24 * 1024].to_vec();
  let tail_part = payload[24 * 1024..].to_vec();

  let certs = make_certs();
  let c_cfg = make_client_config(
    &certs,
    Limits::client().with_body_buffer(16 * 1024),
    Timeouts::client(),
    None,
  );
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(2301, start);
  world.lock().unwrap().set_plan(
    quic_sim::Plan::new().with_delay(Duration::from_millis(40)..Duration::from_millis(41)),
  );
  let s_addr = sim_addr(72, 443);
  let c_addr = sim_addr(73, 22301);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let (cmd_tx, mut cmd_rx) = ::tokio::sync::mpsc::unbounded_channel::<
    Box<dyn FnOnce(&mut Engine<Server>, Instant) + Send>,
  >();
  let stream_key: Arc<Mutex<Option<StreamKey>>> = Arc::new(Mutex::new(None));
  let stream_key_c = stream_key.clone();
  let first_bytes = Bytes::from(first_part);

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let mut srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _, _) = ScriptedServer::new(move |_eng, key, _req, _now| {
    *stream_key_c.lock().unwrap() = Some(key);
    ServerAction::HeadThenHold {
      head: ResponseHead::new(StatusCode::OK),
      length: BodyLength::Exact(SIZE as u64),
      initial: vec![first_bytes.clone()],
      read_body: false,
    }
  });

  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_stop_c = srv_stop.clone();
  let srv_task = ::tokio::spawn(async move {
    let mut rx_buf = vec![0u8; 65_535];
    let mut tx_buf = Vec::with_capacity(4096);
    while !srv_stop_c.load(Ordering::Acquire) {
      {
        let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
        while let Ok(f) = cmd_rx.try_recv() {
          f(&mut srv_engine, now);
        }
        let mut metas = [quinn_udp::RecvMeta::default()];
        let mut slices = [std::io::IoSliceMut::new(&mut rx_buf)];
        let mut ncx = Context::from_waker(Waker::noop());
        while let Poll::Ready(Ok(n)) = srv_io.poll_recv(&mut ncx, &mut slices, &mut metas) {
          if n == 0 {
            break;
          }
          let m = metas[0];
          let meta = crate::engine::RecvMeta::new(m.addr).with_stride(m.stride);
          srv_engine.handle_datagrams(now, &meta, &slices[0][..m.len]);
        }
        if srv_engine.poll_timeout().is_some_and(|at| at <= now) {
          srv_engine.handle_timeout(now);
        }
        while let Some(ev) = srv_engine.poll_event() {
          handler.on_event(&mut srv_engine, &ev, now);
        }
        while let Some(tx) = srv_engine.poll_transmit(now, 1, &mut tx_buf) {
          let utx = quinn_udp::Transmit {
            destination: tx.destination(),
            ecn: None,
            contents: &tx_buf,
            segment_size: tx.segment_size(),
            src_ip: tx.source_ip(),
          };
          let _ = srv_io.try_send(&utx);
        }
      }
      ::tokio::time::sleep(Duration::from_millis(1)).await;
    }
  });

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .unwrap();
  let driver_task = ::tokio::spawn(driver);

  // Receive headers and leave the streamed response body unread so the stream stays live.
  let resp = bounded(conn.send_request(Request::get("https://localhost/64kb-drain-recv").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  ::tokio::time::sleep(Duration::from_millis(200)).await;

  // Deliver the rest of the body (4 KiB, well within CWND) + FIN + CONNECTION_CLOSE in one batch.
  {
    let mut w = world.lock().unwrap();
    if let Some(slot) = w.endpoints.get_mut(&c_addr) {
      slot.hold_rx = true;
    }
  }
  let key = stream_key.lock().unwrap().expect("server accepted stream");
  let tail_bytes = Bytes::from(tail_part);
  cmd_tx
    .send(Box::new(move |eng, now| {
      let _ = eng.send(now, key, tail_bytes);
      let _ = eng.finish(now, key, None);
    }))
    .unwrap();
  ::tokio::time::sleep(Duration::from_millis(20)).await;
  cmd_tx
    .send(Box::new(move |eng, now| {
      eng.abort(now, key.conn(), Code::VERSION_FALLBACK);
    }))
    .unwrap();
  ::tokio::time::sleep(Duration::from_millis(100)).await;

  let wake_cli = {
    let mut w = world.lock().unwrap();
    if let Some(slot) = w.endpoints.get_mut(&c_addr) {
      slot.hold_rx = false;
      slot.recv_waker.take()
    } else {
      None
    }
  };
  if let Some(wk) = wake_cli {
    wk.wake();
  }
  ::tokio::time::sleep(Duration::from_millis(10)).await;

  let closing = Arc::new(AtomicBool::new(false));
  let flag = closing.clone();
  assert!(conn.with_engine(move |eng, cid, _now| {
    if eng.stage(cid) == crate::engine::Stage::Closing {
      flag.store(true, Ordering::Release);
    }
  }));
  ::tokio::time::sleep(Duration::from_millis(10)).await;
  assert!(
    closing.load(Ordering::Acquire),
    "client must be draining in Stage::Closing before recv faults"
  );

  // Inject 16 consecutive receive errors while draining with an unread response body.
  {
    let mut w = world.lock().unwrap();
    let mut wake = None;
    for _ in 0..16 {
      if let Some(wk) = w.push_rx_error(c_addr, std::io::Error::other("drain recv fault")) {
        wake = Some(wk);
      }
    }
    drop(w);
    if let Some(wk) = wake {
      wk.wake();
    }
  }
  ::tokio::time::sleep(Duration::from_millis(50)).await;

  // The buffered response body must still be readable whole.
  let got = bounded(resp.into_body().collect(SIZE + 1024))
    .await
    .expect("buffered response body must survive draining recv faults");
  assert_eq!(got, payload);

  // Driver must end with the engine's VERSION_FALLBACK error, NOT ErrorKind::Io.
  let driver_err = bounded(driver_task)
    .await
    .unwrap()
    .expect_err("peer VERSION_FALLBACK close must fail driver");
  assert_eq!(
    driver_err.kind(),
    ErrorKind::Closed,
    "engine closing error must win over socket recv abort, got {driver_err:?}"
  );
  assert_eq!(driver_err.code(), Some(Code::VERSION_FALLBACK.get()));

  // Subsequent requests must still observe OtherVersion (Unprocessed) with the request returned.
  let (late_err, req_back) =
    bounded(conn.send_request(Request::get("https://localhost/after-drain-recv").unwrap()))
      .await
      .expect_err("connection ended with VERSION_FALLBACK")
      .into_parts();
  assert_eq!(late_err.kind(), ErrorKind::OtherVersion);
  assert_eq!(late_err.code(), Some(Code::VERSION_FALLBACK.get()));
  assert_eq!(late_err.retry_class(), RetryClass::Unprocessed);
  assert!(req_back.is_some());

  drop(conn);
  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 24. panic_in_command_batch_answers_remaining_commands
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn panic_in_command_batch_answers_remaining_commands() {
  let certs = make_certs();
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let s_cfg = make_server_config(&certs, Limits::server(), Timeouts::server());
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(2401, start);
  let s_addr = sim_addr(74, 443);
  let c_addr = sim_addr(75, 22401);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let srv_engine =
    Engine::<Server>::new(s_cfg, ShardId::new(0), srv_io.may_fragment(), start).unwrap();
  let (mut handler, _, _) = ScriptedServer::new(|_eng, _key, req, _now| {
    if req.head().path_and_query() == "/stream" {
      ServerAction::HeadThenHold {
        head: ResponseHead::new(StatusCode::OK),
        length: BodyLength::Unknown,
        initial: vec![Bytes::copy_from_slice(b"part1")],
        read_body: false,
      }
    } else {
      ServerAction::Hold { read_body: false }
    }
  });
  let srv_owner =
    Owner::<Server, SimUdp, Threads>::new_test_server(srv_engine, srv_io, move |e, ev, t| {
      handler.on_event(e, ev, t)
    });
  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_task = ::tokio::spawn(ServerTask::new(srv_owner, srv_stop.clone()));

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .unwrap();

  // Pause-capable wrapper so we can take the live driver out before queueing one atomic batch.
  let driver_holder: Arc<Mutex<Option<ClientDriver<SimUdp>>>> = Arc::new(Mutex::new(None));
  let pause_flag = Arc::new(AtomicBool::new(false));
  struct PauseWrap {
    driver: Option<ClientDriver<SimUdp>>,
    holder: Arc<Mutex<Option<ClientDriver<SimUdp>>>>,
    pause: Arc<AtomicBool>,
  }
  impl Future for PauseWrap {
    type Output = Result<(), Error>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      if self.pause.load(Ordering::Acquire) {
        *self.holder.lock().unwrap() = self.driver.take();
        return Poll::Ready(Ok(()));
      }
      let Some(d) = self.driver.as_mut() else {
        return Poll::Ready(Ok(()));
      };
      Pin::new(d).poll(cx)
    }
  }
  let driver_task = ::tokio::spawn(PauseWrap {
    driver: Some(driver),
    holder: driver_holder.clone(),
    pause: pause_flag.clone(),
  });

  // Establish an open streamed body so a `Command::Collect` can be queued in the same batch.
  let resp = bounded(conn.send_request(Request::get("https://localhost/stream").unwrap()))
    .await
    .unwrap();
  let mut body = resp.into_body();
  let first = bounded(body.data()).await.unwrap().unwrap();
  assert_eq!(first.as_ref(), b"part1");

  // Park and retrieve the live driver.
  pause_flag.store(true, Ordering::Release);
  assert!(conn.with_engine(|_, _, _| {}));
  let _ = bounded(driver_task).await.unwrap();
  let driver = driver_holder
    .lock()
    .unwrap()
    .take()
    .expect("driver parked into holder");

  // Queue one batch: panicking `Command::With`, followed by 3 `Open` and 1 `Collect`.
  assert!(conn.with_engine(|_, _, _| {
    panic!("injected command-batch panic");
  }));
  let mut open_tasks = Vec::with_capacity(3);
  for i in 0..3 {
    let c = conn.clone();
    open_tasks.push(::tokio::spawn(async move {
      c.send_request(Request::get(&format!("https://localhost/after-panic/{i}")).unwrap())
        .await
    }));
  }
  let collect_task = ::tokio::spawn(async move { body.collect(64 * 1024).await });
  // Let all 4 tasks execute their first poll so their commands sit behind `With` in the inbox.
  for _ in 0..4 {
    ::tokio::task::yield_now().await;
  }

  // Poll the driver inside `catch_unwind` so unwinding drops `driver` with `panicking() == true`.
  let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
    let mut driver = driver;
    let mut cx = Context::from_waker(Waker::noop());
    let _ = Pin::new(&mut driver).poll(&mut cx);
  }));
  assert!(caught.is_err(), "command batch must unwind on With panic");

  // All 3 `Open` and 1 `Collect` must be answered promptly with `Internal`, `Unknown`.
  let deadline = Duration::from_secs(2);
  for (i, t) in open_tasks.into_iter().enumerate() {
    let (err, req) = ::tokio::time::timeout(deadline, t)
      .await
      .unwrap_or_else(|_| panic!("open[{i}] hung behind panicking command"))
      .unwrap()
      .expect_err("open behind panic must fail")
      .into_parts();
    assert_eq!(err.kind(), ErrorKind::Internal, "open[{i}]: {err:?}");
    assert_eq!(err.retry_class(), RetryClass::Unknown, "open[{i}]: {err:?}");
    assert!(req.is_none(), "open[{i}] behind panic must not return req");
  }
  let col_err = ::tokio::time::timeout(deadline, collect_task)
    .await
    .expect("collect hung behind panicking command")
    .unwrap()
    .expect_err("collect behind panic must fail");
  assert_eq!(col_err.kind(), ErrorKind::Internal, "collect: {col_err:?}");
  assert_eq!(
    col_err.retry_class(),
    RetryClass::Unknown,
    "collect: {col_err:?}"
  );

  drop(conn);
  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

// ============================================================================
// 25. panic_after_head_answer_still_wakes_caller
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn panic_after_head_answer_still_wakes_caller() {
  let pair = spawn_sim_pair(
    2501,
    Limits::client(),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |_eng, _key, _req, _now| ServerAction::Respond {
      status: StatusCode::OK,
      content_length: BodyLength::Exact(13),
      chunks: vec![Bytes::copy_from_slice(b"complete-body")],
      trailers: None,
      stop_reading: false,
      close_conn_after: None,
    },
  )
  .await;

  // Observer runs right after `handle_client_head` has put `OwnerAnswer::Full` and pushed the
  // caller's waker into `IoScratch::wake`, before step 5 flushes wakers.
  assert!(pair.conn.set_observer(|_eng, ev, _now| {
    if matches!(ev, Event::Head(_)) {
      panic!("injected observer panic after Head");
    }
  }));

  let req_task = ::tokio::spawn({
    let c = pair.conn.clone();
    async move {
      c.send_request(Request::get("https://localhost/panic-after-head").unwrap())
        .await
    }
  });

  let deadline = Duration::from_secs(2);
  let drv_res = ::tokio::time::timeout(deadline, pair.driver_task)
    .await
    .expect("driver must unwind on observer panic");
  assert!(drv_res.is_err(), "driver task must have panicked");

  let resp = ::tokio::time::timeout(deadline, req_task)
    .await
    .expect("caller hung because ScratchLease::drop failed to wake scratch.wake")
    .unwrap()
    .expect("request must still receive its whole answer");
  assert_eq!(resp.status(), StatusCode::OK);
  let body = bounded(resp.into_body().collect(1024)).await.unwrap();
  assert_eq!(body.as_slice(), b"complete-body");

  drop(pair.conn);
  pair.server_stop.store(true, Ordering::Release);
  pair.pump_stop.store(true, Ordering::Release);
  pair.server_task.abort();
  pair.pump_task.abort();
}

// ============================================================================
// 26. core_failure_ends_both_streamed_bodies_through_driver
// ============================================================================

async fn run_truncating_bare_server(
  mut peer: crate::engine::tests::peer::BarePeer,
  io: SimSocket,
  stop: Arc<AtomicBool>,
  mut send_trunc_a: ::tokio::sync::oneshot::Receiver<()>,
) {
  use crate::engine::tests::peer::{encode_data, encode_response_headers};
  use std::io::IoSliceMut;

  const B_BODY_LEN: usize = 128 * 1024;
  let mut critical_opened = false;
  let mut id_a: Option<crate::quic::StreamId> = None;
  let mut id_b: Option<crate::quic::StreamId> = None;
  let mut a_head_sent = false;
  let mut b_wire: Option<Vec<u8>> = None;
  let mut b_pos = 0usize;
  let mut b_finished = false;
  let mut a_trunc_sent = false;
  let mut trunc_triggered = false;

  let mut rx_bufs = vec![vec![0u8; 4096]; 8];
  let mut rx_metas = [quinn_udp::RecvMeta::default(); 8];
  let mut tx_buf = Vec::with_capacity(16_384);
  let mut sleep: Option<Pin<Box<::tokio::time::Sleep>>> = None;
  let mut sleep_at: Option<Instant> = None;

  let flush_peer = |peer: &mut crate::engine::tests::peer::BarePeer,
                    io: &SimSocket,
                    tx_buf: &mut Vec<u8>,
                    now: Instant| {
    peer.poll_all();
    while let Some(conn) = peer.conn.as_mut() {
      tx_buf.clear();
      let Some(tx) = conn.poll_transmit(now, 10, tx_buf) else {
        break;
      };
      let qtx = quinn_udp::Transmit {
        destination: tx.destination,
        ecn: None,
        contents: tx_buf,
        segment_size: tx.segment_size,
        src_ip: None,
      };
      let _ = io.try_send(&qtx);
      peer.poll_all();
    }
  };

  while !stop.load(Ordering::Acquire) {
    let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    peer.poll_all();

    if peer.connected && !critical_opened {
      let _ = peer.open_h3_critical(&[]);
      critical_opened = true;
    }

    while let Some(bid) = peer.opened_bi.pop_front() {
      if id_a.is_none() {
        id_a = Some(bid);
      } else if id_b.is_none() {
        id_b = Some(bid);
      }
    }

    if let Some(sa) = id_a
      && !a_head_sent
      && peer.streams.get(&sa).is_some_and(|s| s.fin)
    {
      let mut a_init = encode_response_headers(b"200", Some(64 * 1024));
      a_init.extend_from_slice(&encode_data(&[b'a'; 1_024]));
      let _ = peer.write(sa, &a_init);
      a_head_sent = true;
    }

    if let Some(sb) = id_b
      && b_wire.is_none()
      && peer.streams.get(&sb).is_some_and(|s| s.fin)
    {
      let mut bw = encode_response_headers(b"200", Some(B_BODY_LEN as u64));
      let b_payload = vec![b'b'; B_BODY_LEN];
      bw.extend_from_slice(&encode_data(&b_payload));
      b_wire = Some(bw);
    }

    if let (Some(sb), Some(bw)) = (id_b, b_wire.as_ref())
      && !b_finished
    {
      if b_pos < bw.len()
        && let Ok(n) = peer.write(sb, &bw[b_pos..])
      {
        b_pos += n;
      }
      if b_pos == bw.len() {
        peer.finish(sb);
        b_finished = true;
      }
    }

    if trunc_triggered
      && !a_trunc_sent
      && let Some(sa) = id_a
    {
      let mut trunc = encode_data(&[b'x'; 4_096]);
      trunc.truncate(trunc.len() - 1_024);
      let _ = peer.write(sa, &trunc);
      peer.finish(sa);
      a_trunc_sent = true;
    }

    flush_peer(&mut peer, &io, &mut tx_buf, now);

    let timeout_at = peer.poll_timeout();
    let woke = core::future::poll_fn(|cx| {
      if stop.load(Ordering::Acquire) {
        return Poll::Ready(0usize);
      }
      let mut slices: Vec<IoSliceMut<'_>> = rx_bufs
        .iter_mut()
        .map(|b| IoSliceMut::new(b.as_mut_slice()))
        .collect();
      if let Poll::Ready(Ok(n)) = io.poll_recv(cx, &mut slices, &mut rx_metas) {
        return Poll::Ready(n);
      }
      if !trunc_triggered && let Poll::Ready(res) = Pin::new(&mut send_trunc_a).poll(cx) {
        if res.is_ok() {
          trunc_triggered = true;
        }
        return Poll::Ready(0);
      }
      if let Some(target) = timeout_at {
        match (&mut sleep, sleep_at) {
          (Some(sl), Some(prev)) if prev == target => {
            if sl.as_mut().poll(cx).is_ready() {
              sleep_at = None;
              return Poll::Ready(0);
            }
          }
          (Some(sl), _) => {
            sl.as_mut().reset(target.into());
            sleep_at = Some(target);
            if sl.as_mut().poll(cx).is_ready() {
              sleep_at = None;
              return Poll::Ready(0);
            }
          }
          (None, _) => {
            let mut sl = Box::pin(::tokio::time::sleep_until(target.into()));
            sleep_at = Some(target);
            if sl.as_mut().poll(cx).is_ready() {
              sleep_at = None;
              return Poll::Ready(0);
            }
            sleep = Some(sl);
          }
        }
      }
      Poll::Pending
    })
    .await;

    let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    for (buf, meta) in rx_bufs.iter().zip(rx_metas.iter()).take(woke) {
      peer.handle_datagram(now, meta.addr, &buf[..meta.len]);
    }
    if peer.poll_timeout().is_some_and(|t| t <= now) {
      peer.handle_timeout(now);
    }
  }
}

#[::tokio::test(start_paused = true)]
async fn core_failure_ends_both_streamed_bodies_through_driver() {
  use crate::engine::tests::peer::BarePeer;
  use std::error::Error as StdError;

  fn source_code(err: &Error) -> Option<u64> {
    err
      .source()
      .and_then(|s| s.downcast_ref::<Error>())
      .and_then(Error::code)
  }

  let certs = make_certs();
  let c_limits = Limits::client()
    .with_body_buffer(16 * 1024)
    .with_stream_window(256 * 1024)
    .with_connection_window(512 * 1024);
  let c_cfg = make_client_config(&certs, c_limits, Timeouts::client(), None);
  let start = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
  let world = SimWorld::new(2601, start);
  let s_addr = sim_addr(80, 443);
  let c_addr = sim_addr(81, 22601);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let srv_io = SimSocket::bind(world.clone(), s_addr);
  let peer = BarePeer::server_with_tls(
    certs.server.clone(),
    s_addr,
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8)),
  );
  let (trunc_tx, trunc_rx) = ::tokio::sync::oneshot::channel();
  let srv_stop = Arc::new(AtomicBool::new(false));
  let srv_task = ::tokio::spawn(run_truncating_bare_server(
    peer,
    srv_io,
    srv_stop.clone(),
    trunc_rx,
  ));

  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let (conn, driver) = bounded(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ))
  .await
  .expect("handshake succeeds");
  let driver_task = ::tokio::spawn(driver);

  // Open A first so stream ordering between A and B is deterministic, and start reading A's body.
  let resp_a = bounded(conn.send_request(Request::get("https://localhost/a").unwrap()))
    .await
    .expect("A response head succeeds");
  let mut body_a = resp_a.into_body();
  let first_a = bounded(body_a.data())
    .await
    .expect("A yields initial chunk")
    .expect("A initial chunk is Ok");
  assert_eq!(first_a.len(), 1_024);

  // Open B (whole 128 KiB response + FIN), read one chunk so B is half read while the rest sits
  // in QUIC behind the 16 KiB body_buffer.
  let resp_b = bounded(conn.send_request(Request::get("https://localhost/b").unwrap()))
    .await
    .expect("B response head succeeds");
  let mut body_b = resp_b.into_body();
  let first_b = bounded(body_b.data())
    .await
    .expect("B yields initial chunk")
    .expect("B initial chunk is Ok");
  let mut read_b = first_b.len();
  assert!(read_b > 0 && read_b < 128 * 1024);

  // Let the rest of B's 128 KiB response + FIN arrive in client QUIC before truncating A.
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  trunc_tx.send(()).unwrap();

  let err_a = loop {
    match bounded(body_a.data()).await {
      Some(Ok(_)) => {}
      Some(Err(err)) => break err,
      None => panic!("truncated stream A ended cleanly"),
    }
  };
  assert_eq!(err_a.kind(), ErrorKind::Protocol);
  assert_eq!(
    source_code(&err_a),
    Some(Code::FRAME_ERROR.get()),
    "stream A must carry H3_FRAME_ERROR: {err_a:?}"
  );

  let err_b = loop {
    match bounded(body_b.data()).await {
      Some(Ok(chunk)) => read_b += chunk.len(),
      Some(Err(err)) => break err,
      None => panic!("sibling stream B ended cleanly after {read_b} bytes"),
    }
  };
  assert!(read_b < 128 * 1024, "B must not complete after core error");
  assert_eq!(err_b.kind(), ErrorKind::Protocol);
  assert_eq!(
    source_code(&err_b),
    Some(Code::FRAME_ERROR.get()),
    "stream B must carry H3_FRAME_ERROR: {err_b:?}"
  );

  drop(body_a);
  drop(body_b);
  drop(conn);
  let drv_err = bounded(driver_task)
    .await
    .unwrap()
    .expect_err("driver must finish with connection protocol error");
  assert_eq!(drv_err.kind(), ErrorKind::Protocol);
  assert_eq!(drv_err.code(), Some(Code::FRAME_ERROR.get()));

  srv_stop.store(true, Ordering::Release);
  pump_stop.store(true, Ordering::Release);
  srv_task.abort();
  pump_task.abort();
}

#[cfg(feature = "__interop")]
#[::tokio::test(start_paused = true)]
async fn force_key_update_through_driver() {
  let pair = spawn_sim_pair(
    2701,
    Limits::client(),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |_eng, _key, req, _now| {
      let body = req.head().path().as_bytes().to_vec();
      ServerAction::Respond {
        status: StatusCode::OK,
        content_length: BodyLength::Exact(body.len() as u64),
        chunks: vec![Bytes::from(body)],
        trailers: None,
        stop_reading: false,
        close_conn_after: None,
      }
    },
  )
  .await;

  let r1 = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/before-ku").unwrap()),
  )
  .await
  .expect("request before key update succeeds");
  assert_eq!(r1.status(), StatusCode::OK);
  assert_eq!(
    bounded(r1.into_body().collect(1024)).await.unwrap(),
    b"/before-ku"
  );

  pair.conn.force_key_update();

  let r2 = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/after-ku").unwrap()),
  )
  .await
  .expect("request after key update succeeds");
  assert_eq!(r2.status(), StatusCode::OK);
  assert_eq!(
    bounded(r2.into_body().collect(1024)).await.unwrap(),
    b"/after-ku"
  );

  pair.conn.shutdown();
  drop(pair.conn);
  bounded(pair.driver_task)
    .await
    .unwrap()
    .expect("driver closes cleanly after key update");

  pair.server_stop.store(true, Ordering::Release);
  pair.pump_stop.store(true, Ordering::Release);
  pair.server_task.abort();
  pair.pump_task.abort();
}

#[::tokio::test(start_paused = true)]
async fn client_driver_ends_when_connection_is_over_while_body_handle_is_held() {
  let pair = spawn_sim_pair(
    2702,
    Limits::client(),
    Timeouts::client(),
    Limits::server(),
    Timeouts::server(),
    false,
    |eng, key, req, now| {
      if req.head().path() == "/kill" {
        eng.abort(now, key.conn, Code::INTERNAL_ERROR);
        ServerAction::Hold { read_body: false }
      } else {
        ServerAction::HeadThenHold {
          head: ResponseHead::new(StatusCode::OK),
          length: BodyLength::Unknown,
          initial: vec![Bytes::copy_from_slice(b"part")],
          read_body: false,
        }
      }
    },
  )
  .await;

  let resp = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/hold").unwrap()),
  )
  .await
  .expect("initial response head arrives");
  assert_eq!(resp.status(), StatusCode::OK);
  let mut body = resp.into_body();

  // Read the first chunk so the driver pulls again and leaves the stream waiting (`waits == true`).
  let first = bounded(body.data()).await.unwrap().unwrap();
  assert_eq!(&first[..], b"part");

  let body_task = ::tokio::spawn(async move {
    let err = body
      .data()
      .await
      .expect("body error after connection close");
    assert!(
      err.is_err(),
      "expected error after abrupt close, got {err:?}"
    );
    // Return the live `Body` handle without dropping it so `release` is not sent yet.
    body
  });

  // Give the reader task time to block on `body.data()` so `read_body` marks `waits = true`.
  ::tokio::time::sleep(Duration::from_millis(50)).await;

  // Trigger an abrupt server connection close while the body stream is waiting.
  let _ = bounded(
    pair
      .conn
      .send_request(Request::get("https://localhost/kill").unwrap()),
  )
  .await;

  // Keep the `Body` handle alive while dropping the connection handle; the driver must still end.
  let held_body = bounded(body_task).await.unwrap();
  drop(pair.conn);
  let drv_res = bounded(pair.driver_task).await.unwrap();
  assert!(
    drv_res.is_err(),
    "driver must finish with connection error while body handle is still held"
  );
  drop(held_body);

  pair.server_stop.store(true, Ordering::Release);
  pair.pump_stop.store(true, Ordering::Release);
  pair.server_task.abort();
  pair.pump_task.abort();
}
