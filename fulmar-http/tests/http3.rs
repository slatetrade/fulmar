//! HTTP/3 beside TCP over loopback: which connection has a request, how often a server has it, and
//! what its caller hears.
//!
//! Each test has a [`World`] of its own: `serve` over TCP, and an engine with a script over UDP, on
//! ports of the same number. Both write down each request that they have whole, under the number in
//! its path.

#![cfg(all(
  feature = "tokio",
  feature = "h3",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]

use fulmar_h3::{
  ServerOptions as QuicOptions,
  engine::{
    BodyRead, Code, ConnId, Engine, Event, RecvMeta, Server, ServerConfig as QuicConfig, ShardId,
    StreamKey,
  },
};
use fulmar_http::{
  AcceptorOptions, Body, BodyLength, BodyParts, Bytes, ClientOptions, DialOptions, ErrorKind,
  Exchange, Limits, Origin, Phase, PoolLimits, PoolStats, ProxyOptions, Request, Response,
  ResponseHead, RetryClass, SendError, ServeOptions, ServerOptions, StatusCode, Timeouts,
  TlsClient, TlsServer, Version, h3, serve, tokio::ClientHandle,
};
#[cfg(feature = "tls-aws-lc-rs")]
use fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
#[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
use fulmar_tls::rustls_ring::DEFAULT_PROVIDER;
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  },
};
use futures_util::future::join_all;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use std::{
  collections::{BTreeMap, HashMap, VecDeque},
  future::{Future, poll_fn},
  io::Write as _,
  net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
  pin::{Pin, pin},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc,
  },
  task::{Context, Poll, Wake, Waker},
  thread,
  time::{Duration, Instant},
};
use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  sync::{Notify, Semaphore, oneshot},
  task::{JoinHandle, JoinSet},
  time::sleep,
};

type TokioNet = agnostic_net::tokio::Net;

const REJECTED: Code = Code::REQUEST_REJECTED;
const FALLBACK: Code = Code::VERSION_FALLBACK;

/// The number of the requests that only make a connection. Every server answers them, and nobody
/// counts them.
const WARM: u64 = 0;

const fn ms(ms: u64) -> Duration {
  Duration::from_millis(ms)
}

/// The clocks of a client. The last one is there to end a test, and nobody hears of it.
const fn clocks() -> Timeouts {
  Timeouts::client().with_total(Some(Duration::from_secs(20)))
}

// ---------------------------------------------------------------------------------------------
// The servers
// ---------------------------------------------------------------------------------------------

/// One thing that the server over HTTP/3 does with a request that it has whole. The first one comes
/// before that if the request expects a 100.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
  /// Sends the 100 that the request expects. Its body follows when the client has read that.
  Continue,
  /// Sends an interim answer.
  Interim,
  /// Does nothing for a moment, in which the client reads what went before unless it is busy.
  Pause,
  /// Does nothing until [`Book::let_go`].
  Hold,
  /// Answers with the number of the request.
  Answer(u16),
  /// Answers with the number of the request and an `alt-svc` header.
  AnswerWithAltSvc(u16, &'static str),
  /// Answers with the number of the request and closes the connection cleanly behind it.
  AnswerThenClose(u16),
  /// Begins an answer that has no end before `End`.
  Begin,
  End,
  /// Answers that the other request is meant.
  MovedTo(u64),
  /// Resets the stream once the whole request has arrived.
  Reset(Code),
  /// Resets the stream as soon as the request head arrives, before the body ends.
  ResetNow(Code),
  /// Closes the connection.
  Close(Code),
  /// Takes no new request on the connection.
  GoAway,
}

type Steps = &'static [Step];

const ANSWER: Steps = &[Step::Answer(200)];
const SILENCE: Steps = &[];
/// For a request that expects a 100: a refusal behind an interim answer that the client has read.
const REJECTED_BEHIND_INTERIM: Steps = &[Step::Continue, Step::Reset(REJECTED)];

/// A request, for the script.
struct Asked {
  number: u64,
  /// How many copies of it have come over HTTP/3 before this one.
  copies: usize,
  expects_continue: bool,
}

type Script = Arc<dyn Fn(&Asked) -> Steps + Send + Sync>;

/// The first copy of each request gets `steps`. Every other one is answered.
fn first_copy(steps: Steps) -> Script {
  Arc::new(move |asked| match (asked.copies, asked.expects_continue) {
    (0, _) => steps,
    (_, false) => ANSWER,
    (_, true) => &[Step::Continue, Step::Answer(200)],
  })
}

/// A request that a server has had whole.
#[derive(Clone, Copy, Debug)]
struct Entry {
  number: u64,
  over: Version,
  /// The port of the client. It tells the connections apart.
  from: u16,
  /// The server goes on to say that it has done nothing with it, and that is so.
  refused: bool,
}

/// What the servers of a world have seen.
#[derive(Default)]
struct Book {
  /// In the order of time.
  whole: Mutex<Vec<Entry>>,
  /// The number of each request whose head has come over HTTP/3.
  heads: Mutex<Vec<u64>>,
  /// Every `alt-used` field seen on each request head, across both TCP and HTTP/3.
  alt_used: Mutex<Vec<(u64, Version, Vec<String>)>>,
  /// Handshakes over HTTP/3 that are done, and connections that are closed.
  connected: AtomicUsize,
  closed: AtomicUsize,
  let_go: AtomicBool,
}

impl Book {
  fn alt_used_of(&self, number: u64) -> Vec<(Version, Vec<String>)> {
    self
      .alt_used
      .lock()
      .unwrap()
      .iter()
      .filter(|(n, _, _)| *n == number)
      .map(|(_, over, vals)| (*over, vals.clone()))
      .collect()
  }
  fn entries(&self, number: u64) -> Vec<Entry> {
    let whole = self.whole.lock().unwrap();
    whole
      .iter()
      .copied()
      .filter(|entry| entry.number == number)
      .collect()
  }

  /// The version of each copy.
  fn versions(&self, number: u64) -> Vec<Version> {
    let entries = self.entries(number);
    entries.into_iter().map(|entry| entry.over).collect()
  }

  /// How many copies may have been acted on.
  fn acted(&self, number: u64) -> usize {
    let entries = self.entries(number);
    entries.into_iter().filter(|entry| !entry.refused).count()
  }

  fn heads(&self, number: u64) -> usize {
    let heads = self.heads.lock().unwrap();
    heads.iter().filter(|&&head| head == number).count()
  }

  fn connected(&self) -> usize {
    self.connected.load(Ordering::Acquire)
  }

  fn closed(&self) -> usize {
    self.closed.load(Ordering::Acquire)
  }

  fn let_go(&self) {
    self.let_go.store(true, Ordering::Release);
  }
}

/// When the path to the server over HTTP/3 begins to pass on what a client sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
  Open,
  /// So long after the first datagram of each client.
  After(Duration),
  /// Not before it is opened. Nothing is lost.
  Shut,
  /// The same, but only for a client that comes from this moment on.
  ShutSince(Instant),
}

/// One end of the path: a UDP socket of a client. Each attempt has its own.
#[derive(Clone, Copy)]
struct Client {
  since: Instant,
  /// Nothing that it sends arrives any more. What is sent to it does.
  is_mute: bool,
}

/// The path between the clients and the server over HTTP/3. It stands before the engine, and has the
/// port.
struct Path {
  gate: Mutex<Gate>,
  clients: Mutex<HashMap<SocketAddr, Client>>,
  /// How many datagrams have come to the port, lost or not.
  arrived: AtomicUsize,
  /// How many more may pass, both ways together. The rest is lost.
  budget: AtomicUsize,
}

impl Path {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      gate: Mutex::new(Gate::Open),
      clients: Mutex::new(HashMap::new()),
      arrived: AtomicUsize::new(0),
      budget: AtomicUsize::new(usize::MAX),
    })
  }

  fn set_gate(&self, gate: Gate) {
    *self.gate.lock().unwrap() = gate;
  }

  /// From now on only so many datagrams pass.
  fn set_budget(&self, datagrams: usize) {
    self.budget.store(datagrams, Ordering::Release);
  }

  fn arrived(&self) -> usize {
    self.arrived.load(Ordering::Acquire)
  }

  /// How many attempts there have been.
  fn attempts(&self) -> usize {
    self.clients.lock().unwrap().len()
  }

  /// Nothing arrives any more from the clients that are there now.
  fn mute(&self) {
    for client in self.clients.lock().unwrap().values_mut() {
      client.is_mute = true;
    }
  }

  fn arrive(&self, from: SocketAddr) {
    self.arrived.fetch_add(1, Ordering::AcqRel);
    let mut clients = self.clients.lock().unwrap();
    clients.entry(from).or_insert(Client {
      since: Instant::now(),
      is_mute: false,
    });
  }

  fn is_open_for(&self, from: SocketAddr) -> bool {
    match *self.gate.lock().unwrap() {
      Gate::Open => true,
      Gate::After(delay) => {
        let clients = self.clients.lock().unwrap();
        clients
          .get(&from)
          .is_none_or(|client| client.since.elapsed() >= delay)
      }
      Gate::Shut => false,
      Gate::ShutSince(moment) => {
        let clients = self.clients.lock().unwrap();
        clients
          .get(&from)
          .is_none_or(|client| client.since < moment)
      }
    }
  }

  /// Whether one more datagram passes. The thread of the server alone asks.
  fn passes(&self) -> bool {
    let passes = self.budget.load(Ordering::Acquire) > 0;
    if passes {
      self.budget.fetch_sub(1, Ordering::AcqRel);
    }
    passes
  }

  fn passes_from(&self, from: SocketAddr) -> bool {
    let is_mute = self
      .clients
      .lock()
      .unwrap()
      .get(&from)
      .is_some_and(|client| client.is_mute);
    !is_mute && self.passes()
  }
}

/// What the test tells the server over HTTP/3 to do at once, with all of its connections.
#[derive(Clone, Copy, Debug)]
enum Order {
  Close(Code),
  GoAway,
  /// Forgets them. Whoever goes on gets a stateless reset.
  Forget,
}

/// The server over HTTP/3: a bare engine on a thread of its own.
struct Quic {
  orders: mpsc::Sender<(Order, mpsc::Sender<()>)>,
  stop: Arc<AtomicBool>,
  thread: Option<thread::JoinHandle<()>>,
}

impl Quic {
  fn start(
    socket: UdpSocket,
    config: Arc<QuicConfig>,
    script: Script,
    goaway_on_connect: bool,
    path: Arc<Path>,
    book: Arc<Book>,
  ) -> Self {
    let (orders, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    socket.set_read_timeout(Some(ms(1))).unwrap();
    let engine = QuicPeer::engine(&config);
    let mut peer = QuicPeer {
      socket,
      config,
      engine,
      script,
      goaway_on_connect,
      path,
      book,
      conns: Vec::new(),
      open: BTreeMap::new(),
      held: VecDeque::new(),
    };
    let is_over = Arc::clone(&stop);
    let thread = thread::spawn(move || {
      while !is_over.load(Ordering::Acquire) {
        peer.turn(&rx);
      }
    });
    Self {
      orders,
      stop,
      thread: Some(thread),
    }
  }

  /// Comes back when it is done and what it has to say is sent. Until then nothing else runs on this
  /// thread, and so no client on a runtime of one thread sees anything of it.
  fn order(&self, order: Order) {
    let (done, is_done) = mpsc::channel();
    self.orders.send((order, done)).unwrap();
    is_done.recv_timeout(Duration::from_secs(20)).unwrap();
  }
}

impl Drop for Quic {
  fn drop(&mut self) {
    self.stop.store(true, Ordering::Release);
    if let Some(thread) = self.thread.take() {
      let ended = thread.join();
      assert!(ended.is_ok() || thread::panicking(), "the server panicked");
    }
  }
}

/// A request on the server over HTTP/3.
struct Open {
  number: u64,
  from: u16,
  /// What is still to be done.
  steps: Steps,
  /// Not before this moment.
  at: Instant,
  is_whole: bool,
  /// The next step is not to wait for the rest of the request.
  expects_continue: bool,
  /// An interim answer has been sent.
  has_begun: bool,
}

struct QuicPeer {
  socket: UdpSocket,
  config: Arc<QuicConfig>,
  engine: Engine<Server>,
  script: Script,
  goaway_on_connect: bool,
  path: Arc<Path>,
  book: Arc<Book>,
  conns: Vec<ConnId>,
  open: BTreeMap<StreamKey, Open>,
  held: VecDeque<(SocketAddr, Vec<u8>)>,
}

impl QuicPeer {
  fn engine(config: &Arc<QuicConfig>) -> Engine<Server> {
    Engine::<Server>::new(Arc::clone(config), ShardId::new(0), true, Instant::now()).unwrap()
  }

  fn turn(&mut self, orders: &mpsc::Receiver<(Order, mpsc::Sender<()>)>) {
    let mut done = Vec::new();
    while let Ok((order, reply)) = orders.try_recv() {
      self.obey(order);
      done.push(reply);
    }
    let now = Instant::now();
    if self.engine.poll_timeout().is_some_and(|at| at <= now) {
      self.engine.handle_timeout(now);
    }
    self.events();
    self.steps();
    self.transmit();
    for reply in done {
      let _ = reply.send(());
    }
    self.receive();
  }

  fn obey(&mut self, order: Order) {
    let now = Instant::now();
    match order {
      Order::Close(code) => {
        for &conn in &self.conns {
          self.engine.abort(now, conn, code);
        }
      }
      Order::GoAway => {
        for &conn in &self.conns {
          self.engine.shutdown(now, conn);
        }
      }
      Order::Forget => {
        self.engine = Self::engine(&self.config);
        self.conns.clear();
        self.open.clear();
      }
    }
  }

  fn events(&mut self) {
    while let Some(event) = self.engine.poll_event() {
      let now = Instant::now();
      match event {
        Event::Connected(conn) => {
          self.conns.push(conn);
          self.book.connected.fetch_add(1, Ordering::AcqRel);
          if self.goaway_on_connect {
            self.engine.shutdown(now, conn);
          }
        }
        Event::Closed(conn, _) => {
          self.conns.retain(|&open| open != conn);
          self.book.closed.fetch_add(1, Ordering::AcqRel);
        }
        Event::Head(key) => {
          let Some(request) = self.engine.take_request(key) else {
            continue;
          };
          let number = number_in(request.head().path());
          let alt_used: Vec<String> = request
            .head()
            .fields()
            .get_all("alt-used")
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
          self
            .book
            .alt_used
            .lock()
            .unwrap()
            .push((number, Version::H3, alt_used));
          let asked = Asked {
            number,
            copies: self.book.heads(number),
            expects_continue: request.expects_continue(),
          };
          self.book.heads.lock().unwrap().push(number);
          let steps = match number {
            WARM => ANSWER,
            _ => (self.script)(&asked),
          };
          let from = self
            .engine
            .info(key.conn())
            .map_or(0, |conn| conn.remote().port());
          let open = Open {
            number,
            from,
            steps,
            at: now,
            is_whole: false,
            expects_continue: asked.expects_continue,
            has_begun: false,
          };
          self.open.insert(key, open);
          self.read(key);
        }
        Event::Readable(key) => self.read(key),
        Event::Failed(key) => {
          let _ = self.engine.failure(key);
          self.engine.release(now, key);
          self.open.remove(&key);
        }
        _ => {}
      }
    }
  }

  fn read(&mut self, key: StreamKey) {
    let Some(open) = self.open.get_mut(&key) else {
      return;
    };
    loop {
      let mut chunks = VecDeque::new();
      match self
        .engine
        .read_body(Instant::now(), key, 64 * 1024, &mut chunks)
      {
        Ok(BodyRead::End) => {
          if !open.is_whole {
            open.is_whole = true;
            self.book.whole.lock().unwrap().push(Entry {
              number: open.number,
              over: Version::H3,
              from: open.from,
              refused: matches!(open.steps, [Step::Reset(REJECTED), ..]) && !open.has_begun,
            });
          }
          return;
        }
        Ok(BodyRead::More) => {}
        Ok(BodyRead::Wait) | Err(_) => return,
      }
    }
  }

  fn steps(&mut self) {
    let keys: Vec<StreamKey> = self.open.keys().copied().collect();
    for key in keys {
      while self.step(key) {}
    }
  }

  /// Does the next thing with one request. `false` if there is none now.
  fn step(&mut self, key: StreamKey) -> bool {
    let now = Instant::now();
    let Some(open) = self.open.get_mut(&key) else {
      return false;
    };
    let Some((step, rest)) = open.steps.split_first() else {
      return false;
    };
    let begins = open.is_whole || open.expects_continue || matches!(*step, Step::ResetNow(_));
    let is_held = *step == Step::Hold && !self.book.let_go.load(Ordering::Acquire);
    if !begins || now < open.at || is_held {
      return false;
    }
    open.steps = rest;
    open.expects_continue = false;
    let text = open.number.to_string();
    let is_over = match *step {
      Step::Continue => {
        open.has_begun = true;
        let head = ResponseHead::new(StatusCode::CONTINUE);
        let _ = self.engine.inform(now, key, &head);
        false
      }
      Step::Interim => {
        open.has_begun = true;
        let head = ResponseHead::new(StatusCode::EARLY_HINTS);
        let _ = self.engine.inform(now, key, &head);
        false
      }
      Step::Pause => {
        open.at = now + ms(50);
        false
      }
      Step::Hold => false,
      Step::Answer(status) => {
        let head = ResponseHead::new(StatusCode::new(status).unwrap());
        let length = BodyLength::Exact(text.len() as u64);
        let _ = self.engine.respond(now, key, &head, length, false);
        let _ = self.engine.send(now, key, Bytes::from(text.into_bytes()));
        let _ = self.engine.finish(now, key, None);
        true
      }
      Step::AnswerWithAltSvc(status, alt) => {
        let mut head = ResponseHead::new(StatusCode::new(status).unwrap());
        head.fields_mut().append("alt-svc", alt).unwrap();
        let length = BodyLength::Exact(text.len() as u64);
        let _ = self.engine.respond(now, key, &head, length, false);
        let _ = self.engine.send(now, key, Bytes::from(text.into_bytes()));
        let _ = self.engine.finish(now, key, None);
        true
      }
      Step::AnswerThenClose(status) => {
        let head = ResponseHead::new(StatusCode::new(status).unwrap());
        let length = BodyLength::Exact(text.len() as u64);
        let _ = self.engine.respond(now, key, &head, length, false);
        let _ = self.engine.send(now, key, Bytes::from(text.into_bytes()));
        let _ = self.engine.finish(now, key, None);
        self.engine.shutdown(now, key.conn());
        true
      }
      Step::Begin => {
        let head = ResponseHead::new(StatusCode::OK);
        let _ = self
          .engine
          .respond(now, key, &head, BodyLength::Unknown, false);
        let _ = self.engine.send(now, key, Bytes::from(b"begun".to_vec()));
        false
      }
      Step::End => {
        let _ = self.engine.send(now, key, Bytes::from(b", done".to_vec()));
        let _ = self.engine.finish(now, key, None);
        true
      }
      Step::MovedTo(number) => {
        let mut head = ResponseHead::new(StatusCode::TEMPORARY_REDIRECT);
        let to = format!("/{number}");
        head.fields_mut().append("location", to).unwrap();
        let _ = self
          .engine
          .respond(now, key, &head, BodyLength::Exact(0), true);
        true
      }
      Step::Reset(code) | Step::ResetNow(code) => {
        self.engine.reset(now, key, code);
        true
      }
      Step::Close(code) => {
        self.engine.abort(now, key.conn(), code);
        true
      }
      Step::GoAway => {
        self.engine.shutdown(now, key.conn());
        false
      }
    };
    if is_over {
      self.engine.release(now, key);
      self.open.remove(&key);
    }
    !is_over
  }

  fn transmit(&mut self) {
    let mut datagram = Vec::new();
    while let Some(transmit) = self.engine.poll_transmit(Instant::now(), 1, &mut datagram) {
      if self.path.passes() {
        let _ = self.socket.send_to(&datagram, transmit.destination());
      }
    }
  }

  fn receive(&mut self) {
    let mut datagram = [0; 2_048];
    if let Ok((length, from)) = self.socket.recv_from(&mut datagram) {
      self.path.arrive(from);
      self.held.push_back((from, datagram[..length].to_vec()));
    }
    for _ in 0..self.held.len() {
      let Some((from, datagram)) = self.held.pop_front() else {
        break;
      };
      if !self.path.is_open_for(from) {
        self.held.push_back((from, datagram));
      } else if self.path.passes_from(from) {
        self
          .engine
          .handle_datagrams(Instant::now(), &RecvMeta::new(from), &datagram);
      }
    }
  }
}

fn number_in(path: &str) -> u64 {
  path.trim_start_matches('/').parse().unwrap()
}

/// The server over TCP: `serve`, on a runtime and a thread of its own.
struct Tcp {
  stop: Option<oneshot::Sender<()>>,
  thread: Option<thread::JoinHandle<()>>,
}

impl Tcp {
  fn start(
    listener: TcpListener,
    setup: &Setup,
    tls: Option<TlsServer>,
    alt_svc_port: Option<u16>,
    book: Arc<Book>,
  ) -> Self {
    let (stop, stopped) = oneshot::channel::<()>();
    let (dies, delay, closes) = (setup.tcp == OverTcp::Dies, setup.tcp_delay, setup.closes);
    let tcp_status = setup.tcp_status;
    let custom_alt_svc = setup.alt_svc.clone();
    let dynamic_alt_svc = setup.dynamic_alt_svc.clone();
    let alt_svc_once = setup.alt_svc_once;
    let hold_tcp = setup.hold_tcp.clone();
    let early_tcp_head = setup.early_tcp_head;
    let alt_svc_sent = Arc::new(AtomicBool::new(false));
    let handler = {
      let dead = Arc::new(Notify::new());
      let is_dead = Arc::clone(&dead);
      let handler = move |exchange: Exchange<TokioNet>| {
        let (book, dead) = (Arc::clone(&book), Arc::clone(&dead));
        let custom_alt_svc = custom_alt_svc.clone();
        let dynamic_alt_svc = dynamic_alt_svc.clone();
        let hold_tcp = hold_tcp.clone();
        let alt_svc_sent = Arc::clone(&alt_svc_sent);
        async move {
          let over = exchange.info().version().unwrap_or(Version::Http11);
          let from = exchange.info().peer().unwrap().port();
          let (request, responder) = exchange.into_parts();
          let number = number_in(request.head().path());
          let alt_used: Vec<String> = request
            .head()
            .fields()
            .get_all("alt-used")
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
          book.alt_used.lock().unwrap().push((number, over, alt_used));
          if early_tcp_head && request.head().method() == &fulmar_http::Method::POST {
            let head = Response::new(StatusCode::OK).map_body(|_| ());
            let mut writer = responder.start(head, BodyLength::Unknown).await.unwrap();
            let body = request.into_body().collect(1 << 20).await.unwrap();
            assert_eq!(body.len(), 32 * 1024);
            writer
              .send(Bytes::from(number.to_string().into_bytes()))
              .await
              .unwrap();
            let _ = writer.finish(None).await;
            return;
          }
          if request.into_body().collect(1 << 20).await.is_err() {
            return;
          }
          book.whole.lock().unwrap().push(Entry {
            number,
            over,
            from,
            refused: false,
          });
          if dies && number != WARM {
            // Everything of this server ends here, with this handler.
            dead.notify_one();
            return std::future::pending().await;
          }
          if let Some((hold_num, ref release)) = hold_tcp
            && number == hold_num
          {
            let head = Response::new(StatusCode::OK).map_body(|_| ());
            let mut writer = responder.start(head, BodyLength::Unknown).await.unwrap();
            writer.send(Bytes::from(b"chunk-".to_vec())).await.unwrap();
            release.notified().await;
            writer
              .send(Bytes::from(number.to_string().into_bytes()))
              .await
              .unwrap();
            let _ = writer.finish(None).await;
            return;
          }
          sleep(delay).await;
          let mut answer = Response::new(tcp_status).with_body(number.to_string());
          if let Some(alt) = custom_alt_svc
            && (!alt_svc_once || !alt_svc_sent.swap(true, Ordering::AcqRel))
          {
            answer = answer.with_field("alt-svc", alt).unwrap();
          }
          if let Some(ref dynamic) = dynamic_alt_svc
            && let Some(alt) = dynamic.lock().unwrap().clone()
          {
            answer = answer.with_field("alt-svc", alt).unwrap();
          }
          if closes {
            answer = answer.with_field("connection", "close").unwrap();
          }
          let _ = responder.respond(answer).await;
        }
      };
      (handler, is_dead)
    };
    let mut accept = AcceptorOptions::new();
    if let Some(tls) = tls {
      accept = accept.with_tls(tls);
    }
    let thread = thread::spawn(move || {
      let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
      runtime.block_on(async move {
        let (handler, is_dead) = handler;
        listener.set_nonblocking(true).unwrap();
        let listener = agnostic_net::tokio::TcpListener::try_from(listener).unwrap();
        let mut server_opts = ServerOptions::new(accept).unwrap();
        if let Some(port) = alt_svc_port {
          server_opts = server_opts.with_alt_svc(port, Duration::from_secs(3_600));
        }
        let options = ServeOptions::new(server_opts);
        let never = std::future::pending();
        tokio::select! {
          _ = serve::<TokioNet, _, _, _>(listener, options, handler, never) => {}
          _ = stopped => {}
          () = is_dead.notified() => {}
        }
      });
    });
    Self {
      stop: Some(stop),
      thread: Some(thread),
    }
  }
}

impl Drop for Tcp {
  fn drop(&mut self) {
    drop(self.stop.take());
    if let Some(thread) = self.thread.take() {
      let ended = thread.join();
      assert!(ended.is_ok() || thread::panicking(), "the server panicked");
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------------------------

/// Whom a client trusts, and what a server shows.
struct Trust {
  roots: RootCertStore,
  identity: Arc<Identity<'static>>,
  key: Vec<u8>,
  other_identity: Arc<Identity<'static>>,
  other_key: Vec<u8>,
}

impl Trust {
  fn new() -> Self {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();

    let params = CertificateParams::new(["127.0.0.1".to_owned()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate: CertificateDer<'static> = params.signed_by(&key, &issuer).unwrap().into();

    let other_params = CertificateParams::new(["other.example".to_owned()]).unwrap();
    let other_key = KeyPair::generate().unwrap();
    let other_cert: CertificateDer<'static> =
      other_params.signed_by(&other_key, &issuer).unwrap().into();
    Self {
      roots,
      identity: Arc::new(Identity::from_cert_chain(vec![certificate]).unwrap()),
      key: key.serialize_der(),
      other_identity: Arc::new(Identity::from_cert_chain(vec![other_cert]).unwrap()),
      other_key: other_key.serialize_der(),
    }
  }

  fn client(&self) -> TlsClient {
    let config =
      ClientConfig::builder_with_details(Arc::new(DEFAULT_PROVIDER), Arc::new(SystemClock))
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth()
        .unwrap();
    TlsClient::from_config(Arc::new(config))
  }

  fn server(&self, versions: &[Version]) -> TlsServer {
    let config =
      ServerConfig::builder_with_details(Arc::new(DEFAULT_PROVIDER), Arc::new(SystemClock))
        .with_no_client_auth()
        .with_single_cert(
          Arc::clone(&self.identity),
          PrivateKeyDer::Pkcs8(self.key.clone().into()),
        )
        .unwrap();
    TlsServer::from_config(config, versions).unwrap()
  }

  fn server_wrong_name(&self, versions: &[Version]) -> TlsServer {
    let config =
      ServerConfig::builder_with_details(Arc::new(DEFAULT_PROVIDER), Arc::new(SystemClock))
        .with_no_client_auth()
        .with_single_cert(
          Arc::clone(&self.other_identity),
          PrivateKeyDer::Pkcs8(self.other_key.clone().into()),
        )
        .unwrap();
    TlsServer::from_config(config, versions).unwrap()
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverTcp {
  Answers,
  /// Has a request whole, and is gone.
  Dies,
  /// Nobody listens.
  Absent,
  /// Takes a connection, and says nothing.
  Silent,
  /// Its certificate is of somebody else.
  Untrusted,
  /// Answers without TLS.
  Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverUdp {
  Served,
  /// Nobody listens.
  Closed,
  /// Its certificate is of somebody else.
  Untrusted,
  /// Signed by the trusted CA, but for `other.example` instead of `127.0.0.1`.
  WrongName,
}

#[derive(Clone)]
struct Setup {
  udp: OverUdp,
  tcp: OverTcp,
  /// What the server over TCP speaks.
  versions: &'static [Version],
  tcp_delay: Duration,
  /// Status answered by TCP.
  tcp_status: StatusCode,
  /// The server over TCP closes each connection behind one answer.
  closes: bool,
  /// Bind UDP on a different port than TCP and advertise it through `ServerOptions::with_alt_svc`
  /// unless `alt_svc` overrides the header value.
  alt_port: bool,
  /// Advertise the UDP port via `ServerOptions::with_alt_svc`.
  advertise_alt_svc: bool,
  /// Explicit `alt-svc` header appended by TCP handler (may contain `{port}` placeholder).
  alt_svc: Option<String>,
  /// Dynamic `Alt-Svc` header read on each TCP answer (tests can switch it mid-flight, e.g. to
  /// `"clear"` or another port while a QUIC dial is paused).
  dynamic_alt_svc: Option<Arc<Mutex<Option<String>>>>,
  /// Send `alt_svc` only on the first TCP answer.
  alt_svc_once: bool,
  /// Hold the body of this request number open on TCP until notified.
  hold_tcp: Option<(u64, Arc<Notify>)>,
  /// Send response headers for POST requests on TCP before draining the request body.
  early_tcp_head: bool,
  /// QUIC server sends GOAWAY immediately when a connection completes handshake.
  goaway_on_connect: bool,
  /// How many requests may be open at once over HTTP/3.
  streams: u32,
  script: Script,
}

impl Default for Setup {
  fn default() -> Self {
    Self {
      udp: OverUdp::Served,
      tcp: OverTcp::Answers,
      versions: &[Version::H2, Version::Http11],
      tcp_delay: Duration::ZERO,
      tcp_status: StatusCode::OK,
      closes: false,
      alt_port: false,
      advertise_alt_svc: false,
      alt_svc: None,
      dynamic_alt_svc: None,
      alt_svc_once: false,
      hold_tcp: None,
      early_tcp_head: false,
      goaway_on_connect: false,
      streams: 100,
      script: Arc::new(|_| ANSWER),
    }
  }
}

/// An origin with its two servers. The numbers of its requests have two digits at least.
struct World {
  port: u16,
  udp_port: u16,
  trust: Trust,
  setup: Setup,
  path: Arc<Path>,
  book: Arc<Book>,
  quic: Option<Quic>,
  _tcp: Option<Tcp>,
  /// These two hold the port of a server that is silent or not there.
  silent: Option<TcpListener>,
  _absent: Option<tokio::net::TcpSocket>,
  last: AtomicU64,
}

impl World {
  fn new(mut setup: Setup) -> Self {
    let trust = Trust::new();
    let others = Trust::new();
    let (path, book) = (Path::new(), Arc::new(Book::default()));

    let (udp, tcp, absent) = if setup.alt_port {
      let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
      let (tcp, absent) = if setup.tcp == OverTcp::Absent {
        let absent = tokio::net::TcpSocket::new_v4().unwrap();
        absent
          .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .unwrap();
        (None, Some(absent))
      } else {
        let tcp = loop {
          let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
          if tcp.local_addr().unwrap().port() != udp.local_addr().unwrap().port() {
            break tcp;
          }
        };
        (Some(tcp), None)
      };
      (udp, tcp, absent)
    } else {
      // Both ports have the same number, so it has to be free twice.
      loop {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = udp.local_addr().unwrap();
        if setup.tcp == OverTcp::Absent {
          let absent = tokio::net::TcpSocket::new_v4().unwrap();
          if absent.bind(addr).is_ok() {
            break (udp, None, Some(absent));
          }
        } else if let Ok(tcp) = TcpListener::bind(addr) {
          break (udp, Some(tcp), None);
        }
      }
    };
    let udp_port = udp.local_addr().unwrap().port();
    let port = tcp
      .as_ref()
      .map(|t| t.local_addr().unwrap().port())
      .or_else(|| absent.as_ref().map(|a| a.local_addr().unwrap().port()))
      .unwrap_or(udp_port);
    if let Some(alt) = setup.alt_svc.as_mut() {
      *alt = alt.replace("{port}", &udp_port.to_string());
    }

    let tls = match setup.tcp {
      OverTcp::Plain => None,
      OverTcp::Untrusted => Some(others.server(setup.versions)),
      _ => Some(trust.server(setup.versions)),
    };
    let advertise = (setup.advertise_alt_svc && setup.alt_svc.is_none()).then_some(udp_port);
    let (tcp, silent) = match (tcp, setup.tcp) {
      (Some(listener), OverTcp::Silent) => (None, Some(listener)),
      (Some(listener), _) => (
        Some(Tcp::start(
          listener,
          &setup,
          tls,
          advertise,
          Arc::clone(&book),
        )),
        None,
      ),
      (None, _) => (None, None),
    };
    let mut world = Self {
      port,
      udp_port,
      trust,
      setup,
      path,
      book,
      quic: None,
      _tcp: tcp,
      silent,
      _absent: absent,
      last: AtomicU64::new(9),
    };
    match world.setup.udp {
      OverUdp::Served => world.serve_quic(udp, None),
      OverUdp::Untrusted => world.serve_quic(udp, Some(&others)),
      OverUdp::WrongName => {
        world.serve_quic_tls(udp, world.trust.server_wrong_name(&[Version::Http11]))
      }
      OverUdp::Closed => drop(udp),
    }
    world
  }

  fn serve_quic(&mut self, socket: UdpSocket, trust: Option<&Trust>) {
    let tls = trust.unwrap_or(&self.trust).server(&[Version::Http11]);
    self.serve_quic_tls(socket, tls);
  }

  fn serve_quic_tls(&mut self, socket: UdpSocket, tls: TlsServer) {
    // Small heads, so that a test can send one that is too large.
    let common = Limits::server()
      .with_max_head_bytes(2_000)
      .with_max_fields(20);
    let limits = fulmar_h3::Limits::server()
      .with_common(common)
      .with_max_request_streams(self.setup.streams);
    let options = QuicOptions::new(Arc::clone(tls.quic_config())).with_limits(limits);
    self.quic = Some(Quic::start(
      socket,
      QuicConfig::new(options).unwrap(),
      Arc::clone(&self.setup.script),
      self.setup.goaway_on_connect,
      Arc::clone(&self.path),
      Arc::clone(&self.book),
    ));
  }

  fn quic(&self) -> &Quic {
    self.quic.as_ref().unwrap()
  }

  fn origin(&self) -> Origin {
    Origin::parse(&format!("https://127.0.0.1:{}", self.port)).unwrap()
  }

  /// A client that knows of no HTTP/3.
  fn tcp_options(&self) -> ClientOptions {
    let options = ClientOptions::new()
      .with_dial(DialOptions::new().with_tls(self.trust.client()))
      .with_timeouts(clocks());
    #[cfg(feature = "decompress")]
    let options = options.with_decompress(false);
    options
  }

  fn options(&self) -> ClientOptions {
    self.tcp_options().with_http3_at([self.origin()])
  }

  fn alt_svc_options(&self) -> ClientOptions {
    self.tcp_options().with_http3(true)
  }

  fn client(&self) -> ClientHandle {
    ClientHandle::new(self.options()).unwrap()
  }

  fn number(&self) -> u64 {
    self.last.fetch_add(1, Ordering::Relaxed) + 1
  }

  fn url(&self, number: u64) -> String {
    format!("https://127.0.0.1:{}/{number}", self.port)
  }

  fn get(&self, number: u64) -> Request {
    Request::get(&self.url(number)).unwrap()
  }

  fn order(&self, number: u64, mark: Mark) -> Request {
    let order = Request::post(&self.url(number))
      .unwrap()
      .with_body(format!("order {number}"));
    match mark {
      Mark::Order => order,
      Mark::Marked => order.with_idempotent(true),
      Mark::NoRepeat => order.with_idempotent(true).with_retry(false),
    }
  }

  /// How many connections a silent server has got.
  fn silent_connections(&self) -> usize {
    let silent = self.silent.as_ref().unwrap();
    silent.set_nonblocking(true).unwrap();
    std::iter::from_fn(|| silent.accept().ok()).count()
  }

  /// Gives a client an open connection over HTTP/3, also on a machine that is so busy that TCP is
  /// first.
  async fn warm(&self, client: &ClientHandle) {
    let until = Instant::now() + Duration::from_secs(20);
    while hear(WARM, client.send_request(self.get(WARM)).await).await != answer(200, Version::H3) {
      assert!(Instant::now() < until, "no connection over HTTP/3");
      sleep(ms(5)).await;
    }
  }

  /// Asserts that an order that nobody has marked goes over TCP, and that nobody tries HTTP/3 for it.
  async fn next_goes_over_tcp(&self, client: &ClientHandle) {
    let (number, attempts) = (self.number(), self.path.attempts());
    let heard = hear(
      number,
      client.send_request(self.order(number, Mark::Order)).await,
    );
    assert_eq!(heard.await, answer(200, Version::H2), "the next order");
    assert_eq!(self.book.versions(number), [Version::H2]);
    assert_eq!(self.path.attempts(), attempts, "HTTP/3 was tried again");
  }
}

/// What the caller of a request has said about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
  /// Nothing.
  Order,
  /// It may arrive twice.
  Marked,
  /// It may, and the client is not to send it again by itself.
  NoRepeat,
}

const MARKS: [Mark; 3] = [Mark::Order, Mark::Marked, Mark::NoRepeat];

/// What the caller of a request hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
  Answer(u16, Version),
  /// An answer whose body did not come to its end.
  Cut,
  /// The kind, the class and the code.
  Failed(ErrorKind, RetryClass, Option<u64>),
}

const fn answer(status: u16, over: Version) -> Heard {
  Heard::Answer(status, over)
}

fn failed(kind: ErrorKind, class: RetryClass, code: impl Into<Option<Code>>) -> Heard {
  Heard::Failed(kind, class, code.into().map(Code::get))
}

async fn hear(number: u64, result: Result<Response, SendError>) -> Heard {
  match result {
    Ok(response) => {
      let status = response.status().code();
      let over = response.info().and_then(|info| info.version()).unwrap();
      match response.into_body().collect(1_024).await {
        Ok(body) => {
          let expected = number.to_string().into_bytes();
          assert_eq!(body, expected, "this is the answer to another request");
          Heard::Answer(status, over)
        }
        Err(_) => Heard::Cut,
      }
    }
    Err(failed) => {
      let (error, request) = failed.into_parts();
      if error.retry_class() == RetryClass::Unprocessed {
        assert!(request.is_some(), "it comes back: {error:?}");
      }
      Heard::Failed(error.kind(), error.retry_class(), error.code())
    }
  }
}

/// Sends a request in a task of its own.
fn begin(client: &ClientHandle, request: Request) -> JoinHandle<Result<Response, SendError>> {
  let client = client.clone();
  tokio::spawn(async move { client.send_request(request).await })
}

async fn eventually(what: &str, mut is_so: impl FnMut() -> bool) {
  let until = Instant::now() + Duration::from_secs(20);
  while !is_so() {
    assert!(Instant::now() < until, "{what}");
    sleep(ms(2)).await;
  }
}

fn poll_once<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
  future.poll(&mut Context::from_waker(waker))
}

/// The tasks on the runtime of the test. The servers are not on it.
fn tasks() -> usize {
  tokio::runtime::Handle::current()
    .metrics()
    .num_alive_tasks()
}

// ---------------------------------------------------------------------------------------------
// The rows: what ends a request over HTTP/3, what its caller hears, and where the second copy goes
// ---------------------------------------------------------------------------------------------

mod every_row {
  use super::*;

  /// One order over an open connection, and what became of it.
  struct Ran {
    world: World,
    client: ClientHandle,
    mark: Mark,
    number: u64,
    heard: Heard,
  }

  impl Ran {
    /// The first copy gets `steps`, and a second one is answered.
    async fn new(steps: Steps, mark: Mark) -> Self {
      let setup = Setup {
        script: first_copy(steps),
        ..Setup::default()
      };
      Self::with(setup, mark, |options| options).await
    }

    async fn with(
      setup: Setup,
      mark: Mark,
      change: impl FnOnce(ClientOptions) -> ClientOptions,
    ) -> Self {
      let world = World::new(setup);
      let client = ClientHandle::new(change(world.options())).unwrap();
      world.warm(&client).await;
      let number = world.number();
      let heard = hear(number, client.send_request(world.order(number, mark)).await).await;
      Self {
        world,
        client,
        mark,
        number,
        heard,
      }
    }

    /// Asserts what its caller has heard, and which servers have had it.
    fn is(&self, heard: Heard, versions: &[Version]) {
      let had = self.world.book.versions(self.number);
      assert_eq!((self.heard, &had[..]), (heard, versions), "{:?}", self.mark);
    }
  }

  /// The pool gives a connection to one that waits, and that looks at it only when it is closed. So
  /// no octet of the request has left, whatever the connection has said.
  #[tokio::test]
  async fn h1_the_handle_finds_the_connection_closed() {
    for code in [Some(FALLBACK), Some(Code::INTERNAL_ERROR), None] {
      for mark in MARKS {
        let mut runs = 1;
        while !finds_it_closed(code, mark).await {
          runs += 1;
          assert!(runs <= 20, "HTTP/3 is never first");
        }
      }
    }
  }

  /// `code` is what the server closes it with. Without one our own side does. `false` if TCP was
  /// first, on a busy machine: then there is no such connection.
  async fn finds_it_closed(code: Option<Code>, mark: Mark) -> bool {
    let world = World::new(Setup::default());
    // A connection that has been idle for half of this is closed.
    let idle = clocks().with_idle(Some(Duration::from_secs(1)));
    let client = ClientHandle::new(world.options().with_timeouts(idle)).unwrap();
    // The first one dials, and the second one waits for the end of that.
    let (first, second) = (world.number(), world.number());
    let mut dials = pin!(client.send_request(world.order(first, Mark::Order)));
    let mut waits = pin!(client.send_request(world.order(second, mark)));
    assert!(poll_once(dials.as_mut(), Waker::noop()).is_pending());
    assert!(poll_once(waits.as_mut(), Waker::noop()).is_pending());
    if hear(first, dials.await).await != answer(200, Version::H3) {
      return false;
    }
    if let Some(code) = code {
      world.quic().order(Order::Close(code));
    }
    eventually("the connection is closed", || {
      client.stats() == PoolStats::default()
    })
    .await;

    let heard = hear(second, waits.await).await;
    let copies = world.book.versions(second);
    let label = format!("{code:?}, {mark:?}");
    match (code, mark) {
      (Some(FALLBACK), Mark::NoRepeat) => {
        let expected = failed(ErrorKind::OtherVersion, RetryClass::Unprocessed, FALLBACK);
        assert_eq!(heard, expected, "{label}");
        assert_eq!(copies, [], "{label}");
      }
      // A lost HTTP/3 connection repeats once over TCP when retries are enabled, whether the close
      // carried a peer code or not.
      (_, Mark::Order | Mark::Marked) => {
        assert_eq!(heard, answer(200, Version::H2), "{label}");
        assert_eq!(copies, [Version::H2], "{label}");
      }
      (_, Mark::NoRepeat) => {
        let expected = failed(ErrorKind::Closed, RetryClass::Unprocessed, code);
        assert_eq!(heard, expected, "{label}");
        assert_eq!(copies, [], "{label}");
      }
    }
    if code == Some(FALLBACK) {
      world.next_goes_over_tcp(&client).await;
    }
    true
  }

  /// It lies in the inbox of the connection when whoever runs that is gone, here with its runtime.
  #[test]
  fn h1_the_owner_ends_and_it_lies_in_the_inbox() {
    let world = World::new(Setup::default());
    let client = world.client();
    let runtime = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    runtime.block_on(world.warm(&client));

    let number = world.number();
    let mut order = pin!(client.send_request(world.order(number, Mark::NoRepeat)));
    let in_runtime = runtime.enter();
    assert!(poll_once(order.as_mut(), Waker::noop()).is_pending());
    drop(in_runtime);
    drop(runtime);

    let Poll::Ready(result) = poll_once(order.as_mut(), Waker::noop()) else {
      panic!("nobody has answered it");
    };
    let (error, request) = result.unwrap_err().into_parts();
    let heard = (error.kind(), error.retry_class(), error.code());
    assert_eq!(heard, (ErrorKind::Closed, RetryClass::Unprocessed, None));
    assert!(request.is_some(), "it comes back");
    thread::sleep(ms(100));
    assert_eq!(world.book.versions(number), []);
  }

  /// One order has the only stream, and the next one waits for it when the connection ends. None of
  /// its octets has left. `None`: the path is dead.
  #[tokio::test]
  async fn h2_it_waits_for_a_stream() {
    for order in [
      Some(Order::Close(FALLBACK)),
      Some(Order::Close(Code::INTERNAL_ERROR)),
      Some(Order::GoAway),
      None,
    ] {
      let runs = MARKS.map(|mark| async move {
        let world = World::new(Setup {
          streams: 1,
          script: Arc::new(|asked| match asked.number {
            10 => &[Step::Hold, Step::Answer(200)],
            _ => ANSWER,
          }),
          ..Setup::default()
        });
        let idle = clocks().with_idle(Some(ms(1_500)));
        let client = ClientHandle::new(world.options().with_timeouts(idle)).unwrap();
        world.warm(&client).await;

        let (first, second) = (world.number(), world.number());
        let has_it = client.send_request(world.order(first, Mark::Order));
        let waits = client.send_request(world.order(second, mark));
        let ends = async {
          eventually("the first one is there", || {
            world.book.versions(first).len() == 1
          })
          .await;
          // The other one was begun with it, and is in the queue by then.
          sleep(ms(50)).await;
          match order {
            Some(order) => world.quic().order(order),
            None => return world.path.mute(),
          }
          sleep(ms(200)).await;
          world.book.let_go();
        };
        let (first, waits, ()) = tokio::join!(has_it, waits, ends);
        let label = format!("{order:?}, {mark:?}");

        // The one that has the stream is another row: H8, H10, and an exchange that goes on.
        let heard = hear(10, first).await;
        let expected = match order {
          Some(Order::Close(FALLBACK)) => {
            failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK)
          }
          Some(Order::Close(code)) => failed(ErrorKind::Closed, RetryClass::Unknown, code),
          Some(_) => answer(200, Version::H3),
          None => failed(ErrorKind::Closed, RetryClass::Unknown, None),
        };
        assert_eq!(heard, expected, "{label}");

        let heard = hear(second, waits).await;
        let copies = world.book.versions(second);
        if mark == Mark::NoRepeat {
          let (kind, code) = match order {
            Some(Order::Close(FALLBACK)) => (ErrorKind::OtherVersion, Some(FALLBACK)),
            Some(Order::Close(code)) => (ErrorKind::Closed, Some(code)),
            Some(_) => (ErrorKind::Closed, Some(Code::NO_ERROR)),
            None => (ErrorKind::Closed, None),
          };
          assert_eq!(
            heard,
            failed(kind, RetryClass::Unprocessed, code),
            "{label}"
          );
          assert_eq!(copies, [], "{label}");
        } else if matches!(order, Some(Order::Close(FALLBACK))) {
          assert_eq!(heard, answer(200, Version::H2), "{label}");
          assert_eq!(copies, [Version::H2], "{label}");
        } else {
          assert!(matches!(heard, Heard::Answer(200, _)), "{label}: {heard:?}");
          assert_eq!(copies.len(), 1, "{label}");
        }
      });
      join_all(runs).await;
    }
  }

  /// It waits, and a clock of ours or a limit ends that. Nobody sends it again.
  #[tokio::test]
  async fn h3_a_clock_or_a_limit_ends_the_wait() {
    #[derive(Clone, Copy, Debug)]
    enum Limit {
      PoolWait,
      Total,
      Queue,
      Head,
    }
    for limit in [Limit::PoolWait, Limit::Total, Limit::Queue, Limit::Head] {
      for mark in MARKS {
        let world = World::new(Setup {
          streams: 1,
          script: Arc::new(|asked| match asked.number {
            10 => &[Step::Hold, Step::Answer(200)],
            _ => ANSWER,
          }),
          ..Setup::default()
        });
        let mut options = world.options();
        if matches!(limit, Limit::PoolWait) {
          options = options.with_timeouts(clocks().with_pool_wait(Some(ms(300))));
        }
        if matches!(limit, Limit::Queue) {
          options = options.with_pool(PoolLimits::default().with_max_waiters_per_origin(1));
        }
        let client = ClientHandle::new(options).unwrap();
        world.warm(&client).await;

        let holds = begin(&client, world.order(world.number(), Mark::Order));
        eventually("the first one is there", || {
          world.book.versions(10).len() == 1
        })
        .await;
        let mut before = None;
        if matches!(limit, Limit::Queue) {
          let number = world.number();
          let order = world.order(number, Mark::Order);
          before = Some((number, begin(&client, order)));
          sleep(ms(50)).await;
        }
        let number = world.number();
        let mut order = world.order(number, mark);
        let expected = match limit {
          Limit::PoolWait => ErrorKind::Timeout(Phase::PoolWait),
          Limit::Total => {
            order = order.with_total_timeout(ms(300));
            ErrorKind::Timeout(Phase::Total)
          }
          Limit::Queue => ErrorKind::PoolFull,
          Limit::Head => {
            // It is looked at when it gets a stream.
            order = order.with_field("x-large", "x".repeat(4_000)).unwrap();
            world.book.let_go();
            ErrorKind::InvalidMessage
          }
        };
        let heard = hear(number, client.send_request(order).await).await;
        let label = format!("{limit:?}, {mark:?}");
        let expected = failed(expected, RetryClass::Unprocessed, None);
        assert_eq!(heard, expected, "{label}");
        world.book.let_go();
        let first = hear(10, holds.await.unwrap()).await;
        assert_eq!(first, answer(200, Version::H3), "{label}");
        if let Some((number, before)) = before {
          let before = hear(number, before.await.unwrap()).await;
          assert_eq!(before, answer(200, Version::H3), "{label}");
        }
        assert_eq!(world.book.versions(number), [], "{label}");
      }
    }
  }

  /// The order is on its way when the server says up to where it has taken requests.
  #[tokio::test]
  async fn h4_goaway_leaves_its_stream_out() {
    for mark in MARKS {
      let world = World::new(Setup::default());
      let client = world.client();
      world.warm(&client).await;
      // What it sends from now on is lost, and what the server says arrives.
      world.path.mute();
      let (number, arrived) = (world.number(), world.path.arrived());
      let order = begin(&client, world.order(number, mark));
      eventually("the order has left", || world.path.arrived() > arrived).await;
      world.quic().order(Order::GoAway);

      let heard = hear(number, order.await.unwrap()).await;
      let copies = world.book.versions(number);
      if mark == Mark::NoRepeat {
        let expected = failed(ErrorKind::Closed, RetryClass::Unprocessed, Code::NO_ERROR);
        assert_eq!(heard, expected);
        assert_eq!(copies, []);
      } else {
        assert!(
          matches!(heard, Heard::Answer(200, _)),
          "{mark:?}: {heard:?}"
        );
        assert_eq!(copies.len(), 1, "{mark:?}");
      }
    }
  }

  #[tokio::test]
  async fn h5_the_stream_is_rejected() {
    for mark in MARKS {
      let ran = Ran::new(&[Step::Reset(REJECTED)], mark).await;
      if mark == Mark::NoRepeat {
        ran.is(
          failed(ErrorKind::Reset, RetryClass::Unprocessed, REJECTED),
          &[Version::H3],
        );
      } else {
        ran.is(answer(200, Version::H3), &[Version::H3, Version::H3]);
      }
    }
  }

  /// The server has the order, and says that it does not serve it over HTTP/3. That is no word that
  /// nothing was done. A download keeps the connection open, and it goes on, but nobody gets into it
  /// any more.
  #[tokio::test]
  async fn h6_version_fallback_on_the_stream() {
    const DOWNLOAD: u64 = 10;
    let refusals: [Steps; 2] = [
      &[Step::Reset(FALLBACK)],
      &[Step::Interim, Step::Pause, Step::Reset(FALLBACK)],
    ];
    for refusal in refusals {
      for redirects in [0, 3] {
        for mark in MARKS {
          let world = World::new(Setup {
            script: Arc::new(move |asked| match asked.number {
              DOWNLOAD => &[Step::Begin, Step::Hold, Step::End],
              _ => refusal,
            }),
            ..Setup::default()
          });
          let client = ClientHandle::new(world.options().with_redirects(redirects)).unwrap();
          world.warm(&client).await;
          let download = client
            .send_request(world.get(world.number()))
            .await
            .unwrap();
          let (number, attempts) = (world.number(), world.path.attempts());

          let heard = hear(number, client.send_request(world.order(number, mark)).await).await;
          let copies = world.book.versions(number);
          let label = format!("{refusal:?}, {mark:?}, redirects: {redirects}");
          if mark == Mark::Marked {
            assert_eq!(heard, answer(200, Version::H2), "{label}");
            assert_eq!(copies, [Version::H3, Version::H2], "{label}");
          } else {
            let expected = failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK);
            assert_eq!(heard, expected, "{label}");
            assert_eq!(copies, [Version::H3], "{label}");
          }
          assert_eq!(world.path.attempts(), attempts, "{label}: a repeat raced");

          world.next_goes_over_tcp(&client).await;
          world.book.let_go();
          let body = download.into_body().collect(1_024).await.unwrap();
          assert_eq!(body, b"begun, done", "{label}: what was open goes on");
        }
      }
    }
  }

  /// A server that has begun to answer has read the request, whatever it says then.
  #[tokio::test]
  async fn h7_a_refusal_behind_an_interim_answer() {
    for mark in MARKS {
      let world = World::new(Setup {
        script: first_copy(REJECTED_BEHIND_INTERIM),
        ..Setup::default()
      });
      // So the body goes out for the 100 alone.
      let patient = clocks().with_continue_wait(None);
      let client = ClientHandle::new(world.options().with_timeouts(patient)).unwrap();
      world.warm(&client).await;
      let number = world.number();
      let order = world.order(number, mark).with_expect_continue(true);
      let heard = hear(number, client.send_request(order).await).await;
      let expected = failed(ErrorKind::Reset, RetryClass::Unknown, REJECTED);
      assert_eq!(heard, expected, "{mark:?}");
      assert_eq!(world.book.versions(number), [Version::H3], "{mark:?}");
    }
  }

  #[tokio::test]
  async fn h8_version_fallback_on_the_connection() {
    for redirects in [0, 3] {
      for mark in MARKS {
        let setup = Setup {
          script: first_copy(&[Step::Close(FALLBACK)]),
          ..Setup::default()
        };
        let ran = Ran::with(setup, mark, |options| options.with_redirects(redirects)).await;
        if mark == Mark::Marked {
          ran.is(answer(200, Version::H2), &[Version::H3, Version::H2]);
        } else {
          ran.is(
            failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK),
            &[Version::H3],
          );
        }
        ran.world.next_goes_over_tcp(&ran.client).await;
      }
    }
  }

  /// Nothing was heard for a second, then an order goes out, and the server does not know the
  /// connection any more, or nothing comes back until QUIC gives up.
  #[tokio::test]
  async fn h9_an_idle_connection_has_been_forgotten() {
    let runs = [true, false].into_iter().flat_map(|resets| {
      MARKS.map(|mark| async move {
        let world = World::new(Setup::default());
        // Our own side closes a connection that has been idle for half of it.
        let idle = clocks().with_idle(Some(Duration::from_secs(4)));
        let client = ClientHandle::new(world.options().with_timeouts(idle)).unwrap();
        world.warm(&client).await;
        sleep(ms(1_200)).await;
        if resets {
          world.quic().order(Order::Forget);
        } else {
          world.path.mute();
        }

        let number = world.number();
        let heard = hear(number, client.send_request(world.order(number, mark)).await).await;
        let copies = world.book.versions(number);
        let label = format!("{mark:?}, reset: {resets}");
        if mark == Mark::Marked {
          assert!(matches!(heard, Heard::Answer(200, _)), "{label}: {heard:?}");
          assert_eq!(copies.len(), 1, "{label}");
        } else {
          let expected = failed(ErrorKind::Closed, RetryClass::IdleClosed, None);
          assert_eq!(heard, expected, "{label}");
          assert_eq!(copies, [], "{label}");
        }
      })
    });
    join_all(runs).await;
  }

  #[tokio::test]
  async fn h10_the_connection_ends_in_another_way() {
    let ends: [(Code, Steps); 2] = [
      (Code::NO_ERROR, &[Step::Close(Code::NO_ERROR)]),
      (Code::INTERNAL_ERROR, &[Step::Close(Code::INTERNAL_ERROR)]),
    ];
    for (code, steps) in ends {
      for mark in MARKS {
        let ran = Ran::new(steps, mark).await;
        ran.is(
          failed(ErrorKind::Closed, RetryClass::Unknown, code),
          &[Version::H3],
        );
      }
    }
  }

  #[tokio::test]
  async fn h11_the_stream_is_reset_with_another_code() {
    let ends: [(Code, Steps); 3] = [
      (Code::NO_ERROR, &[Step::Reset(Code::NO_ERROR)]),
      (Code::INTERNAL_ERROR, &[Step::Reset(Code::INTERNAL_ERROR)]),
      (
        Code::REQUEST_CANCELLED,
        &[Step::Reset(Code::REQUEST_CANCELLED)],
      ),
    ];
    for (code, steps) in ends {
      for mark in MARKS {
        let ran = Ran::new(steps, mark).await;
        ran.is(
          failed(ErrorKind::Reset, RetryClass::Unknown, code),
          &[Version::H3],
        );
      }
    }
  }

  /// The server has it, and one of our clocks is over, or its answer is not one.
  #[tokio::test]
  async fn h12_a_clock_or_a_fault_of_the_answer_ends_it() {
    for mark in MARKS {
      let silent = || Setup {
        script: first_copy(SILENCE),
        ..Setup::default()
      };
      let ran = Ran::with(silent(), mark, |options| {
        options.with_timeouts(clocks().with_response_head(Some(ms(300))))
      })
      .await;
      let clock = ErrorKind::Timeout(Phase::ResponseHead);
      ran.is(failed(clock, RetryClass::Unknown, None), &[Version::H3]);

      let ran = Ran::with(silent(), mark, |options| {
        options.with_total_timeout(Duration::from_secs(1))
      })
      .await;
      let clock = ErrorKind::Timeout(Phase::Total);
      ran.is(failed(clock, RetryClass::Unknown, None), &[Version::H3]);

      let interim = Setup {
        script: first_copy(&[Step::Interim, Step::Interim, Step::Interim]),
        ..Setup::default()
      };
      let ran = Ran::with(interim, mark, |options| {
        options.with_limits(Limits::client().with_max_interim(2))
      })
      .await;
      ran.is(
        failed(ErrorKind::Protocol, RetryClass::Unknown, None),
        &[Version::H3],
      );
    }
  }

  /// Whoever runs the connection panics, here in the waker of somebody else.
  #[tokio::test]
  async fn h13_the_owner_panics() {
    struct Panics;
    impl Wake for Panics {
      fn wake(self: Arc<Self>) {
        panic!("the panic of h13_the_owner_panics");
      }
    }

    for mark in MARKS {
      let world = World::new(Setup {
        script: Arc::new(|asked| match asked.number {
          10 => SILENCE,
          _ => ANSWER,
        }),
        ..Setup::default()
      });
      let client = world.client();
      world.warm(&client).await;
      let number = world.number();
      let order = begin(&client, world.order(number, mark));
      eventually("the server has it", || {
        world.book.versions(number).len() == 1
      })
      .await;

      let other = world.number();
      let mut other = pin!(client.send_request(world.order(other, Mark::Order)));
      let waker = Waker::from(Arc::new(Panics));
      assert!(poll_once(other.as_mut(), &waker).is_pending());
      let failed = order.await.unwrap().unwrap_err();
      let (error, request) = failed.into_parts();
      let heard = (error.kind(), error.retry_class(), error.code());
      assert_eq!(heard, (ErrorKind::Internal, RetryClass::Unknown, None));
      assert!(request.is_none(), "nobody knows where it is");
      assert_eq!(world.book.versions(number), [Version::H3]);
    }
  }

  /// Whatever the status is, it is the answer. But for a 417 to a request that has asked before it
  /// sent its body: that one goes out once more, and does not ask.
  #[tokio::test]
  async fn h14_an_answer_comes() {
    let answers: [(u16, Steps); 5] = [
      (200, ANSWER),
      (404, &[Step::Answer(404)]),
      (417, &[Step::Answer(417)]),
      (421, &[Step::Answer(421)]),
      (503, &[Step::Answer(503)]),
    ];
    for (status, steps) in answers {
      for mark in MARKS {
        let ran = Ran::new(steps, mark).await;
        ran.is(answer(status, Version::H3), &[Version::H3]);
      }
    }
    for mark in MARKS {
      let world = World::new(Setup {
        script: Arc::new(|asked| {
          if asked.expects_continue {
            &[Step::Answer(417)]
          } else {
            ANSWER
          }
        }),
        ..Setup::default()
      });
      let client = world.client();
      world.warm(&client).await;
      let number = world.number();
      let order = world.order(number, mark).with_expect_continue(true);
      let heard = hear(number, client.send_request(order).await).await;
      let (status, whole) = match mark {
        Mark::NoRepeat => (417, 0),
        Mark::Order | Mark::Marked => (200, 1),
      };
      assert_eq!(heard, answer(status, Version::H3), "{mark:?}");
      assert_eq!(world.book.heads(number), whole + 1, "{mark:?}");
      assert_eq!(world.book.versions(number).len(), whole, "{mark:?}");
    }
  }

  /// The first copy may have been acted on, and the second one has not left. Its caller hears about
  /// the first.
  #[tokio::test]
  async fn s2_the_class_is_the_worse_of_the_two() {
    for redirects in [0, 3] {
      let setup = Setup {
        tcp: OverTcp::Absent,
        script: first_copy(&[Step::Reset(FALLBACK)]),
        ..Setup::default()
      };
      let ran = Ran::with(setup, Mark::Marked, |options| {
        options.with_redirects(redirects)
      })
      .await;
      ran.is(
        failed(ErrorKind::Connect, RetryClass::Unknown, None),
        &[Version::H3],
      );

      // The second copy is refused as well, over HTTP/3: reported, and the origin is known by it.
      let setup = Setup {
        script: Arc::new(|asked| match asked.copies {
          0 => &[Step::Reset(REJECTED)],
          _ => &[Step::Reset(FALLBACK)],
        }),
        ..Setup::default()
      };
      let ran = Ran::with(setup, Mark::Marked, |options| {
        options.with_redirects(redirects)
      })
      .await;
      ran.is(
        failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK),
        &[Version::H3, Version::H3],
      );
      ran.world.next_goes_over_tcp(&ran.client).await;
    }
  }

  /// The request that is made of a redirect has a first and a second time of its own.
  #[tokio::test]
  async fn s3_a_redirect_begins_anew() {
    let world = World::new(Setup {
      script: Arc::new(|asked| match (asked.number, asked.copies) {
        (_, 0) => &[Step::Reset(REJECTED)],
        (10, _) => &[Step::MovedTo(11)],
        _ => ANSWER,
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.options().with_redirects(1)).unwrap();
    world.warm(&client).await;
    let order = world.order(world.number(), Mark::Order);
    let heard = hear(11, client.send_request(order).await).await;
    assert_eq!(heard, answer(200, Version::H3));
    assert_eq!(world.book.versions(10), [Version::H3, Version::H3]);
    assert_eq!(world.book.versions(11), [Version::H3, Version::H3]);
  }
}

// ---------------------------------------------------------------------------------------------
// The pool and the race
// ---------------------------------------------------------------------------------------------

/// The origin is known as HTTP/1.1, so each request dials for itself. The first one that does tries
/// HTTP/3 and waits for it, and a connection that another request is done with goes to it meanwhile.
/// Its dial goes on without it.
#[tokio::test]
async fn given_meanwhile() {
  let world = World::new(Setup {
    versions: &[Version::Http11],
    tcp_delay: ms(20),
    ..Setup::default()
  });
  let client = world.client();
  // TCP is first, and then HTTP/3 comes and is closed again. It has not failed.
  world.path.set_gate(Gate::Shut);
  let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
  assert_eq!(heard, answer(200, Version::Http11));
  world.path.set_gate(Gate::Open);
  eventually("a late connection", || {
    client.stats().shared() == 1 && world.book.connected() == 1
  })
  .await;
  world.quic().order(Order::Close(Code::NO_ERROR));
  let parked = PoolStats::default().with_idle(1);
  eventually("it is closed", || client.stats() == parked).await;

  world.path.set_gate(Gate::Shut);
  let numbers: Vec<u64> = (0..10).map(|_| world.number()).collect();
  let answers = join_all(numbers.iter().map(|&number| {
    let order = client.send_request(world.order(number, Mark::Order));
    async move { hear(number, order.await).await }
  }));
  for (number, heard) in numbers.iter().zip(answers.await) {
    assert_eq!(heard, answer(200, Version::Http11), "{number}");
    assert_eq!(world.book.versions(*number), [Version::Http11], "{number}");
  }
  assert_eq!(world.path.attempts(), 2, "one of the ten has tried HTTP/3");

  // The first one took the connection that was parked, and the second one began the race.
  let whole = world.book.whole.lock().unwrap().clone();
  let at = whole.iter().position(|entry| entry.number == numbers[1]);
  let (before, racer) = whole.split_at(at.unwrap());
  assert!(
    before.iter().any(|entry| entry.from == racer[0].from),
    "the one that dialled waited for its own dial"
  );

  // What its dial brings is for others.
  world.path.set_gate(Gate::Open);
  eventually("HTTP/3 of the dial", || client.stats().shared() == 1).await;
  let number = world.number();
  let heard = hear(
    number,
    client.send_request(world.order(number, Mark::Order)).await,
  );
  assert_eq!(heard.await, answer(200, Version::H3));
}

/// Polls `future` so many times, each time when somebody wakes it, and drops it then.
async fn polled<F: Future>(mut times: usize, future: F) -> Option<F::Output> {
  let mut future = pin!(future);
  poll_fn(|cx| {
    if times == 0 {
      return Poll::Ready(None);
    }
    times -= 1;
    match future.as_mut().poll(cx) {
      Poll::Ready(output) => Poll::Ready(Some(output)),
      // Nobody waits for the wake that would be answered with nothing.
      Poll::Pending if times == 0 => Poll::Ready(None),
      Poll::Pending => Poll::Pending,
    }
  })
  .await
}

/// `send_request` is dropped after each number of polls, up to the answer.
#[tokio::test]
async fn dropped_at_every_pending() {
  for gate in [Gate::Open, Gate::After(ms(130))] {
    // TCP begins, and is never ready. So HTTP/3 is first, on every machine.
    let world = World::new(Setup {
      tcp: OverTcp::Silent,
      ..Setup::default()
    });
    world.path.set_gate(gate);
    for polls in 0.. {
      let client = world.client();
      let number = world.number();
      let order = client.send_request(world.order(number, Mark::Order));
      let is_over = match polled(polls, order).await {
        Some(result) => {
          let heard = hear(number, result).await;
          assert_eq!(heard, answer(200, Version::H3));
          true
        }
        None => false,
      };

      // Whatever it has left behind closes, and then the next dial tries HTTP/3 again.
      let close = async || {
        let label = format!("{gate:?}, {polls} polls");
        eventually(&label, || {
          if client.stats().shared() > 0 {
            world.quic().order(Order::Close(Code::NO_ERROR));
          }
          client.stats() == PoolStats::default()
        })
        .await;
      };
      close().await;
      let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
      assert_eq!(heard, answer(200, Version::H3), "{polls} polls");
      close().await;

      let copies = world.book.versions(number).len();
      assert!(copies <= 1, "{polls} polls: {copies} copies");
      if is_over {
        assert_eq!(copies, 1);
        assert!(polls > 2, "it was over after {polls} polls");
        break;
      }
    }
  }
}

/// A dial that ends with its request leaves no start for HTTP/3, so the next one has TCP at once
/// beside it. When that attempt has ended, HTTP/3 has a start again.
#[tokio::test]
async fn the_start_is_for_the_origin() {
  // TCP begins, and is never ready. So each answer comes over HTTP/3.
  let world = World::new(Setup {
    tcp: OverTcp::Silent,
    ..Setup::default()
  });
  // With one permit the pool cannot go on with a dial.
  let limits = PoolLimits::default().with_max_connections(1);
  let client = ClientHandle::new(world.options().with_pool(limits)).unwrap();
  for round in 0..3 {
    let given_up = client.send_request(world.get(WARM));
    assert!(polled(1, given_up).await.is_none());
    let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
    assert_eq!(heard, answer(200, Version::H3));
    eventually("it is closed", || {
      if client.stats().shared() > 0 {
        world.quic().order(Order::Close(Code::NO_ERROR));
      }
      client.stats() == PoolStats::default()
    })
    .await;
    // The second one has made it. The first one was gone before the start was over.
    assert_eq!(world.silent_connections(), 1, "round {round}");
  }
}

/// HTTP/3 is ready behind TCP. The first request does not wait for it, and the next one has it.
#[tokio::test]
async fn late_and_offered() {
  for versions in [&[Version::H2, Version::Http11][..], &[Version::Http11]] {
    let world = World::new(Setup::default());
    let client = ClientHandle::new(world.options().with_versions(versions)).unwrap();
    world.path.set_gate(Gate::Shut);
    let number = world.number();
    let heard = hear(
      number,
      client.send_request(world.order(number, Mark::Order)).await,
    );
    assert_eq!(heard.await, answer(200, versions[0]));
    assert_eq!(world.book.connected(), 0);

    world.path.set_gate(Gate::Open);
    let over_tcp = usize::from(versions[0] == Version::H2);
    eventually("it is offered", || client.stats().shared() == over_tcp + 1).await;
    let number = world.number();
    let heard = hear(
      number,
      client.send_request(world.order(number, Mark::Order)).await,
    );
    assert_eq!(heard.await, answer(200, Version::H3));
    assert_eq!(world.path.attempts(), 1);
  }
}

/// The client is gone when HTTP/3 is ready. An attempt keeps no pool alive, and nothing is left of it.
#[tokio::test]
async fn late_and_nobody_there() {
  let world = World::new(Setup::default());
  let client = world.client();
  world.path.set_gate(Gate::Shut);
  let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
  assert_eq!(heard, answer(200, Version::H2));
  drop(client);
  world.path.set_gate(Gate::Open);
  eventually("it is ready", || world.book.connected() == 1).await;
  eventually("it is closed", || world.book.closed() == 1).await;
  eventually("no task is left", || tasks() == 0).await;
}

/// Nothing comes back over UDP, and neither `connect` nor `idle` has a limit. The attempt behind
/// TCP ends by its own clock.
#[tokio::test]
async fn late_and_no_answer() {
  let world = World::new(Setup::default());
  world.path.set_budget(0);
  let limits = clocks().with_connect(None).with_idle(None);
  let client = ClientHandle::new(world.options().with_timeouts(limits)).unwrap();
  let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
  assert_eq!(heard, answer(200, Version::H2));
  drop(client);
  eventually("the attempt alone is left", || tasks() == 1).await;
  eventually("no task is left", || tasks() == 0).await;
}

/// HTTP/3 is ready behind TCP, but meanwhile the server has refused it on the connection before.
/// The new one is closed, and nobody gets it.
#[tokio::test]
async fn late_and_refused_meanwhile() {
  let world = World::new(Setup {
    versions: &[Version::Http11],
    closes: true,
    script: first_copy(&[Step::GoAway, Step::Hold, Step::Reset(FALLBACK)]),
    ..Setup::default()
  });
  let client = world.client();
  world.warm(&client).await;
  let (connected, attempts) = (world.book.connected(), world.path.attempts());

  // The first connection has an order, and takes no other. So the next one dials.
  let first = world.number();
  let order = begin(&client, world.order(first, Mark::Order));
  eventually("the server goes away", || client.stats().draining() == 1).await;
  world.path.set_gate(Gate::ShutSince(Instant::now()));
  let next = world.number();
  let heard = client.send_request(world.order(next, Mark::Order)).await;
  assert_eq!(hear(next, heard).await, answer(200, Version::Http11));
  assert_eq!(world.path.attempts(), attempts + 1);

  world.book.let_go();
  let heard = hear(first, order.await.unwrap()).await;
  let refused = failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK);
  assert_eq!(heard, refused);

  world.path.set_gate(Gate::Open);
  eventually("it is ready", || world.book.connected() == connected + 1).await;
  eventually("both are closed", || world.book.closed() == connected + 1).await;
  eventually("the pool is empty", || {
    client.stats() == PoolStats::default()
  })
  .await;
}

/// The error is the one that there would have been without HTTP/3, and nothing is learned.
#[tokio::test]
async fn both_fail() {
  // Windows asks three times before it says that nobody listens on a TCP port.
  let connect = if cfg!(windows) { ms(4_000) } else { ms(400) };
  let limits = clocks().with_connect(Some(connect)).with_tls(Some(ms(400)));
  let refused: &[OverUdp] = if cfg!(target_os = "linux") {
    &[OverUdp::Closed]
  } else {
    // Whether an ICMP message comes to a socket is a matter of the system.
    &[]
  };
  for &udp in [OverUdp::Served, OverUdp::Untrusted].iter().chain(refused) {
    for (tcp, kind) in [
      (OverTcp::Absent, ErrorKind::Connect),
      (OverTcp::Silent, ErrorKind::Timeout(Phase::Tls)),
      (OverTcp::Untrusted, ErrorKind::Tls),
    ] {
      let world = World::new(Setup {
        udp,
        tcp,
        ..Setup::default()
      });
      if udp == OverUdp::Served {
        // All is lost on the way.
        world.path.set_budget(0);
      }
      let client = ClientHandle::new(world.options().with_timeouts(limits)).unwrap();
      for attempts in [1, 2] {
        let number = world.number();
        let heard = hear(
          number,
          client.send_request(world.order(number, Mark::Order)).await,
        )
        .await;
        let label = format!("{udp:?}, {tcp:?}");
        let expected = failed(kind, RetryClass::Unprocessed, None);
        if cfg!(target_os = "macos") && tcp == OverTcp::Absent {
          let timed_out = failed(
            ErrorKind::Timeout(Phase::Connect),
            RetryClass::Unprocessed,
            None,
          );
          assert!(
            heard == expected || heard == timed_out,
            "{label}: got {heard:?}, expected {expected:?} or {timed_out:?}"
          );
        } else {
          assert_eq!(heard, expected, "{label}");
        }
        assert_eq!(world.book.versions(number), [], "{label}");
        if udp != OverUdp::Closed {
          assert_eq!(world.path.attempts(), attempts, "{label}");
        }
        assert_eq!(client.stats(), PoolStats::default(), "{label}");
      }
    }
  }
}

/// However many requests dial, there is one attempt over HTTP/3, and nobody waits for it but the one
/// that has begun it.
#[tokio::test]
async fn one_attempt_at_a_time() {
  let ten = async |world: &World, client: &ClientHandle| {
    let numbers: Vec<u64> = (0..10).map(|_| world.number()).collect();
    let orders = numbers.iter().map(|&number| {
      let order = client.send_request(world.order(number, Mark::Order));
      async move { hear(number, order.await).await }
    });
    join_all(orders).await
  };

  // HTTP/3 is first, because TCP is never ready: all ten have the one connection, and wait for the
  // one dial that makes it. On a busy machine that has begun TCP too.
  for versions in [&[Version::H2, Version::Http11][..], &[Version::Http11]] {
    let world = World::new(Setup {
      tcp: OverTcp::Silent,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.options().with_versions(versions)).unwrap();
    assert_eq!(ten(&world, &client).await, [answer(200, Version::H3); 10]);
    assert_eq!((world.path.attempts(), world.book.connected()), (1, 1));
    assert!(world.silent_connections() <= 1, "{versions:?}");
  }

  // HTTP/3 is last. One request waits until TCP begins, and then nine more connections are needed.
  // They are made and used while HTTP/3 is still under way.
  let world = World::new(Setup {
    versions: &[Version::Http11],
    ..Setup::default()
  });
  let client = world.client();
  world.path.set_gate(Gate::Shut);
  assert_eq!(
    ten(&world, &client).await,
    [answer(200, Version::Http11); 10]
  );
  assert_eq!((world.path.attempts(), world.book.connected()), (1, 0));
  world.path.set_gate(Gate::Open);
  eventually("it is ready", || {
    client.stats().shared() == 1 && world.book.connected() == 1
  })
  .await;
  assert_eq!(world.path.attempts(), 1);
}

/// Nobody listens on the UDP port, and the system says so: that can be said by anybody, so the next
/// dial asks the port again. If nothing comes back, HTTP/3 has failed there.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn icmp_marks_nothing() {
  let http1 = Setup {
    versions: &[Version::Http11],
    closes: true,
    ..Setup::default()
  };
  let mut world = World::new(Setup {
    udp: OverUdp::Closed,
    ..http1.clone()
  });
  let client = world.client();
  let mut fastest = Duration::MAX;
  for _ in 0..10 {
    let since = Instant::now();
    let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
    assert_eq!(heard, answer(200, Version::Http11));
    fastest = fastest.min(since.elapsed());
  }
  assert!(fastest < ms(100), "TCP waited for HTTP/3: {fastest:?}");
  let mut socket = None;
  eventually("the port is free", || {
    socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, world.port)).ok();
    socket.is_some()
  })
  .await;
  world.serve_quic(socket.unwrap(), None);
  world.warm(&client).await;
  drop((client, world));
  eventually("no task is left", || tasks() == 0).await;

  let world = World::new(http1);
  world.path.set_budget(0);
  let limits = clocks().with_connect(Some(ms(400)));
  let client = ClientHandle::new(world.options().with_timeouts(limits)).unwrap();
  let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
  assert_eq!(heard, answer(200, Version::Http11));
  assert_eq!(world.path.attempts(), 1);
  // What is left then is the task of the pool.
  eventually("the attempt is over", || tasks() <= 1).await;
  world.path.set_budget(usize::MAX);
  for _ in 0..3 {
    let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
    assert_eq!(heard, answer(200, Version::Http11));
  }
  assert_eq!(world.path.attempts(), 1, "HTTP/3 was tried again");
}

/// A proxy that takes a CONNECT.
async fn proxy() -> SocketAddr {
  let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    .await
    .unwrap();
  let addr = listener.local_addr().unwrap();
  tokio::spawn(async move {
    while let Ok((mut from, _)) = listener.accept().await {
      tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
          head.push(from.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let to = head.split(' ').nth(1).unwrap();
        let mut to = tokio::net::TcpStream::connect(to).await.unwrap();
        from.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
      });
    }
  });
  addr
}

/// Without an origin that somebody has named, for one behind a proxy, and for http: not one packet.
/// What a server says on a connection is in `every_row::h8_version_fallback_on_the_connection`.
#[tokio::test]
async fn only_where_it_is_known() {
  let world = World::new(Setup::default());
  let proxy = ProxyOptions::new(&format!("http://{}", proxy().await)).unwrap();
  let dial = DialOptions::new().with_tls(world.trust.client());
  let elsewhere = Origin::parse(&format!("https://localhost:{}", world.port)).unwrap();
  for options in [
    world.tcp_options(),
    world.options().with_dial(dial.with_proxy(proxy)),
    world.tcp_options().with_http3_at([elsewhere]),
  ] {
    let client = ClientHandle::new(options).unwrap();
    let number = world.number();
    let heard = hear(
      number,
      client.send_request(world.order(number, Mark::Order)).await,
    );
    assert_eq!(heard.await, answer(200, Version::H2));
  }
  sleep(ms(250)).await;
  assert_eq!(world.path.arrived(), 0);

  let world = World::new(Setup {
    tcp: OverTcp::Plain,
    ..Setup::default()
  });
  let client = world.client();
  let uri = format!("http://127.0.0.1:{}/{WARM}", world.port);
  let answer = client.send_request(Request::get(&uri).unwrap()).await;
  assert_eq!(answer.unwrap().status(), StatusCode::OK);
  sleep(ms(250)).await;
  assert_eq!(world.path.arrived(), 0);
}

/// A network that is tokio's, but for its name.
struct OtherNet;

impl agnostic_net::Net for OtherNet {
  type Runtime = <TokioNet as agnostic_net::Net>::Runtime;
  type TcpListener = <TokioNet as agnostic_net::Net>::TcpListener;
  type TcpStream = <TokioNet as agnostic_net::Net>::TcpStream;
  type UdpSocket = <TokioNet as agnostic_net::Net>::UdpSocket;
}

#[test]
fn the_options_are_checked() {
  let origin = |uri| Origin::parse(uri).unwrap();
  let https = || ClientOptions::new().with_http3_at([origin("https://one.example")]);
  let refused = |options| ClientHandle::new(options).unwrap_err().option();
  let other_net = fulmar_http::ClientHandle::<OtherNet>::new;

  assert_eq!(ClientOptions::new().http3_at(), []);
  assert!(!ClientOptions::new().http3());
  assert!(ClientOptions::new().with_http3(true).http3());
  assert_eq!(https().http3_at(), [origin("https://one.example")]);
  assert!(ClientHandle::new(https()).is_ok());
  assert!(ClientHandle::new(ClientOptions::new().with_http3(true)).is_ok());

  let both = [origin("https://one.example"), origin("http://two.example")];
  let http = ClientOptions::new().with_http3_at(both);
  assert_eq!(refused(http.clone()), "http3_at");
  assert_eq!(other_net(https()).unwrap_err().option(), "http3_at");
  assert_eq!(
    other_net(ClientOptions::new().with_http3(true))
      .unwrap_err()
      .option(),
    "http3"
  );
  assert!(other_net(ClientOptions::new()).is_ok());

  let keep_alive = h3::ClientOptions::default().with_keep_alive(Some(Duration::ZERO));
  let windows = h3::Limits::client().with_connection_window(1);
  let windows = h3::ClientOptions::default().with_limits(windows);
  let nowhere = ClientOptions::new().with_h3(keep_alive.clone());
  assert!(ClientHandle::new(nowhere).is_ok());
  assert_eq!(refused(https().with_h3(keep_alive.clone())), "keep_alive");
  assert_eq!(
    refused(ClientOptions::new().with_http3(true).with_h3(keep_alive)),
    "keep_alive"
  );
  assert_eq!(refused(https().with_h3(windows)), "connection_window");
  // It is the list for TCP.
  let versions = https().with_versions(&[Version::H3, Version::H2]);
  assert_eq!(refused(versions), "versions");

  let limits = h3::Limits::client().with_stream_window(77_777);
  let options = https().with_h3(h3::ClientOptions::default().with_limits(limits));
  assert_eq!(options.h3().limits().stream_window(), 77_777);

  #[cfg(feature = "blocking")]
  assert!(fulmar_http::blocking::Client::new(http).is_ok());
}

/// The driver is the one of the client's network.
#[cfg(feature = "smol")]
#[test]
fn on_smol_too() {
  let world = World::new(Setup {
    tcp: OverTcp::Silent,
    ..Setup::default()
  });
  let client = fulmar_http::smol::ClientHandle::new(world.options()).unwrap();
  let number = world.number();
  let heard = smol::block_on(async {
    let order = client.send_request(world.order(number, Mark::Order));
    hear(number, order.await).await
  });
  assert_eq!(heard, answer(200, Version::H3));
  assert_eq!(world.book.versions(number), [Version::H3]);
}

// ---------------------------------------------------------------------------------------------
// No order twice
// ---------------------------------------------------------------------------------------------

/// What a run does to its requests.
#[derive(Clone, Copy, Debug)]
enum Fault {
  /// The path does this, and the server answers.
  Gate(Gate),
  /// Nobody listens on the UDP port.
  Refused,
  /// The path is dead from this datagram on, both ways counted together.
  DeadFrom(usize),
  /// The path is open, and the server does this with each first copy.
  Script(Steps),
}

/// Whether a request that may arrive twice is answered, for the faults of which that is certain.
fn is_answered(fault: Fault, tcp: OverTcp) -> Option<bool> {
  let Fault::Script(steps) = fault else {
    return None;
  };
  let over_tcp = tcp == OverTcp::Answers;
  Some(match *steps {
    // H14, and H5 with a second copy over the same connection.
    [Step::Answer(_)] | [Step::GoAway, Step::Answer(_)] | [Step::Reset(REJECTED)] => true,
    // H6 and H8.
    [Step::Reset(FALLBACK)]
    | [Step::Interim, Step::Pause, Step::Reset(FALLBACK)]
    | [Step::Close(FALLBACK)] => over_tcp,
    // H7, H10, H11 and H12.
    _ => false,
  })
}

/// One order and five others at once, over a connection that has one stream, or one request that may
/// arrive twice.
async fn no_post_twice_in(fault: Fault, tcp: OverTcp, mark: Mark) -> usize {
  let setup = Setup {
    udp: match fault {
      Fault::Refused => OverUdp::Closed,
      _ => OverUdp::Served,
    },
    tcp,
    streams: 1,
    script: match fault {
      Fault::Script(steps) => first_copy(steps),
      _ => Arc::new(|_| ANSWER),
    },
    ..Setup::default()
  };
  let world = World::new(setup);
  // Where a request has to be answered, a busy machine has to have the time for it.
  let patience = match fault {
    Fault::Script(_) => ms(1_500),
    _ => ms(300),
  };
  let limits = clocks()
    .with_connect(Some(patience * 2))
    .with_tls(Some(patience * 2))
    .with_response_head(Some(patience))
    .with_body(Some(patience))
    .with_continue_wait(None)
    .with_idle(Some(ms(1_000)))
    .with_pool_wait(Some(ms(1_500)));
  let options = world.options().with_timeouts(limits);
  let client = ClientHandle::new(options.with_total_timeout(ms(5_000))).unwrap();
  match fault {
    Fault::Gate(gate) => world.path.set_gate(gate),
    Fault::DeadFrom(datagram) => world.path.set_budget(datagram),
    Fault::Refused => {}
    Fault::Script(_) => world.warm(&client).await,
  }

  let label = format!("{fault:?}, TCP {tcp:?}, {mark:?}");
  let expects_continue = matches!(fault, Fault::Script([Step::Continue, ..]));
  let numbers: Vec<u64> = (0..6).map(|_| world.number()).collect();
  let mut heard = Vec::new();
  if mark == Mark::Order {
    let orders = numbers.iter().map(|&number| {
      let order = world.order(number, mark);
      let order = client.send_request(order.with_expect_continue(expects_continue));
      async move { hear(number, order.await).await }
    });
    heard = join_all(orders).await;
  } else {
    // A GET is marked by itself. It has no body, and so it cannot ask before that.
    let number = numbers[0];
    let request = if expects_continue {
      world.order(number, mark).with_expect_continue(true)
    } else {
      world.get(number)
    };
    let one = hear(number, client.send_request(request).await).await;
    if let Some(is_answered) = is_answered(fault, tcp) {
      let was = matches!(one, Heard::Answer(200, _));
      assert_eq!(was, is_answered, "{label}: {one:?}");
    }
    heard.push(one);
  }

  // Whatever is still on its way arrives.
  drop(client);
  world.path.set_gate(Gate::Open);
  sleep(ms(100)).await;
  let most = if mark == Mark::Order { 1 } else { 2 };
  for (&number, &heard) in numbers.iter().zip(&heard) {
    let had = world.book.acted(number);
    let label = format!("{label}, {number}: {heard:?}, and the servers have it {had} times");
    match heard {
      Heard::Answer(..) => assert!((1..=most).contains(&had), "{label}"),
      Heard::Failed(_, RetryClass::Unprocessed, _) => assert_eq!(had, 0, "{label}"),
      Heard::Cut | Heard::Failed(..) => assert!(had <= most, "{label}"),
    }
  }
  heard.len()
}

/// An answer, and the servers have it once. `Unprocessed`, and none has it. Anything else, and they
/// have it once at most. Of a request that may arrive twice they have two at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_post_twice() {
  const SCRIPTS: [Steps; 13] = [
    ANSWER,
    SILENCE,
    &[Step::GoAway, Step::Answer(200)],
    &[Step::GoAway],
    &[Step::Reset(REJECTED)],
    &[Step::Reset(FALLBACK)],
    &[Step::Reset(Code::REQUEST_CANCELLED)],
    REJECTED_BEHIND_INTERIM,
    &[Step::Interim, Step::Pause, Step::Reset(FALLBACK)],
    &[Step::Close(Code::NO_ERROR)],
    &[Step::Close(FALLBACK)],
    &[Step::Close(Code::INTERNAL_ERROR)],
    &[Step::Close(REJECTED)],
  ];

  // How many datagrams a dial and an exchange have, both ways, when nothing goes wrong.
  let world = World::new(Setup {
    tcp: OverTcp::Silent,
    ..Setup::default()
  });
  let client = world.client();
  let budget = usize::MAX / 2;
  world.path.set_budget(budget);
  let heard = hear(WARM, client.send_request(world.get(WARM)).await).await;
  assert_eq!(heard, answer(200, Version::H3));
  let datagrams = budget - world.path.budget.load(Ordering::Acquire);
  drop((client, world));

  let mut faults = vec![Fault::Refused, Fault::Gate(Gate::After(ms(300)))];
  // From the first one on: UDP is dropped.
  faults.extend((0..=datagrams + 4).map(Fault::DeadFrom));
  faults.extend(SCRIPTS.map(Fault::Script));
  let mut cases = Vec::new();
  for tcp in [OverTcp::Answers, OverTcp::Dies, OverTcp::Absent] {
    for &fault in &faults {
      cases.extend([Mark::Order, Mark::Marked].map(|mark| (fault, tcp, mark)));
    }
  }

  let at_once = Arc::new(Semaphore::new(24));
  let mut runs = JoinSet::new();
  for &(fault, tcp, mark) in &cases {
    let at_once = Arc::clone(&at_once);
    runs.spawn(async move {
      let _turn = at_once.acquire().await.unwrap();
      no_post_twice_in(fault, tcp, mark).await
    });
  }
  let mut requests = 0;
  while let Some(run) = runs.join_next().await {
    requests += run.unwrap();
  }
  // Past the harness, so that it stands in the log of a run that is green too.
  let mut log = std::io::stderr();
  let _ = writeln!(
    log,
    "no_post_twice: {} cases, {requests} requests, dead from each of {} datagrams",
    cases.len(),
    datagrams + 5,
  );
}

// ---------------------------------------------------------------------------------------------
// Alt-Svc discovery, failure memory, and the two new repeats (Part C)
// ---------------------------------------------------------------------------------------------

/// Brings up a fresh, unanswered alternative HTTP/3 connection via `Alt-Svc` on `world`.
///
/// Request 1 over TCP learns `Alt-Svc`; Request 2 over TCP starts the background HTTP/3 dial;
/// waits until the HTTP/3 connection is offered to the pool without having answered any request.
async fn bring_unanswered_h3(world: &World, client: &ClientHandle) {
  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::H2)
  );
  let n2 = world.number();
  assert_eq!(
    hear(n2, client.send_request(world.get(n2)).await).await,
    answer(200, Version::H2)
  );
  eventually("alternative H3 connection is offered", || {
    client.stats().shared() == 2 && world.book.connected() >= 1
  })
  .await;
}

/// A client that asks once sends not one UDP packet. With a second request over HTTP/2 while a
/// download keeps HTTP/2 busy, the third request uses the discovered HTTP/3 alternative.
#[tokio::test]
async fn the_second_request_brings_http3() {
  let release = Arc::new(Notify::new());
  let hold_num = 100;
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    hold_tcp: Some((hold_num, Arc::clone(&release))),
    ..Setup::default()
  });
  assert_ne!(world.port, world.udp_port);

  // A client that asks once sends not one UDP packet.
  let once_client = ClientHandle::new(world.alt_svc_options()).unwrap();
  let n0 = world.number();
  assert_eq!(
    hear(n0, once_client.send_request(world.get(n0)).await).await,
    answer(200, Version::H2)
  );
  sleep(ms(150)).await;
  assert_eq!(
    world.path.arrived(),
    0,
    "a client that asks once must send no UDP packet"
  );
  drop(once_client);

  // First and second over HTTP/2 while a download keeps HTTP/2 busy; third over HTTP/3.
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();
  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::H2)
  );
  assert_eq!(world.path.arrived(), 0);

  // Start a streaming download that keeps the HTTP/2 connection busy.
  let dl_resp = client.send_request(world.get(hold_num)).await.unwrap();
  assert_eq!(
    dl_resp.info().and_then(|info| info.version()),
    Some(Version::H2)
  );
  let dl_task = tokio::spawn(async move { dl_resp.into_body().collect(1 << 20).await.unwrap() });

  // Second request goes over HTTP/2 and starts the background HTTP/3 dial to `udp_port`.
  let n2 = world.number();
  assert_eq!(
    hear(n2, client.send_request(world.get(n2)).await).await,
    answer(200, Version::H2)
  );
  eventually("HTTP/3 alternative is ready", || {
    client.stats().shared() == 2
  })
  .await;

  // Third request uses the discovered HTTP/3 connection while the HTTP/2 download is still open.
  let n3 = world.number();
  assert_eq!(
    hear(n3, client.send_request(world.get(n3)).await).await,
    answer(200, Version::H3)
  );
  assert_eq!(world.book.versions(n3), [Version::H3]);

  release.notify_one();
  assert_eq!(
    dl_task.await.unwrap(),
    format!("chunk-{hold_num}").as_bytes()
  );
}

/// Plain http, a proxy's own answer, a 421 response, and an alternative naming another host are
/// all ignored: not one UDP packet leaves.
#[tokio::test]
async fn who_is_believed() {
  // 1. Plain `http` origin with Alt-Svc.
  {
    let world = World::new(Setup {
      alt_port: true,
      tcp: OverTcp::Plain,
      alt_svc: Some(r#"h3=":{port}"; ma=3600"#.to_owned()),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    for _ in 0..3 {
      let n = world.number();
      let uri = format!("http://127.0.0.1:{}/{n}", world.port);
      let resp = client
        .send_request(Request::get(&uri).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let _ = resp.into_body().collect(1 << 20).await.unwrap();
    }
    sleep(ms(150)).await;
    assert_eq!(
      world.path.arrived(),
      0,
      "plain http Alt-Svc must be ignored"
    );
  }

  // 2. A proxy's own answer with Alt-Svc (both forward proxy and CONNECT proxy).
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      ..Setup::default()
    });
    // Forward proxy answering directly with Alt-Svc.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
      .await
      .unwrap();
    let fwd_addr = listener.local_addr().unwrap();
    let udp_port = world.udp_port;
    let fwd = tokio::spawn(async move {
      while let Ok((mut sock, _)) = listener.accept().await {
        tokio::spawn(async move {
          let mut head = Vec::new();
          while !head.ends_with(b"\r\n\r\n") {
            let Ok(b) = sock.read_u8().await else {
              return;
            };
            head.push(b);
          }
          let reply = format!(
            "HTTP/1.1 200 OK\r\nalt-svc: h3=\":{udp_port}\"; ma=3600\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
          );
          let _ = sock.write_all(reply.as_bytes()).await;
        });
      }
    });
    let proxy_opts = ProxyOptions::new(&format!("http://{fwd_addr}")).unwrap();
    let dial = DialOptions::new()
      .with_tls(world.trust.client())
      .with_proxy(proxy_opts);
    let client = ClientHandle::new(world.alt_svc_options().with_dial(dial)).unwrap();
    for _ in 0..3 {
      let uri = format!("http://127.0.0.1:{}/1", world.port);
      let resp = client
        .send_request(Request::get(&uri).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let _ = resp.into_body().collect(1 << 20).await.unwrap();
    }
    fwd.abort();

    // CONNECT proxy tunneling an HTTPS origin that sends Alt-Svc.
    let connect_proxy = ProxyOptions::new(&format!("http://{}", proxy().await)).unwrap();
    let dial = DialOptions::new()
      .with_tls(world.trust.client())
      .with_proxy(connect_proxy);
    let client = ClientHandle::new(world.alt_svc_options().with_dial(dial)).unwrap();
    for _ in 0..3 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0, "proxied Alt-Svc must be ignored");
  }

  // 3. Alt-Svc on a 421 Misdirected Request response.
  {
    let world = World::new(Setup {
      alt_port: true,
      tcp_status: StatusCode::MISDIRECTED_REQUEST,
      alt_svc: Some(r#"h3=":{port}"; ma=3600"#.to_owned()),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    for _ in 0..3 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(421, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0, "Alt-Svc in 421 must be ignored");
  }

  // 4. Alt-Svc naming another host.
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3="other.example:{port}"; ma=3600"#.to_owned()),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    for _ in 0..3 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(
      world.path.arrived(),
      0,
      "cross-host Alt-Svc must be ignored"
    );
  }
}

/// The alternative port presents a certificate for another host: the dial fails TLS verification,
/// marks HTTP/3 broken at this origin, and subsequent requests stay on TCP.
#[tokio::test]
async fn the_certificate_is_the_origins() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    udp: OverUdp::WrongName,
    ..Setup::default()
  });
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();

  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::H2)
  );
  // Request 2 starts the background H3 dial to `udp_port`, which fails TLS name verification.
  let n2 = world.number();
  assert_eq!(
    hear(n2, client.send_request(world.get(n2)).await).await,
    answer(200, Version::H2)
  );
  eventually("wrong-name H3 attempt started", || {
    world.path.attempts() == 1
  })
  .await;
  // Let the TLS failure settle and record backoff.
  sleep(ms(250)).await;

  for _ in 0..3 {
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
  }
  assert_eq!(
    world.path.attempts(),
    1,
    "origin must be marked broken behind wrong-name cert"
  );
  assert_eq!(world.book.connected(), 0);
}

/// `Alt-Used` is sent on each request over a discovered alternative, not over TCP, not with
/// `with_http3_at`, not duplicated when the caller set it, not left on a returned request, and
/// not carried onto a TCP repeat.
#[tokio::test]
async fn alt_used() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|asked| match asked.number {
      // Unmarked POST fails with FALLBACK (returns request in SendError); marked POST repeats over TCP.
      500 | 501 => &[Step::Reset(FALLBACK)],
      _ => ANSWER,
    }),
    ..Setup::default()
  });
  let expected_alt = format!("127.0.0.1:{}", world.udp_port);

  // 1. Over TCP (Request 1 & 2) -> no alt-used; over discovered alternative -> alt-used set.
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();
  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::H2)
  );
  assert_eq!(world.book.alt_used_of(n1), vec![(Version::H2, vec![])]);

  let n2 = world.number();
  assert_eq!(
    hear(n2, client.send_request(world.get(n2)).await).await,
    answer(200, Version::H2)
  );
  eventually("H3 ready", || client.stats().shared() == 2).await;

  let n3 = world.number();
  assert_eq!(
    hear(n3, client.send_request(world.get(n3)).await).await,
    answer(200, Version::H3)
  );
  assert_eq!(
    world.book.alt_used_of(n3),
    vec![(Version::H3, vec![expected_alt.clone()])]
  );

  // 2. Caller already set `alt-used`: not a second one.
  let n4 = world.number();
  let custom = world
    .get(n4)
    .with_field("alt-used", "caller.example:9999")
    .unwrap();
  assert_eq!(
    hear(n4, client.send_request(custom).await).await,
    answer(200, Version::H3)
  );
  assert_eq!(
    world.book.alt_used_of(n4),
    vec![(Version::H3, vec!["caller.example:9999".to_owned()])]
  );

  // 3. Returned request in SendError has no auto-added `alt-used`.
  let err = client
    .send_request(world.order(500, Mark::Order))
    .await
    .unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::OtherVersion);
  let (_, returned) = err.into_parts();
  let returned = returned.expect("request must come back");
  assert!(
    returned.head().fields().get("alt-used").is_none(),
    "auto-added alt-used must be stripped from returned request"
  );
  drop(client);

  // 4. Repeat over TCP has no `alt-used` (while the first attempt over H3 did).
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();
  bring_unanswered_h3(&world, &client).await;
  let resp = client
    .send_request(world.order(501, Mark::Marked))
    .await
    .unwrap();
  assert_eq!(
    resp.info().and_then(|info| info.version()),
    Some(Version::H2)
  );
  let _ = resp.into_body().collect(1 << 20).await.unwrap();
  assert_eq!(
    world.book.alt_used_of(501),
    vec![(Version::H3, vec![expected_alt]), (Version::H2, vec![]),]
  );
  drop(client);

  // 5. `with_http3_at` is no alternative and sends no `alt-used`.
  let direct_world = World::new(Setup::default());
  let direct_client = direct_world.client();
  direct_world.warm(&direct_client).await;
  let n5 = direct_world.number();
  assert_eq!(
    hear(n5, direct_client.send_request(direct_world.get(n5)).await).await,
    answer(200, Version::H3)
  );
  assert_eq!(
    direct_world.book.alt_used_of(n5),
    vec![(Version::H3, vec![])]
  );
}

/// Tests rows A1, A2, and A3 for `421 Misdirected Request`.
#[tokio::test]
async fn a_421_over_an_alternative() {
  let make_421_world = || {
    World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|_| &[Step::Answer(421)]),
      ..Setup::default()
    })
  };

  // A1: GET over fresh unanswered alternative is repeated once over TCP; each server sees it once.
  {
    let world = make_421_world();
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let attempts = world.path.attempts();
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
    assert_eq!(world.book.versions(n), [Version::H3, Version::H2]);
    assert_eq!(world.path.attempts(), attempts, "421 repeat must not race");
    world.next_goes_over_tcp(&client).await;
  }

  // A1: marked POST over fresh unanswered alternative is repeated once over TCP; each server sees it once.
  {
    let world = make_421_world();
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.order(n, Mark::Marked)).await).await,
      answer(200, Version::H2)
    );
    assert_eq!(world.book.versions(n), [Version::H3, Version::H2]);
    world.next_goes_over_tcp(&client).await;
  }

  // A2: unmarked POST gets the 421; TCP never sees it; next request goes over TCP.
  {
    let world = make_421_world();
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.order(n, Mark::Order)).await).await,
      answer(421, Version::H3)
    );
    assert_eq!(world.book.versions(n), [Version::H3]);
    world.next_goes_over_tcp(&client).await;
  }

  // A2: marked POST whose body cannot be had twice (`Body::channel`) gets the 421; TCP never sees it.
  {
    let world = make_421_world();
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let n = world.number();
    let (mut tx, body) = Body::channel(1_024);
    tokio::spawn(async move {
      let _ = tx.send(Bytes::from(b"one-shot".to_vec())).await;
      tx.finish(None);
    });
    let req = Request::post(&world.url(n))
      .unwrap()
      .with_idempotent(true)
      .with_body(body);
    assert_eq!(
      hear(n, client.send_request(req).await).await,
      answer(421, Version::H3)
    );
    assert_eq!(world.book.versions(n), [Version::H3]);
    world.next_goes_over_tcp(&client).await;
  }

  // A2: marked POST with `with_retry(false)` gets the 421; TCP never sees it.
  {
    let world = make_421_world();
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.order(n, Mark::NoRepeat)).await).await,
      answer(421, Version::H3)
    );
    assert_eq!(world.book.versions(n), [Version::H3]);
    world.next_goes_over_tcp(&client).await;
  }

  // A2: 421 over an alternative that has already answered before: GET gets 421, next goes over TCP.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|asked| {
        if asked.number == 600 {
          ANSWER
        } else {
          &[Step::Answer(421)]
        }
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    assert_eq!(
      hear(600, client.send_request(world.get(600)).await).await,
      answer(200, Version::H3)
    );
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(421, Version::H3)
    );
    assert_eq!(world.book.versions(n), [Version::H3]);
    world.next_goes_over_tcp(&client).await;
  }

  // A3: 421 over TCP is returned as is and not repeated.
  {
    let world = World::new(Setup {
      tcp_status: StatusCode::MISDIRECTED_REQUEST,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(421, Version::H2)
    );
    assert_eq!(world.book.versions(n), [Version::H2]);
  }

  // A3: 421 from an origin of `with_http3_at` is returned as is, and the next request stays on H3.
  {
    let world = World::new(Setup {
      tcp: OverTcp::Silent,
      script: Arc::new(|asked| {
        if asked.number == 700 {
          &[Step::Answer(421)]
        } else {
          ANSWER
        }
      }),
      ..Setup::default()
    });
    let client = world.client();
    assert_eq!(
      hear(700, client.send_request(world.get(700)).await).await,
      answer(421, Version::H3)
    );
    assert_eq!(world.book.versions(700), [Version::H3]);
    let next = world.number();
    assert_eq!(
      hear(next, client.send_request(world.get(next)).await).await,
      answer(200, Version::H3)
    );
  }
}

/// `H3_VERSION_FALLBACK` on a stream (while a GET answers behind it) and on a connection both
/// return `Unknown` to the unmarked order and send the next ten orders over TCP, also behind
/// `network_changed`.
#[tokio::test]
async fn an_order_is_refused_once() {
  // 1. On the stream while a GET over the same connection is answered behind it.
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600; persist=1"#.to_owned()),
      script: Arc::new(|asked| match asked.number {
        800 => &[Step::Reset(FALLBACK)],
        801 => &[Step::Hold, Step::Answer(200)],
        _ => ANSWER,
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    let get_task = begin(&client, world.get(801));
    eventually("GET reached H3", || world.book.heads(801) == 1).await;

    let order_heard = hear(
      800,
      client.send_request(world.order(800, Mark::Order)).await,
    )
    .await;
    assert_eq!(
      order_heard,
      failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK)
    );

    // Let the GET answer behind the refusal: `worked` must NOT undo `refused`.
    world.book.let_go();
    assert_eq!(
      hear(801, get_task.await.unwrap()).await,
      answer(200, Version::H3)
    );

    // Also behind `network_changed`: next ten orders all go over TCP.
    client.network_changed();
    let attempts = world.path.attempts();
    for _ in 0..10 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.order(n, Mark::Order)).await).await,
        answer(200, Version::H2)
      );
      assert_eq!(world.book.versions(n), [Version::H2]);
    }
    assert_eq!(world.path.attempts(), attempts);
  }

  // 2. On the connection (`Close(FALLBACK)`).
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600; persist=1"#.to_owned()),
      script: Arc::new(|asked| match asked.number {
        802 => &[Step::Close(FALLBACK)],
        _ => ANSWER,
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    let order_heard = hear(
      802,
      client.send_request(world.order(802, Mark::Order)).await,
    )
    .await;
    assert_eq!(
      order_heard,
      failed(ErrorKind::OtherVersion, RetryClass::Unknown, FALLBACK)
    );

    client.network_changed();
    let attempts = world.path.attempts();
    for _ in 0..10 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.order(n, Mark::Order)).await).await,
        answer(200, Version::H2)
      );
      assert_eq!(world.book.versions(n), [Version::H2]);
    }
    assert_eq!(world.path.attempts(), attempts);
  }
}

/// An HTTP/3 connection that never answers (GOAWAY at once, dead behind the handshake, or closed
/// behind the first octets) marks the origin failed: only the first request can meet HTTP/3, its
/// class follows A4..A6, the remaining nine go over TCP, and no POST is seen twice.
#[tokio::test]
async fn a_connection_that_never_answers() {
  // 1. GOAWAY at once (Unprocessed -> A4 repeats once over TCP).
  for is_post in [true, false] {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|_| &[Step::Reset(REJECTED)]),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    // Close the unanswered HTTP/3 connection with GOAWAY right before the first request so the
    // request arrives after the connection starts draining and fails Unprocessed (or hits
    // REQUEST_REJECTED), triggering A4 over TCP without ever acting on a POST twice.
    world.quic().order(Order::GoAway);
    let attempts = world.path.attempts();

    for i in 0..10 {
      let n = world.number();
      let req = if is_post && i % 2 == 0 {
        world.order(n, Mark::Order)
      } else {
        world.get(n)
      };
      let heard = hear(n, client.send_request(req).await).await;
      assert_eq!(heard, answer(200, Version::H2), "goaway idx={i}");
      if i == 0 {
        assert_eq!(world.book.acted(n), 1, "POST must never be acted on twice");
      } else {
        assert_eq!(world.book.versions(n), [Version::H2], "goaway idx={i}");
      }
    }
    assert_eq!(world.path.attempts(), attempts);
  }

  // 2. Dead behind the handshake (path stops right after handshake; short idle closes H3).
  for is_post in [true, false] {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      ..Setup::default()
    });
    let limits = clocks()
      .with_idle(Some(ms(400)))
      .with_response_head(Some(ms(3_000)));
    let client = ClientHandle::new(world.alt_svc_options().with_timeouts(limits)).unwrap();
    bring_unanswered_h3(&world, &client).await;
    world.path.set_budget(0);
    let attempts = world.path.attempts();

    let n0 = world.number();
    let req0 = if is_post {
      world.order(n0, Mark::Order)
    } else {
      world.get(n0)
    };
    let h0 = hear(n0, client.send_request(req0).await).await;
    match h0 {
      Heard::Answer(200, Version::H2) => {
        // A4 (Unprocessed) or A5 (IdleClosed on GET) retried over TCP; never saw POST twice.
        assert!(world.book.acted(n0) <= 1);
      }
      Heard::Failed(_, RetryClass::Unknown, _) => {
        // A6: bytes left, not retried.
        assert!(world.book.acted(n0) <= 1);
      }
      Heard::Failed(_, RetryClass::IdleClosed, _) if is_post => {
        // A5: unmarked POST is not retried on IdleClosed.
        assert_eq!(world.book.acted(n0), 0);
      }
      other => panic!("unexpected first outcome on dead-behind-handshake: {other:?}"),
    }

    // Reopen UDP path to prove origin is marked broken (not just unreachable) and next 9 use TCP.
    world.path.set_budget(usize::MAX);
    for i in 1..10 {
      let n = world.number();
      let req = if i % 2 == 0 {
        world.order(n, Mark::Order)
      } else {
        world.get(n)
      };
      assert_eq!(
        hear(n, client.send_request(req).await).await,
        answer(200, Version::H2),
        "dead idx={i}"
      );
      assert_eq!(world.book.versions(n), [Version::H2]);
    }
    assert_eq!(world.path.attempts(), attempts);
  }

  // 3. Closed behind the first octets (A6: Unknown, NOT retried even for GET!).
  for is_post in [true, false] {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|_| &[Step::Close(Code::INTERNAL_ERROR)]),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let attempts = world.path.attempts();

    let n0 = world.number();
    let req0 = if is_post {
      world.order(n0, Mark::Order)
    } else {
      world.get(n0)
    };
    let h0 = hear(n0, client.send_request(req0).await).await;
    assert_eq!(
      h0,
      failed(ErrorKind::Closed, RetryClass::Unknown, Code::INTERNAL_ERROR),
      "A6 must not retry Unknown (is_post={is_post})"
    );
    assert_eq!(world.book.versions(n0), [Version::H3]);
    assert_eq!(world.book.acted(n0), 1);

    for i in 1..10 {
      let n = world.number();
      let req = if i % 2 == 0 {
        world.order(n, Mark::Order)
      } else {
        world.get(n)
      };
      assert_eq!(
        hear(n, client.send_request(req).await).await,
        answer(200, Version::H2),
        "closed idx={i}"
      );
      assert_eq!(world.book.versions(n), [Version::H2]);
    }
    assert_eq!(world.path.attempts(), attempts);
  }
}

/// Dropping a request on an unanswered HTTP/3 connection whose connection is not open marks the
/// origin failed via `Beside::drop`, so the next request goes over TCP.
#[tokio::test]
async fn dropped_and_dead() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|_| &[Step::GoAway, Step::Hold]),
    ..Setup::default()
  });
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();
  bring_unanswered_h3(&world, &client).await;
  let attempts = world.path.attempts();

  let n = world.number();
  let task = begin(&client, world.order(n, Mark::Order));
  eventually("H3 received GOAWAY and is no longer open", || {
    client.stats().draining() == 1
  })
  .await;
  sleep(Duration::from_secs(1)).await;
  assert!(
    !task.is_finished(),
    "request must still be pending before drop"
  );
  task.abort();
  let _ = task.await;

  let next = world.number();
  assert_eq!(
    hear(
      next,
      client.send_request(world.order(next, Mark::Order)).await
    )
    .await,
    answer(200, Version::H2)
  );
  assert_eq!(world.book.versions(next), [Version::H2]);
  assert_eq!(world.path.attempts(), attempts);
  world.book.let_go();
}

/// A server that closes each HTTP/3 connection behind its first answer causes at most two
/// handshakes across 1,000 requests over 10 s on HTTP/2.
#[tokio::test]
async fn once_a_minute() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|_| &[Step::AnswerThenClose(200)]),
    ..Setup::default()
  });
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();

  let start = Instant::now();
  for batch in 0..100u64 {
    let futs = (0..10).map(|_| {
      let n = world.number();
      let req = client.send_request(world.get(n));
      async move {
        let heard = hear(n, req.await).await;
        assert!(matches!(heard, Heard::Answer(200, _)), "{heard:?}");
      }
    });
    join_all(futs).await;
    let target = start + ms((batch + 1) * 100);
    if let Some(wait) = target.checked_duration_since(Instant::now()) {
      sleep(wait).await;
    }
  }
  assert!(
    world.book.connected() <= 2,
    "expected at most 2 HTTP/3 handshakes over 10 s, got {}",
    world.book.connected()
  );
  assert!(
    world.path.attempts() <= 2,
    "expected at most 2 HTTP/3 attempts over 10 s, got {}",
    world.path.attempts()
  );
}

/// Without `with_http3`, with a proxy, while broken, and behind `clear`: not one UDP packet.
#[tokio::test]
async fn not_one_udp_packet() {
  // 1. Without `with_http3`.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.tcp_options()).unwrap();
    for _ in 0..4 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0);
  }

  // 2. With a proxy.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      ..Setup::default()
    });
    let proxy = ProxyOptions::new(&format!("http://{}", proxy().await)).unwrap();
    let dial = DialOptions::new()
      .with_tls(world.trust.client())
      .with_proxy(proxy);
    let client = ClientHandle::new(world.alt_svc_options().with_dial(dial)).unwrap();
    for _ in 0..4 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0);
  }

  // 3. While broken.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      udp: OverUdp::Untrusted,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    for _ in 0..2 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    eventually("failed attempt started", || world.path.attempts() == 1).await;
    sleep(ms(250)).await;
    let before = world.path.arrived();
    for _ in 0..4 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), before);
  }

  // 4. Behind `clear` (both inline with an h3 entry and delivered over an open HTTP/3 connection).
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600, clear"#.to_owned()),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    for _ in 0..4 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0);
  }
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600"#.to_owned()),
      alt_svc_once: true,
      script: Arc::new(|_| &[Step::AnswerWithAltSvc(200, "clear")]),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H3)
    );
    world.quic().order(Order::Close(Code::NO_ERROR));
    eventually("H3 connection closed", || client.stats().shared() == 1).await;
    let before = world.path.arrived();
    for _ in 0..4 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), before);
  }
}

/// `network_changed` clears failures so HTTP/3 is tried again, forgets non-persistent alternatives,
/// and ignores failures of attempts that began before the change.
#[tokio::test]
async fn network_changed() {
  // 1. Broken before, tried again behind `network_changed` (with `persist=1`).
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600; persist=1"#.to_owned()),
      alt_svc_once: true,
      ..Setup::default()
    });
    world.path.set_budget(0);
    let limits = clocks().with_connect(Some(ms(300)));
    let client = ClientHandle::new(world.alt_svc_options().with_timeouts(limits)).unwrap();

    for _ in 0..2 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    eventually("first attempt started", || world.path.attempts() == 1).await;
    sleep(ms(450)).await;

    // Broken now: next request sends no second attempt.
    world.path.set_budget(usize::MAX);
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
    assert_eq!(world.path.attempts(), 1);

    // Behind `network_changed`, HTTP/3 is tried again and succeeds.
    client.network_changed();
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
    eventually("H3 ready after network_changed", || {
      client.stats().shared() == 2
    })
    .await;
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H3)
    );
  }

  // 2. Without `persist=1`, `network_changed` forgets the alternative: not one UDP packet.
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600"#.to_owned()),
      alt_svc_once: true,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, Version::H2)
    );
    client.network_changed();
    for _ in 0..3 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(world.path.arrived(), 0);
  }

  // 3. An attempt that began before `network_changed` and fails behind it marks nothing.
  {
    let world = World::new(Setup {
      alt_port: true,
      alt_svc: Some(r#"h3=":{port}"; ma=3600; persist=1"#.to_owned()),
      alt_svc_once: true,
      ..Setup::default()
    });
    world.path.set_budget(0);
    let limits = clocks().with_connect(Some(ms(350)));
    let client = ClientHandle::new(world.alt_svc_options().with_timeouts(limits)).unwrap();

    for _ in 0..2 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    eventually("pre-change attempt in flight", || {
      world.path.attempts() == 1
    })
    .await;
    // Network changes while attempt #1 is still under way.
    client.network_changed();
    // Wait for attempt #1 to time out and end behind `network_changed`.
    sleep(ms(500)).await;

    // Attempt #1's failure belongs to the old network generation and must have marked nothing.
    world.path.set_budget(usize::MAX);
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
    eventually("new attempt connects after stale failure", || {
      client.stats().shared() == 2
    })
    .await;
    assert_eq!(world.path.attempts(), 2);
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H3)
    );
  }
}

/// An origin whose pool slot was created over HTTP/1.1 before `Alt-Svc` was learned must not keep
/// an `only_exclusive` answer from before: a burst of ten requests shares HTTP/3.
#[tokio::test]
async fn a_burst_behind_http1_alt_svc() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    versions: &[Version::Http11],
    ..Setup::default()
  });
  let client =
    ClientHandle::new(world.alt_svc_options().with_versions(&[Version::Http11])).unwrap();

  // Request 1 creates the slot over HTTP/1.1 before Alt-Svc is known and parks an idle H1 conn so
  // the slot is never retired.
  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::Http11)
  );
  assert_eq!(client.stats().idle(), 1);

  // Request 2 reuses the idle H1 connection inside the same slot and spawns the background H3 dial.
  let n2 = world.number();
  assert_eq!(
    hear(n2, client.send_request(world.get(n2)).await).await,
    answer(200, Version::Http11)
  );
  eventually("H3 offered to existing HTTP/1.1 slot", || {
    client.stats().shared() == 1
  })
  .await;

  // A burst of ten concurrent requests shares the single HTTP/3 connection.
  let numbers: Vec<u64> = (0..10).map(|_| world.number()).collect();
  let burst = join_all(numbers.iter().map(|&n| {
    let req = client.send_request(world.get(n));
    async move { hear(n, req.await).await }
  }))
  .await;
  assert_eq!(burst, [answer(200, Version::H3); 10]);
  assert_eq!(world.book.connected(), 1);

  // Close the H3 connection (idle H1 connection still keeps the same slot alive) and send a second
  // burst of ten concurrent requests: `only_exclusive` is false on the slot, so the H3 dial flips
  // `known_exclusive` to false and all ten succeed.
  world.quic().order(Order::Close(Code::NO_ERROR));
  eventually("first H3 closed", || client.stats().shared() == 0).await;
  let numbers2: Vec<u64> = (0..10).map(|_| world.number()).collect();
  let burst2 = join_all(numbers2.iter().map(|&n| {
    let req = client.send_request(world.get(n));
    async move { hear(n, req.await).await }
  }))
  .await;
  assert!(burst2.iter().all(|h| matches!(h, Heard::Answer(200, _))));
  eventually("second H3 established", || client.stats().shared() == 1).await;

  // A third burst of ten concurrent requests all share the single HTTP/3 connection.
  let numbers3: Vec<u64> = (0..10).map(|_| world.number()).collect();
  let burst3 = join_all(numbers3.iter().map(|&n| {
    let req = client.send_request(world.get(n));
    async move { hear(n, req.await).await }
  }))
  .await;
  assert_eq!(burst3, [answer(200, Version::H3); 10]);
}

/// A dial that was already under way when `Alt-Svc: clear` or a newer port arrived must not be
/// offered into the pool once it finishes.
#[tokio::test]
async fn in_flight_dial_dropped_after_clear_or_new_place() {
  for replacement in ["clear".to_owned(), r#"h3=":9999"; ma=3600"#.to_owned()] {
    let dynamic_alt_svc = Arc::new(Mutex::new(None));
    let world = World::new(Setup {
      alt_port: true,
      dynamic_alt_svc: Some(Arc::clone(&dynamic_alt_svc)),
      ..Setup::default()
    });
    let udp_port = world.udp_port;
    *dynamic_alt_svc.lock().unwrap() = Some(format!(r#"h3=":{udp_port}"; ma=3600"#));

    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    // 1. Learn `udp_port` over HTTP/2.
    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, Version::H2)
    );

    // 2. Pause QUIC handshakes in the relay, then make request 2 start a background dial to
    // `udp_port` while switching the TCP answer to `clear` (or a newer port).
    world.path.set_gate(Gate::Shut);
    *dynamic_alt_svc.lock().unwrap() = None;
    let n2 = world.number();
    assert_eq!(
      hear(n2, client.send_request(world.get(n2)).await).await,
      answer(200, Version::H2)
    );
    eventually("background QUIC dial started and paused", || {
      world.path.arrived() > 0
    })
    .await;

    // 3. Deliver `clear` (or the newer port) over TCP while the old dial is still in flight.
    *dynamic_alt_svc.lock().unwrap() = Some(replacement.clone());
    let n3 = world.number();
    assert_eq!(
      hear(n3, client.send_request(world.get(n3)).await).await,
      answer(200, Version::H2)
    );

    // 4. Release the relay so the old QUIC dial finishes its handshake: `late` must discard it
    // instead of offering it into the pool.
    world.path.set_gate(Gate::Open);
    eventually("old QUIC handshake completed at server", || {
      world.book.connected() >= 1
    })
    .await;
    sleep(ms(100)).await;
    assert_eq!(
      client.stats().shared(),
      1,
      "only the HTTP/2 connection may sit in the pool after `{replacement}`"
    );
    let n4 = world.number();
    assert_eq!(
      hear(n4, client.send_request(world.get(n4)).await).await,
      answer(200, Version::H2)
    );
  }
}

/// When `max_connections = 1` and the HTTP/3 connection that just answered 421 holds the only
/// permit, the retry cannot obtain a TCP connection and the caller receives the 421 instead of
/// `PoolFull`.
#[tokio::test]
async fn a_421_returns_421_when_retry_has_no_permit() {
  for redirects in [0u32, 2] {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      closes: true,
      tcp_delay: ms(40),
      script: Arc::new(|_| &[Step::Answer(421)]),
      ..Setup::default()
    });
    let pool = PoolLimits::default()
      .with_max_connections(1)
      .with_max_idle(1);
    let timeouts = clocks().with_pool_wait(Some(ms(150)));
    let opts = world
      .alt_svc_options()
      .with_pool(pool)
      .with_timeouts(timeouts)
      .with_redirects(redirects)
      .with_versions(&[Version::Http11]);
    let client = ClientHandle::new(opts).unwrap();

    // 1. Learn Alt-Svc over HTTP/1.1 (`Connection: close` leaves 0 connections in the pool).
    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, Version::Http11)
    );
    eventually("closed H1 leaves pool empty", || {
      client.stats().idle() == 0 && client.stats().busy() == 0
    })
    .await;

    // 2. Request 2 races QUIC vs TCP (delayed 40 ms): QUIC wins the single permit and answers 421.
    // While the H3 connection still holds the sole permit in the pool, the TCP retry gets no
    // permit (pool_wait / PoolFull), so the caller receives the original 421 response.
    let n2 = world.number();
    assert_eq!(
      hear(n2, client.send_request(world.get(n2)).await).await,
      answer(421, Version::H3),
      "redirects={redirects}: must return 421 when retry cannot obtain a connection permit"
    );
    assert_eq!(world.book.versions(n2), [Version::H3]);
  }
}

/// A background dial beside a request acquires a pool permit before binding a UDP socket; when
/// `max_connections = 1` is already held by the HTTP/2 connection, zero UDP packets are sent and
/// requests continue over TCP.
#[tokio::test]
async fn beside_dial_requires_free_pool_permit() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    ..Setup::default()
  });
  let pool = PoolLimits::default()
    .with_max_connections(1)
    .with_max_idle(1);
  let client = ClientHandle::new(world.alt_svc_options().with_pool(pool)).unwrap();

  // Request 1 establishes the single permitted HTTP/2 connection and learns Alt-Svc.
  let n1 = world.number();
  assert_eq!(
    hear(n1, client.send_request(world.get(n1)).await).await,
    answer(200, Version::H2)
  );
  // Requests 2..5 run on the existing HTTP/2 connection while `max_connections = 1` has no free
  // permit: no background UDP dial is started.
  for _ in 0..4 {
    let n = world.number();
    assert_eq!(
      hear(n, client.send_request(world.get(n)).await).await,
      answer(200, Version::H2)
    );
  }
  sleep(ms(150)).await;
  assert_eq!(
    world.path.arrived(),
    0,
    "no UDP packet may be sent when no pool permit is free for a beside dial"
  );
}

/// A `Body::channel` upload whose first attempt fails before sending (e.g. `H3_REQUEST_REJECTED`
/// or `H3_VERSION_FALLBACK` on a fresh H3 connection, retried over HTTP/2) must stay a
/// `BodyParts::Channel` so the HTTP/2 driver drains it on its own task even when the caller
/// finishes sending before reading the response body.
#[tokio::test]
async fn channel_body_retry_still_drains_without_response_poll() {
  // Direct check on the H3 returned request: `BodyParts::Channel` must be preserved rather than
  // downgraded to `BodyParts::Source`.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|_| &[Step::ResetNow(REJECTED)]),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    let n = world.number();
    let (_tx, body) = Body::channel(2 * 1024);
    let req = Request::post(&world.url(n))
      .unwrap()
      .with_retry(false)
      .with_body(body);
    let err = client.send_request(req).await.unwrap_err();
    assert_eq!(world.book.heads(n), 1, "H3 must have seen the request head");
    let returned = err
      .into_parts()
      .1
      .expect("unprocessed H3 reset must return request");
    assert!(
      matches!(returned.into_body().into_parts(), BodyParts::Channel(_)),
      "returned H3 request must stay BodyParts::Channel, not BodyParts::Source"
    );
  }

  // End-to-end channel upload over a fresh H3 connection that asks for version fallback
  // (`H3_VERSION_FALLBACK`) and retries onto an HTTP/2 server. The HTTP/2 server sends its
  // response head immediately before draining the upload; the caller receives the response head,
  // then finishes sending 32 KiB into the 2 KiB channel before reading the response body.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      early_tcp_head: true,
      script: Arc::new(|_| &[Step::ResetNow(FALLBACK)]),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    let n = world.number();
    let (mut tx, body) = Body::channel(2 * 1024);
    let req = Request::post(&world.url(n))
      .unwrap()
      .with_idempotent(true)
      .with_body(body);
    let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
      .await
      .expect("response head must arrive after retry onto H2")
      .expect("retry onto H2 must succeed");
    assert_eq!(
      world.book.heads(n),
      1,
      "H3 must have seen the first attempt"
    );
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.info().and_then(|i| i.version()), Some(Version::H2));

    // Finish sending 32 KiB through the 2 KiB channel without polling `resp` yet.
    tokio::time::timeout(Duration::from_secs(5), async {
      for _ in 0..32 {
        tx.send(Bytes::from(vec![b'x'; 1024])).await.unwrap();
      }
      tx.finish(None);
    })
    .await
    .expect("channel upload must drain independently of response body polling after retry");

    let body = resp.into_body().collect(1 << 20).await.unwrap();
    assert_eq!(body.as_slice(), n.to_string().as_bytes());
  }
}

/// An answer carrying `Alt-Svc` to a request with a caller-supplied `Host` override (over both
/// HTTP/1.1 and HTTP/2) teaches nothing to the URI origin, and a request with its own `Host`
/// goes over TCP even while an alternative HTTP/3 connection is already open.
#[tokio::test]
async fn host_override_learns_nothing_and_skips_alternative() {
  for versions in [&[Version::Http11][..], &[Version::H2, Version::Http11][..]] {
    let expected_tcp = versions[0];
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      versions,
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options().with_versions(versions)).unwrap();

    // Requests with an overridden `Host` receive `Alt-Svc`, yet teach nothing: zero UDP packets.
    for _ in 0..3 {
      let n = world.number();
      let req = world.get(n).with_field("host", "other.example").unwrap();
      assert_eq!(
        hear(n, client.send_request(req).await).await,
        answer(200, expected_tcp)
      );
    }
    sleep(ms(150)).await;
    assert_eq!(
      world.path.arrived(),
      0,
      "{versions:?}: Alt-Svc on a Host-overridden response must teach nothing"
    );

    // Ordinary requests now discover and open the alternative HTTP/3 connection.
    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, expected_tcp)
    );
    let n2 = world.number();
    assert_eq!(
      hear(n2, client.send_request(world.get(n2)).await).await,
      answer(200, expected_tcp)
    );
    eventually("alternative HTTP/3 connection is open", || {
      client.stats().shared() >= 1 && world.book.connected() >= 1
    })
    .await;

    // An ordinary request uses HTTP/3; a Host-overridden request stays on TCP.
    let n_h3 = world.number();
    assert_eq!(
      hear(n_h3, client.send_request(world.get(n_h3)).await).await,
      answer(200, Version::H3)
    );
    let n_host = world.number();
    let host_req = world
      .get(n_host)
      .with_field("host", "other.example")
      .unwrap();
    assert_eq!(
      hear(n_host, client.send_request(host_req).await).await,
      answer(200, expected_tcp),
      "{versions:?}: Host-overridden request must stay on TCP while alternative H3 is open"
    );
  }
}

/// A 421 on an alternative that arrives behind a 200 on another stream that started concurrently
/// (while the connection was still unanswered when this request began) is still retried over TCP.
#[tokio::test]
async fn a_421_behind_concurrent_200_is_retried_over_tcp() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|asked| match asked.number {
      100 => &[Step::Answer(200)],
      101 => &[Step::Hold, Step::Answer(421)],
      _ => &[Step::Answer(200)],
    }),
    ..Setup::default()
  });
  let client = ClientHandle::new(world.alt_svc_options()).unwrap();
  bring_unanswered_h3(&world, &client).await;

  // Start request 101 first (while H3 is unanswered -> backup saved) and hold its 421; then send
  // request 100 which answers 200 and marks the connection answered before 101's 421 comes back.
  let req101 = tokio::spawn({
    let client = client.clone();
    let req = world.get(101);
    async move { hear(101, client.send_request(req).await).await }
  });
  eventually("request 101 reached H3 before request 100 answered", || {
    world.book.heads(101) == 1
  })
  .await;

  assert_eq!(
    hear(100, client.send_request(world.get(100)).await).await,
    answer(200, Version::H3)
  );
  world.book.let_go();

  assert_eq!(
    req101.await.unwrap(),
    answer(200, Version::H2),
    "421 arriving behind concurrent 200 must still retry over TCP"
  );
  assert_eq!(world.book.versions(101), [Version::H3, Version::H2]);
}

/// Alternative A names B in `Alt-Svc` and then returns 421: A is retired immediately so ten more
/// requests never reach A, both right away and after 257 other origins are learned in between.
#[tokio::test]
async fn retired_alternative_takes_no_more_requests_even_after_new_port_or_eviction() {
  // Part 1: Alternative A advertises another port B first, then answers 421.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|asked| match asked.number {
        20 => &[Step::AnswerWithAltSvc(200, r#"h3=":65001"; ma=3600"#)],
        21 => &[Step::Answer(421)],
        _ => &[Step::Answer(200)],
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    // Request 20 on A succeeds and advertises port 65001 (replacing A's port in Known).
    assert_eq!(
      hear(20, client.send_request(world.get(20)).await).await,
      answer(200, Version::H3)
    );
    // Request 21 on A returns 421 (A already answered -> 421 returned, AND A is retired).
    assert_eq!(
      hear(21, client.send_request(world.get(21)).await).await,
      answer(421, Version::H3)
    );
    let h3_heads_after_421 = world.book.heads.lock().unwrap().len();

    // Ten more requests: none may reach A.
    for _ in 0..10 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    assert_eq!(
      world.book.heads.lock().unwrap().len(),
      h3_heads_after_421,
      "retired H3 connection A must take zero further requests after advertising B then 421"
    );
  }

  // Part 2: After 257 other origins are learned in between (evicting A's refusal from Known),
  // A is still retired and takes zero further requests.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      script: Arc::new(|asked| match asked.number {
        30 => &[Step::Answer(200)],
        31 => &[Step::Answer(421)],
        _ => &[Step::Answer(200)],
      }),
      ..Setup::default()
    });
    let client = ClientHandle::new(world.alt_svc_options()).unwrap();
    bring_unanswered_h3(&world, &client).await;

    assert_eq!(
      hear(30, client.send_request(world.get(30)).await).await,
      answer(200, Version::H3)
    );
    assert_eq!(
      hear(31, client.send_request(world.get(31)).await).await,
      answer(421, Version::H3)
    );
    let h3_heads_after_421 = world.book.heads.lock().unwrap().len();
    // Block any new QUIC connection behind eviction while leaving existing connection A's path
    // open: if A had not been retired, it would still take requests after Known evicts the refusal.
    world.path.set_gate(Gate::ShutSince(Instant::now()));

    // Learn 257 distinct origins on loopback ports (`https://127.0.0.1:<p>`) so A's origin entry
    // is evicted from `Known`'s 256-entry LRU cache. Run one shared Tokio accept loop per port
    // on the test runtime (no 257 OS threads) so eviction completes in a fraction of a second.
    let tls_cfg = world.trust.server(&[Version::Http11]);
    let mut ports = Vec::with_capacity(257);
    let mut tasks = JoinSet::new();
    for _ in 0..257 {
      let std_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
      std_listener.set_nonblocking(true).unwrap();
      let port = std_listener.local_addr().unwrap().port();
      let listener = agnostic_net::tokio::TcpListener::try_from(std_listener).unwrap();
      let accept = AcceptorOptions::new().with_tls(tls_cfg.clone());
      let server_opts = ServerOptions::new(accept).unwrap();
      let (stop_tx, stop_rx) = oneshot::channel::<()>();
      tasks.spawn(async move {
        let handler = |exchange: Exchange<TokioNet>| async move {
          let (req, resp) = exchange.into_parts();
          let _ = req.into_body().collect(1 << 20).await;
          let answer = Response::new(StatusCode::OK)
            .with_field("alt-svc", r#"h3=":65002"; ma=3600"#)
            .unwrap()
            .with_field("connection", "close")
            .unwrap()
            .with_body("ok");
          let _ = resp.respond(answer).await;
        };
        let _ = serve::<TokioNet, _, _, _>(
          listener,
          ServeOptions::new(server_opts),
          handler,
          async move {
            let _ = stop_rx.await;
          },
        )
        .await;
      });
      ports.push((port, stop_tx));
    }
    let learn_futs = ports.iter().map(|&(port, _)| {
      let client = client.clone();
      async move {
        let resp = client
          .send_request(Request::get(&format!("https://127.0.0.1:{port}/1")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect(1 << 20).await.unwrap();
      }
    });
    join_all(learn_futs).await;
    for (_, stop_tx) in ports {
      let _ = stop_tx.send(());
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    // Ten more requests to the original world: A was retired, so none may reach A.
    for _ in 0..10 {
      let n = world.number();
      assert_eq!(
        hear(n, client.send_request(world.get(n)).await).await,
        answer(200, Version::H2)
      );
    }
    assert_eq!(
      world.book.heads.lock().unwrap().len(),
      h3_heads_after_421,
      "retired H3 connection A must take zero further requests even after 257 other origins evicted Known"
    );
  }
}

/// A long answer on alternative A goes on to its end, longer than `Timeouts::drain`, while
/// another request on A hears 421; once the long answer finishes, A closes and frees its slot.
#[tokio::test]
async fn retired_connection_finishes_long_stream_beyond_drain_timeout_then_closes() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|asked| match asked.number {
      40 => &[Step::Begin, Step::Hold, Step::End],
      41 => &[Step::Answer(421)],
      _ => &[Step::Answer(200)],
    }),
    ..Setup::default()
  });
  let opts = world
    .alt_svc_options()
    .with_timeouts(clocks().with_drain(Some(ms(200))));
  let client = ClientHandle::new(opts).unwrap();
  bring_unanswered_h3(&world, &client).await;

  // Start long streaming response 40 on A; wait until its first bytes arrive.
  let resp40 = client.send_request(world.get(40)).await.unwrap();
  assert_eq!(resp40.info().and_then(|i| i.version()), Some(Version::H3));
  let mut body40 = resp40.into_body();
  let first = body40.data().await.unwrap().unwrap();
  assert_eq!(first.as_ref(), b"begun");

  // While 40 is still streaming, request 41 hears 421 on A -> retires A without cutting 40.
  assert_eq!(
    hear(41, client.send_request(world.get(41)).await).await,
    answer(421, Version::H3)
  );

  // Wait LONGER than `Timeouts::drain` (200 ms) while 40 is still in flight.
  sleep(ms(450)).await;
  world.book.let_go();

  let rest = body40.collect(1 << 20).await.unwrap();
  assert_eq!(
    rest.as_slice(),
    b", done",
    "in-flight stream on retired H3 connection must finish even past Timeouts::drain"
  );
  // Once 40 finishes, A shuts down and frees its place in the pool.
  eventually("retired H3 connection ends and frees its pool slot", || {
    client.stats().shared() == 1 && client.stats().draining() == 0 && world.book.closed() >= 1
  })
  .await;
}

/// A connection over HTTP/3 that has answered earlier requests dies, and a new QUIC dial would
/// take the retry and never answer: the repeat goes over TCP instead and finishes in time.
#[tokio::test]
async fn lost_answered_h3_connection_retries_over_tcp_not_new_quic() {
  let world = World::new(Setup {
    alt_port: true,
    advertise_alt_svc: true,
    script: Arc::new(|asked| match asked.number {
      50 => &[Step::Answer(200)],
      _ => &[Step::Hold, Step::Answer(200)],
    }),
    ..Setup::default()
  });
  let limits = clocks()
    .with_idle(Some(ms(1_500)))
    .with_response_head(Some(ms(10_000)))
    .with_total(Some(ms(5_000)));
  let client = ClientHandle::new(world.alt_svc_options().with_timeouts(limits)).unwrap();
  bring_unanswered_h3(&world, &client).await;

  // Request 50 succeeds on H3 so `found.is_answered() == true`.
  assert_eq!(
    hear(50, client.send_request(world.get(50)).await).await,
    answer(200, Version::H3)
  );
  let attempts_before = world.path.attempts();

  // Wait > 1 s so the answered H3 connection is idle (`was_idle = true`), then mute it so the
  // next request on it times out idle (`Closed / IdleClosed`, connection no longer open), while
  // any NEW QUIC dial would connect and hang forever on `Step::Hold`.
  sleep(ms(1_100)).await;
  world.path.mute();

  let n = world.number();
  let heard = tokio::time::timeout(
    Duration::from_secs(6),
    hear(n, client.send_request(world.get(n)).await),
  )
  .await
  .expect("retry of lost answered H3 connection must finish over TCP in time");
  assert_eq!(
    heard,
    answer(200, Version::H2),
    "lost answered H3 connection must retry over TCP, not dial a hanging new QUIC connection"
  );
  assert_eq!(
    world.path.attempts(),
    attempts_before,
    "lost answered H3 retry must go straight to TCP without opening another QUIC dial"
  );
  world.book.let_go();
}

/// With `max_connections = 1`: when TCP wins a race, no UDP packet leaves behind it for a
/// detached QUIC loser; and after a 421 returns with that one place, the next request goes over
/// TCP and gets 200.
#[tokio::test]
async fn single_permit_race_drops_quic_loser_and_after_421_next_goes_over_tcp() {
  // 1. Race with `max_connections = 1` where TCP wins: QUIC loser cannot reserve a second permit
  // so it is dropped immediately and no UDP packet leaves behind TCP winning.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      versions: &[Version::Http11],
      closes: true,
      ..Setup::default()
    });
    world.path.set_gate(Gate::Shut);
    let pool = PoolLimits::default()
      .with_max_connections(1)
      .with_max_idle(1);
    let opts = world
      .alt_svc_options()
      .with_pool(pool)
      .with_versions(&[Version::Http11]);
    let client = ClientHandle::new(opts).unwrap();

    // Request 1 over HTTP/1.1 learns Alt-Svc and closes (`Connection: close`), leaving 0 conns.
    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, Version::Http11)
    );
    eventually("closed H1 leaves pool empty", || {
      client.stats().idle() == 0 && client.stats().busy() == 0
    })
    .await;

    // Request 2 races QUIC (gated shut -> never completes) vs TCP: TCP wins at ~100 ms and holds
    // the sole permit; QUIC loser tries `try_reserve()` -> `None` -> dropped immediately.
    let n2 = world.number();
    assert_eq!(
      hear(n2, client.send_request(world.get(n2)).await).await,
      answer(200, Version::Http11)
    );
    // Let any datagram already handed to UDP before TCP won land, then verify no further packets
    // leave during QUIC's PTO window (the detached loser was dropped without a permit).
    sleep(ms(50)).await;
    let arrived_at_win = world.path.arrived();
    sleep(ms(400)).await;
    assert_eq!(
      world.path.arrived(),
      arrived_at_win,
      "with max_connections=1, detached QUIC loser must be dropped and send no UDP packet behind TCP"
    );
  }

  // 2. With `max_connections = 1`: a 421 over H3 returns 421 (sole permit held by H3), and then
  // the retired H3 closes so the next request goes over TCP and receives 200.
  {
    let world = World::new(Setup {
      alt_port: true,
      advertise_alt_svc: true,
      versions: &[Version::Http11],
      closes: true,
      tcp_delay: ms(40),
      script: Arc::new(|_| &[Step::Answer(421)]),
      ..Setup::default()
    });
    let pool = PoolLimits::default()
      .with_max_connections(1)
      .with_max_idle(1);
    let timeouts = clocks().with_pool_wait(Some(ms(150)));
    let opts = world
      .alt_svc_options()
      .with_pool(pool)
      .with_timeouts(timeouts)
      .with_versions(&[Version::Http11]);
    let client = ClientHandle::new(opts).unwrap();

    let n1 = world.number();
    assert_eq!(
      hear(n1, client.send_request(world.get(n1)).await).await,
      answer(200, Version::Http11)
    );
    eventually("closed H1 leaves pool empty", || {
      client.stats().idle() == 0 && client.stats().busy() == 0
    })
    .await;

    // Request 2 goes over H3 and returns 421 (sole permit held while 421 response is read).
    let n2 = world.number();
    assert_eq!(
      hear(n2, client.send_request(world.get(n2)).await).await,
      answer(421, Version::H3)
    );
    // Once 421's body is finished, retired H3 closes and frees the sole permit -> next goes TCP!
    eventually("retired H3 closes and frees sole permit", || {
      client.stats().shared() == 0 && client.stats().draining() == 0
    })
    .await;

    let n3 = world.number();
    assert_eq!(
      hear(n3, client.send_request(world.get(n3)).await).await,
      answer(200, Version::Http11),
      "request behind 421 with max_connections=1 must succeed over TCP"
    );
  }
}
