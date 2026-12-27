//! Sans-I/O QUIC endpoint engine.
//!
//! [`Engine`] drives one client connection or all connections of one server UDP socket without a
//! socket, clock, lock, or task.

mod config;
pub(crate) mod keys;
mod prng;
mod types;

pub use config::{ClientConfig, ServerConfig};
pub use h3_proto::{Client, Role, Server};
pub use types::{
  Code, ConnId, ConnView, Ecn, Event, RecvMeta, ShardId, Stage, Stats, Transmit, Unreachable,
};

#[cfg(test)]
use crate::quic::{Dir, StreamEvent, StreamId};
use crate::{
  Admit, Attempt, Limits,
  engine::{
    keys::{CidKey, ResetKey, Secret},
    prng::{Prng, SeededClientCidGen, ServerCidGen, derive_seed},
  },
  quic::{
    ConnectError, Connection, ConnectionError, ConnectionHandle, DatagramEvent, Endpoint,
    EndpointConfig, EndpointEvent, Incoming, QuicBuffer, QuicBytes, QuicClientConfig, QuicEvent,
    QuicTransmit, RandomConnectionIdGenerator, VarInt,
    tls::{ClientAttempt, ServerAttempt},
  },
};
use core::{cmp::Reverse, fmt, marker::PhantomData, mem, num::NonZeroU64};
use fulmar_proto::{Error, ErrorKind, Phase, RetryClass, Timeouts};
use fulmar_tls::rustls;
use std::{
  collections::{BinaryHeap, VecDeque},
  error::Error as StdError,
  net::SocketAddr,
  panic::{AssertUnwindSafe, catch_unwind},
  sync::{Arc, Mutex, PoisonError},
  time::Instant,
};

/// Maximum queued datagrams awaiting forwarding to another server shard.
const MAX_FOREIGN: usize = 256;

/// Upper bound on datagrams requested from `quinn-proto` in one transmit batch.
///
/// `quinn-proto` reserves `max_datagrams * segment_size` upfront, so clamping prevents excessive
/// allocations or capacity overflow when callers pass very large limits.
const MAX_TRANSMIT_SEGMENTS: usize = 64;

/// Maximum queued endpoint-level response datagrams (Retry, Refuse, Version Negotiation, Reset).
const MAX_ANSWERS: usize = 64;

/// Datagrams strictly smaller than this are copied into a buffer of their own so a single retained
/// slice never pins more than 17 times its own length.
const SMALL_DATAGRAM: usize = 1_000;

/// Maximum target buffer size for coalescing GRO datagrams into one copy.
const GRO_PART_LIMIT: usize = 16_384;

/// End offset of a short-header destination connection ID (`1..1 + CidKey::LEN`).
const SHORT_HEADER_CID_END: usize = CidKey::LEN.saturating_add(1);

/// Marker returned when [`wall`] catches a panic.
struct Fell;

/// Runs `f`, returning `Err(Fell)` if it panicked. Any panic payload is dropped behind its own wall.
fn wall<T>(isolate: bool, f: impl FnOnce() -> T) -> Result<T, Fell> {
  if !isolate {
    return Ok(f());
  }
  catch_unwind(AssertUnwindSafe(f)).map_err(|what| {
    let _ = catch_unwind(AssertUnwindSafe(|| drop(what)));
    Fell
  })
}

/// Private error wrapper carrying a QUIC error description without exposing QUIC stack types.
#[derive(Debug)]
struct QuicReason(String);

impl fmt::Display for QuicReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl StdError for QuicReason {}

/// Per-connection TLS attempt handle for extracting the underlying rustls error on TLS failure.
enum TlsAttempt {
  Client(Arc<ClientAttempt>),
  Server(Arc<ServerAttempt>),
}

impl TlsAttempt {
  fn take_failure(&self) -> Option<rustls::Error> {
    match self {
      Self::Client(attempt) => attempt.take_failure(),
      Self::Server(attempt) => attempt.take_failure(),
    }
  }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PanicAt {
  Poll,
  PollTransmit,
  HandleTimeout,
  HandleEvent,
  Drop,
}

#[cfg(test)]
#[derive(Default)]
struct TestEcho {
  /// Pending outbound bytes per bidirectional stream.
  tx: std::collections::HashMap<StreamId, VecDeque<u8>>,
  /// Whether the stream's outbound half should finish once `tx` drains.
  fin: std::collections::HashSet<StreamId>,
  /// Bytes received on locally-opened bidirectional streams (for client echo verification).
  received: Vec<u8>,
}

#[cfg(test)]
struct DropBomb(bool);

#[cfg(test)]
impl Drop for DropBomb {
  fn drop(&mut self) {
    if self.0 {
      panic!("injected drop panic");
    }
  }
}

struct Conn<Ro> {
  quic: Connection,
  handle: ConnectionHandle,
  stage: Stage,
  was_connected: bool,
  attempt: TlsAttempt,
  next: Option<Instant>,
  armed: Option<Instant>,
  why: Option<Error>,
  on_work: bool,
  on_send: bool,
  role: PhantomData<fn() -> Ro>,
  #[cfg(test)]
  panic_at: Option<PanicAt>,
  #[cfg(test)]
  drop_bomb: DropBomb,
  #[cfg(test)]
  echo: TestEcho,
  #[cfg(test)]
  timeout_hits: usize,
}

#[cfg(test)]
impl<Ro> Conn<Ro> {
  fn maybe_panic(&mut self, at: PanicAt) {
    if self.panic_at == Some(at) {
      self.panic_at = None;
      panic!("injected connection panic");
    }
  }
}

enum RoleState {
  Client {
    config: Arc<ClientConfig>,
    init_cid_rng: Option<Arc<Mutex<Prng>>>,
  },
  Server {
    config: Arc<ServerConfig>,
    shard: ShardId,
    foreign: VecDeque<(ShardId, RecvMeta, Vec<u8>)>,
  },
}

impl RoleState {
  fn limits(&self) -> Limits {
    match self {
      Self::Client { config, .. } => config.limits,
      Self::Server { config, .. } => config.limits,
    }
  }

  fn timeouts(&self) -> Timeouts {
    match self {
      Self::Client { config, .. } => config.timeouts,
      Self::Server { config, .. } => config.timeouts,
    }
  }

  fn isolate_panics(&self) -> bool {
    match self {
      Self::Client { config, .. } => config.isolate_panics,
      Self::Server { config, .. } => config.isolate_panics,
    }
  }

  fn resets_enabled(&self) -> bool {
    match self {
      Self::Client { .. } => true,
      Self::Server { config, .. } => config.stateless_resets,
    }
  }
}

/// The QUIC connections of one UDP socket, without I/O.
pub struct Engine<Ro: Role> {
  endpoint: Endpoint,
  conns: Vec<(u64, Option<Box<Conn<Ro>>>)>,
  open: usize,
  handshakes: usize,
  work: VecDeque<ConnId>,
  send: VecDeque<ConnId>,
  timers: BinaryHeap<Reverse<(Instant, ConnId)>>,
  events: VecDeque<Event>,
  answers: VecDeque<(Transmit, Vec<u8>)>,
  answered: bool,
  buf: Vec<u8>,
  stopping: bool,
  now: Instant,
  stats: Stats,
  state: RoleState,
  role: PhantomData<fn() -> Ro>,
  #[cfg(test)]
  endpoint_panic_next: bool,
}

impl<Ro: Role> Drop for Engine<Ro> {
  fn drop(&mut self) {
    let isolate = self.state.isolate_panics();
    for (_, slot) in &mut self.conns {
      if let Some(conn) = slot.take()
        && wall(isolate, || drop(conn)).is_err()
      {
        fulmar_trace::error!(place = "drop", "QUIC connection panicked while dropping");
        self.stats.panics = self.stats.panics.saturating_add(1);
      }
    }
  }
}

impl<Ro: Role> fmt::Debug for Engine<Ro> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let foreign_len = match &self.state {
      RoleState::Client { .. } => 0,
      RoleState::Server { foreign, .. } => foreign.len(),
    };
    f.debug_struct("Engine")
      .field("open", &self.open)
      .field("handshakes", &self.handshakes)
      .field("work", &self.work.len())
      .field("send", &self.send.len())
      .field("timers", &self.timers.len())
      .field("events", &self.events.len())
      .field("answers", &self.answers.len())
      .field("foreign", &foreign_len)
      .field("stopping", &self.stopping)
      .field("stats", &self.stats())
      .finish_non_exhaustive()
  }
}

impl Engine<Client> {
  /// Creates a new client engine.
  ///
  /// `may_fragment` indicates that the underlying UDP socket cannot forbid IP fragmentation; when
  /// `true`, path MTU probing is disabled.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Internal`] ([`RetryClass::Unprocessed`]) if seeding the random generator
  /// from the TLS provider fails.
  pub fn new(config: Arc<ClientConfig>, may_fragment: bool, now: Instant) -> Result<Self, Error> {
    let (reset_secret, init_cid_rng, cid_seed) = match config.rng_seed {
      Some(seed) => (
        Secret::from_bytes(derive_seed(seed, 1, 0)),
        Some(Arc::new(Mutex::new(Prng::from_seed(derive_seed(
          seed, 2, 0,
        ))))),
        Some(derive_seed(seed, 3, 0)),
      ),
      None => {
        let secret = Secret::random(config.tls.random())
          .map_err(|_| Error::new(ErrorKind::Internal, RetryClass::Unprocessed))?;
        (secret, None, None)
      }
    };

    let reset_key = Arc::new(ResetKey::new(&reset_secret, config.tls.hkdf()));
    let mut ep_cfg = EndpointConfig::new(reset_key);
    ep_cfg.supported_versions(vec![1]);
    if let Some(seed) = config.rng_seed {
      ep_cfg.rng_seed(Some(seed));
    }
    if let Some(cid_seed) = cid_seed {
      ep_cfg.cid_generator(move || Box::new(SeededClientCidGen::new(cid_seed)));
    } else {
      ep_cfg.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(8)));
    }

    let endpoint = Endpoint::new(Arc::new(ep_cfg), None, !may_fragment, None);
    Ok(Self {
      endpoint,
      conns: Vec::new(),
      open: 0,
      handshakes: 0,
      work: VecDeque::new(),
      send: VecDeque::new(),
      timers: BinaryHeap::new(),
      events: VecDeque::new(),
      answers: VecDeque::new(),
      answered: false,
      buf: Vec::new(),
      stopping: false,
      now,
      stats: Stats::default(),
      state: RoleState::Client {
        config,
        init_cid_rng,
      },
      role: PhantomData,
      #[cfg(test)]
      endpoint_panic_next: false,
    })
  }

  /// Initiates a new outbound QUIC connection to `remote` expecting `server_name`.
  ///
  /// # Errors
  ///
  /// All failures are [`RetryClass::Unprocessed`]: invalid addresses or server names return
  /// [`ErrorKind::InvalidMessage`], TLS startup failures return [`ErrorKind::Tls`] with the rustls
  /// error as source, and capacity or internal errors return [`ErrorKind::Connect`] or
  /// [`ErrorKind::Internal`].
  pub fn connect(
    &mut self,
    now: Instant,
    remote: SocketAddr,
    server_name: &str,
  ) -> Result<ConnId, Error> {
    self.now = now;
    let limits = self.state.limits();
    if self.open >= limits.max_connections() || self.handshakes >= limits.max_handshakes() {
      return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
    }

    let (attempt, quic_cfg, isolate) = match &self.state {
      RoleState::Client {
        config,
        init_cid_rng,
      } => {
        let attempt = config.tls.attempt();
        let mut qcfg = QuicClientConfig::new(attempt.clone());
        qcfg.transport_config(config.transport.clone());
        if let Some(rng) = init_cid_rng.clone() {
          qcfg.initial_dst_cid_provider(Arc::new(move || {
            let mut bytes = [0u8; 20];
            rng
              .lock()
              .unwrap_or_else(PoisonError::into_inner)
              .fill_bytes(&mut bytes);
            crate::quic::ConnectionId::new(&bytes)
          }));
        }
        (attempt, qcfg, config.isolate_panics)
      }
      RoleState::Server { .. } => {
        return Err(Error::new(ErrorKind::Internal, RetryClass::Unprocessed));
      }
    };

    let connected = wall(isolate, || {
      self.endpoint.connect(now, quic_cfg, remote, server_name)
    });
    match connected {
      Ok(Ok((handle, quic))) => Ok(self.insert(handle, quic, TlsAttempt::Client(attempt))),
      Ok(Err(error)) => Err(match error {
        ConnectError::InvalidServerName(_) | ConnectError::InvalidRemoteAddress(_) => {
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed)
        }
        _ => match attempt.take_failure() {
          Some(tls_error) => {
            Error::new(ErrorKind::Tls, RetryClass::Unprocessed).with_source(tls_error)
          }
          None => Error::new(ErrorKind::Internal, RetryClass::Unprocessed),
        },
      }),
      Err(Fell) => {
        self.endpoint_fell("connect");
        Err(Error::new(ErrorKind::Internal, RetryClass::Unprocessed))
      }
    }
  }
}

impl Engine<Server> {
  /// Creates a new server engine for `shard`.
  ///
  /// `may_fragment` indicates that the underlying UDP socket cannot forbid IP fragmentation; when
  /// `true`, path MTU probing is disabled.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Internal`] ([`RetryClass::Unprocessed`]) if seeding the random generator
  /// from the TLS provider fails.
  pub fn new(
    config: Arc<ServerConfig>,
    shard: ShardId,
    may_fragment: bool,
    now: Instant,
  ) -> Result<Self, Error> {
    let cid_seed = match config.rng_seed {
      Some(seed) => derive_seed(seed, 4, shard.get()),
      None => {
        let mut seed = [0u8; 32];
        config
          .tls
          .random()
          .fill(&mut seed)
          .map_err(|_| Error::new(ErrorKind::Internal, RetryClass::Unprocessed))?;
        seed
      }
    };

    let mut ep_cfg = EndpointConfig::new(config.reset_key.clone());
    ep_cfg.supported_versions(vec![1]);
    if let Some(seed) = config.rng_seed {
      ep_cfg.rng_seed(Some(derive_seed(seed, 5, shard.get())));
    }
    let cid_key = config.cid_key.clone();
    let shard_num = shard.get();
    ep_cfg.cid_generator(move || Box::new(ServerCidGen::new(cid_key.clone(), shard_num, cid_seed)));

    let endpoint = Endpoint::new(
      Arc::new(ep_cfg),
      Some(Arc::new(config.quic.clone())),
      !may_fragment,
      None,
    );
    Ok(Self {
      endpoint,
      conns: Vec::new(),
      open: 0,
      handshakes: 0,
      work: VecDeque::new(),
      send: VecDeque::new(),
      timers: BinaryHeap::new(),
      events: VecDeque::new(),
      answers: VecDeque::new(),
      answered: false,
      buf: Vec::new(),
      stopping: false,
      now,
      stats: Stats::default(),
      state: RoleState::Server {
        config,
        shard,
        foreign: VecDeque::new(),
      },
      role: PhantomData,
      #[cfg(test)]
      endpoint_panic_next: false,
    })
  }

  /// Returns a datagram destined for another shard. Drain until `None` after every
  /// [`handle_datagrams`](Self::handle_datagrams), and deliver to the target shard with
  /// [`RecvMeta::with_forwarded(true)`](RecvMeta::with_forwarded).
  pub fn poll_foreign(&mut self) -> Option<(ShardId, RecvMeta, Vec<u8>)> {
    match &mut self.state {
      RoleState::Server { foreign, .. } => foreign.pop_front(),
      RoleState::Client { .. } => None,
    }
  }

  /// Stops accepting new incoming connections; subsequent attempts are refused while existing
  /// connections continue normally.
  pub fn stop_accepting(&mut self) {
    self.stopping = true;
  }
}

impl<Ro: Role> Engine<Ro> {
  /// One datagram, or several of one length as [`RecvMeta::stride`] says. They are copied once,
  /// here.
  pub fn handle_datagrams(&mut self, now: Instant, meta: &RecvMeta, data: &[u8]) {
    self.now = now;
    if data.is_empty() {
      return;
    }
    split_datagrams(meta, data, |datagram| self.one(*meta, datagram));
  }

  /// Reports an ICMP or local routing unreachable error for `remote`.
  ///
  /// On a client, connections still in [`Stage::Handshake`] to `remote` fail immediately with
  /// [`ErrorKind::Connect`]. Open connections and servers do not react beyond counting the signal.
  pub fn handle_unreachable(&mut self, now: Instant, remote: SocketAddr, _who: Unreachable) {
    self.now = now;
    self.stats.unreachable = self.stats.unreachable.saturating_add(1);
    if !Ro::IS_CLIENT {
      return;
    }
    self.run();
    let mut matching = Vec::new();
    for (index, (generation, slot)) in self.conns.iter().enumerate() {
      if let Some(conn) = slot.as_ref()
        && conn.stage == Stage::Handshake
        && conn.quic.remote_address() == remote
      {
        matching.push(ConnId {
          index,
          generation: *generation,
        });
      }
    }
    for id in matching {
      self.let_go(id, Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
    }
  }

  /// Clears `out`, and writes one datagram or several of one length into it. `max_segments`: how
  /// many at most; 0 counts as 1.
  pub fn poll_transmit(
    &mut self,
    now: Instant,
    max_segments: usize,
    out: &mut Vec<u8>,
  ) -> Option<Transmit> {
    self.now = now;
    out.clear();
    self.run();

    if !self.answered
      && let Some(tx) = self.poll_answer(out)
    {
      return Some(tx);
    }
    if let Some(tx) = self.poll_send(now, max_segments, out) {
      return Some(tx);
    }
    if let Some(tx) = self.poll_answer(out) {
      return Some(tx);
    }
    out.clear();
    None
  }

  fn poll_answer(&mut self, out: &mut Vec<u8>) -> Option<Transmit> {
    let (transmit, bytes) = self.answers.pop_front()?;
    out.extend_from_slice(&bytes);
    self.answered = true;
    self.stats.datagrams_out = self.stats.datagrams_out.saturating_add(1);
    self.stats.bytes_out = self.stats.bytes_out.saturating_add(bytes.len() as u64);
    Some(transmit)
  }

  fn poll_send(
    &mut self,
    now: Instant,
    max_segments: usize,
    out: &mut Vec<u8>,
  ) -> Option<Transmit> {
    let max_segments = max_segments.clamp(1, MAX_TRANSMIT_SEGMENTS);
    let isolate = self.state.isolate_panics();
    let count = self.send.len();
    for _ in 0..count {
      let Some(id) = self.send.pop_front() else {
        break;
      };
      if self.get(id).is_none() {
        continue;
      }
      out.clear();
      let polled = {
        let Some(conn) = self.get_mut(id) else {
          continue;
        };
        wall(isolate, || {
          #[cfg(test)]
          conn.maybe_panic(PanicAt::PollTransmit);
          conn.quic.poll_transmit(now, max_segments, out)
        })
      };
      match polled {
        Ok(Some(qt)) => {
          self.send.push_back(id);
          self.rearm(id);
          self.answered = false;
          let datagrams = match qt.segment_size.and_then(|s| NonZeroU64::new(s as u64)) {
            Some(seg) => (qt.size as u64).div_ceil(seg.get()),
            None => 1,
          };
          self.stats.datagrams_out = self.stats.datagrams_out.saturating_add(datagrams);
          self.stats.bytes_out = self.stats.bytes_out.saturating_add(qt.size as u64);
          return Some(Transmit::from_quic(qt));
        }
        Ok(None) => {
          if let Some(conn) = self.get_mut(id) {
            conn.on_send = false;
          }
          self.rearm(id);
        }
        Err(Fell) => {
          out.clear();
          self.fell(id, "poll_transmit");
        }
      }
    }
    out.clear();
    None
  }

  /// Earliest deadline at which [`handle_timeout`](Self::handle_timeout) must be called.
  pub fn poll_timeout(&mut self) -> Option<Instant> {
    self.run();
    self.peek_timeout(true)
  }

  /// Advances connection timers to `now`.
  pub fn handle_timeout(&mut self, now: Instant) {
    self.now = now;
    self.run();
    self.rebuild_timers_if_bloated();

    let mut list = Vec::new();
    while let Some(at) = self.peek_timeout(false) {
      if at > now {
        break;
      }
      if let Some(Reverse((_, id))) = self.timers.pop() {
        if let Some(conn) = self.get_mut(id) {
          conn.armed = None;
        }
        list.push(id);
      }
    }

    let isolate = self.state.isolate_panics();
    for id in list {
      let connect_expired = self
        .get(id)
        .is_some_and(|conn| conn.next.is_some_and(|at| at <= now));
      if connect_expired {
        let class = self.retry_class(id);
        self.shut(
          id,
          Error::new(ErrorKind::Timeout(Phase::Connect), class),
          Code::NO_ERROR,
        );
      }
      let handled = {
        let Some(conn) = self.get_mut(id) else {
          continue;
        };
        #[cfg(test)]
        {
          conn.timeout_hits = conn.timeout_hits.saturating_add(1);
        }
        wall(isolate, || {
          #[cfg(test)]
          conn.maybe_panic(PanicAt::HandleTimeout);
          conn.quic.handle_timeout(now);
        })
      };
      if handled.is_err() {
        self.fell(id, "handle_timeout");
        continue;
      }
      self.touch(id);
    }

    self.run();
    self.rebuild_timers_if_bloated();
  }

  /// Returns the next lifecycle [`Event`], if any.
  pub fn poll_event(&mut self) -> Option<Event> {
    self.run();
    self.events.pop_front()
  }

  /// Immediately closes `conn` with application error `code`.
  pub fn abort(&mut self, now: Instant, conn: ConnId, code: Code) {
    self.now = now;
    let class = self.retry_class(conn);
    self.shut(
      conn,
      Error::new(ErrorKind::Closed, class).with_code(code.get()),
      code,
    );
  }

  /// Returns the lifecycle [`Stage`] of `conn`, or [`Stage::Closed`] if `conn` names nothing.
  pub fn stage(&self, conn: ConnId) -> Stage {
    self.get(conn).map_or(Stage::Closed, |c| c.stage)
  }

  /// Returns a read-only [`ConnView`] of `conn`, or `None` if `conn` names nothing.
  pub fn info(&self, conn: ConnId) -> Option<ConnView<'_>> {
    self.get(conn).map(|c| ConnView {
      quic: &c.quic,
      stage: c.stage,
      was_connected: c.was_connected,
    })
  }

  /// Returns a snapshot of this engine's counters.
  pub fn stats(&self) -> Stats {
    let mut stats = self.stats;
    stats.connections = self.open as u64;
    stats
  }

  /// Returns `true` when there are no live connections, no queued events, and nothing waiting to
  /// be sent or forwarded.
  pub fn is_empty(&self) -> bool {
    let foreign_empty = match &self.state {
      RoleState::Client { .. } => true,
      RoleState::Server { foreign, .. } => foreign.is_empty(),
    };
    self.open == 0 && self.events.is_empty() && self.answers.is_empty() && foreign_empty
  }

  // --- Connection table and state-machine internals ---

  fn get(&self, id: ConnId) -> Option<&Conn<Ro>> {
    self
      .conns
      .get(id.index)
      .filter(|(generation, _)| *generation == id.generation)
      .and_then(|(_, slot)| slot.as_deref())
  }

  fn get_mut(&mut self, id: ConnId) -> Option<&mut Conn<Ro>> {
    self
      .conns
      .get_mut(id.index)
      .filter(|(generation, _)| *generation == id.generation)
      .and_then(|(_, slot)| slot.as_deref_mut())
  }

  fn id_of(&self, handle: ConnectionHandle) -> Option<ConnId> {
    self.conns.get(handle.0).and_then(|(generation, slot)| {
      slot.as_ref().map(|_| ConnId {
        index: handle.0,
        generation: *generation,
      })
    })
  }

  fn retry_class(&self, id: ConnId) -> RetryClass {
    match self.get(id) {
      Some(conn) if conn.was_connected => RetryClass::Unknown,
      _ => RetryClass::Unprocessed,
    }
  }

  fn one(&mut self, meta: RecvMeta, datagram: QuicBuffer) {
    self.stats.datagrams_in = self.stats.datagrams_in.saturating_add(1);
    self.stats.bytes_in = self.stats.bytes_in.saturating_add(datagram.len() as u64);

    if let RoleState::Server {
      config,
      shard,
      foreign,
    } = &mut self.state
      && !meta.is_forwarded()
      && let Some(cid) = destination(&datagram)
      && let Some(target) = config.cid_key.shard(cid)
      && target != shard.get()
    {
      if foreign.len() < MAX_FOREIGN {
        foreign.push_back((ShardId::new(target), meta.with_stride(0), datagram.to_vec()));
        self.stats.foreign = self.stats.foreign.saturating_add(1);
      } else {
        self.stats.foreign_dropped = self.stats.foreign_dropped.saturating_add(1);
      }
      return;
    }

    let is_short = datagram.first().is_some_and(|first| first & 0x80 == 0);
    let isolate = self.state.isolate_panics();
    let now = self.now;
    self.buf.clear();

    let handled = wall(isolate, || {
      #[cfg(test)]
      if self.endpoint_panic_next {
        self.endpoint_panic_next = false;
        panic!("injected endpoint panic");
      }
      self.endpoint.handle(
        now,
        meta.remote(),
        meta.local_ip(),
        meta.ecn().map(Ecn::to_quic),
        datagram,
        &mut self.buf,
      )
    });

    let event = match handled {
      Ok(Some(event)) => event,
      Ok(None) => return,
      Err(Fell) => {
        self.endpoint_fell("endpoint.handle");
        return;
      }
    };

    match event {
      DatagramEvent::ConnectionEvent(handle, event) => {
        let Some(id) = self.id_of(handle) else {
          return;
        };
        let fed = {
          let Some(conn) = self.get_mut(id) else {
            return;
          };
          wall(isolate, || {
            #[cfg(test)]
            conn.maybe_panic(PanicAt::HandleEvent);
            conn.quic.handle_event(event);
          })
        };
        if fed.is_err() {
          self.fell(id, "handle_event");
          return;
        }
        self.touch(id);
      }
      DatagramEvent::NewConnection(incoming) => self.admit(incoming),
      DatagramEvent::Response(t) => {
        if !self.state.resets_enabled() && is_short {
          self.stats.resets_withheld = self.stats.resets_withheld.saturating_add(1);
          return;
        }
        self.answer(t);
      }
    }
  }

  fn admit(&mut self, incoming: Incoming) {
    let limits = self.state.limits();
    let isolate = self.state.isolate_panics();
    let half_handshakes = limits.max_handshakes().checked_div(2).unwrap_or(0);

    let decision = if self.stopping || self.open >= limits.max_connections() {
      Admit::Refuse
    } else if self.handshakes >= limits.max_handshakes() {
      Admit::Ignore
    } else if !incoming.remote_address_validated() && self.handshakes > half_handshakes {
      Admit::Retry
    } else {
      let admission = match &self.state {
        RoleState::Server { config, .. } => config.admission.clone(),
        RoleState::Client { .. } => None,
      };
      match admission {
        Some(admission) => {
          let attempt = Attempt::new(&incoming, self.handshakes, self.open);
          match wall(isolate, || admission.decide(&attempt)) {
            Ok(decision) => decision,
            Err(Fell) => {
              fulmar_trace::error!(place = "admission", "admission callback panicked");
              self.stats.panics = self.stats.panics.saturating_add(1);
              Admit::Ignore
            }
          }
        }
        None => Admit::Accept,
      }
    };

    self.buf.clear();
    match decision {
      Admit::Refuse => match wall(isolate, || self.endpoint.refuse(incoming, &mut self.buf)) {
        Ok(t) => {
          self.answer(t);
          self.stats.refused = self.stats.refused.saturating_add(1);
        }
        Err(Fell) => self.endpoint_fell("endpoint.refuse"),
      },
      Admit::Ignore => match wall(isolate, || self.endpoint.ignore(incoming)) {
        Ok(()) => {
          self.stats.ignored = self.stats.ignored.saturating_add(1);
        }
        Err(Fell) => self.endpoint_fell("endpoint.ignore"),
      },
      Admit::Retry => match wall(isolate, || self.endpoint.retry(incoming, &mut self.buf)) {
        Ok(Ok(t)) => {
          self.answer(t);
          self.stats.retried = self.stats.retried.saturating_add(1);
        }
        Ok(Err(retry_err)) => {
          self.buf.clear();
          self.accept(retry_err.into_incoming());
        }
        Err(Fell) => self.endpoint_fell("endpoint.retry"),
      },
      Admit::Accept => self.accept(incoming),
    }
  }

  fn accept(&mut self, incoming: Incoming) {
    let (attempt, server_cfg, isolate) = match &self.state {
      RoleState::Server { config, .. } => {
        let attempt = config.tls.attempt();
        let mut quic = config.quic.clone();
        quic.crypto = attempt.clone();
        (attempt, Arc::new(quic), config.isolate_panics)
      }
      RoleState::Client { .. } => {
        let _ = wall(self.state.isolate_panics(), || {
          self.endpoint.ignore(incoming)
        });
        return;
      }
    };

    let now = self.now;
    let accepted = wall(isolate, || {
      self
        .endpoint
        .accept(incoming, now, &mut self.buf, Some(server_cfg))
        .map_err(|error| error.response)
    });
    match accepted {
      Ok(Ok((handle, quic))) => {
        let _ = self.insert(handle, quic, TlsAttempt::Server(attempt));
        self.stats.accepted = self.stats.accepted.saturating_add(1);
      }
      Ok(Err(response)) => {
        self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
        if let Some(t) = response {
          self.answer(t);
        }
        if let Some(tls_err) = attempt.take_failure() {
          fulmar_trace::debug!(kind = tls_error_kind(&tls_err), "accept TLS failure");
        }
      }
      Err(Fell) => self.endpoint_fell("endpoint.accept"),
    }
  }

  fn insert(&mut self, handle: ConnectionHandle, quic: Connection, attempt: TlsAttempt) -> ConnId {
    let idx = handle.0;
    if idx >= self.conns.len() {
      let new_len = idx.saturating_add(1);
      self.conns.resize_with(new_len, || (0, None));
    }

    let next = self
      .state
      .timeouts()
      .connect()
      .and_then(|d| self.now.checked_add(d));
    let conn = Box::new(Conn {
      quic,
      handle,
      stage: Stage::Handshake,
      was_connected: false,
      attempt,
      next,
      armed: None,
      why: None,
      on_work: false,
      on_send: false,
      role: PhantomData,
      #[cfg(test)]
      panic_at: None,
      #[cfg(test)]
      drop_bomb: DropBomb(false),
      #[cfg(test)]
      echo: TestEcho::default(),
      #[cfg(test)]
      timeout_hits: 0,
    });

    let generation = if let Some((gen_ref, slot)) = self.conns.get_mut(idx) {
      if slot.is_none() {
        self.open = self.open.saturating_add(1);
      }
      *slot = Some(conn);
      *gen_ref
    } else {
      0
    };
    self.handshakes = self.handshakes.saturating_add(1);
    let id = ConnId {
      index: idx,
      generation,
    };
    self.touch(id);
    id
  }

  fn answer(&mut self, t: QuicTransmit) {
    if self.answers.len() < MAX_ANSWERS {
      let bytes = mem::take(&mut self.buf);
      self.answers.push_back((Transmit::from_quic(t), bytes));
    } else {
      self.buf.clear();
      self.stats.answers_dropped = self.stats.answers_dropped.saturating_add(1);
    }
  }

  fn touch(&mut self, id: ConnId) {
    if let Some(conn) = self.get_mut(id)
      && !conn.on_work
    {
      conn.on_work = true;
      self.work.push_back(id);
    }
  }

  fn run(&mut self) {
    while let Some(id) = self.work.pop_front() {
      self.turn(id);
    }
  }

  fn turn(&mut self, id: ConnId) {
    let Some(conn) = self.get_mut(id) else {
      return;
    };
    conn.on_work = false;
    let isolate = self.state.isolate_panics();
    let mut drained = false;
    let mut more = false;

    for _ in 0..8 {
      let mut moved = false;

      // 1. Poll connection events before endpoint events so `ConnectionLost` records the reason
      // before `Drained` removes the connection.
      loop {
        let polled = {
          let Some(conn) = self.get_mut(id) else {
            return;
          };
          wall(isolate, || {
            #[cfg(test)]
            conn.maybe_panic(PanicAt::Poll);
            conn.quic.poll()
          })
        };
        match polled {
          Ok(Some(event)) => {
            moved = true;
            self.on_event(id, event);
          }
          Ok(None) => break,
          Err(Fell) => {
            self.fell(id, "poll");
            return;
          }
        }
      }

      // 2. Poll endpoint events and feed any immediate endpoint response back to the connection.
      loop {
        let polled = {
          let Some(conn) = self.get_mut(id) else {
            return;
          };
          let handle = conn.handle;
          wall(isolate, || conn.quic.poll_endpoint_events()).map(|ev| (handle, ev))
        };
        match polled {
          Ok((handle, Some(event))) => {
            moved = true;
            drained |= event.is_drained();
            let back = match wall(isolate, || self.endpoint.handle_event(handle, event)) {
              Ok(back) => back,
              Err(Fell) => {
                self.endpoint_fell("endpoint.handle_event");
                None
              }
            };
            if let Some(back) = back {
              let fed = {
                let Some(conn) = self.get_mut(id) else {
                  return;
                };
                wall(isolate, || {
                  #[cfg(test)]
                  conn.maybe_panic(PanicAt::HandleEvent);
                  conn.quic.handle_event(back);
                })
              };
              if fed.is_err() {
                if drained {
                  fulmar_trace::error!(place = "handle_event", "QUIC connection panicked");
                  self.stats.panics = self.stats.panics.saturating_add(1);
                  let class = self.retry_class(id);
                  if let Some(conn) = self.get_mut(id) {
                    conn.why = Some(Error::new(ErrorKind::Internal, class));
                  }
                  self.gone(id);
                } else {
                  self.fell(id, "handle_event");
                }
                return;
              }
            }
          }
          Ok((_, None)) => break,
          Err(Fell) => {
            if drained {
              fulmar_trace::error!(place = "poll_endpoint_events", "QUIC connection panicked");
              self.stats.panics = self.stats.panics.saturating_add(1);
              let class = self.retry_class(id);
              if let Some(conn) = self.get_mut(id) {
                conn.why = Some(Error::new(ErrorKind::Internal, class));
              }
              self.gone(id);
            } else {
              self.fell(id, "poll_endpoint_events");
            }
            return;
          }
        }
      }

      if drained {
        // Poll step 1 once more so any event emitted alongside `Drained` is recorded before `gone`.
        loop {
          let polled = {
            let Some(conn) = self.get_mut(id) else {
              return;
            };
            wall(isolate, || {
              #[cfg(test)]
              conn.maybe_panic(PanicAt::Poll);
              conn.quic.poll()
            })
          };
          match polled {
            Ok(Some(event)) => self.on_event(id, event),
            Ok(None) => break,
            Err(Fell) => {
              fulmar_trace::error!(place = "poll", "QUIC connection panicked");
              self.stats.panics = self.stats.panics.saturating_add(1);
              let class = self.retry_class(id);
              if let Some(conn) = self.get_mut(id) {
                conn.why = Some(Error::new(ErrorKind::Internal, class));
              }
              break;
            }
          }
        }
        self.gone(id);
        return;
      }

      more = moved;
      if !moved {
        break;
      }
    }

    if more {
      self.touch(id);
    }
    if let Some(conn) = self.get_mut(id)
      && !conn.on_send
    {
      conn.on_send = true;
      self.send.push_back(id);
    }
    self.rearm(id);
  }

  fn on_event(&mut self, id: ConnId, event: QuicEvent) {
    match event {
      QuicEvent::Connected => {
        let Some(conn) = conn_mut(&mut self.conns, id) else {
          return;
        };
        if conn.stage != Stage::Handshake {
          return;
        }
        self.handshakes = self.handshakes.saturating_sub(1);
        conn.stage = Stage::Open;
        conn.was_connected = true;
        conn.next = None;
        self.events.push_back(Event::Connected(id));
      }
      QuicEvent::ConnectionLost { reason } => {
        let Some(conn) = conn_mut(&mut self.conns, id) else {
          return;
        };
        if conn.stage == Stage::Handshake {
          self.handshakes = self.handshakes.saturating_sub(1);
          self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
        }
        if conn.why.is_none() {
          let tls_failure = conn.attempt.take_failure();
          conn.why = Some(classify_lost(reason, conn.was_connected, tls_failure));
        }
        conn.stage = Stage::Closing;
        conn.next = None;
      }
      #[cfg(test)]
      QuicEvent::Stream(stream_event) => {
        self.test_handle_stream_event(id, stream_event);
      }
      _ => {}
    }
  }

  fn take_conn(&mut self, id: ConnId) -> Option<Box<Conn<Ro>>> {
    let (generation, slot) = self.conns.get_mut(id.index)?;
    if *generation != id.generation {
      return None;
    }
    let conn = slot.take()?;
    *generation = generation.wrapping_add(1);
    self.open = self.open.saturating_sub(1);
    let limit = self.open.saturating_mul(2).saturating_add(64);
    if self.send.len() > limit {
      self.send.retain(|queued| {
        self
          .conns
          .get(queued.index)
          .is_some_and(|(gen_num, entry)| *gen_num == queued.generation && entry.is_some())
      });
    }
    if self.work.len() > limit {
      self.work.retain(|queued| {
        self
          .conns
          .get(queued.index)
          .is_some_and(|(gen_num, entry)| *gen_num == queued.generation && entry.is_some())
      });
    }
    Some(conn)
  }

  fn gone(&mut self, id: ConnId) {
    let Some(mut conn) = self.take_conn(id) else {
      return;
    };
    if conn.stage == Stage::Handshake {
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    let why = conn
      .why
      .take()
      .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown));
    let isolate = self.state.isolate_panics();
    if wall(isolate, || drop(conn)).is_err() {
      fulmar_trace::error!(place = "drop", "QUIC connection panicked while dropping");
      self.stats.panics = self.stats.panics.saturating_add(1);
    }
    self.events.push_back(Event::Closed(id, why));
  }

  fn let_go(&mut self, id: ConnId, why: Error) {
    let Some(conn) = self.take_conn(id) else {
      return;
    };
    if conn.stage == Stage::Handshake {
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    let handle = conn.handle;
    let isolate = self.state.isolate_panics();
    if wall(isolate, || {
      self.endpoint.handle_event(handle, EndpointEvent::drained())
    })
    .is_err()
    {
      self.endpoint_fell("endpoint.drained");
    }
    if wall(isolate, || drop(conn)).is_err() {
      fulmar_trace::error!(place = "drop", "QUIC connection panicked while dropping");
      self.stats.panics = self.stats.panics.saturating_add(1);
    }
    self.events.push_back(Event::Closed(id, why));
  }

  fn fell(&mut self, id: ConnId, place: &'static str) {
    fulmar_trace::error!(place, "QUIC connection panicked");
    self.stats.panics = self.stats.panics.saturating_add(1);
    let class = self.retry_class(id);
    self.let_go(id, Error::new(ErrorKind::Internal, class));
  }

  fn endpoint_fell(&mut self, place: &'static str) {
    fulmar_trace::error!(place, "QUIC endpoint panicked");
    self.stats.endpoint_panics = self.stats.endpoint_panics.saturating_add(1);
    if self.stats.endpoint_panics >= 3 {
      self.stopping = true;
    }
  }

  fn shut(&mut self, id: ConnId, why: Error, code: Code) {
    let isolate = self.state.isolate_panics();
    let now = self.now;
    let Some(conn) = conn_mut(&mut self.conns, id) else {
      return;
    };
    if conn.stage == Stage::Closing {
      return;
    }
    if conn.stage == Stage::Handshake {
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    if conn.why.is_none() {
      conn.why = Some(why);
    }
    conn.stage = Stage::Closing;
    conn.next = None;
    let quic_code = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
    let closed = wall(isolate, || {
      conn.quic.close(now, quic_code, QuicBytes::new())
    });
    if closed.is_err() {
      self.fell(id, "close");
      return;
    }
    self.touch(id);
  }

  fn rearm_one(&mut self, id: ConnId) {
    if let Some(conn) = conn_mut(&mut self.conns, id) {
      let next_due = due(conn);
      if let Some(d) = next_due
        && conn.armed.is_none_or(|armed| d < armed)
      {
        conn.armed = Some(d);
        self.timers.push(Reverse((d, id)));
      }
    }
  }

  fn rebuild_timers_if_bloated(&mut self) {
    let limit = self.open.saturating_mul(2).saturating_add(64);
    if self.timers.len() > limit {
      let mut rebuilt = BinaryHeap::with_capacity(self.open);
      for (index, (generation, slot)) in self.conns.iter_mut().enumerate() {
        if let Some(conn) = slot.as_deref_mut() {
          let next_due = due(conn);
          conn.armed = next_due;
          if let Some(at) = next_due {
            rebuilt.push(Reverse((
              at,
              ConnId {
                index,
                generation: *generation,
              },
            )));
          }
        }
      }
      self.timers = rebuilt;
    }
  }

  fn rearm(&mut self, id: ConnId) {
    self.rearm_one(id);
    self.rebuild_timers_if_bloated();
  }

  fn peek_timeout(&mut self, allow_rebuild: bool) -> Option<Instant> {
    while let Some(&Reverse((at, id))) = self.timers.peek() {
      let Some(conn) = conn_mut(&mut self.conns, id) else {
        let _ = self.timers.pop();
        continue;
      };
      if conn.armed != Some(at) {
        let _ = self.timers.pop();
        continue;
      }
      if due(conn) == Some(at) {
        return Some(at);
      }
      let _ = self.timers.pop();
      conn.armed = None;
      self.rearm_one(id);
      if allow_rebuild {
        self.rebuild_timers_if_bloated();
      }
    }
    None
  }
}

fn conn_mut<Ro>(conns: &mut [(u64, Option<Box<Conn<Ro>>>)], id: ConnId) -> Option<&mut Conn<Ro>> {
  conns
    .get_mut(id.index)
    .filter(|(generation, _)| *generation == id.generation)
    .and_then(|(_, slot)| slot.as_deref_mut())
}

fn due<Ro>(conn: &mut Conn<Ro>) -> Option<Instant> {
  match (conn.quic.poll_timeout(), conn.next) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (Some(a), None) | (None, Some(a)) => Some(a),
    (None, None) => None,
  }
}

/// Computes the coalescing slice length for GRO datagrams of `stride` octets: whole datagrams
/// fitting within 16 KiB, unless a single datagram exceeds 16 KiB.
fn part(stride: usize) -> usize {
  let Some(count) = GRO_PART_LIMIT.checked_div(stride) else {
    return 0;
  };
  stride.saturating_mul(count.max(1))
}

/// Splits `data` according to `meta.stride()`, copying into [`QuicBuffer`]s while isolating
/// datagrams shorter than 1,000 octets into individual buffers.
fn split_datagrams(meta: &RecvMeta, data: &[u8], mut on_datagram: impl FnMut(QuicBuffer)) {
  let stride = if meta.stride() != 0 && meta.stride() < data.len() {
    meta.stride()
  } else {
    data.len()
  };

  if stride < SMALL_DATAGRAM {
    for chunk in data.chunks(stride) {
      on_datagram(QuicBuffer::from(chunk));
    }
    return;
  }

  let run_len = part(stride);
  for run in data.chunks(run_len) {
    let rem = run.len().checked_rem(stride).unwrap_or(0);
    let (bulk, small_tail) = if rem > 0 && rem < SMALL_DATAGRAM {
      let cut = run.len().saturating_sub(rem);
      run.split_at_checked(cut).unwrap_or((run, &[]))
    } else {
      (run, &[][..])
    };

    if !bulk.is_empty() {
      let mut buffer = QuicBuffer::from(bulk);
      while !buffer.is_empty() {
        let take = stride.min(buffer.len());
        on_datagram(buffer.split_to(take));
      }
    }
    if !small_tail.is_empty() {
      on_datagram(QuicBuffer::from(small_tail));
    }
  }
}

/// Extracts the unauthenticated destination connection ID from a QUIC packet header
/// (RFC 9000 §17.2, §17.3).
fn destination(datagram: &[u8]) -> Option<&[u8]> {
  let &first = datagram.first()?;
  if first & 0x80 != 0 {
    let len = usize::from(*datagram.get(5)?);
    let end = 6usize.checked_add(len)?;
    datagram.get(6..end)
  } else {
    datagram.get(1..SHORT_HEADER_CID_END)
  }
}

/// Maps a QUIC `ConnectionError` to a `fulmar_proto::Error`.
fn classify_lost(
  reason: ConnectionError,
  was_connected: bool,
  tls_failure: Option<rustls::Error>,
) -> Error {
  let class = if was_connected {
    RetryClass::Unknown
  } else {
    RetryClass::Unprocessed
  };
  let text = reason.to_string();
  let (kind, app_code) = match &reason {
    ConnectionError::TransportError(err) => {
      let code = u64::from(err.code);
      if (0x0100..=0x01ff).contains(&code) {
        (ErrorKind::Tls, None)
      } else if was_connected {
        (ErrorKind::Protocol, None)
      } else {
        (ErrorKind::Connect, None)
      }
    }
    ConnectionError::ConnectionClosed(close) => {
      let code = u64::from(close.error_code);
      if (0x0100..=0x01ff).contains(&code) {
        (ErrorKind::Tls, None)
      } else if code == 0 && was_connected {
        (ErrorKind::Closed, None)
      } else if was_connected {
        (ErrorKind::Protocol, None)
      } else {
        (ErrorKind::Connect, None)
      }
    }
    ConnectionError::ApplicationClosed(close) => {
      let kind = if was_connected {
        ErrorKind::Closed
      } else {
        ErrorKind::Connect
      };
      (kind, Some(close.error_code.into_inner()))
    }
    ConnectionError::Reset => {
      let kind = if was_connected {
        ErrorKind::Closed
      } else {
        ErrorKind::Connect
      };
      (kind, None)
    }
    ConnectionError::TimedOut => {
      let phase = if was_connected {
        Phase::Idle
      } else {
        Phase::Connect
      };
      (ErrorKind::Timeout(phase), None)
    }
    ConnectionError::VersionMismatch => {
      let kind = if was_connected {
        ErrorKind::Protocol
      } else {
        ErrorKind::Connect
      };
      (kind, None)
    }
    ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => (ErrorKind::Internal, None),
  };

  let mut error = Error::new(kind, class);
  if let Some(code) = app_code {
    error = error.with_code(code);
  }
  if kind == ErrorKind::Tls
    && let Some(tls_err) = tls_failure
  {
    error.with_source(tls_err)
  } else {
    error.with_source(QuicReason(text))
  }
}

/// Static error-kind name for tracing an accept-time rustls failure without logging peer text.
fn tls_error_kind(error: &rustls::Error) -> &'static str {
  match error {
    rustls::Error::InappropriateMessage { .. } => "inappropriate_message",
    rustls::Error::InappropriateHandshakeMessage { .. } => "inappropriate_handshake_message",
    rustls::Error::InvalidMessage(_) => "invalid_message",
    rustls::Error::UnsupportedNameType => "unsupported_name_type",
    rustls::Error::DecryptError => "decrypt_error",
    rustls::Error::EncryptError => "encrypt_error",
    rustls::Error::PeerIncompatible(_) => "peer_incompatible",
    rustls::Error::PeerMisbehaved(_) => "peer_misbehaved",
    rustls::Error::AlertReceived(_) => "alert_received",
    rustls::Error::InvalidCertificate(_) => "invalid_certificate",
    rustls::Error::InvalidCertRevocationList(_) => "invalid_crl",
    rustls::Error::NoApplicationProtocol => "no_application_protocol",
    rustls::Error::BadMaxFragmentSize => "bad_max_fragment_size",
    _ => "other",
  }
}

#[cfg(test)]
impl<Ro: Role> Engine<Ro> {
  fn test_handle_stream_event(&mut self, id: ConnId, event: StreamEvent) {
    let Some(conn) = self.get_mut(id) else {
      return;
    };
    match event {
      StreamEvent::Opened { dir: Dir::Bi } => {
        while let Some(stream_id) = conn.quic.streams().accept(Dir::Bi) {
          test_drain_and_echo(conn, stream_id, !Ro::IS_CLIENT);
        }
      }
      StreamEvent::Readable { id: stream_id } => {
        if stream_id.dir() == Dir::Bi {
          test_drain_and_echo(conn, stream_id, !Ro::IS_CLIENT);
        }
      }
      StreamEvent::Writable { id: stream_id } => {
        test_flush_tx(conn, stream_id);
      }
      _ => {}
    }
  }

  pub(crate) fn test_send_bidi(&mut self, id: ConnId, data: &[u8]) -> Option<StreamId> {
    let conn = self.get_mut(id)?;
    let stream_id = conn.quic.streams().open(Dir::Bi)?;
    let entry = conn.echo.tx.entry(stream_id).or_default();
    entry.extend(data);
    conn.echo.fin.insert(stream_id);
    test_flush_tx(conn, stream_id);
    self.touch(id);
    Some(stream_id)
  }

  pub(crate) fn test_take_received(&mut self, id: ConnId) -> Vec<u8> {
    match self.get_mut(id) {
      Some(conn) => mem::take(&mut conn.echo.received),
      None => Vec::new(),
    }
  }

  pub(crate) fn test_arm_panic(&mut self, id: ConnId, at: PanicAt) {
    if let Some(conn) = self.get_mut(id) {
      if at == PanicAt::Drop {
        conn.drop_bomb.0 = true;
      } else {
        conn.panic_at = Some(at);
      }
    }
  }

  pub(crate) fn test_arm_endpoint_panic(&mut self) {
    self.endpoint_panic_next = true;
  }

  pub(crate) fn test_timers_len(&self) -> usize {
    self.timers.len()
  }

  pub(crate) fn test_send_len(&self) -> usize {
    self.send.len()
  }

  pub(crate) fn test_set_next(&mut self, id: ConnId, at: Option<Instant>) {
    if let Some(conn) = self.get_mut(id) {
      conn.next = at;
    }
    self.rearm(id);
  }

  pub(crate) fn test_accepted_0rtt(&self, id: ConnId) -> bool {
    self.get(id).is_some_and(|conn| conn.quic.accepted_0rtt())
  }
}

#[cfg(test)]
fn test_drain_and_echo<Ro>(conn: &mut Conn<Ro>, stream_id: StreamId, echo_back: bool) {
  let mut got = Vec::new();
  let mut finished = false;
  if let Ok(mut chunks) = conn.quic.recv_stream(stream_id).read(true) {
    loop {
      match chunks.next(usize::MAX) {
        Ok(Some(chunk)) => got.extend_from_slice(&chunk.bytes),
        Ok(None) => {
          finished = true;
          break;
        }
        Err(_) => break,
      }
    }
    let _ = chunks.finalize();
  }
  if echo_back {
    if !got.is_empty() {
      conn.echo.tx.entry(stream_id).or_default().extend(got);
    }
    if finished {
      conn.echo.fin.insert(stream_id);
    }
    test_flush_tx(conn, stream_id);
  } else {
    conn.echo.received.extend_from_slice(&got);
  }
}

#[cfg(test)]
fn test_flush_tx<Ro>(conn: &mut Conn<Ro>, stream_id: StreamId) {
  let Some(buf) = conn.echo.tx.get_mut(&stream_id) else {
    if conn.echo.fin.remove(&stream_id) {
      let _ = conn.quic.send_stream(stream_id).finish();
    }
    return;
  };
  let mut stream = conn.quic.send_stream(stream_id);
  while !buf.is_empty() {
    let (front, _) = buf.as_slices();
    match stream.write(front) {
      Ok(0) => break,
      Ok(n) => {
        buf.drain(..n);
      }
      Err(_) => break,
    }
  }
  if buf.is_empty() {
    conn.echo.tx.remove(&stream_id);
    if conn.echo.fin.remove(&stream_id) {
      let _ = stream.finish();
    }
  }
}

#[cfg(test)]
mod tests;
