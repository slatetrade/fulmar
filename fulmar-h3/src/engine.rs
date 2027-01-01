//! Sans-I/O QUIC endpoint engine.
//!
//! [`Engine`] drives one client connection or all connections of one server UDP socket without a
//! socket, clock, lock, or task.

mod class;
mod config;
mod datagrams;
mod facts;
mod h3;
mod headers;
#[cfg(feature = "__interop")]
mod hq;
pub(crate) mod keys;
mod prng;
mod stream;
mod types;

pub use config::{ClientConfig, Entry, Place, ServerConfig};
#[cfg(feature = "net")]
pub(crate) use datagrams::{ENTRY_OVERHEAD, MaySend, is_datagram_protocol};
pub use h3_proto::{Client, Role, Server};
pub use types::{
  BodyRead, BodyRule, Code, ConnId, ConnView, DatagramError, Ecn, Event, InboundRequest,
  InboundResponse, InvalidHead, OpenRefused, RecvMeta, RequestSettings, SendRefused, ShardId,
  Stage, Stats, StreamFailure, StreamKey, Transmit, Unreachable,
};

use crate::{
  Admit, Attempt, Limits,
  engine::{
    config::scratch_bytes,
    facts::End,
    h3::{BodySink, Scratch},
    keys::{CidKey, ResetKey, Secret},
    prng::{Prng, SeededClientCidGen, ServerCidGen, derive_seed},
    stream::{
      Core, CriticalOut, EV_DATAGRAM, EV_HEAD, GoAwayStep, RxState, SchedLists, StreamSlab,
      WaitQueue,
    },
  },
  quic::{
    ConnectError, Connection, ConnectionError, ConnectionHandle, DatagramEvent, Endpoint,
    EndpointConfig, EndpointEvent, Incoming, QuicBuffer, QuicBytes, QuicClientConfig, QuicEvent,
    QuicTransmit, RandomConnectionIdGenerator, StreamId, VarInt,
    tls::{ClientAttempt, ServerAttempt},
  },
};
use core::{cmp::Reverse, fmt, marker::PhantomData, mem, num::NonZeroU64, time::Duration};
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Fields, HeadBuilder, Phase, RequestHead, ResponseHead,
  RetryClass, Timeouts, Version, Wait,
};
use fulmar_tls::rustls;
use h3_proto::StreamRole;
use http_semantics::priority::Priority;
#[cfg(feature = "net")]
use std::collections::BTreeSet;
use std::{
  collections::{BTreeMap, BinaryHeap, VecDeque},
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
pub(crate) struct Fell;

/// Runs `f`, returning `Err(Fell)` if it panicked. Any panic payload is dropped behind its own wall.
pub(crate) fn wall<T>(isolate: bool, f: impl FnOnce() -> T) -> Result<T, Fell> {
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
struct DropBomb(bool);

#[cfg(test)]
impl Drop for DropBomb {
  fn drop(&mut self) {
    if self.0 {
      panic!("injected drop panic");
    }
  }
}

/// What a refused send has left behind on an open client connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Doubt {
  pub(crate) twice: bool,
  pub(crate) empty: bool,
  pub(crate) given: Option<Instant>,
  pub(crate) more: bool,
}

pub(crate) struct Conn<Ro> {
  pub(crate) id: ConnId,
  pub(crate) quic: Connection,
  pub(crate) handle: ConnectionHandle,
  pub(crate) core: Core,
  pub(crate) datagrams: Option<Box<datagrams::ConnDatagrams>>,
  pub(crate) core_started: bool,
  pub(crate) stage: Stage,
  pub(crate) in_handshakes: bool,
  pub(crate) setup: bool,
  pub(crate) was_connected: bool,
  #[cfg(feature = "net")]
  accepted_by_driver: bool,
  #[cfg(feature = "net")]
  refused: bool,
  #[cfg_attr(not(feature = "net"), allow(dead_code))]
  place: Option<Arc<dyn Place>>,
  pub(crate) lost: Option<(Error, End)>,
  pub(crate) ended_local: bool,
  pub(crate) drained_from_quic: bool,
  pub(crate) critical: [CriticalOut; 3],
  pub(crate) critical_open_count: u8,
  pub(crate) streams: StreamSlab,
  pub(crate) sched: SchedLists,
  pub(crate) ids: VecDeque<StreamId>,
  pub(crate) wait_queue: WaitQueue,
  pub(crate) told: VecDeque<u32>,
  pub(crate) to_free: Vec<u32>,
  pub(crate) has_priority_signal: bool,
  pub(crate) peer_settings_received: bool,
  pub(crate) fresh: bool,
  pub(crate) on_told_conn: bool,
  pub(crate) clk_connect: Option<Instant>,
  pub(crate) clk_critical: Option<Instant>,
  pub(crate) critical_progress_bytes: usize,
  pub(crate) clk_drain: Option<Instant>,
  pub(crate) clk_last_call: Option<Instant>,
  pub(crate) goaway_target_sent: Option<u64>,
  pub(crate) clk_keep_alive: Option<Instant>,
  pub(crate) clk_quiet: Option<Instant>,
  pub(crate) peer_idle_timeout: Option<Duration>,
  pub(crate) doubt: Option<Doubt>,
  pub(crate) goaway_step: GoAwayStep,
  pub(crate) local_shutdown: bool,
  pub(crate) peer_goaway_id: Option<u64>,
  pub(crate) closed_end: Option<End>,
  pub(crate) last_heard_sum: u64,
  pub(crate) last_heard_at: Option<Instant>,
  pub(crate) given: u64,
  /// Server: number of held streams whose send half QUIC already received (`given && holds()`).
  pub(crate) kept: u32,
  /// Server: initial `max_request_streams` limit mirrored for `set_max_concurrent_streams`.
  pub(crate) max_request_streams: u32,
  /// Contributions of this connection currently summed into `Engine::live_streams` and `queued_streams`.
  stats_streams: usize,
  stats_queued: usize,
  attempt: TlsAttempt,
  pub(crate) next: Option<Instant>,
  armed: Option<Instant>,
  pub(crate) why: Option<Error>,
  on_work: bool,
  on_send: bool,
  /// The client's address has changed, and nothing has gone out to the new one.
  moved: bool,
  #[cfg(feature = "__interop")]
  forced_key_update: bool,
  role: PhantomData<fn() -> Ro>,
  #[cfg(test)]
  panic_at: Option<PanicAt>,
  #[cfg(test)]
  drop_bomb: DropBomb,
  #[cfg(test)]
  timeout_hits: usize,
  #[cfg(all(test, feature = "tokio"))]
  pub(crate) data_frames_sent: Option<Vec<usize>>,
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
    #[cfg(feature = "net")]
    track_unaccepted: bool,
    #[cfg(feature = "net")]
    unaccepted_closed: BTreeSet<ConnId>,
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

  fn keep_alive(&self) -> Option<Duration> {
    match self {
      Self::Client { config, .. } => config.keep_alive,
      Self::Server { .. } => None,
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

  fn new_core(&self) -> Core {
    let datagrams = self.limits().datagram_buffer() != 0;
    match self {
      Self::Client { config, .. } => {
        #[cfg(feature = "__interop")]
        if config.use_hq {
          return Core::new_hq_client();
        }
        Core::new_client(config.h3_limits(), datagrams)
      }
      Self::Server { config, .. } => {
        #[cfg(feature = "__interop")]
        if config.use_hq {
          return Core::new_hq_server();
        }
        Core::new_server(config.h3_limits(), config.extended_connect, datagrams)
      }
    }
  }
}

/// The QUIC connections of one UDP socket, without I/O.
pub struct Engine<Ro: Role> {
  endpoint: Endpoint,
  conns: Vec<(u64, Option<Box<Conn<Ro>>>)>,
  /// Connections QUIC has drained that still hold unreleased stream keys.
  leaving: BTreeMap<ConnId, Box<Conn<Ro>>>,
  open: usize,
  handshakes: usize,
  live_streams: usize,
  queued_streams: usize,
  work: VecDeque<ConnId>,
  send: VecDeque<ConnId>,
  told_conns: VecDeque<ConnId>,
  timers: BinaryHeap<Reverse<(Instant, ConnId)>>,
  events: VecDeque<Event>,
  answers: VecDeque<(Transmit, Vec<u8>)>,
  answered: bool,
  buf: Vec<u8>,
  head_builder: HeadBuilder,
  scratch: Vec<u8>,
  out_buf: Vec<u8>,
  date: Option<[u8; 29]>,
  stopping: bool,
  now: Instant,
  stats: Stats,
  state: RoleState,
  role: PhantomData<fn() -> Ro>,
  #[cfg(test)]
  endpoint_panic_next: bool,
  #[cfg(test)]
  faults: stream::PlantedMistakes,
  #[cfg(all(test, feature = "tokio"))]
  turned_conns: Vec<ConnId>,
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
    let leaving = mem::take(&mut self.leaving);
    for (_, conn) in leaving {
      if wall(isolate, || drop(conn)).is_err() {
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
      leaving: BTreeMap::new(),
      open: 0,
      handshakes: 0,
      live_streams: 0,
      queued_streams: 0,
      work: VecDeque::new(),
      send: VecDeque::new(),
      told_conns: VecDeque::new(),
      timers: BinaryHeap::new(),
      events: VecDeque::new(),
      answers: VecDeque::new(),
      answered: false,
      buf: Vec::new(),
      head_builder: HeadBuilder::new(Version::H3),
      scratch: Vec::new(),
      out_buf: Vec::new(),
      date: None,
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
      #[cfg(test)]
      faults: stream::PlantedMistakes::default(),
      #[cfg(all(test, feature = "tokio"))]
      turned_conns: Vec::new(),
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
      Ok(Ok((handle, quic))) => Ok(self.insert(handle, quic, TlsAttempt::Client(attempt), None)),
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

  /// Queues a request on `conn`. It opens when the peer allows one more stream.
  ///
  /// `length` supplies the `content-length`; `end` indicates that neither body nor trailers
  /// follow.
  ///
  /// # Errors
  ///
  /// Returns [`OpenRefused`] carrying the unsent [`RequestHead`] if the head is invalid, the
  /// deadline has already passed, the connection is closing/closed, or the queue is full.
  pub fn request(
    &mut self,
    now: Instant,
    conn: ConnId,
    head: RequestHead,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
  ) -> Result<StreamKey, OpenRefused> {
    self.now = now;
    if let Err(reason) = headers::validate_request_head(&head) {
      let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(reason);
      return Err(OpenRefused::new(err, head));
    }
    if let Some(deadline) = settings.deadline()
      && deadline <= now
    {
      let err = Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed);
      return Err(OpenRefused::new(err, head));
    }
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let scratch_len = scratch_bytes(limits);
    let in_conns = conn_mut(&mut self.conns, conn).is_some();
    let Some(c) = (if in_conns {
      conn_mut(&mut self.conns, conn)
    } else {
      self.leaving.get_mut(&conn).map(Box::as_mut)
    }) else {
      return Err(OpenRefused::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        head,
      ));
    };
    let mut sc = Scratch {
      head_builder: &mut self.head_builder,
      scratch: &mut self.scratch,
      scratch_len,
      out_buf: &mut self.out_buf,
      date: self.date,
      limits,
      timeouts,
      keep_alive,
      now: self.now,
      stats: &mut self.stats,
      events: &mut self.events,
      #[cfg(test)]
      faults: self.faults,
    };
    let res = c.request(head, length, end, settings, &mut sc);
    if res.is_ok() {
      self.sync_conn_counts(conn);
      self.touch(conn);
    }
    res
  }

  /// Takes the next decoded inbound response head (interim `1xx` heads first, then final) after
  /// [`Event::Head`].
  pub fn take_response(&mut self, key: StreamKey) -> Option<InboundResponse> {
    let out = {
      let conn = self.conn_any_mut(key.conn)?;
      let s = conn.streams.get_checked_mut(key.index, key.generation)?;
      let resp = s.inbound_resps.pop_front()?;
      let is_interim = resp.is_interim();
      let is_end = !is_interim && s.rx == RxState::End && s.kept.is_empty();
      if is_end {
        s.end_given = true;
      }
      let more_heads = !s.inbound_resps.is_empty();
      if more_heads {
        conn.mark_stream(key.index, EV_HEAD);
        if conn.has_told_events() && !conn.on_told_conn {
          conn.on_told_conn = true;
          self.told_conns.push_back(key.conn);
        }
      }
      InboundResponse::new(resp.into_head(), is_interim, is_end)
    };
    self.retire_leaving_if_done(key.conn);
    Some(out)
  }

  /// Returns `true` while `conn` takes new requests: its stage is [`Stage::Open`] and its path is
  /// not in doubt.
  pub fn is_open(&self, conn: ConnId) -> bool {
    // A connection takes requests while its stage is Open and its path is not in doubt.
    self.get(conn).is_some_and(|c| c.is_open())
  }

  /// Reports that the client UDP socket was read empty (`WouldBlock` / `Poll::Pending`).
  ///
  /// After [`handle_unreachable`](Self::handle_unreachable) is called with [`Unreachable::Local`]
  /// on an open connection, nothing leaves that connection until the caller reports that it has
  /// read its socket empty through this method. Once called, held packets may leave again and
  /// later inbound packets can clear suspicion or doubt.
  pub fn socket_is_empty(&mut self, conn: ConnId) {
    let touched = if let Some(c) = self.get_mut(conn)
      && let Some(d) = c.doubt.as_mut()
      && !d.empty
    {
      d.empty = true;
      true
    } else {
      false
    };
    if touched {
      self.touch(conn);
    }
  }

  /// Sends a QUIC PING on `conn` to elicit a transmit in tests.
  #[cfg(all(test, feature = "tokio"))]
  pub(crate) fn test_ping(&mut self, conn: ConnId) {
    if let Some(c) = self.get_mut(conn) {
      c.quic.ping();
      self.touch(conn);
    }
  }

  /// Initiates at most one QUIC 1-RTT key update on `conn` once the connection is established and
  /// handshake confirmation (`HANDSHAKE_DONE`) has been received (RFC 9001 §4.1.2, §6.1), queuing
  /// a `PING` frame so the new key phase is sent in an ACK-eliciting packet.
  ///
  /// Subsequent calls on the same connection are no-ops because `quinn-proto` does not expose
  /// key-phase or per-phase ACK confirmation state; callers must only invoke this on interop
  /// connections that have not already undergone a key update. For interop testing only.
  #[cfg(feature = "__interop")]
  #[doc(hidden)]
  pub fn force_key_update(&mut self, conn: ConnId) {
    let isolate = self.state.isolate_panics();
    let updated = {
      let Some(c) = self.get_mut(conn) else {
        return;
      };
      wall(isolate, || {
        if !c.forced_key_update
          && !c.quic.is_handshaking()
          && !c.quic.is_closed()
          && c.quic.stats().frame_rx.handshake_done != 0
        {
          c.forced_key_update = true;
          c.quic.force_key_update();
          c.quic.ping();
          true
        } else {
          false
        }
      })
    };
    match updated {
      Ok(true) => self.touch(conn),
      Ok(false) => {}
      Err(Fell) => self.fell(conn, "force_key_update"),
    }
  }

  /// Returns a lower bound on how many requests could open immediately on `conn`.
  pub fn free_streams(&self, conn: ConnId) -> usize {
    let Some(c) = self.get(conn) else {
      return 0;
    };
    if !c.is_open() {
      return 0;
    }
    let queue_room = self
      .state
      .limits()
      .max_queued()
      .saturating_sub(c.wait_queue.len());
    let has_open_ours = c.wait_queue.after_refusal_count() > 0 && c.has_open_client_stream();
    let demand = c
      .wait_queue
      .entries()
      .iter()
      .filter(|entry| {
        if entry.after_refusal && has_open_ours {
          return false;
        }
        if !c.peer_settings_received
          && c
            .streams
            .get(entry.slot)
            .and_then(|s| s.head.as_ref())
            .is_some_and(|h| h.protocol().is_some())
        {
          return false;
        }
        true
      })
      .count();
    c.ids.len().saturating_sub(demand).min(queue_room)
  }

  /// Returns how many requests are currently waiting in `conn`'s queue.
  pub fn queued(&self, conn: ConnId) -> usize {
    self.get(conn).map_or(0, |c| c.wait_queue.len())
  }

  /// Returns the error with which [`request`](Self::request) would refuse a new request on `conn`,
  /// or `None` while `conn` still accepts requests.
  #[cfg(feature = "net")]
  pub(crate) fn refusal(&self, conn: ConnId) -> Option<Error> {
    let Some(c) = self
      .get(conn)
      .or_else(|| self.leaving.get(&conn).map(Box::as_ref))
    else {
      let verdict = class::judge(&facts::Facts {
        end: End::OwnClose(ErrorKind::Closed),
        to_quic: false,
        answered: false,
        was_idle: false,
        heard: false,
      });
      return Some(Error::new(verdict.kind, verdict.class));
    };
    if matches!(c.stage, Stage::Draining | Stage::Closing | Stage::Closed)
      || c.peer_goaway_id.is_some()
      || c.lost.is_some()
      || c.ended_local
    {
      let end = match c.closed_end.unwrap_or(End::OwnClose(ErrorKind::Closed)) {
        End::OwnClose(ErrorKind::Protocol) => End::Transport,
        other => other,
      };
      let verdict = class::judge(&facts::Facts {
        end,
        to_quic: false,
        answered: false,
        was_idle: false,
        heard: false,
      });
      let mut err = Error::new(verdict.kind, verdict.class);
      if let Some(code) = verdict.code {
        err = err.with_code(code);
      }
      if let Some(src) = c.why.clone() {
        err = err.with_source(src);
      }
      Some(err)
    } else {
      None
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
  /// Returns [`ErrorKind::Internal`] ([`RetryClass::Unprocessed`]) if `shard` is at or above
  /// [`ServerConfig::shards`] or if seeding the random generator from the TLS provider fails.
  pub fn new(
    config: Arc<ServerConfig>,
    shard: ShardId,
    may_fragment: bool,
    now: Instant,
  ) -> Result<Self, Error> {
    if usize::from(shard.get()) >= config.shards {
      return Err(Error::new(ErrorKind::Internal, RetryClass::Unprocessed));
    }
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
      leaving: BTreeMap::new(),
      open: 0,
      handshakes: 0,
      live_streams: 0,
      queued_streams: 0,
      work: VecDeque::new(),
      send: VecDeque::new(),
      told_conns: VecDeque::new(),
      timers: BinaryHeap::new(),
      events: VecDeque::new(),
      answers: VecDeque::new(),
      answered: false,
      buf: Vec::new(),
      head_builder: HeadBuilder::new(Version::H3),
      scratch: Vec::new(),
      out_buf: Vec::new(),
      date: None,
      stopping: false,
      now,
      stats: Stats::default(),
      state: RoleState::Server {
        config,
        shard,
        foreign: VecDeque::new(),
        #[cfg(feature = "net")]
        track_unaccepted: false,
        #[cfg(feature = "net")]
        unaccepted_closed: BTreeSet::new(),
      },
      role: PhantomData,
      #[cfg(test)]
      endpoint_panic_next: false,
      #[cfg(test)]
      faults: stream::PlantedMistakes::default(),
      #[cfg(all(test, feature = "tokio"))]
      turned_conns: Vec::new(),
    })
  }

  /// Enables holding `max_connections` slots for ended connections until the driver marks them
  /// accepted or dropped via [`mark_conn_accepted`](Self::mark_conn_accepted).
  #[cfg(feature = "net")]
  pub(crate) fn track_unaccepted_conns(&mut self) {
    if let RoleState::Server {
      track_unaccepted, ..
    } = &mut self.state
    {
      *track_unaccepted = true;
    }
  }

  /// Marks `id` as taken or dropped from the server's accept queue, releasing its slot if the
  /// connection already ended.
  #[cfg(feature = "net")]
  pub(crate) fn mark_conn_accepted(&mut self, id: ConnId) {
    if let Some(conn) = self.conn_any_mut(id) {
      conn.accepted_by_driver = true;
    } else if let RoleState::Server {
      unaccepted_closed, ..
    } = &mut self.state
    {
      unaccepted_closed.remove(&id);
    }
  }

  /// Clones the shared admission place held by `id`, if any.
  #[cfg(feature = "net")]
  pub(crate) fn place(&self, id: ConnId) -> Option<Arc<dyn Place>> {
    self
      .get(id)
      .or_else(|| self.leaving.get(&id).map(Box::as_ref))
      .and_then(|conn| conn.place.clone())
  }

  /// Returns the shared admission place held by `id`, asking the installed gate if `id` began its
  /// handshake before the gate was set.
  ///
  /// Returns `Ok(Some(place))` when `id` holds a place, `Ok(None)` when no gate is installed, or
  /// `Err(())` when the gate or `Place::proven` refused or panicked (after closing `id` with
  /// `H3_EXCESSIVE_LOAD` and marking it accepted).
  #[cfg(feature = "net")]
  pub(crate) fn admit_connected(
    &mut self,
    now: Instant,
    id: ConnId,
  ) -> Result<Option<Arc<dyn Place>>, ()> {
    if let Some(place) = self.place(id) {
      return Ok(Some(place));
    }
    let (gate, isolate) = match &self.state {
      RoleState::Server { config, .. } => (config.gate.get().cloned(), config.isolate_panics),
      RoleState::Client { .. } => return Ok(None),
    };
    let Some(gate) = gate else {
      return Ok(None);
    };
    let Some(remote) = self
      .get(id)
      .filter(|conn| !matches!(conn.stage, Stage::Closing | Stage::Closed))
      .map(|conn| conn.quic.remote_address())
    else {
      self.mark_conn_accepted(id);
      return Err(());
    };
    self.now = now;
    let place = match wall(isolate, || gate(true)) {
      Ok(Entry::Place(place)) => place,
      Ok(Entry::Full | Entry::Prove) => {
        self.reject_unadmitted_connected(id);
        return Err(());
      }
      Err(Fell) => {
        fulmar_trace::error!(place = "admission", "admission gate panicked");
        self.stats.panics = self.stats.panics.saturating_add(1);
        self.reject_unadmitted_connected(id);
        return Err(());
      }
    };
    let allowed = match wall(isolate, || place.proven(remote)) {
      Ok(ok) => ok,
      Err(Fell) => {
        fulmar_trace::error!(place = "admission", "admission place panicked in proven");
        self.stats.panics = self.stats.panics.saturating_add(1);
        false
      }
    };
    if !allowed {
      if wall(isolate, || drop(place)).is_err() {
        fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        self.stats.panics = self.stats.panics.saturating_add(1);
      }
      self.reject_unadmitted_connected(id);
      return Err(());
    }
    if let Some(conn) = self.get_mut(id) {
      conn.place = Some(Arc::clone(&place));
      Ok(Some(place))
    } else {
      if wall(isolate, || drop(place)).is_err() {
        fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        self.stats.panics = self.stats.panics.saturating_add(1);
      }
      self.mark_conn_accepted(id);
      Err(())
    }
  }

  #[cfg(feature = "net")]
  fn reject_unadmitted_connected(&mut self, id: ConnId) {
    if let Some(conn) = self.conn_any_mut(id) {
      conn.refused = true;
    }
    let _ = self.with_conn_wall(id, "admit_connected", true, |conn, sc| {
      let why =
        closed_error(ErrorKind::Closed, conn.was_connected).with_code(Code::EXCESSIVE_LOAD.get());
      conn.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
    });
    self.mark_conn_accepted(id);
  }

  /// Marks `id` as explicitly refused by the admission gate, closes it with `H3_EXCESSIVE_LOAD`,
  /// and marks it accepted so its unaccepted slot is released.
  #[cfg(feature = "net")]
  pub(crate) fn refuse_conn(&mut self, now: Instant, id: ConnId) {
    self.now = now;
    self.reject_unadmitted_connected(id);
  }

  /// Counts live connections currently open in `self.conns` that hold no admission place and were
  /// not explicitly refused by the gate.
  #[cfg(feature = "net")]
  pub(crate) fn unplaced_connections(&self) -> usize {
    self
      .conns
      .iter()
      .filter_map(|(_, slot)| slot.as_deref())
      .filter(|conn| conn.place.is_none() && !conn.refused)
      .count()
  }

  /// Attaches an additional shared admission place to `id` so the engine holds it until `id`
  /// retires, or drops it immediately under the panic wall if `id` is already gone.
  ///
  /// If `id` has already proven its address, `place.proven(remote)` is asked at once and a
  /// refusal closes the connection with `H3_EXCESSIVE_LOAD`.
  #[cfg(feature = "net")]
  pub(crate) fn hold_place(&mut self, now: Instant, id: ConnId, place: Arc<dyn Place>) {
    struct Both(Arc<dyn Place>, Arc<dyn Place>);

    impl Place for Both {
      fn proven(&self, addr: SocketAddr) -> bool {
        self.0.proven(addr) && self.1.proven(addr)
      }
    }

    self.now = now;
    let isolate = self.state.isolate_panics();
    let already_proven = self
      .conn_any_mut(id)
      .filter(|conn| conn.was_connected || conn.setup)
      .map(|conn| conn.quic.remote_address());
    if let Some(conn) = self.conn_any_mut(id) {
      conn.place = match conn.place.take() {
        Some(prev) => Some(Arc::new(Both(prev, Arc::clone(&place)))),
        None => Some(Arc::clone(&place)),
      };
    } else {
      if wall(isolate, || drop(place)).is_err() {
        fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
        self.stats.panics = self.stats.panics.saturating_add(1);
      }
      return;
    }

    if let Some(remote) = already_proven {
      let allowed = match wall(isolate, || place.proven(remote)) {
        Ok(ok) => ok,
        Err(Fell) => {
          fulmar_trace::error!(place = "admission", "admission place panicked in proven");
          self.stats.panics = self.stats.panics.saturating_add(1);
          false
        }
      };
      if !allowed {
        let _ = self.with_conn_wall(id, "hold_place", true, |conn, sc| {
          let why = closed_error(ErrorKind::Closed, conn.was_connected)
            .with_code(Code::EXCESSIVE_LOAD.get());
          conn.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
        });
      }
    }
    if wall(isolate, || drop(place)).is_err() {
      fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
      self.stats.panics = self.stats.panics.saturating_add(1);
    }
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

  /// Counts a foreign datagram dropped by the driver when the target shard's forwarding queue was
  /// full or missing.
  #[cfg(feature = "net")]
  pub(crate) fn foreign_lost(&mut self) {
    self.stats.foreign_dropped = self.stats.foreign_dropped.saturating_add(1);
  }

  /// Stops accepting new incoming connections; subsequent attempts are refused while existing
  /// connections continue normally.
  pub fn stop_accepting(&mut self) {
    self.stopping = true;
  }

  /// Returns whether this server has stopped accepting new connections.
  pub const fn is_stopping(&self) -> bool {
    self.stopping
  }

  /// Stops accepting new connections and begins graceful shutdown on every live connection,
  /// clearing per-connection `drain` clocks so the driver's stop deadline governs them alone.
  pub fn stop(&mut self, now: Instant) {
    self.now = now;
    self.stop_accepting();
    // Complete any pending datagram turns first so a handshake whose final flight has already been
    // delivered enters `Stage::Open` and queues `Event::Connected` before `stop` walks `conns`.
    self.run();
    let ids: Vec<ConnId> = self
      .conns
      .iter()
      .enumerate()
      .filter_map(|(index, (generation, slot))| {
        slot.as_ref().map(|_| ConnId {
          index,
          generation: *generation,
        })
      })
      .collect();
    for id in ids {
      self.shutdown(now, id);
      if let Some(conn) = conn_mut(&mut self.conns, id)
        && conn.clk_drain.take().is_some()
      {
        conn.recompute_next(self.state.timeouts(), self.state.keep_alive());
        self.rearm(id);
      }
    }
  }

  /// Stops accepting new connections and aborts every live connection (including handshakes) with
  /// `code`.
  #[cfg(feature = "net")]
  pub(crate) fn abort_all(&mut self, now: Instant, code: Code) {
    self.now = now;
    self.stop_accepting();
    let ids: Vec<ConnId> = self
      .conns
      .iter()
      .enumerate()
      .filter_map(|(index, (generation, slot))| {
        slot.as_ref().map(|_| ConnId {
          index,
          generation: *generation,
        })
      })
      .collect();
    for id in ids {
      self.abort(now, id, code);
    }
  }

  /// Takes the decoded inbound request head after [`Event::Head`].
  ///
  /// Ask [`read_body`](Self::read_body) once afterwards (even with `room == 0`) to observe any
  /// body octets or FIN that arrived in the same batch as the head.
  pub fn take_request(&mut self, key: StreamKey) -> Option<InboundRequest> {
    let now = self.now;
    let timeouts = self.state.timeouts();
    let conn = self.conn_any_mut(key.conn)?;
    let (head, expects_continue, is_end, has_datagrams) = {
      let s = conn.streams.get_checked_mut(key.index, key.generation)?;
      let req = s.inbound_req.take()?;
      s.handed = true;
      let expects_continue = req.expects_continue();
      let is_end = s.rx == RxState::End && s.kept.is_empty();
      let has_datagrams = s.datagrams.as_deref().is_some_and(|d| !d.in_q.is_empty());
      (req.into_head(), expects_continue, is_end, has_datagrams)
    };
    let mut push_told = false;
    if has_datagrams {
      conn.mark_stream(key.index, EV_DATAGRAM);
      if conn.has_told_events() && !conn.on_told_conn {
        conn.on_told_conn = true;
        push_told = true;
      }
    }
    conn.look(key.index, now, timeouts);
    if push_told {
      self.told_conns.push_back(key.conn);
    }
    self.rearm(key.conn);
    Some(InboundRequest::new(head, expects_continue, is_end))
  }

  /// Sends a `1xx` interim response head on `key` (at most `max_interim` times).
  ///
  /// # Errors
  ///
  /// Returns [`SendRefused`] if the stream is gone, already has a final head, or the interim head
  /// is invalid.
  pub fn inform(
    &mut self,
    now: Instant,
    key: StreamKey,
    head: &ResponseHead,
  ) -> Result<(), SendRefused> {
    self.now = now;
    self
      .with_conn_wall(key.conn, "inform", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(SendRefused::Gone);
        }
        conn.inform(key.index, head, sc)
      })
      .unwrap_or(Err(SendRefused::Gone))
  }

  /// Sends the final response head on `key`.
  ///
  /// # Errors
  ///
  /// Returns [`SendRefused`] if the stream is gone, already has a final head, or the head/length
  /// combination is invalid.
  pub fn respond(
    &mut self,
    now: Instant,
    key: StreamKey,
    head: &ResponseHead,
    length: BodyLength,
    end: bool,
  ) -> Result<BodyRule, SendRefused> {
    self.now = now;
    self
      .with_conn_wall(key.conn, "respond", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(SendRefused::Gone);
        }
        conn.respond(key.index, head, length, end, sc)
      })
      .unwrap_or(Err(SendRefused::Gone))
  }

  /// Sets the HTTP `date` header value inserted into responses that omit one.
  pub fn set_date(&mut self, date: [u8; 29]) {
    self.date = Some(date);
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
  /// [`ErrorKind::Connect`]. On an open client connection, [`Unreachable::Local`] feeds path doubt
  /// tracking and holds back all further transmits on that connection until the caller reports
  /// that it has read its socket empty via [`Engine::socket_is_empty`], while
  /// [`Unreachable::Icmp`] changes nothing. Servers only count the signal.
  pub fn handle_unreachable(&mut self, now: Instant, remote: SocketAddr, who: Unreachable) {
    self.now = now;
    self.stats.unreachable = self.stats.unreachable.saturating_add(1);
    if !Ro::IS_CLIENT {
      return;
    }
    self.run();
    let mut matching = Vec::new();
    let mut open_matching = Vec::new();
    for (index, (generation, slot)) in self.conns.iter().enumerate() {
      if let Some(conn) = slot.as_ref()
        && conn.quic.remote_address() == remote
      {
        let id = ConnId {
          index,
          generation: *generation,
        };
        if conn.stage == Stage::Handshake {
          matching.push(id);
        } else if conn.stage == Stage::Open && who == Unreachable::Local {
          open_matching.push(id);
        }
      }
    }
    for id in matching {
      let why = closed_error(ErrorKind::Connect, false);
      let isolate = self.state.isolate_panics();
      let limits = self.state.limits();
      let timeouts = self.state.timeouts();
      let keep_alive = self.state.keep_alive();
      let scratch_len = scratch_bytes(limits);
      let Some(conn) = conn_mut(&mut self.conns, id) else {
        continue;
      };
      if conn.why.is_none() {
        conn.why = Some(why.clone());
      }
      conn.stage = Stage::Closing;
      conn.clear_clocks();
      let handle = conn.handle;
      let mut sc = Scratch {
        head_builder: &mut self.head_builder,
        scratch: &mut self.scratch,
        scratch_len,
        out_buf: &mut self.out_buf,
        date: self.date,
        limits,
        timeouts,
        keep_alive,
        now,
        stats: &mut self.stats,
        events: &mut self.events,
        #[cfg(test)]
        faults: self.faults,
      };
      conn.fail_all_with_end(why, End::Attempt(ErrorKind::Connect), &mut sc);
      conn.drained_from_quic = true;
      if wall(isolate, || {
        self.endpoint.handle_event(handle, EndpointEvent::drained())
      })
      .is_err()
      {
        self.endpoint_fell("endpoint.drained");
      }
      self.gone(id);
    }
    for id in open_matching {
      self.refused(id, now);
    }
  }

  /// Records a locally refused send on an open client connection.
  fn refused(&mut self, id: ConnId, now: Instant) {
    // One send that the system refuses is a suspicion, and a second one is a doubt.
    let isolate = self.state.isolate_panics();
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let scratch_len = scratch_bytes(limits);

    let res = {
      let Some(conn) = conn_mut(&mut self.conns, id) else {
        return;
      };
      if conn.stage != Stage::Open
        || conn.lost.is_some()
        || conn.ended_local
        || conn.drained_from_quic
      {
        return;
      }
      let mut sc = Scratch {
        head_builder: &mut self.head_builder,
        scratch: &mut self.scratch,
        scratch_len,
        out_buf: &mut self.out_buf,
        date: self.date,
        limits,
        timeouts,
        keep_alive,
        now,
        stats: &mut self.stats,
        events: &mut self.events,
        #[cfg(test)]
        faults: self.faults,
      };
      wall(isolate, || {
        let was_twice = conn.doubt.is_some_and(|d| d.twice);
        if !was_twice {
          conn.quic.ping();
        }
        match conn.doubt {
          None => {
            conn.doubt = Some(Doubt {
              twice: false,
              empty: false,
              given: None,
              more: false,
            });
          }
          Some(d)
            if !d.twice
              && d.more
              && d
                .given
                .and_then(|at| at.checked_add(conn.quic.stats().path.min_rtt))
                .is_some_and(|until| now < until) => {}
          _ => {
            if !was_twice {
              let waiting = conn.wait_queue.drain_all();
              for slot in waiting {
                conn.fail_waiting_end(slot, End::Transport, None, &mut sc);
              }
              conn.reclaim_freed(sc.stats);
            }
            conn.doubt = Some(Doubt {
              twice: true,
              empty: false,
              given: None,
              more: false,
            });
          }
        }
      })
    };

    if res.is_err() {
      self.fell(id, "refused");
      return;
    }
    if let Some(conn) = conn_mut(&mut self.conns, id)
      && conn.has_told_events()
      && !conn.on_told_conn
    {
      conn.on_told_conn = true;
      self.told_conns.push_back(id);
    }
    self.sync_conn_counts(id);
    self.touch(id);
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
      if self
        .get(id)
        .is_some_and(|c| c.stage == Stage::Open && c.doubt.is_some_and(|d| !d.empty))
      {
        if let Some(conn) = self.get_mut(id) {
          conn.on_send = false;
        }
        continue;
      }
      out.clear();
      let polled = {
        let Some(conn) = self.get_mut(id) else {
          continue;
        };
        wall(isolate, || {
          let before = conn.ask_streams();
          #[cfg(test)]
          conn.maybe_panic(PanicAt::PollTransmit);
          let most = conn.batch_limit(max_segments);
          let qt = conn.quic.poll_transmit(now, most, out);
          (before, qt)
        })
      };
      match polled {
        Ok((before, Some(qt))) => {
          let (datagrams, last) = match qt.segment_size.and_then(|s| NonZeroU64::new(s as u64)) {
            Some(seg) => {
              let n = (qt.size as u64).div_ceil(seg.get());
              let seg_usize = qt.segment_size.unwrap_or(qt.size);
              let last = qt.size.saturating_sub(
                usize::try_from(n.saturating_sub(1))
                  .unwrap_or(0)
                  .saturating_mul(seg_usize),
              );
              (n, last)
            }
            None => (1, qt.size),
          };
          let mut need_touch = false;
          if let Some(conn) = conn_mut(&mut self.conns, id) {
            if qt.destination == conn.quic.remote_address() {
              conn.moved = false;
            }
            if let Some(d) = conn.doubt.as_mut() {
              if d.given.is_none() {
                d.given = Some(now);
              } else {
                d.more = true;
              }
            }
            need_touch = conn.after_sending(before, datagrams, last, &mut self.stats);
          }
          if need_touch {
            self.touch(id);
          }
          self.send.push_back(id);
          self.rearm(id);
          self.answered = false;
          self.stats.datagrams_out = self.stats.datagrams_out.saturating_add(datagrams);
          self.stats.bytes_out = self.stats.bytes_out.saturating_add(qt.size as u64);
          return Some(Transmit::from_quic(qt));
        }
        Ok((_, None)) => {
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
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let scratch_len = scratch_bytes(limits);
    for id in list {
      let clocks_due = self
        .get(id)
        .is_some_and(|conn| conn.next.is_some_and(|at| at <= now));
      if clocks_due {
        let handshakes = &mut self.handshakes;
        let walked = {
          let Some(conn) = conn_mut(&mut self.conns, id) else {
            continue;
          };
          let mut sc = Scratch {
            head_builder: &mut self.head_builder,
            scratch: &mut self.scratch,
            scratch_len,
            out_buf: &mut self.out_buf,
            date: self.date,
            limits,
            timeouts,
            keep_alive,
            now,
            stats: &mut self.stats,
            events: &mut self.events,
            #[cfg(test)]
            faults: self.faults,
          };
          wall(isolate, || {
            conn.walk_clocks(handshakes, &mut sc);
          })
        };
        if walked.is_err() {
          self.fell(id, "handle_timeout");
          continue;
        }
        if let Some(conn) = conn_mut(&mut self.conns, id)
          && (Ro::IS_CLIENT || conn.stage != Stage::Handshake)
          && conn.has_told_events()
          && !conn.on_told_conn
        {
          conn.on_told_conn = true;
          self.told_conns.push_back(id);
        }
      }
      let handled = {
        let Some(conn) = self.get_mut(id) else {
          continue;
        };
        #[cfg(test)]
        {
          conn.timeout_hits = conn.timeout_hits.saturating_add(1);
        }
        #[cfg(test)]
        let injected = wall(isolate, || conn.maybe_panic(PanicAt::HandleTimeout));
        #[cfg(not(test))]
        let injected: Result<(), Fell> = Ok(());
        injected.and_then(|()| {
          let handled = wall(isolate || conn.moved, || conn.quic.handle_timeout(now));
          // When a client moves, quinn-proto 0.11.19 lets the probe clock of the old path run on,
          // and a debug assertion ends on it while nothing is out on the new one. It has stopped
          // that clock by then, so the second call does the rest. This goes when `migrate` sets
          // the clock again.
          if handled.is_err() && mem::take(&mut conn.moved) {
            wall(isolate, || conn.quic.handle_timeout(now))
          } else {
            handled
          }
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

    // Release the client's shared QPACK decode scratch buffer once idle with no live streams.
    if Ro::IS_CLIENT
      && self.leaving.is_empty()
      && self
        .conns
        .iter()
        .filter_map(|(_, slot)| slot.as_deref())
        .all(|c| c.streams.is_empty())
    {
      self.scratch.clear();
      self.scratch.shrink_to(0);
    }
  }

  /// Returns the next lifecycle or stream [`Event`], if any.
  pub fn poll_event(&mut self) -> Option<Event> {
    self.run();
    if let Some(ev) = self.events.pop_front() {
      return Some(ev);
    }
    while let Some(&conn_id) = self.told_conns.front() {
      let popped = if let Some(conn) = self.conn_any_mut(conn_id) {
        let ev = conn.pop_stream_event();
        if !conn.has_told_events() {
          conn.on_told_conn = false;
          let _ = self.told_conns.pop_front();
        }
        ev
      } else {
        let _ = self.told_conns.pop_front();
        None
      };
      if popped.is_some() {
        if Ro::IS_CLIENT {
          self.retire_leaving_if_done(conn_id);
        }
        return popped;
      }
    }
    None
  }

  /// Moves octets of the body out of QUIC: at most `room`, and in front of them what came with the
  /// head, up to 16 KiB more. Each chunk has at most 16 KiB.
  ///
  /// # Errors
  ///
  /// Returns the stream's read error (or [`ErrorKind::Closed`] if `key` names nothing).
  pub fn read_body(
    &mut self,
    now: Instant,
    key: StreamKey,
    room: usize,
    out: &mut VecDeque<Bytes>,
  ) -> Result<BodyRead, Error> {
    self.now = now;
    let mut sink = BodySink::Chunks {
      out,
      pending: Vec::new(),
      pending_bytes: 0,
    };
    let result = self
      .with_conn_wall(key.conn, "read_body", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        }
        conn.read_body(key.index, room, &mut sink, sc)
      })
      .unwrap_or_else(|| Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)));
    sink.flush_pending();
    result
  }

  /// Moves body octets directly behind what already lies in `out`.
  ///
  /// # Errors
  ///
  /// Returns the stream's read error (or [`ErrorKind::Closed`] if `key` names nothing).
  pub fn read_body_into(
    &mut self,
    now: Instant,
    key: StreamKey,
    room: usize,
    out: &mut Vec<u8>,
  ) -> Result<BodyRead, Error> {
    self.now = now;
    let mut sink = BodySink::Buffer { out };
    self
      .with_conn_wall(key.conn, "read_body_into", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        }
        conn.read_body(key.index, room, &mut sink, sc)
      })
      .unwrap_or_else(|| Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)))
  }

  /// Takes decoded trailers after [`BodyRead::End`].
  pub fn take_trailers(&mut self, key: StreamKey) -> Option<Fields> {
    let trailers = {
      let conn = self.conn_any_mut(key.conn)?;
      let s = conn.streams.get_checked_mut(key.index, key.generation)?;
      s.trailers.take()?
    };
    if Ro::IS_CLIENT {
      self.retire_leaving_if_done(key.conn);
    }
    Some(trailers)
  }

  /// Stops reading the remainder of this stream's inbound body while leaving our sending half open.
  pub fn stop_reading(&mut self, now: Instant, key: StreamKey) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "stop_reading", true, |conn, sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.stop_reading(key.index, sc);
      }
    });
  }

  /// Enqueues an outbound body `chunk`.
  ///
  /// Returns `Ok(true)` while fewer than 32 KiB wait for this stream; `Ok(false)` means
  /// [`Event::Writable`] will follow once queued bytes drop below 32 KiB.
  ///
  /// # Errors
  ///
  /// Returns [`SendRefused`] if the stream is gone or not open for body data.
  pub fn send(&mut self, now: Instant, key: StreamKey, chunk: Bytes) -> Result<bool, SendRefused> {
    self.now = now;
    self
      .with_conn_wall(key.conn, "send", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(SendRefused::Gone);
        }
        conn.send(key.index, chunk, sc)
      })
      .unwrap_or(Err(SendRefused::Gone))
  }

  /// Enqueues an outbound HTTP datagram payload on `key` without ever waiting.
  ///
  /// `Ok(())` means the datagram will go out or give way to a newer one if the per-stream queue
  /// fills. A payload counts with its length, and a slice keeps its whole buffer until it is sent.
  ///
  /// # Errors
  ///
  /// Returns [`DatagramError::Unsupported`] if datagrams are disabled locally, not supported by
  /// the peer, or not allowed on this stream; [`DatagramError::Closed`] if the connection or send
  /// half has ended (or a server has not sent its final head yet); or [`DatagramError::TooLarge`]
  /// if `payload` exceeds [`max_datagram`](Self::max_datagram).
  pub fn send_datagram(
    &mut self,
    now: Instant,
    key: StreamKey,
    payload: Bytes,
  ) -> Result<(), DatagramError> {
    self.now = now;
    self
      .with_conn_wall(key.conn, "send_datagram", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(DatagramError::Closed);
        }
        conn.send_datagram(key.index, payload, sc)
      })
      .unwrap_or(Err(DatagramError::Closed))
  }

  /// Takes the next inbound HTTP datagram queued on `key`. May be called at any time, including
  /// without waiting for [`Event::Datagram`].
  pub fn take_datagram(&mut self, key: StreamKey) -> Option<Bytes> {
    let out = {
      let conn = self.conn_any_mut(key.conn)?;
      conn.streams.get_checked(key.index, key.generation)?;
      conn.take_datagram(key.index)
    };
    if out.is_some() {
      self.retire_leaving_if_done(key.conn);
    }
    out
  }

  /// Returns how long an outbound HTTP datagram payload may be right now on `key`, or `None` if
  /// this stream does not support datagrams, is closed, or negotiation is not yet complete.
  pub fn max_datagram(&self, key: StreamKey) -> Option<usize> {
    match self.may_send_inner(key) {
      datagrams::MaySend::Max(n) => Some(n),
      datagrams::MaySend::NotYet | datagrams::MaySend::Never | datagrams::MaySend::Closed => None,
    }
  }

  fn may_send_inner(&self, key: StreamKey) -> datagrams::MaySend {
    let Some(conn) = self.get(key.conn) else {
      return datagrams::MaySend::Closed;
    };
    if conn
      .streams
      .get_checked(key.index, key.generation)
      .is_none()
    {
      return datagrams::MaySend::Closed;
    }
    conn.may_send_datagram(key.index)
  }

  #[cfg(feature = "net")]
  pub(crate) fn may_send(&self, key: StreamKey) -> MaySend {
    self.may_send_inner(key)
  }

  /// Returns whether `key`'s connection has ended, its receiving half has ended (`End` or `Over`),
  /// or the stream is gone.
  #[cfg(feature = "net")]
  pub(crate) fn datagrams_over(&self, key: StreamKey) -> bool {
    let Some(conn) = self
      .get(key.conn)
      .or_else(|| self.leaving.get(&key.conn).map(Box::as_ref))
    else {
      return true;
    };
    if conn.has_ended() {
      return true;
    }
    let Some(s) = conn.streams.get_checked(key.index, key.generation) else {
      return true;
    };
    matches!(s.rx, RxState::End | RxState::Over)
  }

  #[cfg(feature = "net")]
  pub(crate) fn note_datagrams_dropped_in(&mut self, count: u64) {
    self.stats.http_datagrams_dropped_in =
      self.stats.http_datagrams_dropped_in.saturating_add(count);
  }

  #[cfg(feature = "net")]
  pub(crate) fn note_datagrams_dropped_out(&mut self, count: u64) {
    self.stats.http_datagrams_dropped_out =
      self.stats.http_datagrams_dropped_out.saturating_add(count);
  }

  /// Ends our outbound half of `key`, optionally sending trailing fields first.
  ///
  /// # Errors
  ///
  /// Returns [`SendRefused`] if the stream is gone, not ready for finish, or trailers fail
  /// validation.
  pub fn finish(
    &mut self,
    now: Instant,
    key: StreamKey,
    trailers: Option<Fields>,
  ) -> Result<(), SendRefused> {
    self.now = now;
    self
      .with_conn_wall(key.conn, "finish", true, |conn, sc| {
        if conn
          .streams
          .get_checked(key.index, key.generation)
          .is_none()
        {
          return Err(SendRefused::Gone);
        }
        conn.finish(key.index, trailers, sc)
      })
      .unwrap_or(Err(SendRefused::Gone))
  }

  /// Ends both halves of `key` with HTTP/3 error `code`.
  ///
  /// On a server the peer receives `RESET_STREAM` at once while the request's body is still coming,
  /// and otherwise only behind [`release`](Self::release).
  pub fn reset(&mut self, now: Instant, key: StreamKey, code: Code) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "reset", true, |conn, sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.reset(key.index, code, sc);
      }
    });
  }

  /// Releases application ownership of `key`. Every key must be released, including after
  /// [`Event::Failed`].
  ///
  /// A tunnel whose sending half was already finished ends cleanly behind this call; one that was
  /// not finished is reset.
  pub fn release(&mut self, now: Instant, key: StreamKey) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "release", true, |conn, sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.release(key.index, sc);
      }
    });
  }

  /// Updates the RFC 9218 [`Priority`] of `key`.
  pub fn set_priority(&mut self, now: Instant, key: StreamKey, priority: Priority) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "set_priority", true, |conn, sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.set_priority(key.index, priority, sc);
      }
    });
  }

  /// The answer to [`Event::BodyLate`] when the application has not waited that long. `from`:
  /// when it began to wait, or now.
  pub fn wait_longer(&mut self, key: StreamKey, from: Instant) {
    let _ = self.with_conn_wall(key.conn, "wait_longer", false, |conn, _sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.wait_longer(key.index, from);
      }
    });
    self.rearm(key.conn);
  }

  /// For this exchange only. A clock that runs keeps its start. `None`: no limit.
  pub fn set_limit_for(
    &mut self,
    now: Instant,
    key: StreamKey,
    wait: Wait,
    limit: Option<Duration>,
  ) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "set_limit_for", false, |conn, _sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.set_limit_for(key.index, wait, limit);
      }
    });
    self.rearm(key.conn);
  }

  /// For this exchange only. What has come already counts.
  pub fn set_max_body(&mut self, now: Instant, key: StreamKey, bytes: Option<u64>) {
    self.now = now;
    let _ = self.with_conn_wall(key.conn, "set_max_body", true, |conn, sc| {
      if conn
        .streams
        .get_checked(key.index, key.generation)
        .is_some()
      {
        conn.set_max_body(key.index, bytes, sc);
      }
    });
    self.rearm(key.conn);
  }

  /// No new request. What is open goes on, for `drain` at most. Then the connection closes.
  pub fn shutdown(&mut self, now: Instant, conn: ConnId) {
    self.now = now;
    match self.stage(conn) {
      Stage::Handshake => {
        self.shut_with_end(
          conn,
          closed_error(ErrorKind::ShutDown, false),
          End::Attempt(ErrorKind::ShutDown),
          Code::NO_ERROR,
        );
      }
      Stage::Open | Stage::Draining => {
        let _ = self.with_conn_wall(conn, "shutdown", true, |c, sc| {
          c.shutdown(sc);
        });
        self.rearm(conn);
      }
      Stage::Closing | Stage::Closed => {}
    }
  }

  /// Takes the [`StreamFailure`] recorded for `key` after [`Event::Failed`].
  pub fn failure(&mut self, key: StreamKey) -> Option<StreamFailure> {
    let out = {
      let conn = self.conn_any_mut(key.conn)?;
      let s = conn.streams.get_checked_mut(key.index, key.generation)?;
      let error = s.failure.take().or_else(|| s.rx_error.clone())?;
      let head = s.head.take();
      let facts = s.facts.take();
      StreamFailure::new(error, head, facts)
    };
    if Ro::IS_CLIENT {
      self.retire_leaving_if_done(key.conn);
    }
    Some(out)
  }

  /// Immediately closes `conn` with application error `code`.
  pub fn abort(&mut self, now: Instant, conn: ConnId, code: Code) {
    self.now = now;
    let was_connected = self.get(conn).is_some_and(|c| c.was_connected);
    let end = if was_connected {
      End::OwnClose(ErrorKind::Closed)
    } else {
      End::Attempt(ErrorKind::Closed)
    };
    self.shut_with_end(
      conn,
      closed_error(ErrorKind::Closed, was_connected).with_code(code.get()),
      end,
      code,
    );
  }

  /// Returns the lifecycle [`Stage`] of `conn`, or [`Stage::Closed`] if `conn` names nothing.
  pub fn stage(&self, conn: ConnId) -> Stage {
    self.get(conn).map_or(Stage::Closed, |c| c.stage)
  }

  /// Returns the error recorded when `conn` entered [`Stage::Closing`], matching the error
  /// [`Event::Closed`] carries once draining finishes.
  #[cfg(feature = "net")]
  pub(crate) fn closing_error(&self, conn: ConnId) -> Option<&Error> {
    self.get(conn).and_then(|c| {
      if c.stage == Stage::Closing {
        c.why.as_ref()
      } else {
        None
      }
    })
  }

  /// Returns whether `conn` still holds unread octets, events, or unfinished streams that keep it
  /// alive after QUIC drains.
  #[cfg(feature = "net")]
  pub(crate) fn has_leaving_work(&self, conn: ConnId) -> bool {
    self
      .get(conn)
      .or_else(|| self.leaving.get(&conn).map(Box::as_ref))
      .is_some_and(Conn::keeps_leaving)
  }

  /// Returns a read-only [`ConnView`] of `conn`, or `None` if `conn` names nothing.
  pub fn info(&self, conn: ConnId) -> Option<ConnView<'_>> {
    self.get(conn).map(|c| ConnView {
      quic: &c.quic,
      stage: c.stage,
      was_connected: c.was_connected,
    })
  }

  /// Returns a snapshot of this engine's counters in O(1) without walking connections.
  pub fn stats(&self) -> Stats {
    let mut stats = self.stats;
    stats.connections = self.open as u64;
    stats.streams = self.live_streams as u64;
    stats.queued = self.queued_streams as u64;
    stats
  }

  fn sync_conn_counts_ref(
    live_streams: &mut usize,
    queued_streams: &mut usize,
    conn: &mut Conn<Ro>,
  ) {
    let cur_streams = conn.streams.live();
    let cur_queued = conn.wait_queue.len();
    *live_streams = live_streams
      .saturating_sub(conn.stats_streams)
      .saturating_add(cur_streams);
    *queued_streams = queued_streams
      .saturating_sub(conn.stats_queued)
      .saturating_add(cur_queued);
    conn.stats_streams = cur_streams;
    conn.stats_queued = cur_queued;
  }

  fn sync_conn_counts(&mut self, id: ConnId) {
    if let Some(conn) = conn_mut(&mut self.conns, id) {
      Self::sync_conn_counts_ref(&mut self.live_streams, &mut self.queued_streams, conn);
    } else if let Some(conn) = self.leaving.get_mut(&id).map(Box::as_mut) {
      Self::sync_conn_counts_ref(&mut self.live_streams, &mut self.queued_streams, conn);
    }
  }

  fn subtract_conn_counts(&mut self, conn: &mut Conn<Ro>) {
    self.live_streams = self.live_streams.saturating_sub(conn.stats_streams);
    self.queued_streams = self.queued_streams.saturating_sub(conn.stats_queued);
    conn.stats_streams = 0;
    conn.stats_queued = 0;
  }

  /// Returns `true` when there are no live connections, no queued events, and nothing waiting to
  /// be sent. Foreign datagrams belong to another shard and do not hold back shutdown.
  pub fn is_empty(&self) -> bool {
    self.open == 0
      && self.leaving.is_empty()
      && self.events.is_empty()
      && self.told_conns.is_empty()
      && self.answers.is_empty()
  }

  fn unaccepted_closed_count(&self) -> usize {
    #[cfg(feature = "net")]
    {
      match &self.state {
        RoleState::Server {
          unaccepted_closed, ..
        } => unaccepted_closed.len(),
        RoleState::Client { .. } => 0,
      }
    }
    #[cfg(not(feature = "net"))]
    {
      0
    }
  }

  fn retire_unaccepted(&mut self, id: ConnId, conn: &Conn<Ro>) {
    #[cfg(feature = "net")]
    if conn.was_connected
      && !conn.accepted_by_driver
      && let RoleState::Server {
        track_unaccepted: true,
        unaccepted_closed,
        ..
      } = &mut self.state
    {
      unaccepted_closed.insert(id);
    }
    #[cfg(not(feature = "net"))]
    let _ = (id, conn);
  }

  fn retire_leaving_if_done(&mut self, id: ConnId) {
    if !self.leaving.get(&id).is_some_and(|c| !c.keeps_leaving()) {
      return;
    }
    if let Some(mut conn) = self.leaving.remove(&id) {
      self.subtract_conn_counts(&mut conn);
      self.open = self.open.saturating_sub(1);
      self.retire_unaccepted(id, &conn);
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
  }

  fn conn_any_mut(&mut self, id: ConnId) -> Option<&mut Conn<Ro>> {
    if let Some(conn) = conn_mut(&mut self.conns, id) {
      return Some(conn);
    }
    self.leaving.get_mut(&id).map(Box::as_mut)
  }

  /// Runs `f` on `id` (whether active or in `leaving`) behind the panic wall, cleaning up the
  /// connection on panic and reclaiming a drained connection whose last stream was released.
  fn with_conn_wall<T>(
    &mut self,
    id: ConnId,
    place: &'static str,
    touch_active: bool,
    f: impl FnOnce(&mut Conn<Ro>, &mut Scratch<'_>) -> T,
  ) -> Option<T> {
    let isolate = self.state.isolate_panics();
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let scratch_len = scratch_bytes(limits);
    let in_leaving = conn_mut(&mut self.conns, id).is_none();
    if in_leaving && !self.leaving.contains_key(&id) {
      return None;
    }

    let result = {
      let conn = if in_leaving {
        self.leaving.get_mut(&id).map(Box::as_mut)?
      } else {
        conn_mut(&mut self.conns, id)?
      };
      let mut sc = Scratch {
        head_builder: &mut self.head_builder,
        scratch: &mut self.scratch,
        scratch_len,
        out_buf: &mut self.out_buf,
        date: self.date,
        limits,
        timeouts,
        keep_alive,
        now: self.now,
        stats: &mut self.stats,
        events: &mut self.events,
        #[cfg(test)]
        faults: self.faults,
      };
      wall(isolate, || f(conn, &mut sc))
    };

    match result {
      Ok(val) => {
        if in_leaving {
          self.sync_conn_counts(id);
          self.retire_leaving_if_done(id);
          if let Some(conn) = self.leaving.get_mut(&id)
            && conn.has_told_events()
            && !conn.on_told_conn
          {
            conn.on_told_conn = true;
            self.told_conns.push_back(id);
          }
        } else {
          self.sync_conn_counts(id);
          if let Some(conn) = conn_mut(&mut self.conns, id)
            && (Ro::IS_CLIENT || conn.stage != Stage::Handshake)
            && conn.has_told_events()
            && !conn.on_told_conn
          {
            conn.on_told_conn = true;
            self.told_conns.push_back(id);
          }
          if touch_active {
            self.touch(id);
          }
        }
        Some(val)
      }
      Err(Fell) => {
        if in_leaving {
          fulmar_trace::error!(place, "QUIC connection panicked");
          self.stats.panics = self.stats.panics.saturating_add(1);
          if let Some(mut conn) = self.leaving.remove(&id) {
            self.subtract_conn_counts(&mut conn);
            self.open = self.open.saturating_sub(1);
            self.retire_unaccepted(id, &conn);
            if wall(isolate, || drop(conn)).is_err() {
              fulmar_trace::error!(place = "drop", "QUIC connection panicked while dropping");
              self.stats.panics = self.stats.panics.saturating_add(1);
            }
            self.events.push_back(Event::Closed(
              id,
              Error::new(ErrorKind::Internal, RetryClass::Unknown),
            ));
          }
        } else {
          self.fell(id, place);
        }
        None
      }
    }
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

  fn one(&mut self, meta: RecvMeta, datagram: QuicBuffer) {
    self.stats.datagrams_in = self.stats.datagrams_in.saturating_add(1);
    self.stats.bytes_in = self.stats.bytes_in.saturating_add(datagram.len() as u64);

    if let RoleState::Server {
      config,
      shard,
      foreign,
      ..
    } = &mut self.state
      && !meta.is_forwarded()
      && let Some(cid) = destination(&datagram)
      && let Some(target) = config.cid_key.shard(cid)
      && usize::from(target) < config.shards
      && target != shard.get()
    {
      let max_udp =
        usize::try_from(self.endpoint.config().get_max_udp_payload_size()).unwrap_or(usize::MAX);
      if datagram.len() <= max_udp && foreign.len() < MAX_FOREIGN {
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
          let before = conn.quic.remote_address();
          let fed = wall(isolate, || {
            #[cfg(test)]
            conn.maybe_panic(PanicAt::HandleEvent);
            // Flush a due QUIC clock before a server peer migration: `quinn-proto 0.11.19`'s
            // `Connection::migrate` leaves `Timer::LossDetection` armed with zero in-flight
            // ack-eliciting packets; remove this once `migrate` resets the clock.
            if !Ro::IS_CLIENT
              && meta.remote() != conn.quic.remote_address()
              && conn.quic.poll_timeout().is_some_and(|at| at <= now)
            {
              conn.quic.handle_timeout(now);
            }
            conn.quic.handle_event(event);
          });
          if !Ro::IS_CLIENT && conn.quic.remote_address() != before {
            conn.moved = true;
          }
          fed
        };
        if fed.is_err() {
          self.fell(id, "handle_event");
          return;
        }
        if Ro::IS_CLIENT
          && let Some(conn) = self.get_mut(id)
        {
          conn.note_heard(now);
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

    let taken = self.open.saturating_add(self.unaccepted_closed_count());
    let decision = if self.stopping || taken >= limits.max_connections() {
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
          let attempt = Attempt::new(&incoming, self.handshakes, taken);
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
      Admit::Refuse => self.refuse_incoming(incoming, isolate),
      Admit::Ignore => match wall(isolate, || self.endpoint.ignore(incoming)) {
        Ok(()) => {
          self.stats.ignored = self.stats.ignored.saturating_add(1);
        }
        Err(Fell) => self.endpoint_fell("endpoint.ignore"),
      },
      Admit::Retry => self.retry(incoming, isolate),
      Admit::Accept => self.accept(incoming),
    }
  }

  fn retry(&mut self, incoming: Incoming, isolate: bool) {
    self.buf.clear();
    match wall(isolate, || self.endpoint.retry(incoming, &mut self.buf)) {
      Ok(Ok(t)) => {
        self.answer(t);
        self.stats.retried = self.stats.retried.saturating_add(1);
      }
      Ok(Err(retry_err)) => {
        self.buf.clear();
        self.accept(retry_err.into_incoming());
      }
      Err(Fell) => self.endpoint_fell("endpoint.retry"),
    }
  }

  fn refuse_incoming(&mut self, incoming: Incoming, isolate: bool) {
    self.buf.clear();
    match wall(isolate, || self.endpoint.refuse(incoming, &mut self.buf)) {
      Ok(t) => {
        self.answer(t);
        self.stats.refused = self.stats.refused.saturating_add(1);
      }
      Err(Fell) => self.endpoint_fell("endpoint.refuse"),
    }
  }

  fn accept(&mut self, incoming: Incoming) {
    let (gate, isolate) = match &self.state {
      RoleState::Server { config, .. } => (config.gate.get().cloned(), config.isolate_panics),
      RoleState::Client { .. } => {
        let _ = wall(self.state.isolate_panics(), || {
          self.endpoint.ignore(incoming)
        });
        return;
      }
    };

    let place = if let Some(gate) = gate {
      let validated = incoming.remote_address_validated();
      match wall(isolate, || gate(validated)) {
        Ok(Entry::Place(place)) => {
          if validated {
            let remote = incoming.remote_address();
            let allowed = match wall(isolate, || place.proven(remote)) {
              Ok(ok) => ok,
              Err(Fell) => {
                fulmar_trace::error!(place = "admission", "admission place panicked in proven");
                self.stats.panics = self.stats.panics.saturating_add(1);
                false
              }
            };
            if !allowed {
              if wall(isolate, || drop(place)).is_err() {
                fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
                self.stats.panics = self.stats.panics.saturating_add(1);
              }
              self.refuse_incoming(incoming, isolate);
              return;
            }
          }
          Some(place)
        }
        Ok(Entry::Prove) if !validated => {
          self.retry(incoming, isolate);
          return;
        }
        Ok(Entry::Prove | Entry::Full) => {
          self.refuse_incoming(incoming, isolate);
          return;
        }
        Err(Fell) => {
          fulmar_trace::error!(place = "admission", "admission gate panicked");
          self.stats.panics = self.stats.panics.saturating_add(1);
          self.refuse_incoming(incoming, isolate);
          return;
        }
      }
    } else {
      None
    };

    let (attempt, server_cfg) = match &self.state {
      RoleState::Server { config, .. } => {
        let attempt = config.tls.attempt();
        let mut quic = config.quic.clone();
        quic.crypto = attempt.clone();
        (attempt, Arc::new(quic))
      }
      RoleState::Client { .. } => return,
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
        let _ = self.insert(handle, quic, TlsAttempt::Server(attempt), place);
        self.stats.accepted = self.stats.accepted.saturating_add(1);
      }
      Ok(Err(response)) => {
        if wall(isolate, || drop(place)).is_err() {
          fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
          self.stats.panics = self.stats.panics.saturating_add(1);
        }
        self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
        if let Some(t) = response {
          self.answer(t);
        }
        if let Some(tls_err) = attempt.take_failure() {
          fulmar_trace::debug!(kind = tls_error_kind(&tls_err), "accept TLS failure");
        }
      }
      Err(Fell) => {
        if wall(isolate, || drop(place)).is_err() {
          fulmar_trace::error!(place = "drop", "admission place panicked while dropping");
          self.stats.panics = self.stats.panics.saturating_add(1);
        }
        self.endpoint_fell("endpoint.accept");
      }
    }
  }

  fn insert(
    &mut self,
    handle: ConnectionHandle,
    mut quic: Connection,
    attempt: TlsAttempt,
    place: Option<Arc<dyn Place>>,
  ) -> ConnId {
    let idx = handle.0;
    if idx >= self.conns.len() {
      let new_len = idx.saturating_add(1);
      self.conns.resize_with(new_len, || (0, None));
    }

    let generation = self.conns.get(idx).map_or(0, |(gen_num, _)| *gen_num);
    let id = ConnId {
      index: idx,
      generation,
    };

    let next = self
      .state
      .timeouts()
      .connect()
      .and_then(|d| self.now.checked_add(d));
    let core = self.state.new_core();
    let datagrams = (self.state.limits().datagram_buffer() != 0).then(|| {
      let empty_send_space = quic.datagrams().send_buffer_space();
      Box::new(datagrams::ConnDatagrams::new(empty_send_space))
    });
    let conn = Box::new(Conn {
      id,
      quic,
      handle,
      core,
      datagrams,
      core_started: false,
      stage: Stage::Handshake,
      in_handshakes: true,
      setup: false,
      was_connected: false,
      #[cfg(feature = "net")]
      accepted_by_driver: false,
      #[cfg(feature = "net")]
      refused: false,
      place,
      lost: None,
      ended_local: false,
      drained_from_quic: false,
      critical: [
        CriticalOut::new(StreamRole::ControlOut),
        CriticalOut::new(StreamRole::QpackEncOut),
        CriticalOut::new(StreamRole::QpackDecOut),
      ],
      critical_open_count: 0,
      streams: StreamSlab::new(),
      sched: SchedLists::new(),
      ids: VecDeque::new(),
      wait_queue: WaitQueue::new(),
      told: VecDeque::new(),
      to_free: Vec::new(),
      has_priority_signal: false,
      peer_settings_received: false,
      fresh: false,
      on_told_conn: false,
      clk_connect: next,
      clk_critical: None,
      critical_progress_bytes: 0,
      clk_drain: None,
      clk_last_call: None,
      goaway_target_sent: None,
      clk_keep_alive: None,
      clk_quiet: None,
      peer_idle_timeout: None,
      doubt: None,
      goaway_step: GoAwayStep::None,
      local_shutdown: false,
      peer_goaway_id: None,
      closed_end: None,
      last_heard_sum: 0,
      last_heard_at: None,
      given: 0,
      kept: 0,
      max_request_streams: self.state.limits().max_request_streams(),
      stats_streams: 0,
      stats_queued: 0,
      attempt,
      next,
      armed: None,
      why: None,
      on_work: false,
      on_send: false,
      moved: false,
      #[cfg(feature = "__interop")]
      forced_key_update: false,
      role: PhantomData,
      #[cfg(test)]
      panic_at: None,
      #[cfg(test)]
      drop_bomb: DropBomb(false),
      #[cfg(test)]
      timeout_hits: 0,
      #[cfg(all(test, feature = "tokio"))]
      data_frames_sent: None,
    });

    if let Some((_, slot)) = self.conns.get_mut(idx) {
      if slot.is_none() {
        self.open = self.open.saturating_add(1);
      }
      *slot = Some(conn);
    }
    self.handshakes = self.handshakes.saturating_add(1);

    // K0: a server starts its HTTP/3 core immediately so SETTINGS leave with its first flight.
    if !Ro::IS_CLIENT {
      let _ = self.with_conn_wall(id, "start", false, |conn, sc| {
        conn.start_core(sc);
      });
    }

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
    let isolate = self.state.isolate_panics();
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let now = self.now;
    let scratch_len = scratch_bytes(limits);
    let mut drained = false;
    let mut more = false;

    let Some(conn) = conn_mut(&mut self.conns, id) else {
      return;
    };
    conn.on_work = false;
    #[cfg(all(test, feature = "tokio"))]
    self.turned_conns.push(id);

    // Step 0 (client): check whether any QUIC frame other than CONNECTION_CLOSE arrived since
    // the previous turn, BEFORE polling QUIC events.
    if Ro::IS_CLIENT {
      conn.note_heard(now);
    }

    for _ in 0..8 {
      let mut moved = false;

      // 1. Poll connection events before endpoint events so `ConnectionLost` records the reason
      // before `Drained` removes the connection.
      let step1 = {
        let gate = match &self.state {
          RoleState::Server { config, .. } => config.gate.get(),
          RoleState::Client { .. } => None,
        };
        let Some(conn) = conn_mut(&mut self.conns, id) else {
          return;
        };
        let mut sc = Scratch {
          head_builder: &mut self.head_builder,
          scratch: &mut self.scratch,
          scratch_len,
          out_buf: &mut self.out_buf,
          date: self.date,
          limits,
          timeouts,
          keep_alive,
          now: self.now,
          stats: &mut self.stats,
          events: &mut self.events,
          #[cfg(test)]
          faults: self.faults,
        };
        let handshakes = &mut self.handshakes;
        wall(isolate, || {
          let mut did = false;
          loop {
            #[cfg(test)]
            conn.maybe_panic(PanicAt::Poll);
            let Some(event) = conn.quic.poll() else {
              break;
            };
            did = true;
            on_event_inner(conn, event, handshakes, gate, &mut sc);
          }
          did
        })
      };
      match step1 {
        Ok(did) => moved |= did,
        Err(Fell) => {
          self.fell(id, "poll");
          return;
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
                  let was_connected = self.get(id).is_some_and(|c| c.was_connected);
                  if let Some(conn) = self.get_mut(id) {
                    conn.why = Some(closed_error(ErrorKind::Internal, was_connected));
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
              let was_connected = self.get(id).is_some_and(|c| c.was_connected);
              if let Some(conn) = self.get_mut(id) {
                conn.why = Some(closed_error(ErrorKind::Internal, was_connected));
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
        let final_poll = {
          let gate = match &self.state {
            RoleState::Server { config, .. } => config.gate.get(),
            RoleState::Client { .. } => None,
          };
          let Some(conn) = conn_mut(&mut self.conns, id) else {
            return;
          };
          let mut sc = Scratch {
            head_builder: &mut self.head_builder,
            scratch: &mut self.scratch,
            scratch_len,
            out_buf: &mut self.out_buf,
            date: self.date,
            limits,
            timeouts,
            keep_alive,
            now: self.now,
            stats: &mut self.stats,
            events: &mut self.events,
            #[cfg(test)]
            faults: self.faults,
          };
          let handshakes = &mut self.handshakes;
          wall(isolate, || {
            loop {
              #[cfg(test)]
              conn.maybe_panic(PanicAt::Poll);
              let Some(event) = conn.quic.poll() else {
                break;
              };
              on_event_inner(conn, event, handshakes, gate, &mut sc);
            }
          })
        };
        if final_poll.is_err() {
          if let Some(conn) = self.get_mut(id) {
            conn.drained_from_quic = true;
          }
          self.fell(id, "poll");
          return;
        }
        self.gone(id);
        return;
      }

      // 3-6. Core events, closing guard, critical/queued opens, and serve.
      let steps_3_to_6 = {
        let Some(conn) = conn_mut(&mut self.conns, id) else {
          return;
        };
        let mut sc = Scratch {
          head_builder: &mut self.head_builder,
          scratch: &mut self.scratch,
          scratch_len,
          out_buf: &mut self.out_buf,
          date: self.date,
          limits,
          timeouts,
          keep_alive,
          now: self.now,
          stats: &mut self.stats,
          events: &mut self.events,
          #[cfg(test)]
          faults: self.faults,
        };
        wall(isolate, || {
          let mut did = moved;
          // 3. Drain core events.
          did |= conn.core_events(&mut sc);
          // 3.5. Synchronize datagram size/negotiation/counters, then read inbound datagrams.
          // Datagrams are read behind the streams of the same turn.
          conn.sync_datagrams(&mut sc);
          did |= conn.read_datagrams(&mut sc);
          // 4. Closing ends writes for this round.
          if conn.stage != Stage::Closing {
            // 5. Critical streams, pre-opened IDs, queued client requests.
            did |= conn.open_critical(&mut sc);
            did |= conn.refill_ids();
            did |= conn.open_queued(&mut sc);
            // 6. Serve only if steps 1..5 did something or new bytes were queued.
            if did || conn.fresh {
              conn.fresh = false;
              did |= conn.serve_datagrams(&mut sc);
              did |= conn.serve(&mut sc);
            }
          }
          conn.reclaim_freed(sc.stats);
          did
        })
      };

      match steps_3_to_6 {
        Ok(did) => {
          more = did;
          if !did {
            break;
          }
        }
        Err(Fell) => {
          self.fell(id, "turn");
          return;
        }
      }
    }

    // End of turn: keep-alive synchronization and graceful-close check (`end_if_done`).
    let turn_end = {
      let Some(conn) = conn_mut(&mut self.conns, id) else {
        return;
      };
      let mut sc = Scratch {
        head_builder: &mut self.head_builder,
        scratch: &mut self.scratch,
        scratch_len,
        out_buf: &mut self.out_buf,
        date: self.date,
        limits,
        timeouts,
        keep_alive,
        now: self.now,
        stats: &mut self.stats,
        events: &mut self.events,
        #[cfg(test)]
        faults: self.faults,
      };
      wall(isolate, || {
        conn.sync_keep_alive(sc.now, sc.timeouts, sc.keep_alive);
        conn.end_if_done(&mut sc);
      })
    };
    if turn_end.is_err() {
      self.fell(id, "turn");
      return;
    }

    if let Some(conn) = conn_mut(&mut self.conns, id) {
      if conn.stage == Stage::Closing && conn.in_handshakes {
        conn.in_handshakes = false;
        self.handshakes = self.handshakes.saturating_sub(1);
        self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
      }
      if (Ro::IS_CLIENT || conn.stage != Stage::Handshake)
        && conn.has_told_events()
        && !conn.on_told_conn
      {
        conn.on_told_conn = true;
        self.told_conns.push_back(id);
      }
    }

    self.sync_conn_counts(id);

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
    conn.count_gone(true, &mut self.stats);
    if conn.in_handshakes {
      conn.in_handshakes = false;
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    conn.reclaim_freed(&mut self.stats);

    #[cfg(test)]
    let drop_streams = self.faults.gone_drop_streams;
    #[cfg(not(test))]
    let drop_streams = false;

    if conn.keeps_leaving() && !drop_streams {
      Self::sync_conn_counts_ref(&mut self.live_streams, &mut self.queued_streams, &mut conn);
      // Keep counting against `max_connections` while application keys remain unreleased.
      self.open = self.open.saturating_add(1);
      conn.drained_from_quic = true;
      conn.stage = Stage::Closed;
      conn.clear_clocks();
      conn.armed = None;
      if conn.has_told_events() && !conn.on_told_conn {
        conn.on_told_conn = true;
        self.told_conns.push_back(id);
      }
      self.leaving.insert(id, conn);
      return;
    }

    self.subtract_conn_counts(&mut conn);
    self.retire_unaccepted(id, &conn);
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
    let mut conn = if let Some(conn) = self.take_conn(id) {
      conn
    } else if let Some(conn) = self.leaving.remove(&id) {
      self.open = self.open.saturating_sub(1);
      conn
    } else {
      return;
    };
    conn.count_gone(true, &mut self.stats);
    self.subtract_conn_counts(&mut conn);
    self.retire_unaccepted(id, &conn);
    if conn.in_handshakes {
      conn.in_handshakes = false;
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    let isolate = self.state.isolate_panics();
    if !conn.drained_from_quic {
      let handle = conn.handle;
      if wall(isolate, || {
        self.endpoint.handle_event(handle, EndpointEvent::drained())
      })
      .is_err()
      {
        self.endpoint_fell("endpoint.drained");
      }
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
    let was_connected = self.get(id).is_some_and(|c| c.was_connected);
    self.let_go(id, closed_error(ErrorKind::Internal, was_connected));
  }

  fn endpoint_fell(&mut self, place: &'static str) {
    fulmar_trace::error!(place, "QUIC endpoint panicked");
    self.stats.endpoint_panics = self.stats.endpoint_panics.saturating_add(1);
    if self.stats.endpoint_panics >= 3 {
      self.stopping = true;
    }
  }

  fn shut_with_end(&mut self, id: ConnId, why: Error, end: End, code: Code) {
    let isolate = self.state.isolate_panics();
    let limits = self.state.limits();
    let timeouts = self.state.timeouts();
    let keep_alive = self.state.keep_alive();
    let scratch_len = scratch_bytes(limits);
    let now = self.now;
    let Some(conn) = conn_mut(&mut self.conns, id) else {
      return;
    };
    if conn.stage == Stage::Closing {
      return;
    }
    if conn.in_handshakes {
      conn.in_handshakes = false;
      self.handshakes = self.handshakes.saturating_sub(1);
      self.stats.handshakes_failed = self.stats.handshakes_failed.saturating_add(1);
    }
    if conn.why.is_none() {
      conn.why = Some(why.clone());
    }
    conn.stage = Stage::Closing;
    conn.clear_clocks();
    let quic_code = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
    let mut sc = Scratch {
      head_builder: &mut self.head_builder,
      scratch: &mut self.scratch,
      scratch_len,
      out_buf: &mut self.out_buf,
      date: self.date,
      limits,
      timeouts,
      keep_alive,
      now,
      stats: &mut self.stats,
      events: &mut self.events,
      #[cfg(test)]
      faults: self.faults,
    };
    let closed = wall(isolate, || {
      conn.quic.close(now, quic_code, QuicBytes::new());
      conn.fail_all_with_end(why, end, &mut sc);
    });
    if closed.is_err() {
      self.fell(id, "close");
      return;
    }
    if conn.has_told_events() && !conn.on_told_conn {
      conn.on_told_conn = true;
      self.told_conns.push_back(id);
    }
    self.sync_conn_counts(id);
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

fn on_event_inner<Ro: Role>(
  conn: &mut Conn<Ro>,
  event: QuicEvent,
  handshakes: &mut usize,
  gate: Option<&config::Gate>,
  sc: &mut Scratch<'_>,
) {
  match event {
    QuicEvent::Connected => {
      if conn.stage != Stage::Handshake {
        return;
      }
      if conn.in_handshakes {
        conn.in_handshakes = false;
        *handshakes = handshakes.saturating_sub(1);
      }
      if !Ro::IS_CLIENT {
        if conn.place.is_none()
          && let Some(gate) = gate
        {
          match gate(true) {
            Entry::Place(place) => {
              conn.place = Some(place);
            }
            Entry::Full | Entry::Prove => {
              sc.stats.handshakes_failed = sc.stats.handshakes_failed.saturating_add(1);
              let why = closed_error(ErrorKind::Closed, conn.was_connected)
                .with_code(Code::EXCESSIVE_LOAD.get());
              conn.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
              return;
            }
          }
        }
        if let Some(place) = &conn.place
          && !place.proven(conn.quic.remote_address())
        {
          sc.stats.handshakes_failed = sc.stats.handshakes_failed.saturating_add(1);
          let why = closed_error(ErrorKind::Closed, conn.was_connected)
            .with_code(Code::EXCESSIVE_LOAD.get());
          conn.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
          return;
        }
      }
      conn.setup = true;
      if Ro::IS_CLIENT {
        conn.peer_idle_timeout = conn
          .quic
          .crypto_session()
          .handshake_data()
          .and_then(|d| d.downcast::<crate::quic::tls::HandshakeData>().ok())
          .and_then(|d| d.idle_timeout());
        if conn.last_heard_at.is_none() {
          conn.last_heard_at = Some(sc.now);
        }
        conn.start_core(sc);
      } else {
        conn.open_critical(sc);
      }
    }
    QuicEvent::ConnectionLost { reason } => {
      if conn.in_handshakes {
        conn.in_handshakes = false;
        *handshakes = handshakes.saturating_sub(1);
        sc.stats.handshakes_failed = sc.stats.handshakes_failed.saturating_add(1);
      }
      let tls_failure = conn.attempt.take_failure();
      let classified = classify_lost(reason.clone(), conn.was_connected, tls_failure);
      if conn.why.is_none() {
        conn.why = Some(classified.clone());
      }
      let why = conn.why.clone().unwrap_or(classified);
      let end = if conn.ended_local {
        conn
          .closed_end
          .unwrap_or_else(|| classify_lost_end(&reason, conn.was_connected, why.kind()))
      } else {
        classify_lost_end(&reason, conn.was_connected, why.kind())
      };
      conn.lost(why, end, sc);
    }
    QuicEvent::Stream(stream_event) => {
      conn.handle_stream_event(stream_event, sc);
    }
    QuicEvent::DatagramReceived => {
      if let Some(cdg) = conn.datagrams.as_deref_mut() {
        cdg.arrived = true;
      }
    }
    QuicEvent::DatagramsUnblocked => {
      if let Some(cdg) = conn.datagrams.as_deref_mut() {
        cdg.blocked = false;
      }
      conn.fresh = true;
    }
    _ => {}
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

/// Maps a QUIC `ConnectionError` to a failure [`End`].
fn classify_lost_end(reason: &ConnectionError, was_connected: bool, kind: ErrorKind) -> End {
  if !was_connected {
    return End::Attempt(kind);
  }
  match reason {
    ConnectionError::ApplicationClosed(close) => End::PeerClosed(close.error_code.into_inner()),
    ConnectionError::TimedOut => End::IdleTimeout,
    ConnectionError::Reset => End::StatelessReset,
    _ => End::Transport,
  }
}

/// Builds the connection-level [`Error`] delivered with [`Event::Closed`].
pub(crate) fn closed_error(kind: ErrorKind, was_connected: bool) -> Error {
  let class = if was_connected {
    RetryClass::Unknown
  } else {
    RetryClass::Unprocessed
  };
  Error::new(kind, class)
}

/// Maps a QUIC `ConnectionError` to a `fulmar_proto::Error`.
fn classify_lost(
  reason: ConnectionError,
  was_connected: bool,
  tls_failure: Option<rustls::Error>,
) -> Error {
  let text = reason.to_string();
  let (kind, app_code) = match &reason {
    ConnectionError::TransportError(err) => {
      let code = u64::from(err.code);
      if code == 0x0178 && !was_connected {
        (ErrorKind::OtherVersion, None)
      } else if (0x0100..=0x01ff).contains(&code) {
        (ErrorKind::Tls, None)
      } else if was_connected {
        (ErrorKind::Protocol, None)
      } else {
        (ErrorKind::Connect, None)
      }
    }
    ConnectionError::ConnectionClosed(close) => {
      let code = u64::from(close.error_code);
      if code == 0x0178 && !was_connected {
        (ErrorKind::OtherVersion, None)
      } else if (0x0100..=0x01ff).contains(&code) {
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

  let mut error = closed_error(kind, was_connected);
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
  pub(crate) fn test_arm_panic(&mut self, id: ConnId, at: PanicAt) {
    if let Some(conn) = self.get_mut(id) {
      if at == PanicAt::Drop {
        conn.drop_bomb.0 = true;
      } else {
        conn.panic_at = Some(at);
      }
    }
  }

  pub(crate) fn test_arm_stream_panic(&mut self, key: StreamKey, in_give: bool) {
    if let Some(conn) = self.conn_any_mut(key.conn)
      && let Some(s) = conn.streams.get_checked_mut(key.index, key.generation)
    {
      if in_give {
        s.panic_at_give = true;
      } else {
        s.panic_at_serve = true;
      }
    }
  }

  pub(crate) fn test_set_faults(&mut self, faults: stream::PlantedMistakes) {
    self.faults = faults;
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
      if conn.stage == Stage::Handshake {
        conn.clk_connect = at;
      }
    }
    self.rearm(id);
  }

  pub(crate) fn test_accepted_0rtt(&self, id: ConnId) -> bool {
    self.get(id).is_some_and(|conn| conn.quic.accepted_0rtt())
  }

  pub(crate) fn test_quic_open_streams(&mut self, id: ConnId) -> Option<(u64, usize)> {
    let conn = self.get_mut(id)?;
    let remote_bi = conn
      .quic
      .streams()
      .remote_open_streams(crate::quic::Dir::Bi);
    let send = conn.quic.streams().send_streams();
    Some((remote_bi, send))
  }

  #[cfg(feature = "tokio")]
  pub(crate) fn test_take_turned_conns(&mut self) -> Vec<ConnId> {
    mem::take(&mut self.turned_conns)
  }

  #[cfg(feature = "tokio")]
  pub(crate) fn test_record_data_frames(&mut self, id: ConnId) {
    if let Some(conn) = self.get_mut(id) {
      conn.data_frames_sent = Some(Vec::new());
    }
  }

  #[cfg(feature = "tokio")]
  pub(crate) fn test_take_data_frames(&mut self, id: ConnId) -> Vec<usize> {
    self
      .get_mut(id)
      .and_then(|conn| conn.data_frames_sent.as_mut())
      .map(mem::take)
      .unwrap_or_default()
  }
}

#[cfg(test)]
pub(crate) mod tests;
