//! Role-agnostic HTTP/3 socket owner loop, atomic stats publishing, and shared hub.

#[cfg(fulmar_loom)]
use crate::driver::body::{LoomFault, loom_fault};
use crate::{
  driver::{
    body::{
      BodyReader, Collect, HowRead, Received, SMALL_BODY_LIMIT, make_pull_waker,
      parse_content_length, yield_now,
    },
    datagrams::{
      TunnelDatagrams, drain_engine_datagrams, end_engine_datagrams, flush_outbound_datagrams,
    },
    ports::{
      ClientPort, FillOutcome, Open, OpenBody, OwnerAnswer, Port, PortBody, PortRoleFill, Ports,
      ServerPort, carry_collect, cut_port, fill_port, finish_ports_with, settle_port,
    },
    served::{
      self, Conn, EngineServerOps, InformCmd, Next, RespondCmd, ServerHubExtra, ServerState,
      SetLimitCmd, SetMaxBodyCmd, StopCmd, UpgradeCmd,
    },
    server::ServerConn,
    socket::{
      CLIENT_RECV_BATCH, IoScratch, MAX_RECV_BATCH, RECV_BUF_LEN, SERVER_RECV_BATCH, ScratchLease,
    },
    tunnel::{OutboundCell, TunnelInner},
    udp::sealed::{Udp, UdpIo},
  },
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, ConnView, Ecn, Engine, Event, MaySend, Place,
    RecvMeta, RequestSettings, Role, SendRefused, Server, Stage, Stats, StreamKey, Transmit,
    Unreachable,
  },
};
use core::{
  fmt,
  sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering},
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::{Change, LazyTimer};
use fulmar_proto::{
  BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Fields, Phase, RequestHead, RetryClass,
  SendError, Version, Wait, date,
  mux::{Flag, InboundCell, Inbox, Lock, PushError, Reply, Sharing},
};
use std::{
  collections::VecDeque,
  io::{self, IoSliceMut},
  net::SocketAddr,
  sync::Arc,
  time::Instant,
};

/// Maximum inner rounds executed in one owner poll before yielding to other tasks.
const MAX_ROUNDS: usize = 4;

/// Maximum inbox commands processed in a single round.
const MAX_COMMANDS_PER_ROUND: usize = 256;

/// Maximum packets transmitted in a single round.
const MAX_PACKETS_PER_ROUND: usize = 64;

/// Maximum consecutive receive errors before aborting the connection with `ErrorKind::Io`.
const MAX_CONSECUTIVE_RECV_ERRORS: u8 = 16;

/// Maximum consecutive send refusals with nothing transmitted before engaging write backoff.
const MAX_CONSECUTIVE_SEND_REFUSALS: u8 = 8;

/// Maximum `CONNECTION_CLOSE` packets attempted synchronously when an owner is dropped early.
const MAX_DROP_CLOSE_PACKETS: usize = 2;

/// Retained command-queue capacity floor when shrinking after bursts.
const MIN_TABLE_SHRINK: usize = 8;

/// Fixed retry delay when `poll_writable` reported ready yet `try_send` immediately blocked
/// without transmitting anything, or after eight consecutive send refusals without progress.
const WRITE_RETRY_DELAY: Duration = Duration::from_millis(1);

#[cfg(test)]
pub(crate) type EngineHook<Ro> = Box<dyn FnOnce(&mut Engine<Ro>, ConnId, Instant) + Send + 'static>;

#[cfg(test)]
pub(crate) type EventObserver<Ro> =
  Box<dyn FnMut(&mut Engine<Ro>, &Event, Instant) + Send + 'static>;

/// Duration for which a server pauses UDP receives after 16 consecutive non-ICMP receive errors.
const SERVER_DEAF_DURATION: Duration = Duration::from_secs(1);

/// Maximum number of forwarded foreign-shard datagrams buffered per target shard.
const FOREIGN_INBOX_CAP: usize = 1_024;

/// Commands delivered from connection handles and body readers to the owner through [`Hub::inbox`].
pub(crate) enum Command<Ro: Role, S: Sharing> {
  /// Open a client request on the connection.
  Open(Box<Open<S>>),
  /// Cancel a waiting `send_request` future that was dropped before receiving an answer.
  Cancel(S::Ref<Reply<OwnerAnswer<S>, S>>),
  /// Reader drained a previously full [`InboundCell`]; resume filling it from QUIC.
  Room(StreamKey),
  /// Reader asked the owner to collect the rest of a body into one vector.
  Collect(Box<Collect<S>>),
  /// Body reader finished (`Whole`) or abandoned/dropped (`Cut`), or tunnel closed cleanly (`Closed`).
  Released(StreamKey, HowRead),
  /// Tunnel writer buffered bytes, flushed, or closed its outbound half.
  Wrote(StreamKey),
  /// Tunnel queued one or more outbound HTTP datagrams.
  Datagrams(StreamKey),
  /// Graceful connection shutdown requested by a client handle.
  Shutdown,
  /// Interop-only request to initiate a QUIC 1-RTT key update on the client connection.
  #[cfg(feature = "__interop")]
  ForceKeyUpdate,
  /// The last client handle dropped; initiate graceful shutdown once no exchange remains open.
  HandlesGone,
  /// Send a server response head and body or streaming channel receiver.
  Respond(Box<RespondCmd>),
  /// Accept a server `CONNECT` stream as a tunnel with a `2xx` response head and outbound cell.
  Upgrade(Box<UpgradeCmd<S>>),
  /// A server `BodyWriter` or `BodySource` pump finished or dropped.
  WriterReleased(StreamKey),
  /// A seen `Responder` dropped without answering, or a 2xx answer was attempted for `CONNECT`.
  Unanswered(StreamKey),
  /// Reset a stream with `Code` (tunnel `reset`/drop, server explicit `reset`, or dropped unseen `Responder`).
  Reset(StreamKey, Code),
  /// Send a `1xx` interim response head on a server stream.
  Inform(Box<InformCmd>),
  /// First read of a server request body; judge `max_body` and emit `100 Continue` if expected.
  Begin(StreamKey),
  /// Override one per-wait timeout on a server exchange.
  SetLimit(Box<SetLimitCmd>),
  /// Override the maximum request body size on a server exchange.
  SetMaxBody(Box<SetMaxBodyCmd>),
  /// Register a watcher for `Responder::peer_closed` or `BodyWriter::closed`.
  Watch(StreamKey, S::Ref<Reply<(), S>>),
  /// Graceful shutdown of one accepted server connection.
  ShutdownConn(ConnId),
  /// Refuse one pre-queued server connection that exceeded the admission gate.
  RefuseConn(ConnId),
  /// Attach a shared admission place to a live connection so the engine holds it until retirement.
  HoldPlace(ConnId, Arc<dyn Place>),
  /// A server connection was taken from `accept` or dropped before acceptance.
  ConnAccepted(ConnId),
  /// Stop the server endpoint, tightening `until` and answering `reply` on finish.
  Stop(Box<StopCmd<S>>),
  /// Test-only escape hatch to inspect or drive the engine directly.
  #[cfg(test)]
  With(EngineHook<Ro>),
  /// Test-only observer invoked on every engine event.
  #[cfg(test)]
  SetObserver(EventObserver<Ro>),
  /// Test-only switch making the next server `begin` panic to test `Collect` panic handling.
  #[cfg(test)]
  ArmPanicOnBegin,
  #[cfg(not(test))]
  #[doc(hidden)]
  _Role(core::marker::PhantomData<fn() -> Ro>),
}

#[cfg(not(fulmar_loom))]
const _: () = {
  assert!(core::mem::size_of::<Command<Client, fulmar_proto::mux::Threads>>() <= 40);
  assert!(core::mem::size_of::<Command<Server, fulmar_proto::mux::Threads>>() <= 40);
};

/// Atomic [`Stats`] storage backed by role-sized counters.
pub(crate) trait HubStatsOps: Send + Sync {
  fn new(stats: Stats, datagrams: bool) -> Self;
  fn publish(&self, next: &Stats);
  fn load(&self) -> Stats;
}

/// Role-specific driver state, commands, and atomic statistics storage.
pub(crate) trait DriverRole<S: Sharing>: Role + Sized + 'static {
  type HubStats: HubStatsOps;
  type ConnSlot: Copy + Send + Sync;
  type Config: Send + Sync;
  type PortRole: PortRoleFill;
  type HubExtra;
  type OwnerExtra;

  fn conn_id(slot: Self::ConnSlot) -> Option<ConnId>;
  fn begin_cmd(key: StreamKey) -> Option<Command<Self, S>>;
  fn room_cmd(key: StreamKey) -> Command<Self, S>;
  fn collect_cmd(collect: Box<Collect<S>>) -> Command<Self, S>;
  fn into_collect(cmd: Command<Self, S>) -> Option<Box<Collect<S>>>;
  fn released_cmd(key: StreamKey, how: HowRead) -> Command<Self, S>;
}

impl<S: Sharing> DriverRole<S> for Client {
  type HubStats = ClientHubStats;
  type ConnSlot = ConnId;
  type Config = Arc<ClientConfig>;
  type PortRole = ClientPort<S>;
  type HubExtra = ();
  type OwnerExtra = ();

  fn conn_id(slot: ConnId) -> Option<ConnId> {
    Some(slot)
  }

  fn begin_cmd(_key: StreamKey) -> Option<Command<Self, S>> {
    None
  }

  fn room_cmd(key: StreamKey) -> Command<Self, S> {
    Command::Room(key)
  }

  fn collect_cmd(collect: Box<Collect<S>>) -> Command<Self, S> {
    Command::Collect(collect)
  }

  fn into_collect(cmd: Command<Self, S>) -> Option<Box<Collect<S>>> {
    match cmd {
      Command::Collect(collect) => Some(collect),
      _ => None,
    }
  }

  fn released_cmd(key: StreamKey, how: HowRead) -> Command<Self, S> {
    Command::Released(key, how)
  }
}

impl<S: Sharing> DriverRole<S> for Server {
  type HubStats = ServerHubStats;
  type ConnSlot = ();
  type Config = ();
  type PortRole = ServerPort<S>;
  type HubExtra = ServerHubExtra<S>;
  type OwnerExtra = Option<Box<ServerState<S>>>;

  fn conn_id(_: ()) -> Option<ConnId> {
    None
  }

  fn begin_cmd(key: StreamKey) -> Option<Command<Self, S>> {
    Some(Command::Begin(key))
  }

  fn room_cmd(key: StreamKey) -> Command<Self, S> {
    Command::Room(key)
  }

  fn collect_cmd(collect: Box<Collect<S>>) -> Command<Self, S> {
    Command::Collect(collect)
  }

  fn into_collect(cmd: Command<Self, S>) -> Option<Box<Collect<S>>> {
    match cmd {
      Command::Collect(collect) => Some(collect),
      _ => None,
    }
  }

  fn released_cmd(key: StreamKey, how: HowRead) -> Command<Self, S> {
    Command::Released(key, how)
  }
}

/// Atomically published HTTP datagram counters, allocated on a client hub only when
/// `Limits::datagram_buffer` is nonzero.
struct HttpDatagramHubStats([AtomicU64; 4]);

impl HttpDatagramHubStats {
  fn new(s: &Stats) -> Self {
    Self([
      AtomicU64::new(s.http_datagrams_in),
      AtomicU64::new(s.http_datagrams_out),
      AtomicU64::new(s.http_datagrams_dropped_in),
      AtomicU64::new(s.http_datagrams_dropped_out),
    ])
  }

  fn publish(&self, s: &Stats) {
    let vals = [
      s.http_datagrams_in,
      s.http_datagrams_out,
      s.http_datagrams_dropped_in,
      s.http_datagrams_dropped_out,
    ];
    for (slot, val) in self.0.iter().zip(vals) {
      if slot.load(Ordering::Relaxed) != val {
        slot.store(val, Ordering::Relaxed);
      }
    }
  }

  fn load(&self) -> (u64, u64, u64, u64) {
    let [in_c, out_c, drop_in, drop_out] = &self.0;
    (
      in_c.load(Ordering::Relaxed),
      out_c.load(Ordering::Relaxed),
      drop_in.load(Ordering::Relaxed),
      drop_out.load(Ordering::Relaxed),
    )
  }
}

/// Compact atomically published [`Stats`] for a single-connection client hub.
pub(crate) struct ClientHubStats {
  datagrams_in: AtomicU64,
  datagrams_out: AtomicU64,
  bytes_in: AtomicU64,
  bytes_out: AtomicU64,
  body_in: AtomicU64,
  body_out: AtomicU64,
  opened: AtomicU32,
  failed: AtomicU32,
  unreachable: AtomicU32,
  answers_dropped: AtomicU32,
  streams: AtomicU32,
  surprises: AtomicU32,
  connections: AtomicU8,
  handshakes_failed: AtomicU8,
  panics: AtomicU8,
  endpoint_panics: AtomicU8,
  http_datagrams: Option<Box<HttpDatagramHubStats>>,
}

impl HubStatsOps for ClientHubStats {
  fn new(stats: Stats, datagrams: bool) -> Self {
    Self {
      datagrams_in: AtomicU64::new(stats.datagrams_in),
      datagrams_out: AtomicU64::new(stats.datagrams_out),
      bytes_in: AtomicU64::new(stats.bytes_in),
      bytes_out: AtomicU64::new(stats.bytes_out),
      body_in: AtomicU64::new(stats.body_in),
      body_out: AtomicU64::new(stats.body_out),
      opened: AtomicU32::new(u32::try_from(stats.opened).unwrap_or(u32::MAX)),
      failed: AtomicU32::new(u32::try_from(stats.failed).unwrap_or(u32::MAX)),
      unreachable: AtomicU32::new(u32::try_from(stats.unreachable).unwrap_or(u32::MAX)),
      answers_dropped: AtomicU32::new(u32::try_from(stats.answers_dropped).unwrap_or(u32::MAX)),
      streams: AtomicU32::new(u32::try_from(stats.streams).unwrap_or(u32::MAX)),
      surprises: AtomicU32::new(u32::try_from(stats.surprises).unwrap_or(u32::MAX)),
      connections: AtomicU8::new(u8::try_from(stats.connections).unwrap_or(u8::MAX)),
      handshakes_failed: AtomicU8::new(u8::try_from(stats.handshakes_failed).unwrap_or(u8::MAX)),
      panics: AtomicU8::new(u8::try_from(stats.panics).unwrap_or(u8::MAX)),
      endpoint_panics: AtomicU8::new(u8::try_from(stats.endpoint_panics).unwrap_or(u8::MAX)),
      http_datagrams: datagrams.then(|| Box::new(HttpDatagramHubStats::new(&stats))),
    }
  }

  fn publish(&self, next: &Stats) {
    macro_rules! update_u64 {
      ($field:ident) => {
        if self.$field.load(Ordering::Relaxed) != next.$field {
          self.$field.store(next.$field, Ordering::Relaxed);
        }
      };
    }
    macro_rules! update_u32 {
      ($field:ident) => {
        let v = u32::try_from(next.$field).unwrap_or(u32::MAX);
        if self.$field.load(Ordering::Relaxed) != v {
          self.$field.store(v, Ordering::Relaxed);
        }
      };
    }
    macro_rules! update_u8 {
      ($field:ident) => {
        let v = u8::try_from(next.$field).unwrap_or(u8::MAX);
        if self.$field.load(Ordering::Relaxed) != v {
          self.$field.store(v, Ordering::Relaxed);
        }
      };
    }
    update_u64!(datagrams_in);
    update_u64!(datagrams_out);
    update_u64!(bytes_in);
    update_u64!(bytes_out);
    update_u64!(body_in);
    update_u64!(body_out);
    update_u32!(opened);
    update_u32!(failed);
    update_u32!(unreachable);
    update_u32!(answers_dropped);
    update_u32!(streams);
    update_u32!(surprises);
    update_u8!(connections);
    update_u8!(handshakes_failed);
    update_u8!(panics);
    update_u8!(endpoint_panics);
    if let Some(dg) = self.http_datagrams.as_deref() {
      dg.publish(next);
    }
  }

  fn load(&self) -> Stats {
    let (
      http_datagrams_in,
      http_datagrams_out,
      http_datagrams_dropped_in,
      http_datagrams_dropped_out,
    ) = self
      .http_datagrams
      .as_deref()
      .map_or((0, 0, 0, 0), HttpDatagramHubStats::load);
    Stats {
      datagrams_in: self.datagrams_in.load(Ordering::Relaxed),
      datagrams_out: self.datagrams_out.load(Ordering::Relaxed),
      bytes_in: self.bytes_in.load(Ordering::Relaxed),
      bytes_out: self.bytes_out.load(Ordering::Relaxed),
      connections: u64::from(self.connections.load(Ordering::Relaxed)),
      accepted: 0,
      retried: 0,
      refused: 0,
      ignored: 0,
      handshakes_failed: u64::from(self.handshakes_failed.load(Ordering::Relaxed)),
      foreign: 0,
      foreign_dropped: 0,
      answers_dropped: u64::from(self.answers_dropped.load(Ordering::Relaxed)),
      panics: u64::from(self.panics.load(Ordering::Relaxed)),
      endpoint_panics: u64::from(self.endpoint_panics.load(Ordering::Relaxed)),
      unreachable: u64::from(self.unreachable.load(Ordering::Relaxed)),
      resets_withheld: 0,
      streams: u64::from(self.streams.load(Ordering::Relaxed)),
      opened: u64::from(self.opened.load(Ordering::Relaxed)),
      failed: u64::from(self.failed.load(Ordering::Relaxed)),
      queued: 0,
      body_in: self.body_in.load(Ordering::Relaxed),
      body_out: self.body_out.load(Ordering::Relaxed),
      surprises: u64::from(self.surprises.load(Ordering::Relaxed)),
      http_datagrams_in,
      http_datagrams_out,
      http_datagrams_dropped_in,
      http_datagrams_dropped_out,
    }
  }
}

/// Full atomically published [`Stats`] snapshot for a multi-connection server hub.
pub(crate) struct ServerHubStats {
  datagrams_in: AtomicU64,
  datagrams_out: AtomicU64,
  bytes_in: AtomicU64,
  bytes_out: AtomicU64,
  connections: AtomicU64,
  accepted: AtomicU64,
  retried: AtomicU64,
  refused: AtomicU64,
  ignored: AtomicU64,
  handshakes_failed: AtomicU64,
  foreign: AtomicU64,
  foreign_dropped: AtomicU64,
  answers_dropped: AtomicU64,
  panics: AtomicU64,
  endpoint_panics: AtomicU64,
  unreachable: AtomicU64,
  resets_withheld: AtomicU64,
  streams: AtomicU64,
  opened: AtomicU64,
  failed: AtomicU64,
  queued: AtomicU64,
  body_in: AtomicU64,
  body_out: AtomicU64,
  surprises: AtomicU64,
  http_datagrams_in: AtomicU64,
  http_datagrams_out: AtomicU64,
  http_datagrams_dropped_in: AtomicU64,
  http_datagrams_dropped_out: AtomicU64,
}

impl HubStatsOps for ServerHubStats {
  fn new(stats: Stats, _datagrams: bool) -> Self {
    Self {
      datagrams_in: AtomicU64::new(stats.datagrams_in),
      datagrams_out: AtomicU64::new(stats.datagrams_out),
      bytes_in: AtomicU64::new(stats.bytes_in),
      bytes_out: AtomicU64::new(stats.bytes_out),
      connections: AtomicU64::new(stats.connections),
      accepted: AtomicU64::new(stats.accepted),
      retried: AtomicU64::new(stats.retried),
      refused: AtomicU64::new(stats.refused),
      ignored: AtomicU64::new(stats.ignored),
      handshakes_failed: AtomicU64::new(stats.handshakes_failed),
      foreign: AtomicU64::new(stats.foreign),
      foreign_dropped: AtomicU64::new(stats.foreign_dropped),
      answers_dropped: AtomicU64::new(stats.answers_dropped),
      panics: AtomicU64::new(stats.panics),
      endpoint_panics: AtomicU64::new(stats.endpoint_panics),
      unreachable: AtomicU64::new(stats.unreachable),
      resets_withheld: AtomicU64::new(stats.resets_withheld),
      streams: AtomicU64::new(stats.streams),
      opened: AtomicU64::new(stats.opened),
      failed: AtomicU64::new(stats.failed),
      queued: AtomicU64::new(stats.queued),
      body_in: AtomicU64::new(stats.body_in),
      body_out: AtomicU64::new(stats.body_out),
      surprises: AtomicU64::new(stats.surprises),
      http_datagrams_in: AtomicU64::new(stats.http_datagrams_in),
      http_datagrams_out: AtomicU64::new(stats.http_datagrams_out),
      http_datagrams_dropped_in: AtomicU64::new(stats.http_datagrams_dropped_in),
      http_datagrams_dropped_out: AtomicU64::new(stats.http_datagrams_dropped_out),
    }
  }

  fn publish(&self, next: &Stats) {
    macro_rules! update {
      ($field:ident) => {
        if self.$field.load(Ordering::Relaxed) != next.$field {
          self.$field.store(next.$field, Ordering::Relaxed);
        }
      };
    }
    update!(datagrams_in);
    update!(datagrams_out);
    update!(bytes_in);
    update!(bytes_out);
    update!(connections);
    update!(accepted);
    update!(retried);
    update!(refused);
    update!(ignored);
    update!(handshakes_failed);
    update!(foreign);
    update!(foreign_dropped);
    update!(answers_dropped);
    update!(panics);
    update!(endpoint_panics);
    update!(unreachable);
    update!(resets_withheld);
    update!(streams);
    update!(opened);
    update!(failed);
    update!(queued);
    update!(body_in);
    update!(body_out);
    update!(surprises);
    update!(http_datagrams_in);
    update!(http_datagrams_out);
    update!(http_datagrams_dropped_in);
    update!(http_datagrams_dropped_out);
  }

  fn load(&self) -> Stats {
    Stats {
      datagrams_in: self.datagrams_in.load(Ordering::Relaxed),
      datagrams_out: self.datagrams_out.load(Ordering::Relaxed),
      bytes_in: self.bytes_in.load(Ordering::Relaxed),
      bytes_out: self.bytes_out.load(Ordering::Relaxed),
      connections: self.connections.load(Ordering::Relaxed),
      accepted: self.accepted.load(Ordering::Relaxed),
      retried: self.retried.load(Ordering::Relaxed),
      refused: self.refused.load(Ordering::Relaxed),
      ignored: self.ignored.load(Ordering::Relaxed),
      handshakes_failed: self.handshakes_failed.load(Ordering::Relaxed),
      foreign: self.foreign.load(Ordering::Relaxed),
      foreign_dropped: self.foreign_dropped.load(Ordering::Relaxed),
      answers_dropped: self.answers_dropped.load(Ordering::Relaxed),
      panics: self.panics.load(Ordering::Relaxed),
      endpoint_panics: self.endpoint_panics.load(Ordering::Relaxed),
      unreachable: self.unreachable.load(Ordering::Relaxed),
      resets_withheld: self.resets_withheld.load(Ordering::Relaxed),
      streams: self.streams.load(Ordering::Relaxed),
      opened: self.opened.load(Ordering::Relaxed),
      failed: self.failed.load(Ordering::Relaxed),
      queued: self.queued.load(Ordering::Relaxed),
      body_in: self.body_in.load(Ordering::Relaxed),
      body_out: self.body_out.load(Ordering::Relaxed),
      surprises: self.surprises.load(Ordering::Relaxed),
      http_datagrams_in: self.http_datagrams_in.load(Ordering::Relaxed),
      http_datagrams_out: self.http_datagrams_out.load(Ordering::Relaxed),
      http_datagrams_dropped_in: self.http_datagrams_dropped_in.load(Ordering::Relaxed),
      http_datagrams_dropped_out: self.http_datagrams_dropped_out.load(Ordering::Relaxed),
    }
  }
}

/// Shared state for [`fulmar_net::SharedConnection::poll_change`] and post-close refusals.
pub(crate) struct Told {
  pub(crate) state: Change,
  pub(crate) reported: Change,
  pub(crate) waker: Option<Waker>,
  pub(crate) refusal: Option<Error>,
}

impl Told {
  pub(crate) const fn new() -> Self {
    Self {
      state: Change::Open,
      reported: Change::Open,
      waker: None,
      refusal: None,
    }
  }
}

/// Replaces `slot` with a clone of `waker` unless the existing waker already wakes the same task,
/// returning any displaced waker so callers drop it outside the lock.
pub(crate) fn park_waker(slot: &mut Option<Waker>, waker: &Waker) -> Option<Waker> {
  match slot {
    Some(existing) if existing.will_wake(waker) => None,
    slot => slot.replace(waker.clone()),
  }
}

/// Tracks the last-published pool state on the owner so unchanged rounds skip atomics and locks.
#[derive(Clone, Copy)]
pub(crate) struct Published {
  pub(crate) open: bool,
  pub(crate) state: Change,
}

impl Published {
  pub(crate) const fn new() -> Self {
    Self {
      open: true,
      state: Change::Open,
    }
  }
}

/// Publishes the client pool counters and state transition to `hub`, writing the three atomic
/// numbers before updating `hub.change` so the janitor and callers see them immediately.
pub(crate) fn show_hub<Ro: DriverRole<S>, S: Sharing>(
  hub: &Hub<Ro, S>,
  published: &mut Published,
  socket_gone: bool,
  open: bool,
  free: usize,
  queued: usize,
) -> Option<Waker> {
  let (open, free, queued) = if socket_gone {
    (false, 0, 0)
  } else {
    (open, free, queued)
  };
  // The three come first: the pool asks `is_open` as soon as it hears of a change.
  if published.open != open {
    published.open = open;
    hub.open.set(open);
  }
  if hub.free.load(Ordering::Relaxed) != free {
    hub.free.store(free, Ordering::Release);
  }
  if hub.queued.load(Ordering::Relaxed) != queued {
    hub.queued.store(queued, Ordering::Release);
  }
  // `Ended` is said when the socket has gone, in every way in which it can go, and not when the
  // owner ends.
  let next_state = if socket_gone {
    Change::Ended
  } else if open {
    Change::Open
  } else {
    Change::NotOpen
  };
  if published.state != Change::Ended && published.state != next_state {
    published.state = next_state;
    return hub.change.with(|told| {
      if told.state != Change::Ended && told.state != next_state {
        told.state = next_state;
        told.waker.take()
      } else {
        None
      }
    });
  }
  None
}

/// Writes what the pool reads into `hub`, then delivers `value` into `reply`.
#[cfg(fulmar_loom)]
pub(crate) fn answer_reply<Ro: DriverRole<S>, S: Sharing>(
  hub: &Hub<Ro, S>,
  published: &mut Published,
  socket_gone: bool,
  open: bool,
  free: usize,
  queued: usize,
  reply: &Reply<OwnerAnswer<S>, S>,
  value: OwnerAnswer<S>,
) -> (Option<Waker>, Option<Waker>) {
  // What the pool reads is written before anybody is answered.
  let janitor = show_hub(hub, published, socket_gone, open, free, queued);
  let caller = reply.put(value);
  (janitor, caller)
}

/// Shared state between an [`Owner`] and its handles.
pub(crate) struct Hub<Ro: DriverRole<S>, S: Sharing> {
  pub(crate) inbox: Inbox<Command<Ro, S>, S>,
  pub(crate) stats: Ro::HubStats,
  pub(crate) open: S::Flag,
  pub(crate) free: AtomicUsize,
  pub(crate) queued: AtomicUsize,
  pub(crate) change: S::Lock<Told>,
  pub(crate) handles: AtomicU32,
  pub(crate) clock: fn() -> Instant,
  pub(crate) config: Ro::Config,
  pub(crate) extra: Ro::HubExtra,
  #[cfg(test)]
  pub(crate) room_commands: AtomicUsize,
  #[cfg(all(test, feature = "tokio"))]
  pub(crate) wrote_commands: AtomicUsize,
}

impl<S: Sharing> Hub<Client, S> {
  pub(crate) fn new(stats: Stats, clock: fn() -> Instant, config: Arc<ClientConfig>) -> Self {
    let datagrams = config.limits().datagram_buffer() != 0;
    Self {
      inbox: Inbox::new(),
      stats: ClientHubStats::new(stats, datagrams),
      open: Flag::new(true),
      free: AtomicUsize::new(0),
      queued: AtomicUsize::new(0),
      change: Lock::new(Told::new()),
      handles: AtomicU32::new(0),
      clock,
      config,
      extra: (),
      #[cfg(test)]
      room_commands: AtomicUsize::new(0),
      #[cfg(all(test, feature = "tokio"))]
      wrote_commands: AtomicUsize::new(0),
    }
  }
}

impl<S: Sharing> Hub<Server, S> {
  pub(crate) fn new_server(stats: Stats, clock: fn() -> Instant, extra: ServerHubExtra<S>) -> Self {
    Self {
      inbox: Inbox::new(),
      stats: ServerHubStats::new(stats, true),
      open: Flag::new(true),
      free: AtomicUsize::new(0),
      queued: AtomicUsize::new(0),
      change: Lock::new(Told::new()),
      handles: AtomicU32::new(0),
      clock,
      config: (),
      extra,
      #[cfg(test)]
      room_commands: AtomicUsize::new(0),
      #[cfg(all(test, feature = "tokio"))]
      wrote_commands: AtomicUsize::new(0),
    }
  }
}

impl<Ro: DriverRole<S>, S: Sharing> Hub<Ro, S> {
  pub(crate) fn load_stats(&self) -> Stats {
    let mut stats = self.stats.load();
    if Ro::IS_CLIENT {
      stats.queued = self.queued.load(Ordering::Relaxed) as u64;
    }
    stats
  }

  /// Records the first refusal error; subsequent calls do not overwrite it.
  pub(crate) fn store_refusal_once(&self, err: Error) {
    self.change.with(|told| {
      if told.refusal.is_none() {
        told.refusal = Some(err);
      }
    });
  }

  /// Returns the stored refusal error, or `Closed (Unprocessed)` if none was stored.
  pub(crate) fn load_refusal_or_closed(&self) -> Error {
    self
      .change
      .with(|told| told.refusal.clone())
      .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unprocessed))
  }
}

/// One outbound packet (or remaining single-segment GSO fallback suffix) held when `try_send`
/// returns `WouldBlock`.
struct StagedPacket {
  meta: Transmit,
  bytes: Vec<u8>,
  offset: usize,
  split_size: Option<usize>,
  is_close: bool,
}

impl StagedPacket {
  fn from_transmit(meta: Transmit, data: &[u8], is_close: bool) -> Self {
    Self {
      meta,
      bytes: data.to_vec(),
      offset: 0,
      split_size: None,
      is_close,
    }
  }
}

/// Whether `Owner::poll` is driving a client handshake attempt or a live driver.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PollMode {
  Connecting {
    local_addr: SocketAddr,
    peer: SocketAddr,
    peer_certificates: bool,
  },
  Running,
}

/// Outcome returned when `Owner::poll` completes for its current [`PollMode`].
pub(crate) enum OwnerDone {
  /// Client handshake completed with connection info ready for the handle.
  Connected(Arc<ConnectInfo>),
  /// Connection finished (`Ok` for clean client end, `Err` otherwise).
  Closed(Result<(), Error>),
}

/// Adapter letting `fill_port`, `settle_port`, `cut_port`, and `finish_ports_with` read from a
/// live [`Engine`].
struct EngineBodyReader<'a, Ro: Role> {
  engine: &'a mut Engine<Ro>,
  now: Instant,
}

impl<Ro: Role> BodyReader for EngineBodyReader<'_, Ro> {
  fn read_body(
    &mut self,
    key: StreamKey,
    room: usize,
    out: &mut VecDeque<Bytes>,
  ) -> Result<BodyRead, Error> {
    self.engine.read_body(self.now, key, room, out)
  }

  fn read_body_into(
    &mut self,
    key: StreamKey,
    room: usize,
    out: &mut Vec<u8>,
  ) -> Result<BodyRead, Error> {
    self.engine.read_body_into(self.now, key, room, out)
  }

  fn take_trailers(&mut self, key: StreamKey) -> Option<Fields> {
    self.engine.take_trailers(key)
  }

  fn failure(&mut self, key: StreamKey) -> Option<(Error, Option<RequestHead>)> {
    let mut failure = self.engine.failure(key)?;
    Some((failure.error().clone(), failure.take_head()))
  }

  fn release(&mut self, key: StreamKey) {
    self.engine.release(self.now, key);
  }
}

const FLAG_WAS_CONNECTED: u8 = 1 << 0;
const FLAG_HAD_OPEN_AT_END: u8 = 1 << 1;
const FLAG_IO_ABORTED: u8 = 1 << 2;
const FLAG_REFUSAL_STORED: u8 = 1 << 3;
const FLAG_HANDLES_GONE: u8 = 1 << 4;
const FLAG_SHUTDOWN_SENT_FOR_HANDLES: u8 = 1 << 5;
const FLAG_FINISHED: u8 = 1 << 6;
const FLAG_WRITE_BACKOFF: u8 = 1 << 7;

/// Heap-allocated overflow queue for commands deferred across owner rounds, kept `None` while idle.
struct CommandQueue<Ro: Role, S: Sharing>(VecDeque<Command<Ro, S>>);

/// Single-task owner driving an [`Engine`], its UDP socket, timer, ports, and handle [`Inbox`].
pub(crate) struct Owner<Ro: DriverRole<S>, U: Udp, S: Sharing> {
  engine: Engine<Ro>,
  conn: Ro::ConnSlot,
  io: Option<U::Socket>,
  timer: LazyTimer<U::Runtime>,
  hub: S::Ref<Hub<Ro, S>>,
  commands: Option<Box<CommandQueue<Ro, S>>>,
  staged: Option<Box<StagedPacket>>,
  closed: Option<Error>,
  ports: Option<Box<Ports<S, Ro::PortRole>>>,
  extra: Ro::OwnerExtra,
  published: Published,
  consecutive_recv_errors: u8,
  refusals: u8,
  flags: u8,
  #[cfg(test)]
  ignore_write_backoff: bool,
  #[cfg(test)]
  wait_for_closed_on_connect: bool,
  #[cfg(test)]
  on_event: Option<EventObserver<Ro>>,
}

impl<Ro: DriverRole<S>, U: Udp, S: Sharing> fmt::Debug for Owner<Ro, U, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Owner")
      .field("has_socket", &self.io.is_some())
      .field("was_connected", &self.flag(FLAG_WAS_CONNECTED))
      .field("closed", &self.closed.is_some())
      .finish_non_exhaustive()
  }
}

impl<Ro: DriverRole<S>, U: Udp, S: Sharing> Owner<Ro, U, S> {
  #[inline]
  fn flag(&self, bit: u8) -> bool {
    (self.flags & bit) != 0
  }

  #[inline]
  fn set_flag(&mut self, bit: u8, on: bool) {
    if on {
      self.flags |= bit;
    } else {
      self.flags &= !bit;
    }
  }
}

impl<U: Udp, S: Sharing> Owner<Client, U, S> {
  pub(crate) fn new_client(
    engine: Engine<Client>,
    conn: ConnId,
    io: U::Socket,
    config: Arc<ClientConfig>,
  ) -> Self {
    let initial = engine.stats();
    let hub = S::Ref::from(Hub::new(initial, LazyTimer::<U::Runtime>::now, config));
    Self {
      engine,
      conn,
      io: Some(io),
      timer: LazyTimer::new(),
      hub,
      commands: None,
      staged: None,
      closed: None,
      ports: None,
      extra: (),
      published: Published::new(),
      consecutive_recv_errors: 0,
      refusals: 0,
      flags: 0,
      #[cfg(test)]
      ignore_write_backoff: false,
      #[cfg(test)]
      wait_for_closed_on_connect: false,
      #[cfg(test)]
      on_event: None,
    }
  }
}

impl<U: Udp, S: Sharing> Owner<Server, U, S> {
  pub(crate) fn new_server(
    mut engine: Engine<Server>,
    io: U::Socket,
    hub: S::Ref<Hub<Server, S>>,
    state: ServerState<S>,
  ) -> Self {
    engine.track_unaccepted_conns();
    Self {
      engine,
      conn: (),
      io: Some(io),
      timer: LazyTimer::new(),
      hub,
      commands: None,
      staged: None,
      closed: None,
      ports: None,
      extra: Some(Box::new(state)),
      published: Published::new(),
      consecutive_recv_errors: 0,
      refusals: 0,
      flags: 0,
      #[cfg(test)]
      ignore_write_backoff: false,
      #[cfg(test)]
      wait_for_closed_on_connect: false,
      #[cfg(test)]
      on_event: None,
    }
  }

  #[cfg(test)]
  pub(crate) fn new_test_server(
    engine: Engine<Server>,
    io: U::Socket,
    on_event: impl FnMut(&mut Engine<Server>, &Event, Instant) + Send + 'static,
  ) -> Self {
    let initial = engine.stats();
    let hub = S::Ref::from(Hub::new_server(
      initial,
      LazyTimer::<U::Runtime>::now,
      ServerHubExtra {
        left: AtomicUsize::new(0),
        unplaced_left: AtomicUsize::new(0),
        max_interim: 0,
        max_request_streams: 100,
        send_high_water: 64 * 1024,
        drain: None,
        shard: crate::engine::ShardId::new(0),
        foreign: Inbox::new(),
      },
    ));
    Self {
      engine,
      conn: (),
      io: Some(io),
      timer: LazyTimer::new(),
      hub,
      commands: None,
      staged: None,
      closed: None,
      ports: None,
      extra: None,
      published: Published::new(),
      consecutive_recv_errors: 0,
      refusals: 0,
      flags: 0,
      ignore_write_backoff: false,
      wait_for_closed_on_connect: false,
      on_event: Some(Box::new(on_event)),
    }
  }
}

impl<Ro: DriverRole<S>, U: Udp, S: Sharing> Owner<Ro, U, S>
where
  Self: RoleOwnerOps<Ro, S>,
{
  fn conn_id(&self) -> Option<ConnId> {
    Ro::conn_id(self.conn)
  }

  fn peer_addr(&self) -> Option<SocketAddr> {
    self
      .conn_id()
      .and_then(|id| self.engine.info(id))
      .map(|view| view.remote())
  }

  pub(crate) fn hub(&self) -> &S::Ref<Hub<Ro, S>> {
    &self.hub
  }

  pub(crate) fn datagrams_in(&self) -> u64 {
    self.engine.stats().datagrams_in()
  }

  /// Drives the owner for one poll: at most 4 inner rounds, yielding if work remains, or parking
  /// on timer, socket writability (if staged), outbound channel pulls (only while a receiver is
  /// open), and inbox (last).
  pub(crate) fn poll(&mut self, cx: &mut Context<'_>, mode: PollMode) -> Poll<OwnerDone> {
    let mut connected_info = None;
    if self.flag(FLAG_FINISHED) {
      return Poll::Ready(OwnerDone::Closed(Ok(())));
    }
    if let Some(done) = self.take_ready_role(mode, &mut connected_info) {
      return Poll::Ready(done);
    }

    let batch = if Ro::IS_CLIENT {
      CLIENT_RECV_BATCH
    } else {
      SERVER_RECV_BATCH
    };
    let mut lease = ScratchLease::acquire(batch, RECV_BUF_LEN);

    let mut rounds = 0usize;
    let mut send_state = SendPollState::default();
    loop {
      while rounds < MAX_ROUNDS {
        rounds = rounds.saturating_add(1);
        let did = self.round(
          cx,
          &mut lease,
          batch,
          mode,
          &mut connected_info,
          &mut send_state,
        );
        if let Some(done) = self.take_ready_role(mode, &mut connected_info) {
          if !self.flag(FLAG_FINISHED) {
            self.publish();
          }
          return Poll::Ready(done);
        }
        if !did {
          break;
        }
        if rounds == MAX_ROUNDS {
          self.publish();
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
      }

      // rest:
      if let Some(done) = self.take_ready_role(mode, &mut connected_info) {
        if !self.flag(FLAG_FINISHED) {
          self.publish();
        }
        return Poll::Ready(done);
      }
      self.publish();

      // 1. Timer: deadline is asked HERE, after the last poll_transmit. When write backpressure
      // saw `poll_writable` ready followed by an immediate `WouldBlock`, cap the sleep at 1 ms
      // instead of trusting `poll_writable` again in this poll.
      let now = LazyTimer::<U::Runtime>::now();
      let mut deadline = self.engine.poll_timeout();
      if self.flag(FLAG_WRITE_BACKOFF)
        && self.staged.is_some()
        && let Some(retry) = now.checked_add(WRITE_RETRY_DELAY)
      {
        deadline = Some(deadline.map_or(retry, |d| d.min(retry)));
      }
      if let Some(extra) = self.extra_deadline() {
        deadline = Some(deadline.map_or(extra, |d| d.min(extra)));
      }
      let mut wake_again = if self.timer.poll(cx, now, deadline).is_ready() {
        self.set_flag(FLAG_WRITE_BACKOFF, false);
        true
      } else {
        false
      };

      // 2. Staged packet: ask socket writability unless backed off onto the 1 ms timer.
      if !wake_again
        && self.staged.is_some()
        && !self.flag(FLAG_WRITE_BACKOFF)
        && let Some(io) = self.io.as_ref()
      {
        match io.poll_writable(cx) {
          Poll::Ready(Ok(())) => {
            send_state.blocked = false;
            send_state.believed_writable = true;
            wake_again = true;
          }
          Poll::Ready(Err(err)) => {
            self.staged = None;
            self.set_flag(FLAG_WRITE_BACKOFF, false);
            send_state = SendPollState::default();
            let now = LazyTimer::<U::Runtime>::now();
            if err.kind() == io::ErrorKind::ConnectionRefused
              && let Some(peer) = self.peer_addr()
            {
              self.engine.handle_unreachable(now, peer, Unreachable::Icmp);
            }
            wake_again = true;
          }
          Poll::Pending => {}
        }
      }

      // 3. Outbound channel pulls (only while a receiver is open) and cross-shard foreign
      // datagrams (only when running multiple shards), parked in front of the inbox.
      if !wake_again
        && let Some(ports) = self.ports.as_ref()
        && ports.open_receivers() > 0
        && let Some(pulls) = ports.pulls_ref()
        && pulls.poll_park(cx).is_ready()
      {
        wake_again = true;
      }

      if !wake_again && self.poll_park_foreign(cx).is_ready() {
        wake_again = true;
      }

      // 4. Inbox: parked LAST so commands arriving during steps 1-3 wake immediately.
      if !wake_again && self.hub.inbox.poll_park(cx).is_ready() {
        wake_again = true;
      }

      if wake_again {
        if rounds >= MAX_ROUNDS {
          self.publish();
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
        continue;
      }

      return Poll::Pending;
    }
  }

  /// One inner round of the owner. Returns `true` if any work was performed.
  fn round(
    &mut self,
    cx: &mut Context<'_>,
    lease: &mut ScratchLease,
    batch: usize,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
    send_state: &mut SendPollState,
  ) -> bool {
    let now = LazyTimer::<U::Runtime>::now();
    self.before_round();
    let mut did = false;

    // 1. Inbox: take all waiting commands into `self.commands`, then execute at most 256.
    // Unexecuted commands remain in `self.commands` at every moment so unwinding in `Drop`
    // answers all remaining `Open`, `Stop`, `Watch`, and `Collect` commands.
    if let Some(cmds) = self.commands.as_mut() {
      if cmds.0.is_empty() {
        let mut buf = Vec::from(core::mem::take(&mut cmds.0));
        self.hub.inbox.take(&mut buf);
        cmds.0 = VecDeque::from(buf);
      } else {
        let mut incoming = Vec::new();
        self.hub.inbox.take(&mut incoming);
        cmds.0.extend(incoming);
      }
    } else {
      let mut incoming = Vec::new();
      self.hub.inbox.take(&mut incoming);
      if !incoming.is_empty() {
        self.commands = Some(Box::new(CommandQueue(VecDeque::from(incoming))));
      }
    }
    let mut carried = 0usize;
    while carried < MAX_COMMANDS_PER_ROUND {
      self.peek_before_pop(now);
      let Some(cmd) = self.commands.as_mut().and_then(|cmds| cmds.0.pop_front()) else {
        break;
      };
      carried = carried.saturating_add(1);
      did = true;
      self.handle_command_role(cmd, now, lease);
    }
    if let Some(cmds) = self.commands.as_mut() {
      if cmds.0.is_empty() && cmds.0.capacity() > MIN_TABLE_SHRINK {
        cmds.0.shrink_to(MIN_TABLE_SHRINK);
      }
      if !cmds.0.is_empty() {
        did = true;
      }
    }
    if let Some(ports) = self.ports.as_mut() {
      ports.poll_take_pulls();
    }
    self.observe_stage_and_socket(lease);

    // 1.5. Cross-shard foreign datagrams, when more than one shard runs.
    if self.take_foreign(now) {
      did = true;
      self.observe_stage_and_socket(lease);
    }

    // 2. Receive: one poll_recv call for up to `batch` messages.
    if let Some(scratch) = lease.get_mut()
      && self.io.is_some()
      && self.recv_allowed(now)
    {
      if self.poll_recv_once(cx, now, scratch, batch) {
        did = true;
      }
      self.observe_stage_and_socket(lease);
    }

    // 3. Timer: fire handle_timeout if engine deadline has passed.
    if self.engine.poll_timeout().is_some_and(|at| at <= now) {
      self.engine.handle_timeout(now);
      did = true;
      self.observe_stage_and_socket(lease);
    }

    // 4. Events: drain all engine events.
    while let Some(event) = self.engine.poll_event() {
      did = true;
      self.handle_event_role(event, now, mode, connected_info, lease);
    }
    self.observe_stage_and_socket(lease);

    // Behind step 4: fill ports that have `news`, and feed keys woken via `pulls`.
    if self.run_fills_and_pulls(now, lease) {
      did = true;
    }
    self.observe_stage_and_socket(lease);

    // 5. Call collected wakers outside any lock.
    if let Some(scratch) = lease.get_mut() {
      flush_wakers(scratch);
    }

    // 6. Send: up to 64 packets, sending any staged packet first.
    if let Some(scratch) = lease.get_mut()
      && self.io.is_some()
      && (!send_state.blocked || self.staged.is_none())
    {
      let outcome = self.send_batch(now, scratch);
      if outcome.sent_any {
        did = true;
        send_state.blocked = false;
        send_state.believed_writable = false;
        self.refusals = 0;
        self.set_flag(FLAG_WRITE_BACKOFF, false);
      }
      if outcome.blocked {
        send_state.blocked = true;
        if !outcome.sent_any {
          self.refusals = self.refusals.saturating_add(1);
          if send_state.believed_writable || self.refusals >= MAX_CONSECUTIVE_SEND_REFUSALS {
            #[cfg(test)]
            let enable_backoff = !self.ignore_write_backoff;
            #[cfg(not(test))]
            let enable_backoff = true;
            if enable_backoff {
              self.set_flag(FLAG_WRITE_BACKOFF, true);
            }
          }
        }
      }
    }
    if self.staged.is_none() {
      self.refusals = 0;
      self.set_flag(FLAG_WRITE_BACKOFF, false);
      send_state.blocked = false;
    }
    self.observe_stage_and_socket(lease);

    // If nothing was done so far, check poll_event once more to catch events raised in step 6
    // (such as an isolated panic in poll_transmit).
    if !did && let Some(event) = self.engine.poll_event() {
      did = true;
      self.handle_event_role(event, now, mode, connected_info, lease);
      while let Some(more) = self.engine.poll_event() {
        self.handle_event_role(more, now, mode, connected_info, lease);
      }
      let _ = self.run_fills_and_pulls(now, lease);
      self.observe_stage_and_socket(lease);
    }

    if let Some(scratch) = lease.get_mut() {
      flush_wakers(scratch);
    }

    if self.after_round(LazyTimer::<U::Runtime>::now()) {
      self.finish(false);
      return true;
    }

    did
  }

  fn poll_recv_once(
    &mut self,
    cx: &mut Context<'_>,
    now: Instant,
    scratch: &mut IoScratch,
    batch: usize,
  ) -> bool {
    let Some(io) = self.io.as_ref() else {
      return false;
    };
    let cap = batch.min(MAX_RECV_BATCH);
    let mut slice_storage: [IoSliceMut<'_>; MAX_RECV_BATCH] =
      core::array::from_fn(|_| IoSliceMut::new(&mut []));
    let mut count = 0usize;
    for (dst, src) in slice_storage
      .iter_mut()
      .zip(scratch.recv_bufs.iter_mut())
      .take(cap)
    {
      *dst = IoSliceMut::new(src.as_mut_slice());
      count = count.saturating_add(1);
    }
    let Some(slices) = slice_storage.get_mut(..count) else {
      return false;
    };
    let Some(metas) = scratch.recv_meta.get_mut(..count) else {
      return false;
    };

    match io.poll_recv(cx, slices, metas) {
      Poll::Pending => {
        self.socket_is_empty_client();
        false
      }
      Poll::Ready(Ok(n)) => {
        self.consecutive_recv_errors = 0;
        if n == 0 {
          return false;
        }
        for (meta, buf) in metas.iter().zip(scratch.recv_bufs.iter()).take(n) {
          if let Some(octets) = buf.get(..meta.len) {
            let engine_meta = udp_meta_to_engine(*meta);
            self.engine.handle_datagrams(now, &engine_meta, octets);
            self.pass_on(now);
          }
        }
        true
      }
      Poll::Ready(Err(err)) => self.on_recv_error(err, now),
    }
  }

  fn send_batch(&mut self, now: Instant, scratch: &mut IoScratch) -> SendBatchOutcome {
    let mut sent = 0usize;
    let mut sent_any = false;
    let mut blocked = false;

    while sent < MAX_PACKETS_PER_ROUND {
      let max_segments = match self.io.as_ref() {
        Some(io) => io.max_send_segments().max(1),
        None => break,
      };

      let from_staged = self.staged.is_some();
      let fresh = if from_staged {
        None
      } else {
        let Some(tx) = self
          .engine
          .poll_transmit(now, max_segments, &mut scratch.send_buf)
        else {
          break;
        };
        let is_close = self
          .conn_id()
          .is_some_and(|c| matches!(self.engine.stage(c), Stage::Closing | Stage::Closed));
        Some((tx, is_close))
      };

      match self.send_one(now, fresh, &scratch.send_buf) {
        SendStep::Sent => {
          sent = sent.saturating_add(1);
          sent_any = true;
        }
        SendStep::WouldBlock {
          sent_any: split_sent,
        } => {
          if split_sent {
            sent_any = true;
          }
          blocked = true;
          break;
        }
        SendStep::NoSocket => {
          break;
        }
      }
    }

    SendBatchOutcome { sent_any, blocked }
  }

  /// Sends either the staged packet (when `fresh` is `None`) or the freshly polled packet in
  /// `scratch_bytes`.
  fn send_one(
    &mut self,
    now: Instant,
    fresh: Option<(Transmit, bool)>,
    scratch_bytes: &[u8],
  ) -> SendStep {
    if self.io.is_none() {
      return SendStep::NoSocket;
    }

    if fresh.is_none()
      && self
        .staged
        .as_ref()
        .is_some_and(|pkt| pkt.split_size.is_some())
    {
      let Some(pkt) = self.staged.take() else {
        return SendStep::NoSocket;
      };
      return self.send_split_staged(now, pkt);
    }

    let (meta, is_close, res) = {
      let Some(io) = self.io.as_ref() else {
        return SendStep::NoSocket;
      };
      match fresh {
        None => {
          let Some(staged) = self.staged.as_ref() else {
            return SendStep::NoSocket;
          };
          let udp_tx = engine_tx_to_udp(staged.meta, &staged.bytes);
          (staged.meta, staged.is_close, io.try_send(&udp_tx))
        }
        Some((meta, is_close)) => {
          let udp_tx = engine_tx_to_udp(meta, scratch_bytes);
          (meta, is_close, io.try_send(&udp_tx))
        }
      }
    };

    match res {
      Ok(()) => {
        self.staged = None;
        SendStep::Sent
      }
      Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
        if fresh.is_some() {
          self.staged = Some(Box::new(StagedPacket::from_transmit(
            meta,
            scratch_bytes,
            is_close,
          )));
        }
        SendStep::WouldBlock { sent_any: false }
      }
      Err(err) => {
        let staged_owned = self.staged.take();
        let bytes: &[u8] = match staged_owned.as_ref() {
          Some(pkt) => &pkt.bytes,
          None => scratch_bytes,
        };
        let multi_segment = meta
          .segment_size()
          .is_some_and(|seg| seg > 0 && seg < bytes.len());
        let now_single = self.io.as_ref().is_some_and(|s| s.max_send_segments() == 1);

        if self.classify_send_error(now, meta.destination(), &err) != SendErrorClass::Other {
          SendStep::Sent
        } else if multi_segment && now_single {
          // quinn-udp disabled GSO after EIO/EINVAL: send each segment once without GSO, staging
          // any unsent suffix if `try_send` returns `WouldBlock`.
          let Some(seg) = meta.segment_size().filter(|&s| s > 0) else {
            return SendStep::Sent;
          };
          let pkt = match staged_owned {
            Some(mut pkt) => {
              pkt.offset = 0;
              pkt.split_size = Some(seg);
              pkt
            }
            None => Box::new(StagedPacket {
              meta,
              bytes: scratch_bytes.to_vec(),
              offset: 0,
              split_size: Some(seg),
              is_close,
            }),
          };
          self.send_split_staged(now, pkt)
        } else {
          SendStep::Sent
        }
      }
    }
  }

  /// Classifies a non-`WouldBlock` send error and forwards unreachable signals to the engine.
  fn classify_send_error(
    &mut self,
    now: Instant,
    destination: SocketAddr,
    err: &io::Error,
  ) -> SendErrorClass {
    if quinn_udp::is_msg_size_err(err) {
      // Expected for path-MTU discovery probes.
      SendErrorClass::Mtu
    } else if err.kind() == io::ErrorKind::ConnectionRefused {
      self
        .engine
        .handle_unreachable(now, destination, Unreachable::Icmp);
      SendErrorClass::Icmp
    } else if matches!(
      err.kind(),
      io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::PermissionDenied
    ) {
      self
        .engine
        .handle_unreachable(now, destination, Unreachable::Local);
      SendErrorClass::Local
    } else {
      SendErrorClass::Other
    }
  }

  /// Transmits the unsent segments of a split GSO packet one by one without offload, re-staging
  /// the remaining suffix on `WouldBlock` and stopping on a local unreachable error.
  fn send_split_staged(&mut self, now: Instant, mut pkt: Box<StagedPacket>) -> SendStep {
    let Some(seg) = pkt.split_size.filter(|&s| s > 0) else {
      return SendStep::Sent;
    };
    let mut sent_any = false;

    while pkt.offset < pkt.bytes.len() {
      let end = pkt.offset.saturating_add(seg).min(pkt.bytes.len());
      let res = {
        let Some(io) = self.io.as_ref() else {
          return SendStep::NoSocket;
        };
        let Some(chunk) = pkt.bytes.get(pkt.offset..end) else {
          break;
        };
        let single = quinn_udp::Transmit {
          destination: pkt.meta.destination(),
          ecn: pkt.meta.ecn().map(engine_ecn_to_udp),
          contents: chunk,
          segment_size: None,
          src_ip: pkt.meta.source_ip(),
        };
        io.try_send(&single)
      };

      match res {
        Ok(()) => {
          pkt.offset = end;
          sent_any = true;
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          self.staged = Some(pkt);
          return SendStep::WouldBlock { sent_any };
        }
        Err(err) => {
          if self.classify_send_error(now, pkt.meta.destination(), &err) == SendErrorClass::Local {
            return SendStep::Sent;
          }
          pkt.offset = end;
          sent_any = true;
        }
      }
    }

    SendStep::Sent
  }

  fn run_fills_and_pulls(&mut self, now: Instant, lease: &mut ScratchLease) -> bool {
    if self.ports.is_none() {
      return false;
    }
    let mut did = false;

    let mut news_keys = Vec::new();
    if let Some(ports) = self.ports.as_mut() {
      ports.take_news(&mut news_keys);
    }
    for &key in &news_keys {
      let outcome = {
        let Some(ports) = self.ports.as_mut() else {
          break;
        };
        let Some(port) = ports.get_mut(key) else {
          continue;
        };
        port.news = false;
        let mut reader = EngineBodyReader {
          engine: &mut self.engine,
          now,
        };
        with_wake(lease, |wake| fill_port(key, port, &mut reader, wake))
      };
      match outcome {
        FillOutcome::Done => self.on_fill_done(key, now),
        FillOutcome::Retry => {
          did = true;
          if let Some(ports) = self.ports.as_mut() {
            ports.mark_news(key);
          }
        }
        FillOutcome::Cut => {
          did = true;
          self.on_fill_cut(key, now);
        }
      }
    }
    if let Some(ports) = self.ports.as_mut() {
      ports.recycle_news_buf(news_keys);
    }

    let pull_keys = self
      .ports
      .as_mut()
      .map_or_else(Vec::new, |ports| ports.take_pulls_buf());
    for &key in &pull_keys {
      if self.feed_port_role(key, now, lease) {
        did = true;
      }
    }
    if let Some(ports) = self.ports.as_mut() {
      ports.recycle_pulls_buf(pull_keys);
    }

    did
  }

  fn show(&mut self, panicking: bool) -> Option<Waker> {
    if !Ro::IS_CLIENT {
      return None;
    }
    let socket_gone = self.io.is_none();
    let (open, free, queued) = if !socket_gone && !panicking {
      self.client_pool_numbers()
    } else {
      (false, 0, 0)
    };
    show_hub(
      &self.hub,
      &mut self.published,
      socket_gone,
      open,
      free,
      queued,
    )
  }

  fn publish(&mut self) {
    let w = self.show(false);
    let current = self.engine.stats();
    self.hub.stats.publish(&current);
    self.maybe_publish_refusal();
    if let Some(w) = w {
      w.wake();
    }
  }

  /// Aborts the owner synchronously on early drop and answers every waiting handle.
  pub(crate) fn abort_on_drop(&mut self, _close_inbox: bool) {
    self.finish(std::thread::panicking());
  }

  /// Finalizes the owner in the strict five-step order.
  pub(crate) fn finish(&mut self, panicking: bool) {
    if self.flag(FLAG_FINISHED) {
      return;
    }
    self.set_flag(FLAG_FINISHED, true);
    let now = LazyTimer::<U::Runtime>::now();
    self.finish_role(panicking, now);
  }
}

impl<U: Udp, S: Sharing> Owner<Client, U, S> {
  fn handle_client_command(
    &mut self,
    cmd: Command<Client, S>,
    now: Instant,
    lease: &mut ScratchLease,
  ) {
    match cmd {
      Command::Open(open) => {
        self.handle_client_open(*open, now, lease);
      }
      Command::Cancel(reply) => {
        if let Some(key) = self
          .ports
          .as_ref()
          .and_then(|ports| ports.find_by_reply(&reply))
        {
          if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
            port.role.reply = None;
          }
          self.cut_client_port(key, now);
        }
      }
      Command::Room(key) => {
        #[cfg(test)]
        self.hub.room_commands.fetch_add(1, Ordering::AcqRel);
        if let Some(ports) = self.ports.as_mut() {
          if let Some(port) = ports.get_mut(key) {
            port.is_stopped = false;
          }
          ports.mark_news(key);
        }
      }
      Command::Collect(col) => {
        let stream_window = self.client_stream_window();
        let ports = self.ports.get_or_insert_with(|| Box::new(Ports::new()));
        let cut_key = with_wake(lease, |wake| {
          carry_collect(ports, *col, stream_window, now, wake)
        });
        if let Some(key) = cut_key {
          self.cut_client_port(key, now);
        }
      }
      Command::Wrote(key) => {
        #[cfg(all(test, feature = "tokio"))]
        self.hub.wrote_commands.fetch_add(1, Ordering::AcqRel);
        let _ = self.feed_client_port(key, now, lease);
      }
      Command::Datagrams(key) => {
        if let Some(dg) = self
          .ports
          .as_ref()
          .and_then(|p| p.get(key))
          .and_then(|p| p.datagrams.clone())
        {
          flush_outbound_datagrams(key, &dg, &mut self.engine, now);
        }
      }
      Command::Reset(key, code) => {
        let had_tunnel = self
          .ports
          .as_ref()
          .and_then(|p| p.get(key))
          .is_some_and(|p| p.tunnel);
        if had_tunnel {
          if let Some(mut port) = self.ports.as_mut().and_then(|p| p.remove(key)) {
            if let Some(out) = port.out.take() {
              push_or_wake(lease, out.fail());
            }
            if let Some(cell) = port.cell.take()
              && !port.cell_ended
            {
              push_or_wake(
                lease,
                cell.end(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))),
              );
            }
            if let Some(dg) = port.datagrams.take() {
              let (dropped_out, dropped_in, w) = dg.end_both();
              self.engine.note_datagrams_dropped_out(dropped_out);
              self.engine.note_datagrams_dropped_in(dropped_in);
              push_or_wake(lease, w);
            }
            port.reads = false;
          }
          self.engine.reset(now, key, code);
          self.engine.release(now, key);
          self.maybe_shutdown_on_handles_gone(now);
        }
      }
      Command::Released(key, how) => match how {
        HowRead::Whole => {
          if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
            port.reads = false;
          }
          self.settle_client_port(key, now);
        }
        HowRead::Cut => {
          self.cut_client_port(key, now);
        }
        HowRead::Closed => {
          if let Some(mut port) = self.ports.as_mut().and_then(|p| p.remove(key)) {
            if let Some(dg) = port.datagrams.take() {
              flush_outbound_datagrams(key, &dg, &mut self.engine, now);
              let (dropped_out, dropped_in, w) = dg.end_both();
              self.engine.note_datagrams_dropped_out(dropped_out);
              self.engine.note_datagrams_dropped_in(dropped_in);
              push_or_wake(lease, w);
            }
            if let Some(out) = port.out.take() {
              let taken = out.drain_for_close();
              push_or_wake(lease, taken.waker);
              if !taken.data.is_empty() {
                let _ = self.engine.send(now, key, Bytes::from(taken.data));
              }
              let _ = self.engine.finish(now, key, None);
            }
            port.reads = false;
            self.engine.release(now, key);
            self.maybe_shutdown_on_handles_gone(now);
          }
        }
      },
      Command::Shutdown => {
        self.engine.shutdown(now, self.conn);
      }
      #[cfg(feature = "__interop")]
      Command::ForceKeyUpdate => {
        self.engine.force_key_update(self.conn);
      }
      Command::HandlesGone => {
        self.set_flag(FLAG_HANDLES_GONE, true);
        self.maybe_shutdown_on_handles_gone(now);
      }
      #[cfg(test)]
      Command::With(f) => {
        f(&mut self.engine, self.conn, now);
      }
      #[cfg(test)]
      Command::SetObserver(cb) => {
        self.on_event = Some(cb);
      }
      _ => {}
    }
  }

  fn on_client_recv_error(&mut self, err: io::Error, now: Instant) -> bool {
    if quinn_udp::is_msg_size_err(&err) {
      self.consecutive_recv_errors = 0;
      return true;
    }
    if matches!(
      err.kind(),
      io::ErrorKind::ConnectionRefused
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::PermissionDenied
    ) {
      self.consecutive_recv_errors = 0;
      if let Some(peer) = self.peer_addr() {
        self.engine.handle_unreachable(now, peer, Unreachable::Icmp);
      }
      return true;
    }
    self.consecutive_recv_errors = self.consecutive_recv_errors.saturating_add(1);
    if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
      let class = if self.flag(FLAG_WAS_CONNECTED) {
        RetryClass::Unknown
      } else {
        RetryClass::Unprocessed
      };
      let io_err = Error::new(ErrorKind::Io, class).with_source(err);
      self.record_close_error(io_err, false);
      if self.flag(FLAG_IO_ABORTED) {
        self.engine.abort(now, self.conn, Code::INTERNAL_ERROR);
      }
      self.flush_drop_packets(now);
      self.io = None;
      self.staged = None;
      self.set_flag(FLAG_WRITE_BACKOFF, false);
    }
    true
  }

  fn handle_client_event(
    &mut self,
    event: Event,
    now: Instant,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
    lease: &mut ScratchLease,
  ) {
    match &event {
      Event::Connected(id) => {
        self.set_flag(FLAG_WAS_CONNECTED, true);
        if let PollMode::Connecting {
          local_addr,
          peer,
          peer_certificates,
        } = mode
        {
          *connected_info = Some(self.build_connect_info(*id, local_addr, peer, peer_certificates));
        }
      }
      Event::Closed(_id, err) => {
        let stats = self.engine.stats();
        if self.engine.has_leaving_work(self.conn) || stats.queued() > 0 {
          self.set_flag(FLAG_HAD_OPEN_AT_END, true);
        }
        if !self.flag(FLAG_REFUSAL_STORED) {
          self.record_refusal_from_closed(err);
        }
        self.record_close_error(err.clone(), true);
        self.io = None;
        self.staged = None;
        self.set_flag(FLAG_WRITE_BACKOFF, false);
      }
      Event::Head(key) => {
        self.handle_client_head(*key, now, lease);
      }
      Event::Readable(key) => {
        if let Some(ports) = self.ports.as_mut()
          && ports
            .get(*key)
            .is_some_and(|p| p.collecting.is_some() || (!p.is_stopped && !p.cell_ended))
        {
          ports.mark_news(*key);
        }
      }
      Event::Writable(key) => {
        if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(*key)) {
          port.wants = true;
        }
        let _ = self.feed_client_port(*key, now, lease);
      }
      Event::BodyLate(key) => {
        self.handle_client_body_late(*key, now, lease);
      }
      Event::Stopped(key) => {
        if let Some(ports) = self.ports.as_mut() {
          if let Some(port) = ports.get_mut(*key) {
            if let Some(out) = port.out.take() {
              push_or_wake(lease, out.fail());
              // RFC 9297 §2.1 ties datagrams to the sender's half: stopping our send half ends
              // outbound datagrams only while inbound datagrams continue until the peer's half ends.
              if let Some(dg) = port.datagrams.as_deref() {
                dg.set_max(MaySend::Closed);
                let dropped = dg.end_out();
                self.engine.note_datagrams_dropped_out(dropped);
              }
            } else if matches!(port.role.body, PortBody::Tunnel { .. }) {
              // Peer stopped our send half before the 2xx arrived; remember so the tunnel's
              // outbound cell starts failed once created.
              port.wants = false;
            }
          }
          ports.drop_receiver(*key);
        }
        self.settle_client_port(*key, now);
      }
      Event::Datagram(key) => {
        if let Some(dg) = self
          .ports
          .as_ref()
          .and_then(|p| p.get(*key))
          .and_then(|p| p.datagrams.clone())
        {
          with_wake(lease, |wake| {
            drain_engine_datagrams(*key, &dg, &mut self.engine, wake);
          });
        }
      }
      Event::Failed(key) => {
        if matches!(self.engine.stage(self.conn), Stage::Closing | Stage::Closed) {
          self.set_flag(FLAG_HAD_OPEN_AT_END, true);
        }
        self.handle_client_failed(*key, now, lease);
      }
      Event::Sent(_) => {}
    }
    #[cfg(test)]
    if let Some(mut cb) = self.on_event.take() {
      cb(&mut self.engine, &event, now);
      if self.on_event.is_none() {
        self.on_event = Some(cb);
      }
    }
  }

  fn build_connect_info(
    &self,
    id: ConnId,
    local_addr: SocketAddr,
    peer: SocketAddr,
    peer_certificates: bool,
  ) -> Arc<ConnectInfo> {
    let mut local = local_addr;
    let mut info = ConnectInfo::new(Some(peer)).with_version(Some(Version::H3));
    if let Some(view) = self.engine.info(id) {
      if local.ip().is_unspecified()
        && let Some(ip) = view.local_ip()
      {
        local.set_ip(ip);
      }
      if let Some(tls) = view.tls(peer_certificates) {
        info = info.with_tls(Some(tls));
      }
    }
    Arc::new(info.with_local(Some(local)))
  }

  fn observe_client_stage_and_socket(&mut self, lease: &mut ScratchLease) {
    let conn = self.conn;
    let stage = self.engine.stage(conn);
    if matches!(stage, Stage::Closing | Stage::Closed) {
      let stats = self.engine.stats();
      if self.engine.has_leaving_work(conn) || stats.queued() > 0 {
        self.set_flag(FLAG_HAD_OPEN_AT_END, true);
      }
    }
    if stage == Stage::Closing && self.staged.as_ref().is_some_and(|pkt| !pkt.is_close) {
      self.staged = None;
      self.set_flag(FLAG_WRITE_BACKOFF, false);
    }
    if stage == Stage::Closed && self.io.is_some() {
      self.io = None;
      self.staged = None;
      self.set_flag(FLAG_WRITE_BACKOFF, false);
      let w = self.show(false);
      push_or_wake(lease, w);
    }
  }

  /// Records the terminal error of the connection under one rule: an error the engine has
  /// recorded always wins over a socket I/O error.
  fn record_close_error(&mut self, err: Error, from_engine: bool) {
    if from_engine {
      if !self.flag(FLAG_IO_ABORTED) && self.closed.is_none() {
        self.closed = Some(err);
      }
      return;
    }
    // Socket I/O error: preserve any error the engine already recorded when entering Closing.
    if let Some(engine_err) = self
      .conn_id()
      .and_then(|conn| self.engine.closing_error(conn))
      .cloned()
    {
      let stats = self.engine.stats();
      if stats.streams() == 0 && stats.queued() == 0 && self.closed.is_none() {
        self.closed = Some(engine_err);
      }
      return;
    }
    if self.closed.is_none() {
      self.closed = Some(err);
      self.set_flag(FLAG_IO_ABORTED, true);
    }
  }

  fn take_client_ready(
    &mut self,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
  ) -> Option<OwnerDone> {
    match mode {
      PollMode::Connecting { .. } => {
        if let Some(info) = connected_info.take() {
          return Some(OwnerDone::Connected(info));
        }
        #[cfg(test)]
        let fast_close = !self.wait_for_closed_on_connect;
        #[cfg(not(test))]
        let fast_close = true;
        if fast_close
          && !self.flag(FLAG_WAS_CONNECTED)
          && self.closed.is_none()
          && let Some(conn) = self.conn_id()
          && let Some(err) = self.engine.closing_error(conn).cloned()
        {
          let now = LazyTimer::<U::Runtime>::now();
          self.flush_drop_packets(now);
          self.record_close_error(err, true);
          self.io = None;
          self.staged = None;
          self.set_flag(FLAG_WRITE_BACKOFF, false);
        }
        if let Some(err) = self.closed.clone() {
          self.finish(false);
          return Some(OwnerDone::Closed(Err(err)));
        }
        None
      }
      PollMode::Running => {
        let err = self.closed.clone()?;
        self.finish(false);
        if self.flag(FLAG_IO_ABORTED) {
          return Some(OwnerDone::Closed(Err(err)));
        }
        if self.is_clean_client_close(&err) {
          Some(OwnerDone::Closed(Ok(())))
        } else {
          Some(OwnerDone::Closed(Err(err)))
        }
      }
    }
  }

  fn is_clean_client_close(&self, err: &Error) -> bool {
    if !self.flag(FLAG_WAS_CONNECTED) || self.flag(FLAG_HAD_OPEN_AT_END) {
      return false;
    }
    match err.kind() {
      ErrorKind::ShutDown | ErrorKind::Timeout(Phase::Idle) => true,
      ErrorKind::Closed => err.code() == Some(Code::NO_ERROR.get()),
      _ => false,
    }
  }

  /// Writes what the pool reads before answering `reply`.
  fn answer(
    &mut self,
    reply: S::Ref<Reply<OwnerAnswer<S>, S>>,
    value: OwnerAnswer<S>,
    lease: &mut ScratchLease,
  ) {
    // What the pool reads is written before anybody is answered.
    let janitor = self.show(false);
    push_or_wake(lease, janitor);
    push_or_wake(lease, reply.put(value));
  }

  fn flush_drop_packets(&mut self, now: Instant) {
    let Some(io) = self.io.as_ref() else {
      return;
    };
    let mut remaining = MAX_DROP_CLOSE_PACKETS;
    if let Some(staged) = self.staged.take()
      && staged.is_close
      && remaining > 0
    {
      if let Some(seg) = staged.split_size.filter(|&s| s > 0) {
        let mut offset = staged.offset;
        while offset < staged.bytes.len() && remaining > 0 {
          let end = offset.saturating_add(seg).min(staged.bytes.len());
          let Some(chunk) = staged.bytes.get(offset..end) else {
            break;
          };
          let single = quinn_udp::Transmit {
            destination: staged.meta.destination(),
            ecn: staged.meta.ecn().map(engine_ecn_to_udp),
            contents: chunk,
            segment_size: None,
            src_ip: staged.meta.source_ip(),
          };
          let _ = io.try_send(&single);
          remaining = remaining.saturating_sub(1);
          offset = end;
        }
      } else {
        let udp_tx = engine_tx_to_udp(staged.meta, &staged.bytes);
        let _ = io.try_send(&udp_tx);
        remaining = remaining.saturating_sub(1);
      }
    }
    let mut buf = Vec::new();
    for _ in 0..remaining {
      let Some(tx) = self.engine.poll_transmit(now, 1, &mut buf) else {
        break;
      };
      let udp_tx = engine_tx_to_udp(tx, &buf);
      let _ = io.try_send(&udp_tx);
    }
  }

  fn maybe_shutdown_on_handles_gone(&mut self, now: Instant) {
    if self.flag(FLAG_HANDLES_GONE)
      && !self.flag(FLAG_SHUTDOWN_SENT_FOR_HANDLES)
      && self.ports.as_ref().is_none_or(|p| p.is_empty())
      && let Some(conn) = self.conn_id()
    {
      self.set_flag(FLAG_SHUTDOWN_SENT_FOR_HANDLES, true);
      self.engine.shutdown(now, conn);
    }
  }

  fn settle_client_port(&mut self, key: StreamKey, now: Instant) {
    let removed = if let Some(ports) = self.ports.as_mut() {
      let mut reader = EngineBodyReader {
        engine: &mut self.engine,
        now,
      };
      settle_port(ports, key, &mut reader)
    } else {
      false
    };
    if removed {
      self.maybe_shutdown_on_handles_gone(now);
    }
  }

  fn cut_client_port(&mut self, key: StreamKey, now: Instant) {
    let removed = if let Some(ports) = self.ports.as_mut() {
      let mut reader = EngineBodyReader {
        engine: &mut self.engine,
        now,
      };
      cut_port(ports, key, &mut reader)
    } else {
      false
    };
    if removed {
      self.maybe_shutdown_on_handles_gone(now);
    }
  }

  fn finish_client(&mut self, panicking: bool, now: Instant) {
    // Step 1: store refusal, abort (when not panicking), flush at most 2 packets, drop socket.
    if !panicking {
      self.maybe_publish_refusal();
      if !self.flag(FLAG_REFUSAL_STORED) {
        if let Some(closed) = self.closed.clone() {
          self.record_refusal_from_closed(&closed);
        } else {
          self.set_flag(FLAG_REFUSAL_STORED, true);
          self
            .hub
            .store_refusal_once(Error::new(ErrorKind::Closed, RetryClass::Unprocessed));
        }
      }
      if self.closed.is_none() && self.engine.stage(self.conn) != Stage::Closed {
        if let Some(engine_err) = self.engine.closing_error(self.conn).cloned() {
          self.record_close_error(engine_err, true);
        } else {
          self.engine.abort(now, self.conn, Code::NO_ERROR);
        }
        self.flush_drop_packets(now);
      }
    } else if !self.flag(FLAG_REFUSAL_STORED) {
      self.set_flag(FLAG_REFUSAL_STORED, true);
      self
        .hub
        .store_refusal_once(Error::new(ErrorKind::Closed, RetryClass::Unprocessed));
    }
    self.io = None;
    self.staged = None;
    self.set_flag(FLAG_WRITE_BACKOFF, false);

    let mut wake = Vec::new();
    if let Some(w) = self.show(panicking) {
      wake.push(w);
    }
    if !panicking {
      let current = self.engine.stats();
      self.hub.stats.publish(&current);
    }

    #[cfg(fulmar_loom)]
    if loom_fault() == LoomFault::Order {
      self.finish_step4_ports(panicking, now, &mut wake);
    }

    // Step 2: close inbox after the socket is gone; anything left goes behind `self.commands`.
    let rest = self.hub.inbox.close();
    let queued = self.commands.take();

    // Step 3: drain `self.commands` followed by `rest`.
    #[cfg(fulmar_loom)]
    let skip_box = loom_fault() == LoomFault::FinBox;
    #[cfg(not(fulmar_loom))]
    let skip_box = false;

    if !skip_box {
      let refusal_err = self.hub.load_refusal_or_closed();
      let stream_window = self.client_stream_window();
      let mut drain = match queued {
        Some(cmds) => cmds.0,
        None => VecDeque::new(),
      };
      drain.extend(rest);
      while let Some(cmd) = drain.pop_front() {
        match cmd {
          Command::Open(open) => {
            let reply = open.reply.clone();
            let err = if panicking {
              SendError::new(Error::new(ErrorKind::Internal, RetryClass::Unknown), None)
            } else {
              let req = open.into_request();
              SendError::new(refusal_err.clone(), req.map(Box::new))
            };
            if let Some(w) = reply.put(OwnerAnswer::Err(err)) {
              wake.push(w);
            }
          }
          Command::Collect(col) => {
            if panicking {
              if let Some(w) = col
                .reply
                .put(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)))
              {
                wake.push(w);
              }
            } else if let Some(ports) = self.ports.as_mut() {
              if let Some(key) = carry_collect(ports, *col, stream_window, now, &mut wake) {
                let mut reader = EngineBodyReader {
                  engine: &mut self.engine,
                  now,
                };
                cut_port(ports, key, &mut reader);
              }
            } else if let Some(w) = col
              .reply
              .put(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)))
            {
              wake.push(w);
            }
          }
          Command::Cancel(reply) => {
            if let Some(ports) = self.ports.as_mut()
              && let Some(key) = ports.find_by_reply(&reply)
            {
              if let Some(port) = ports.get_mut(key) {
                port.role.reply = None;
              }
              if panicking {
                let _ = ports.remove(key);
              } else {
                let mut reader = EngineBodyReader {
                  engine: &mut self.engine,
                  now,
                };
                cut_port(ports, key, &mut reader);
              }
            }
          }
          Command::Released(key, how) => {
            if let Some(ports) = self.ports.as_mut() {
              if let Some(port) = ports.get_mut(key) {
                port.reads = false;
                if let Some(out) = port.out.take()
                  && let Some(w) = out.fail()
                {
                  wake.push(w);
                }
                if let Some(dg) = port.datagrams.take() {
                  let (dropped_out, dropped_in, w) = dg.end_both();
                  if !panicking {
                    self.engine.note_datagrams_dropped_out(dropped_out);
                    self.engine.note_datagrams_dropped_in(dropped_in);
                  }
                  if let Some(w) = w {
                    wake.push(w);
                  }
                }
              }
              if !panicking {
                let mut reader = EngineBodyReader {
                  engine: &mut self.engine,
                  now,
                };
                match how {
                  HowRead::Whole => {
                    let _ = settle_port(ports, key, &mut reader);
                  }
                  HowRead::Cut | HowRead::Closed => {
                    let _ = cut_port(ports, key, &mut reader);
                  }
                }
              } else if matches!(how, HowRead::Cut | HowRead::Closed) {
                let _ = ports.remove(key);
              }
            }
          }
          _ => {}
        }
      }
    }

    // Step 4: drain every remaining port.
    #[cfg(fulmar_loom)]
    let ran_step4 = loom_fault() == LoomFault::Order;
    #[cfg(not(fulmar_loom))]
    let ran_step4 = false;

    if !ran_step4 {
      self.finish_step4_ports(panicking, now, &mut wake);
    }
    if !panicking {
      let current = self.engine.stats();
      self.hub.stats.publish(&current);
    }

    // Step 5: wake everyone outside any lock.
    for w in wake {
      w.wake();
    }
  }

  fn finish_step4_ports(&mut self, panicking: bool, now: Instant, wake: &mut Vec<Waker>) {
    let Some(mut ports) = self.ports.take() else {
      return;
    };
    let fallback = if panicking {
      Error::new(ErrorKind::Internal, RetryClass::Unknown)
    } else if let Some(closed) = self.closed.as_ref() {
      // If a connection fell behind the wall and took its keys along (`let_go`), the error is
      // `Internal` with the class of `Event::Closed` (and without the request).
      if closed.kind() == ErrorKind::Internal {
        Error::new(ErrorKind::Internal, closed.retry_class())
      } else {
        let mut e = Error::new(closed.kind(), RetryClass::Unknown);
        if let Some(code) = closed.code() {
          e = e.with_code(code);
        }
        e
      }
    } else {
      Error::new(ErrorKind::Closed, RetryClass::Unknown)
    };

    if panicking {
      finish_ports_with::<S, EngineBodyReader<'_, Client>>(&mut ports, None, &fallback, wake);
    } else {
      for key in ports.datagram_keys(None) {
        if let Some(dg) = ports.get(key).and_then(|p| p.datagrams.as_deref()) {
          end_engine_datagrams(key, dg, &mut self.engine, wake);
        }
      }
      let mut reader = EngineBodyReader {
        engine: &mut self.engine,
        now,
      };
      finish_ports_with(&mut ports, Some(&mut reader), &fallback, wake);
    }
  }

  fn record_refusal_from_closed(&mut self, err: &Error) {
    self.set_flag(FLAG_REFUSAL_STORED, true);
    let refusal = if err.code() == Some(Code::VERSION_FALLBACK.get())
      || err.kind() == ErrorKind::OtherVersion
    {
      Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed)
        .with_code(Code::VERSION_FALLBACK.get())
    } else if err.kind() == ErrorKind::ShutDown {
      Error::new(ErrorKind::ShutDown, RetryClass::Unprocessed)
    } else {
      let mut r = Error::new(ErrorKind::Closed, RetryClass::Unprocessed);
      if let Some(code) = err.code() {
        r = r.with_code(code);
      }
      r
    };
    self.hub.store_refusal_once(refusal);
  }

  fn feed_client_port(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) -> bool {
    let has_out = self
      .ports
      .as_ref()
      .and_then(|p| p.get(key))
      .is_some_and(|p| p.out.is_some());
    if has_out {
      let Some(taken) = self
        .ports
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|port| port.out.as_ref().and_then(|out| out.take(port.wants)))
      else {
        return false;
      };
      push_or_wake(lease, taken.waker);
      let mut did = false;
      if !taken.data.is_empty() {
        did = true;
        match self.engine.send(now, key, Bytes::from(taken.data)) {
          Ok(more) => {
            if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
              port.wants = more;
            }
          }
          Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
            if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
              if let Some(out) = port.out.take() {
                push_or_wake(lease, out.fail());
              }
              if let Some(dg) = port.datagrams.as_deref() {
                dg.set_max(MaySend::Closed);
                let dropped = dg.end_out();
                self.engine.note_datagrams_dropped_out(dropped);
              }
            }
            return true;
          }
        }
      }
      if taken.ended {
        did = true;
        let out_dg = self
          .ports
          .as_mut()
          .and_then(|p| p.get_mut(key))
          .and_then(|port| {
            port.out = None;
            port.datagrams.clone()
          });
        if let Some(dg) = out_dg {
          flush_outbound_datagrams(key, &dg, &mut self.engine, now);
          dg.set_max(MaySend::Closed);
          self.engine.note_datagrams_dropped_out(dg.end_out());
        }
        let _ = self.engine.finish(now, key, None);
      }
      return did;
    }

    let mut did = false;
    loop {
      let poll = {
        let Some(ports) = self.ports.as_mut() else {
          break;
        };
        let pulls = ports.pulls_or_init();
        let Some(port) = ports.get_mut(key) else {
          break;
        };
        let Some(receiver) = port.receiver.as_mut() else {
          break;
        };
        let waker = port
          .waker
          .get_or_insert_with(|| make_pull_waker(key, &pulls));
        let mut cx = Context::from_waker(waker);
        if !port.wants {
          match receiver.poll_failed(&mut cx) {
            Poll::Ready(err) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Pending,
          }
        } else {
          receiver.poll_data(&mut cx)
        }
      };

      match poll {
        Poll::Pending => break,
        Poll::Ready(Some(Ok(chunk))) => {
          if chunk.is_empty() {
            continue;
          }
          did = true;
          if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
            port.role.chunk_taken = true;
          }
          match self.engine.send(now, key, chunk) {
            Ok(more) => {
              if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key)) {
                port.wants = more;
              }
            }
            Err(SendRefused::Gone | SendRefused::NotNow | SendRefused::Invalid) => {
              if let Some(ports) = self.ports.as_mut() {
                ports.drop_receiver(key);
              }
              self.settle_client_port(key, now);
              break;
            }
          }
        }
        Poll::Ready(Some(Err(src_err))) => {
          did = true;
          if let Some(ports) = self.ports.as_mut() {
            ports.drop_receiver(key);
          }
          self.engine.reset(now, key, Code::REQUEST_CANCELLED);
          // The head has left, so nothing that a source says about its failure makes the request one
          // that can be sent again.
          let body_err = if src_err.kind() == ErrorKind::BodySource {
            src_err.with_worse_class(RetryClass::Unknown)
          } else {
            Error::new(ErrorKind::BodySource, RetryClass::Unknown).with_source(src_err)
          };
          self.fail_port_body_source(key, body_err, now, lease);
          break;
        }
        Poll::Ready(None) => {
          did = true;
          let trailers = self
            .ports
            .as_mut()
            .and_then(|p| p.get_mut(key))
            .and_then(|port| port.receiver.as_mut())
            .and_then(|rx| rx.trailers());
          if let Some(ports) = self.ports.as_mut() {
            ports.drop_receiver(key);
          }
          if let Err(SendRefused::Invalid) = self.engine.finish(now, key, trailers) {
            self.engine.reset(now, key, Code::REQUEST_CANCELLED);
            let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
            self.fail_port_body_source(key, err, now, lease);
            break;
          }
          self.settle_client_port(key, now);
          break;
        }
      }
    }
    did
  }

  fn fail_port_body_source(
    &mut self,
    key: StreamKey,
    err: Error,
    now: Instant,
    lease: &mut ScratchLease,
  ) {
    let mut reply_to_answer = None;
    let mut waker = None;
    let mut should_settle = false;
    let mut should_cut = false;
    if let Some(ports) = self.ports.as_mut()
      && let Some(port) = ports.get_mut(key)
    {
      if let Some(reply) = port.role.reply.take() {
        reply_to_answer = Some((reply, err));
        should_settle = true;
      } else if let Some(col) = port.collecting.take() {
        waker = col.reply.put(Err(err));
        should_cut = true;
      } else if !port.cell_ended && port.end.is_none() {
        port.end = Some(Err(err));
        port.is_stopped = false;
        ports.mark_news(key);
      }
    }
    if let Some((reply, err)) = reply_to_answer {
      self.answer(reply, OwnerAnswer::Err(SendError::new(err, None)), lease);
    } else {
      push_or_wake(lease, waker);
    }
    if should_cut {
      self.cut_client_port(key, now);
    } else if should_settle {
      self.settle_client_port(key, now);
    }
  }

  fn handle_client_body_late(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) {
    let decision = {
      let Some(port) = self.ports.as_ref().and_then(|p| p.get(key)) else {
        return;
      };
      let Some(limit) = port.body_limit else {
        self.engine.wait_longer(key, now);
        return;
      };
      if let Some(col) = port.collecting.as_ref() {
        if now.saturating_duration_since(col.since) < limit {
          BodyLateAction::WaitLonger(col.since)
        } else {
          BodyLateAction::FailCollector
        }
      } else if let Some(cell) = port.cell.as_ref() {
        match cell.waiting_since() {
          None => BodyLateAction::WaitLonger(now),
          Some(since) if now.saturating_duration_since(since) < limit => {
            BodyLateAction::WaitLonger(since)
          }
          Some(_) => BodyLateAction::FailCell,
        }
      } else {
        BodyLateAction::WaitLonger(now)
      }
    };

    match decision {
      BodyLateAction::WaitLonger(from) => {
        self.engine.wait_longer(key, from);
      }
      BodyLateAction::FailCollector => {
        let err = Error::new(ErrorKind::Timeout(Phase::Body), RetryClass::Unknown);
        let waker = self
          .ports
          .as_mut()
          .and_then(|p| p.get_mut(key))
          .and_then(|port| port.collecting.take())
          .and_then(|col| col.reply.put(Err(err)));
        push_or_wake(lease, waker);
        self.cut_client_port(key, now);
      }
      BodyLateAction::FailCell => {
        let err = Error::new(ErrorKind::Timeout(Phase::Body), RetryClass::Unknown);
        if let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key))
          && let Some(cell) = port.cell.take()
        {
          while !port.arrived.is_empty() {
            match cell.push(&mut port.arrived, 0) {
              Some(pushed) => push_or_wake(lease, pushed.into_waker()),
              None => yield_now(),
            }
          }
          let end = port.end.take().unwrap_or(Err(err));
          port.cell_ended = true;
          push_or_wake(lease, cell.end(end));
        }
        self.cut_client_port(key, now);
      }
    }
  }

  fn handle_client_failed(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) {
    let Some(mut failure) = self.engine.failure(key) else {
      return;
    };
    let err = failure.error().clone();
    let returned_head = failure.take_head();

    let Some(ports) = self.ports.as_mut() else {
      self.engine.release(now, key);
      return;
    };
    if ports.get(key).is_none() {
      // Port was already settled or cut (e.g. local BodySource reset).
      self.engine.release(now, key);
      return;
    }

    // If a reply is still waiting, answer it now (returning the request if the head came back
    // and no chunk was taken) and remove the port.
    let waiting_reply = ports.get(key).is_some_and(|p| p.role.reply.is_some());
    if waiting_reply {
      let to_answer = ports.remove(key).and_then(|mut port| {
        let reply = port.role.reply.take()?;
        let req = returned_head.and_then(|h| port.into_request(h));
        Some((reply, SendError::new(err, req.map(Box::new))))
      });
      self.engine.release(now, key);
      if let Some((reply, send_err)) = to_answer {
        self.answer(reply, OwnerAnswer::Err(send_err), lease);
      }
      self.maybe_shutdown_on_handles_gone(now);
      return;
    }

    // Drop the request receiver so `BodySender::closed` resolves, and fail any tunnel writer.
    let end_dg = if let Some(port) = ports.get_mut(key) {
      if let Some(out) = port.out.take() {
        push_or_wake(lease, out.fail());
      }
      port.datagrams.clone()
    } else {
      None
    };
    ports.drop_receiver(key);

    if let Some(port) = ports.get_mut(key) {
      if let Some(col) = port.collecting.take() {
        let res = match port.end.take() {
          Some(Ok(trailers)) => Ok((col.buf, trailers)),
          Some(Err(prev)) => Err(prev),
          None => Err(err),
        };
        push_or_wake(lease, col.reply.put(res));
      } else if !port.cell_ended && port.end.is_none() {
        port.end = Some(Err(err));
        port.is_stopped = false;
        ports.mark_news(key);
      }
    }
    if let Some(dg) = end_dg {
      with_wake(lease, |wake| {
        end_engine_datagrams(key, &dg, &mut self.engine, wake);
      });
    }
    self.settle_client_port(key, now);
  }

  fn handle_client_open(&mut self, open: Open<S>, now: Instant, lease: &mut ScratchLease) {
    let Open {
      head,
      length,
      body,
      options,
      total,
      reply,
    } = open;

    let (req_length, end) = match &body {
      OpenBody::Known { data, trailers } => (
        BodyLength::Exact(data.len() as u64),
        data.is_empty() && trailers.is_none(),
      ),
      OpenBody::Channel(_) | OpenBody::Pumped(_) => (length, false),
      OpenBody::Tunnel { .. } => (BodyLength::Unknown, false),
    };

    let mut settings = RequestSettings::from(&options);
    if matches!(body, OpenBody::Tunnel { .. }) {
      settings = settings.with_expects_continue(false);
    }
    if let Some(deadline) = total {
      settings = settings.with_deadline(deadline);
    }

    match self
      .engine
      .request(now, self.conn, head, req_length, end, settings)
    {
      Ok(key) => {
        let body_limit = options
          .limit_for(Wait::Body)
          .unwrap_or(self.hub.config.timeouts().body());
        match body {
          OpenBody::Known { data, trailers } => {
            let data_for_engine = data.clone();
            let trailers_for_engine = trailers.clone();
            let port = Port::new(
              reply,
              PortBody::Known { data, trailers },
              None,
              options,
              body_limit,
            );
            self
              .ports
              .get_or_insert_with(|| Box::new(Ports::new()))
              .insert(key, port);
            if !end {
              if !data_for_engine.is_empty() {
                let _ = self.engine.send(now, key, data_for_engine);
              }
              if let Err(SendRefused::Invalid) = self.engine.finish(now, key, trailers_for_engine) {
                self.engine.reset(now, key, Code::REQUEST_CANCELLED);
                let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
                self.fail_port_body_source(key, err, now, lease);
              }
            }
          }
          OpenBody::Channel(rx) => {
            let port = Port::new(reply, PortBody::Channel, Some(rx), options, body_limit);
            self
              .ports
              .get_or_insert_with(|| Box::new(Ports::new()))
              .insert(key, port);
            let _ = self.feed_client_port(key, now, lease);
          }
          OpenBody::Pumped(rx) => {
            let port = Port::new(reply, PortBody::Pumped, Some(rx), options, body_limit);
            self
              .ports
              .get_or_insert_with(|| Box::new(Ports::new()))
              .insert(key, port);
            let _ = self.feed_client_port(key, now, lease);
          }
          OpenBody::Tunnel {
            extended,
            takes_datagrams,
            orig_head,
          } => {
            let port = Port::new(
              reply,
              PortBody::Tunnel {
                extended,
                takes_datagrams,
                orig_head,
              },
              None,
              options,
              body_limit,
            );
            self
              .ports
              .get_or_insert_with(|| Box::new(Ports::new()))
              .insert(key, port);
          }
        }
      }
      Err(refused) => {
        let (err, head) = refused.into_parts();
        let recovered = Open::<S> {
          head,
          length,
          body,
          options,
          total,
          reply: reply.clone(),
        }
        .into_request();
        let send_err = SendError::new(err, recovered.map(Box::new));
        self.answer(reply, OwnerAnswer::Err(send_err), lease);
      }
    }
  }

  fn handle_client_head(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) {
    while let Some(resp) = self.engine.take_response(key) {
      if resp.is_interim() {
        fulmar_trace::debug!(
          status = resp.head().status().code(),
          "received interim HTTP/3 response"
        );
        continue;
      }
      let head = resp.into_head();
      let Some((reply, tunnel_mode)) =
        self
          .ports
          .as_mut()
          .and_then(|p| p.get_mut(key))
          .and_then(|port| {
            // Once the final response head has arrived, the request can never be returned as
            // unprocessed; drop any retained known request body, trailers, or original head.
            let tunnel_mode = match &mut port.role.body {
              PortBody::Known { data, trailers } => {
                *data = Bytes::new();
                *trailers = None;
                None
              }
              PortBody::Tunnel {
                extended,
                takes_datagrams,
                orig_head,
              } => {
                *orig_head = None;
                Some((*extended, *takes_datagrams))
              }
              PortBody::Channel | PortBody::Pumped => None,
            };
            Some((port.role.reply.take()?, tunnel_mode))
          })
      else {
        continue;
      };

      if let Some((extended, takes_datagrams)) = tunnel_mode {
        if head.status().is_success() {
          let body_buffer = self.hub.config.limits().body_buffer();
          let datagram_buffer = self.hub.config.limits().datagram_buffer();
          let mut arrived = VecDeque::new();
          let read_res = self.engine.read_body(now, key, body_buffer, &mut arrived);
          let initial_end = match read_res {
            Ok(BodyRead::End) => Some(Ok(self.engine.take_trailers(key))),
            Ok(BodyRead::More | BodyRead::Wait) => None,
            Err(err) => Some(Err(err)),
          };
          let inbound = InboundCell::<S>::new(body_buffer, self.hub.clock);
          let outbound = OutboundCell::<S>::new();
          let datagrams = (takes_datagrams && datagram_buffer != 0)
            .then(|| TunnelDatagrams::<S>::new(datagram_buffer));
          let mut stopped_early = false;
          if let Some(ports) = self.ports.as_mut() {
            if let Some(port) = ports.get_mut(key) {
              port.datagrams = datagrams.clone();
              if port.wants {
                port.out = Some(outbound.clone());
              } else {
                stopped_early = true;
                push_or_wake(lease, outbound.fail());
              }
              port.arrived.append(&mut arrived);
              port.end = initial_end;
              port.cell = Some(inbound.clone());
              port.reads = true;
              port.tunnel = true;
              port.body_limit = None;
            }
            ports.mark_news(key);
          }
          if let Some(dg) = datagrams.as_deref() {
            with_wake(lease, |wake| {
              drain_engine_datagrams(key, dg, &mut self.engine, wake);
              if stopped_early {
                dg.set_max(MaySend::Closed);
                let dropped = dg.end_out();
                self.engine.note_datagrams_dropped_out(dropped);
              }
            });
          }
          let tunnel = Box::new(TunnelInner::new_client(
            self.hub.clone(),
            key,
            inbound,
            outbound,
            datagrams,
          ));
          self.answer(reply, OwnerAnswer::Tunnel(head, tunnel), lease);
          continue;
        }
        let _ = self.engine.finish(now, key, None);
        if !extended {
          let err = Error::new(ErrorKind::ProxyRefused, RetryClass::Unknown).with_head(head);
          self.answer(reply, OwnerAnswer::Err(SendError::new(err, None)), lease);
          self.settle_client_port(key, now);
          continue;
        }
      }

      let mut first = Vec::new();
      let read_res = self
        .engine
        .read_body_into(now, key, SMALL_BODY_LIMIT, &mut first);
      match read_res {
        Ok(BodyRead::End) if first.len() <= SMALL_BODY_LIMIT => {
          let trailers = self.engine.take_trailers(key).map(Box::new);
          let data = Bytes::from(first);
          self.answer(reply, OwnerAnswer::Full(head, data, trailers), lease);
          self.settle_client_port(key, now);
        }
        other => {
          let body_buffer = self.hub.config.limits().body_buffer();
          let cell = InboundCell::<S>::new(body_buffer, self.hub.clock);
          let content_length = parse_content_length(head.fields().get("content-length"));
          let length = match content_length {
            Some(cl) => BodyLength::Exact(cl),
            None => BodyLength::Unknown,
          };
          let mut arrived = VecDeque::new();
          if !first.is_empty() {
            arrived.push_back(Bytes::from(first));
          }
          let initial_end = match other {
            Ok(BodyRead::End) => Some(Ok(self.engine.take_trailers(key))),
            Ok(BodyRead::More | BodyRead::Wait) => None,
            Err(err) => Some(Err(err)),
          };

          let mut is_stopped = false;
          let mut cell_ended = false;
          if let Some(pushed) = cell.push(&mut arrived, 0) {
            let room = pushed.room();
            push_or_wake(lease, pushed.into_waker());
            if let Some(end) = initial_end {
              push_or_wake(lease, cell.end(end));
              cell_ended = true;
            } else if room == 0 {
              is_stopped = true;
            }
          }

          let received = Box::new(Received::new(self.hub.clone(), key, cell.clone(), length));
          if let Some(ports) = self.ports.as_mut() {
            if let Some(port) = ports.get_mut(key) {
              port.cell = Some(cell);
              port.arrived = arrived;
              port.content_length = content_length;
              port.reads = true;
              port.is_stopped = is_stopped;
              port.cell_ended = cell_ended;
            }
            if !is_stopped && !cell_ended {
              ports.mark_news(key);
            }
          }
          // If the waiter already gave up, `put` drops `OwnerAnswer::Streamed` outside the lock;
          // `Received::drop` pushes `Released(key, Cut)` which the owner processes next round.
          self.answer(reply, OwnerAnswer::Streamed(head, received), lease);
        }
      }
    }
  }

  fn maybe_publish_client_refusal(&mut self) {
    if !self.flag(FLAG_REFUSAL_STORED)
      && let Some(err) = self.engine.refusal(self.conn)
    {
      self.set_flag(FLAG_REFUSAL_STORED, true);
      self.hub.store_refusal_once(err);
    }
  }

  fn client_stream_window(&self) -> usize {
    usize::try_from(self.hub.config.limits().stream_window()).unwrap_or(usize::MAX)
  }
}

/// Role-specific owner hooks separating client and server dispatch without adding client overhead.
pub(crate) trait RoleOwnerOps<Ro: DriverRole<S>, S: Sharing> {
  fn before_round(&mut self);
  fn peek_before_pop(&mut self, now: Instant);
  fn handle_command_role(&mut self, cmd: Command<Ro, S>, now: Instant, lease: &mut ScratchLease);
  fn handle_event_role(
    &mut self,
    event: Event,
    now: Instant,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
    lease: &mut ScratchLease,
  );
  fn on_fill_done(&mut self, key: StreamKey, now: Instant);
  fn on_fill_cut(&mut self, key: StreamKey, now: Instant);
  fn feed_port_role(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) -> bool;
  fn observe_stage_and_socket(&mut self, lease: &mut ScratchLease);
  fn recv_allowed(&mut self, now: Instant) -> bool;
  fn take_foreign(&mut self, now: Instant) -> bool;
  fn pass_on(&mut self, now: Instant);
  fn poll_park_foreign(&self, cx: &mut Context<'_>) -> Poll<()>;
  fn on_recv_error(&mut self, err: io::Error, now: Instant) -> bool;
  fn extra_deadline(&self) -> Option<Instant>;
  fn after_round(&mut self, now: Instant) -> bool;
  fn take_ready_role(
    &mut self,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
  ) -> Option<OwnerDone>;
  fn finish_role(&mut self, panicking: bool, now: Instant);
  fn maybe_publish_refusal(&mut self);
  fn client_pool_numbers(&self) -> (bool, usize, usize);
  fn socket_is_empty_client(&mut self);
}

impl<U: Udp, S: Sharing> RoleOwnerOps<Client, S> for Owner<Client, U, S> {
  fn before_round(&mut self) {}
  fn peek_before_pop(&mut self, _now: Instant) {}

  fn handle_command_role(
    &mut self,
    cmd: Command<Client, S>,
    now: Instant,
    lease: &mut ScratchLease,
  ) {
    self.handle_client_command(cmd, now, lease);
  }

  fn handle_event_role(
    &mut self,
    event: Event,
    now: Instant,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
    lease: &mut ScratchLease,
  ) {
    self.handle_client_event(event, now, mode, connected_info, lease);
  }

  fn on_fill_done(&mut self, key: StreamKey, now: Instant) {
    self.settle_client_port(key, now);
  }

  fn on_fill_cut(&mut self, key: StreamKey, now: Instant) {
    self.cut_client_port(key, now);
  }

  fn feed_port_role(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) -> bool {
    self.feed_client_port(key, now, lease)
  }

  fn observe_stage_and_socket(&mut self, lease: &mut ScratchLease) {
    self.observe_client_stage_and_socket(lease);
  }

  fn recv_allowed(&mut self, _now: Instant) -> bool {
    true
  }

  fn take_foreign(&mut self, _now: Instant) -> bool {
    false
  }

  fn pass_on(&mut self, _now: Instant) {}

  fn poll_park_foreign(&self, _cx: &mut Context<'_>) -> Poll<()> {
    Poll::Pending
  }

  fn on_recv_error(&mut self, err: io::Error, now: Instant) -> bool {
    self.on_client_recv_error(err, now)
  }

  fn extra_deadline(&self) -> Option<Instant> {
    None
  }

  fn after_round(&mut self, _now: Instant) -> bool {
    false
  }

  fn take_ready_role(
    &mut self,
    mode: PollMode,
    connected_info: &mut Option<Arc<ConnectInfo>>,
  ) -> Option<OwnerDone> {
    self.take_client_ready(mode, connected_info)
  }

  fn finish_role(&mut self, panicking: bool, now: Instant) {
    self.finish_client(panicking, now);
  }

  fn maybe_publish_refusal(&mut self) {
    self.maybe_publish_client_refusal();
  }

  fn client_pool_numbers(&self) -> (bool, usize, usize) {
    (
      self.engine.is_open(self.conn),
      self.engine.free_streams(self.conn),
      self.engine.queued(self.conn),
    )
  }

  fn socket_is_empty_client(&mut self) {
    self.engine.socket_is_empty(self.conn);
  }
}

impl<U: Udp, S: Sharing> RoleOwnerOps<Server, S> for Owner<Server, U, S>
where
  Received<Server, S>: Send,
{
  fn before_round(&mut self) {
    date::with_date(|d| self.engine.set_date(*d));
  }

  fn peek_before_pop(&mut self, now: Instant) {
    let Some(key) = self
      .commands
      .as_ref()
      .and_then(|cmds| cmds.0.front())
      .and_then(|cmd| match cmd {
        Command::Collect(col) => Some(col.key),
        _ => None,
      })
    else {
      return;
    };
    #[cfg(test)]
    let panic_on_begin = self.extra.as_mut().is_some_and(|s| {
      let p = s.panic_on_begin;
      s.panic_on_begin = false;
      p
    });
    if let Some(ports) = self.ports.as_mut() {
      let mut ops = EngineServerOps {
        engine: &mut self.engine,
        now,
      };
      served::begin(
        key,
        ports,
        &mut ops,
        #[cfg(test)]
        panic_on_begin,
      );
    }
  }

  fn handle_command_role(
    &mut self,
    cmd: Command<Server, S>,
    now: Instant,
    lease: &mut ScratchLease,
  ) {
    match cmd {
      Command::Respond(cmd) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          with_wake(lease, |wake| served::respond(*cmd, ports, &mut ops, wake));
        }
      }
      Command::Upgrade(cmd) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          with_wake(lease, |wake| served::upgrade(*cmd, ports, &mut ops, wake));
        } else {
          push_or_wake(lease, cmd.out.fail());
          if let Some(dg) = cmd.datagrams {
            let (dropped_out, dropped_in, w) = dg.end_both();
            self.engine.note_datagrams_dropped_out(dropped_out);
            self.engine.note_datagrams_dropped_in(dropped_in);
            push_or_wake(lease, w);
          }
        }
      }
      Command::Wrote(key) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          let _ = with_wake(lease, |wake| served::feed(key, ports, &mut ops, wake));
        }
      }
      Command::Datagrams(key) => {
        if let Some(dg) = self
          .ports
          .as_ref()
          .and_then(|p| p.get(key))
          .and_then(|p| p.datagrams.clone())
        {
          flush_outbound_datagrams(key, &dg, &mut self.engine, now);
        }
      }
      Command::WriterReleased(key) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          served::writer_released(key, ports, &mut ops);
        }
      }
      Command::Unanswered(key) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          with_wake(lease, |wake| served::unanswered(key, ports, &mut ops, wake));
        }
      }
      Command::Reset(key, code) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          with_wake(lease, |wake| {
            served::reset(key, code, ports, &mut ops, wake)
          });
        } else {
          self.engine.reset(now, key, code);
        }
      }
      Command::Inform(cmd) => {
        let (key, head) = *cmd;
        if let Err(why) = self.engine.inform(now, key, &head) {
          fulmar_trace::debug!(?why, "ignored interim HTTP/3 response");
        }
      }
      Command::Begin(key) => {
        #[cfg(test)]
        let panic_on_begin = self.extra.as_mut().is_some_and(|s| {
          let p = s.panic_on_begin;
          s.panic_on_begin = false;
          p
        });
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          served::begin(
            key,
            ports,
            &mut ops,
            #[cfg(test)]
            panic_on_begin,
          );
        }
      }
      Command::Room(key) => {
        #[cfg(test)]
        self.hub.room_commands.fetch_add(1, Ordering::AcqRel);
        if let Some(ports) = self.ports.as_mut() {
          if let Some(port) = ports.get_mut(key) {
            port.is_stopped = false;
          }
          ports.mark_news(key);
        }
      }
      Command::Collect(col) => {
        let key = col.key;
        let stream_window = self.extra.as_ref().map_or(0, |s| s.stream_window);
        let ports = self.ports.get_or_insert_with(|| Box::new(Ports::new()));
        let cut_key = with_wake(lease, |wake| {
          carry_collect(ports, *col, stream_window, now, wake)
        });
        let mut ops = EngineServerOps {
          engine: &mut self.engine,
          now,
        };
        if let Some(ck) = cut_key {
          served::stop_reading_port(ck, ports, &mut ops);
        } else {
          served::settle(key, ports, &mut ops);
        }
      }
      Command::Released(key, how) => {
        if let Some(ports) = self.ports.as_mut() {
          let mut ops = EngineServerOps {
            engine: &mut self.engine,
            now,
          };
          match how {
            HowRead::Whole => {
              if let Some(port) = ports.get_mut(key) {
                port.reads = false;
                port.cell = None;
              }
              served::settle(key, ports, &mut ops);
            }
            HowRead::Cut => {
              served::stop_reading_port(key, ports, &mut ops);
            }
            HowRead::Closed => {
              with_wake(lease, |wake| {
                served::released_closed(key, ports, &mut ops, wake)
              });
            }
          }
        }
      }
      Command::SetLimit(cmd) => {
        let (key, wait, limit) = *cmd;
        if wait == Wait::ResponseHead {
          return;
        }
        if wait == Wait::Body
          && let Some(port) = self.ports.as_mut().and_then(|p| p.get_mut(key))
        {
          port.body_limit = limit;
        }
        self.engine.set_limit_for(now, key, wait, limit);
      }
      Command::SetMaxBody(cmd) => {
        let (key, octets) = *cmd;
        let begun = self
          .ports
          .as_mut()
          .and_then(|p| p.get_mut(key))
          .is_some_and(|port| {
            port.role.max_body = octets;
            port.role.begun
          });
        if begun {
          self.engine.set_max_body(now, key, octets);
        }
      }
      Command::Watch(key, reply) => {
        let fire = match self.ports.as_mut().and_then(|p| p.get_mut(key)) {
          Some(port) if !port.role.failed => {
            port.role.watch = Some(reply);
            None
          }
          _ => Some(reply),
        };
        if let Some(reply) = fire {
          push_or_wake(lease, reply.put(()));
        }
      }
      Command::ShutdownConn(conn) => {
        self.engine.shutdown(now, conn);
      }
      Command::RefuseConn(conn) => {
        self.engine.refuse_conn(now, conn);
      }
      Command::HoldPlace(conn, place) => {
        self.engine.hold_place(now, conn, place);
      }
      Command::ConnAccepted(conn) => {
        self.engine.mark_conn_accepted(conn);
      }
      Command::Stop(cmd) => {
        let (until, reply) = *cmd;
        if let Some(state) = self.extra.as_mut() {
          served::stop(until, reply, state, &mut self.engine, now);
        } else if let Some(reply) = reply {
          push_or_wake(lease, reply.put(()));
        }
      }
      #[cfg(test)]
      Command::With(f) => {
        f(
          &mut self.engine,
          ConnId {
            index: 0,
            generation: 0,
          },
          now,
        );
      }
      #[cfg(test)]
      Command::SetObserver(cb) => {
        self.on_event = Some(cb);
      }
      #[cfg(test)]
      Command::ArmPanicOnBegin => {
        if let Some(state) = self.extra.as_mut() {
          state.panic_on_begin = true;
        }
      }
      _ => {}
    }
  }

  fn handle_event_role(
    &mut self,
    event: Event,
    now: Instant,
    _mode: PollMode,
    _connected_info: &mut Option<Arc<ConnectInfo>>,
    lease: &mut ScratchLease,
  ) {
    if self.extra.is_some() {
      match &event {
        Event::Connected(id) => {
          if let Some(state) = self.extra.as_mut() {
            let place = if state.stopping {
              self.engine.place(*id)
            } else {
              match self.engine.admit_connected(now, *id) {
                Ok(place) => place,
                Err(()) => return,
              }
            };
            let view = self.engine.info(*id);
            let peer = view.as_ref().map(ConnView::remote);
            let local = match view.as_ref().and_then(ConnView::local_ip) {
              Some(ip) => SocketAddr::new(ip, state.local_addr.port()),
              None => state.local_addr,
            };
            let mut info = ConnectInfo::new(peer)
              .with_local(Some(local))
              .with_version(Some(Version::H3));
            if let Some(tls) = view.as_ref().and_then(|v| v.tls(true)) {
              info = info.with_tls(Some(tls));
            }
            let info = Arc::new(info);
            let queue = S::Ref::from(Inbox::new());
            let mut conn_handle =
              ServerConn::new(self.hub.clone(), *id, queue.clone(), Arc::clone(&info))
                .with_place(place);
            state.conns.insert(*id, Conn { queue, info });
            if state.stopping {
              conn_handle.mark_accepted();
              self.engine.mark_conn_accepted(*id);
              drop(conn_handle);
            } else if let Err(err) = state.accepts.push(Next::One(conn_handle), None) {
              self.engine.mark_conn_accepted(*id);
              drop(err);
            }
          }
        }
        Event::Head(key) => {
          let ports = self.ports.get_or_insert_with(|| Box::new(Ports::new()));
          if let Some(state) = self.extra.as_ref() {
            let mut ops = EngineServerOps {
              engine: &mut self.engine,
              now,
            };
            served::head(*key, state, ports, &self.hub, &mut ops);
          }
        }
        Event::Readable(key) => {
          if let Some(ports) = self.ports.as_mut()
            && ports.get(*key).is_some_and(|p| {
              p.role.begun && (p.collecting.is_some() || (!p.is_stopped && !p.cell_ended))
            })
          {
            ports.mark_news(*key);
          }
        }
        Event::Writable(key) => {
          if let Some(ports) = self.ports.as_mut() {
            if let Some(port) = ports.get_mut(*key) {
              port.wants = true;
            }
            let mut ops = EngineServerOps {
              engine: &mut self.engine,
              now,
            };
            let _ = with_wake(lease, |wake| served::feed(*key, ports, &mut ops, wake));
          }
        }
        Event::BodyLate(key) => {
          if let Some(ports) = self.ports.as_mut() {
            let mut ops = EngineServerOps {
              engine: &mut self.engine,
              now,
            };
            with_wake(lease, |wake| {
              served::body_late(*key, now, ports, &mut ops, wake)
            });
          }
        }
        Event::Datagram(key) => {
          if let Some(dg) = self
            .ports
            .as_ref()
            .and_then(|p| p.get(*key))
            .and_then(|p| p.datagrams.clone())
          {
            with_wake(lease, |wake| {
              drain_engine_datagrams(*key, &dg, &mut self.engine, wake);
            });
          }
        }
        Event::Failed(key) => {
          if let Some(ports) = self.ports.as_mut() {
            let mut ops = EngineServerOps {
              engine: &mut self.engine,
              now,
            };
            with_wake(lease, |wake| served::failed(*key, ports, &mut ops, wake));
          }
        }
        Event::Closed(conn, err) => {
          if let Some(ports) = self.ports.as_ref() {
            for key in ports.datagram_keys(Some(*conn)) {
              if let Some(dg) = ports.get(key).and_then(|p| p.datagrams.as_deref()) {
                with_wake(lease, |wake| {
                  end_engine_datagrams(key, dg, &mut self.engine, wake);
                });
              }
            }
          }
          if let Some(state) = self.extra.as_mut() {
            let ports = self.ports.as_deref_mut();
            with_wake(lease, |wake| {
              served::part(*conn, state, ports, err, false, wake)
            });
          }
        }
        Event::Sent(_) | Event::Stopped(_) => {}
      }
    }
    #[cfg(test)]
    if let Some(mut cb) = self.on_event.take() {
      cb(&mut self.engine, &event, now);
      if self.on_event.is_none() {
        self.on_event = Some(cb);
      }
    }
  }

  fn on_fill_done(&mut self, key: StreamKey, now: Instant) {
    if let Some(ports) = self.ports.as_mut() {
      let mut ops = EngineServerOps {
        engine: &mut self.engine,
        now,
      };
      served::settle(key, ports, &mut ops);
    }
  }

  fn on_fill_cut(&mut self, key: StreamKey, now: Instant) {
    if let Some(ports) = self.ports.as_mut() {
      let mut ops = EngineServerOps {
        engine: &mut self.engine,
        now,
      };
      served::stop_reading_port(key, ports, &mut ops);
    }
  }

  fn feed_port_role(&mut self, key: StreamKey, now: Instant, lease: &mut ScratchLease) -> bool {
    let Some(ports) = self.ports.as_mut() else {
      return false;
    };
    let mut ops = EngineServerOps {
      engine: &mut self.engine,
      now,
    };
    with_wake(lease, |wake| served::feed(key, ports, &mut ops, wake))
  }

  fn observe_stage_and_socket(&mut self, _lease: &mut ScratchLease) {}

  fn recv_allowed(&mut self, now: Instant) -> bool {
    if let Some(state) = self.extra.as_mut()
      && let Some(until) = state.deaf
    {
      if until > now {
        return false;
      }
      state.deaf = None;
      self.consecutive_recv_errors = 0;
    }
    true
  }

  fn take_foreign(&mut self, now: Instant) -> bool {
    let Some(state) = self.extra.as_mut() else {
      return false;
    };
    if state.shards.len() <= 1 {
      return false;
    }
    state.passed.clear();
    self.hub.extra.foreign.take(&mut state.passed);
    if state.passed.is_empty() {
      return false;
    }
    for (meta, data) in state.passed.drain(..) {
      self
        .engine
        .handle_datagrams(now, &meta.with_forwarded(true), &data);
    }
    true
  }

  // A datagram for another shard goes there once. Behind each `handle_datagrams` the driver takes
  // what `poll_foreign` gives and pushes it into that shard's own queue for such datagrams, 1,024
  // at most. The other one handles it with `with_forwarded(true)`.
  fn pass_on(&mut self, now: Instant) {
    let Some(state) = self.extra.as_ref() else {
      return;
    };
    if state.shards.len() <= 1 {
      return;
    }
    while let Some((shard, meta, data)) = self.engine.poll_foreign() {
      let Some(target) = state.shards.hub(shard) else {
        self.engine.foreign_lost();
        continue;
      };
      // Full is not closed. If the queue is full, the shard is alive: the datagram is dropped and
      // counted, and QUIC sends it again. It is never handled where it arrived: that engine does
      // not know the ID, would answer with a stateless reset, and end a connection that lives. If
      // the queue is closed the shard has ended, and then this is just what is wanted: its clients
      // hear of it at once.
      match target
        .extra
        .foreign
        .push((meta, data), Some(FOREIGN_INBOX_CAP))
      {
        Ok(()) => {}
        Err(PushError::Full(_)) => {
          self.engine.foreign_lost();
        }
        Err(PushError::Closed((meta, data))) => {
          self
            .engine
            .handle_datagrams(now, &meta.with_forwarded(true), &data);
        }
      }
    }
  }

  fn poll_park_foreign(&self, cx: &mut Context<'_>) -> Poll<()> {
    if self.extra.as_ref().is_some_and(|s| s.shards.len() > 1) {
      self.hub.extra.foreign.poll_park(cx)
    } else {
      Poll::Pending
    }
  }

  fn on_recv_error(&mut self, err: io::Error, now: Instant) -> bool {
    if quinn_udp::is_msg_size_err(&err) {
      self.consecutive_recv_errors = 0;
      return true;
    }
    if matches!(
      err.kind(),
      io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::PermissionDenied
    ) {
      self.consecutive_recv_errors = 0;
      return true;
    }
    self.consecutive_recv_errors = self.consecutive_recv_errors.saturating_add(1);
    if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
      self.consecutive_recv_errors = 0;
      if let Some(state) = self.extra.as_mut() {
        state.deaf = now.checked_add(SERVER_DEAF_DURATION);
      }
      fulmar_trace::warn!(
        kind = ?err.kind(),
        "server UDP receive failed 16 times in a row; pausing receives for 1s"
      );
      return false;
    }
    true
  }

  fn extra_deadline(&self) -> Option<Instant> {
    let state = self.extra.as_ref()?;
    match (state.until, state.deaf) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    }
  }

  fn after_round(&mut self, now: Instant) -> bool {
    let Some(state) = self.extra.as_mut() else {
      return false;
    };
    if self.engine.is_stopping() && !state.stopping {
      let until = self.hub.extra.drain.and_then(|d| now.checked_add(d));
      served::stop(until, None, state, &mut self.engine, now);
    }
    state.until.is_some_and(|at| at <= now) || (state.stopping && self.engine.is_empty())
  }

  fn take_ready_role(
    &mut self,
    _mode: PollMode,
    _connected_info: &mut Option<Arc<ConnectInfo>>,
  ) -> Option<OwnerDone> {
    self
      .flag(FLAG_FINISHED)
      .then_some(OwnerDone::Closed(Ok(())))
  }

  // There is one end, `finish`. The number is written and the socket has gone before the inbox
  // closes, and only then anybody is told. The end of a queue is its last item.
  fn finish_role(&mut self, panicking: bool, now: Instant) {
    // Step 1: publish remaining connection count, abort + flush close packets, drop socket.
    if !panicking {
      let left = usize::try_from(self.engine.stats().connections()).unwrap_or(usize::MAX);
      let unplaced = self.engine.unplaced_connections();
      self.hub.extra.left.store(left, Ordering::Release);
      self
        .hub
        .extra
        .unplaced_left
        .store(unplaced, Ordering::Release);
      self.engine.abort_all(now, Code::NO_ERROR);
      if let Some(io) = self.io.as_ref() {
        let mut buf = Vec::new();
        while let Some(tx) = self.engine.poll_transmit(now, 1, &mut buf) {
          let udp_tx = engine_tx_to_udp(tx, &buf);
          match io.try_send(&udp_tx) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            _ => {}
          }
        }
      }
    } else {
      let left = usize::try_from(self.hub.load_stats().connections()).unwrap_or(usize::MAX);
      self.hub.extra.left.store(left, Ordering::Release);
    }
    self.io = None;
    self.staged = None;
    self.set_flag(FLAG_WRITE_BACKOFF, false);
    let dropped_foreign = self.hub.extra.foreign.close().len();
    let mut final_stats = if !panicking {
      self.engine.stats()
    } else {
      self.hub.load_stats()
    };
    final_stats.foreign_dropped = final_stats
      .foreign_dropped
      .saturating_add(u64::try_from(dropped_foreign).unwrap_or(u64::MAX));
    final_stats.connections = 0;
    final_stats.streams = 0;
    final_stats.queued = 0;
    self.hub.stats.publish(&final_stats);

    // Step 2: close inbox after the socket is gone; anything left goes behind `self.commands`.
    let rest = self.hub.inbox.close();
    let queued = self.commands.take();

    // Step 3: drain `self.commands` followed by `rest`.
    let end_err = if panicking {
      Error::new(ErrorKind::Internal, RetryClass::Unknown)
    } else {
      Error::new(ErrorKind::Closed, RetryClass::Unknown)
    };
    let mut wake = Vec::new();
    let mut drain = match queued {
      Some(cmds) => cmds.0,
      None => VecDeque::new(),
    };
    drain.extend(rest);
    while let Some(cmd) = drain.pop_front() {
      match cmd {
        Command::Stop(stop) => {
          if let Some(reply) = stop.1 {
            if let Some(state) = self.extra.as_mut() {
              state.stops.push(reply);
            } else if let Some(w) = reply.put(()) {
              wake.push(w);
            }
          }
        }
        Command::Watch(_, reply) => {
          if let Some(w) = reply.put(()) {
            wake.push(w);
          }
        }
        Command::Collect(col) => {
          if let Some(w) = col.reply.put(Err(end_err.clone())) {
            wake.push(w);
          }
        }
        Command::Upgrade(up) => {
          if let Some(w) = up.out.fail() {
            wake.push(w);
          }
          if let Some(dg) = up.datagrams {
            let (dropped_out, dropped_in, w) = dg.end_both();
            if !panicking {
              self.engine.note_datagrams_dropped_out(dropped_out);
              self.engine.note_datagrams_dropped_in(dropped_in);
            }
            if let Some(w) = w {
              wake.push(w);
            }
          }
        }
        _ => {}
      }
    }

    // Step 4: part every connection, end `accepts`, and answer all `stops`.
    let mut ports = self.ports.take();
    if !panicking && let Some(ports) = ports.as_ref() {
      for key in ports.datagram_keys(None) {
        if let Some(dg) = ports.get(key).and_then(|p| p.datagrams.as_deref()) {
          end_engine_datagrams(key, dg, &mut self.engine, &mut wake);
        }
      }
    }
    if let Some(state) = self.extra.as_mut() {
      for (conn_id, conn) in state.conns.drain_all() {
        served::part_conn(
          conn_id,
          conn,
          ports.as_deref_mut(),
          &end_err,
          panicking,
          &mut wake,
        );
      }
      if let Some(ports) = ports.as_mut() {
        for (_key, mut port) in ports.drain_all() {
          served::finish_one_port(&mut port, &end_err, panicking, &mut wake);
        }
      }
      if !state.accepts_ended {
        state.accepts_ended = true;
        state.shards.leave(&state.accepts);
      }
      for reply in state.stops.drain(..) {
        if let Some(w) = reply.put(()) {
          wake.push(w);
        }
      }
    }
    if !panicking {
      let mut final_stats = self.engine.stats();
      final_stats.foreign_dropped = final_stats
        .foreign_dropped
        .saturating_add(u64::try_from(dropped_foreign).unwrap_or(u64::MAX));
      final_stats.connections = 0;
      final_stats.streams = 0;
      final_stats.queued = 0;
      self.hub.stats.publish(&final_stats);
    }

    // Step 5: call all collected wakers outside any lock.
    for w in wake {
      w.wake();
    }
  }

  fn maybe_publish_refusal(&mut self) {}

  fn client_pool_numbers(&self) -> (bool, usize, usize) {
    (false, 0, 0)
  }

  fn socket_is_empty_client(&mut self) {}
}

#[cfg(test)]
impl<U: Udp, S: Sharing> Owner<Client, U, S> {
  pub(crate) fn test_disable_write_backoff(&mut self) {
    self.ignore_write_backoff = true;
  }

  pub(crate) fn test_wait_for_closed_on_connect(&mut self) {
    self.wait_for_closed_on_connect = true;
  }

  pub(crate) fn test_prepare_last_fetch_panic(&mut self) {
    let conn = self.conn;
    let now = LazyTimer::<U::Runtime>::now();
    let req = fulmar_proto::Request::new(fulmar_proto::Method::GET, "https://localhost/panic")
      .unwrap()
      .into_parts()
      .0;
    let _ = self.engine.request(
      now,
      conn,
      req,
      fulmar_proto::BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    );
    self
      .engine
      .test_arm_panic(conn, crate::engine::PanicAt::PollTransmit);
  }
}

fn with_wake<R>(lease: &mut ScratchLease, f: impl FnOnce(&mut Vec<Waker>) -> R) -> R {
  if let Some(scratch) = lease.get_mut() {
    f(&mut scratch.wake)
  } else {
    let mut local_wake = Vec::new();
    let out = f(&mut local_wake);
    for w in local_wake {
      w.wake();
    }
    out
  }
}

fn push_or_wake(lease: &mut ScratchLease, waker: Option<Waker>) {
  let Some(waker) = waker else {
    return;
  };
  if let Some(scratch) = lease.get_mut() {
    scratch.wake.push(waker);
  } else {
    waker.wake();
  }
}

fn flush_wakers(scratch: &mut IoScratch) {
  for waker in scratch.wake.drain(..) {
    waker.wake();
  }
}

enum BodyLateAction {
  WaitLonger(Instant),
  FailCollector,
  FailCell,
}

#[derive(Default)]
struct SendPollState {
  blocked: bool,
  believed_writable: bool,
}

struct SendBatchOutcome {
  sent_any: bool,
  blocked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendErrorClass {
  Mtu,
  Icmp,
  Local,
  Other,
}

enum SendStep {
  Sent,
  WouldBlock { sent_any: bool },
  NoSocket,
}

fn udp_ecn_to_engine(ecn: quinn_udp::EcnCodepoint) -> Ecn {
  match ecn {
    quinn_udp::EcnCodepoint::Ect0 => Ecn::Ect0,
    quinn_udp::EcnCodepoint::Ect1 => Ecn::Ect1,
    quinn_udp::EcnCodepoint::Ce => Ecn::Ce,
  }
}

fn engine_ecn_to_udp(ecn: Ecn) -> quinn_udp::EcnCodepoint {
  match ecn {
    Ecn::Ect0 => quinn_udp::EcnCodepoint::Ect0,
    Ecn::Ect1 => quinn_udp::EcnCodepoint::Ect1,
    Ecn::Ce => quinn_udp::EcnCodepoint::Ce,
  }
}

fn udp_meta_to_engine(meta: quinn_udp::RecvMeta) -> RecvMeta {
  let mut out = RecvMeta::new(meta.addr).with_stride(meta.stride);
  if let Some(ip) = meta.dst_ip {
    out = out.with_local_ip(ip);
  }
  if let Some(ecn) = meta.ecn {
    out = out.with_ecn(udp_ecn_to_engine(ecn));
  }
  out
}

fn engine_tx_to_udp<'a>(tx: Transmit, bytes: &'a [u8]) -> quinn_udp::Transmit<'a> {
  quinn_udp::Transmit {
    destination: tx.destination(),
    ecn: tx.ecn().map(engine_ecn_to_udp),
    contents: bytes,
    segment_size: tx.segment_size(),
    src_ip: tx.source_ip(),
  }
}
