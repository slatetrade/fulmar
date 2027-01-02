//! Shared connection state, three-party fan-out waker, and pump for the HTTP/1.1 server driver.

use super::body::{BodyPrefix, CHUNK_BUF, give_back_chunk_buf, lend_chunk_buf};
use crate::{
  driver::{
    output::{Output, StageError},
    sync::{self, AtomicBool, AtomicWaker, Mutex, Ordering},
  },
  engine::{self, Close, FieldList, InputFor, OutError, RequestView, ResponseStart, ServerEvent},
};
use agnostic_net::Net;
use fulmar_net::{LazyTimer, NetStream};
use fulmar_proto::{
  BodyLength, Bytes, ConnectInfo, Error, ErrorKind, Fields, HeadBuilder, InputEnd,
  InvalidFieldKind, InvalidRequestKind, Limit, Limits, Phase, RequestHead, RetryClass, StatusCode,
  Timeouts, date,
};
use h1_proto::{Headers, Target, TunnelWithRefused, grammar::token_list_contains};
use std::{
  alloc::Global,
  fmt,
  sync::Arc,
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

/// Maximum pump rounds in a single poll before yielding back to the executor.
const MAX_ROUNDS: usize = 32;

/// Maximum bytes read into the receive window in one `poll_fill` during a body or drain.
const BODY_READ_ROOM: usize = 64 * 1024;

/// Minimum remaining chunk payload size that reads directly into caller memory
/// when the request body length is unknown.
const DIRECT_CHUNK_MIN: u64 = 16 * 1024;

/// Empty header slice for automatic `100 Continue` during a tunnel upgrade.
const NO_HEADERS: &[(&str, &[u8])] = &[];

/// Initial scratch buffer size for encoding a WebSocket upgrade response (and owed `100 Continue`).
#[cfg(feature = "websocket")]
const WS_INITIAL_ROOM: usize = 16 * 1024;

/// Stack buffer size for prepending `/` to short absolute-target `?query` paths without allocating.
const QUERY_PREFIX_STACK: usize = 256;

/// Private clock abstraction so the core runs on [`LazyTimer`] in production and
/// a deterministic manual clock under `cfg(fulmar_loom)`.
pub(super) trait Clock: Send + 'static {
  fn now(&self) -> Instant;
  fn poll(&mut self, cx: &mut Context<'_>, now: Instant, deadline: Option<Instant>) -> Poll<()>;
}

/// Production [`Clock`] backed by [`LazyTimer`].
pub(super) struct NetClock<N: Net>(LazyTimer<N::Runtime>);

impl<N: Net> NetClock<N> {
  pub(super) const fn new() -> Self {
    Self(LazyTimer::new())
  }
}

impl<N: Net> Clock for NetClock<N> {
  #[inline]
  fn now(&self) -> Instant {
    LazyTimer::<N::Runtime>::now()
  }

  #[inline]
  fn poll(&mut self, cx: &mut Context<'_>, now: Instant, deadline: Option<Instant>) -> Poll<()> {
    self.0.poll(cx, now, deadline)
  }
}

impl<N: Net> fmt::Debug for NetClock<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt(f)
  }
}

/// One of the three parties sharing a server connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Party {
  Loop,
  Reader,
  Writer,
}

impl Party {
  #[inline]
  pub(super) const fn bit(self) -> u8 {
    match self {
      Party::Loop => 1 << 0,
      Party::Reader => 1 << 1,
      Party::Writer => 1 << 2,
    }
  }
}

/// Fan-out waker registering all three parties with one stable socket and timer waker.
///
/// The transport and timer always see a [`Waker`] backed by this struct so a
/// party dropped after polling never strands the other two, and any ready I/O
/// or timer event wakes whichever party is currently waiting.
pub(super) struct FanOut {
  connection: AtomicWaker,
  reader: AtomicWaker,
  writer: AtomicWaker,
}

impl FanOut {
  pub(super) fn new() -> Self {
    Self {
      connection: AtomicWaker::new(),
      reader: AtomicWaker::new(),
      writer: AtomicWaker::new(),
    }
  }

  #[inline]
  pub(super) fn slot(&self, party: Party) -> &AtomicWaker {
    match party {
      Party::Loop => &self.connection,
      Party::Reader => &self.reader,
      Party::Writer => &self.writer,
    }
  }

  #[inline]
  pub(super) fn wake_all(&self) {
    self.connection.wake();
    self.reader.wake();
    self.writer.wake();
  }
}

impl Wake for FanOut {
  fn wake(self: Arc<Self>) {
    self.wake_all();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.wake_all();
  }
}

/// Fault-injection switches compiled only under `cfg(fulmar_loom)` to prove
/// every concurrency rule and wakeup row is necessary.
#[cfg(fulmar_loom)]
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct FaultSwitches {
  pub(super) late_waker: bool,
  pub(super) own_waker: bool,
  pub(super) greedy_handle: bool,
  pub(super) quiet: bool,
  pub(super) no_window_wake: bool,
  pub(super) no_ahead_wake: bool,
  pub(super) drain_unsaid: bool,
  pub(super) no_drop_wake: bool,
  pub(super) no_last_byte_wake: bool,
  pub(super) late_take: bool,
  pub(super) blind_first_read: bool,
  pub(super) early_turn: bool,
}

/// Shared state held behind an [`Arc`] by the connection loop, the active
/// responder/writer, and the active request body.
pub(super) struct Link<T: agnostic_net::TcpStream, C: Clock> {
  pub(super) core: Mutex<Core<T, C>>,
  fan: Arc<FanOut>,
  fan_waker: Waker,
  drive_idle: AtomicBool,
  pub(super) info: Arc<ConnectInfo>,
  #[cfg(fulmar_loom)]
  pub(super) faults: FaultSwitches,
}

impl<T: agnostic_net::TcpStream, C: Clock> Link<T, C> {
  pub(super) fn new(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
  ) -> Arc<Self> {
    Self::build(stream, limits, timeouts, clock, None)
  }

  pub(super) fn new_at(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    accepted_at: Instant,
  ) -> Arc<Self> {
    Self::build(stream, limits, timeouts, clock, Some(accepted_at))
  }

  fn build(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    accepted_at: Option<Instant>,
  ) -> Arc<Self> {
    let info = Arc::clone(stream.info());
    let core = Core::new_at(
      stream,
      limits,
      timeouts,
      clock,
      info.tls().is_some(),
      accepted_at,
    );
    let fan = Arc::new(FanOut::new());
    let fan_waker = Waker::from(Arc::clone(&fan));
    let drive_idle = AtomicBool::new(core.is_drive_idle());
    Arc::new(Self {
      core: Mutex::new(core),
      fan,
      fan_waker,
      drive_idle,
      info,
      #[cfg(fulmar_loom)]
      faults: FaultSwitches::default(),
    })
  }

  #[cfg(all(test, feature = "tokio", fulmar_loom))]
  pub(super) fn with_faults(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    faults: FaultSwitches,
  ) -> Arc<Self> {
    let info = Arc::clone(stream.info());
    let core = Core::new_at(stream, limits, timeouts, clock, info.tls().is_some(), None);
    let fan = Arc::new(FanOut::new());
    let fan_waker = Waker::from(Arc::clone(&fan));
    let drive_idle = AtomicBool::new(core.is_drive_idle());
    Arc::new(Self {
      core: Mutex::new(core),
      fan,
      fan_waker,
      drive_idle,
      info,
      faults,
    })
  }

  #[inline]
  pub(super) fn update_drive_idle(&self, core: &mut Core<T, C>) {
    let idle = core.is_drive_idle();
    if core.last_drive_idle != idle {
      core.last_drive_idle = idle;
      self.drive_idle.store(idle, Ordering::Release);
    }
  }

  #[inline]
  pub(super) fn is_drive_idle(&self) -> bool {
    self.drive_idle.load(Ordering::Acquire)
  }

  #[inline]
  pub(super) fn fan(&self) -> &FanOut {
    &self.fan
  }

  /// Wakes every party selected in `mask`. Must be called after releasing `self.core`.
  #[inline]
  fn wake_by_mask(&self, mask: u8) {
    if mask == 0 {
      return;
    }
    if mask & Party::Loop.bit() != 0 {
      self.fan().slot(Party::Loop).wake();
    }
    if mask & Party::Reader.bit() != 0 {
      self.fan().slot(Party::Reader).wake();
    }
    if mask & Party::Writer.bit() != 0 {
      self.fan().slot(Party::Writer).wake();
    }
  }

  /// Executes the six-step poll protocol for `party`:
  /// 1. Register `cx.waker()` in `fan.slot(party)` (before acquiring the lock).
  /// 2. Lock `core`.
  /// 3. Capture `before`, run `action` and `pump`, capture `after`.
  /// 4. On readiness, take `party`'s waker out under the lock.
  /// 5. Unlock `core`.
  /// 6. Drop any taken waker / closed stream and wake affected parties.
  pub(super) fn poll_party<R>(
    &self,
    party: Party,
    cx: &mut Context<'_>,
    f: impl FnOnce(&mut Core<T, C>, &Waker) -> (Option<R>, Option<NetStream<T>>, bool),
  ) -> Poll<R> {
    #[cfg(fulmar_loom)]
    let late_waker = self.faults.late_waker;
    #[cfg(not(fulmar_loom))]
    let late_waker = false;

    if !late_waker {
      self.fan().slot(party).register_by_ref(cx.waker());
    }

    #[cfg(fulmar_loom)]
    let io_waker = if self.faults.own_waker {
      cx.waker()
    } else {
      &self.fan_waker
    };
    #[cfg(not(fulmar_loom))]
    let io_waker = &self.fan_waker;

    #[cfg(fulmar_loom)]
    let late_take = self.faults.late_take;
    #[cfg(not(fulmar_loom))]
    let late_take = false;

    let bit = party.bit();
    let (ready, wake_mask, taken_waker, drop_io, wake_self) = {
      let mut core = sync::lock(&self.core);
      if !late_waker {
        core.has_waker |= bit;
      }
      let before = if core.any_other_waiting(party) {
        Some(core.levels())
      } else {
        None
      };
      let (ready, drop_io, wake_self) = f(&mut core, io_waker);
      let taken_waker = if ready.is_some() {
        core.waiting &= !bit;
        if !late_take && (core.has_waker & bit) != 0 {
          core.has_waker &= !bit;
          self.fan().slot(party).take()
        } else {
          None
        }
      } else if wake_self {
        core.waiting &= !bit;
        None
      } else {
        core.waiting |= bit;
        if late_waker {
          core.has_waker |= bit;
        }
        None
      };
      self.update_drive_idle(&mut core);
      let wake_mask = if let Some(before) = before {
        let after = core.levels();
        core.take_wakes(
          party,
          before,
          after,
          #[cfg(fulmar_loom)]
          self.faults,
        )
      } else {
        0
      };
      (ready, wake_mask, taken_waker, drop_io, wake_self)
    };

    if ready.is_some() && late_take {
      drop(self.fan().slot(party).take());
    }

    if ready.is_none() && late_waker {
      self.fan().slot(party).register_by_ref(cx.waker());
    }

    let wakes = Wakes {
      link: self,
      mask: wake_mask,
    };
    drop(taken_waker);
    drop(drop_io);
    drop(wakes);
    if wake_self {
      cx.waker().wake_by_ref();
    }

    match ready {
      Some(value) => Poll::Ready(value),
      None => Poll::Pending,
    }
  }

  /// Optimistic variant of [`poll_party`](Self::poll_party) for polls expected
  /// to complete synchronously: locks `core` without registering a waker first,
  /// and falls back to `poll_party` only if `f` returns `None` without `wake_self`.
  pub(super) fn poll_party_try_first<R>(
    &self,
    party: Party,
    cx: &mut Context<'_>,
    mut f: impl FnMut(&mut Core<T, C>, &Waker) -> (Option<R>, Option<NetStream<T>>, bool),
  ) -> Poll<R> {
    #[cfg(fulmar_loom)]
    if self.faults.late_waker || self.faults.late_take {
      return self.poll_party(party, cx, f);
    }

    #[cfg(fulmar_loom)]
    let io_waker = if self.faults.own_waker {
      cx.waker()
    } else {
      &self.fan_waker
    };
    #[cfg(not(fulmar_loom))]
    let io_waker = &self.fan_waker;

    let bit = party.bit();
    let (ready, wake_mask, taken_waker, drop_io, wake_self) = {
      let mut core = sync::lock(&self.core);
      let before = if core.any_other_waiting(party) {
        Some(core.levels())
      } else {
        None
      };
      let (ready, drop_io, wake_self) = f(&mut core, io_waker);
      core.waiting &= !bit;
      let taken_waker = if ready.is_some() && (core.has_waker & bit) != 0 {
        core.has_waker &= !bit;
        self.fan().slot(party).take()
      } else {
        None
      };
      self.update_drive_idle(&mut core);
      let wake_mask = if let Some(before) = before {
        let after = core.levels();
        core.take_wakes(
          party,
          before,
          after,
          #[cfg(fulmar_loom)]
          self.faults,
        )
      } else {
        0
      };
      (ready, wake_mask, taken_waker, drop_io, wake_self)
    };

    let wakes = Wakes {
      link: self,
      mask: wake_mask,
    };
    drop(taken_waker);
    drop(drop_io);
    drop(wakes);
    if wake_self {
      cx.waker().wake_by_ref();
    }

    if let Some(value) = ready {
      return Poll::Ready(value);
    }
    if wake_self {
      return Poll::Pending;
    }
    self.poll_party(party, cx, f)
  }

  /// Runs steps 2 through 6 for a dropped handle or future.
  ///
  /// `act` returns `(should_wake_and_clear, clear_slot, stream_to_drop)`.
  /// Drops any taken waker or aborted stream after unlocking, wakes parties per
  /// the wakeup table, and always wakes the loop when `party == Party::Writer`
  /// so the loop finishes writing or closing what the writer left behind.
  pub(super) fn drop_party(
    &self,
    party: Party,
    act: impl FnOnce(&mut Core<T, C>) -> (bool, bool, Option<NetStream<T>>),
  ) {
    #[cfg(fulmar_loom)]
    let early_turn = self.faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    let bit = party.bit();
    let (wake_mask, taken_waker, drop_io) = {
      let mut core = sync::lock(&self.core);
      let before = if core.any_other_waiting(party) {
        Some(core.levels())
      } else {
        None
      };
      let (active, clear_slot, mut drop_io) = act(&mut core);
      if !active {
        return;
      }
      let now = core.now_monotonic();
      core.settle_turn(now, early_turn);
      if drop_io.is_none() && matches!(core.engine.closing(), Some(Close::Abort)) {
        drop_io = core.take_and_abort();
      }
      let taken_waker = if clear_slot {
        core.waiting &= !bit;
        if (core.has_waker & bit) != 0 {
          core.has_waker &= !bit;
          self.fan().slot(party).take()
        } else {
          None
        }
      } else {
        None
      };
      self.update_drive_idle(&mut core);
      let mut wake_mask = if let Some(before) = before {
        let after = core.levels();
        core.take_wakes(
          party,
          before,
          after,
          #[cfg(fulmar_loom)]
          self.faults,
        )
      } else {
        0
      };
      let loop_bit = Party::Loop.bit();
      if party == Party::Writer && (core.waiting & loop_bit) != 0 {
        core.waiting &= !loop_bit;
        wake_mask |= loop_bit;
      }
      (wake_mask, taken_waker, drop_io)
    };

    #[cfg(fulmar_loom)]
    let wake_mask = if self.faults.no_drop_wake {
      0
    } else {
      wake_mask
    };

    let wakes = Wakes {
      link: self,
      mask: wake_mask,
    };
    drop(taken_waker);
    drop(drop_io);
    drop(wakes);
  }
}

/// Wakes the parties of `mask` when it is dropped, and so also if the transport or a waker that is
/// dropped in front of it panics: the bits of these parties are cleared already, and nobody else
/// would wake them.
struct Wakes<'a, T: agnostic_net::TcpStream, C: Clock> {
  link: &'a Link<T, C>,
  mask: u8,
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for Wakes<'_, T, C> {
  #[inline]
  fn drop(&mut self) {
    self.link.wake_by_mask(self.mask);
  }
}

/// Whose move it is on the connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Turn {
  /// `next_request` may read and parse the next request head.
  Connection,
  /// An exchange is out with the application.
  Out,
  /// The transport was handed to another protocol (`101 Switching Protocols`).
  Gone,
}

/// Lifecycle state of the current exchange's request body.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum BodyState {
  /// No exchange active.
  None,
  /// Request body is still arriving and owned by the reader.
  Comes,
  /// Request body ended cleanly (or the request had no body).
  Ended,
  /// Request body was dropped by the application before ending.
  Abandoned,
  /// Unread request body was detached when the response completed.
  Detached,
  /// Request body failed (timeout, protocol, limit, cut, or dropped responder).
  Failed,
}

/// Lifecycle state of the current exchange's outbound response.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum WriterState {
  /// No exchange active.
  Idle,
  /// Final response head has not been queued yet.
  Owed,
  /// Final response head queued; response body is still being sent.
  Sending,
  /// Final response is completely queued into `output` (or handed over).
  Complete,
}

/// Compact snapshot of connection levels used to compute cross-party wakeups.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Levels {
  turn: Turn,
  writer_done: bool,
  below_mark: bool,
  output_empty: bool,
  ahead_can_read: bool,
  peer_eof: bool,
  /// Nobody reads the body any more: it has failed, or was dropped or detached. If its rest is to
  /// be drained, that is for anybody now. A drain that begins only with the end of the response
  /// needs no level of its own: either the turn comes back with it, or the writer has pumped, and
  /// the fan-out's waker is with the socket.
  body_gone: bool,
  body_comes: bool,
  over: bool,
  came: u64,
  rare: u32,
  closing_state: u8,
  owes_output: bool,
}

/// Snapshot of engine levels used to decide whether a pump round made progress.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PumpAsks {
  input_for: InputFor,
  wants_read: bool,
  owes_output: bool,
  closing: Option<Close>,
  turn: Turn,
}

/// What a pump invocation is trying to accomplish.
pub(super) enum PumpGoal<'a> {
  NextRequest,
  Drive,
  BodyBytes {
    exchange_no: u64,
    to_come: &'a mut BodyLength,
  },
  BodyReusable {
    exchange_no: u64,
    buf: &'a mut Option<Arc<[u8]>>,
    to_come: &'a mut BodyLength,
  },
  BodyDirect {
    exchange_no: u64,
    into: &'a mut [u8],
    to_come: &'a mut BodyLength,
  },
  WriteRoom,
  WriteFlush,
  WriteOnce,
  PeerClosed,
  UpgradeFlush,
}

/// Control action produced while advancing [`Core::body_prefix`].
enum PrefixAction {
  Return(PumpOutcome),
  Continue,
  Moved,
  Idle,
}

/// Result of one [`Core::pump`] call.
pub(super) enum PumpOutcome {
  Pending,
  Request {
    head: RequestHead,
    exchange_no: u64,
    body_len: BodyLength,
    has_body: bool,
  },
  ConnOver(Option<Error>),
  DriveDone,
  BodyBytes(Bytes),
  BodyDirect(usize),
  BodyEnd,
  BodyErr(Error),
  WriteReady,
  WriteErr(Error),
  PeerClosed,
}

/// Mutable state of one HTTP/1.1 server connection protected by [`Link::core`].
pub(super) struct Core<T: agnostic_net::TcpStream, C: Clock> {
  pub(super) engine: engine::ServerConnection,
  pub(super) io: Option<NetStream<T>>,
  pub(super) output: Output,
  pub(super) clock: C,
  pub(super) last_now: Instant,
  pub(super) turn: Turn,
  pub(super) exchange_no: u64,
  pub(super) body_state: BodyState,
  pub(super) writer_state: WriterState,
  pub(super) lent: usize,
  pub(super) body_prefix: Option<BodyPrefix>,
  pub(super) max_head_bytes: usize,
  pub(super) send_high_water: usize,
  pub(super) default_write_timeout: Option<Duration>,
  pub(super) write_timeout: Option<Duration>,
  pub(super) write_wait_deadline: Option<Instant>,
  pub(super) came: u64,
  pub(super) rare: u32,
  pub(super) conn_error: Option<Error>,
  pub(super) body_error: Option<Error>,
  pub(super) write_error: Option<Error>,
  pub(super) body_trailers: Option<Box<Fields>>,
  #[cfg(feature = "websocket")]
  pub(super) offer: Option<Box<h1_proto::OwnedHead>>,
  pub(super) is_tls: bool,
  pub(super) unflushed: bool,
  pub(super) body_begun: bool,
  pub(super) writer_done: bool,
  pub(super) req_is_head: bool,
  pub(super) peer_closed_waiter: bool,
  pub(super) peer_eof: bool,
  pub(super) closed: bool,
  pub(super) io_failed: bool,
  pub(super) staged_shut: bool,
  pub(super) now_checked_unread: bool,
  pub(super) now_shutting_down: bool,
  pub(super) head_bytes_seen: bool,
  pub(super) conn_error_taken: bool,
  pub(super) last_drive_idle: bool,
  pub(super) waiting: u8,
  pub(super) has_waker: u8,
}

impl<T: agnostic_net::TcpStream, C: Clock> Core<T, C> {
  fn new_at(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    is_tls: bool,
    accepted_at: Option<Instant>,
  ) -> Self {
    let now = clock.now();
    let started = accepted_at.map_or(now, |at| at.min(now));
    Self {
      engine: engine::ServerConnection::new(limits, timeouts, started),
      io: Some(stream),
      output: Output::new(),
      clock,
      last_now: now,
      turn: Turn::Connection,
      exchange_no: 0,
      body_state: BodyState::None,
      writer_state: WriterState::Idle,
      lent: 0,
      body_prefix: None,
      max_head_bytes: limits.max_head_bytes().max(1),
      send_high_water: limits.send_high_water().max(1),
      default_write_timeout: timeouts.write(),
      write_timeout: timeouts.write(),
      write_wait_deadline: None,
      came: 0,
      rare: 0,
      conn_error: None,
      body_error: None,
      write_error: None,
      body_trailers: None,
      #[cfg(feature = "websocket")]
      offer: None,
      is_tls,
      unflushed: false,
      body_begun: false,
      writer_done: true,
      req_is_head: false,
      peer_closed_waiter: false,
      peer_eof: false,
      closed: false,
      io_failed: false,
      staged_shut: false,
      now_checked_unread: false,
      now_shutting_down: false,
      head_bytes_seen: false,
      conn_error_taken: false,
      last_drive_idle: true,
      waiting: 0,
      has_waker: 0,
    }
  }

  /// Whether any party other than `me` is currently waiting for a wakeup.
  #[inline]
  pub(super) fn any_other_waiting(&self, me: Party) -> bool {
    (self.waiting & !me.bit()) != 0
  }

  /// Computes which waiting parties other than `me` must be woken after
  /// releasing `core`, clearing their `waiting` flags in place.
  pub(super) fn take_wakes(
    &mut self,
    me: Party,
    before: Levels,
    after: Levels,
    #[cfg(fulmar_loom)] faults: FaultSwitches,
  ) -> u8 {
    #[cfg(fulmar_loom)]
    if faults.quiet {
      return 0;
    }

    let last_byte = !before.output_empty && after.output_empty;
    #[cfg(fulmar_loom)]
    let last_byte = last_byte && !faults.no_last_byte_wake;

    let body_gone = before.body_gone != after.body_gone;
    #[cfg(fulmar_loom)]
    let body_gone = body_gone && !faults.drain_unsaid;

    let rare_changed = before.turn != after.turn
      || before.writer_done != after.writer_done
      || before.peer_eof != after.peer_eof
      || before.over != after.over
      || before.rare != after.rare
      || before.closing_state != after.closing_state
      || before.owes_output != after.owes_output
      || last_byte
      || body_gone;

    if rare_changed {
      let mask = self.waiting & !me.bit();
      self.waiting &= !mask;
      return mask;
    }

    let mut mask = 0u8;

    // Frequent wakeup 1: `peer_closed` read body bytes into the window.
    let window_grew = after.came != before.came && after.body_comes && me != Party::Reader;
    #[cfg(fulmar_loom)]
    let window_grew = window_grew && !faults.no_window_wake;
    let reader = Party::Reader.bit();
    if window_grew && (self.waiting & reader) != 0 {
      self.waiting &= !reader;
      mask |= reader;
    }

    // Frequent wakeup 2: output fell below the high-water mark.
    let below_mark = !before.below_mark && after.below_mark && me != Party::Writer;

    // Frequent wakeup 3: a `peer_closed` future is waiting and less than one
    // head's worth remains unread in the window again.
    let ahead_again = !before.ahead_can_read && after.ahead_can_read && me != Party::Writer;
    #[cfg(fulmar_loom)]
    let ahead_again = ahead_again && !faults.no_ahead_wake;
    let writer = Party::Writer.bit();
    if (below_mark || ahead_again) && (self.waiting & writer) != 0 {
      self.waiting &= !writer;
      mask |= writer;
    }

    mask
  }

  /// Current monotonic time from the connection's clock.
  #[inline]
  pub(super) fn now_monotonic(&mut self) -> Instant {
    let now = self.clock.now();
    if now > self.last_now {
      self.last_now = now;
    }
    self.last_now
  }

  /// Total bytes waiting in `output` plus sealed bytes waiting inside `io`.
  #[inline]
  pub(super) fn output_waiting_bytes(&self) -> usize {
    let in_stream = self.io.as_ref().map_or(0, NetStream::waiting);
    self.output.len().saturating_add(in_stream)
  }

  /// Whether `PumpGoal::Drive` has no work left for this connection.
  #[inline]
  pub(super) fn is_drive_idle(&self) -> bool {
    self.closed
      || (self.turn != Turn::Out
        && self.engine.input_for() != InputFor::Drain
        && self.output_empty()
        && !self.engine.owes_output())
  }

  /// Whether no outbound bytes still wait to be written, or the transport has
  /// already failed and cannot accept further writes.
  #[inline]
  pub(super) fn output_empty(&self) -> bool {
    self.io_failed
      || (self.output.is_empty()
        && !self.unflushed
        && self.io.as_ref().is_none_or(|io| io.waiting() == 0))
  }

  /// Number of unconsumed plaintext bytes currently buffered in `io`.
  #[inline]
  fn window_len(&mut self) -> usize {
    self
      .io
      .as_mut()
      .map_or(0, |io| io.filled().len())
      .saturating_add(self.body_prefix.as_ref().map_or(0, BodyPrefix::remaining))
  }

  /// Captures the current level snapshot for cross-party wakeup comparisons.
  pub(super) fn levels(&mut self) -> Levels {
    let window_len = self.window_len();
    let closing_state = match self.engine.closing() {
      None => 0,
      Some(Close::Staged) => 1,
      Some(Close::Now | Close::Abort) => 2,
    };
    Levels {
      turn: self.turn,
      writer_done: self.writer_done,
      below_mark: self.output_waiting_bytes() < self.send_high_water,
      output_empty: self.output_empty(),
      ahead_can_read: self.peer_closed_waiter
        && !self.peer_eof
        && !self.closed
        && window_len < self.max_head_bytes,
      peer_eof: self.peer_eof,
      body_gone: matches!(
        self.body_state,
        BodyState::Failed | BodyState::Detached | BodyState::Abandoned
      ),
      body_comes: self.body_state == BodyState::Comes,
      over: self.closed || self.turn == Turn::Gone,
      came: self.came,
      rare: self.rare,
      closing_state,
      owes_output: self.engine.owes_output(),
    }
  }

  #[inline]
  fn asks(&self) -> PumpAsks {
    PumpAsks {
      input_for: self.engine.input_for(),
      wants_read: self.engine.wants_read(),
      owes_output: self.engine.owes_output(),
      closing: self.engine.closing(),
      turn: self.turn,
    }
  }

  /// Settles both receive and staging windows before leaving a poll.
  pub(super) fn settle_windows(&mut self) {
    self.output.settle();
    if let Some(io) = self.io.as_mut() {
      io.settle();
    }
  }

  /// Records the first connection-level error to be returned by `next_request`
  /// once any refusal has been sent and the connection has closed.
  pub(super) fn record_conn_error(&mut self, err: Error) {
    if self.conn_error.is_none() {
      self.conn_error = Some(err);
    }
  }

  /// Fails an active request body with `err` if it has not already ended or failed.
  pub(super) fn fail_active_body(&mut self, err: Error) {
    if self.body_state == BodyState::Comes {
      self.body_state = BodyState::Failed;
      if self.body_error.is_none() {
        self.body_error = Some(err);
      }
    }
  }

  /// Consumes any lent body bytes from `io` so the receive window remains
  /// aligned with `h1-proto`'s byte position after an abandon or detach.
  pub(super) fn consume_lent(&mut self) {
    if self.lent > 0 {
      if let Some(io) = self.io.as_mut() {
        let n = self.lent.min(io.filled().len());
        io.consume(n);
      }
      self.lent = 0;
    }
  }

  /// Detaches an unread request body once the response is complete.
  ///
  /// Call it in the critical section in which the engine has completed the response: from then on
  /// the engine drains a body that nobody has begun to read, and a first read would wait for it.
  pub(super) fn detach_unread_body(&mut self, now: Instant) {
    if self.body_state == BodyState::Comes && !self.body_begun {
      self.consume_lent();
      self.body_state = BodyState::Detached;
      self.engine.abandon_body(now);
    }
  }

  /// Evaluates whether the turn returns from `Out` to `Connection`.
  ///
  /// The turn returns only when three conditions hold:
  /// 1. All response output has been written and flushed to the socket;
  /// 2. The writer has finished or been dropped;
  /// 3. The request body has ended, been abandoned, detached, or failed.
  pub(super) fn settle_turn(&mut self, now: Instant, early_turn: bool) {
    if self.turn != Turn::Out {
      return;
    }
    if self.body_state == BodyState::Comes
      && !self.body_begun
      && self.writer_state == WriterState::Complete
    {
      self.detach_unread_body(now);
    }
    let response_done =
      self.writer_state == WriterState::Complete || self.engine.closing().is_some() || self.closed;
    let body_done = self.body_state != BodyState::Comes;
    let output_done = self.output_empty() || early_turn;
    let writer_finished = self.writer_done || early_turn;
    if response_done && output_done && writer_finished && body_done {
      self.turn = Turn::Connection;
      self.head_bytes_seen = false;
      #[cfg(feature = "websocket")]
      {
        self.offer = None;
      }
    }
  }

  /// Notes transport EOF from `io` and forwards it to the engine.
  fn note_peer_eof(&mut self, now: Instant, end: InputEnd) {
    self.peer_eof = true;
    self.engine.handle_eof(now, end);
  }

  /// Handles an unrecoverable transport I/O error.
  fn fail(&mut self, now: Instant, err: Error, suppress_conn_error: bool) {
    let idle = self.turn == Turn::Connection
      && !self.head_bytes_seen
      && self.output_empty()
      && !self.engine.owes_output();
    self.engine.handle_failed(now);
    self.output.clear();
    self.unflushed = false;
    self.io_failed = true;
    #[cfg(feature = "websocket")]
    {
      self.offer = None;
    }
    self.rare = self.rare.wrapping_add(1);
    if self.write_error.is_none() {
      self.write_error = Some(err.clone());
    }
    if !idle && !suppress_conn_error {
      self.record_conn_error(err.clone());
    }
    self.fail_active_body(err);
  }

  /// Takes `io` out of the core and marks it aborted so the caller can drop it
  /// after releasing the mutex.
  pub(super) fn take_and_abort(&mut self) -> Option<NetStream<T>> {
    self.output.clear();
    self.unflushed = false;
    self.lent = 0;
    self.body_prefix = None;
    self.write_wait_deadline = None;
    self.closed = true;
    #[cfg(feature = "websocket")]
    {
      self.offer = None;
    }
    self.rare = self.rare.wrapping_add(1);
    self.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    let mut io = self.io.take();
    if let Some(stream) = io.as_mut() {
      stream.abort();
    }
    io
  }

  /// Arms the driver-owned write wait deadline on the first `Pending` of a
  /// `Close::Now` shutdown or an upgrade `101` flush.
  fn arm_write_wait_deadline(&mut self, now: Instant) {
    if self.write_wait_deadline.is_none()
      && let Some(limit) = self.write_timeout
    {
      self.write_wait_deadline = now.checked_add(limit);
    }
  }

  /// Whether a streaming writer for `exchange_no` can no longer write because the connection
  /// closed, hit an I/O failure, reached [`Turn::Gone`], or moved on to another exchange.
  pub(super) fn is_writer_gone(&self, exchange_no: u64) -> bool {
    self.closed || self.io_failed || self.turn == Turn::Gone || self.exchange_no != exchange_no
  }

  /// Error reported to a writer when the connection is closed or failed.
  pub(super) fn write_error_or_closed(&self) -> Error {
    if let Some(err) = &self.write_error {
      return err.clone();
    }
    if let Some(err) = &self.conn_error
      && matches!(err.kind(), ErrorKind::Timeout(Phase::Write))
    {
      return err.clone();
    }
    Error::new(ErrorKind::Closed, RetryClass::Unknown)
  }

  /// Handles an expired engine clock reported by `engine.handle_timeout`.
  fn on_timeout(&mut self, phase: Phase) {
    self.rare = self.rare.wrapping_add(1);
    match phase {
      Phase::Write => {
        let err = Error::new(ErrorKind::Timeout(Phase::Write), RetryClass::Unknown);
        if self.write_error.is_none() {
          self.write_error = Some(err.clone());
        }
        self.record_conn_error(err.clone());
        self.fail_active_body(err);
      }
      Phase::RequestHead => {
        // Half-head timeout queues a 408 refusal; an idle connection that never
        // sent a byte closes without a refusal and without a fault.
        if self.engine.owes_output() {
          self.record_conn_error(Error::new(
            ErrorKind::Timeout(Phase::RequestHead),
            RetryClass::Unknown,
          ));
        }
      }
      Phase::Body => {
        if self.turn == Turn::Out && self.body_state == BodyState::Comes {
          let err = Error::new(ErrorKind::Timeout(Phase::Body), RetryClass::Unknown);
          self.fail_active_body(err.clone());
          self.record_conn_error(err);
        }
      }
      Phase::Idle | Phase::Linger => {}
      _ => {}
    }
  }

  /// Drives output, closing, input, and deadlines under the lock for `party`.
  ///
  /// Returns `(outcome, stream_to_drop_after_unlock, wake_self_after_unlock)`.
  pub(super) fn pump(
    &mut self,
    party: Party,
    waker: &Waker,
    mut goal: PumpGoal<'_>,
    #[cfg(fulmar_loom)] faults: FaultSwitches,
  ) -> (PumpOutcome, Option<NetStream<T>>, bool) {
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    #[cfg(fulmar_loom)]
    let greedy_handle = faults.greedy_handle;
    #[cfg(not(fulmar_loom))]
    let greedy_handle = false;

    let now = self.now_monotonic();
    let mut io_cx = Context::from_waker(waker);
    let mut drop_io: Option<NetStream<T>> = None;

    if let PumpGoal::BodyBytes { exchange_no, .. }
    | PumpGoal::BodyReusable { exchange_no, .. }
    | PumpGoal::BodyDirect { exchange_no, .. } = &goal
      && *exchange_no == self.exchange_no
      && self.body_state == BodyState::Comes
    {
      self.engine.want_body(now);
    }

    for _ in 0..MAX_ROUNDS {
      // Check whether `party` already has what it is waiting for.
      if let Some(outcome) = self.check_goal(&mut goal, now, early_turn) {
        self.settle_windows();
        return (outcome, drop_io, false);
      }

      if self.closed || self.turn == Turn::Gone {
        self.settle_windows();
        return (PumpOutcome::Pending, drop_io, false);
      }

      let asks_before = self.asks();
      let mut moved = false;
      let mut blocked = false;

      // 1. Output: encode any owed automatic message, then write and flush.
      if self.engine.owes_output() {
        let res = date::with_date(|d| {
          self
            .output
            .write_with(|buf| self.engine.transmit(now, d, buf))
        });
        match res {
          Ok(()) => {
            moved = true;
          }
          Err(_) => {
            self.fail(
              now,
              Error::new(ErrorKind::Internal, RetryClass::Unknown),
              false,
            );
            moved = true;
          }
        }
      }

      if !self.io_failed
        && let Some(io) = self.io.as_mut()
        && (!self.output.is_empty() || self.unflushed || io.waiting() > 0)
      {
        let wire_before = io.progress().wire();
        let mut write_err: Option<Error> = None;

        if !self.output.is_empty() {
          match self.output.poll_write(io, &mut io_cx) {
            Poll::Pending => {}
            Poll::Ready(Ok(n)) => {
              if n > 0 {
                self.unflushed = true;
                moved = true;
              }
            }
            Poll::Ready(Err(err)) => {
              write_err = Some(err);
            }
          }
        }

        if write_err.is_none() && (self.unflushed || io.waiting() > 0) {
          match io.poll_flush(&mut io_cx) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {
              if self.unflushed {
                self.unflushed = false;
                moved = true;
              }
            }
            Poll::Ready(Err(err)) => {
              write_err = Some(err);
            }
          }
        }

        let sent =
          usize::try_from(io.progress().wire().saturating_sub(wire_before)).unwrap_or(usize::MAX);
        if sent > 0 {
          moved = true;
        }
        let left = self.output.len().saturating_add(io.waiting());
        let engine_left = if left == 0 && self.unflushed { 1 } else { left };
        self.engine.handle_sent(now, sent, engine_left);

        if let Some(err) = write_err {
          self.fail(now, err, false);
          moved = true;
        } else if matches!(goal, PumpGoal::UpgradeFlush) {
          if self.output_empty() {
            self.write_wait_deadline = None;
          } else if sent > 0 {
            self.write_wait_deadline = self.write_timeout.and_then(|d| now.checked_add(d));
          } else {
            self.arm_write_wait_deadline(now);
          }
        }
      }

      // 2. Closing: anyone aborts; only the loop runs Now or Staged close.
      let closing = self.engine.closing();
      if closing == Some(Close::Abort) {
        if drop_io.is_none() {
          drop_io = self.take_and_abort();
        }
        self.settle_turn(now, early_turn);
        continue;
      }

      if party == Party::Loop && self.output_empty() {
        match closing {
          Some(Close::Now) => {
            if self.body_state == BodyState::Comes {
              self.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
            }
            if !self.now_checked_unread
              && !self.io_failed
              && !self.peer_eof
              && !self.now_shutting_down
            {
              self.now_checked_unread = true;
              let mut switched_to_staged = false;
              if let Some(prefix) = self.body_prefix.as_ref() {
                let _ = self.engine.handle(now, prefix.as_slice());
                if self.engine.closing() != Some(Close::Now) {
                  switched_to_staged = true;
                }
              } else if let Some(io) = self.io.as_mut() {
                if io.filled().is_empty() {
                  let noop = Waker::noop();
                  let mut ncx = Context::from_waker(noop);
                  let room = self.max_head_bytes.max(1);
                  match io.poll_fill(&mut ncx, room) {
                    Poll::Ready(Ok(0)) => {
                      let end = io.input_end().unwrap_or(InputEnd::Clean);
                      self.note_peer_eof(now, end);
                    }
                    Poll::Ready(Ok(n)) => {
                      self.came = self
                        .came
                        .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    }
                    Poll::Ready(Err(err)) => {
                      self.fail(now, err, true);
                    }
                    Poll::Pending => {}
                  }
                }
                if !self.peer_eof
                  && !self.io_failed
                  && let Some(io) = self.io.as_mut()
                  && !io.filled().is_empty()
                {
                  let _ = self.engine.handle(now, io.filled());
                  if self.engine.closing() != Some(Close::Now) {
                    switched_to_staged = true;
                  }
                }
              }
              if switched_to_staged {
                continue;
              }
            }

            if self.engine.closing() == Some(Close::Now) {
              if self.io_failed {
                if drop_io.is_none() {
                  drop_io = self.io.take();
                }
                self.lent = 0;
                self.body_prefix = None;
                self.write_wait_deadline = None;
                self.closed = true;
                self.rare = self.rare.wrapping_add(1);
                self.settle_turn(now, early_turn);
                continue;
              }
              self.now_shutting_down = true;
              let shut_ready = self
                .io
                .as_mut()
                .is_none_or(|io| io.poll_shutdown(&mut io_cx).is_ready());
              if shut_ready {
                if drop_io.is_none() {
                  drop_io = self.io.take();
                }
                self.lent = 0;
                self.body_prefix = None;
                self.write_wait_deadline = None;
                self.closed = true;
                self.rare = self.rare.wrapping_add(1);
                self.settle_turn(now, early_turn);
                continue;
              }
              self.arm_write_wait_deadline(now);
            }
          }
          Some(Close::Staged) => {
            if !self.staged_shut {
              let shut_res = self.io.as_mut().map(|io| io.poll_shutdown(&mut io_cx));
              match shut_res {
                None | Some(Poll::Ready(Ok(()))) => {
                  self.staged_shut = true;
                  moved = true;
                }
                Some(Poll::Ready(Err(err))) => {
                  self.fail(now, err, true);
                  continue;
                }
                Some(Poll::Pending) => {}
              }
            }

            // `poll_discard` only runs once `poll_shutdown` has completed.
            if self.staged_shut {
              if self.lent > 0 {
                self.lent = 0;
              }
              if self.body_state == BodyState::Comes {
                self.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
              }
              if self.engine.wants_read() {
                if let Some(prefix) = self.body_prefix.take() {
                  let n = prefix.remaining();
                  drop(prefix);
                  if n > 0 {
                    self.engine.handle_discarded(n);
                    moved = true;
                  }
                } else {
                  let discard_res = self.io.as_mut().map(|io| io.poll_discard(&mut io_cx));
                  match discard_res {
                    Some(Poll::Ready(Ok(0))) => {
                      let end = self
                        .io
                        .as_ref()
                        .and_then(NetStream::input_end)
                        .unwrap_or(InputEnd::Clean);
                      self.note_peer_eof(now, end);
                      moved = true;
                    }
                    Some(Poll::Ready(Ok(n))) => {
                      self.engine.handle_discarded(n);
                      moved = true;
                    }
                    Some(Poll::Ready(Err(err))) => {
                      self.fail(now, err, true);
                      moved = true;
                    }
                    None | Some(Poll::Pending) => {}
                  }
                }
              }
            }
          }
          Some(Close::Abort) | None => {}
        }
      }

      // 3. Input: only the owning party (or anyone during `Drain`) calls `handle`,
      // and only when `lent == 0`. `peer_closed` reads ahead without calling `handle`
      // even while `lent > 0`.
      if self.engine.closing().is_none() && self.io.is_some() {
        let input_for = self.engine.input_for();
        let is_drive = matches!(goal, PumpGoal::Drive);
        let mine = self.lent == 0
          && if greedy_handle {
            input_for != InputFor::Nobody
          } else {
            match input_for {
              InputFor::Drain => true,
              InputFor::Head => party == Party::Loop && self.turn == Turn::Connection && !is_drive,
              InputFor::Body => party == Party::Reader && self.body_state == BodyState::Comes,
              InputFor::Nobody => false,
            }
          };

        if mine && self.body_prefix.is_some() && input_for != InputFor::Head {
          match self.step_body_prefix(party, now, input_for, &mut goal, early_turn) {
            PrefixAction::Return(outcome) => return (outcome, drop_io, false),
            PrefixAction::Continue => continue,
            PrefixAction::Moved => moved = true,
            PrefixAction::Idle => {}
          }
        } else if mine {
          if input_for == InputFor::Head
            && !self.peer_eof
            && self.engine.wants_read()
            && self.io.as_mut().is_some_and(|io| io.filled().is_empty())
          {
            let room = self.max_head_bytes;
            if room > 0 {
              let fill_res = self.io.as_mut().map(|io| io.poll_fill(&mut io_cx, room));
              match fill_res {
                Some(Poll::Ready(Ok(0))) => {
                  let end = self
                    .io
                    .as_ref()
                    .and_then(NetStream::input_end)
                    .unwrap_or(InputEnd::Clean);
                  self.note_peer_eof(now, end);
                  moved = true;
                }
                Some(Poll::Ready(Ok(n))) => {
                  self.came = self
                    .came
                    .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                  self.head_bytes_seen = true;
                  moved = true;
                }
                Some(Poll::Ready(Err(err))) => {
                  self.fail(now, err, false);
                  continue;
                }
                None | Some(Poll::Pending) => {}
              }
            }
          }

          let run_handle = !(input_for == InputFor::Head
            && !self.peer_eof
            && self.io.as_mut().is_some_and(|io| io.filled().is_empty()));

          if run_handle {
            if input_for == InputFor::Head
              && self.io.as_mut().is_some_and(|io| !io.filled().is_empty())
            {
              self.head_bytes_seen = true;
            }

            enum HandleStep {
              Request {
                consumed: usize,
                body_len: BodyLength,
                req_is_head: bool,
                head: Result<RequestHead, HeadBuildError>,
                #[cfg(feature = "websocket")]
                offer: Option<Box<h1_proto::OwnedHead>>,
              },
              Data {
                prefix: usize,
                data_len: usize,
              },
              Trailer {
                consumed: usize,
                err: Option<ErrorKind>,
              },
              End {
                consumed: usize,
              },
              None {
                consumed: usize,
              },
              Fault(Error),
            }

            let step = {
              let filled = self.io.as_mut().map_or(&mut [][..], |io| io.filled());
              match self.engine.handle(now, filled) {
                Err(fault) => HandleStep::Fault(Error::from(fault)),
                Ok(step) => {
                  let consumed = step.consumed();
                  match step.into_event() {
                    Some(ServerEvent::Request(view)) => {
                      let head = build_request_head(&view, self.is_tls);
                      #[cfg(feature = "websocket")]
                      let offer = match &head {
                        Ok(req_head) if req_head.protocol().is_some() => {
                          Some(Box::new(h1_proto::OwnedHead::from(view.head())))
                        }
                        _ => None,
                      };
                      HandleStep::Request {
                        consumed,
                        body_len: view.length(),
                        req_is_head: view.method() == "HEAD",
                        head,
                        #[cfg(feature = "websocket")]
                        offer,
                      }
                    }
                    Some(ServerEvent::Data(data)) => {
                      let data_len = data.len();
                      HandleStep::Data {
                        prefix: consumed.saturating_sub(data_len),
                        data_len,
                      }
                    }
                    Some(ServerEvent::Trailer(line)) => {
                      let map = self
                        .body_trailers
                        .get_or_insert_with(|| Box::new(Fields::new()));
                      let err = match map.append(line.name(), line.value()) {
                        Ok(()) => None,
                        Err(err) => Some(match err.kind() {
                          InvalidFieldKind::NoMemory => ErrorKind::Refused(Limit::Head),
                          _ => ErrorKind::Protocol,
                        }),
                      };
                      HandleStep::Trailer { consumed, err }
                    }
                    Some(ServerEvent::End) => HandleStep::End { consumed },
                    None => HandleStep::None { consumed },
                  }
                }
              }
            };

            match step {
              HandleStep::Request {
                consumed,
                body_len,
                req_is_head,
                head,
                #[cfg(feature = "websocket")]
                offer,
              } => {
                #[cfg(fulmar_loom)]
                {
                  assert_eq!(party, Party::Loop, "Request event reached wrong party");
                  assert!(
                    self.output_empty(),
                    "Request taken while previous response output still waits"
                  );
                }
                if let Some(io) = self.io.as_mut() {
                  io.consume(consumed);
                }
                match head {
                  Ok(head) => {
                    self.exchange_no = self.exchange_no.saturating_add(1);
                    self.turn = Turn::Out;
                    self.head_bytes_seen = false;
                    self.req_is_head = req_is_head;
                    self.writer_state = WriterState::Owed;
                    self.writer_done = false;
                    self.body_begun = false;
                    self.body_error = None;
                    self.body_trailers = None;
                    #[cfg(feature = "websocket")]
                    {
                      self.offer = offer;
                    }
                    self.write_timeout = self.default_write_timeout;
                    self.write_wait_deadline = None;
                    let has_body = self.engine.input_for() == InputFor::Body;
                    self.body_state = if has_body {
                      BodyState::Comes
                    } else {
                      BodyState::Ended
                    };
                    if has_body
                      && head.protocol().is_none()
                      && let BodyLength::Exact(rem) = body_len
                      && rem >= DIRECT_CHUNK_MIN
                      && self.body_prefix.is_none()
                      && let Some(io) = self.io.as_mut()
                    {
                      let filled = io.filled();
                      let take = filled.len();
                      if take > 0
                        && take <= CHUNK_BUF
                        && u64::try_from(take).unwrap_or(u64::MAX) <= rem
                        && let Some(prefix) = BodyPrefix::copy_from(filled)
                      {
                        io.consume(take);
                        self.body_prefix = Some(prefix);
                      }
                    }
                    self.settle_windows();
                    return (
                      PumpOutcome::Request {
                        head,
                        exchange_no: self.exchange_no,
                        body_len,
                        has_body,
                      },
                      drop_io,
                      false,
                    );
                  }
                  Err(head_err) => {
                    self.refuse_built_request(now, head_err);
                    continue;
                  }
                }
              }
              HandleStep::Data { prefix, data_len } => {
                #[cfg(fulmar_loom)]
                assert_eq!(party, Party::Reader, "Data event reached wrong party");
                if let Some(io) = self.io.as_mut() {
                  io.consume(prefix);
                }
                self.lent = data_len;
                continue;
              }
              HandleStep::Trailer { consumed, err } => {
                #[cfg(fulmar_loom)]
                assert_eq!(party, Party::Reader, "Trailer event reached wrong party");
                if let Some(io) = self.io.as_mut() {
                  io.consume(consumed);
                }
                if let Some(kind) = err {
                  let error = Error::new(kind, RetryClass::Unknown);
                  self.record_conn_error(error.clone());
                  self.fail_active_body(error);
                  self.engine.abandon_body(now);
                  self.rare = self.rare.wrapping_add(1);
                }
                continue;
              }
              HandleStep::End { consumed } => {
                #[cfg(fulmar_loom)]
                assert_eq!(party, Party::Reader, "End event reached wrong party");
                if let Some(io) = self.io.as_mut() {
                  io.consume(consumed);
                }
                self.body_state = BodyState::Ended;
                self.settle_turn(now, early_turn);
                continue;
              }
              HandleStep::Fault(err) => {
                self.record_conn_error(err.clone());
                if input_for == InputFor::Body || party == Party::Reader {
                  self.fail_active_body(err);
                }
                self.rare = self.rare.wrapping_add(1);
                self.settle_turn(now, early_turn);
                continue;
              }
              HandleStep::None { consumed } => {
                if consumed > 0 {
                  if let Some(io) = self.io.as_mut() {
                    io.consume(consumed);
                  }
                  moved = true;
                } else if self.engine.owes_output() {
                  // `100 Continue` became due; loop around to send it immediately.
                  moved = true;
                } else if self.engine.wants_read() {
                  let direct_limit = self.direct_read_limit(input_for, &goal);
                  let direct_target = if let Some(limit) = direct_limit {
                    match &mut goal {
                      PumpGoal::BodyDirect { into, to_come, .. } => {
                        Some((into.get_mut(..limit).unwrap_or_default(), to_come))
                      }
                      PumpGoal::BodyReusable { buf, to_come, .. } => {
                        let arc = buf.get_or_insert_with(lend_chunk_buf);
                        Arc::get_mut(arc)
                          .map(|into| (into.get_mut(..limit).unwrap_or_default(), to_come))
                      }
                      _ => None,
                    }
                  } else {
                    None
                  };
                  if let Some((dst, to_come)) = direct_target {
                    let read_res = self.io.as_mut().map(|io| io.poll_read(&mut io_cx, dst));
                    match read_res {
                      Some(Poll::Ready(Ok(0))) => {
                        let end = self
                          .io
                          .as_ref()
                          .and_then(NetStream::input_end)
                          .unwrap_or(InputEnd::Clean);
                        self.note_peer_eof(now, end);
                        moved = true;
                      }
                      Some(Poll::Ready(Ok(read))) => {
                        let mut offset = 0usize;
                        let mut direct_err = None;
                        while offset < read {
                          let slice = dst.get(offset..read).unwrap_or_default();
                          match self.engine.handle(now, slice) {
                            Err(fault) => {
                              let err = Error::from(fault);
                              self.record_conn_error(err.clone());
                              self.fail_active_body(err.clone());
                              direct_err = Some(err);
                              break;
                            }
                            Ok(step) => {
                              let used = step.consumed();
                              match step.into_event() {
                                Some(ServerEvent::Data(data)) if used > 0 && data.len() == used => {
                                  offset = offset.saturating_add(used);
                                }
                                _ => {
                                  let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
                                  self.record_conn_error(err.clone());
                                  self.fail_active_body(err.clone());
                                  direct_err = Some(err);
                                  break;
                                }
                              }
                            }
                          }
                        }
                        if let Some(err) = direct_err {
                          self.settle_turn(now, early_turn);
                          self.settle_windows();
                          return (PumpOutcome::BodyErr(err), drop_io, false);
                        }
                        if let BodyLength::Exact(rem) = to_come {
                          *rem = rem.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
                        }
                        self.engine.body_paused();
                        self.settle_windows();
                        return (PumpOutcome::BodyDirect(read), drop_io, false);
                      }
                      Some(Poll::Ready(Err(err))) => {
                        self.fail(now, err, false);
                        moved = true;
                      }
                      None | Some(Poll::Pending) => {}
                    }
                  } else {
                    let room = match input_for {
                      InputFor::Head => self.max_head_bytes.saturating_sub(self.window_len()),
                      InputFor::Body | InputFor::Drain => BODY_READ_ROOM,
                      InputFor::Nobody => 0,
                    };
                    if room > 0 {
                      let fill_res = self.io.as_mut().map(|io| io.poll_fill(&mut io_cx, room));
                      match fill_res {
                        Some(Poll::Ready(Ok(0))) => {
                          let end = self
                            .io
                            .as_ref()
                            .and_then(NetStream::input_end)
                            .unwrap_or(InputEnd::Clean);
                          self.note_peer_eof(now, end);
                          moved = true;
                        }
                        Some(Poll::Ready(Ok(n))) => {
                          self.came = self
                            .came
                            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                          if input_for == InputFor::Head {
                            self.head_bytes_seen = true;
                          }
                          moved = true;
                        }
                        Some(Poll::Ready(Err(err))) => {
                          self.fail(now, err, false);
                          moved = true;
                        }
                        None | Some(Poll::Pending) => {
                          if input_for == InputFor::Head {
                            blocked = true;
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        } else if party == Party::Writer && self.peer_closed_waiter && !self.peer_eof {
          // `peer_closed` reads ahead up to one head's worth without calling `handle`.
          let room = self.max_head_bytes.saturating_sub(self.window_len());
          if room > 0 {
            let fill_res = self.io.as_mut().map(|io| io.poll_fill(&mut io_cx, room));
            match fill_res {
              Some(Poll::Ready(Ok(0))) => {
                let end = self
                  .io
                  .as_ref()
                  .and_then(NetStream::input_end)
                  .unwrap_or(InputEnd::Clean);
                self.note_peer_eof(now, end);
                moved = true;
              }
              Some(Poll::Ready(Ok(n))) => {
                self.came = self
                  .came
                  .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                moved = true;
              }
              Some(Poll::Ready(Err(err))) => {
                self.fail(now, err, false);
                moved = true;
              }
              None | Some(Poll::Pending) => {}
            }
          }
        }
      }

      // 4. Time: only check clocks when this round made no I/O or state progress,
      // so buffered/waiting requests are parsed before `idle` fires. `drive_with`
      // never arms or fires the `idle` clock once the exchange's output and
      // drain are done.
      let driving_work = self.turn == Turn::Out
        || self.engine.input_for() == InputFor::Drain
        || !self.output_empty();
      let idle_in_drive = matches!(goal, PumpGoal::Drive)
        && self.engine.input_for() == InputFor::Head
        && self.output_empty()
        && !self.engine.owes_output();
      let allow_timer = (!matches!(goal, PumpGoal::Drive) || driving_work) && !idle_in_drive;
      let asks_changed = !moved && asks_before != self.asks();
      let round_moved_so_far = moved || asks_changed;
      if allow_timer
        && (!round_moved_so_far || blocked)
        && let Some(d) = match (self.engine.deadline(), self.write_wait_deadline) {
          (Some(a), Some(b)) => Some(a.min(b)),
          (Some(a), None) | (None, Some(a)) => Some(a),
          (None, None) => None,
        }
        && self.clock.poll(&mut io_cx, now, Some(d)).is_ready()
      {
        let at = now.max(d);
        if self.write_wait_deadline.is_some_and(|wd| at >= wd) {
          self.write_wait_deadline = None;
          let err = Error::new(ErrorKind::Timeout(Phase::Write), RetryClass::Unknown);
          if self.write_error.is_none() {
            self.write_error = Some(err.clone());
          }
          self.record_conn_error(err);
          if drop_io.is_none() {
            drop_io = self.take_and_abort();
          }
          moved = true;
        } else {
          while let Some(phase) = self.engine.handle_timeout(at) {
            self.on_timeout(phase);
            moved = true;
          }
        }
      }

      self.settle_turn(now, early_turn);

      if !moved && !asks_changed && asks_before == self.asks() {
        self.settle_windows();
        return (PumpOutcome::Pending, drop_io, false);
      }
    }

    // The last round can have brought what `party` waits for. It is given out now: if that was the
    // end of a body, the turn can belong to the next request by the next poll, and then another
    // reader waits in this party's place.
    if let Some(outcome) = self.check_goal(&mut goal, now, early_turn) {
      self.settle_windows();
      return (outcome, drop_io, false);
    }

    // Reached the per-poll round budget: yield to the executor and reschedule self.
    self.settle_windows();
    (PumpOutcome::Pending, drop_io, true)
  }

  /// Checks whether `goal` is already satisfied before running another pump round.
  fn check_goal(
    &mut self,
    goal: &mut PumpGoal<'_>,
    now: Instant,
    early_turn: bool,
  ) -> Option<PumpOutcome> {
    match goal {
      PumpGoal::NextRequest => {
        if self.turn == Turn::Gone {
          return Some(PumpOutcome::ConnOver(None));
        }
        if self.closed {
          let err = if !self.conn_error_taken {
            self.conn_error_taken = true;
            self.conn_error.clone()
          } else {
            None
          };
          return Some(PumpOutcome::ConnOver(err));
        }
        None
      }
      PumpGoal::Drive => {
        if self.is_drive_idle() {
          Some(PumpOutcome::DriveDone)
        } else {
          None
        }
      }
      PumpGoal::BodyBytes {
        exchange_no,
        to_come,
      } => {
        if *exchange_no != self.exchange_no
          || matches!(self.body_state, BodyState::Detached | BodyState::None)
        {
          return Some(PumpOutcome::BodyErr(Error::new(
            ErrorKind::Closed,
            RetryClass::Unknown,
          )));
        }
        if self.lent > 0 && self.io.is_some() {
          let available = self.lent;
          let copy_res = {
            let slice = self
              .io
              .as_mut()
              .and_then(|io| io.filled().get(..available))
              .unwrap_or_default();
            Bytes::try_copy_from_slice_in(slice, Global)
          };
          match copy_res {
            Ok(bytes) => {
              if let Some(io) = self.io.as_mut() {
                io.consume(available);
              }
              self.lent = 0;
              if let BodyLength::Exact(rem) = to_come {
                *rem = rem.saturating_sub(u64::try_from(available).unwrap_or(u64::MAX));
              }
              self.engine.body_paused();
              return Some(PumpOutcome::BodyBytes(bytes));
            }
            Err(_) => {
              self.consume_lent();
              let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
              self.body_state = BodyState::Abandoned;
              self.body_error = Some(err.clone());
              self.engine.abandon_body(now);
              self.rare = self.rare.wrapping_add(1);
              self.settle_turn(now, early_turn);
              return Some(PumpOutcome::BodyErr(err));
            }
          }
        }
        if self.io.is_none() {
          self.lent = 0;
        }
        match self.body_state {
          BodyState::Ended => Some(PumpOutcome::BodyEnd),
          BodyState::Failed | BodyState::Abandoned => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes if self.closed => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes | BodyState::None | BodyState::Detached => None,
        }
      }
      PumpGoal::BodyReusable {
        exchange_no,
        buf,
        to_come,
      } => {
        if *exchange_no != self.exchange_no
          || matches!(self.body_state, BodyState::Detached | BodyState::None)
        {
          return Some(PumpOutcome::BodyErr(Error::new(
            ErrorKind::Closed,
            RetryClass::Unknown,
          )));
        }
        if self.lent > 0 && self.io.is_some() {
          let arc = buf.get_or_insert_with(lend_chunk_buf);
          let Some(into) = Arc::get_mut(arc) else {
            self.consume_lent();
            let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
            self.body_state = BodyState::Abandoned;
            self.body_error = Some(err.clone());
            self.engine.abandon_body(now);
            self.rare = self.rare.wrapping_add(1);
            self.settle_turn(now, early_turn);
            return Some(PumpOutcome::BodyErr(err));
          };
          if let Some(io) = self.io.as_mut() {
            let take = self.lent.min(into.len());
            if let (Some(src), Some(dst)) = (io.filled().get(..take), into.get_mut(..take)) {
              dst.copy_from_slice(src);
            }
            io.consume(take);
            self.lent = self.lent.saturating_sub(take);
            if let BodyLength::Exact(rem) = to_come {
              *rem = rem.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
            }
            self.engine.body_paused();
            return Some(PumpOutcome::BodyDirect(take));
          }
        }
        if self.io.is_none() {
          self.lent = 0;
        }
        match self.body_state {
          BodyState::Ended => Some(PumpOutcome::BodyEnd),
          BodyState::Failed | BodyState::Abandoned => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes if self.closed => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes | BodyState::None | BodyState::Detached => None,
        }
      }
      PumpGoal::BodyDirect {
        exchange_no,
        into,
        to_come,
      } => {
        if *exchange_no != self.exchange_no
          || matches!(self.body_state, BodyState::Detached | BodyState::None)
        {
          return Some(PumpOutcome::BodyErr(Error::new(
            ErrorKind::Closed,
            RetryClass::Unknown,
          )));
        }
        if self.lent > 0
          && let Some(io) = self.io.as_mut()
        {
          let take = self.lent.min(into.len());
          if let (Some(src), Some(dst)) = (io.filled().get(..take), into.get_mut(..take)) {
            dst.copy_from_slice(src);
          }
          io.consume(take);
          self.lent = self.lent.saturating_sub(take);
          if let BodyLength::Exact(rem) = to_come {
            *rem = rem.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
          }
          self.engine.body_paused();
          return Some(PumpOutcome::BodyDirect(take));
        }
        if self.io.is_none() {
          self.lent = 0;
        }
        match self.body_state {
          BodyState::Ended => Some(PumpOutcome::BodyEnd),
          BodyState::Failed | BodyState::Abandoned => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes if self.closed => Some(PumpOutcome::BodyErr(
            self
              .body_error
              .clone()
              .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
          )),
          BodyState::Comes | BodyState::None | BodyState::Detached => None,
        }
      }
      PumpGoal::WriteRoom => {
        if self.closed || self.io_failed || self.turn == Turn::Gone {
          Some(PumpOutcome::WriteErr(self.write_error_or_closed()))
        } else if self.output_waiting_bytes() < self.send_high_water {
          Some(PumpOutcome::WriteReady)
        } else {
          None
        }
      }
      PumpGoal::WriteFlush => {
        if self.io_failed || self.closed {
          Some(PumpOutcome::WriteErr(self.write_error_or_closed()))
        } else if self.output_empty() {
          Some(PumpOutcome::WriteReady)
        } else {
          None
        }
      }
      PumpGoal::UpgradeFlush => {
        if self.io_failed || self.closed {
          Some(PumpOutcome::WriteErr(self.write_error_or_closed()))
        } else if self.output_empty() {
          Some(PumpOutcome::WriteReady)
        } else {
          None
        }
      }
      PumpGoal::PeerClosed => {
        if self.peer_eof || self.closed || self.io_failed || self.turn == Turn::Gone {
          Some(PumpOutcome::PeerClosed)
        } else {
          None
        }
      }
      PumpGoal::WriteOnce => {
        if self.io_failed || self.closed {
          Some(PumpOutcome::WriteErr(self.write_error_or_closed()))
        } else if self.output_empty() {
          Some(PumpOutcome::WriteReady)
        } else {
          None
        }
      }
    }
  }

  /// Advances `h1-proto` against bytes stashed in [`Self::body_prefix`], handing
  /// the backing `16 KiB` buffer directly to `BodyReusable` without a second copy
  /// when all buffered bytes are consumed at once.
  fn step_body_prefix(
    &mut self,
    party: Party,
    now: Instant,
    input_for: InputFor,
    goal: &mut PumpGoal<'_>,
    early_turn: bool,
  ) -> PrefixAction {
    enum PrefixStep {
      Data {
        skip: usize,
        data_len: usize,
        consumed: usize,
      },
      Trailer {
        consumed: usize,
        err: Option<ErrorKind>,
      },
      End {
        consumed: usize,
      },
      None {
        consumed: usize,
      },
      Fault(Error),
    }

    let max_len = match goal {
      PumpGoal::BodyDirect { into, .. } if input_for == InputFor::Body => into.len(),
      _ => usize::MAX,
    };
    let prefix_step = {
      let full = self
        .body_prefix
        .as_ref()
        .map_or(&[][..], BodyPrefix::as_slice);
      let slice = full.get(..full.len().min(max_len)).unwrap_or(full);
      match self.engine.handle(now, slice) {
        Err(fault) => PrefixStep::Fault(Error::from(fault)),
        Ok(step) => {
          let consumed = step.consumed();
          match step.into_event() {
            Some(ServerEvent::Data(data)) => {
              let data_len = data.len();
              PrefixStep::Data {
                skip: consumed.saturating_sub(data_len),
                data_len,
                consumed,
              }
            }
            Some(ServerEvent::Trailer(line)) => {
              let map = self
                .body_trailers
                .get_or_insert_with(|| Box::new(Fields::new()));
              let err = match map.append(line.name(), line.value()) {
                Ok(()) => None,
                Err(err) => Some(match err.kind() {
                  InvalidFieldKind::NoMemory => ErrorKind::Refused(Limit::Head),
                  _ => ErrorKind::Protocol,
                }),
              };
              PrefixStep::Trailer { consumed, err }
            }
            Some(ServerEvent::End) => PrefixStep::End { consumed },
            Some(ServerEvent::Request(_)) => {
              PrefixStep::Fault(Error::new(ErrorKind::Internal, RetryClass::Unknown))
            }
            None => PrefixStep::None { consumed },
          }
        }
      }
    };

    match prefix_step {
      PrefixStep::Data {
        skip,
        data_len,
        consumed,
      } => {
        #[cfg(fulmar_loom)]
        assert_eq!(party, Party::Reader, "Data event reached wrong party");
        match goal {
          PumpGoal::BodyReusable { buf, to_come, .. } => {
            if let Some(mut prefix) = self.body_prefix.take() {
              let remaining = prefix.remaining();
              if skip == 0
                && consumed == remaining
                && data_len == remaining
                && let Some(arc) = prefix.take_buf_aligned()
              {
                if let Some(old) = buf.replace(arc) {
                  give_back_chunk_buf(old);
                }
                if let BodyLength::Exact(rem) = to_come {
                  *rem = rem.saturating_sub(u64::try_from(data_len).unwrap_or(u64::MAX));
                }
                self.engine.body_paused();
                self.settle_windows();
                return PrefixAction::Return(PumpOutcome::BodyDirect(data_len));
              }
              let arc = buf.get_or_insert_with(lend_chunk_buf);
              let Some(into) = Arc::get_mut(arc) else {
                let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
                self.body_state = BodyState::Abandoned;
                self.body_error = Some(err.clone());
                self.engine.abandon_body(now);
                self.rare = self.rare.wrapping_add(1);
                self.settle_turn(now, early_turn);
                self.settle_windows();
                return PrefixAction::Return(PumpOutcome::BodyErr(err));
              };
              let copy_len = data_len.min(into.len());
              if let (Some(src), Some(dst)) = (
                prefix.as_slice().get(skip..skip.saturating_add(copy_len)),
                into.get_mut(..copy_len),
              ) {
                dst.copy_from_slice(src);
              }
              if !prefix.advance(consumed) {
                self.body_prefix = Some(prefix);
              }
              if let BodyLength::Exact(rem) = to_come {
                *rem = rem.saturating_sub(u64::try_from(copy_len).unwrap_or(u64::MAX));
              }
              self.engine.body_paused();
              self.settle_windows();
              return PrefixAction::Return(PumpOutcome::BodyDirect(copy_len));
            }
            PrefixAction::Continue
          }
          PumpGoal::BodyDirect { into, to_come, .. } => {
            let take = data_len.min(into.len());
            if let Some(mut prefix) = self.body_prefix.take() {
              if let (Some(src), Some(dst)) = (
                prefix.as_slice().get(skip..skip.saturating_add(take)),
                into.get_mut(..take),
              ) {
                dst.copy_from_slice(src);
              }
              if !prefix.advance(consumed) {
                self.body_prefix = Some(prefix);
              }
            }
            if let BodyLength::Exact(rem) = to_come {
              *rem = rem.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
            }
            self.engine.body_paused();
            self.settle_windows();
            PrefixAction::Return(PumpOutcome::BodyDirect(take))
          }
          PumpGoal::BodyBytes { to_come, .. } => {
            let copy_res = self.body_prefix.as_ref().map_or_else(
              || Bytes::try_copy_from_slice_in(&[], Global),
              |prefix| {
                let slice = prefix
                  .as_slice()
                  .get(skip..skip.saturating_add(data_len))
                  .unwrap_or_default();
                Bytes::try_copy_from_slice_in(slice, Global)
              },
            );
            if let Some(mut prefix) = self.body_prefix.take()
              && !prefix.advance(consumed)
            {
              self.body_prefix = Some(prefix);
            }
            match copy_res {
              Ok(bytes) => {
                if let BodyLength::Exact(rem) = to_come {
                  *rem = rem.saturating_sub(u64::try_from(data_len).unwrap_or(u64::MAX));
                }
                self.engine.body_paused();
                self.settle_windows();
                PrefixAction::Return(PumpOutcome::BodyBytes(bytes))
              }
              Err(_) => {
                self.body_prefix = None;
                let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
                self.body_state = BodyState::Abandoned;
                self.body_error = Some(err.clone());
                self.engine.abandon_body(now);
                self.rare = self.rare.wrapping_add(1);
                self.settle_turn(now, early_turn);
                self.settle_windows();
                PrefixAction::Return(PumpOutcome::BodyErr(err))
              }
            }
          }
          _ => {
            if let Some(mut prefix) = self.body_prefix.take()
              && !prefix.advance(consumed)
            {
              self.body_prefix = Some(prefix);
            }
            PrefixAction::Continue
          }
        }
      }
      PrefixStep::Trailer { consumed, err } => {
        #[cfg(fulmar_loom)]
        assert_eq!(party, Party::Reader, "Trailer event reached wrong party");
        if let Some(mut prefix) = self.body_prefix.take()
          && !prefix.advance(consumed)
        {
          self.body_prefix = Some(prefix);
        }
        if let Some(kind) = err {
          let error = Error::new(kind, RetryClass::Unknown);
          self.record_conn_error(error.clone());
          self.fail_active_body(error);
          self.engine.abandon_body(now);
          self.rare = self.rare.wrapping_add(1);
        }
        PrefixAction::Continue
      }
      PrefixStep::End { consumed } => {
        #[cfg(fulmar_loom)]
        assert_eq!(party, Party::Reader, "End event reached wrong party");
        if let Some(mut prefix) = self.body_prefix.take()
          && !prefix.advance(consumed)
        {
          self.body_prefix = Some(prefix);
        }
        self.body_state = BodyState::Ended;
        self.settle_turn(now, early_turn);
        PrefixAction::Continue
      }
      PrefixStep::Fault(err) => {
        self.body_prefix = None;
        self.record_conn_error(err.clone());
        if input_for == InputFor::Body || party == Party::Reader {
          self.fail_active_body(err);
        }
        self.rare = self.rare.wrapping_add(1);
        self.settle_turn(now, early_turn);
        PrefixAction::Continue
      }
      PrefixStep::None { consumed } => {
        if consumed > 0 {
          if let Some(mut prefix) = self.body_prefix.take()
            && !prefix.advance(consumed)
          {
            self.body_prefix = Some(prefix);
          }
          PrefixAction::Moved
        } else if self.engine.owes_output() {
          PrefixAction::Moved
        } else {
          PrefixAction::Idle
        }
      }
    }
  }

  /// Determines whether the current direct body read can bypass the window.
  fn direct_read_limit(&mut self, input_for: InputFor, goal: &PumpGoal<'_>) -> Option<usize> {
    if input_for != InputFor::Body || self.body_prefix.is_some() {
      return None;
    }
    let (max_len, is_exact) = match goal {
      PumpGoal::BodyDirect { into, to_come, .. } if !into.is_empty() => {
        (into.len(), matches!(to_come, BodyLength::Exact(_)))
      }
      PumpGoal::BodyReusable { to_come, .. } => {
        (CHUNK_BUF, matches!(to_come, BodyLength::Exact(_)))
      }
      _ => return None,
    };
    let io = self.io.as_mut()?;
    if !io.filled().is_empty() || !io.reads_directly() {
      return None;
    }
    let n = self.engine.readable_directly()?;
    if n >= DIRECT_CHUNK_MIN || is_exact {
      Some(usize::try_from(n).unwrap_or(usize::MAX).min(max_len))
    } else {
      None
    }
  }

  /// Answers a request refused by [`HeadBuilder`] with `connection: close` and
  /// records the error for `next_request` to return after the close finishes.
  fn refuse_built_request(&mut self, now: Instant, head_err: HeadBuildError) {
    let (status, kind) = match head_err {
      HeadBuildError::MethodTooLong => (StatusCode::NOT_IMPLEMENTED, ErrorKind::Protocol),
      HeadBuildError::NoMemory => (
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorKind::Refused(Limit::Head),
      ),
      HeadBuildError::Invalid => (StatusCode::BAD_REQUEST, ErrorKind::Protocol),
    };
    let err = Error::new(kind, RetryClass::Unknown);
    self.record_conn_error(err.clone());
    self.writer_state = WriterState::Complete;
    self.writer_done = true;
    self.body_state = BodyState::None;
    self.head_bytes_seen = false;
    #[cfg(feature = "websocket")]
    {
      self.offer = None;
    }
    self.rare = self.rare.wrapping_add(1);

    let close_field: &[(&str, &[u8])] = &[("connection", b"close")];
    let start = ResponseStart::new(status).with_fields(FieldList::from(close_field));
    let staged = date::with_date(|d| {
      self
        .output
        .write_with(|buf| self.engine.respond(now, start.with_date(d), buf))
    });
    if staged.is_err() {
      self.fail(now, err, false);
    }
  }

  /// Encodes an upgrade `100` (if owed) and `101` response in one atomic
  /// critical section through [`engine::ServerConnection::upgrade`].
  pub(super) fn stage_upgrade(&mut self, fields: &Fields) -> Result<(), UpgradeStageError> {
    let has_conn_upgrade = fields
      .get_all("connection")
      .any(|val| token_list_contains(val, "upgrade"));
    let headers = UpgradeHeaders {
      fields,
      add_connection_upgrade: !has_conn_upgrade,
    };

    let mut stage_err: Option<UpgradeStageError> = None;
    let res = self.output.write_with(|buf| {
      let upgrade_res = self.engine.upgrade(|mut tunnel| {
        let at = if tunnel.owes_continue() {
          tunnel.send_interim(StatusCode::CONTINUE.code(), NO_HEADERS, buf)?
        } else {
          0
        };
        let rest = buf.get_mut(at..).unwrap_or_default();
        match tunnel.accept(&headers, rest) {
          Ok(n) => Ok(at.saturating_add(n)),
          Err(h1_proto::Error::BufferTooSmall { need, .. }) => {
            Err(h1_proto::Error::BufferTooSmall {
              need: at.saturating_add(need),
              have: buf.len(),
            })
          }
          Err(err) => Err(err),
        }
      });

      match upgrade_res {
        Ok(written) => Ok(written),
        Err(TunnelWithRefused::Step(h1_proto::Error::BufferTooSmall { need, .. })) => {
          Err(OutError::Full(need))
        }
        Err(TunnelWithRefused::Step(err)) => {
          stage_err = Some(UpgradeStageError::Invalid(err));
          Err(OutError::Refused(h1_proto::Error::InvalidState(
            "upgrade step refused",
          )))
        }
        Err(TunnelWithRefused::Transition(_)) => {
          stage_err = Some(UpgradeStageError::Transition);
          Err(OutError::Refused(h1_proto::Error::InvalidState(
            "upgrade transition refused",
          )))
        }
      }
    });

    match res {
      Ok(()) => {
        #[cfg(feature = "websocket")]
        {
          self.offer = None;
        }
        self.writer_state = WriterState::Complete;
        self.rare = self.rare.wrapping_add(1);
        Ok(())
      }
      Err(StageError::NoMemory) => Err(UpgradeStageError::NoMemory),
      Err(StageError::Refused(_)) => Err(stage_err.unwrap_or(UpgradeStageError::NoMemory)),
    }
  }

  /// Validates the stored WebSocket offer and atomically switches `engine` into
  /// a tunnel, staging the `100` (if owed) and `101` response in `output`.
  ///
  /// On any error before the switch commits, `engine` and `output` remain
  /// untouched so the exchange can still be answered normally.
  #[cfg(feature = "websocket")]
  pub(super) fn stage_websocket(
    &mut self,
    options: &fulmar_reactor::AcceptOptions,
  ) -> Result<websocket_proto::Negotiated, WsStageError> {
    use websocket_proto::handshake::{
      ExtraHeaders,
      h1::{ServerHandshake, ServerHandshakeError, ServerProgress, UpgradeOffer},
    };

    let Some(owned) = self.offer.as_ref() else {
      return Err(WsStageError::NoOffer);
    };
    let head = owned.view();
    let offer = UpgradeOffer::from_head(&head).map_err(WsStageError::Offer)?;
    let accept = options.answer_to(&offer.request());
    let extras_pairs: Vec<(&str, &str)> = options.extra_headers().collect();
    let extras = ExtraHeaders::from(extras_pairs.as_slice());

    let mut buf = Vec::new();
    if buf.try_reserve_exact(WS_INITIAL_ROOM).is_err() {
      return Err(WsStageError::Internal);
    }
    buf.resize(WS_INITIAL_ROOM, 0);

    let engine = &mut self.engine;
    let mut attempt = |out: &mut [u8]| {
      engine.upgrade(|tunnel| {
        let mut handshake = ServerHandshake::adopt(tunnel);
        if let ServerProgress::Upgrade(mut pending) = handshake.classify(&head, &[])? {
          pending.validate_accept(&accept)?;
        }
        handshake.encode_response(&extras, out)
      })
    };

    let (written, negotiated) = match attempt(&mut buf) {
      Ok(done) => done,
      Err(TunnelWithRefused::Step(ServerHandshakeError::BufferTooSmall(detail))) => {
        let need = detail.needed();
        if need <= buf.len() {
          return Err(WsStageError::Internal);
        }
        let extra = need.saturating_sub(buf.len());
        if buf.try_reserve_exact(extra).is_err() {
          return Err(WsStageError::Internal);
        }
        buf.resize(need, 0);
        match attempt(&mut buf) {
          Ok(done) => done,
          Err(TunnelWithRefused::Step(ServerHandshakeError::BufferTooSmall(_))) => {
            return Err(WsStageError::Internal);
          }
          Err(err) => return Err(map_ws_upgrade_err(err)),
        }
      }
      Err(err) => return Err(map_ws_upgrade_err(err)),
    };

    // The engine has switched to `HandedOver`; clear the stored offer and commit
    // the already-encoded bytes into the outbound queue.
    self.offer = None;
    let Some(slice) = buf.get(..written) else {
      return Err(WsStageError::Fatal(Error::new(
        ErrorKind::Internal,
        RetryClass::Unknown,
      )));
    };
    let staged = self.output.write_with(|dst| {
      if dst.len() < slice.len() {
        return Err(OutError::Full(slice.len()));
      }
      if let Some(target) = dst.get_mut(..slice.len()) {
        target.copy_from_slice(slice);
        Ok(slice.len())
      } else {
        Err(OutError::Full(slice.len()))
      }
    });
    match staged {
      Ok(()) => {
        self.writer_state = WriterState::Complete;
        self.rare = self.rare.wrapping_add(1);
        Ok(negotiated)
      }
      Err(_) => Err(WsStageError::Fatal(Error::new(
        ErrorKind::Internal,
        RetryClass::Unknown,
      ))),
    }
  }
}

/// Closes any transport still held when the last handle sharing [`Core`] drops.
///
/// Never waits, spawns, panics, or touches the runtime timer.
impl<T: agnostic_net::TcpStream, C: Clock> Drop for Core<T, C> {
  fn drop(&mut self) {
    if let Some(mut io) = self.io.take() {
      let cut = matches!(self.engine.closing(), Some(Close::Abort))
        || self.writer_state == WriterState::Sending
        || !self.output.is_empty()
        || self.unflushed
        || io.waiting() > 0
        || self.engine.owes_output();
      if cut {
        io.abort();
      } else {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = io.poll_shutdown(&mut cx);
      }
      drop(io);
    }
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> fmt::Debug for Core<T, C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Core")
      .field("engine", &self.engine)
      .field("has_io", &self.io.is_some())
      .field("output", &self.output)
      .field("turn", &self.turn)
      .field("exchange_no", &self.exchange_no)
      .field("body_state", &self.body_state)
      .field("writer_state", &self.writer_state)
      .field("lent", &self.lent)
      .field("closed", &self.closed)
      .finish_non_exhaustive()
  }
}

/// Why [`build_request_head`] refused a parsed request head.
enum HeadBuildError {
  MethodTooLong,
  NoMemory,
  Invalid,
}

/// Why [`Core::stage_upgrade`] refused an upgrade without changing engine state.
pub(super) enum UpgradeStageError {
  NoMemory,
  Invalid(h1_proto::Error),
  Transition,
}

/// Why [`Core::stage_websocket`] refused a WebSocket upgrade.
#[cfg(feature = "websocket")]
pub(super) enum WsStageError {
  /// The request carried no upgrade protocol offer at all.
  NoOffer,
  /// `UpgradeOffer::from_head` rejected the client's offer (RFC 6455 §4.2.1).
  Offer(websocket_proto::handshake::h1::ServerHandshakeError),
  /// `h1-proto` refused the General-to-Tunnel mode transition without writing anything.
  Transition(h1_proto::TransitionRefused),
  /// The server's own handshake options failed during the tunnel step.
  Step(websocket_proto::handshake::h1::ServerHandshakeError),
  /// Allocation failed or a third `BufferTooSmall` occurred before committing.
  Internal,
  /// Staging failed after the engine had already switched to `HandedOver`.
  Fatal(Error),
}

#[cfg(feature = "websocket")]
fn map_ws_upgrade_err(
  err: TunnelWithRefused<websocket_proto::handshake::h1::ServerHandshakeError>,
) -> WsStageError {
  match err {
    TunnelWithRefused::Transition(refused) => WsStageError::Transition(refused),
    TunnelWithRefused::Step(hs_err) => WsStageError::Step(hs_err),
  }
}

/// Zero-allocation header supplier for `101 Switching Protocols` responses.
struct UpgradeHeaders<'a> {
  fields: &'a Fields,
  add_connection_upgrade: bool,
}

impl Headers for UpgradeHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    for field in self.fields.iter() {
      f(field.name(), field.value());
    }
    if self.add_connection_upgrade {
      f("connection", b"upgrade");
    }
    Ok(())
  }
}

/// Builds a [`RequestHead`] with `HeadBuilder` in two passes so the fields text,
/// fields index, and target buffer allocate at most three blocks total.
fn build_request_head(view: &RequestView<'_>, is_tls: bool) -> Result<RequestHead, HeadBuildError> {
  let method = view.method();
  if method.len() > 23 {
    return Err(HeadBuildError::MethodTooLong);
  }

  let mut bytes = 0usize;
  let mut count = 0usize;
  let mut host: Option<&str> = None;
  let mut conn_has_upgrade = false;
  let mut first_upgrade_proto: Option<&[u8]> = None;

  for (name, value) in view.fields() {
    bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
    count = count.saturating_add(1);
    if host.is_none() && name.eq_ignore_ascii_case("host") {
      host = std::str::from_utf8(value).ok();
    } else if name.eq_ignore_ascii_case("connection") && token_list_contains(value, "upgrade") {
      conn_has_upgrade = true;
    } else if first_upgrade_proto.is_none() && name.eq_ignore_ascii_case("upgrade") {
      first_upgrade_proto = first_comma_element(value);
    }
  }

  let scheme_str = if is_tls { "https" } else { "http" };
  let target = view.target();
  let uri = h1_proto::target_uri(&target, host, scheme_str);

  let auth = uri.authority();
  let pq = uri.path_and_query();
  let path_len = match target {
    Target::Asterisk => 1,
    _ if pq.is_empty() => 1,
    _ if pq.starts_with('/') => pq.len(),
    _ => pq.len().saturating_add(1),
  };
  let proto_len = if conn_has_upgrade {
    first_upgrade_proto.map_or(0, <[u8]>::len)
  } else {
    0
  };

  let mut builder = HeadBuilder::new(view.version()).with_capacity(bytes, count);
  builder.set_target_capacity(
    auth
      .len()
      .saturating_add(path_len)
      .saturating_add(proto_len),
  );
  builder.method(method.as_bytes());
  builder.scheme(scheme_str.as_bytes());
  builder.authority(auth.as_bytes());

  match target {
    Target::Asterisk => builder.path(b"*"),
    _ => {
      if pq.is_empty() {
        builder.path(b"/");
      } else if pq.starts_with('/') {
        builder.path(pq.as_bytes());
      } else {
        // RFC 9110 §4.2.3: absolute targets with a bare `?query` get a leading `/`.
        let needed = pq.len().saturating_add(1);
        if needed <= QUERY_PREFIX_STACK {
          let mut stack = [0u8; QUERY_PREFIX_STACK];
          if let Some(first) = stack.first_mut() {
            *first = b'/';
          }
          if let Some(dst) = stack.get_mut(1..needed) {
            dst.copy_from_slice(pq.as_bytes());
          }
          builder.path(stack.get(..needed).unwrap_or(b"/"));
        } else {
          let mut owned = Vec::new();
          if owned.try_reserve_exact(needed).is_err() {
            return Err(HeadBuildError::NoMemory);
          }
          owned.push(b'/');
          owned.extend_from_slice(pq.as_bytes());
          builder.path(&owned);
        }
      }
    }
  }

  if conn_has_upgrade && let Some(proto) = first_upgrade_proto {
    builder.protocol(proto);
  }

  for (name, value) in view.fields() {
    builder.field(name.as_bytes(), value, false);
  }

  builder.take_request().map_err(|err| match err.kind() {
    InvalidRequestKind::NoMemory => HeadBuildError::NoMemory,
    InvalidRequestKind::Method if method.len() > 23 => HeadBuildError::MethodTooLong,
    _ => HeadBuildError::Invalid,
  })
}

/// Returns the first non-empty OWS-trimmed comma-separated element in `value`.
fn first_comma_element(value: &[u8]) -> Option<&[u8]> {
  for part in value.split(|&b| b == b',') {
    let trimmed = trim_ows(part);
    if !trimmed.is_empty() {
      return Some(trimmed);
    }
  }
  None
}

fn trim_ows(mut slice: &[u8]) -> &[u8] {
  while let Some(&first) = slice.first() {
    if first == b' ' || first == b'\t' {
      slice = slice.get(1..).unwrap_or_default();
    } else {
      break;
    }
  }
  while let Some(&last) = slice.last() {
    if last == b' ' || last == b'\t' {
      slice = slice
        .get(..slice.len().saturating_sub(1))
        .unwrap_or_default();
    } else {
      break;
    }
  }
  slice
}
