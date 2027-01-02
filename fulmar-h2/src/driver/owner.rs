//! Role-agnostic owner of an HTTP/2 connection: the hub, the turn loop and the end.
//!
//! One task polls [`Owner`]; all handles talk to it through [`Hub::inbox`]. Role-specific
//! commands and inbound-item handling live behind [`DriverRole`], so the turn loop, the count of
//! what the transport took (`account`) and the end of a connection are written once for both
//! roles.
//!
//! # How a connection ends
//!
//! Six rules, the same for a client and a server:
//!
//! 1. **The engine says when it is over.** [`Stage::Closing`] becomes [`Stage::Closed`] when the
//!    transport has taken and flushed everything. The engine can also fall silent, and is over at
//!    once: when the `write` or the keep-alive clock runs out, or when there is no memory.
//! 2. **One clock bounds what comes before that.** The connection's `write` clock runs while octets
//!    wait for the transport, or were taken by it and are not flushed.
//! 3. **In order,** if no write has failed, the engine has not fallen silent and, on a client, the
//!    connection has no fault. The inbox closes, every port gets what is there for it, and whoever
//!    is left is answered. Then our side is shut, and what still arrives is thrown away until the
//!    peer's end, both within `linger`: a socket that is closed with octets unread sends a reset,
//!    which can cost the peer our last frames. Then the transport is dropped.
//! 4. **Not in order** otherwise. The transport goes first, and then everybody is answered with the
//!    class that the engine gives. A request may be sent again elsewhere as soon as its caller
//!    hears of it, so nothing of it may still go out here.
//! 5. **The result** is the engine's fault. Or it is the transport's error, if that ended while a
//!    stream was open, a request was queued, or an octet of a body was not flushed. This is asked
//!    once, when the transport's end is found: a failed write says little, since what the peer has
//!    sent may still complete every stream. Header blocks that end a stream are not counted. Those
//!    that can be lost here are the trailers of a request whose answer is whole already, a server's
//!    trailers, and a server's answer without a body.
//! 6. **What was never sent** comes back with the reason why the connection takes no more:
//!    `ShutDown`, the peer's `GOAWAY`, or `Closed`. A `shutdown()` that still waits in the inbox is
//!    carried out before the engine hears of the end, for the requests that wait with it.

use crate::{
  driver::{
    body::{Collect, ReleaseKind},
    ports::is_over,
  },
  engine::{Engine, Fault, Inbound, Role, Stage, Stats, StreamKey},
};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, Progress};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, RetryClass,
  mux::{Flag, Inbox, Lock, Sharing, Threads},
};
#[cfg(all(fulmar_loom, test))]
use loom::sync::atomic::{AtomicBool as HubAtomicBool, AtomicUsize as HubAtomicUsize};
#[cfg(not(all(fulmar_loom, test)))]
use std::sync::atomic::{AtomicBool as HubAtomicBool, AtomicUsize as HubAtomicUsize};
use std::{
  collections::VecDeque,
  fmt,
  io::IoSlice,
  sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// Maximum rounds executed in a single owner poll before yielding to the executor.
const MAX_ROUNDS: usize = 4;

/// Maximum octets read from the transport in one round.
const READ_ROUND_LIMIT: usize = 256 * 1024;

/// Maximum octets requested in a single `NetStream::poll_fill` call.
const READ_CHUNK_LIMIT: usize = 64 * 1024;

/// Maximum octets written to the transport in one round.
const WRITE_ROUND_LIMIT: usize = 256 * 1024;

/// Maximum `IoSlice` parts passed to `NetStream::poll_write`.
const MAX_WRITE_SLICES: usize = 64;

/// Maximum octets that an end in order reads and throws away before it drops the transport.
const DISCARD_LIMIT: usize = 256 * 1024;

/// Sentinel stored in [`HubStats::round_trip_nanos`] when no RTT has been measured.
const NO_RTT: u64 = u64::MAX;

/// The steps of an end in order, behind [`Stage::Closed`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum OrderlyEnd {
  /// The engine is not over yet.
  Active,
  /// Our side is being shut (`NetStream::poll_shutdown`).
  Shutdown { deadline: Option<Instant> },
  /// What still arrives is thrown away (`NetStream::poll_discard`), up to [`DISCARD_LIMIT`].
  Discard {
    deadline: Option<Instant>,
    discarded: usize,
  },
}

/// Shared state for [`fulmar_net::SharedConnection::poll_change`].
pub(crate) struct Told {
  pub(crate) state: Change,
  pub(crate) reported: Change,
  pub(crate) waker: Option<Waker>,
  pub(crate) refuse: Option<Fault>,
}

impl Told {
  pub(crate) const fn new() -> Self {
    Self {
      state: Change::Open,
      reported: Change::Open,
      waker: None,
      refuse: None,
    }
  }
}

/// Atomically published [`Stats`] snapshot written only by the owner when parking or finishing.
pub(crate) struct HubStats {
  open: AtomicUsize,
  opened: AtomicU64,
  refused: AtomicU64,
  failed: AtomicU64,
  queued: AtomicUsize,
  sent: AtomicU64,
  received: AtomicU64,
  unread: AtomicU64,
  round_trip_nanos: AtomicU64,
  interim_dropped: AtomicU64,
}

impl HubStats {
  pub(crate) fn new(stats: Stats) -> Self {
    let this = Self {
      open: AtomicUsize::new(0),
      opened: AtomicU64::new(0),
      refused: AtomicU64::new(0),
      failed: AtomicU64::new(0),
      queued: AtomicUsize::new(0),
      sent: AtomicU64::new(0),
      received: AtomicU64::new(0),
      unread: AtomicU64::new(0),
      round_trip_nanos: AtomicU64::new(NO_RTT),
      interim_dropped: AtomicU64::new(0),
    };
    this.store(stats);
    this
  }

  pub(crate) fn store(&self, stats: Stats) {
    self.open.store(stats.open, Ordering::Relaxed);
    self.opened.store(stats.opened, Ordering::Relaxed);
    self.refused.store(stats.refused, Ordering::Relaxed);
    self.failed.store(stats.failed, Ordering::Relaxed);
    self.queued.store(stats.queued, Ordering::Relaxed);
    self.sent.store(stats.sent, Ordering::Relaxed);
    self.received.store(stats.received, Ordering::Relaxed);
    self.unread.store(stats.unread, Ordering::Relaxed);
    let rtt = match stats.round_trip {
      Some(dur) => {
        let max_valid = NO_RTT.saturating_sub(1);
        u64::try_from(dur.as_nanos())
          .unwrap_or(max_valid)
          .min(max_valid)
      }
      None => NO_RTT,
    };
    self.round_trip_nanos.store(rtt, Ordering::Relaxed);
    self
      .interim_dropped
      .store(stats.interim_dropped, Ordering::Relaxed);
  }

  pub(crate) fn load(&self) -> Stats {
    let rtt_raw = self.round_trip_nanos.load(Ordering::Relaxed);
    let round_trip = if rtt_raw == NO_RTT {
      None
    } else {
      Some(Duration::from_nanos(rtt_raw))
    };
    Stats {
      open: self.open.load(Ordering::Relaxed),
      opened: self.opened.load(Ordering::Relaxed),
      refused: self.refused.load(Ordering::Relaxed),
      failed: self.failed.load(Ordering::Relaxed),
      queued: self.queued.load(Ordering::Relaxed),
      sent: self.sent.load(Ordering::Relaxed),
      received: self.received.load(Ordering::Relaxed),
      unread: self.unread.load(Ordering::Relaxed),
      round_trip,
      interim_dropped: self.interim_dropped.load(Ordering::Relaxed),
    }
  }
}

/// Shared state visible to handles, body readers, stream pull wakers, and the owner.
pub(crate) struct Hub<Ro: DriverRole<S>, S: Sharing> {
  pub(crate) inbox: Inbox<Ro::Command, S>,
  /// Second small inbox for outbound channel readiness notifications. Always uses [`Threads`]
  /// because a [`Waker`] must be `Send`.
  pub(crate) pulls: Arc<Inbox<StreamKey, Threads>>,
  /// Whether the peer has less than half of the connection receive window left.
  pub(crate) low: S::Flag,
  pub(crate) open: HubAtomicBool,
  pub(crate) free: HubAtomicUsize,
  pub(crate) queued: HubAtomicUsize,
  pub(crate) max_queued: usize,
  pub(crate) send_high_water: usize,
  pub(crate) stats: HubStats,
  pub(crate) change: S::Lock<Told>,
  pub(crate) info: Arc<ConnectInfo>,
  pub(crate) clock: fn() -> Instant,
}

impl<Ro: DriverRole<S>, S: Sharing> Hub<Ro, S> {
  pub(crate) fn new(
    published: Published,
    max_queued: usize,
    send_high_water: usize,
    stats: Stats,
    info: Arc<ConnectInfo>,
    clock: fn() -> Instant,
  ) -> Self {
    Self {
      inbox: Inbox::new(),
      pulls: Arc::new(Inbox::new()),
      low: Flag::new(false),
      open: HubAtomicBool::new(published.open),
      free: HubAtomicUsize::new(published.free),
      queued: HubAtomicUsize::new(published.queued),
      max_queued,
      send_high_water,
      stats: HubStats::new(stats),
      change: Lock::new(Told::new()),
      info,
      clock,
    }
  }
}

/// Tracks last-published pool counters so unchanged rounds touch no atomics or locks.
#[derive(Clone, Copy)]
pub(crate) struct Published {
  pub(crate) open: bool,
  pub(crate) free: usize,
  pub(crate) queued: usize,
}

/// Role-specific behavior plugged into [`Owner`].
pub(crate) trait DriverRole<S: Sharing>: Role + Sized + 'static {
  /// Command sent from handles and body readers to the owner through [`Hub::inbox`].
  type Command: 'static;
  /// Per-stream state held beside [`Engine`].
  type Ports;

  /// Per-round engine maintenance (for example, refreshing the HTTP `date` header on a server).
  fn before_round(engine: &mut Engine<Self, Bytes>);

  /// Builds a server body-begin command for `key`, or `None` on a client.
  fn begin_cmd(key: StreamKey) -> Option<Self::Command>;

  /// Builds a credit-collection command for `key`.
  fn credit_cmd(key: StreamKey) -> Self::Command;

  /// Builds a boxed collect command.
  fn collect_cmd(collect: Box<Collect<S>>) -> Self::Command;

  /// Recovers a collect command after an inbox push refusal.
  fn into_collect(cmd: Self::Command) -> Option<Box<Collect<S>>>;

  /// Builds a body-release command for `key`.
  fn released_cmd(key: StreamKey, kind: ReleaseKind) -> Self::Command;

  /// Returns `true` if `cmd` is a client graceful `Shutdown` command.
  fn is_shutdown_cmd(cmd: &Self::Command) -> bool;

  /// Enqueues a newly drained command into `commands`.
  fn enqueue_command(commands: &mut VecDeque<Self::Command>, cmd: Self::Command);

  /// Carries out one command from the front of `commands`; returns `true` if work was done.
  fn handle_command(
    cmd: Self::Command,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    ports: &mut Self::Ports,
    hub: &S::Ref<Hub<Self, S>>,
    handles_gone: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Returns `true` while at least one outbound channel receiver is open on a live port.
  fn has_open_receivers(ports: &Self::Ports) -> bool;

  /// Polls the outbound channel receiver for `key` and feeds chunks into `engine`.
  fn feed(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Marks `key` hungry again and feeds it from its outbound channel receiver.
  fn on_hungry(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Retires any completed ports whose outbound body finished flushing in `engine`.
  fn retire_flushed(
    ports: &mut Self::Ports,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
  ) -> bool;

  /// Handles one inbound item emitted by the engine while the engine is borrowed.
  fn on_item(ports: &mut Self::Ports, item: Inbound<'_>, info: &Arc<ConnectInfo>);

  /// Applies credit, body-late checks, and resets noted in `ports` during the preceding engine call.
  fn apply_notes(ports: &mut Self::Ports, now: Instant, engine: &mut Engine<Self, Bytes>);

  /// Hands over responses, body chunks, endings, collectors, and low-window sweeps.
  fn hand_over(
    ports: &mut Self::Ports,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    hub: &S::Ref<Hub<Self, S>>,
    was_low: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Publishes updated pool counters and `Change::NotOpen` if anything changed.
  fn publish_hub(
    engine: &Engine<Self, Bytes>,
    hub: &Hub<Self, S>,
    published: &mut Published,
    wake: &mut Vec<Waker>,
  );

  /// Returns `true` when at least one server exchange is waiting in the ready list.
  fn has_ready(ports: &Self::Ports) -> bool;

  /// Returns `true` if no ports remain live.
  fn is_ports_empty(ports: &Self::Ports) -> bool;

  /// Returns the number of live ports for `Debug`.
  fn ports_len(ports: &Self::Ports) -> usize;

  /// Shrinks empty port tables beyond their resting capacity after an idle pause.
  fn maybe_shrink(ports: &mut Self::Ports);

  /// Whether [`maybe_shrink`](Self::maybe_shrink) would give memory back.
  fn has_grown(ports: &Self::Ports) -> bool;

  /// Answers all remaining ports, cells, collectors, and queued commands during [`Owner::finish`]
  /// or when an end in order begins. `refused` is the reason for requests that never reached the
  /// engine, if a `shutdown()` waited with them.
  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    hub: &S::Ref<Hub<Self, S>>,
    conn_error: Option<&Error>,
    refused: Option<Fault>,
    panicking: bool,
    wake: &mut Vec<Waker>,
  );
}

/// Step 5 of the owner turn loop: publish engine state before answers go out, hand over answers
/// and body progress, start shutdown if all handles are gone with no open ports, then publish
/// again in case handing over changed state.
///
/// Returns `(did_work, closed)`. When `closed` is `true`, the caller runs `on_closed` without
/// draining `wake` yet so close-path publishing runs first.
#[inline]
#[allow(clippy::too_many_arguments)] // internal turn-loop step shared with the loom model
pub(crate) fn step_hand_over<Ro: DriverRole<S>, S: Sharing>(
  engine: &mut Engine<Ro, Bytes>,
  ports: &mut Ro::Ports,
  hub: &S::Ref<Hub<Ro, S>>,
  published: &mut Published,
  was_low: &mut bool,
  handles_gone: bool,
  now: Instant,
  wake: &mut Vec<Waker>,
) -> (bool, bool) {
  let mut did_work = false;
  Ro::publish_hub(engine, hub, published, wake);
  if Ro::hand_over(ports, now, engine, hub, was_low, wake) {
    did_work = true;
  }
  if engine.stage() == Stage::Closed {
    return (did_work, true);
  }
  if handles_gone
    && Ro::is_ports_empty(ports)
    && matches!(engine.stage(), Stage::Handshake | Stage::Open)
  {
    fulmar_trace::debug!(
      is_client = Ro::IS_CLIENT,
      "last handle dropped with no open ports; shutting down"
    );
    engine.shutdown(now);
    did_work = true;
    if engine.stage() == Stage::Closed {
      return (did_work, true);
    }
  }
  Ro::publish_hub(engine, hub, published, wake);
  for waker in wake.drain(..) {
    waker.wake();
  }
  (did_work, false)
}

/// Replaces `slot` with a clone of `waker` unless it already wakes the same task.
#[must_use]
pub(crate) fn park_waker(slot: &mut Option<Waker>, waker: &Waker) -> Option<Waker> {
  match slot {
    Some(existing) if existing.will_wake(waker) => None,
    _ => slot.replace(waker.clone()),
  }
}

/// Single-task owner driving one HTTP/2 [`Engine`], [`NetStream`], [`LazyTimer`], and [`Hub`].
pub(crate) struct Owner<Ro: DriverRole<S>, N: Net, S: Sharing> {
  pub(crate) engine: Engine<Ro, Bytes>,
  io: Option<NetStream<N::TcpStream>>,
  base: Progress,
  told: u64,
  write_failed: bool,
  write_error: Option<Error>,
  driver_error: Option<Error>,
  handles_gone: bool,
  finished: bool,
  was_low: bool,
  last_now: Instant,
  linger: Option<Duration>,
  orderly_end: OrderlyEnd,
  published: Published,
  timer: LazyTimer<N::Runtime>,
  hub: S::Ref<Hub<Ro, S>>,
  ports: Ro::Ports,
  commands: VecDeque<Ro::Command>,
  taken: Vec<Ro::Command>,
  pulled: Vec<StreamKey>,
  wake: Vec<Waker>,
  #[cfg(test)]
  pub(crate) panic_after: Option<usize>,
}

impl<Ro: DriverRole<S>, N: Net, S: Sharing> Unpin for Owner<Ro, N, S> {}

impl<Ro: DriverRole<S>, N: Net, S: Sharing> fmt::Debug for Owner<Ro, N, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Owner")
      .field("is_client", &Ro::IS_CLIENT)
      .field("stage", &self.engine.stage())
      .field("ports", &Ro::ports_len(&self.ports))
      .field("commands", &self.commands.len())
      .field("has_stream", &self.io.is_some())
      .field("unflushed", &self.engine.unflushed)
      .field("write_failed", &self.write_failed)
      .field("orderly_end", &self.orderly_end)
      .field("finished", &self.finished)
      .finish()
  }
}

/// Disjoint mutable borrow of an [`Owner`]'s internals for direct on-task server actions.
pub(crate) struct OwnerParts<'a, Ro: DriverRole<S>, S: Sharing> {
  pub(crate) engine: &'a mut Engine<Ro, Bytes>,
  pub(crate) ports: &'a mut Ro::Ports,
  pub(crate) hub: &'a S::Ref<Hub<Ro, S>>,
  pub(crate) wake: &'a mut Vec<Waker>,
}

impl<Ro: DriverRole<S>, N: Net, S: Sharing> Owner<Ro, N, S> {
  /// Constructs an owner over an already-initialized engine, stream, hub, and ports.
  pub(crate) fn new(
    mut engine: Engine<Ro, Bytes>,
    io: NetStream<N::TcpStream>,
    now: Instant,
    hub: S::Ref<Hub<Ro, S>>,
    ports: Ro::Ports,
    published: Published,
  ) -> Self {
    engine.set_vectored(io.is_write_vectored());
    engine.set_record_size(io.record_plaintext());
    let base = io.progress();
    fulmar_trace::debug!(
      is_client = Ro::IS_CLIENT,
      vectored = io.is_write_vectored(),
      "http2 connection opened"
    );
    Self {
      engine,
      io: Some(io),
      base,
      told: 0,
      write_failed: false,
      write_error: None,
      driver_error: None,
      handles_gone: false,
      finished: false,
      was_low: false,
      last_now: now,
      linger: None,
      orderly_end: OrderlyEnd::Active,
      published,
      timer: LazyTimer::new(),
      hub,
      ports,
      commands: VecDeque::new(),
      taken: Vec::new(),
      pulled: Vec::new(),
      wake: Vec::new(),
      #[cfg(test)]
      panic_after: None,
    }
  }

  /// Configures the orderly-close `linger` timeout.
  pub(crate) const fn with_linger(mut self, linger: Option<Duration>) -> Self {
    self.linger = linger;
    self
  }

  /// Borrows the shared hub.
  #[inline]
  pub(crate) fn hub(&self) -> &S::Ref<Hub<Ro, S>> {
    &self.hub
  }

  /// Borrows the port table for internal unit tests.
  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) fn ports(&self) -> &Ro::Ports {
    &self.ports
  }

  /// Disjointly borrows engine, ports, hub, and wake buffer for direct on-task server actions.
  #[inline]
  pub(crate) fn parts_mut(&mut self) -> OwnerParts<'_, Ro, S> {
    OwnerParts {
      engine: &mut self.engine,
      ports: &mut self.ports,
      hub: &self.hub,
      wake: &mut self.wake,
    }
  }

  /// Number of octets currently queued in the engine's outbound batch.
  #[inline]
  pub(crate) fn outbound_len(&self) -> usize {
    self.engine.outbound().len()
  }

  /// Whether this owner has finished and torn down the connection.
  #[inline]
  pub(crate) const fn is_finished(&self) -> bool {
    self.finished
  }

  /// Whether the end in order (`poll_shutdown` / `poll_discard`) has begun.
  #[inline]
  pub(crate) fn in_orderly_end(&self) -> bool {
    self.orderly_end != OrderlyEnd::Active
  }

  /// Releases empty owner scratch and inbox buffers after an idle pause with no live ports.
  fn shrink_owner_buffers(&mut self) {
    if !Ro::is_ports_empty(&self.ports) {
      return;
    }
    if self.commands.is_empty() && is_over(self.commands.capacity()) {
      self.commands.shrink_to_fit();
    }
    if self.taken.is_empty() && is_over(self.taken.capacity()) {
      self.taken.shrink_to_fit();
    }
    if self.pulled.is_empty() && is_over(self.pulled.capacity()) {
      self.pulled.shrink_to_fit();
    }
    if self.wake.is_empty() && is_over(self.wake.capacity()) {
      self.wake.shrink_to_fit();
    }
    self.hub.inbox.shrink_to_fit();
    self.hub.pulls.shrink_to_fit();
  }

  /// Whether the ports, scratch buffers, or inboxes hold memory that an idle pause gives back.
  ///
  /// True only for what [`DriverRole::maybe_shrink`] and
  /// [`shrink_owner_buffers`](Self::shrink_owner_buffers) do give back. Anything else would start
  /// the clock anew behind each pause.
  fn has_grown(&self) -> bool {
    if !Ro::is_ports_empty(&self.ports) {
      return false;
    }
    Ro::has_grown(&self.ports)
      || (self.commands.is_empty() && is_over(self.commands.capacity()))
      || (self.taken.is_empty() && is_over(self.taken.capacity()))
      || (self.pulled.is_empty() && is_over(self.pulled.capacity()))
      || (self.wake.is_empty() && is_over(self.wake.capacity()))
      || self.hub.inbox.has_spare_capacity()
      || self.hub.pulls.has_spare_capacity()
  }

  /// The capacities of `commands`, `taken`, `pulled` and `wake`.
  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) fn buffer_capacities(&self) -> [usize; 4] {
    [
      self.commands.capacity(),
      self.taken.capacity(),
      self.pulled.capacity(),
      self.wake.capacity(),
    ]
  }

  /// Returns live engine statistics while active, or the final snapshot once finished.
  pub(crate) fn stats(&self) -> Stats {
    if self.finished {
      self.hub.stats.load()
    } else {
      self.engine.stats()
    }
  }

  /// Initiates graceful shutdown directly on the owner's task without going through the inbox.
  pub(crate) fn shutdown_direct(&mut self) {
    if self.finished || self.in_orderly_end() {
      return;
    }
    let now = (self.hub.clock)();
    self.last_now = now;
    fulmar_trace::debug!(
      is_client = Ro::IS_CLIENT,
      "owner requested graceful http2 shutdown"
    );
    self.engine.shutdown(now);
  }

  /// Puts what lies in the inbox behind the commands that wait already.
  fn take_inbox(&mut self) {
    self.hub.inbox.take(&mut self.taken);
    for cmd in self.taken.drain(..) {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
  }

  /// Drains any pending inbox commands directly on the owner's task so an immediate on-task
  /// action (such as `ServerConnection::respond` right after `Responder::inform`) preserves FIFO
  /// command ordering. Takes no lock when the inbox is empty.
  pub(crate) fn drain_inbox_direct(&mut self, now: Instant) -> Result<(), Error> {
    if self.finished || self.in_orderly_end() {
      return Ok(());
    }
    self.last_now = now;
    self.take_inbox();
    if !self.commands.is_empty() {
      Ro::before_round(&mut self.engine);
    }
    while let Some(cmd) = self.commands.pop_front() {
      let _ = Ro::handle_command(
        cmd,
        now,
        &mut self.engine,
        &mut self.ports,
        &self.hub,
        &mut self.handles_gone,
        &mut self.wake,
      );
      if self.engine.stage() == Stage::Closed {
        if !self.ends_in_order() {
          return self.abrupt_end();
        }
        break;
      }
    }
    // The next turn may be far away.
    self.engine.settle_now(now);
    for waker in self.wake.drain(..) {
      waker.wake();
    }
    Ok(())
  }

  /// Advances the connection through at most [`MAX_ROUNDS`] rounds.
  pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    self.poll_with_options(cx, false)
  }

  /// Advances the connection through at most [`MAX_ROUNDS`] rounds.
  ///
  /// When `stop_on_ready` is `true`, returns `Poll::Pending` without parking as soon as a round
  /// leaves a ready server request with outbound bytes below `write_burst`, so `poll_next_request`
  /// hands out the request without paying a redundant park lock.
  pub(crate) fn poll_with_options(
    &mut self,
    cx: &mut Context<'_>,
    stop_on_ready: bool,
  ) -> Poll<Result<(), Error>> {
    if self.finished {
      return Poll::Ready(Ok(()));
    }
    if self.in_orderly_end() {
      return self.poll_orderly_end(cx);
    }

    for round in 0..MAX_ROUNDS {
      let now = (self.hub.clock)();
      self.last_now = now;
      Ro::before_round(&mut self.engine);
      let stage_before = self.engine.stage();
      let mut did_work = false;

      // 1. commands (and `pulls` while any outbound channel receiver is open)
      self.take_inbox();
      #[cfg(test)]
      let mut carried_out: usize = 0;
      while !self.commands.is_empty() {
        #[cfg(test)]
        if let Some(limit) = self.panic_after
          && carried_out >= limit
        {
          panic!("test panic_after hook triggered");
        }
        let Some(cmd) = self.commands.pop_front() else {
          break;
        };
        #[cfg(test)]
        {
          carried_out = carried_out.saturating_add(1);
        }
        if Ro::handle_command(
          cmd,
          now,
          &mut self.engine,
          &mut self.ports,
          &self.hub,
          &mut self.handles_gone,
          &mut self.wake,
        ) {
          did_work = true;
        }
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
      }
      if Ro::has_open_receivers(&self.ports) {
        // A request that a command has just failed keeps that reason, whatever its body says next.
        let info = &self.hub.info;
        let ports = &mut self.ports;
        self
          .engine
          .drain_pending_failures(&mut |item: Inbound<'_>| Ro::on_item(ports, item, info));
        self.hub.pulls.take(&mut self.pulled);
        let mut finish_now = false;
        for key in self.pulled.drain(..) {
          if Ro::feed(&mut self.ports, key, now, &mut self.engine, &mut self.wake) {
            did_work = true;
          }
          if self.engine.stage() == Stage::Closed {
            finish_now = true;
            break;
          }
        }
        if finish_now {
          return self.on_closed(cx, now);
        }
      }

      // When sealed bytes wait unsent and a deadline has arrived, what waits has its clock first.
      // With nothing waiting, reading stays ahead of the clock so an already-arrived answer wins.
      if self.io.as_ref().is_some_and(|io| io.waiting() > 0) && self.step_deadline(now) {
        did_work = true;
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
      }

      // 2. read
      let mut read_in_round: usize = 0;
      while !matches!(self.engine.stage(), Stage::Closing | Stage::Closed)
        && read_in_round < READ_ROUND_LIMIT
      {
        let need_fill = self.io.as_mut().is_some_and(|io| io.filled().is_empty());
        if need_fill {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_fill(cx, READ_CHUNK_LIMIT),
            None => Poll::Ready(Ok(0)),
          };
          if self.account(now).is_none() {
            return Poll::Ready(self.abrupt_end());
          }
          if self.engine.stage() == Stage::Closed {
            return self.on_closed(cx, now);
          }
          match poll {
            Poll::Pending if self.write_failed => {
              let error = Error::new(ErrorKind::Io, RetryClass::Unknown);
              return Poll::Ready(self.transport_ended(now, true, error));
            }
            Poll::Pending => break,
            Poll::Ready(Ok(0)) => {
              let error = Error::new(ErrorKind::Closed, RetryClass::Unknown);
              return Poll::Ready(self.transport_ended(now, false, error));
            }
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(self.transport_ended(now, true, err)),
          }
        }

        let Some(io) = self.io.as_mut() else {
          break;
        };
        let input = io.filled();
        let len = input.len();
        if len == 0 {
          break;
        }
        did_work = true;
        read_in_round = read_in_round.saturating_add(len);
        let info = &self.hub.info;
        let ports = &mut self.ports;
        let res = self
          .engine
          .receive(now, input, |item| Ro::on_item(ports, item, info));
        io.consume(len);
        if let Err(fault) = res {
          self.record_error(Error::from(fault));
        }
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
        Ro::apply_notes(&mut self.ports, now, &mut self.engine);
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
      }

      // 3. time
      if self.step_deadline(now) {
        did_work = true;
      }

      // 4. the end?
      if self.engine.stage() == Stage::Closed {
        return self.on_closed(cx, now);
      }

      // 5. hand over
      let (handed, closed) = step_hand_over(
        &mut self.engine,
        &mut self.ports,
        &self.hub,
        &mut self.published,
        &mut self.was_low,
        self.handles_gone,
        now,
        &mut self.wake,
      );
      if handed {
        did_work = true;
      }
      if closed {
        return self.on_closed(cx, now);
      }

      // 6. write: each time first what the transport has taken and not passed on, then a new batch
      let mut written_in_round: usize = 0;
      while !self.write_failed {
        let Some(io) = self.io.as_mut() else {
          break;
        };
        if self.engine.unflushed || io.waiting() > 0 {
          let poll = io.poll_flush(cx);
          if matches!(poll, Poll::Ready(Ok(()))) {
            self.engine.set_unflushed(false);
          }
          if self.account(now).is_none() {
            return Poll::Ready(self.abrupt_end());
          }
          match poll {
            Poll::Pending => break,
            Poll::Ready(Ok(())) => did_work = true,
            Poll::Ready(Err(err)) => {
              self.write_failed = true;
              self.write_error.get_or_insert(err);
              did_work = true;
              break;
            }
          }
        }
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
        if written_in_round >= WRITE_ROUND_LIMIT {
          break;
        }

        while let Some(key) = self.engine.next_hungry() {
          if Ro::on_hungry(&mut self.ports, key, now, &mut self.engine, &mut self.wake) {
            did_work = true;
          }
          if self.engine.stage() == Stage::Closed {
            return self.on_closed(cx, now);
          }
        }
        self.engine.fill(now);
        if self.engine.stage() == Stage::Closed {
          return self.on_closed(cx, now);
        }
        if Ro::retire_flushed(&mut self.ports, now, &mut self.engine) {
          did_work = true;
          if self.handles_gone
            && Ro::is_ports_empty(&self.ports)
            && matches!(self.engine.stage(), Stage::Handshake | Stage::Open)
          {
            self.engine.shutdown(now);
          }
          if self.engine.stage() == Stage::Closed {
            return self.on_closed(cx, now);
          }
        }
        if self.engine.outbound().is_empty() {
          break;
        }
        let poll = {
          let mut slices = [IoSlice::new(&[]); MAX_WRITE_SLICES];
          let count = self.engine.outbound().slices(&mut slices);
          let parts = slices.get(..count).unwrap_or_default();
          match self.io.as_mut() {
            Some(io) => io.poll_write(cx, parts),
            None => break,
          }
        };
        if self.account(now).is_none() {
          return Poll::Ready(self.abrupt_end());
        }
        match poll {
          Poll::Ready(Ok(n)) if n > 0 => {
            written_in_round = written_in_round.saturating_add(n);
            did_work = true;
          }
          Poll::Ready(Ok(_)) | Poll::Pending => break,
          Poll::Ready(Err(err)) => {
            self.write_failed = true;
            self.write_error.get_or_insert(err);
            did_work = true;
            break;
          }
        }
      }

      for waker in self.wake.drain(..) {
        waker.wake();
      }

      // 7. the end?
      if self.engine.stage() == Stage::Closed {
        return self.on_closed(cx, now);
      }
      if self.engine.stage() == Stage::Closing {
        if self.write_failed {
          let error = Error::new(ErrorKind::Io, RetryClass::Unknown);
          return Poll::Ready(self.transport_ended(now, true, error));
        }
        // A client has offered its `GOAWAY`, and does not wait until the peer takes it.
        if Ro::IS_CLIENT && self.engine.fatal_fault.is_some() {
          return Poll::Ready(self.finish());
        }
      }

      if self.engine.stage() != stage_before {
        if self.engine.stage() == Stage::Draining {
          fulmar_trace::debug!(is_client = Ro::IS_CLIENT, "http2 connection draining");
        }
        did_work = true;
      }

      if stop_on_ready
        && self.engine.stage() != Stage::Closing
        && Ro::has_ready(&self.ports)
        && self.engine.outbound().len() < self.engine.options.write_burst()
      {
        self.hub.stats.store(self.engine.stats());
        if let Some(io) = self.io.as_mut() {
          io.settle();
        }
        return Poll::Pending;
      }

      if !did_work {
        // The engine has looked at its own tables when the last stream retired. The lists here can
        // grow without them, by many commands for one stream.
        if self.engine.streams.is_empty() && !self.engine.shrink.runs() && self.has_grown() {
          self.engine.shrink_later(now);
        }
        self.hub.stats.store(self.engine.stats());
        debug_assert!(
          !self.engine.owes_settle,
          "the clocks know all that went out"
        );
        let timer_ready = self.timer.poll(cx, now, self.engine.deadline()).is_ready();
        let inbox_ready = if timer_ready {
          false
        } else {
          self.hub.inbox.poll_park(cx).is_ready()
        };
        let pulls_ready = if timer_ready || inbox_ready || !Ro::has_open_receivers(&self.ports) {
          false
        } else {
          self.hub.pulls.poll_park(cx).is_ready()
        };
        if !timer_ready && !inbox_ready && !pulls_ready {
          if let Some(io) = self.io.as_mut() {
            io.settle();
          }
          return Poll::Pending;
        }
      }

      if round.saturating_add(1) == MAX_ROUNDS {
        self.hub.stats.store(self.engine.stats());
        if let Some(io) = self.io.as_mut() {
          io.settle();
        }
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }
    }

    Poll::Pending
  }

  /// Runs the engine's clocks if one is due, and says whether it did.
  fn step_deadline(&mut self, now: Instant) -> bool {
    if self.engine.deadline().is_none_or(|deadline| deadline > now) {
      return false;
    }
    let shrink_before = self.engine.shrink_epoch();
    let info = &self.hub.info;
    let ports = &mut self.ports;
    let res = self
      .engine
      .handle_deadline(now, |item| Ro::on_item(ports, item, info));
    if let Err(fault) = res {
      self.record_error(Error::from(fault));
    }
    if self.engine.stage() != Stage::Closed {
      Ro::apply_notes(&mut self.ports, now, &mut self.engine);
      if self.engine.shrink_epoch() != shrink_before {
        Ro::maybe_shrink(&mut self.ports);
        self.shrink_owner_buffers();
      }
    }
    true
  }

  /// Whether a connection whose engine is over ends in order.
  fn ends_in_order(&self) -> bool {
    let gives_up = Ro::IS_CLIENT && self.engine.fatal_fault.is_some();
    !(self.engine.is_silent || self.write_failed || gives_up)
  }

  /// The one way out behind [`Stage::Closed`].
  fn on_closed(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<Result<(), Error>> {
    if self.ends_in_order() {
      self.enter_orderly_end(cx, now)
    } else {
      Poll::Ready(self.abrupt_end())
    }
  }

  /// The one way out behind the transport's end: it was read, or a write has failed and nothing is
  /// left to read. `failed` tells an error from the peer's own end. The error of a failed write
  /// goes before `error`, since it came first.
  fn transport_ended(&mut self, now: Instant, failed: bool, error: Error) -> Result<(), Error> {
    self.take_inbox();
    let _ = self.carry_out_shutdown(now);
    let stats = self.engine.stats();
    let lost = stats.open() > 0 || stats.queued() > 0 || self.engine.data_end > self.engine.flushed;
    if lost {
      let error = self.write_error.take().unwrap_or(error);
      self.record_error(error);
    }
    let info = &self.hub.info;
    let ports = &mut self.ports;
    self
      .engine
      .receive_end(now, failed, |item| Ro::on_item(ports, item, info));
    if failed || lost || !Ro::is_ports_empty(&self.ports) {
      self.abrupt_end()
    } else {
      self.finish()
    }
  }

  /// Carries out a `shutdown()` that still waits among the commands, and returns the reason that
  /// the requests which wait with it get.
  fn carry_out_shutdown(&mut self, now: Instant) -> Option<Fault> {
    if !self.commands.iter().any(Ro::is_shutdown_cmd) {
      return None;
    }
    self.engine.shutdown(now);
    self.engine.refuse_reason
  }

  /// Lets nobody in any more, and takes what still lies in the inbox.
  ///
  /// The reason and the closed counters come first: whoever the closed inbox refuses, and whoever
  /// is answered later, sees them.
  fn close_hub(&mut self) {
    if Ro::IS_CLIENT
      && let Some(reason) = self.engine.refuse_reason
      && reason.code().is_some()
    {
      self.hub.change.with(|told| {
        told.refuse.get_or_insert(reason);
      });
    }
    self.published = Published {
      open: false,
      free: 0,
      queued: 0,
    };
    self.hub.open.store(false, Ordering::Release);
    self.hub.free.store(0, Ordering::Release);
    self.hub.queued.store(0, Ordering::Release);
    for cmd in self.hub.inbox.close() {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
    let _ = self.hub.pulls.close();
  }

  /// Begins the end in order: closes the inbox, hands over all that is there, answers whoever is
  /// left, and goes on to shut our side.
  fn enter_orderly_end(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<Result<(), Error>> {
    Ro::publish_hub(&self.engine, &self.hub, &mut self.published, &mut self.wake);
    self.close_hub();

    // The engine may still hold failures that no call has given out.
    self.step_deadline(now);
    Ro::apply_notes(&mut self.ports, now, &mut self.engine);
    let _ = Ro::hand_over(
      &mut self.ports,
      now,
      &mut self.engine,
      &self.hub,
      &mut self.was_low,
      &mut self.wake,
    );
    Ro::finish_remaining(
      &mut self.ports,
      &mut self.commands,
      &self.hub,
      self.driver_error.as_ref(),
      None,
      false,
      &mut self.wake,
    );
    for waker in self.wake.drain(..) {
      waker.wake();
    }
    self.orderly_end = OrderlyEnd::Shutdown {
      deadline: self.linger.and_then(|limit| now.checked_add(limit)),
    };
    self.poll_orderly_end(cx)
  }

  /// Drives the end in order (`poll_shutdown`, then `poll_discard`), which is over when the peer
  /// closes, [`DISCARD_LIMIT`] octets are discarded, an error occurs, or `linger` expires.
  fn poll_orderly_end(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    loop {
      let now = (self.hub.clock)();
      self.last_now = now;
      match self.orderly_end {
        OrderlyEnd::Active => return Poll::Ready(self.abort_stream_and_finish()),
        OrderlyEnd::Shutdown { deadline } => {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_shutdown(cx),
            None => return Poll::Ready(self.finish()),
          };
          if self.account(now).is_none() {
            return Poll::Ready(self.abort_stream_and_finish());
          }
          match poll {
            Poll::Ready(Ok(())) => {
              self.orderly_end = OrderlyEnd::Discard {
                deadline,
                discarded: 0,
              };
            }
            Poll::Ready(Err(_)) => {
              return Poll::Ready(self.abort_stream_and_finish());
            }
            Poll::Pending => {
              if self.timer.poll(cx, now, deadline).is_ready() {
                return Poll::Ready(self.abort_stream_and_finish());
              }
              if let Some(io) = self.io.as_mut() {
                io.settle();
              }
              return Poll::Pending;
            }
          }
        }
        OrderlyEnd::Discard {
          deadline,
          mut discarded,
        } => loop {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_discard(cx),
            None => return Poll::Ready(self.finish()),
          };
          match poll {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
              drop(self.io.take());
              return Poll::Ready(self.finish());
            }
            Poll::Ready(Ok(n)) => {
              discarded = discarded.saturating_add(n);
              self.orderly_end = OrderlyEnd::Discard {
                deadline,
                discarded,
              };
              if discarded >= DISCARD_LIMIT {
                drop(self.io.take());
                return Poll::Ready(self.finish());
              }
            }
            Poll::Pending => {
              if self.timer.poll(cx, now, deadline).is_ready() {
                drop(self.io.take());
                return Poll::Ready(self.finish());
              }
              return Poll::Pending;
            }
          }
        },
      }
    }
  }

  /// Aborts and drops the transport stream, then finishes teardown.
  fn abort_stream_and_finish(&mut self) -> Result<(), Error> {
    if let Some(io) = self.io.as_mut() {
      io.abort();
    }
    drop(self.io.take());
    self.finish()
  }

  /// The end that is not in order. A server aborts its transport, so that a peer in the middle of
  /// an answer sees a reset and not a clean end.
  fn abrupt_end(&mut self) -> Result<(), Error> {
    if Ro::IS_CLIENT {
      self.finish()
    } else {
      self.abort_stream_and_finish()
    }
  }

  /// Tells the engine how far `io.progress()` has come.
  ///
  /// Must stand behind every stream call, including calls that failed. Uses `base.taken()`
  /// for both `taken` and `exposed`, and `base.wire()` for `wire`. Returns how many octets were
  /// newly taken, or `None` if the stream over-reported them (`WriteOverrun`), recording an
  /// [`ErrorKind::Internal`] fault.
  fn account(&mut self, now: Instant) -> Option<usize> {
    let Some(io) = self.io.as_ref() else {
      return Some(0);
    };
    let p = io.progress();
    let exposed = p.exposed().saturating_sub(self.base.taken());
    let wire = p.wire().saturating_sub(self.base.wire());
    let taken = p.taken().saturating_sub(self.base.taken());
    let new = usize::try_from(taken.saturating_sub(self.told)).unwrap_or(usize::MAX);
    let overrun = self.engine.taken(new).is_err();
    if overrun {
      self.write_failed = true;
      self.record_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
    } else if new > 0 {
      self.told = taken;
      self.engine.set_unflushed(true);
    }
    self.engine.written(now, exposed, wire);
    (!overrun).then_some(new)
  }

  fn record_error(&mut self, err: Error) {
    self.driver_error.get_or_insert(err);
  }

  /// Ends the connection: closes the inboxes, drops the stream first, aborts the engine
  /// (unless unwinding from a panic), answers every remaining port, cell, collector, and
  /// queued command, publishes `Change::Ended`, and wakes every waiter.
  fn finish(&mut self) -> Result<(), Error> {
    if self.finished {
      return Ok(());
    }
    self.finished = true;
    let panicking = std::thread::panicking();

    // 1. Let nobody in any more, and collect any commands still waiting.
    self.close_hub();

    // 2. Drop the stream BEFORE aborting the engine, filling replies, or publishing `Ended`.
    if self.io.is_some() {
      let mut cx = Context::from_waker(Waker::noop());
      if Ro::IS_CLIENT
        && !panicking
        && self.engine.stage() == Stage::Closing
        && !self.write_failed
        && !self.engine.outbound().is_empty()
      {
        let mut slices = [IoSlice::new(&[]); MAX_WRITE_SLICES];
        let count = self.engine.outbound().slices(&mut slices);
        let parts = slices.get(..count).unwrap_or_default();
        if let Some(io) = self.io.as_mut() {
          let _ = io.poll_write(&mut cx, parts);
        }
        let _ = self.account(self.last_now);
        if let Some(io) = self.io.as_mut() {
          let _ = io.poll_flush(&mut cx);
        }
        let _ = self.account(self.last_now);
      }
      let should_abort = panicking
        || (!Ro::IS_CLIENT && self.write_failed)
        || self.io.as_ref().is_some_and(|io| io.waiting() > 0);
      if should_abort {
        if let Some(io) = self.io.as_mut() {
          io.abort();
        }
      } else {
        if let Some(io) = self.io.as_mut() {
          let _ = io.poll_shutdown(&mut cx);
        }
        let _ = self.account(self.last_now);
      }
      drop(self.io.take());
    }

    // 3. Abort remaining streams in the engine (skipped during panic unwinding).
    let mut refused = None;
    if !panicking {
      refused = self.carry_out_shutdown(self.last_now);
      let info = &self.hub.info;
      let ports = &mut self.ports;
      self.engine.abort(|item| Ro::on_item(ports, item, info));
    }

    // 4. Answer every remaining port, cell, collector, and queued command.
    Ro::finish_remaining(
      &mut self.ports,
      &mut self.commands,
      &self.hub,
      self.driver_error.as_ref(),
      refused,
      panicking,
      &mut self.wake,
    );

    // 5. Publish final stats and `Ended`, then wake all collected wakers outside any lock.
    if !panicking {
      self.hub.stats.store(self.engine.stats());
    }
    let janitor = self.hub.change.with(|told| {
      told.state = Change::Ended;
      told.waker.take()
    });
    if let Some(waker) = janitor {
      self.wake.push(waker);
    }
    for waker in self.wake.drain(..) {
      waker.wake();
    }

    if let Some(fault) = self.engine.fatal_fault {
      self.record_error(Error::from(fault));
    }

    fulmar_trace::debug!(
      is_client = Ro::IS_CLIENT,
      panicking,
      has_error = self.driver_error.is_some(),
      "http2 connection closed"
    );

    match self.driver_error.take() {
      Some(err) => Err(err),
      None => Ok(()),
    }
  }
}

impl<Ro: DriverRole<S>, N: Net, S: Sharing> Drop for Owner<Ro, N, S> {
  fn drop(&mut self) {
    if !self.finished {
      let _ = self.finish();
    }
  }
}

#[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
mod overrun_tests {
  use super::*;
  use crate::{
    Options,
    driver::ports::Ports,
    engine::{Client, RequestSettings},
  };
  use agnostic_net::tokio::{Net as TokioNet, TcpStream as TokioTcp};
  use fulmar_proto::{BodyLength, ConnectInfo, Request};
  use http_sim::{Plan, h2::H2Server, link};
  use std::{future::Future as _, sync::Arc};

  #[tokio::test(start_paused = true)]
  async fn account_write_overrun_updates_exposed_and_marks_write_failed() {
    let (c_end, s_end) = link(249, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let clock = || fulmar_net::LazyTimer::<<TokioNet as agnostic_net::Net>::Runtime>::now();
    let now = clock();
    let opts = Options::client();
    let engine = Engine::<Client, Bytes>::new(&opts, now).expect("engine");
    let published = Published {
      open: engine.is_open(),
      free: engine.free_streams(),
      queued: engine.queued(),
    };
    let hub = Arc::new(Hub::<Client, Threads>::new(
      published,
      opts.max_queued(),
      opts.limits().send_high_water(),
      engine.stats(),
      Arc::new(ConnectInfo::new(None)),
      clock,
    ));
    let ports = Ports::new(opts.stream_window(), opts.timeouts().body());
    let mut owner =
      Owner::<Client, TokioNet, Threads>::new(engine, stream, now, hub, ports, published);
    let mut server = H2Server::new(s_end);
    let mut cx = Context::from_waker(Waker::noop());

    // Complete handshake so client can open a request immediately.
    let _ = owner.poll(&mut cx);
    {
      let mut srv = std::pin::pin!(server.run_script(|_, _| http_sim::h2::ScriptControl::Continue));
      let _ = srv.as_mut().poll(&mut cx);
    }
    let _ = owner.poll(&mut cx);

    let req = Request::post("http://sim.test/overrun")
      .unwrap()
      .into_parts()
      .0;
    let key = owner
      .engine
      .request(
        now,
        req,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("open");
    owner.engine.fill(now);
    assert!(!owner.engine.outbound().is_empty());

    // Write the request bytes to the transport so `io.progress().exposed()` advances past the
    // request's header block, then artificially roll `owner.told` back so `account` hits
    // `WriteOverrun`.
    {
      let mut slices = [IoSlice::new(&[]); MAX_WRITE_SLICES];
      let n = owner.engine.outbound().slices(&mut slices);
      let io = owner.io.as_mut().expect("io");
      let _ = io.poll_write(&mut cx, &slices[..n]);
      let _ = io.poll_flush(&mut cx);
    }
    owner.told = 0;

    assert!(owner.account(now).is_none(), "overrun must return None");
    assert!(
      owner.write_failed,
      "WriteOverrun must set write_failed so finish writes nothing more"
    );

    let mut class = None;
    owner.engine.abort(|item| {
      if let Inbound::Failed(f) = item
        && f.key() == key
      {
        class = Some(f.fault().retry_class());
      }
    });
    assert_eq!(
      class,
      Some(RetryClass::Unknown),
      "WriteOverrun must still advance engine.exposed via written() so K3 is Unknown"
    );
  }
}
