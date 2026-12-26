//! Role-agnostic HTTP/2 connection owner state machine, hub, accounting, and shutdown.
//!
//! One task polls [`Owner`]; all handles talk to it through [`Hub::inbox`]. Role-specific
//! commands and inbound-item handling live behind [`DriverRole`], so the turn loop,
//! stream progress accounting (`account`), and orderly/abortive teardown (`finish`) are
//! written once for both client and server roles.

use crate::{
  driver::body::{Collect, ReleaseKind},
  engine::{Engine, Fault, Inbound, Role, Stage, Stats, StreamKey, WIRE_PROGRESS_THRESHOLD},
};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, Progress};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, Phase, RetryClass,
  mux::{Flag, Inbox, Lock, Sharing, Threads},
};
use std::{
  collections::VecDeque,
  fmt,
  io::IoSlice,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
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

/// Maximum incoming octets discarded during server graceful close (`E3`) before dropping the stream.
const SERVER_DISCARD_LIMIT: usize = 256 * 1024;

/// Sentinel stored in [`HubStats::round_trip_nanos`] when no RTT has been measured.
const NO_RTT: u64 = u64::MAX;

/// Stages of an orderly close behind [`Stage::Closed`] (`poll_flush`, `poll_shutdown`, then
/// `poll_discard`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ServerEnd {
  /// Normal operation or `Stage::Closing`.
  Active,
  /// Final frames are in the transport buffer; driving `NetStream::poll_flush` before shutdown.
  Flush {
    deadline: Option<Instant>,
    linger_deadline: Option<Instant>,
  },
  /// Everything is out; driving `NetStream::poll_shutdown` within `linger`.
  Shutdown { deadline: Option<Instant> },
  /// `poll_shutdown` completed; discarding unread input via `NetStream::poll_discard`
  /// up to [`SERVER_DISCARD_LIMIT`] octets or `linger`.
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
  pub(crate) open: AtomicBool,
  pub(crate) free: AtomicUsize,
  pub(crate) queued: AtomicUsize,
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
      open: AtomicBool::new(published.open),
      free: AtomicUsize::new(published.free),
      queued: AtomicUsize::new(published.queued),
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

  /// Returns `true` if `cmd` is a client cancellation of a pending request.
  fn is_cancel_cmd(cmd: &Self::Command) -> bool;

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

  /// Returns `true` if any active exchange has not yet finished on the wire.
  fn has_unfinished(ports: &Self::Ports, engine: &Engine<Self, Bytes>) -> bool;

  /// Returns `true` if no ports remain live.
  fn is_ports_empty(ports: &Self::Ports) -> bool;

  /// Returns the number of live ports for `Debug`.
  fn ports_len(ports: &Self::Ports) -> usize;

  /// Returns `true` when at least one port still awaits a retried hand-over pass.
  fn has_pending_news(ports: &Self::Ports) -> bool;

  /// Answers queued admission commands that never reached the engine when entering orderly close.
  fn fail_queued_commands(
    commands: &mut VecDeque<Self::Command>,
    hub: &S::Ref<Hub<Self, S>>,
    shutdown: bool,
    wake: &mut Vec<Waker>,
  );

  /// Answers all remaining ports, cells, collectors, and queued commands during [`Owner::finish`]
  /// or at the door of orderly close before `linger`.
  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    hub: &S::Ref<Hub<Self, S>>,
    conn_error: Option<&Error>,
    shutdown: bool,
    panicking: bool,
    wake: &mut Vec<Waker>,
  );
}

/// Replaces `slot` with a clone of `waker` unless it already wakes the same task.
#[must_use]
pub(crate) fn park_waker(slot: &mut Option<Waker>, waker: &Waker) -> Option<Waker> {
  match slot {
    Some(existing) if existing.will_wake(waker) => None,
    _ => slot.replace(waker.clone()),
  }
}

/// Outcome of checking the engine's next deadline in [`Owner::step_deadline`].
enum DeadlineStep {
  Idle,
  Continued,
  Closed,
}

/// Single-task owner driving one HTTP/2 [`Engine`], [`NetStream`], [`LazyTimer`], and [`Hub`].
pub(crate) struct Owner<Ro: DriverRole<S>, N: Net, S: Sharing> {
  pub(crate) engine: Engine<Ro, Bytes>,
  io: Option<NetStream<N::TcpStream>>,
  base: Progress,
  told: u64,
  flushed_exposed: u64,
  flush_deadline: Option<Instant>,
  flush_wire_base: u64,
  unflushed: bool,
  write_failed: bool,
  write_lost_stream: bool,
  write_error: Option<Error>,
  driver_error: Option<Error>,
  handles_gone: bool,
  pending_shutdown: bool,
  finished: bool,
  was_low: bool,
  last_now: Instant,
  linger: Option<Duration>,
  server_end: ServerEnd,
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
      .field("unflushed", &self.unflushed)
      .field("write_failed", &self.write_failed)
      .field("server_end", &self.server_end)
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
      flushed_exposed: 0,
      flush_deadline: None,
      flush_wire_base: 0,
      unflushed: false,
      write_failed: false,
      write_lost_stream: false,
      write_error: None,
      driver_error: None,
      handles_gone: false,
      pending_shutdown: false,
      finished: false,
      was_low: false,
      last_now: now,
      linger: None,
      server_end: ServerEnd::Active,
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

  /// Whether orderly transport close (`poll_shutdown` / `poll_discard`) has begun.
  #[inline]
  pub(crate) fn in_orderly_end(&self) -> bool {
    self.server_end != ServerEnd::Active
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
    if self.finished || self.server_end != ServerEnd::Active {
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

  /// Drains any pending inbox commands directly on the owner's task so an immediate on-task
  /// action (such as `ServerConnection::respond` right after `Responder::inform`) preserves FIFO
  /// command ordering. Takes no lock when the inbox is empty.
  pub(crate) fn drain_inbox_direct(&mut self, now: Instant) -> Result<(), Error> {
    if self.finished || self.server_end != ServerEnd::Active {
      return Ok(());
    }
    self.last_now = now;
    self.hub.inbox.take(&mut self.taken);
    for cmd in self.taken.drain(..) {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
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
        if self.write_failed || self.driver_error.is_some() || self.engine.fatal_fault.is_some() {
          if let Some(err) = self.write_error.clone() {
            self.record_error(err);
          }
          return self.abrupt_end();
        }
        break;
      }
    }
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
    if self.server_end != ServerEnd::Active {
      return self.poll_server_end(cx);
    }

    for round in 0..MAX_ROUNDS {
      let now = (self.hub.clock)();
      self.last_now = now;
      Ro::before_round(&mut self.engine);
      let stage_before = self.engine.stage();
      let mut did_work = false;

      // 1. commands (and `pulls` while any outbound channel receiver is open)
      self.hub.inbox.take(&mut self.taken);
      for cmd in self.taken.drain(..) {
        Ro::enqueue_command(&mut self.commands, cmd);
      }
      // On a client batch with multiple commands including cancellations, apply all
      // cancellations first while deferring stream promotion and refusal-retry turns so capacity
      // freed by one cancellation cannot promote or spend a retry turn on another already-cancelled
      // queued request before its own cancellation runs.
      let mut pending_cancels = 0usize;
      let mut batch_has_shutdown = false;
      if Ro::IS_CLIENT && self.commands.len() > 1 {
        let mut saw_non_cancel = false;
        let mut needs_reorder = false;
        for cmd in &self.commands {
          if Ro::is_cancel_cmd(cmd) {
            pending_cancels = pending_cancels.saturating_add(1);
            if saw_non_cancel {
              needs_reorder = true;
            }
          } else {
            saw_non_cancel = true;
            if Ro::is_shutdown_cmd(cmd) {
              batch_has_shutdown = true;
            }
          }
        }
        if needs_reorder {
          let len = self.commands.len();
          for _ in 0..len {
            if let Some(cmd) = self.commands.pop_front() {
              if Ro::is_cancel_cmd(&cmd) {
                self.commands.push_back(cmd);
              } else {
                self.taken.push(cmd);
              }
            }
          }
          self.commands.extend(self.taken.drain(..));
        }
        if pending_cancels > 0 {
          self.engine.defer_open = true;
        }
      }
      #[cfg(test)]
      let mut carried_out: usize = 0;
      while !self.commands.is_empty() {
        #[cfg(test)]
        if let Some(limit) = self.panic_after
          && carried_out >= limit
        {
          self.engine.clear_defer_open();
          panic!("test panic_after hook triggered");
        }
        let Some(cmd) = self.commands.pop_front() else {
          break;
        };
        let was_cancel = pending_cancels > 0 && Ro::is_cancel_cmd(&cmd);
        let was_shutdown = Ro::is_shutdown_cmd(&cmd);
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
        if was_cancel {
          pending_cancels = pending_cancels.saturating_sub(1);
          if pending_cancels == 0 && !batch_has_shutdown {
            self.engine.resume_open(now);
          }
        } else if was_shutdown && self.engine.defer_open {
          self.engine.resume_open(now);
        }
        if self.engine.stage() == Stage::Closed {
          self.engine.clear_defer_open();
          return self.on_stage_closed(cx, now);
        }
      }
      if self.engine.defer_open {
        self.engine.resume_open(now);
        if self.engine.stage() == Stage::Closed {
          return self.on_stage_closed(cx, now);
        }
      }
      if Ro::has_open_receivers(&self.ports) {
        let info = &self.hub.info;
        let ports = &mut self.ports;
        self
          .engine
          .flush_pending_failures(|item| Ro::on_item(ports, item, info));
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
          return self.on_stage_closed(cx, now);
        }
      }

      // When sealed bytes wait unsent and a deadline has arrived, run the clock before reading so
      // a late write cannot flush during `poll_fill` at the very instant the timer expires. With
      // nothing waiting, reading stays ahead of the clock so an already-arrived answer wins.
      if self.io.as_ref().is_some_and(|io| io.waiting() > 0) {
        match self.step_deadline(now) {
          DeadlineStep::Idle => {}
          DeadlineStep::Continued => did_work = true,
          DeadlineStep::Closed => return self.on_stage_closed(cx, now),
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
            if !matches!(poll, Poll::Ready(Err(_))) && self.can_enter_orderly_end() {
              return self.enter_server_shutdown(cx, now);
            }
            return Poll::Ready(self.abrupt_end());
          }
          match poll {
            Poll::Pending => {
              if self.write_failed {
                self.fail_queued_if_client_shutdown();
                if self.has_open_or_queued_stream() || self.write_lost_stream {
                  let err = self
                    .write_error
                    .clone()
                    .unwrap_or_else(|| Error::new(ErrorKind::Io, RetryClass::Unknown));
                  self.record_error(err);
                }
                let info = &self.hub.info;
                let ports = &mut self.ports;
                self
                  .engine
                  .receive_end(now, true, |item| Ro::on_item(ports, item, info));
                return Poll::Ready(self.abrupt_end());
              }
              break;
            }
            Poll::Ready(Ok(0)) => {
              self.fail_queued_if_client_shutdown();
              let has_active = self.has_open_or_queued_stream() || self.write_lost_stream;
              if has_active {
                let err = self
                  .write_error
                  .clone()
                  .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown));
                self.record_error(err);
              }
              let plain_drop = !has_active
                && Ro::is_ports_empty(&self.ports)
                && (!Ro::IS_CLIENT || (!self.write_failed && self.driver_error.is_none()));
              let info = &self.hub.info;
              let ports = &mut self.ports;
              self
                .engine
                .receive_end(now, false, |item| Ro::on_item(ports, item, info));
              if plain_drop {
                return Poll::Ready(self.finish());
              }
              return Poll::Ready(self.abrupt_end());
            }
            Poll::Ready(Err(err)) => {
              self.fail_queued_if_client_shutdown();
              let has_active = self.has_open_or_queued_stream() || self.write_lost_stream;
              if has_active {
                let recorded = self.write_error.clone().unwrap_or(err);
                self.record_error(recorded);
              }
              let info = &self.hub.info;
              let ports = &mut self.ports;
              self
                .engine
                .receive_end(now, true, |item| Ro::on_item(ports, item, info));
              return Poll::Ready(self.abrupt_end());
            }
            Poll::Ready(Ok(_)) => {}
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
          return self.on_stage_closed(cx, now);
        }
        Ro::apply_notes(&mut self.ports, now, &mut self.engine);
        if self.engine.stage() == Stage::Closed {
          return self.on_stage_closed(cx, now);
        }
      }

      // 3. time
      match self.step_deadline(now) {
        DeadlineStep::Idle => {}
        DeadlineStep::Continued => did_work = true,
        DeadlineStep::Closed => return self.on_stage_closed(cx, now),
      }

      // 4. the end?
      if self.engine.stage() == Stage::Closed {
        return self.on_stage_closed(cx, now);
      }

      // 5. hand over
      if Ro::hand_over(
        &mut self.ports,
        now,
        &mut self.engine,
        &self.hub,
        &mut self.was_low,
        &mut self.wake,
      ) {
        did_work = true;
      }
      if self.engine.stage() == Stage::Closed {
        return self.on_stage_closed(cx, now);
      }
      if self.handles_gone
        && Ro::is_ports_empty(&self.ports)
        && matches!(self.engine.stage(), Stage::Handshake | Stage::Open)
      {
        fulmar_trace::debug!(
          is_client = Ro::IS_CLIENT,
          "last handle dropped with no open ports; shutting down"
        );
        self.engine.shutdown(now);
        did_work = true;
        if self.engine.stage() == Stage::Closed {
          return self.on_stage_closed(cx, now);
        }
      }
      Ro::publish_hub(&self.engine, &self.hub, &mut self.published, &mut self.wake);
      for waker in self.wake.drain(..) {
        waker.wake();
      }

      // 6. write
      if !self.write_failed {
        'write: {
          let need_initial_flush = self
            .io
            .as_ref()
            .is_some_and(|io| io.waiting() > 0 || self.unflushed);
          if need_initial_flush {
            let poll = match self.io.as_mut() {
              Some(io) => io.poll_flush(cx),
              None => break 'write,
            };
            if self.account(now).is_none() {
              return Poll::Ready(self.abrupt_end());
            }
            match poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                self.flush_deadline = None;
                self.flushed_exposed = self.engine.exposed;
                did_work = true;
              }
              Poll::Pending => {
                self.note_flush_pending(now);
                if self.engine.stage() == Stage::Closed {
                  if self.can_enter_orderly_end() {
                    return self.enter_server_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish_faulted());
                }
                break 'write;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.flush_deadline = None;
                self.write_lost_stream |= self.has_open_or_queued_stream();
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed
                  || (!Ro::IS_CLIENT && self.engine.stage() == Stage::Closing)
                {
                  return Poll::Ready(self.finish_faulted());
                }
                break 'write;
              }
            }
            if self.engine.stage() == Stage::Closed {
              if self.can_enter_orderly_end() {
                return self.enter_server_shutdown(cx, now);
              }
              return Poll::Ready(self.finish_faulted());
            }
          }

          let mut written_in_round: usize = 0;
          while written_in_round < WRITE_ROUND_LIMIT {
            while let Some(key) = self.engine.next_hungry() {
              if Ro::on_hungry(&mut self.ports, key, now, &mut self.engine, &mut self.wake) {
                did_work = true;
              }
              if self.engine.stage() == Stage::Closed {
                return self.on_stage_closed(cx, now);
              }
            }
            self.engine.fill(now);
            if self.engine.stage() == Stage::Closed {
              return self.on_stage_closed(cx, now);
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
                return self.on_stage_closed(cx, now);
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
            let Some(delta) = self.account(now) else {
              return Poll::Ready(self.abrupt_end());
            };
            match poll {
              Poll::Ready(Ok(n)) => {
                if n > 0 || delta > 0 {
                  self.unflushed = true;
                  written_in_round = written_in_round.saturating_add(delta.max(n));
                  did_work = true;
                }
                if n == 0 {
                  if self.unflushed || self.io.as_ref().is_some_and(|io| io.waiting() > 0) {
                    self.note_flush_pending(now);
                  }
                  if self.engine.stage() == Stage::Closed {
                    if self.can_enter_orderly_end() {
                      return self.enter_server_shutdown(cx, now);
                    }
                    return Poll::Ready(self.finish_faulted());
                  }
                  break;
                }
              }
              Poll::Pending => {
                if delta > 0 {
                  self.unflushed = true;
                  self.note_flush_pending(now);
                }
                if self.engine.stage() == Stage::Closed {
                  if self.can_enter_orderly_end() {
                    return self.enter_server_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish_faulted());
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.flush_deadline = None;
                self.write_lost_stream |= self.has_open_or_queued_stream();
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed
                  || (!Ro::IS_CLIENT && self.engine.stage() == Stage::Closing)
                {
                  return Poll::Ready(self.finish_faulted());
                }
                break;
              }
            }

            let flush_poll = match self.io.as_mut() {
              Some(io) => io.poll_flush(cx),
              None => break,
            };
            if self.account(now).is_none() {
              return Poll::Ready(self.abrupt_end());
            }
            match flush_poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                self.flush_deadline = None;
                self.flushed_exposed = self.engine.exposed;
                did_work = true;
              }
              Poll::Pending => {
                self.note_flush_pending(now);
                if self.engine.stage() == Stage::Closed {
                  if self.can_enter_orderly_end() {
                    return self.enter_server_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish_faulted());
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.flush_deadline = None;
                self.write_lost_stream |= self.has_open_or_queued_stream();
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed
                  || (!Ro::IS_CLIENT && self.engine.stage() == Stage::Closing)
                {
                  return Poll::Ready(self.finish_faulted());
                }
                break;
              }
            }
            if self.engine.stage() == Stage::Closed {
              if self.can_enter_orderly_end() {
                return self.enter_server_shutdown(cx, now);
              }
              return Poll::Ready(self.finish_faulted());
            }
          }

          // If a connection entered `Closing` with nothing left to write or flush, give `written`
          // one call so the engine can settle `Closing -> Closed` and begin orderly shutdown.
          if self.engine.stage() == Stage::Closing
            && self.engine.outbound().is_empty()
            && !self.unflushed
            && self.io.as_ref().is_none_or(|io| io.waiting() == 0)
          {
            if self.account(now).is_none() {
              return Poll::Ready(self.abrupt_end());
            }
            if self.engine.stage() == Stage::Closed {
              if self.can_enter_orderly_end() {
                return self.enter_server_shutdown(cx, now);
              }
              return Poll::Ready(self.finish_faulted());
            }
          }
        }
      } else if !Ro::IS_CLIENT && self.engine.stage() == Stage::Closing {
        return Poll::Ready(self.finish_faulted());
      }

      for waker in self.wake.drain(..) {
        waker.wake();
      }

      // 7. closing: on a client during an orderly shutdown (`Closing` with no error), finish
      // writing and flushing any remaining frames in `outbound` (such as the tail
      // `DATA(END_STREAM)` of a completing upload), then take the orderly shutdown stages so
      // unread peer frames (such as trailing `WINDOW_UPDATE`s) do not trigger a reset.
      if Ro::IS_CLIENT {
        let orderly = self.can_enter_orderly_end();
        let closing_needs_flush = self.engine.stage() == Stage::Closing
          && orderly
          && (!self.engine.outbound().is_empty()
            || self.unflushed
            || self.io.as_ref().is_some_and(|io| io.waiting() > 0));
        if self.engine.stage() == Stage::Closed
          || (self.engine.stage() == Stage::Closing && !closing_needs_flush)
        {
          if orderly {
            return self.enter_server_shutdown(cx, now);
          }
          return Poll::Ready(self.finish_faulted());
        }
      } else if self.engine.stage() == Stage::Closed {
        return self.on_stage_closed(cx, now);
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
        self.hub.stats.store(self.engine.stats());
        let engine_deadline = self.engine.deadline();
        let deadline = match (engine_deadline, self.flush_deadline) {
          (Some(a), Some(b)) => Some(a.min(b)),
          (a, b) => a.or(b),
        };
        let timer_ready = self.timer.poll(cx, now, deadline).is_ready();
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

  /// Returns `true` when any stream is still open or has outbound payload or stream-ending
  /// header octets that have not yet been flushed through the transport.
  #[inline]
  fn has_open_or_queued_stream(&self) -> bool {
    Ro::has_unfinished(&self.ports, &self.engine)
      || self.engine.stats().open() > 0
      || self.engine.streams_with_octets > 0
      || self.engine.data_end > self.flushed_exposed
      || self.engine.pending_end_headers > 0
      || self.engine.end_headers_end > self.flushed_exposed
  }

  /// Returns `true` when closing may enter the staged orderly shutdown (`poll_shutdown` +
  /// `poll_discard`): servers do so whenever writes did not fail so a queued `GOAWAY` reaches the
  /// peer; clients do so only when neither a driver error nor a fatal engine fault occurred.
  #[inline]
  fn can_enter_orderly_end(&self) -> bool {
    !self.write_failed
      && (!Ro::IS_CLIENT || (self.driver_error.is_none() && self.engine.fatal_fault.is_none()))
  }

  /// Arms `flush_deadline` from `timeouts().write()`, or refreshes it once at least
  /// [`WIRE_PROGRESS_THRESHOLD`] wire octets have left since the last baseline.
  fn note_flush_pending(&mut self, now: Instant) {
    let Some(limit) = self.engine.options.timeouts().write() else {
      self.flush_deadline = None;
      return;
    };
    if self.flush_deadline.is_some_and(|d| d <= now) {
      return;
    }
    let wire = self.engine.wire;
    if self.flush_deadline.is_none()
      || wire.saturating_sub(self.flush_wire_base) >= WIRE_PROGRESS_THRESHOLD
    {
      self.flush_deadline = now.checked_add(limit);
      self.flush_wire_base = wire;
    }
  }

  /// Completes a connection that reached `Stage::Closed` outside the write flush loop:
  /// orderly closes (no write failure, driver error, or fatal fault) enter `poll_shutdown` +
  /// `poll_discard` so unread peer frames do not trigger a TCP RST; faulted closes abort
  /// immediately while preserving any saved write error if a stream was open or queued.
  fn on_stage_closed(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<Result<(), Error>> {
    if !self.write_failed && self.driver_error.is_none() && self.engine.fatal_fault.is_none() {
      self.enter_server_shutdown(cx, now)
    } else {
      if (self.has_open_or_queued_stream() || self.write_lost_stream)
        && let Some(err) = self.write_error.clone()
      {
        self.record_error(err);
      }
      Poll::Ready(self.abrupt_end())
    }
  }

  /// Runs the engine's deadline step and any pending transport-flush write deadline when due.
  fn step_deadline(&mut self, now: Instant) -> DeadlineStep {
    let mut progressed = false;
    if self
      .engine
      .deadline()
      .is_some_and(|deadline| deadline <= now)
    {
      let info = &self.hub.info;
      let ports = &mut self.ports;
      let res = self
        .engine
        .handle_deadline(now, |item| Ro::on_item(ports, item, info));
      if let Err(fault) = res {
        self.record_error(Error::from(fault));
      }
      if self.engine.stage() == Stage::Closed {
        return DeadlineStep::Closed;
      }
      Ro::apply_notes(&mut self.ports, now, &mut self.engine);
      if self.engine.stage() == Stage::Closed {
        return DeadlineStep::Closed;
      }
      progressed = true;
    }
    if let Some(deadline) = self.flush_deadline {
      let has_pending_flush = self.unflushed || self.io.as_ref().is_some_and(|io| io.waiting() > 0);
      if !has_pending_flush {
        self.flush_deadline = None;
      } else if deadline <= now {
        self.flush_deadline = None;
        let info = &self.hub.info;
        let ports = &mut self.ports;
        let fault = self
          .engine
          .fail_write_timeout(|item| Ro::on_item(ports, item, info));
        self.record_error(Error::from(fault));
        return DeadlineStep::Closed;
      }
    }
    if progressed {
      DeadlineStep::Continued
    } else {
      DeadlineStep::Idle
    }
  }

  /// Begins orderly close (`poll_shutdown`, then `poll_discard`) under `linger`.
  ///
  /// On a client, closes the inbox and publishes closed admission counters up front so any
  /// request racing into the connection during shutdown fails immediately as `Closed` /
  /// `Unprocessed` (preserving any `GOAWAY` refusal code) instead of waiting through `linger`.
  fn enter_server_shutdown(
    &mut self,
    cx: &mut Context<'_>,
    now: Instant,
  ) -> Poll<Result<(), Error>> {
    if Ro::IS_CLIENT {
      if let Some(reason) = self.engine.refuse_reason
        && reason.code().is_some()
      {
        self.hub.change.with(|told| {
          told.refuse.get_or_insert(reason);
        });
      }
      self.published.open = false;
      self.published.free = 0;
      self.published.queued = 0;
      self.hub.open.store(false, Ordering::Release);
      self.hub.free.store(0, Ordering::Release);
      self.hub.queued.store(0, Ordering::Release);
      let janitor = self.hub.change.with(|told| {
        if told.state == Change::Open {
          told.state = Change::NotOpen;
          told.waker.take()
        } else {
          None
        }
      });
      if let Some(waker) = janitor {
        self.wake.push(waker);
      }
    }
    let rest = self.hub.inbox.close();
    for cmd in rest {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
    let _ = self.hub.pulls.close();

    let info = &self.hub.info;
    let ports = &mut self.ports;
    if let Err(fault) = self
      .engine
      .handle_deadline(now, |item| Ro::on_item(ports, item, info))
    {
      self.record_error(Error::from(fault));
    }
    Ro::apply_notes(&mut self.ports, now, &mut self.engine);
    loop {
      let _ = Ro::hand_over(
        &mut self.ports,
        now,
        &mut self.engine,
        &self.hub,
        &mut self.was_low,
        &mut self.wake,
      );
      if !Ro::has_pending_news(&self.ports) {
        break;
      }
      std::thread::yield_now();
    }
    if Ro::IS_CLIENT && !self.can_enter_orderly_end() {
      return Poll::Ready(self.finish_faulted());
    }
    let shutdown = self.is_client_explicit_shutdown();
    Ro::finish_remaining(
      &mut self.ports,
      &mut self.commands,
      &self.hub,
      self.driver_error.as_ref(),
      shutdown,
      false,
      &mut self.wake,
    );
    for waker in self.wake.drain(..) {
      waker.wake();
    }
    let linger_deadline = self.linger.and_then(|limit| now.checked_add(limit));
    let needs_flush = self.unflushed || self.io.as_ref().is_some_and(|io| io.waiting() > 0);
    if needs_flush {
      let deadline = if self.has_open_or_queued_stream() || self.write_lost_stream {
        self.note_flush_pending(now);
        self.flush_deadline
      } else {
        self.flush_deadline = None;
        linger_deadline
      };
      self.server_end = ServerEnd::Flush {
        deadline,
        linger_deadline,
      };
    } else {
      self.flush_deadline = None;
      self.server_end = ServerEnd::Shutdown {
        deadline: linger_deadline,
      };
    }
    self.poll_server_end(cx)
  }

  /// Propagates any saved write error (when a stream was still open or had octets queued) before
  /// finishing a faulted `Closing` or `Closed` exit.
  fn finish_faulted(&mut self) -> Result<(), Error> {
    if (self.has_open_or_queued_stream() || self.write_lost_stream)
      && let Some(err) = self.write_error.clone()
    {
      self.record_error(err);
    }
    self.abrupt_end()
  }

  /// Drives orderly close (`poll_flush`, `poll_shutdown`, then `poll_discard`), finishing when
  /// the peer closes, [`SERVER_DISCARD_LIMIT`] octets are discarded, an error occurs, or the
  /// active deadline expires.
  fn poll_server_end(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    loop {
      let now = (self.hub.clock)();
      self.last_now = now;
      match self.server_end {
        ServerEnd::Active => return Poll::Ready(self.abort_stream_and_finish()),
        ServerEnd::Flush {
          deadline,
          linger_deadline,
        } => {
          let has_stream = self.has_open_or_queued_stream() || self.write_lost_stream;
          if deadline.is_some_and(|d| d <= now) {
            self.flush_deadline = None;
            if has_stream {
              self.record_error(Error::new(
                ErrorKind::Timeout(Phase::Write),
                RetryClass::Unknown,
              ));
            }
            return Poll::Ready(self.abort_stream_and_finish());
          }
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_flush(cx),
            None => return Poll::Ready(self.finish()),
          };
          if self.account(now).is_none() {
            return Poll::Ready(self.abort_stream_and_finish());
          }
          match poll {
            Poll::Ready(Ok(())) => {
              let had_stream = self.has_open_or_queued_stream() || self.write_lost_stream;
              self.unflushed = false;
              self.flush_deadline = None;
              self.flushed_exposed = self.engine.exposed;
              let shutdown_deadline = if had_stream {
                self.linger.and_then(|limit| now.checked_add(limit))
              } else {
                linger_deadline
              };
              self.server_end = ServerEnd::Shutdown {
                deadline: shutdown_deadline,
              };
            }
            Poll::Ready(Err(err)) => {
              self.flush_deadline = None;
              if self.has_open_or_queued_stream() || self.write_lost_stream {
                self.record_error(err);
              }
              return Poll::Ready(self.abort_stream_and_finish());
            }
            Poll::Pending => {
              let has_stream = self.has_open_or_queued_stream() || self.write_lost_stream;
              let effective_deadline = if has_stream {
                self.note_flush_pending(now);
                self.flush_deadline
              } else {
                deadline
              };
              if effective_deadline != deadline {
                self.server_end = ServerEnd::Flush {
                  deadline: effective_deadline,
                  linger_deadline,
                };
              }
              if self.timer.poll(cx, now, effective_deadline).is_ready() {
                self.flush_deadline = None;
                if has_stream {
                  self.record_error(Error::new(
                    ErrorKind::Timeout(Phase::Write),
                    RetryClass::Unknown,
                  ));
                }
                return Poll::Ready(self.abort_stream_and_finish());
              }
              if let Some(io) = self.io.as_mut() {
                io.settle();
              }
              return Poll::Pending;
            }
          }
        }
        ServerEnd::Shutdown { deadline } => {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_shutdown(cx),
            None => return Poll::Ready(self.finish()),
          };
          if self.account(now).is_none() {
            return Poll::Ready(self.abort_stream_and_finish());
          }
          match poll {
            Poll::Ready(Ok(())) => {
              self.server_end = ServerEnd::Discard {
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
        ServerEnd::Discard {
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
              self.server_end = ServerEnd::Discard {
                deadline,
                discarded,
              };
              if discarded >= SERVER_DISCARD_LIMIT {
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

  /// Abrupt teardown path (E4 on a server: `io.abort()` then drop stream then `finish`).
  fn abrupt_end(&mut self) -> Result<(), Error> {
    if !Ro::IS_CLIENT {
      if let Some(io) = self.io.as_mut() {
        io.abort();
      }
      drop(self.io.take());
    }
    self.finish()
  }

  /// Reconciles the engine's outbound progress with `io.progress()`.
  ///
  /// Must stand behind every stream call, including calls that failed. Uses `base.taken()`
  /// for both `taken` and `exposed`, and `base.wire()` for `wire`. Returns `None` if the
  /// stream over-reported bytes (`WriteOverrun`), recording an [`ErrorKind::Internal`] fault.
  fn account(&mut self, now: Instant) -> Option<usize> {
    let Some(io) = self.io.as_ref() else {
      return Some(0);
    };
    let p = io.progress();
    let exposed = p.exposed().saturating_sub(self.base.taken());
    let wire = p.wire().saturating_sub(self.base.wire());
    let taken_since_base = p.taken().saturating_sub(self.base.taken());
    let delta_u64 = taken_since_base.saturating_sub(self.told);
    let Ok(delta) = usize::try_from(delta_u64) else {
      self.write_failed = true;
      self.engine.written(now, exposed, wire);
      self.record_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
      return None;
    };
    if self.engine.taken(delta).is_err() {
      self.write_failed = true;
      self.engine.written(now, exposed, wire);
      self.record_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
      return None;
    }
    self.told = self.told.saturating_add(delta as u64);
    self.engine.written(now, exposed, wire);
    Some(delta)
  }

  fn record_error(&mut self, err: Error) {
    self.driver_error.get_or_insert(err);
  }

  /// Returns `true` when this client connection is ending under an unprocessed local `shutdown()`
  /// command (racing EOF, error, or driver drop before the engine handled `Command::Shutdown`),
  /// without an earlier refusal reason such as a peer `GOAWAY` or idle close.
  fn is_client_explicit_shutdown(&self) -> bool {
    Ro::IS_CLIENT
      && (self.pending_shutdown
        || (!self.engine.local_shutdown
          && self.engine.refuse_reason.is_none()
          && self.commands.iter().any(Ro::is_shutdown_cmd)))
  }

  /// Drains any commands pushed into the client inbox since Step 1 and, if an unprocessed local
  /// `shutdown()` is waiting, latches `pending_shutdown` and fails queued engine requests with
  /// `ShutDown` / `Unprocessed` before an abrupt `receive_end` turns them into `Closed` or `Io`.
  fn fail_queued_if_client_shutdown(&mut self) {
    if !Ro::IS_CLIENT {
      return;
    }
    self.hub.inbox.take(&mut self.taken);
    for cmd in self.taken.drain(..) {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
    if self.is_client_explicit_shutdown() {
      self.pending_shutdown = true;
      let info = &self.hub.info;
      let ports = &mut self.ports;
      self
        .engine
        .fail_queued_shutdown(|item| Ro::on_item(ports, item, info));
    }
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

    // Publish any peer GOAWAY refusal reason (carrying an HTTP/2 error code) before closing the
    // inbox so late pushes and drained Open commands preserve ErrorKind and code() while local
    // shutdown and idle closes still report Closed.
    if Ro::IS_CLIENT
      && !panicking
      && let Some(reason) = self.engine.refuse_reason
      && reason.code().is_some()
    {
      self.hub.change.with(|told| {
        told.refuse.get_or_insert(reason);
      });
    }

    // 1. Publish closed admission counters BEFORE closing the inbox or answering replies so
    //    no concurrent caller observing `Closed` can still see `open == true` or free budget.
    self.published.open = false;
    self.published.free = 0;
    self.published.queued = 0;
    self.hub.open.store(false, Ordering::Release);
    self.hub.free.store(0, Ordering::Release);
    self.hub.queued.store(0, Ordering::Release);

    // 2. Close the inboxes so no new push succeeds, and collect any commands still waiting.
    let rest = self.hub.inbox.close();
    self.commands.extend(rest);
    let _ = self.hub.pulls.close();

    // 3. Drop the stream BEFORE aborting the engine, filling replies, or publishing `Ended`.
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

    // 4. Abort remaining streams in the engine (skipped during panic unwinding). If a local
    //    `shutdown()` was requested before close, fail queued requests with `ShutDown` first.
    let shutdown = !panicking && self.is_client_explicit_shutdown();
    if !panicking {
      let info = &self.hub.info;
      let ports = &mut self.ports;
      if shutdown {
        self
          .engine
          .fail_queued_shutdown(|item| Ro::on_item(ports, item, info));
      }
      self.engine.abort(|item| Ro::on_item(ports, item, info));
    }

    // 5. Answer every remaining port, cell, collector, and queued command.
    Ro::finish_remaining(
      &mut self.ports,
      &mut self.commands,
      &self.hub,
      self.driver_error.as_ref(),
      shutdown,
      panicking,
      &mut self.wake,
    );

    // 6. Publish final stats and `Ended`, then wake all collected wakers outside any lock.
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
