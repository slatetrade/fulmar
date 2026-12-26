//! Role-agnostic HTTP/2 connection owner state machine, hub, accounting, and shutdown.
//!
//! One task polls [`Owner`]; all handles talk to it through [`Hub::inbox`]. Role-specific
//! commands and inbound-item handling live behind [`DriverRole`], so the turn loop,
//! stream progress accounting (`account`), and orderly/abortive teardown (`finish`) are
//! written once for both client and server roles.

use crate::engine::{Engine, Inbound, Role, Stage, Stats};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, Progress};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, Phase, RetryClass,
  mux::{Inbox, Lock, Sharing},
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

/// Maximum incoming octets discarded after `poll_shutdown` while waiting for the peer's FIN.
const ORDERLY_DISCARD_LIMIT: usize = 256 * 1024;

/// Sentinel stored in [`HubStats::round_trip_nanos`] when no RTT has been measured.
const NO_RTT: u64 = u64::MAX;

/// Stages of an orderly connection shutdown shared by both client and server roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrderlyEnd {
  /// Normal connection operation (rounds 1..7).
  Active,
  /// Driving [`NetStream::poll_shutdown`] to completion under `linger`.
  Shutdown { deadline: Option<Instant> },
  /// Driving [`NetStream::poll_discard`] until EOF, [`ORDERLY_DISCARD_LIMIT`], or `linger`.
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
}

impl Told {
  pub(crate) const fn new() -> Self {
    Self {
      state: Change::Open,
      reported: Change::Open,
      waker: None,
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

/// Shared state visible to handles and the owner.
pub(crate) struct Hub<Ro: DriverRole<S>, S: Sharing> {
  pub(crate) inbox: Inbox<Ro::Command, S>,
  pub(crate) open: AtomicBool,
  pub(crate) free: AtomicUsize,
  pub(crate) queued: AtomicUsize,
  pub(crate) max_queued: usize,
  pub(crate) stats: HubStats,
  pub(crate) change: S::Lock<Told>,
  pub(crate) info: Arc<ConnectInfo>,
  pub(crate) clock: fn() -> Instant,
}

impl<Ro: DriverRole<S>, S: Sharing> Hub<Ro, S> {
  pub(crate) fn new(
    open: bool,
    free: usize,
    queued: usize,
    max_queued: usize,
    stats: Stats,
    info: Arc<ConnectInfo>,
    clock: fn() -> Instant,
  ) -> Self {
    Self {
      inbox: Inbox::new(),
      open: AtomicBool::new(open),
      free: AtomicUsize::new(free),
      queued: AtomicUsize::new(queued),
      max_queued,
      stats: HubStats::new(stats),
      change: Lock::new(Told::new()),
      info,
      clock,
    }
  }
}

/// Tracks last-published pool counters so unchanged rounds touch no atomics or locks.
pub(crate) struct Published {
  pub(crate) open: bool,
  pub(crate) free: usize,
  pub(crate) queued: usize,
}

/// Role-specific behavior plugged into [`Owner`].
pub(crate) trait DriverRole<S: Sharing>: Role + Sized + 'static {
  /// Command sent from handles to the owner through [`Hub::inbox`].
  type Command: 'static;
  /// Per-stream state held beside [`Engine`].
  type Ports;

  /// Enqueues a newly drained command into `commands`.
  fn enqueue_command(commands: &mut VecDeque<Self::Command>, cmd: Self::Command);

  /// Reorders drained commands before execution when role invariants require it.
  fn prioritize_commands(
    commands: &mut VecDeque<Self::Command>,
    engine: &Engine<Self, Bytes>,
    ports: &Self::Ports,
  );

  /// Pops the front command if it cancels a request still queued in the engine (not yet encoded).
  fn pop_queued_cancel(
    commands: &mut VecDeque<Self::Command>,
    engine: &Engine<Self, Bytes>,
    ports: &Self::Ports,
  ) -> Option<Self::Command>;

  /// Carries out one command from the front of `commands`; returns `true` if work was done.
  fn handle_command(
    cmd: Self::Command,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    ports: &mut Self::Ports,
    handles_gone: &mut bool,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Handles one inbound item emitted by the engine while the engine is borrowed.
  fn on_item(ports: &mut Self::Ports, item: Inbound<'_>, info: &Arc<ConnectInfo>);

  /// Applies credit and resets noted in `ports` during the preceding engine call.
  fn apply_notes(ports: &mut Self::Ports, now: Instant, engine: &mut Engine<Self, Bytes>);

  /// Hands over finished answers from `ports`, collecting wakers and releasing streams.
  fn hand_over(
    ports: &mut Self::Ports,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
    wake: &mut Vec<Waker>,
  ) -> bool;

  /// Publishes updated pool counters and `Change::NotOpen` if anything changed.
  fn publish_hub(
    engine: &Engine<Self, Bytes>,
    hub: &Hub<Self, S>,
    published: &mut Published,
    wake: &mut Vec<Waker>,
  );

  /// Returns `true` if any active exchange has not yet received a complete answer or error.
  fn has_unfinished(ports: &Self::Ports) -> bool;

  /// Returns `true` if no ports remain live.
  fn is_ports_empty(ports: &Self::Ports) -> bool;

  /// Returns the number of live ports for `Debug`.
  fn ports_len(ports: &Self::Ports) -> usize;

  /// Answers all queued commands that never reached the engine with `Closed` / `Unprocessed`.
  fn fail_queued_commands(commands: &mut VecDeque<Self::Command>, wake: &mut Vec<Waker>);

  /// Answers all remaining ports and queued commands during [`Owner::finish`].
  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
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

/// Single-task owner driving one HTTP/2 [`Engine`], [`NetStream`], [`LazyTimer`], and [`Hub`].
pub(crate) struct Owner<Ro: DriverRole<S>, N: Net, S: Sharing> {
  pub(crate) engine: Engine<Ro, Bytes>,
  io: Option<NetStream<N::TcpStream>>,
  base: Progress,
  told: u64,
  unflushed: bool,
  write_failed: bool,
  write_error: Option<Error>,
  driver_error: Option<Error>,
  handles_gone: bool,
  finished: bool,
  linger: Option<Duration>,
  orderly_end: OrderlyEnd,
  last_now: Instant,
  published: Published,
  timer: LazyTimer<N::Runtime>,
  hub: S::Ref<Hub<Ro, S>>,
  ports: Ro::Ports,
  commands: VecDeque<Ro::Command>,
  taken: Vec<Ro::Command>,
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
      .field("finished", &self.finished)
      .finish()
  }
}

impl<Ro: DriverRole<S>, N: Net, S: Sharing> Owner<Ro, N, S> {
  /// Constructs an owner over an already-initialized engine, stream, hub, and ports.
  pub(crate) fn new(
    mut engine: Engine<Ro, Bytes>,
    io: NetStream<N::TcpStream>,
    now: Instant,
    linger: Option<Duration>,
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
      unflushed: false,
      write_failed: false,
      write_error: None,
      driver_error: None,
      handles_gone: false,
      finished: false,
      linger,
      orderly_end: OrderlyEnd::Active,
      last_now: now,
      published,
      timer: LazyTimer::new(),
      hub,
      ports,
      commands: VecDeque::new(),
      taken: Vec::new(),
      wake: Vec::new(),
      #[cfg(test)]
      panic_after: None,
    }
  }

  /// Advances the connection through at most [`MAX_ROUNDS`] rounds.
  pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    if self.finished {
      return Poll::Ready(Ok(()));
    }
    if self.orderly_end != OrderlyEnd::Active {
      return self.poll_orderly_end(cx);
    }

    for round in 0..MAX_ROUNDS {
      let now = (self.hub.clock)();
      self.last_now = now;
      let stage_before = self.engine.stage();
      let mut did_work = false;

      // 1. commands
      self.hub.inbox.take(&mut self.taken);
      for cmd in self.taken.drain(..) {
        Ro::enqueue_command(&mut self.commands, cmd);
      }
      Ro::prioritize_commands(&mut self.commands, &self.engine, &self.ports);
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
          &mut self.handles_gone,
          &mut self.wake,
        ) {
          did_work = true;
        }
        if self.engine.stage() == Stage::Closed {
          return Poll::Ready(self.finish());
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
          if self.drain_queued_cancels(now) {
            did_work = true;
          }
          if self.account(now).is_none() {
            return Poll::Ready(self.abrupt_end());
          }
          if self.engine.stage() == Stage::Closed {
            return self.on_stage_closed(cx, now);
          }
          match poll {
            Poll::Pending => {
              if self.write_failed {
                if Ro::has_unfinished(&self.ports) || self.is_shutting_down() {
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
              let has_unfinished = Ro::has_unfinished(&self.ports);
              if has_unfinished {
                let err = self
                  .write_error
                  .clone()
                  .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown));
                self.record_error(err);
              } else if self.is_shutting_down()
                && let Some(err) = self.write_error.clone()
              {
                self.record_error(err);
              }
              let plain_drop = !has_unfinished
                && Ro::is_ports_empty(&self.ports)
                && !self.write_failed
                && self.driver_error.is_none();
              let info = &self.hub.info;
              let ports = &mut self.ports;
              self
                .engine
                .receive_end(now, false, |item| Ro::on_item(ports, item, info));
              if plain_drop {
                drop(self.io.take());
                return Poll::Ready(self.finish());
              }
              return Poll::Ready(self.abrupt_end());
            }
            Poll::Ready(Err(err)) => {
              if self.is_shutting_down()
                && let Some(write_err) = self.write_error.clone()
              {
                self.record_error(write_err);
              }
              if Ro::has_unfinished(&self.ports) {
                self.record_error(err);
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
        } else if self.drain_queued_cancels(now) {
          did_work = true;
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
          return Poll::Ready(self.finish());
        }
        if self.drain_queued_cancels(now) {
          did_work = true;
        }
        Ro::apply_notes(&mut self.ports, now, &mut self.engine);
        if self.engine.stage() == Stage::Closed {
          return Poll::Ready(self.finish());
        }
      }

      // 3. time
      if let Some(deadline) = self.engine.deadline()
        && deadline <= now
      {
        did_work = true;
        let _ = self.drain_queued_cancels(now);
        let info = &self.hub.info;
        let ports = &mut self.ports;
        let res = self
          .engine
          .handle_deadline(now, |item| Ro::on_item(ports, item, info));
        if let Err(fault) = res {
          self.record_error(Error::from(fault));
        }
        if self.engine.stage() == Stage::Closed {
          return Poll::Ready(self.finish());
        }
        let _ = self.drain_queued_cancels(now);
        Ro::apply_notes(&mut self.ports, now, &mut self.engine);
        if self.engine.stage() == Stage::Closed {
          return Poll::Ready(self.finish());
        }
      }

      // 4. the end?
      if self.engine.stage() == Stage::Closed {
        return Poll::Ready(self.finish());
      }

      // 5. hand over
      if self.drain_queued_cancels(now) {
        did_work = true;
      }
      if Ro::hand_over(&mut self.ports, now, &mut self.engine, &mut self.wake) {
        did_work = true;
      }
      if self.engine.stage() == Stage::Closed {
        return Poll::Ready(self.finish());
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
          return Poll::Ready(self.finish());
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
            if self.drain_queued_cancels(now) {
              did_work = true;
            }
            if self.account(now).is_none() {
              return Poll::Ready(self.abrupt_end());
            }
            match poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break 'write;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break 'write;
              }
            }
          }

          let mut written_in_round: usize = 0;
          while written_in_round < WRITE_ROUND_LIMIT {
            if self.drain_queued_cancels(now) {
              did_work = true;
            }
            self.engine.fill(now);
            if self.engine.stage() == Stage::Closed {
              return Poll::Ready(self.abrupt_end());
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
            if self.drain_queued_cancels(now) {
              did_work = true;
            }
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
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                if n == 0 {
                  break;
                }
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break;
              }
            }

            let flush_poll = match self.io.as_mut() {
              Some(io) => io.poll_flush(cx),
              None => break,
            };
            if self.drain_queued_cancels(now) {
              did_work = true;
            }
            if self.account(now).is_none() {
              return Poll::Ready(self.abrupt_end());
            }
            match flush_poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return self.on_stage_closed(cx, now);
                }
                break;
              }
            }
          }
        }
      }

      // 7. closing: during an orderly shutdown (`Closing` with no error and no failed write),
      // keep driving writes/flushes until nothing remains to send, then enter the staged
      // shutdown (`poll_shutdown` + `poll_discard` under `linger`).
      if self.engine.stage() == Stage::Closed {
        return self.on_stage_closed(cx, now);
      }
      if self.engine.stage() == Stage::Closing {
        if self.is_orderly_closing() {
          let needs_flush = !self.engine.outbound().is_empty()
            || self.unflushed
            || self.io.as_ref().is_some_and(|io| io.waiting() > 0);
          if !needs_flush {
            return self.enter_orderly_shutdown(cx, now);
          }
        } else {
          if let Some(err) = self.write_error.clone() {
            self.record_error(err);
          }
          return Poll::Ready(self.abrupt_end());
        }
      }

      if self.engine.stage() != stage_before {
        if self.engine.stage() == Stage::Draining {
          fulmar_trace::debug!(is_client = Ro::IS_CLIENT, "http2 connection draining");
        }
        did_work = true;
      }

      if !did_work && self.commands.is_empty() {
        self.hub.stats.store(self.engine.stats());
        let timer_ready = self.timer.poll(cx, now, self.engine.deadline()).is_ready();
        let inbox_ready = if timer_ready {
          false
        } else {
          self.hub.inbox.poll_park(cx).is_ready()
        };
        if !timer_ready && !inbox_ready {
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

  /// Drains pending queued-stream `Cancel` commands from the inbox before an engine call
  /// that may settle and promote a queued request onto the wire.
  ///
  /// Non-cancel commands pulled from the inbox stay in `self.commands` for the next round's
  /// command step; returns `true` when any queued cancel executed or commands remain buffered.
  fn drain_queued_cancels(&mut self, now: Instant) -> bool {
    if self.engine.queue.is_empty() {
      return false;
    }
    self.hub.inbox.take(&mut self.taken);
    if self.taken.is_empty() {
      return !self.commands.is_empty();
    }
    for cmd in self.taken.drain(..) {
      Ro::enqueue_command(&mut self.commands, cmd);
    }
    Ro::prioritize_commands(&mut self.commands, &self.engine, &self.ports);
    let mut progress = !self.commands.is_empty();
    while let Some(cmd) = Ro::pop_queued_cancel(&mut self.commands, &self.engine, &self.ports) {
      if Ro::handle_command(
        cmd,
        now,
        &mut self.engine,
        &mut self.ports,
        &mut self.handles_gone,
        &mut self.wake,
      ) {
        progress = true;
      }
    }
    progress
  }

  fn is_shutting_down(&self) -> bool {
    self.engine.local_shutdown
      || matches!(
        self.engine.stage(),
        Stage::Draining | Stage::Closing | Stage::Closed
      )
  }

  fn is_orderly_closing(&self) -> bool {
    self.driver_error.is_none() && self.engine.fatal_fault.is_none() && !self.write_failed
  }

  /// Dispatches a `Stage::Closed` reached after writing/flushing: orderly closes enter staged
  /// shutdown (`poll_shutdown` + `poll_discard`), while faulted closes finish abruptly.
  fn on_stage_closed(&mut self, cx: &mut Context<'_>, now: Instant) -> Poll<Result<(), Error>> {
    if self.is_orderly_closing() {
      self.enter_orderly_shutdown(cx, now)
    } else {
      if let Some(err) = self.write_error.clone() {
        self.record_error(err);
      }
      Poll::Ready(self.abrupt_end())
    }
  }

  /// Begins orderly close stage 1 (`poll_shutdown`) under `linger`.
  ///
  /// Publishes closed admission counters, closes the inbox, drains any deferred engine
  /// stream failures, and fails queued commands up front so every request resolves
  /// immediately with its true error instead of waiting through `linger`.
  fn enter_orderly_shutdown(
    &mut self,
    cx: &mut Context<'_>,
    now: Instant,
  ) -> Poll<Result<(), Error>> {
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
    let rest = self.hub.inbox.close();
    self.commands.extend(rest);

    let info = &self.hub.info;
    let ports = &mut self.ports;
    if let Err(fault) = self
      .engine
      .handle_deadline(now, |item| Ro::on_item(ports, item, info))
    {
      self.record_error(Error::from(fault));
    }
    Ro::apply_notes(&mut self.ports, now, &mut self.engine);
    Ro::hand_over(&mut self.ports, now, &mut self.engine, &mut self.wake);
    Ro::fail_queued_commands(&mut self.commands, &mut self.wake);
    for waker in self.wake.drain(..) {
      waker.wake();
    }
    if !self.is_orderly_closing() {
      return Poll::Ready(self.abrupt_end());
    }
    let deadline = self.linger.and_then(|limit| now.checked_add(limit));
    self.orderly_end = OrderlyEnd::Shutdown { deadline };
    self.poll_orderly_end(cx)
  }

  /// Drives orderly close stages (`poll_shutdown`, then `poll_discard`) until peer EOF,
  /// [`ORDERLY_DISCARD_LIMIT`] octets discarded, an error, or `linger` expiry.
  fn poll_orderly_end(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    loop {
      let now = (self.hub.clock)();
      self.last_now = now;
      match self.orderly_end {
        OrderlyEnd::Active => return Poll::Ready(self.abrupt_end()),
        OrderlyEnd::Shutdown { deadline } => {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_shutdown(cx),
            None => return Poll::Ready(self.finish()),
          };
          if self.account(now).is_none() {
            return Poll::Ready(self.abrupt_end());
          }
          match poll {
            Poll::Ready(Ok(())) => {
              self.orderly_end = OrderlyEnd::Discard {
                deadline,
                discarded: 0,
              };
            }
            Poll::Ready(Err(err)) => {
              self.record_error(err);
              return Poll::Ready(self.abrupt_end());
            }
            Poll::Pending => {
              if self.timer.poll(cx, now, deadline).is_ready() {
                self.record_error(Error::new(
                  ErrorKind::Timeout(Phase::Write),
                  RetryClass::Unknown,
                ));
                return Poll::Ready(self.abrupt_end());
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
              if discarded >= ORDERLY_DISCARD_LIMIT {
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

  /// Abrupt teardown path (`io.abort()` then drop stream then `finish`).
  fn abrupt_end(&mut self) -> Result<(), Error> {
    if let Some(io) = self.io.as_mut() {
      io.abort();
    }
    drop(self.io.take());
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
    let taken_since_base = p.taken().saturating_sub(self.base.taken());
    let delta_u64 = taken_since_base.saturating_sub(self.told);
    let Ok(delta) = usize::try_from(delta_u64) else {
      self.record_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
      return None;
    };
    if self.engine.taken(delta).is_err() {
      self.record_error(Error::new(ErrorKind::Internal, RetryClass::Unknown));
      return None;
    }
    self.told = self.told.saturating_add(delta as u64);
    let exposed = p.exposed().saturating_sub(self.base.taken());
    let wire = p.wire().saturating_sub(self.base.wire());
    self.engine.written(now, exposed, wire);
    Some(delta)
  }

  fn record_error(&mut self, err: Error) {
    self.driver_error.get_or_insert(err);
  }

  /// Ends the connection: publishes closed counters, closes the inbox, drops the stream first,
  /// aborts the engine (unless unwinding from a panic), answers every remaining port and queued
  /// command, publishes `Change::Ended`, and wakes every waiter.
  fn finish(&mut self) -> Result<(), Error> {
    if self.finished {
      return Ok(());
    }
    self.finished = true;
    let panicking = std::thread::panicking();

    // 1. Publish closed admission counters BEFORE closing the inbox or answering replies so
    //    no concurrent caller observing `Closed` can still see `open == true` or free budget.
    self.published.open = false;
    self.published.free = 0;
    self.published.queued = 0;
    self.hub.open.store(false, Ordering::Release);
    self.hub.free.store(0, Ordering::Release);
    self.hub.queued.store(0, Ordering::Release);

    // 2. Close the inbox so no new push succeeds, and collect any items still waiting.
    let rest = self.hub.inbox.close();
    self.commands.extend(rest);

    // 3. Drop the stream BEFORE aborting the engine, filling replies, or publishing `Ended`.
    if self.io.is_some() {
      let mut cx = Context::from_waker(Waker::noop());
      if !panicking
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
      let should_abort = panicking || self.io.as_ref().is_some_and(|io| io.waiting() > 0);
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

    // 4. Abort remaining streams in the engine (skipped during panic unwinding).
    if !panicking {
      let info = &self.hub.info;
      let ports = &mut self.ports;
      self.engine.abort(|item| Ro::on_item(ports, item, info));
    }

    // 5. Answer every remaining port and every remaining command.
    Ro::finish_remaining(
      &mut self.ports,
      &mut self.commands,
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
