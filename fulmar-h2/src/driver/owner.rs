//! Role-agnostic HTTP/2 connection owner state machine, hub, accounting, and shutdown.
//!
//! One task polls [`Owner`]; all handles talk to it through [`Hub::inbox`]. Role-specific
//! commands and inbound-item handling live behind [`DriverRole`], so the turn loop,
//! stream progress accounting (`account`), and orderly/abortive teardown (`finish`) are
//! written once for both client and server roles.

use crate::{
  driver::body::{Collect, ReleaseKind},
  engine::{Engine, Inbound, Role, Stage, Stats, StreamKey},
};
use agnostic_net::Net;
use fulmar_net::{Change, LazyTimer, NetStream, Progress};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, RetryClass,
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

/// Sentinel stored in [`HubStats::round_trip_nanos`] when no RTT has been measured.
const NO_RTT: u64 = u64::MAX;

/// Maximum peer octets discarded during an orderly close before dropping the stream.
const ORDERLY_DISCARD_LIMIT: usize = 256 * 1024;

/// Stages of an orderly connection close behind [`Stage::Closed`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum OrderlyEnd {
  /// Normal operation or `Stage::Closing`.
  Active,
  /// Everything is out; driving `NetStream::poll_shutdown` within `linger`.
  Shutdown { deadline: Option<Instant> },
  /// `poll_shutdown` completed; discarding unread peer input via `NetStream::poll_discard` up
  /// to [`ORDERLY_DISCARD_LIMIT`] octets or `linger`.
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

  /// Builds a credit-collection command for `key`.
  fn credit_cmd(key: StreamKey) -> Self::Command;

  /// Builds a boxed collect command.
  fn collect_cmd(collect: Box<Collect<S>>) -> Self::Command;

  /// Recovers a collect command after an inbox push refusal.
  fn into_collect(cmd: Self::Command) -> Option<Box<Collect<S>>>;

  /// Builds a body-release command for `key`.
  fn released_cmd(key: StreamKey, kind: ReleaseKind) -> Self::Command;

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
  ) -> bool;

  /// Marks `key` hungry again and feeds it from its outbound channel receiver.
  fn on_hungry(
    ports: &mut Self::Ports,
    key: StreamKey,
    now: Instant,
    engine: &mut Engine<Self, Bytes>,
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

  /// Returns `true` if any active exchange has not yet finished on the wire.
  fn has_unfinished(ports: &Self::Ports) -> bool;

  /// Returns `true` if no ports remain live.
  fn is_ports_empty(ports: &Self::Ports) -> bool;

  /// Returns the number of live ports for `Debug`.
  fn ports_len(ports: &Self::Ports) -> usize;

  /// Answers all remaining ports, cells, collectors, and queued commands during [`Owner::finish`].
  fn finish_remaining(
    ports: &mut Self::Ports,
    commands: &mut VecDeque<Self::Command>,
    hub: &S::Ref<Hub<Self, S>>,
    conn_error: Option<&Error>,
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
  engine: Engine<Ro, Bytes>,
  io: Option<NetStream<N::TcpStream>>,
  base: Progress,
  told: u64,
  unflushed: bool,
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

  /// Borrows the port table for internal unit tests.
  #[cfg(test)]
  pub(crate) fn ports(&self) -> &Ro::Ports {
    &self.ports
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

      // 1. commands (and `pulls` while any outbound channel receiver is open)
      self.hub.inbox.take(&mut self.taken);
      for cmd in self.taken.drain(..) {
        Ro::enqueue_command(&mut self.commands, cmd);
      }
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
          return Poll::Ready(self.finish());
        }
      }
      if Ro::has_open_receivers(&self.ports) {
        self.hub.pulls.take(&mut self.pulled);
        let mut finish_now = false;
        for key in self.pulled.drain(..) {
          if Ro::feed(&mut self.ports, key, now, &mut self.engine) {
            did_work = true;
          }
          if self.engine.stage() == Stage::Closed {
            finish_now = true;
            break;
          }
        }
        if finish_now {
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
          if self.account(now).is_none() {
            return Poll::Ready(self.finish());
          }
          if self.engine.stage() == Stage::Closed {
            if !matches!(poll, Poll::Ready(Err(_)))
              && self.driver_error.is_none()
              && !self.write_failed
            {
              return self.enter_orderly_shutdown(cx, now);
            }
            return Poll::Ready(self.finish());
          }
          match poll {
            Poll::Pending => {
              if self.write_failed {
                if Ro::has_unfinished(&self.ports) {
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
                return Poll::Ready(self.finish());
              }
              break;
            }
            Poll::Ready(Ok(0)) => {
              if Ro::has_unfinished(&self.ports) {
                let err = self
                  .write_error
                  .clone()
                  .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown));
                self.record_error(err);
              }
              let info = &self.hub.info;
              let ports = &mut self.ports;
              self
                .engine
                .receive_end(now, false, |item| Ro::on_item(ports, item, info));
              return Poll::Ready(self.finish());
            }
            Poll::Ready(Err(err)) => {
              if Ro::has_unfinished(&self.ports) {
                self.record_error(err);
              }
              let info = &self.hub.info;
              let ports = &mut self.ports;
              self
                .engine
                .receive_end(now, true, |item| Ro::on_item(ports, item, info));
              return Poll::Ready(self.finish());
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
          return Poll::Ready(self.finish());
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
            if self.account(now).is_none() {
              return Poll::Ready(self.finish());
            }
            match poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                did_work = true;
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  if self.driver_error.is_none() && !self.write_failed {
                    return self.enter_orderly_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish());
                }
                break 'write;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return Poll::Ready(self.finish());
                }
                break 'write;
              }
            }
            if self.engine.stage() == Stage::Closed {
              if self.driver_error.is_none() && !self.write_failed {
                return self.enter_orderly_shutdown(cx, now);
              }
              return Poll::Ready(self.finish());
            }
          }

          let mut written_in_round: usize = 0;
          while written_in_round < WRITE_ROUND_LIMIT {
            while let Some(key) = self.engine.next_hungry() {
              if Ro::on_hungry(&mut self.ports, key, now, &mut self.engine) {
                did_work = true;
              }
              if self.engine.stage() == Stage::Closed {
                return Poll::Ready(self.finish());
              }
            }
            self.engine.fill(now);
            if self.engine.stage() == Stage::Closed {
              return Poll::Ready(self.finish());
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
                return Poll::Ready(self.finish());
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
              return Poll::Ready(self.finish());
            };
            match poll {
              Poll::Ready(Ok(n)) => {
                if n > 0 || delta > 0 {
                  self.unflushed = true;
                  written_in_round = written_in_round.saturating_add(delta.max(n));
                  did_work = true;
                }
                if n == 0 {
                  if self.engine.stage() == Stage::Closed {
                    if self.driver_error.is_none() && !self.write_failed {
                      return self.enter_orderly_shutdown(cx, now);
                    }
                    return Poll::Ready(self.finish());
                  }
                  break;
                }
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  if self.driver_error.is_none() && !self.write_failed {
                    return self.enter_orderly_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish());
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return Poll::Ready(self.finish());
                }
                break;
              }
            }

            let flush_poll = match self.io.as_mut() {
              Some(io) => io.poll_flush(cx),
              None => break,
            };
            if self.account(now).is_none() {
              return Poll::Ready(self.finish());
            }
            match flush_poll {
              Poll::Ready(Ok(())) => {
                self.unflushed = false;
                did_work = true;
              }
              Poll::Pending => {
                if self.engine.stage() == Stage::Closed {
                  if self.driver_error.is_none() && !self.write_failed {
                    return self.enter_orderly_shutdown(cx, now);
                  }
                  return Poll::Ready(self.finish());
                }
                break;
              }
              Poll::Ready(Err(err)) => {
                self.write_failed = true;
                self.write_error.get_or_insert(err);
                did_work = true;
                if self.engine.stage() == Stage::Closed {
                  return Poll::Ready(self.finish());
                }
                break;
              }
            }
            if self.engine.stage() == Stage::Closed {
              if self.driver_error.is_none() && !self.write_failed {
                return self.enter_orderly_shutdown(cx, now);
              }
              return Poll::Ready(self.finish());
            }
          }
        }
      }

      // 7. closing: during an orderly shutdown (`Closing` with no error), finish writing and
      // flushing any remaining frames in `outbound` (such as the tail `DATA(END_STREAM)` of a
      // completing upload), then enter staged orderly shutdown (`poll_shutdown` + `poll_discard`)
      // before dropping the stream so unread peer input cannot trigger a kernel RST that drops
      // the tail of what we sent.
      let closing_needs_flush = self.engine.stage() == Stage::Closing
        && self.driver_error.is_none()
        && !self.write_failed
        && (!self.engine.outbound().is_empty()
          || self.unflushed
          || self.io.as_ref().is_some_and(|io| io.waiting() > 0));
      if self.engine.stage() == Stage::Closed
        || (self.engine.stage() == Stage::Closing && !closing_needs_flush)
      {
        if self.driver_error.is_none() && !self.write_failed {
          return self.enter_orderly_shutdown(cx, now);
        }
        return Poll::Ready(self.finish());
      }

      if self.engine.stage() != stage_before {
        if self.engine.stage() == Stage::Draining {
          fulmar_trace::debug!(is_client = Ro::IS_CLIENT, "http2 connection draining");
        }
        did_work = true;
      }

      if !did_work {
        self.hub.stats.store(self.engine.stats());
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

  /// Begins orderly close (`poll_shutdown` followed by `poll_discard`) under `linger`.
  fn enter_orderly_shutdown(
    &mut self,
    cx: &mut Context<'_>,
    now: Instant,
  ) -> Poll<Result<(), Error>> {
    for waker in self.wake.drain(..) {
      waker.wake();
    }
    let deadline = self.linger.and_then(|limit| now.checked_add(limit));
    self.orderly_end = OrderlyEnd::Shutdown { deadline };
    self.poll_orderly_end(cx)
  }

  /// Drives `poll_shutdown` and `poll_discard` to completion before dropping the stream so
  /// unread peer input cannot trigger a kernel RST that discards our last sent octets.
  fn poll_orderly_end(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    loop {
      let now = (self.hub.clock)();
      self.last_now = now;
      match self.orderly_end {
        OrderlyEnd::Active => return Poll::Ready(self.finish()),
        OrderlyEnd::Shutdown { deadline } => {
          let poll = match self.io.as_mut() {
            Some(io) => io.poll_shutdown(cx),
            None => return Poll::Ready(self.finish()),
          };
          match poll {
            Poll::Ready(Ok(())) => {
              self.orderly_end = OrderlyEnd::Discard {
                deadline,
                discarded: 0,
              };
            }
            Poll::Ready(Err(_)) => {
              if let Some(io) = self.io.as_mut() {
                io.abort();
              }
              drop(self.io.take());
              return Poll::Ready(self.finish());
            }
            Poll::Pending => {
              if self.timer.poll(cx, now, deadline).is_ready() {
                if let Some(io) = self.io.as_mut() {
                  io.abort();
                }
                drop(self.io.take());
                return Poll::Ready(self.finish());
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

  /// Ends the connection: closes the inboxes, drops the stream first, aborts the engine
  /// (unless unwinding from a panic), answers every remaining port, cell, collector, and
  /// queued command, publishes `Change::Ended`, and wakes every waiter.
  fn finish(&mut self) -> Result<(), Error> {
    if self.finished {
      return Ok(());
    }
    self.finished = true;
    let panicking = std::thread::panicking();

    // 1. Close the inboxes so no new push succeeds, and collect any commands still waiting.
    let rest = self.hub.inbox.close();
    self.commands.extend(rest);
    let _ = self.hub.pulls.close();

    // 2. Drop the stream BEFORE aborting the engine, filling replies, or publishing `Ended`.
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
      let should_abort = self.io.as_ref().is_some_and(|io| io.waiting() > 0);
      if should_abort {
        if let Some(io) = self.io.as_mut() {
          io.abort();
        }
      } else {
        if let Some(io) = self.io.as_mut() {
          let _ = io.poll_shutdown(&mut cx);
        }
        if !panicking {
          let _ = self.account(self.last_now);
        }
      }
      drop(self.io.take());
    }

    // 3. Abort remaining streams in the engine (skipped during panic unwinding).
    if !panicking {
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
      panicking,
      &mut self.wake,
    );

    // 5. Publish `Ended` and closed counters, then wake all collected wakers outside any lock.
    self.published.open = false;
    self.published.free = 0;
    self.published.queued = 0;
    self.hub.open.store(false, Ordering::Relaxed);
    self.hub.free.store(0, Ordering::Relaxed);
    self.hub.queued.store(0, Ordering::Relaxed);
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
