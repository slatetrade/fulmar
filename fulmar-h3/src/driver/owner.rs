//! Role-agnostic HTTP/3 socket owner loop, atomic stats publishing, and shared hub.

use crate::{
  driver::{
    socket::{
      CLIENT_RECV_BATCH, IoScratch, MAX_RECV_BATCH, RECV_BUF_GRO, RECV_BUF_PLAIN,
      SERVER_RECV_BATCH, ScratchLease,
    },
    udp::sealed::{Udp, UdpIo},
  },
  engine::{Code, ConnId, Ecn, Engine, Event, RecvMeta, Role, Stage, Stats, Transmit, Unreachable},
};
use core::{
  fmt,
  sync::atomic::{AtomicU64, AtomicUsize, Ordering},
  task::{Context, Poll},
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, Phase, RetryClass, Version,
  mux::{Inbox, Sharing},
};
use std::{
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

/// Maximum `CONNECTION_CLOSE` packets attempted synchronously when an owner is dropped early.
const MAX_DROP_CLOSE_PACKETS: usize = 2;

/// Retained command-queue capacity floor when shrinking after bursts.
const MIN_TABLE_SHRINK: usize = 8;

/// Commands delivered from connection handles to the owner through [`Hub::inbox`].
pub(crate) enum Command<Ro: Role> {
  /// Graceful connection shutdown requested by a handle.
  Shutdown,
  /// The last handle dropped; initiate graceful shutdown.
  HandlesGone,
  /// Test-only escape hatch to inspect or drive the engine directly before request APIs exist.
  #[cfg(test)]
  With(Box<dyn FnOnce(&mut Engine<Ro>, ConnId, Instant) + Send + 'static>),
  /// Test-only observer invoked on every engine event.
  #[cfg(test)]
  SetObserver(Box<dyn FnMut(&mut Engine<Ro>, &Event, Instant) + Send + 'static>),
  #[cfg(not(test))]
  #[doc(hidden)]
  _Role(core::marker::PhantomData<fn() -> Ro>),
}

/// Atomically published [`Stats`] snapshot updated by the owner only for changed counters.
pub(crate) struct HubStats {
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
}

impl HubStats {
  pub(crate) fn new(stats: Stats) -> Self {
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
    }
  }

  /// Stores only fields whose values differ from the currently published atomic value.
  ///
  /// Only the owner task writes to [`HubStats`], so relaxed loads see the owner's last published
  /// values without keeping a duplicate copy on [`Owner`].
  pub(crate) fn publish(&self, next: &Stats) {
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
  }

  pub(crate) fn load(&self) -> Stats {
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
    }
  }
}

/// Shared state between an [`Owner`] and its connection handles.
pub(crate) struct Hub<Ro: Role + 'static, S: Sharing> {
  pub(crate) inbox: Inbox<Command<Ro>, S>,
  pub(crate) stats: HubStats,
  pub(crate) handles: AtomicUsize,
}

impl<Ro: Role + 'static, S: Sharing> Hub<Ro, S> {
  pub(crate) fn new(stats: Stats) -> Self {
    Self {
      inbox: Inbox::new(),
      stats: HubStats::new(stats),
      handles: AtomicUsize::new(0),
    }
  }
}

/// One outbound packet held when `try_send` returns `WouldBlock`.
struct StagedPacket {
  meta: Transmit,
  bytes: Vec<u8>,
}

impl StagedPacket {
  fn from_transmit(meta: Transmit, data: &[u8]) -> Self {
    Self {
      meta,
      bytes: data.to_vec(),
    }
  }
}

/// Whether `Owner::poll` is driving a client handshake attempt or a live driver.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PollMode {
  Connecting,
  Running,
}

/// Outcome returned when `Owner::poll` completes for its current [`PollMode`].
pub(crate) enum OwnerDone {
  /// Client handshake completed with connection info ready for the handle.
  Connected(Arc<ConnectInfo>),
  /// Connection finished (`Ok` for clean client end, `Err` otherwise).
  Closed(Result<(), Error>),
}

/// Single-task owner driving an [`Engine`], its UDP socket, timer, and handle [`Inbox`].
pub(crate) struct Owner<Ro: Role + 'static, U: Udp, S: Sharing> {
  engine: Engine<Ro>,
  conn: Option<ConnId>,
  peer: Option<SocketAddr>,
  local_addr: SocketAddr,
  io: Option<U::Socket>,
  timer: LazyTimer<U::Runtime>,
  hub: S::Ref<Hub<Ro, S>>,
  commands: Vec<Command<Ro>>,
  staged: Option<Box<StagedPacket>>,
  connected_info: Option<Arc<ConnectInfo>>,
  closed: Option<Error>,
  io_abort_err: Option<Error>,
  recv_errors: u32,
  send_errors: u32,
  consecutive_recv_errors: u8,
  was_connected: bool,
  had_open_at_end: bool,
  finished: bool,
  #[cfg(test)]
  on_event: Option<Box<dyn FnMut(&mut Engine<Ro>, &Event, Instant) + Send>>,
}

impl<Ro: Role + 'static, U: Udp, S: Sharing> fmt::Debug for Owner<Ro, U, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Owner")
      .field("local_addr", &self.local_addr)
      .field("has_socket", &self.io.is_some())
      .field("was_connected", &self.was_connected)
      .field("closed", &self.closed.is_some())
      .finish_non_exhaustive()
  }
}

impl<Ro: Role + 'static, U: Udp, S: Sharing> Owner<Ro, U, S> {
  pub(crate) fn new_client(
    engine: Engine<Ro>,
    conn: ConnId,
    peer: SocketAddr,
    local_addr: SocketAddr,
    io: U::Socket,
  ) -> Self {
    let initial = engine.stats();
    let hub = S::Ref::from(Hub::new(initial));
    Self {
      engine,
      conn: Some(conn),
      peer: Some(peer),
      local_addr,
      io: Some(io),
      timer: LazyTimer::new(),
      hub,
      commands: Vec::new(),
      staged: None,
      connected_info: None,
      closed: None,
      io_abort_err: None,
      recv_errors: 0,
      send_errors: 0,
      consecutive_recv_errors: 0,
      was_connected: false,
      had_open_at_end: false,
      finished: false,
      #[cfg(test)]
      on_event: None,
    }
  }

  #[cfg(test)]
  pub(crate) fn new_server(
    engine: Engine<Ro>,
    local_addr: SocketAddr,
    io: U::Socket,
    on_event: impl FnMut(&mut Engine<Ro>, &Event, Instant) + Send + 'static,
  ) -> Self {
    let initial = engine.stats();
    let hub = S::Ref::from(Hub::new(initial));
    Self {
      engine,
      conn: None,
      peer: None,
      local_addr,
      io: Some(io),
      timer: LazyTimer::new(),
      hub,
      commands: Vec::new(),
      staged: None,
      connected_info: None,
      closed: None,
      io_abort_err: None,
      recv_errors: 0,
      send_errors: 0,
      consecutive_recv_errors: 0,
      was_connected: false,
      had_open_at_end: false,
      finished: false,
      on_event: Some(Box::new(on_event)),
    }
  }

  pub(crate) fn hub(&self) -> &S::Ref<Hub<Ro, S>> {
    &self.hub
  }

  #[cfg(test)]
  pub(crate) fn has_socket(&self) -> bool {
    self.io.is_some()
  }

  #[cfg(test)]
  pub(crate) fn send_errors(&self) -> u64 {
    u64::from(self.send_errors)
  }

  #[cfg(test)]
  pub(crate) fn recv_errors(&self) -> u64 {
    u64::from(self.recv_errors)
  }

  /// Drives the owner for one poll: at most 4 inner rounds, yielding if work remains, or parking
  /// on timer, socket writability (if staged), and inbox (last).
  pub(crate) fn poll(&mut self, cx: &mut Context<'_>, mode: PollMode) -> Poll<OwnerDone> {
    if self.finished {
      return Poll::Ready(OwnerDone::Closed(Ok(())));
    }
    if let Some(done) = self.take_ready(mode) {
      return Poll::Ready(done);
    }

    let batch = if Ro::IS_CLIENT {
      CLIENT_RECV_BATCH
    } else {
      SERVER_RECV_BATCH
    };
    let buf_len = self.io.as_ref().map_or(RECV_BUF_PLAIN, |io| {
      if io.receive_segments() > 1 {
        RECV_BUF_GRO
      } else {
        RECV_BUF_PLAIN
      }
    });
    let mut lease = ScratchLease::acquire(batch, buf_len);

    loop {
      let mut ran_all_rounds = true;
      for _ in 0..MAX_ROUNDS {
        let did = self.round(cx, &mut lease, batch);
        if let Some(done) = self.take_ready(mode) {
          self.publish();
          return Poll::Ready(done);
        }
        if !did {
          ran_all_rounds = false;
          break;
        }
      }

      if ran_all_rounds {
        self.publish();
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }

      // rest:
      if let Some(done) = self.take_ready(mode) {
        self.publish();
        return Poll::Ready(done);
      }
      self.publish();

      // 1. Timer: deadline is asked HERE, after the last poll_transmit.
      if self
        .timer
        .poll(
          cx,
          LazyTimer::<U::Runtime>::now(),
          self.engine.poll_timeout(),
        )
        .is_ready()
      {
        continue;
      }

      // 2. Staged packet: ask socket writability.
      if self.staged.is_some()
        && let Some(io) = self.io.as_ref()
      {
        match io.poll_writable(cx) {
          Poll::Ready(Ok(())) => continue,
          Poll::Ready(Err(err)) => {
            self.staged = None;
            self.send_errors = self.send_errors.saturating_add(1);
            let now = LazyTimer::<U::Runtime>::now();
            if err.kind() == io::ErrorKind::ConnectionRefused
              && let Some(peer) = self.peer
            {
              self.engine.handle_unreachable(now, peer, Unreachable::Icmp);
            }
            continue;
          }
          Poll::Pending => {}
        }
      }

      // 3. Inbox: parked LAST so commands arriving during steps 1-2 wake immediately.
      if self.hub.inbox.poll_park(cx).is_ready() {
        continue;
      }

      return Poll::Pending;
    }
  }

  /// One inner round of the owner. Returns `true` if any work was performed.
  fn round(&mut self, cx: &mut Context<'_>, lease: &mut ScratchLease, batch: usize) -> bool {
    let now = LazyTimer::<U::Runtime>::now();
    let mut did = false;

    // 1. Inbox: take all waiting commands, execute at most 256; remainder stays with the owner.
    self.hub.inbox.take(&mut self.commands);
    if !self.commands.is_empty() {
      let take = self.commands.len().min(MAX_COMMANDS_PER_ROUND);
      let mut rest = self.commands.split_off(take);
      core::mem::swap(&mut self.commands, &mut rest);
      // `rest` holds the batch to execute; `self.commands` retains any overflow across panics.
      for cmd in rest {
        did = true;
        self.handle_command(cmd, now);
      }
      if self.commands.is_empty() && self.commands.capacity() > MIN_TABLE_SHRINK {
        self.commands.shrink_to(MIN_TABLE_SHRINK);
      }
      if !self.commands.is_empty() {
        did = true;
      }
    }
    self.observe_stage_and_socket();

    // 2. Receive: one poll_recv call for up to `batch` messages.
    if let Some(scratch) = lease.get_mut()
      && self.io.is_some()
    {
      if self.poll_recv_once(cx, now, scratch, batch) {
        did = true;
      }
      self.observe_stage_and_socket();
    }

    // 3. Timer: fire handle_timeout if engine deadline has passed.
    if self.engine.poll_timeout().is_some_and(|at| at <= now) {
      self.engine.handle_timeout(now);
      did = true;
      self.observe_stage_and_socket();
    }

    // 4. Events: drain all engine events.
    while let Some(event) = self.engine.poll_event() {
      did = true;
      self.handle_event(event, now);
    }
    self.observe_stage_and_socket();

    // 5. Call collected wakers outside any lock.
    if let Some(scratch) = lease.get_mut() {
      flush_wakers(scratch);
    }

    // 6. Send: up to 64 packets, sending any staged packet first.
    if let Some(scratch) = lease.get_mut()
      && self.io.is_some()
      && self.send_batch(now, scratch)
    {
      did = true;
    }
    self.observe_stage_and_socket();

    // If nothing was done so far, check poll_event once more to catch events raised in step 6
    // (such as an isolated panic in poll_transmit).
    if !did && let Some(event) = self.engine.poll_event() {
      did = true;
      self.handle_event(event, now);
      while let Some(more) = self.engine.poll_event() {
        self.handle_event(more, now);
      }
      self.observe_stage_and_socket();
      if let Some(scratch) = lease.get_mut() {
        flush_wakers(scratch);
      }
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
      Poll::Pending => false,
      Poll::Ready(Ok(n)) => {
        self.consecutive_recv_errors = 0;
        if n == 0 {
          return false;
        }
        for (meta, buf) in metas.iter().zip(scratch.recv_bufs.iter()).take(n) {
          if let Some(octets) = buf.get(..meta.len) {
            let engine_meta = udp_meta_to_engine(*meta);
            self.engine.handle_datagrams(now, &engine_meta, octets);
          }
        }
        true
      }
      Poll::Ready(Err(err)) => {
        if quinn_udp::is_msg_size_err(&err) {
          self.consecutive_recv_errors = 0;
          return true;
        }
        if err.kind() == io::ErrorKind::ConnectionRefused {
          self.consecutive_recv_errors = 0;
          if let Some(peer) = self.peer {
            self.engine.handle_unreachable(now, peer, Unreachable::Icmp);
          }
          return true;
        }
        self.recv_errors = self.recv_errors.saturating_add(1);
        self.consecutive_recv_errors = self.consecutive_recv_errors.saturating_add(1);
        if self.consecutive_recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
          let class = if self.was_connected {
            RetryClass::Unknown
          } else {
            RetryClass::Unprocessed
          };
          self.io_abort_err = Some(Error::new(ErrorKind::Io, class).with_source(err));
          if let Some(conn) = self.conn {
            self.engine.abort(now, conn, Code::INTERNAL_ERROR);
            self.flush_drop_packets(now);
          }
          self.io = None;
          self.staged = None;
        }
        true
      }
    }
  }

  fn send_batch(&mut self, now: Instant, scratch: &mut IoScratch) -> bool {
    let mut sent = 0usize;
    let mut did = false;

    while sent < MAX_PACKETS_PER_ROUND {
      let max_segments = match self.io.as_ref() {
        Some(io) => io.max_send_segments().max(1),
        None => break,
      };

      let from_staged = self.staged.is_some();
      let fresh_meta = if from_staged {
        None
      } else {
        let Some(tx) = self
          .engine
          .poll_transmit(now, max_segments, &mut scratch.send_buf)
        else {
          break;
        };
        Some(tx)
      };

      match self.send_one(now, fresh_meta, &scratch.send_buf) {
        SendStep::Sent => {
          sent = sent.saturating_add(1);
          did = true;
        }
        SendStep::WouldBlock => {
          break;
        }
        SendStep::NoSocket => {
          break;
        }
      }
    }

    did
  }

  /// Sends either the staged packet (when `fresh_meta` is `None`) or the freshly polled packet in
  /// `scratch_bytes`.
  fn send_one(
    &mut self,
    now: Instant,
    fresh_meta: Option<Transmit>,
    scratch_bytes: &[u8],
  ) -> SendStep {
    let Some(io) = self.io.as_ref() else {
      return SendStep::NoSocket;
    };

    let (meta, res) = match fresh_meta {
      None => {
        let Some(staged) = self.staged.as_ref() else {
          return SendStep::NoSocket;
        };
        let udp_tx = engine_tx_to_udp(staged.meta, &staged.bytes);
        (staged.meta, io.try_send(&udp_tx))
      }
      Some(meta) => {
        let udp_tx = engine_tx_to_udp(meta, scratch_bytes);
        (meta, io.try_send(&udp_tx))
      }
    };

    match res {
      Ok(()) => {
        self.staged = None;
        SendStep::Sent
      }
      Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
        if fresh_meta.is_some() {
          self.staged = Some(Box::new(StagedPacket::from_transmit(meta, scratch_bytes)));
        }
        SendStep::WouldBlock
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

        if quinn_udp::is_msg_size_err(&err) {
          // Expected for path-MTU discovery probes.
        } else if err.kind() == io::ErrorKind::ConnectionRefused {
          self
            .engine
            .handle_unreachable(now, meta.destination(), Unreachable::Icmp);
        } else if matches!(
          err.kind(),
          io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::PermissionDenied
        ) {
          self
            .engine
            .handle_unreachable(now, meta.destination(), Unreachable::Local);
        } else if multi_segment && now_single {
          // quinn-udp disabled GSO after EIO/EINVAL: send each segment once without GSO.
          if let Some(seg) = meta.segment_size()
            && seg > 0
            && let Some(io) = self.io.as_ref()
          {
            for chunk in bytes.chunks(seg) {
              let single = quinn_udp::Transmit {
                destination: meta.destination(),
                ecn: meta.ecn().map(engine_ecn_to_udp),
                contents: chunk,
                segment_size: None,
                src_ip: meta.source_ip(),
              };
              if io.try_send(&single).is_err() {
                self.send_errors = self.send_errors.saturating_add(1);
              }
            }
          }
        } else {
          self.send_errors = self.send_errors.saturating_add(1);
        }
        SendStep::Sent
      }
    }
  }

  fn handle_command(&mut self, cmd: Command<Ro>, now: Instant) {
    match cmd {
      Command::Shutdown | Command::HandlesGone => {
        if let Some(conn) = self.conn {
          self.engine.shutdown(now, conn);
        }
      }
      #[cfg(test)]
      Command::With(f) => {
        if let Some(conn) = self.conn {
          f(&mut self.engine, conn, now);
        }
      }
      #[cfg(test)]
      Command::SetObserver(cb) => {
        self.on_event = Some(cb);
      }
      #[cfg(not(test))]
      Command::_Role(_) => {}
    }
  }

  fn handle_event(&mut self, event: Event, now: Instant) {
    if Ro::IS_CLIENT {
      match &event {
        Event::Connected(id) => {
          self.was_connected = true;
          let info = self.build_connect_info(*id);
          self.connected_info = Some(info);
        }
        Event::Closed(_id, err) => {
          let stats = self.engine.stats();
          if stats.streams() > 0 || stats.queued() > 0 {
            self.had_open_at_end = true;
          }
          self.closed = Some(err.clone());
          self.io = None;
          self.staged = None;
        }
        Event::Failed(_) => {
          if let Some(conn) = self.conn
            && matches!(self.engine.stage(conn), Stage::Closing | Stage::Closed)
          {
            self.had_open_at_end = true;
          }
        }
        Event::Head(_)
        | Event::Readable(_)
        | Event::Writable(_)
        | Event::Sent(_)
        | Event::Stopped(_)
        | Event::BodyLate(_)
        | _ => {}
      }
      #[cfg(test)]
      if let Some(mut cb) = self.on_event.take() {
        cb(&mut self.engine, &event, now);
        if self.on_event.is_none() {
          self.on_event = Some(cb);
        }
      }
    } else {
      #[cfg(test)]
      if let Some(mut cb) = self.on_event.take() {
        cb(&mut self.engine, &event, now);
        if self.on_event.is_none() {
          self.on_event = Some(cb);
        }
      }
      #[cfg(not(test))]
      let _ = (event, now);
    }
  }

  fn build_connect_info(&self, id: ConnId) -> Arc<ConnectInfo> {
    let mut local = self.local_addr;
    let mut info = ConnectInfo::new(self.peer).with_version(Some(Version::H3));
    if let Some(view) = self.engine.info(id) {
      if local.ip().is_unspecified()
        && let Some(ip) = view.local_ip()
      {
        local.set_ip(ip);
      }
      if let Some(tls) = view.tls(true) {
        info = info.with_tls(Some(tls));
      }
    }
    Arc::new(info.with_local(Some(local)))
  }

  /// Observes connection stage transitions: drops the UDP socket as soon as QUIC is done with the
  /// connection, and notes whether any exchange remained open when closing began.
  fn observe_stage_and_socket(&mut self) {
    if !Ro::IS_CLIENT {
      return;
    }
    let Some(conn) = self.conn else {
      return;
    };
    let stage = self.engine.stage(conn);
    if matches!(stage, Stage::Closing | Stage::Closed) {
      let stats = self.engine.stats();
      if stats.streams() > 0 || stats.queued() > 0 {
        self.had_open_at_end = true;
      }
    }
    if stage == Stage::Closed && self.io.is_some() {
      self.io = None;
      self.staged = None;
    }
  }

  fn take_ready(&mut self, mode: PollMode) -> Option<OwnerDone> {
    if !Ro::IS_CLIENT {
      return None;
    }
    match mode {
      PollMode::Connecting => {
        if let Some(info) = self.connected_info.take() {
          return Some(OwnerDone::Connected(info));
        }
        if let Some(err) = self.closed.take() {
          self.finished = true;
          let _ = self.hub.inbox.close();
          let out = self.io_abort_err.take().unwrap_or(err);
          return Some(OwnerDone::Closed(Err(out)));
        }
        None
      }
      PollMode::Running => {
        let err = self.closed.take()?;
        self.finished = true;
        let _ = self.hub.inbox.close();
        if let Some(io_err) = self.io_abort_err.take() {
          return Some(OwnerDone::Closed(Err(io_err)));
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
    if !self.was_connected || self.had_open_at_end {
      return false;
    }
    match err.kind() {
      ErrorKind::ShutDown | ErrorKind::Timeout(Phase::Idle) => true,
      ErrorKind::Closed => err.code() == Some(Code::NO_ERROR.get()),
      _ => false,
    }
  }

  fn publish(&mut self) {
    let current = self.engine.stats();
    self.hub.stats.publish(&current);
  }

  fn flush_drop_packets(&mut self, now: Instant) {
    let Some(io) = self.io.as_ref() else {
      return;
    };
    let mut buf = Vec::new();
    for _ in 0..MAX_DROP_CLOSE_PACKETS {
      let Some(tx) = self.engine.poll_transmit(now, 1, &mut buf) else {
        break;
      };
      let udp_tx = engine_tx_to_udp(tx, &buf);
      let _ = io.try_send(&udp_tx);
    }
  }

  /// Aborts the connection synchronously on early drop and emits up to two close packets.
  pub(crate) fn abort_on_drop(&mut self, close_inbox: bool) {
    if self.finished {
      return;
    }
    self.finished = true;
    if close_inbox {
      let _ = self.hub.inbox.close();
    }
    if std::thread::panicking() {
      self.io = None;
      self.staged = None;
      return;
    }
    if self.closed.is_none()
      && let Some(conn) = self.conn
      && self.engine.stage(conn) != Stage::Closed
    {
      let now = LazyTimer::<U::Runtime>::now();
      self.engine.abort(now, conn, Code::NO_ERROR);
      self.flush_drop_packets(now);
    }
    self.io = None;
    self.staged = None;
  }
}

#[cfg(test)]
impl<U: Udp, S: Sharing> Owner<crate::engine::Client, U, S> {
  pub(crate) fn test_prepare_last_fetch_panic(&mut self) {
    if let Some(conn) = self.conn {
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
        crate::engine::RequestSettings::default(),
      );
      self
        .engine
        .test_arm_panic(conn, crate::engine::PanicAt::PollTransmit);
    }
  }
}

fn flush_wakers(scratch: &mut IoScratch) {
  for waker in scratch.wake.drain(..) {
    waker.wake();
  }
}

enum SendStep {
  Sent,
  WouldBlock,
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
