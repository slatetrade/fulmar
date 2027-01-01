//! The WebSocket connection — a caller-driven adapter over `websocket-proto`.
//!
//! **No background tasks, no channels, no control plane.** `WebSocket<R, Ro, S>`
//! owns the proto [`Connection`] + the transport and implements
//! [`Stream`]`<Item = Result<Message, Error>>` + [`Sink`]`<Message>` plus the
//! convenience methods. [`split`](WebSocket::split) hands out a [`ReadHalf`] +
//! [`WriteHalf`] sharing the state through a mutex, so two tasks can read and
//! write concurrently (tokio-tungstenite-style); the lock is held only across
//! brief, non-blocking poll steps and never across a `Pending` — a stalled write
//! returns `Pending` and releases the lock, so reads never head-of-line-block.
//!
//! Parity contract (tungstenite/soketto): the library is a state machine, not a
//! supervisor. The CALLER owns liveness (`timeout(next())` / a ping loop
//! inspecting [`WebSocket::last_received`] and [`WebSocket::last_pong`] / OS
//! keepalive), write deadlines (`timeout(send(..))`), and the close handshake
//! (`timeout(close())`). A single ordered write buffer carries data, pongs, and
//! the Close in FIFO order, so a close never overtakes queued data. A send not
//! yet flushed when `close` is issued is not guaranteed delivered — await the
//! send (or flush) before closing.

use std::{
  collections::VecDeque,
  marker::PhantomData,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll, Wake, Waker},
  time::Instant,
};

use agnostic_lite::RuntimeLite;
use fulmar_net::LazyTimer;
use fulmar_trace::{debug, trace, warn};
use futures_util::{Sink, Stream, task::AtomicWaker};
use websocket_proto::{
  Connection, ConnectionConfig, Negotiated,
  connection::{Closed, Event, role},
  frame::CloseCode,
  message::{Message, MessageAssembler},
};

use crate::{
  Duplex,
  error::Error,
  options::{AcceptOptions, ClientOptions},
};

mod split;
pub use split::{ReadHalf, WriteHalf};

/// The masking client role, seeded from the runtime's randomness.
pub type ClientRole = role::Client<rand::rngs::StdRng>;
/// The server role.
pub type ServerRole = role::Server;

const READ_CHUNK: usize = 16 * 1024;
/// Scratch for one protocol-generated frame (control frames are ≤ 131 B).
const TRANSMIT_SCRATCH: usize = 256;
/// Soft cap on the staged write buffer: *inter-message* backpressure, not a
/// per-message hard limit. Each send path waits until the buffer is below this
/// before encoding the next frame, and while it exceeds this AND a flush is stalled
/// the read pump stops reading — so a flooding peer cannot grow it without bound (a
/// pong/echo flood against a blocked transport), and a slow peer backpressures the
/// sender. It does NOT cap a single message: like tungstenite and soketto, one send
/// encodes and stages its whole frame, so the staged buffer is bounded by
/// `WRITE_BUF_SOFT_CAP + the largest single message`. Bound a single outbound
/// message caller-side (chunk it, or cap your own payloads) if that matters.
const WRITE_BUF_SOFT_CAP: usize = 64 * 1024;
/// After a drain, shrink the write buffer back to this if it grew beyond it (a single
/// oversized send can balloon the capacity, which `clear` would otherwise retain for
/// the life of the connection). Comfortably above normal traffic, so steady-state
/// sends never trigger a reallocation.
const WRITE_BUF_RETAIN_CAP: usize = 4 * WRITE_BUF_SOFT_CAP;
/// Maximum ready transport reads processed in a single [`Inner::poll_next`]
/// call before self-waking and yielding `Poll::Pending`, so a continuous stream
/// of control frames or sub-message fragments cannot hold the split connection
/// mutex indefinitely against [`WriteHalf`] sends or `close`.
const READ_BUDGET: usize = 32;
/// Maximum discarded messages in a single [`WebSocket::close`] call between
/// cooperative yields, so a continuous stream of small messages cannot keep the
/// executor thread from running peer tasks or firing a caller's `timeout`.
const CLOSE_DISCARD_YIELD_INTERVAL: usize = 32;

#[cfg(target_has_atomic = "64")]
mod liveness_store {
  use std::sync::atomic::{AtomicU64, Ordering};

  pub(super) struct LivenessStore {
    last_received_nanos: AtomicU64,
    /// `0` encodes `None`; `Some(t)` is stored as `nanos.saturating_add(1)`.
    last_pong_nanos: AtomicU64,
  }

  impl LivenessStore {
    pub(super) fn new() -> Self {
      Self {
        last_received_nanos: AtomicU64::new(0),
        last_pong_nanos: AtomicU64::new(0),
      }
    }

    pub(super) fn load_received(&self) -> u64 {
      self.last_received_nanos.load(Ordering::Relaxed)
    }

    pub(super) fn store_received(&self, nanos: u64) {
      self.last_received_nanos.store(nanos, Ordering::Relaxed);
    }

    pub(super) fn load_pong(&self) -> u64 {
      self.last_pong_nanos.load(Ordering::Relaxed)
    }

    pub(super) fn store_pong(&self, encoded: u64) {
      self.last_pong_nanos.store(encoded, Ordering::Relaxed);
    }
  }
}

#[cfg(not(target_has_atomic = "64"))]
mod liveness_store {
  use std::sync::Mutex;

  #[derive(Copy, Clone, Default)]
  struct LivenessPair {
    last_received_nanos: u64,
    /// `0` encodes `None`; `Some(t)` is stored as `nanos.saturating_add(1)`.
    last_pong_nanos: u64,
  }

  /// Private lock fallback for targets without 64-bit atomics; independent of
  /// the connection mutex and held only to copy or store two `u64`s.
  pub(super) struct LivenessStore {
    inner: Mutex<LivenessPair>,
  }

  impl LivenessStore {
    pub(super) fn new() -> Self {
      Self {
        inner: Mutex::new(LivenessPair::default()),
      }
    }

    fn snapshot(&self) -> LivenessPair {
      *self
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn load_received(&self) -> u64 {
      self.snapshot().last_received_nanos
    }

    pub(super) fn store_received(&self, nanos: u64) {
      let mut guard = self
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
      guard.last_received_nanos = nanos;
    }

    pub(super) fn load_pong(&self) -> u64 {
      self.snapshot().last_pong_nanos
    }

    pub(super) fn store_pong(&self, encoded: u64) {
      let mut guard = self
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
      guard.last_pong_nanos = encoded;
    }
  }
}

/// Liveness timestamps shared across [`WebSocket`], [`ReadHalf`], and
/// [`WriteHalf`] without acquiring the [`Inner`] mutex.
///
/// Offsets are stored as nanoseconds elapsed since `anchor` (the construction
/// [`Instant`]). Rebuilding an [`Instant`] uses
/// `anchor.checked_add(Duration::from_nanos(n))` and falls back to `anchor`;
/// that fallback cannot be reached in practice, about 584 years after the
/// anchor.
pub(crate) struct Liveness {
  anchor: Instant,
  store: liveness_store::LivenessStore,
}

impl Liveness {
  fn new(anchor: Instant) -> Self {
    Self {
      anchor,
      store: liveness_store::LivenessStore::new(),
    }
  }

  fn offset_nanos(&self, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(self.anchor).as_nanos()).unwrap_or(u64::MAX)
  }

  fn rebuild(&self, nanos: u64) -> Instant {
    // `u64::MAX` nanoseconds is about 584 years after `anchor`, so the fallback
    // to `anchor` cannot be reached in practice.
    self
      .anchor
      .checked_add(core::time::Duration::from_nanos(nanos))
      .unwrap_or(self.anchor)
  }

  fn record_received(&self, now: Instant) {
    self.store.store_received(self.offset_nanos(now));
  }

  fn record_pong(&self, now: Instant) {
    let encoded = self.offset_nanos(now).saturating_add(1);
    self.store.store_pong(encoded);
  }

  pub(crate) fn last_received(&self) -> Instant {
    self.rebuild(self.store.load_received())
  }

  pub(crate) fn last_pong(&self) -> Option<Instant> {
    self
      .store
      .load_pong()
      .checked_sub(1)
      .map(|nanos| self.rebuild(nanos))
  }
}

/// A tiny per-connection reactor: the transport is polled through *this* (a stable
/// waker tied to the connection, not to any task), and on readiness it wakes BOTH
/// the read pump and the write half. The read half registers its task in [`read`],
/// the writer in [`write`]; the transport's single waker slot therefore never has to
/// be shared between the two tasks, so neither can steal the other's wakeup, and a
/// cancelled task simply leaves a stale slot that is harmless to wake.
///
/// [`read`]: Reactor::read
/// [`write`]: Reactor::write
#[derive(Default)]
struct Reactor {
  /// Where the read pump parks (transport read, the soft-cap / closing / shutdown gates).
  read: AtomicWaker,
  /// Where the write half parks (flush, the soft-cap readiness gate).
  write: AtomicWaker,
}

impl Reactor {
  fn wake_read(&self) {
    self.read.wake();
  }
  fn wake_write(&self) {
    self.write.wake();
  }
  fn wake_both(&self) {
    self.read.wake();
    self.write.wake();
  }
}

impl Wake for Reactor {
  /// Transport readiness wakes BOTH halves — the parked one makes progress, the other
  /// re-checks and re-parks. This fan-out is what makes the shared transport waker
  /// steal-proof and cancellation-safe.
  fn wake(self: Arc<Self>) {
    self.wake_both();
  }
  fn wake_by_ref(self: &Arc<Self>) {
    self.wake_both();
  }
}

/// Phantom marker carrying the runtime + role without owning them.
type Marker<R, Ro> = PhantomData<fn() -> (R, Ro)>;

/// The shared connection state. All I/O is poll-based; no lock (or `BiLock`
/// guard, when split) is ever held across a `Pending`.
pub(crate) struct Inner<R, Ro, S> {
  conn: Connection<Instant, Ro>,
  stream: S,
  /// Inbound bytes not yet fed to `conn` (handshake leftover, then reads).
  pending_input: Vec<u8>,
  assembler: MessageAssembler,
  /// Completed messages not yet handed out (one input chunk can finish many).
  ready: VecDeque<Message>,
  /// The single ordered outbound buffer: data, pongs, and Close in FIFO order.
  write_buf: Vec<u8>,
  /// Bytes of `write_buf` already on the wire; the rest awaits flush.
  write_cursor: usize,
  /// Protocol-generated bytes (pongs / echoes / Close) drained into `write_buf` since
  /// the last full clear. The read backpressure gate keys on THIS, not the total buffer
  /// length: app-data backpressure must not stop reads (that deadlocks a symmetric
  /// large send), but a read-pump-driven pong/echo flood against a blocked transport
  /// must. Reset on clear; conservative (not decremented on partial flush).
  protocol_unflushed: usize,
  closed: Option<Closed>,
  /// A peer close seen but not yet published: held until the echo we owe has
  /// flushed (a clean close needs our echo on the wire, not just theirs in hand).
  staged_close: Option<Closed>,
  /// A Close is owed to the wire (drained from proto transmits) and unflushed.
  /// Transient: cleared once flushed (it gates *publishing* the outcome).
  close_pending: bool,
  /// Sticky: set the moment either side begins the close handshake and never
  /// cleared. Unlike `close_pending` (which clears when our Close flushes, before
  /// the peer echo), this is what gates re-initiating the handshake and rejecting
  /// new sends, so a `timeout`-cancelled `close` is retryable mid-handshake.
  closing: bool,
  /// Sticky: set once our Close (or Close echo) has been drained from `conn` into
  /// `write_buf`. While `close_staged` and `write_buf` is non-empty, no further
  /// protocol transmits (Pongs) are pulled from `conn` until the buffer empties.
  close_staged: bool,
  /// First write-path failure: poisons the connection (a partial frame may be on
  /// the wire) so no later frame splices into a corrupt stream.
  poisoned: Option<std::io::ErrorKind>,
  /// True once the terminal transport shutdown (`poll_close`) has completed.
  shutdown_done: bool,
  /// Last monotonic instant handed to `conn`, so the driver never feeds an earlier
  /// instant if constructed outside a paused runtime and polled inside it.
  last_now: Instant,
  /// Separately synchronized `last_received` and `last_pong` timestamps shared
  /// with split halves without acquiring the `Inner` mutex.
  pub(crate) liveness: Arc<Liveness>,
  /// Fan-out reactor: the transport is polled through `transport_waker` (below), and
  /// each half parks by registering its task in `reactor.read` / `reactor.write`, so the
  /// two split tasks never contend for the transport's single waker slot.
  reactor: Arc<Reactor>,
  /// Cached `Waker` over `reactor`, handed to every transport poll so readiness fans
  /// out to both halves. Cloned (cheap `Arc`) per poll to satisfy the borrow checker.
  transport_waker: Waker,
  _marker: Marker<R, Ro>,
}

fn build_config(max_message_size: Option<usize>) -> (ConnectionConfig, usize) {
  let cap = max_message_size.unwrap_or(64 << 20);
  // Raise the per-frame cap to the message cap too: proto defaults `max_frame_payload`
  // to 16 MiB, which would otherwise reject an UNFRAGMENTED message between 16 MiB and
  // the configured message size (common — many peers send one frame per message).
  let config = ConnectionConfig::new()
    .with_max_message_size(cap as u64)
    .with_max_frame_payload(cap as u64);
  (config, cap)
}

impl<R, Ro, S> Inner<R, Ro, S> {
  fn new(
    conn: Connection<Instant, Ro>,
    cap: usize,
    leftover: Vec<u8>,
    stream: S,
    now: Instant,
  ) -> Self {
    let reactor = Arc::new(Reactor::default());
    let transport_waker = Waker::from(reactor.clone());
    Self {
      conn,
      stream,
      pending_input: leftover,
      assembler: MessageAssembler::new(cap),
      ready: VecDeque::new(),
      write_buf: Vec::new(),
      write_cursor: 0,
      protocol_unflushed: 0,
      closed: None,
      staged_close: None,
      close_pending: false,
      closing: false,
      close_staged: false,
      poisoned: None,
      shutdown_done: false,
      last_now: now,
      liveness: Arc::new(Liveness::new(now)),
      reactor,
      transport_waker,
      _marker: PhantomData,
    }
  }

  /// Replaces only the underlying stream, keeping every other field intact.
  fn map_stream<T>(self, f: impl FnOnce(S) -> T) -> Inner<R, Ro, T> {
    let Self {
      conn,
      stream,
      pending_input,
      assembler,
      ready,
      write_buf,
      write_cursor,
      protocol_unflushed,
      closed,
      staged_close,
      close_pending,
      closing,
      close_staged,
      poisoned,
      shutdown_done,
      last_now,
      liveness,
      reactor,
      transport_waker,
      _marker,
    } = self;
    Inner {
      conn,
      stream: f(stream),
      pending_input,
      assembler,
      ready,
      write_buf,
      write_cursor,
      protocol_unflushed,
      closed,
      staged_close,
      close_pending,
      closing,
      close_staged,
      poisoned,
      shutdown_done,
      last_now,
      liveness,
      reactor,
      transport_waker,
      _marker,
    }
  }

  /// Wakes a read half parked at the soft-cap or closing gate.
  fn wake_reader(&self) {
    self.reactor.wake_read();
  }

  /// Wakes a write half parked on flush/backpressure.
  fn wake_writer(&self) {
    self.reactor.wake_write();
  }

  /// Wakes both halves: used on transport readiness and terminal failures, which
  /// can release both a parked writer and a reader stalled at a gate.
  fn wake_both(&self) {
    self.reactor.wake_both();
  }

  /// Encodes one app frame and appends it to the ordered write buffer. Pure CPU
  /// (no I/O); the caller drives [`poll_flush`](Self::poll_flush) to put it out.
  fn encode_into_buf(
    &mut self,
    payload_hint: usize,
    encode: impl Fn(
      &mut Connection<Instant, Ro>,
      &mut [u8],
    ) -> Result<usize, websocket_proto::connection::EncodeError>,
  ) -> Result<(), Error> {
    use websocket_proto::connection::EncodeError;
    if let Some(kind) = self.poisoned {
      return Err(Error::Io(kind.into()));
    }
    // No new app frame once the handshake has begun (sticky `closing`), not just
    // once a Close is queued — `close_pending` clears when our Close flushes.
    if self.closing || self.closed.is_some() {
      return Err(Error::Closed);
    }
    // The hint is a guess; the compressed worst case for a tiny payload can exceed
    // it. proto preflights the buffer before mutating its compressor, so probing `&mut []`
    // when `payload_hint + extra` overflows or exceeds `isize::MAX` returns the encoder's
    // own error or `BufferTooSmall(needed)` without mutating compressor state, and any
    // `needed > isize::MAX` returns `OutOfMemory` before any allocation.
    let extra = websocket_proto::constants::MAX_FRAME_HEADER + 64;
    let mut size = payload_hint
      .checked_add(extra)
      .filter(|&n| n <= isize::MAX as usize)
      .unwrap_or(0);
    loop {
      let mut buf = vec![0u8; size];
      match encode(&mut self.conn, &mut buf) {
        Ok(n) => {
          self.write_buf.extend_from_slice(&buf[..n]);
          return Ok(());
        }
        Err(EncodeError::BufferTooSmall(detail)) if detail.needed() > size => {
          let needed = detail.needed();
          if needed > isize::MAX as usize {
            return Err(Error::Io(std::io::ErrorKind::OutOfMemory.into()));
          }
          size = needed;
        }
        Err(e) => return Err(e.into()),
      }
    }
  }

  /// Queues the close handshake: proto encodes the Close (drained into the write
  /// buffer FIFO, after any queued data); the caller drives
  /// [`poll_next`](Self::poll_next) / [`poll_flush`](Self::poll_flush) to put it on the
  /// wire and read the echo.
  fn start_close(&mut self, code: CloseCode, reason: &str) -> Result<(), Error>
  where
    R: RuntimeLite,
    Ro: role::Role,
    S: Duplex,
  {
    if let Some(kind) = self.poisoned {
      return Err(Error::Io(kind.into()));
    }
    // Idempotent: once either side has begun (or finished) the handshake a repeat
    // call is a no-op, so a `timeout`-cancelled `close` can be retried without proto
    // rejecting a second Close as already-closing.
    if self.closing || self.closed.is_some() {
      return Ok(());
    }
    self.conn.close(code, reason)?;
    self.closing = true;
    self.close_pending = true;
    if let Err(e) = self.drain_transmits() {
      return Err(self.fail(e));
    }
    self.wake_reader();
    Ok(())
  }

  /// Records the first write fault, fails everything queued, and wakes both halves
  /// so a parked writer and a reader stalled at the gate both observe the error.
  fn poison(&mut self, kind: std::io::ErrorKind) -> Error {
    warn!(error = ?kind, "transport write failed");
    self.poisoned.get_or_insert(kind);
    self.wake_both();
    Error::Io(kind.into())
  }

  /// Records a read-side terminal failure (transport EOF, a read error, or a protocol
  /// decode failure) so a parked *writer* wakes and later sends fail too — the write
  /// half cannot observe any of these on its own — then hands the error back to the
  /// reader. Protocol failures (no `io` kind) record a representative terminal kind.
  fn fail(&mut self, err: Error) -> Error {
    let kind = match &err {
      Error::Io(e) => e.kind(),
      _ => std::io::ErrorKind::ConnectionReset,
    };
    self.poisoned.get_or_insert(kind);
    self.wake_both();
    err
  }
}

impl<R: RuntimeLite, Ro, S: Duplex> Inner<R, Ro, S> {
  fn poll_flush(&mut self) -> Poll<Result<(), Error>> {
    self.poll_flush_with(true)
  }

  fn poll_flush_reader(&mut self) -> Poll<Result<(), Error>> {
    self.poll_flush_with(false)
  }

  /// Flushes the ordered write buffer to the transport. `Ready(Ok)` once empty;
  /// `Pending` when the transport would block. Polls the transport through the
  /// fan-out `transport_waker` (not the caller's), so transport readiness wakes BOTH
  /// halves; the caller registers its own task via
  /// [`poll_flush_writer`](Self::poll_flush_writer) /
  /// [`poll_ready_writer`](Self::poll_ready_writer) / the read pump. Takes no `cx` for
  /// that reason.
  fn poll_flush_with(&mut self, notify_reader: bool) -> Poll<Result<(), Error>> {
    if let Some(kind) = self.poisoned {
      return Poll::Ready(Err(Error::Io(kind.into())));
    }
    // Nothing staged: skip the transport flush entirely. There is nothing to push (the
    // buffer is cleared only after a successful transport flush), and polling an idle
    // flush through the reactor waker could fan out and self-wake the read pump (a
    // busy loop) on adapters that wake their flush waker on an empty flush.
    if self.write_buf.is_empty() && self.write_cursor == 0 {
      return Poll::Ready(Ok(()));
    }
    let waker = self.transport_waker.clone();
    let mut tcx = Context::from_waker(&waker);
    while self.write_cursor < self.write_buf.len() {
      let rest = &self.write_buf[self.write_cursor..];
      match Pin::new(&mut self.stream).poll_write(&mut tcx, rest) {
        Poll::Ready(Ok(0)) => return Poll::Ready(Err(self.poison(std::io::ErrorKind::WriteZero))),
        Poll::Ready(Ok(n)) => self.write_cursor += n,
        Poll::Ready(Err(e)) => {
          let kind = e.kind();
          return Poll::Ready(Err(self.poison(kind)));
        }
        // Transport full: it holds `transport_waker`, so its next writability wakes
        // both halves. No partial-progress wake needed (the buffer length, hence the
        // soft-cap gate, only changes on a full clear below).
        Poll::Pending => return Poll::Pending,
      }
    }
    // Fully written; flush the transport (TLS records / buffered adapter).
    match Pin::new(&mut self.stream).poll_flush(&mut tcx) {
      Poll::Ready(Ok(())) => {
        self.write_buf.clear();
        self.write_cursor = 0;
        self.protocol_unflushed = 0;
        if self.close_staged {
          self.close_pending = false;
        }
        // Don't retain a ballooned buffer after a single oversized send drains.
        if self.write_buf.capacity() > WRITE_BUF_RETAIN_CAP {
          self.write_buf.shrink_to(WRITE_BUF_RETAIN_CAP);
        }
        // Reader-driven flushes notify only parked writers so `poll_next` does not
        // wake itself while still running; independent writer drains notify only the
        // read slot (releasing a reader parked at the soft-cap or closing gate) so the
        // writer does not wake its own freshly registered slot.
        if notify_reader {
          self.wake_reader();
        } else {
          self.wake_writer();
        }
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(e)) => {
        let kind = e.kind();
        Poll::Ready(Err(self.poison(kind)))
      }
      Poll::Pending => Poll::Pending,
    }
  }

  /// The write half's flush entry point. Registers the caller in the reactor's write
  /// slot BEFORE polling: if the transport signals readiness between the poll and the
  /// register, `AtomicWaker` would forget it (a lost wakeup). Registering first means a
  /// readiness edge during [`poll_flush`](Self::poll_flush) wakes this
  /// already-registered task. Clears the slot on `Ready` so nothing stays registered
  /// while the poller is not parked, leaving it armed only on `Pending`.
  fn poll_flush_writer(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    self.reactor.write.register(cx.waker());
    let poll = self.poll_flush();
    if poll.is_ready() {
      let _ = self.reactor.write.take();
    }
    poll
  }

  /// Backpressure gate shared by every send path: ready once the staged buffer is
  /// below the soft cap, otherwise drain toward it. Bounds `write_buf` even under a
  /// cancelled-`timeout(send)` loop, since a send waits here before encoding more.
  fn poll_ready(&mut self) -> Poll<Result<(), Error>> {
    if let Some(kind) = self.poisoned {
      return Poll::Ready(Err(Error::Io(kind.into())));
    }
    // Reject a new app frame before waiting on backpressure: once the handshake has
    // begun (e.g. a peer Close the read pump just decoded), no send can be accepted,
    // and the buffer it would wait on may never drain — fail fast instead of hanging.
    if self.closing || self.closed.is_some() {
      return Poll::Ready(Err(Error::Closed));
    }
    if self.write_buf.len() < WRITE_BUF_SOFT_CAP {
      return Poll::Ready(Ok(()));
    }
    self.poll_flush()
  }

  /// The write half's backpressure gate. Registers in the reactor's write slot BEFORE
  /// polling, for the same register-before-poll reason as
  /// [`poll_flush_writer`](Self::poll_flush_writer), and clears the slot on `Ready`
  /// so nothing stays registered while the poller is not parked.
  fn poll_ready_writer(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    self.reactor.write.register(cx.waker());
    let poll = self.poll_ready();
    if poll.is_ready() {
      let _ = self.reactor.write.take();
    }
    poll
  }
}

impl<R: RuntimeLite, Ro: role::Role, S: Duplex> Inner<R, Ro, S> {
  #[inline]
  fn now_monotonic(&mut self) -> Instant {
    let now = LazyTimer::<R>::now();
    if now > self.last_now {
      self.last_now = now;
    }
    self.last_now
  }

  /// Drains proto's queued transmits (pong/close echo / our Close) into the
  /// ordered write buffer. Pure CPU.
  ///
  /// Returns `Ok(true)` when draining was deferred because our Close is already
  /// staged and the write buffer is still non-empty; otherwise `Ok(false)`.
  fn drain_transmits(&mut self) -> Result<bool, Error> {
    if self.close_staged && !self.write_buf.is_empty() {
      return Ok(true);
    }
    let mut scratch = [0u8; TRANSMIT_SCRATCH];
    let now = self.now_monotonic();
    loop {
      match self.conn.poll_transmit(now, &mut scratch) {
        Ok(Some(n)) => {
          self
            .write_buf
            .extend_from_slice(scratch.get(..n).unwrap_or(&[]));
          self.protocol_unflushed += n;
        }
        Ok(None) => {
          self.close_staged |= self.closing;
          return Ok(false);
        }
        Err(e) => return Err(e.into()),
      }
    }
  }

  /// Feeds buffered input through the state machine into `ready` messages.
  fn decode_pending(&mut self) -> Result<(), Error> {
    if self.closed.is_some() || self.pending_input.is_empty() {
      return Ok(());
    }
    let mut input = std::mem::take(&mut self.pending_input);
    let now = self.now_monotonic();
    self.liveness.record_received(now);
    let mut stamped_pong = false;
    let mut became_closing = false;
    let mut events = self.conn.handle(now, &mut input)?;
    while let Some(event) = events.next() {
      if !stamped_pong && matches!(event, Event::Pong(_)) {
        stamped_pong = true;
        self.liveness.record_pong(now);
      }
      if let Event::Closed(closed) = &event {
        debug!(code = ?closed.code(), clean = closed.clean(), "connection closed");
        if closed.clean() {
          // Both Closes are exchanged once ours has already left and theirs arrives
          // (RFC 6455 §5.5.1): drop any unflushed post-Close Pong so nothing more is
          // handed to the transport and a later write failure cannot turn a clean end
          // into an error. What a buffering transport has taken goes out with its
          // shutdown.
          if self.closing && !self.close_pending {
            self.write_buf.clear();
            self.write_cursor = 0;
            self.protocol_unflushed = 0;
          }
          // Graceful close: stage, don't publish — our echo needs the wire first.
          self.staged_close = Some(*closed);
          self.close_pending = true;
          became_closing |= !self.closing;
          self.closing = true;
        } else {
          // Unclean close = a protocol failure proto raised (the only source of an
          // unclean `Closed` here, since we run no close-timeout). Fail fast: returning
          // an error lets `poll_next` poison and wake both halves, so the failure
          // surfaces to the reader and a pending writer's send fails — instead of
          // queueing the failure Close behind (possibly backpressured) app data and
          // parking. We tear down rather than flush the failure Close (the connection is
          // failing), but preserve the close code so the caller can tell e.g. a 1009
          // MessageTooBig from a transport reset. Drops already-decoded messages, which
          // is correct on failure.
          return Err(Error::Protocol(closed.code()));
        }
      }
      match self.assembler.push(&event) {
        Ok(Some(message)) => self.ready.push_back(message),
        Ok(None) => {}
        Err(e) => return Err(e.into()),
      }
    }
    drop(events); // release the borrow on `conn` before taking `&mut self` below
    // Wake a writer parked at the backpressure gate so it observes the close and fails
    // fast (its `poll_ready` now returns `Closed`) rather than waiting on a buffer that
    // may never drain.
    if became_closing {
      self.wake_writer();
    }
    Ok(())
  }

  /// The read pump: drive the connection until a data message completes, the
  /// connection closes (`None`), or an error surfaces. Also flushes pongs / the
  /// close echo so they go out even when the caller only reads. Clears the read
  /// slot on `Ready` so a completed poll leaves nothing registered against an
  /// independent writer drain, keeping it armed only on `Pending`.
  fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Message, Error>>> {
    let poll = self.poll_next_loop(cx);
    if poll.is_ready() {
      let _ = self.reactor.read.take();
    }
    poll
  }

  fn poll_next_loop(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Message, Error>>> {
    let mut reads_this_poll = 0usize;
    loop {
      if let Some(kind) = self.poisoned {
        return Poll::Ready(Some(Err(Error::Io(kind.into()))));
      }
      // Register in the reactor's read slot BEFORE any transport poll below. If the
      // transport (read OR the write side we flush) signals readiness between a poll
      // and a register, `AtomicWaker` would forget it; registering first means any
      // readiness edge — or a `wake_reader` from a writer drain — wakes this task.
      // `poll_next` clears the slot on `Ready` so nothing stays registered while
      // the poller is not parked.
      self.reactor.read.register(cx.waker());
      // Decode buffered input, then drain proto transmits (pong/echo/Close) into
      // the ordered write buffer. A protocol failure is terminal: record it so a
      // parked writer wakes and fails too, not just the reader.
      if let Err(e) = self.decode_pending() {
        return Poll::Ready(Some(Err(self.fail(e))));
      }
      let held_back = match self.drain_transmits() {
        Ok(held) => held,
        Err(e) => return Poll::Ready(Some(Err(self.fail(e)))),
      };

      // Flush the write buffer (pongs/echo/Close). A stalled flush is fine — we still
      // try to read below; the transport holds the fan-out waker, so its readiness
      // wakes us, and an independent writer drain wakes us via `wake_reader`. This
      // reader-driven flush wakes only parked writers so `poll_next` does not wake
      // itself mid-poll.
      let flush = self.poll_flush_reader();
      if let Poll::Ready(Err(e)) = flush {
        return Poll::Ready(Some(Err(e)));
      }
      // The owed Close is on the wire once the buffer drains: publish the outcome.
      if (self.close_pending || self.staged_close.is_some()) && self.write_buf.is_empty() {
        self.close_pending = false;
        if self.closed.is_none() {
          self.closed = self.staged_close.take();
          self.wake_writer(); // a parked writer should observe the close
        }
      }
      // If protocol transmits were deferred behind a non-empty buffer that just drained,
      // loop immediately so any held Pong goes out without waiting for another peer read.
      if held_back && self.write_buf.is_empty() && self.closed.is_none() {
        continue;
      }

      // Deliver a completed message only after pongs/echo are out (RFC 6455 §5.5
      // wants control replies "as soon as practical", and the caller may stop
      // polling after a message).
      if let Some(message) = self.ready.pop_front() {
        return Poll::Ready(Some(Ok(message)));
      }

      // Terminal: shut the transport down (TLS close_notify / TCP FIN), bounded
      // by the caller's `timeout`, then end the stream.
      if self.closed.is_some() {
        if !self.shutdown_done {
          let waker = self.transport_waker.clone();
          let mut tcx = Context::from_waker(&waker);
          match Pin::new(&mut self.stream).poll_close(&mut tcx) {
            Poll::Ready(Ok(())) => self.shutdown_done = true,
            // Once the WebSocket close handshake is done, RFC 6455 §7.1.1
            // expects the server to close TCP first. Shutting our side down can
            // then meet an already-disconnected peer (`NotConnected` on plain
            // TCP `shutdown(SHUT_WR)`, or `ConnectionReset` / `BrokenPipe` /
            // `ConnectionAborted` when writing a TLS `close_notify` alert).
            // Treat those peer-gone errors as shut down; every other transport
            // shutdown error still surfaces below.
            Poll::Ready(Err(e))
              if matches!(
                e.kind(),
                std::io::ErrorKind::NotConnected
                  | std::io::ErrorKind::ConnectionReset
                  | std::io::ErrorKind::BrokenPipe
                  | std::io::ErrorKind::ConnectionAborted
              ) =>
            {
              self.shutdown_done = true;
            }
            // A failed transport shutdown is surfaced once (not swallowed as a clean
            // close); mark it done so the stream then ends, and wake a parked writer.
            Poll::Ready(Err(e)) => {
              self.shutdown_done = true;
              self.wake_writer();
              return Poll::Ready(Some(Err(Error::Io(e))));
            }
            // Already registered (read slot, top of loop): the transport holds the
            // fan-out waker, so its readiness wakes us back to finish teardown even if a
            // split writer is concurrently polling the same write side.
            Poll::Pending => return Poll::Pending,
          }
        }
        return Poll::Ready(None);
      }

      // Park the read pump (durably) rather than read more when it must wait for the
      // write buffer to drain, in either of two cases:
      //  - protocol-flood backpressure: a stalled flush has backed up the read pump's
      //    OWN protocol output (pongs/echoes) past the cap, so a ping-flooding peer
      //    can't grow it unbounded. This keys on `protocol_unflushed`, NOT the total
      //    buffer: gating on app data would deadlock a symmetric large send (each side
      //    refusing to drain the other because its own send is backpressured); app sends
      //    are already bounded by the writer's own `poll_ready` gate.
      //  - peer's Close decoded (`staged_close`) with an unflushed Close echo: proto is
      //    terminal once the peer's Close arrives, so don't feed more bytes and don't
      //    miss the drain that lets us publish the close — the echo can be well below
      //    the cap. After our own Close we must keep reading until the peer's Close
      //    arrives (RFC 6455 §5.5.1), which lies behind any frames the peer sent first.
      // The buffer empties only on a full clear, which wakes the read slot via
      // `wake_reader`; the fan-out `transport_waker` also wakes us on transport progress.
      let flush_stalled = flush.is_pending();
      let protocol_flood =
        !self.close_staged && flush_stalled && self.protocol_unflushed >= WRITE_BUF_SOFT_CAP;
      let closing_unflushed = self.staged_close.is_some() && !self.write_buf.is_empty();
      if protocol_flood || closing_unflushed {
        // Already registered in the read slot at the top of the loop; a writer drain
        // (`wake_reader` on clear) or transport readiness wakes us.
        return Poll::Pending;
      }
      if reads_this_poll >= READ_BUDGET {
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }
      let mut scratch = [0u8; READ_CHUNK];
      let waker = self.transport_waker.clone();
      let mut tcx = Context::from_waker(&waker);
      match Pin::new(&mut self.stream).poll_read(&mut tcx, &mut scratch) {
        Poll::Ready(Ok(0)) => {
          debug!("transport EOF before the close handshake completed");
          let err = Error::Io(std::io::ErrorKind::UnexpectedEof.into());
          return Poll::Ready(Some(Err(self.fail(err))));
        }
        Poll::Ready(Ok(n)) => {
          reads_this_poll += 1;
          trace!(bytes = n, "transport read");
          self
            .pending_input
            .extend_from_slice(scratch.get(..n).unwrap_or(&[]));
          // Loop: decode the new bytes.
        }
        Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(self.fail(Error::Io(e))))),
        // Nothing to read yet: already registered in the read slot at the top of the
        // loop, and the transport holds the fan-out waker, so inbound readiness wakes us.
        Poll::Pending => return Poll::Pending,
      }
    }
  }
}

/// An established WebSocket connection over `S`.
///
/// Drive [`next`](Self::next) (or poll the [`Stream`]) to receive messages and to
/// keep the protocol moving (pong echoes, the close handshake). Send via the
/// methods or the [`Sink`]. [`split`](Self::split) for concurrent read + write.
pub struct WebSocket<R, Ro, S> {
  inner: Inner<R, Ro, S>,
}

impl<R, Ro, S> std::fmt::Debug for WebSocket<R, Ro, S> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("WebSocket").finish_non_exhaustive()
  }
}

impl<R: RuntimeLite, S: Duplex> WebSocket<R, ClientRole, S> {
  /// A WebSocket whose opening handshake somebody else has done. `stream`
  /// begins with the first byte behind that handshake.
  pub fn after_handshake(stream: S, negotiated: &Negotiated, options: &ClientOptions) -> Self {
    Self::client(stream, negotiated, options, Vec::new())
  }

  pub(crate) fn client(
    stream: S,
    negotiated: &Negotiated,
    opts: &ClientOptions,
    leftover: Vec<u8>,
  ) -> Self {
    use rand::SeedableRng;
    let (config, cap) = build_config(opts.max_message_size);
    let now = LazyTimer::<R>::now();
    let mut seed = [0u8; 32];
    R::fill_random(&mut seed).expect("runtime failed to supply random bytes");
    let conn = Connection::new(
      negotiated,
      config,
      role::Client::new(rand::rngs::StdRng::from_seed(seed)),
      now,
    );
    Self {
      inner: Inner::new(conn, cap, leftover, stream, now),
    }
  }
}

impl<R: RuntimeLite, S: Duplex> WebSocket<R, ServerRole, S> {
  /// A WebSocket whose opening handshake somebody else has done. `stream`
  /// begins with the first byte behind that handshake.
  pub fn after_handshake(stream: S, negotiated: &Negotiated, options: &AcceptOptions) -> Self {
    Self::server(stream, negotiated, options, Vec::new())
  }

  pub(crate) fn server(
    stream: S,
    negotiated: &Negotiated,
    opts: &AcceptOptions,
    leftover: Vec<u8>,
  ) -> Self {
    let (config, cap) = build_config(opts.max_message_size);
    let now = LazyTimer::<R>::now();
    let conn = Connection::new(negotiated, config, role::Server::new(), now);
    Self {
      inner: Inner::new(conn, cap, leftover, stream, now),
    }
  }
}

impl<R: RuntimeLite, Ro, S: Duplex> WebSocket<R, Ro, S> {
  /// The stream, to ask it something: [`NetStream::info`](crate::NetStream::info),
  /// for example.
  pub fn get_ref(&self) -> &S {
    &self.inner.stream
  }

  /// The same connection, with its stream in another wrapping. `f` neither
  /// reads nor writes.
  pub fn map_stream<T: Duplex>(self, f: impl FnOnce(S) -> T) -> WebSocket<R, Ro, T> {
    WebSocket {
      inner: self.inner.map_stream(f),
    }
  }
}

impl<R, Ro, S> WebSocket<R, Ro, S> {
  /// How the connection ended, once [`next`](Self::next) returned `None`.
  pub fn closed(&self) -> Option<Closed> {
    self.inner.closed
  }

  /// When inbound bytes from the peer were last fed to the protocol, whether
  /// or not a frame completed (initialized to the connection's construction
  /// [`Instant`]).
  ///
  /// - Stamped when bytes are **fed** to the protocol, not when they arrive on
  ///   the socket: the two differ for leftover bytes read during the opening
  ///   handshake and for bytes buffered across a cancelled
  ///   [`next`](Self::next).
  /// - Advances **only while the read side is polled** ([`next`](Self::next),
  ///   or [`ReadHalf::next`] after [`split`](Self::split)); a reader that stops
  ///   polling looks like a silent peer.
  /// - **Freezes** once the connection closes, and after
  ///   [`split`](Self::split) also freezes once [`ReadHalf`] is dropped,
  ///   because [`WriteHalf`] continues writing without polling reads.
  pub fn last_received(&self) -> Instant {
    self.inner.liveness.last_received()
  }

  /// When a Pong frame was last decoded, or `None` before the first Pong.
  ///
  /// Any Pong counts, solicited or not — RFC 6455 §5.5.3:
  /// "A Pong frame MAY be sent unsolicited. This serves as a unidirectional
  /// heartbeat."
  ///
  /// - Stamped with the feed pass's [`Instant`] when the bytes carrying the
  ///   Pong are **fed** to the protocol, not when they arrive on the socket
  ///   (they differ for handshake leftover bytes and for bytes kept across a
  ///   cancelled [`next`](Self::next)).
  /// - Advances **only while the read side is polled**; a reader that stops
  ///   polling looks like a silent peer.
  /// - **Freezes** once the connection closes, and after
  ///   [`split`](Self::split) also freezes once [`ReadHalf`] is dropped,
  ///   because [`WriteHalf`] continues writing without polling reads.
  pub fn last_pong(&self) -> Option<Instant> {
    self.inner.liveness.last_pong()
  }
}

impl<R: RuntimeLite, Ro: role::Role, S: Duplex> WebSocket<R, Ro, S> {
  /// Splits into independently-owned read and write halves that share the
  /// connection through a mutex, so two tasks can read and write at once. A
  /// stalled write releases the lock and returns `Pending`, so reads never
  /// head-of-line-block behind it.
  // Keeps the `Ro: role::Role` bound matching the `Stream`/`Sink` impls so this
  // inherent method does not shadow `futures_util::StreamExt::split` for generic
  // callers bounded only on `WebSocket<R, Ro, S>: Stream + Sink<Message>`.
  pub fn split(self) -> (ReadHalf<R, Ro, S>, WriteHalf<R, Ro, S>) {
    split::pair(self.inner)
  }

  /// Backpressure gate: ready once the staged write buffer is below the soft cap.
  /// Awaited before each send so a stalled transport bounds the buffer (a
  /// cancelled-`timeout(send)` loop cannot grow it without bound).
  async fn ready(&mut self) -> Result<(), Error> {
    futures_util::future::poll_fn(|cx| self.inner.poll_ready_writer(cx)).await
  }

  /// Flushes any buffered outbound bytes.
  // Keeps `Ro: role::Role` so it does not shadow `futures_util::SinkExt::flush`
  // for generic `Sink<Message>` callers.
  pub async fn flush(&mut self) -> Result<(), Error> {
    futures_util::future::poll_fn(|cx| self.inner.poll_flush_writer(cx)).await
  }

  /// The next data message, or `None` once the connection has closed (inspect
  /// [`closed`](Self::closed) for the outcome).
  pub async fn next(&mut self) -> Option<Result<Message, Error>> {
    futures_util::future::poll_fn(|cx| self.inner.poll_next(cx)).await
  }

  /// Sends a whole data message (awaits its flush).
  pub async fn send(&mut self, message: Message) -> Result<(), Error> {
    match message {
      Message::Text(t) => self.send_text(t.as_ref()).await,
      Message::Binary(d) => self.send_binary(d.as_ref()).await,
    }
  }

  /// Sends a whole text message.
  pub async fn send_text(&mut self, text: &str) -> Result<(), Error> {
    self.ready().await?;
    self
      .inner
      .encode_into_buf(text.len(), |c, o| c.encode_text(text, o))?;
    self.flush().await
  }

  /// Sends a whole binary message.
  pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), Error> {
    self.ready().await?;
    self
      .inner
      .encode_into_buf(data.len(), |c, o| c.encode_binary(data, o))?;
    self.flush().await
  }

  /// Sends a Ping; the peer's Pong is consumed by [`next`](Self::next) and
  /// updates [`last_pong`](Self::last_pong) and
  /// [`last_received`](Self::last_received).
  pub async fn ping(&mut self, payload: &[u8]) -> Result<(), Error> {
    self.ready().await?;
    self
      .inner
      .encode_into_buf(payload.len(), |c, o| c.encode_ping(payload, o))?;
    self.flush().await
  }

  /// Sends a whole text message compressed with permessage-deflate.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub async fn send_text_compressed(&mut self, text: &str) -> Result<(), Error> {
    self.ready().await?;
    self
      .inner
      .encode_into_buf(text.len().saturating_mul(2), |c, o| {
        c.encode_text_compressed(text, o)
      })?;
    self.flush().await
  }

  /// Sends a whole binary message compressed with permessage-deflate.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub async fn send_binary_compressed(&mut self, data: &[u8]) -> Result<(), Error> {
    self.ready().await?;
    self
      .inner
      .encode_into_buf(data.len().saturating_mul(2), |c, o| {
        c.encode_binary_compressed(data, o)
      })?;
    self.flush().await
  }

  /// Starts the close handshake, drives it to completion (peer echo or transport
  /// EOF), and reports the outcome. Data messages arriving meanwhile are discarded.
  /// Bound the whole call with your own `timeout` (parity: the library imposes no
  /// close deadline). To guarantee a prior send is delivered, await it (or
  /// [`flush`](Self::flush)) before calling this.
  pub async fn close(&mut self, code: CloseCode, reason: &str) -> Result<Closed, Error> {
    // `start_close` is idempotent, so a retry after a `timeout`-cancelled close
    // (even one cancelled after our Close flushed) resumes driving the handshake
    // rather than re-initiating it.
    self.inner.start_close(code, reason)?;
    let mut discarded = 0usize;
    loop {
      match self.next().await {
        Some(Ok(_discarded)) => {
          discarded += 1;
          if discarded.is_multiple_of(CLOSE_DISCARD_YIELD_INTERVAL) {
            R::yield_now().await;
          }
        }
        Some(Err(e)) => return Err(e),
        None => break,
      }
    }
    self.inner.closed.ok_or(Error::Closed)
  }
}

impl<R: RuntimeLite, Ro: role::Role + Unpin, S: Duplex> Stream for WebSocket<R, Ro, S> {
  type Item = Result<Message, Error>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    self.get_mut().inner.poll_next(cx)
  }
}

impl<R: RuntimeLite, Ro: role::Role + Unpin, S: Duplex> Sink<Message> for WebSocket<R, Ro, S> {
  type Error = Error;
  fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    self.get_mut().inner.poll_ready_writer(cx)
  }
  fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
    let inner = &mut self.get_mut().inner;
    match item {
      Message::Text(t) => inner.encode_into_buf(t.len(), |c, o| c.encode_text(t.as_ref(), o)),
      Message::Binary(d) => inner.encode_into_buf(d.len(), |c, o| c.encode_binary(d.as_ref(), o)),
    }
  }
  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    self.get_mut().inner.poll_flush_writer(cx)
  }
  /// Only writes our Close frame; use [`WebSocket::close`] to carry the closing
  /// handshake to its end.
  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    let inner = &mut self.get_mut().inner;
    // Idempotent: safe to call every poll; a poisoned connection surfaces via flush.
    let _ = inner.start_close(CloseCode::Normal, "");
    if let Some(kind) = inner.poisoned {
      return Poll::Ready(Err(Error::Io(kind.into())));
    }
    if !inner.close_pending {
      return Poll::Ready(Ok(()));
    }
    let _ = inner.drain_transmits()?;
    inner.poll_flush_writer(cx)
  }
}

#[cfg(test)]
mod tests;
