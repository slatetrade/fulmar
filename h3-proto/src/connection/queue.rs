//! Fixed-capacity, no-alloc storage backing the connection's event queue and
//! transmit ring. Both are simple bounded rings; pushes fail (rather than
//! allocate or overwrite) when full, which the connection treats as a
//! capacity-exceeded error.

use core::{marker::PhantomData, ops::Range};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use crate::backend::DataBuf;
use crate::event::{Event, StreamId, StreamKind, StreamRole, Transmit};

/// Adds `a + b` and reduces it modulo `cap` without using `%` (which would trip
/// the `arithmetic_side_effects` deny on a possible `% 0`). Callers guarantee
/// `a < cap` and `b <= cap`, so the sum is `< 2*cap` and one subtraction wraps it.
#[inline]
const fn wrap_add(a: usize, b: usize, cap: usize) -> usize {
  let sum = a.wrapping_add(b);
  if sum >= cap {
    sum.wrapping_sub(cap)
  } else {
    sum
  }
}

/// The number of queued lifecycle events the default event queue holds.
pub(crate) const EVENT_CAP: usize = 8;

/// Default lifecycle-event queue storage.
///
/// With `std` or `alloc`, the default connection stores this in a heap-backed
/// `Vec` so the default owned `Connection` stays small.
#[cfg(any(feature = "std", feature = "alloc"))]
pub type DefaultEventBuf<'a> = std::vec::Vec<Option<Event>>;

/// Default lifecycle-event queue storage.
///
/// With no allocator available, the default is borrowed caller-owned storage so
/// borrowed connections stay small. Construct it with
/// `Connection::with_buffers`.
#[cfg(not(any(feature = "std", feature = "alloc")))]
pub type DefaultEventBuf<'a> = &'a mut [Option<Event>];

#[cfg(any(feature = "std", feature = "alloc"))]
pub(crate) fn default_event_buf() -> DefaultEventBuf<'static> {
  std::vec![None; EVENT_CAP]
}

/// A fixed-capacity ring buffer over a generic backing store `B` of
/// `Option<T>` slots (used for queued [`Event`]s). The usable capacity is the
/// backing slice's length — the default owned `Vec` is sized [`EVENT_CAP`], and a
/// borrowed slice is the caller's length (consistent with [`TxRing`], which also
/// treats its byte buffer's length as the bound). The `Copy` bound on `T` lives
/// only on the push/pop/clear impl block, not on the type itself.
///
/// [`Event`]: crate::event::Event
pub(crate) struct BoundedQueue<'a, T, B> {
  slots: B,
  head: usize,
  len: usize,
  _item: PhantomData<T>,
  _storage: PhantomData<&'a mut ()>,
}

impl<T, B> BoundedQueue<'_, T, B> {
  /// An empty queue backed by caller-provided slot storage.
  pub(crate) fn with_buffer(slots: B) -> Self {
    Self {
      slots,
      head: 0,
      len: 0,
      _item: PhantomData,
      _storage: PhantomData,
    }
  }
}

impl<T: Copy, B> BoundedQueue<'_, T, B>
where
  B: AsMut<[Option<T>]>,
{
  /// Pushes `item` to the back, returning `Err(item)` if the queue is full.
  pub(crate) fn push(&mut self, item: T) -> Result<(), T> {
    let capacity = self.slots.as_mut().len();
    if capacity == 0 || self.len >= capacity {
      return Err(item);
    }
    let tail = wrap_add(self.head, self.len, capacity);
    if let Some(slot) = self.slots.as_mut().get_mut(tail) {
      *slot = Some(item);
      self.len = self.len.saturating_add(1);
      Ok(())
    } else {
      // `tail < capacity == slots.as_mut().len()`, so `get_mut` always succeeds;
      // this `else` is a panic-free fallback.
      Err(item)
    }
  }

  /// Pops the front item, or `None` if empty.
  pub(crate) fn pop(&mut self) -> Option<T> {
    if self.len == 0 {
      return None;
    }
    let capacity = self.slots.as_mut().len();
    if capacity == 0 {
      return None;
    }
    let item = self
      .slots
      .as_mut()
      .get_mut(self.head)
      .and_then(Option::take);
    self.head = wrap_add(self.head, 1, capacity);
    self.len = self.len.saturating_sub(1);
    item
  }

  /// Discards every queued item, leaving the queue empty. Used by the connection's
  /// fail transition to drop stale nonfatal lifecycle events the moment it becomes
  /// terminal-priority (the terminal `ConnError` then supersedes them).
  pub(crate) fn clear(&mut self) {
    // Clear the actual backing slice: push/pop bound by `slots.len()`, so clearing
    // every slot matches that slice-is-truth capacity model.
    for slot in self.slots.as_mut().iter_mut() {
      *slot = None;
    }
    self.head = 0;
    self.len = 0;
  }
}

impl<B> BoundedQueue<'_, Event, B>
where
  B: AsMut<[Option<Event>]>,
{
  /// Removes and returns the oldest non-advisory lifecycle event anywhere in
  /// the ring (`Established`, `PeerClosed`, `Reset`) while preserving FIFO
  /// ordering among all remaining items. Returns `None` when the queue is empty
  /// or holds only advisory [`Event::PriorityUpdate`] items.
  ///
  /// Used by `Connection::poll_event` when `goaway_event_due` is armed so
  /// queued lifecycle events are never delayed behind repeated GOAWAYs AND
  /// continuous priority updates cannot starve GOAWAY delivery.
  pub(crate) fn pop_lifecycle(&mut self) -> Option<Event> {
    let capacity = self.slots.as_mut().len();
    if capacity == 0 || self.len == 0 {
      return None;
    }
    let mut found: Option<(usize, Event)> = None;
    for offset in 0..self.len {
      let idx = wrap_add(self.head, offset, capacity);
      if let Some(ev) = self.slots.as_mut().get(idx).copied().flatten()
        && !matches!(ev, Event::PriorityUpdate(_))
      {
        found = Some((offset, ev));
        break;
      }
    }
    let (victim_offset, ev) = found?;
    let last_offset = self.len.saturating_sub(1);
    for offset in victim_offset..last_offset {
      let dst_idx = wrap_add(self.head, offset, capacity);
      let src_idx = wrap_add(self.head, offset.saturating_add(1), capacity);
      let next_val = self.slots.as_mut().get(src_idx).copied().flatten();
      if let Some(slot) = self.slots.as_mut().get_mut(dst_idx) {
        *slot = next_val;
      }
    }
    let tail_idx = wrap_add(self.head, last_offset, capacity);
    if let Some(slot) = self.slots.as_mut().get_mut(tail_idx) {
      *slot = None;
    }
    self.len = last_offset;
    Some(ev)
  }

  /// Enqueues an advisory [`Event::PriorityUpdate`], coalescing in place if an
  /// update for the same target is already queued so the newest priority is
  /// always retained (RFC 9218 §7), or evicting the oldest advisory when full
  /// without ever displacing a lifecycle event.
  pub(crate) fn push_priority_update(&mut self, update: crate::event::PriorityUpdate) {
    let capacity = self.slots.as_mut().len();
    if capacity == 0 {
      return;
    }
    let target = update.target();
    let mut oldest_advisory: Option<usize> = None;
    for offset in 0..self.len {
      let idx = wrap_add(self.head, offset, capacity);
      if let Some(Event::PriorityUpdate(existing)) = self.slots.as_mut().get(idx).copied().flatten()
      {
        if existing.target() == target {
          if let Some(slot) = self.slots.as_mut().get_mut(idx) {
            *slot = Some(Event::PriorityUpdate(update));
          }
          return;
        }
        oldest_advisory.get_or_insert(offset);
      }
    }
    if self.len < capacity {
      let _ = self.push(Event::PriorityUpdate(update));
      return;
    }
    // Queue is full and no matching target exists: evict the oldest advisory
    // (never a lifecycle event) and append the newest priority update.
    let Some(victim_offset) = oldest_advisory else {
      return;
    };
    let last_offset = self.len.saturating_sub(1);
    for offset in victim_offset..last_offset {
      let dst_idx = wrap_add(self.head, offset, capacity);
      let src_idx = wrap_add(self.head, offset.saturating_add(1), capacity);
      let next_val = self.slots.as_mut().get(src_idx).copied().flatten();
      if let Some(slot) = self.slots.as_mut().get_mut(dst_idx) {
        *slot = next_val;
      }
    }
    let tail_idx = wrap_add(self.head, last_offset, capacity);
    if let Some(slot) = self.slots.as_mut().get_mut(tail_idx) {
      *slot = Some(Event::PriorityUpdate(update));
    }
  }

  /// Pushes a non-advisory lifecycle event (`Established`, `PeerClosed`,
  /// `Reset`), evicting the oldest queued advisory [`Event::PriorityUpdate`] if
  /// the queue is full so advisory updates can never suppress lifecycle signals
  /// at any queue capacity (including 1-slot caller-provided bare queues).
  pub(crate) fn push_lifecycle(&mut self, item: Event) -> Result<(), Event> {
    if self.push(item).is_ok() {
      return Ok(());
    }
    let capacity = self.slots.as_mut().len();
    if capacity == 0 || self.len == 0 {
      return Err(item);
    }
    let mut victim: Option<usize> = None;
    for offset in 0..self.len {
      let idx = wrap_add(self.head, offset, capacity);
      if matches!(
        self.slots.as_mut().get(idx).copied().flatten(),
        Some(Event::PriorityUpdate(_))
      ) {
        victim = Some(offset);
        break;
      }
    }
    let Some(victim_offset) = victim else {
      return Err(item);
    };
    let last_offset = self.len.saturating_sub(1);
    for offset in victim_offset..last_offset {
      let dst_idx = wrap_add(self.head, offset, capacity);
      let src_idx = wrap_add(self.head, offset.saturating_add(1), capacity);
      let next_val = self.slots.as_mut().get(src_idx).copied().flatten();
      if let Some(slot) = self.slots.as_mut().get_mut(dst_idx) {
        *slot = next_val;
      }
    }
    let tail_idx = wrap_add(self.head, last_offset, capacity);
    if let Some(slot) = self.slots.as_mut().get_mut(tail_idx) {
      *slot = Some(item);
      Ok(())
    } else {
      Err(item)
    }
  }
}

/// One pending stream abort: the stream `id`, its application error `code`, and the
/// halves still to signal. It is emitted as wire `RESET_STREAM` / `STOP_SENDING`
/// directly from the dedicated reset channel (never stored in the byte [`TxRing`]).
#[derive(Clone, Copy)]
pub(crate) struct PendingReset {
  id: StreamId,
  code: u64,
  /// Our sending half still awaits its `RESET_STREAM`.
  reset: bool,
  /// The peer's sending half still awaits a `STOP_SENDING`, signalled after the reset.
  stop: bool,
  /// A best-effort abort: a server's rejection of a request stream at or above its
  /// GOAWAY, which the GOAWAY has already announced. A required abort that finds the
  /// channel full takes its place.
  best_effort: bool,
  /// Whether store removal and transmit purge have already run for this entry. Deferred
  /// carrier resets start `false` and flip `true` on their single reconciliation pass,
  /// so a later `&mut self` entry never repeats that work for the same abort.
  reconciled: bool,
}

/// The number of distinct stream aborts the dedicated reset channel holds.
///
/// A stream abort is a per-stream control SIGNAL, not bytes: it is recorded here and
/// emitted as `RESET_STREAM` (and, for a GOAWAY rejection, `STOP_SENDING`) directly by
/// [`poll_transmit`], so — unlike the byte [`TxRing`] — it is NEVER gated by ring slot
/// capacity. The channel dedups by stream id (at most one entry per stream, FIRST code
/// wins), and [`poll_transmit`] drains one signal per call, so it cannot hold more than
/// the number of distinct streams aborted since the last poll. A handful of slots is
/// generous headroom. A best-effort GOAWAY rejection that finds it full is skipped, and
/// a required abort that finds it full displaces one of those; only a channel full of
/// required aborts is pathological (a flood of distinct streams reset without a single
/// intervening `poll_transmit`), so then the connection fails closed
/// ([`H3Error::ExcessiveLoad`]) rather than silently dropping a reset. Kept small so
/// the inline channel does not bloat the connection value (see
/// `connection_value_is_small_*`).
///
/// [`poll_transmit`]: crate::connection::Connection::poll_transmit
/// [`H3Error::ExcessiveLoad`]: crate::error::H3Error::ExcessiveLoad
pub(crate) const RESET_CAP: usize = 4;

/// A small bounded, id-keyed FIFO of stream aborts — the dedicated reset
/// control-signal channel, the SOLE source of `RESET_STREAM` and `STOP_SENDING`.
///
/// A stream abort is modeled as a per-stream SIGNAL rather than queued bytes:
/// [`poll_transmit`] emits one signal per call FIRST and unconditionally (before
/// polling the byte [`TxRing`]), so an abort can never be byte-ring-gated, dropped, or
/// stranded behind a held front transmit. Three sources feed it: the lending `Frames`
/// carrier records a stream-scoped error it cannot reset in place, the capacity
/// backstop records a `RESET_STREAM(RequestRejected)` for an at-capacity stream, and a
/// server that sent GOAWAY records a best-effort rejection — `RESET_STREAM` then
/// `STOP_SENDING` — for each request stream at or above its identifier.
///
/// Recording is DEDUPED by stream id ([`record`](Self::record)): at most one entry per
/// stream, the FIRST code wins (exactly-once per RFC 9114 §4.1.2). FIFO is incidental —
/// emission order among distinct streams does not matter, which is what lets a required
/// abort take a best-effort one's place; the queue exists only so a recorded abort
/// survives until the next `poll_transmit`.
///
/// [`poll_transmit`]: crate::connection::Connection::poll_transmit
pub(crate) struct PendingResets {
  slots: [Option<PendingReset>; RESET_CAP],
  len: usize,
}

impl PendingResets {
  /// An empty reset channel.
  pub(crate) const fn new() -> Self {
    Self {
      slots: [None; RESET_CAP],
      len: 0,
    }
  }

  /// Whether a reset for `id` is already recorded in the inline slots (O(1)).
  /// The carrier's "first stream error wins" guard and the reset call sites use this
  /// so a stream is never reset twice.
  pub(crate) fn contains(&self, id: StreamId) -> bool {
    self
      .slots
      .iter()
      .any(|s| matches!(s, Some(r) if r.id == id))
  }

  /// Whether at least one REQUIRED abort is queued in the inline channel (O(1)).
  pub(crate) fn has_required(&self) -> bool {
    self
      .slots
      .iter()
      .take(self.len.min(RESET_CAP))
      .any(|s| matches!(s, Some(r) if !r.best_effort))
  }

  /// Snapshots the ids of every NOT-YET-RECONCILED recorded reset into a fixed array
  /// (trailing slots stay `None`) and marks each returned entry reconciled. The
  /// reconcile (`reconcile_pending_resets`) copies the ids out FIRST so it can call
  /// `&mut self` store / ring methods without holding a borrow of this channel, and runs
  /// AT MOST ONCE per reset.
  pub(crate) fn take_unreconciled_ids(&mut self) -> [Option<StreamId>; RESET_CAP] {
    let mut out = [None; RESET_CAP];
    let mut n = 0usize;
    for reset in self.slots.iter_mut().flatten() {
      if !reset.reconciled {
        reset.reconciled = true;
        if let Some(dst) = out.get_mut(n) {
          *dst = Some(reset.id);
          n = n.saturating_add(1);
        }
      }
    }
    out
  }

  /// Records a deferred REQUIRED abort for `id` with `code` — `RESET_STREAM` followed by
  /// `STOP_SENDING` (RFC 9114 §4.1.1) — DEDUPED by id (FIRST code wins): a no-op
  /// returning `true` if `id` is already recorded. Marked unreconciled so the next
  /// `&mut self` entry frees the stream slot and purges its DATA once (and suppresses
  /// `STOP_SENDING` if the peer's sending half has already ended via FIN or RESET). A
  /// full channel gives up a best-effort GOAWAY rejection to make room. Returns `false`
  /// only when the channel is full of distinct required aborts.
  pub(crate) fn record(&mut self, id: StreamId, code: u64) -> bool {
    self.insert(PendingReset {
      id,
      code,
      reset: true,
      stop: true,
      best_effort: false,
      reconciled: false,
    })
  }

  /// Records a REQUIRED abort whose store removal / DATA purge bookkeeping has already
  /// run synchronously (`reset_stream`, or a local capacity cancellation with
  /// `stop = true`). DEDUPED by id (FIRST code wins); displaces a best-effort GOAWAY
  /// rejection when full.
  pub(crate) fn record_reconciled(&mut self, id: StreamId, code: u64, stop: bool) -> bool {
    self.insert(PendingReset {
      id,
      code,
      reset: true,
      stop,
      best_effort: false,
      reconciled: true,
    })
  }

  /// Records a deferred REQUIRED `STOP_SENDING`-only abort for a peer-initiated
  /// unidirectional push stream `id` (RFC 9000 §3.5: a receiver has no send half
  /// on a peer uni stream). Marked unreconciled so the next `&mut self` entry
  /// frees the stream slot cleanly.
  pub(crate) fn record_stop(&mut self, id: StreamId, code: u64) -> bool {
    self.insert(PendingReset {
      id,
      code,
      reset: false,
      stop: true,
      best_effort: false,
      reconciled: false,
    })
  }

  /// Records a REQUIRED `STOP_SENDING`-only abort whose stream-slot cleanup has
  /// already run synchronously (e.g. client push cancellation).
  pub(crate) fn record_stop_reconciled(&mut self, id: StreamId, code: u64) -> bool {
    self.insert(PendingReset {
      id,
      code,
      reset: false,
      stop: true,
      best_effort: false,
      reconciled: true,
    })
  }

  /// Records a server's best-effort rejection of request stream `id` after its GOAWAY:
  /// `RESET_STREAM` then `STOP_SENDING`, both with `code`, so both directions of the
  /// unprocessed request are aborted (RFC 9114 §4.1.1). DEDUPED by id like
  /// [`record`](Self::record). Returns `false`, recording nothing, when the channel is
  /// full: the abort is best effort, and a required one may later take its place.
  pub(crate) fn record_rejection(&mut self, id: StreamId, code: u64) -> bool {
    self.insert(PendingReset {
      id,
      code,
      reset: true,
      stop: true,
      best_effort: true,
      reconciled: true,
    })
  }

  /// Inserts `entry` unless its stream is already recorded. A full channel takes a
  /// required entry in place of its first best-effort one; a best-effort entry finds
  /// no room there.
  fn insert(&mut self, entry: PendingReset) -> bool {
    if self.contains(entry.id) {
      return true;
    }
    if self.len < RESET_CAP {
      let Some(slot) = self.slots.get_mut(self.len) else {
        return false;
      };
      *slot = Some(entry);
      self.len = self.len.saturating_add(1);
      return true;
    }
    if entry.best_effort {
      return false;
    }
    // Full, so every slot is live: remove the earliest best-effort entry, compact the
    // remaining entries left, and append the new required entry at the tail so
    // required-reset FIFO order is preserved.
    let Some(pos) = self
      .slots
      .iter()
      .take(self.len.min(RESET_CAP))
      .position(|slot| matches!(slot, Some(queued) if queued.best_effort))
    else {
      return false;
    };
    self.remove_at(pos);
    let Some(tail) = self.slots.get_mut(self.len) else {
      return false;
    };
    *tail = Some(entry);
    self.len = self.len.saturating_add(1);
    true
  }

  /// The next REQUIRED abort signal (`RESET_STREAM`) to emit, or `None` if none is
  /// queued. Required aborts always preempt best-effort GOAWAY rejections and byte
  /// transmits.
  pub(crate) fn pop_required(&mut self) -> Option<StreamKind> {
    self.pop_matching(false)
  }

  /// The next best-effort GOAWAY rejection signal to emit (`RESET_STREAM`, then
  /// `STOP_SENDING` on the next call), or `None` if none is queued.
  pub(crate) fn pop_best_effort(&mut self) -> Option<StreamKind> {
    self.pop_matching(true)
  }

  /// Pops the earliest queued signal matching `best_effort`, preserving FIFO order
  /// among remaining entries.
  fn pop_matching(&mut self, best_effort: bool) -> Option<StreamKind> {
    let live = self.len.min(RESET_CAP);
    for pos in 0..live {
      let Some(entry) = self.slots.get(pos).copied().flatten() else {
        continue;
      };
      if entry.best_effort != best_effort {
        continue;
      }
      if entry.reset && entry.stop {
        // The reset now; the entry stays in place for its STOP_SENDING.
        if let Some(slot) = self.slots.get_mut(pos) {
          *slot = Some(PendingReset {
            reset: false,
            ..entry
          });
        }
        return Some(StreamKind::ResetStream {
          id: entry.id,
          code: entry.code,
        });
      }
      self.remove_at(pos);
      return Some(if entry.reset {
        StreamKind::ResetStream {
          id: entry.id,
          code: entry.code,
        }
      } else {
        StreamKind::StopSending {
          id: entry.id,
          code: entry.code,
        }
      });
    }
    None
  }

  /// Clears any pending `STOP_SENDING` for `id` once the peer has terminated its
  /// sending half (`RESET_STREAM` or `FIN`, RFC 9000 §3.5), while retaining any
  /// outstanding response-side `RESET_STREAM`. Removes the entry if neither half
  /// remains to signal.
  pub(crate) fn clear_stop(&mut self, id: StreamId) {
    let live = self.len.min(RESET_CAP);
    for pos in 0..live {
      let Some(entry) = self.slots.get(pos).copied().flatten() else {
        continue;
      };
      if entry.id != id {
        continue;
      }
      if !entry.stop {
        return;
      }
      if entry.reset {
        if let Some(slot) = self.slots.get_mut(pos) {
          *slot = Some(PendingReset {
            stop: false,
            ..entry
          });
        }
      } else {
        self.remove_at(pos);
      }
      return;
    }
  }

  /// Removes the entry at `pos` and shifts later live entries left to preserve FIFO
  /// order.
  fn remove_at(&mut self, pos: usize) {
    let live = self.len.min(RESET_CAP);
    if pos >= live {
      return;
    }
    let last = live.saturating_sub(1);
    for i in pos..last {
      let next = self.slots.get(i.saturating_add(1)).copied().flatten();
      if let Some(dst) = self.slots.get_mut(i) {
        *dst = next;
      }
    }
    if let Some(tail) = self.slots.get_mut(last) {
      *tail = None;
    }
    self.len = last;
  }
}

/// The widest an encoded HTTP/3 GOAWAY frame can be: a 1-byte type (`0x07`),
/// a 1-byte length (`1..=8`), and one QUIC varint identifier (at most 8 bytes).
const GOAWAY_FRAME_CAP: usize = 10;

/// Delivery phase of [`GoAwayTx`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum GoAwayTxState {
  /// Encoded and ready to yield for the first time.
  Ready,
  /// Yielded by [`GoAwayTx::poll`], awaiting implicit acknowledgment or
  /// [`GoAwayTx::consume`].
  InFlight,
  /// Driver reported partial progress (or a stall cleared after another transmit
  /// took a turn): re-yield remaining bytes on the next poll.
  Partial,
  /// Driver reported zero progress (`consume(0)` with remaining bytes): let the
  /// byte ring take a turn if it has work, then retry.
  Stalled,
}

/// Dedicated single-slot transmit buffer for this endpoint's own GOAWAY frame.
///
/// Kept outside the byte [`TxRing`] so a flow-controlled request/response stream at
/// the head of the ring cannot delay GOAWAY indefinitely, and so a full ring cannot
/// block GOAWAY from arming. Matches [`TxRing`]'s poll-advances and partial-write
/// ([`consume`](Self::consume)) contract.
pub(crate) struct GoAwayTx {
  buf: [u8; GOAWAY_FRAME_CAP],
  /// Encoded frame length in bytes (`0` when no GOAWAY is pending).
  len: u8,
  /// Bytes acknowledged by [`consume`](Self::consume) so far.
  consumed: u8,
  state: GoAwayTxState,
}

impl GoAwayTx {
  /// An empty (inactive) GOAWAY transmit slot.
  pub(crate) const fn new() -> Self {
    Self {
      buf: [0u8; GOAWAY_FRAME_CAP],
      len: 0,
      consumed: 0,
      state: GoAwayTxState::Ready,
    }
  }

  /// Encodes a GOAWAY frame carrying `id` and arms the slot for transmission.
  /// Every valid QUIC varint identifier fits in [`GOAWAY_FRAME_CAP`] bytes.
  pub(crate) fn arm(&mut self, id: u64) {
    if let Ok(written) = crate::frame::encode_goaway(id, &mut self.buf) {
      self.len = u8::try_from(written.min(GOAWAY_FRAME_CAP)).unwrap_or(0);
      self.consumed = 0;
      self.state = GoAwayTxState::Ready;
    }
  }

  /// Whether an encoded GOAWAY frame is still awaiting completion.
  pub(crate) const fn is_pending(&self) -> bool {
    self.len > 0
  }

  /// Whether at least one byte of the pending GOAWAY frame has already been
  /// written onto the control stream (`consumed > 0`), so no other control-stream
  /// frame may interleave ahead of the remaining GOAWAY bytes.
  pub(crate) const fn has_progress(&self) -> bool {
    self.len > 0 && self.consumed > 0
  }

  /// Whether the last poll of this GOAWAY made zero progress (`consume(0)`).
  pub(crate) const fn is_stalled(&self) -> bool {
    self.len > 0 && matches!(self.state, GoAwayTxState::Stalled)
  }

  /// Clears a zero-progress stall after another transmit took a turn, so the next
  /// poll retries the remaining GOAWAY bytes.
  pub(crate) fn clear_stall(&mut self) {
    if matches!(self.state, GoAwayTxState::Stalled) {
      self.state = GoAwayTxState::Partial;
    }
  }

  /// Acknowledges a previously yielded GOAWAY unless a partial
  /// [`consume`](Self::consume) left unwritten bytes. Returns `true` when an
  /// implicit full write (no intervening `consume`) made forward progress.
  pub(crate) fn reclaim(&mut self) -> bool {
    if self.len == 0 {
      return false;
    }
    match self.state {
      GoAwayTxState::Ready => false,
      GoAwayTxState::InFlight => {
        self.clear();
        true
      }
      GoAwayTxState::Partial | GoAwayTxState::Stalled => {
        if self.consumed >= self.len {
          self.clear();
        }
        false
      }
    }
  }

  /// Records that the driver wrote `n` bytes of the in-flight GOAWAY transmit.
  pub(crate) fn consume(&mut self, n: usize) {
    if self.len == 0 {
      return;
    }
    let len = usize::from(self.len);
    let prev = usize::from(self.consumed);
    let next = prev.saturating_add(n).min(len);
    self.consumed = u8::try_from(next).unwrap_or(self.len);
    if next < len && n == 0 {
      self.state = GoAwayTxState::Stalled;
    } else {
      self.state = GoAwayTxState::Partial;
    }
  }

  /// Lends the remaining GOAWAY bytes targeting `control`, marking the slot
  /// in-flight until the next [`reclaim`](Self::reclaim).
  pub(crate) fn poll(&mut self, control: StreamId) -> Option<Transmit<'_>> {
    if self.len == 0 {
      return None;
    }
    let start = usize::from(self.consumed);
    let end = usize::from(self.len);
    let slice = self.buf.get(start..end)?;
    self.state = GoAwayTxState::InFlight;
    Some(Transmit::new(StreamKind::Existing(control), slice, false))
  }

  fn clear(&mut self) {
    self.len = 0;
    self.consumed = 0;
    self.state = GoAwayTxState::Ready;
  }
}

/// The byte capacity of a single transmit slot. A queued transmit — including a
/// DATA payload plus its frame header — must fit this; larger `send_data` calls
/// error. This is the v1 no-alloc bound.
pub(crate) const TX_CAP: usize = 2048;

/// The number of in-flight transmit slots the ring holds.
pub(crate) const TX_N: usize = 8;

/// Total byte storage needed by the default transmit ring.
pub(crate) const TX_BYTES_CAP: usize = TX_CAP * TX_N;

/// Default transmit-ring byte storage.
///
/// With `std` or `alloc`, the default connection stores this in a heap-backed
/// `Vec<u8>` so the default owned `Connection` stays small.
#[cfg(any(feature = "std", feature = "alloc"))]
pub type DefaultTxBuf<'a> = std::vec::Vec<u8>;

/// Default transmit-ring byte storage.
///
/// With no allocator available, the default is borrowed caller-owned storage so
/// borrowed connections stay small. Construct it with
/// `Connection::with_buffers`.
#[cfg(not(any(feature = "std", feature = "alloc")))]
pub type DefaultTxBuf<'a> = &'a mut [u8];

#[cfg(any(feature = "std", feature = "alloc"))]
pub(crate) fn default_tx_buf() -> DefaultTxBuf<'static> {
  std::vec![0u8; TX_BYTES_CAP]
}

/// Metadata for one queued transmit slot.
///
/// On the heap tiers a DATA slot is **vectored**: the byte-ring slot holds only
/// the DATA frame header (`len` bytes) and the refcounted body lives in `body`
/// (segment 1), held zero-copy via a cheap clone. Every other transmit, and
/// every transmit on the bare tier, keeps the whole framed bytes in the byte ring
/// with `body == None` (a single segment).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Clone)]
struct TxMeta {
  len: usize,
  kind: StreamKind,
  fin: bool,
  body: Option<DataBuf>,
  /// A purged slot ([`purge_stream`](TxRing::purge_stream)): its held body is freed
  /// and [`poll`](TxRing::poll) skips it. Used to drop a reset stream's already-queued
  /// `Existing(id)` DATA/FIN so no ordinary same-stream transmit precedes its
  /// `RESET_STREAM`, without moving the ring's positionally-indexed bytes.
  tombstone: bool,
  /// Non-`None` for the three connection-setup transmits (`ControlOut`, `QpackEncOut`,
  /// `QpackDecOut`), preserved even after `bind_open_uni` rebinds `kind` from
  /// `OpenUni(role)` to `Existing(id)` so GOAWAY still waits for `ControlOut` SETTINGS
  /// to drain.
  setup_role: Option<StreamRole>,
  /// Whether this slot carries an outbound server `PUSH_PROMISE` frame on a
  /// request stream (cleared once acknowledged on wire or purged on reset).
  is_push_promise: bool,
  /// Whether this slot carries the leading `[0x01][push_id]` preamble of an
  /// outbound server push stream (used to tell whether zero bytes reached QUIC
  /// when a dependent push stream is withdrawn).
  is_push_preamble: bool,
  /// Whether this slot carries an outbound client `MAX_PUSH_ID` control frame
  /// (cleared once acknowledged on wire so inbound credit advances on transmit).
  is_max_push_id: bool,
  /// Non-zero rollback token identifying an unacknowledged dynamic QPACK field
  /// section queued in this slot (cleared on wire completion; rolled back if
  /// this slot is withdrawn or purged with zero bytes written). Fits inside
  /// the 2-byte trailing padding of the 1-byte flags above (0 extra bytes).
  qpack_token: u16,
}

/// Metadata for one queued transmit slot (bare tier: no refcounted body — the
/// whole framed transmit lives in the byte ring, always a single segment).
#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
#[derive(Clone, Copy)]
struct TxMeta {
  len: usize,
  kind: StreamKind,
  fin: bool,
  /// See the heap-tier [`TxMeta::tombstone`].
  tombstone: bool,
  /// See the heap-tier [`TxMeta::setup_role`].
  setup_role: Option<StreamRole>,
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn empty_tx_meta() -> TxMeta {
  TxMeta {
    len: 0,
    kind: StreamKind::OpenRequest,
    fin: false,
    body: None,
    tombstone: false,
    setup_role: None,
    is_push_promise: false,
    is_push_preamble: false,
    is_max_push_id: false,
    qpack_token: 0,
  }
}

/// Completion summary returned by [`TxRing::reclaim`],
/// [`TxRing::take_front_completion`], and `TxRing::take_front_implicit_completion`
/// when a live transmit finishes writing.
#[derive(Clone, Copy, Default)]
pub(crate) struct TxCompletion {
  /// Stream whose FIN-carrying transmit just completed on wire.
  pub(crate) fin_stream: Option<StreamId>,
  /// Whether `reclaim` implicitly acknowledged an in-flight transmit (making
  /// forward progress without an intervening `consume`).
  pub(crate) implicit_ack: bool,
  /// Request stream whose outbound `PUSH_PROMISE` transmit just completed on wire.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) push_promise_stream: Option<StreamId>,
  /// Whether an outbound client `MAX_PUSH_ID` control frame completed on wire.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) max_push_id: bool,
  /// Completed dynamic QPACK field section `(stream_id, rollback_token)` whose
  /// frame just finished writing to the transport.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) qpack_section: Option<(StreamId, u16)>,
}

/// Summary returned by [`TxRing::purge_stream`].
#[derive(Clone, Copy, Default)]
pub(crate) struct PurgeSummary {
  /// Whether any uncompleted transmit targeting the stream was discarded.
  pub(crate) purged_uncompleted: bool,
  /// Number of `PUSH_PROMISE` transmits on the stream that had already finished
  /// writing at the ring head before the purge ran.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) completed_promises: usize,
  /// Number of uncompleted `PUSH_PROMISE` transmits discarded before reaching QUIC.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) purged_promises: usize,
  /// Whether the stream's push-stream preamble was purged with zero bytes sent.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) purged_unstarted_preamble: bool,
  /// Non-zero QPACK dynamic section rollback token belonging to an
  /// already-completed head slot purged from the ring (must be marked
  /// transmitted so an in-flight peer `SectionAck` is accepted).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) completed_qpack_token: u16,
  /// Non-zero QPACK dynamic section rollback tokens belonging to wholly
  /// unstarted slots purged from the ring.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) purged_qpack_tokens: [u16; TX_N],
  /// Number of valid entries in `purged_qpack_tokens`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) purged_qpack_count: u8,
}

#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
const fn empty_tx_meta() -> TxMeta {
  TxMeta {
    len: 0,
    kind: StreamKind::OpenRequest,
    fin: false,
    tombstone: false,
    setup_role: None,
  }
}

/// Cursor for the transmit currently being written by the driver. The slot itself
/// stays at the ring's head (so its bytes / held body remain valid and a later
/// enqueue cannot reuse the slot); this only records how many bytes the driver has
/// already written (`consumed`) so a partial QUIC `writev` can resume from there.
///
/// `consume_seen` means "a [`consume`](TxRing::consume) happened SINCE THE LAST
/// `poll`". It distinguishes "the driver re-polled without acking a partial write"
/// (treated as a full write of the previously yielded segments — the
/// poll-advances model) from "the driver reported a partial write via
/// [`consume`](TxRing::consume)" (re-yield the remaining segments). `poll` clears
/// it the moment it re-yields the remainder, so the cleared-then-re-polled state is
/// exactly the "advance" case: a partial write is re-yielded EXACTLY ONCE per
/// `consume`, never duplicated.
#[derive(Clone, Copy)]
struct TxFront {
  consumed: usize,
  consume_seen: bool,
  stalled: bool,
}

/// A fixed-capacity ring of transmit slots.
///
/// The byte storage owns or borrows the queued bytes, so [`poll`](TxRing::poll)
/// lends a [`Transmit`] borrowing the front slot; the borrow is valid until the
/// next `poll`.
///
/// A polled transmit is held in `front` until fully written, following the
/// "driver re-polls" model: a `poll` with no intervening
/// [`consume`](TxRing::consume) acknowledges the previously polled transmit as
/// fully written and advances to the next; a `consume(n)` records a partial write
/// so the next `poll` re-yields the remaining segments (re-sliced by `consumed`).
pub(crate) struct TxRing<'a, B = DefaultTxBuf<'a>> {
  bytes: B,
  slots: [TxMeta; TX_N],
  head: usize,
  len: usize,
  front: Option<TxFront>,
  _storage: PhantomData<&'a mut ()>,
}

impl<B> TxRing<'_, B> {
  /// An empty transmit ring backed by caller-provided byte storage.
  pub(crate) fn with_buffer(bytes: B) -> Self {
    Self {
      bytes,
      slots: core::array::from_fn(|_| empty_tx_meta()),
      head: 0,
      len: 0,
      front: None,
      _storage: PhantomData,
    }
  }
}

/// Number of usable transmit slots in a byte buffer of `bytes_len`.
///
/// A default-sized buffer yields [`TX_N`] slots. A borrowed buffer may be smaller;
/// complete [`TX_CAP`]-sized chunks become slots and any trailing partial chunk
/// is ignored.
///
/// MUST cap at [`TX_N`]: `head`/`tail` index the fixed `[TxMeta; TX_N]` slots
/// array, so a larger byte buffer must not yield more slots than that array
/// holds, or indexing would go out of range.
fn capacity_for_len(mut bytes_len: usize) -> usize {
  let mut slots = 0usize;
  while bytes_len >= TX_CAP && slots < TX_N {
    bytes_len = bytes_len.saturating_sub(TX_CAP);
    slots = slots.saturating_add(1);
  }
  slots
}

impl<B> TxRing<'_, B>
where
  B: AsRef<[u8]>,
{
  fn capacity(&self) -> usize {
    capacity_for_len(self.bytes.as_ref().len())
  }

  /// Lends the front transmit (borrowing its bytes / held body), or `None` if the
  /// ring is empty. The borrow is valid until the next call.
  ///
  /// Under the "driver re-polls" model: a `poll` not preceded by a
  /// [`consume`](Self::consume) since the last `poll` acknowledges the previously
  /// polled transmit as fully written and advances to the next; after a *partial*
  /// `consume(n)` the same transmit is re-yielded with its already-written prefix
  /// dropped (segments re-sliced by `consumed`), so a partial QUIC `writev`
  /// resumes exactly where it left off.
  pub(crate) fn poll(&mut self) -> Option<Transmit<'_>> {
    let capacity = self.capacity();
    // `capacity_for_len` caps at `TX_N`, so `head` below stays in range of the
    // fixed `slots` array.
    debug_assert!(capacity <= TX_N);
    if capacity == 0 {
      return None;
    }
    let head = self.head;
    let consumed = match self.front {
      // A transmit is in flight. If the driver reported a partial write since the
      // last poll that has not yet drained the slot, re-yield the remainder AND
      // clear `consume_seen` — the partial write has now been re-yielded, so a NEXT
      // poll without a fresh `consume` means "this remainder was fully written,
      // advance" (the poll-advances model). Without clearing it, the same remainder
      // would be re-yielded forever.
      Some(f) if f.consume_seen && f.consumed < self.front_total(head) => {
        if let Some(front) = self.front.as_mut() {
          front.consume_seen = false;
          front.stalled = false;
        }
        f.consumed
      }
      // Either no partial write since the last poll (the previous yield is fully
      // written) or the partial write has drained the slot — advance past it and
      // start the next.
      Some(_) => {
        self.advance_head(head, capacity);
        self.front = None;
        0
      }
      None => 0,
    };
    if self.front.is_none() {
      // Drop any purged (tombstoned) slots now at the head before lending the next
      // transmit, so a reset stream's superseded `Existing(id)` DATA/FIN is never
      // yielded. A still-in-flight slot (front set above) is never tombstoned —
      // `purge_stream` clears `front` when it tombstones the head — so this only
      // runs on a fresh head.
      self.drop_head_tombstones(capacity);
      if self.len == 0 {
        return None;
      }
      self.front = Some(TxFront {
        consumed: 0,
        consume_seen: false,
        stalled: false,
      });
    }
    self.build_transmit(self.head, consumed)
  }

  /// Acknowledges the transmit [`poll`](Self::poll) lent last — unless a partial
  /// [`consume`](Self::consume) since then leaves part of it for `poll` to re-yield —
  /// and drops the purged slots at the head, WITHOUT lending the next transmit.
  /// Reports any completed FIN or `PUSH_PROMISE` stream in [`TxCompletion`].
  pub(crate) fn reclaim(&mut self) -> TxCompletion {
    let capacity = self.capacity();
    if capacity == 0 {
      return TxCompletion::default();
    }
    let head = self.head;
    let mut completion = TxCompletion::default();
    match self.front {
      // A partial write still to finish: the slot stays at the head for `poll`.
      Some(f) if f.consume_seen && f.consumed < self.front_total(head) => {
        return TxCompletion::default();
      }
      Some(f) => {
        completion.implicit_ack = !f.consume_seen;
        if let Some(slot) = self.slots.get_mut(head)
          && !slot.tombstone
          && let StreamKind::Existing(sid) = slot.kind
        {
          if slot.fin {
            completion.fin_stream = Some(sid);
            slot.fin = false;
          }
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if slot.is_push_promise {
            completion.push_promise_stream = Some(sid);
            slot.is_push_promise = false;
          }
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if slot.is_max_push_id {
            completion.max_push_id = true;
            slot.is_max_push_id = false;
          }
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if slot.qpack_token != 0 {
            completion.qpack_section = Some((sid, slot.qpack_token));
            slot.qpack_token = 0;
          }
        }
        self.advance_head(head, capacity);
        self.front = None;
      }
      None => {}
    }
    self.drop_head_tombstones(capacity);
    completion
  }

  /// Drops any leading tombstoned slots when no transmit is in flight, freeing
  /// their ring slots without acknowledging a live `front`.
  pub(crate) fn reclaim_tombstones(&mut self) {
    if self.front.is_some() {
      return;
    }
    let capacity = self.capacity();
    if capacity == 0 {
      return;
    }
    self.drop_head_tombstones(capacity);
  }

  /// Whether the ring currently holds at least one non-tombstoned transmit.
  pub(crate) fn has_live(&self) -> bool {
    let capacity = self.capacity();
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      if self.slots.get(index).is_some_and(|s| !s.tombstone) {
        return true;
      }
    }
    false
  }

  /// Whether the setup transmit for `role` (`ControlOut`, `QpackEncOut`, or
  /// `QpackDecOut`) is still live in the ring.
  pub(crate) fn has_setup_role(&self, role: StreamRole) -> bool {
    let capacity = self.capacity();
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      if let Some(slot) = self.slots.get(index)
        && !slot.tombstone
        && slot.setup_role == Some(role)
      {
        return true;
      }
    }
    false
  }

  /// Whether our control-stream setup transmit (carrying the stream type byte and
  /// leading `SETTINGS` frame) is still live in the ring (queued or partially written,
  /// whether still `OpenUni(ControlOut)` or already bound to `Existing(control)`).
  /// GOAWAY waits until it has drained so `SETTINGS` is always first on the control
  /// stream (RFC 9114 §6.2.1).
  pub(crate) fn has_control_setup(&self) -> bool {
    self.has_setup_role(StreamRole::ControlOut)
  }

  /// Whether the next live transmit at the head of the ring is a connection-setup
  /// transmit (`ControlOut`, `QpackEncOut`, or `QpackDecOut`) that has not stalled
  /// with zero progress (`consume(0)`).
  pub(crate) fn front_is_unstalled_setup(&self) -> bool {
    if self.len == 0 {
      return false;
    }
    let is_setup = self
      .slots
      .get(self.head)
      .is_some_and(|slot| !slot.tombstone && slot.setup_role.is_some());
    if !is_setup {
      return false;
    }
    !matches!(self.front, Some(f) if f.consume_seen && f.consumed == 0)
  }

  /// Whether the next live transmit at the head of the ring targets `target`.
  pub(crate) fn front_targets_stream(&self, target: StreamId) -> bool {
    if self.len == 0 {
      return false;
    }
    self
      .slots
      .get(self.head)
      .is_some_and(|slot| !slot.tombstone && slot.kind == StreamKind::Existing(target))
  }

  /// Whether the head of the ring is a partially written transmit on `target`
  /// (`consumed > 0`), so no out-of-band frame on `target` (such as GOAWAY on
  /// `ControlOut`) may interleave before this frame finishes — even after a
  /// subsequent zero-progress `consume(0)`.
  pub(crate) fn front_is_partial_on_stream(&self, target: StreamId) -> bool {
    let Some(front) = self.front else {
      return false;
    };
    front.consumed > 0 && self.front_targets_stream(target)
  }

  /// Advances the head past any leading tombstoned slots (freeing each held body),
  /// so [`poll`](Self::poll) lands on the next live transmit or empties the ring.
  fn drop_head_tombstones(&mut self, capacity: usize) {
    while self.len > 0 {
      let head = self.head;
      let tombstone = self.slots.get(head).is_some_and(|s| s.tombstone);
      if !tombstone {
        return;
      }
      self.advance_head(head, capacity);
    }
  }

  /// The total byte length (header + any held body) of the slot at `index`.
  fn front_total(&self, index: usize) -> usize {
    match self.slots.get(index) {
      Some(slot) => slot_total(slot),
      None => 0,
    }
  }

  /// Drops the fully-written head slot: free any held body and advance the ring.
  fn advance_head(&mut self, head: usize, capacity: usize) {
    if let Some(slot) = self.slots.get_mut(head) {
      clear_slot_body(slot);
    }
    self.head = wrap_add(head, 1, capacity);
    self.len = self.len.saturating_sub(1);
  }

  /// Builds the lent [`Transmit`] for the head slot, skipping the first `consumed`
  /// bytes across its (header, body) segments.
  fn build_transmit(&self, head: usize, consumed: usize) -> Option<Transmit<'_>> {
    let slot = self.slots.get(head)?;
    let range = slot_range(head, slot.len)?;
    let header = self.bytes.as_ref().get(range)?;
    transmit_for_slot(slot, header, consumed)
  }
}

impl<B> TxRing<'_, B> {
  /// Reports that the driver wrote `n` bytes of the transmit last returned by
  /// [`poll`](Self::poll) (a partial QUIC `writev`). The next `poll` re-yields the
  /// remaining segments; the slot is freed once every byte is written. A `consume`
  /// with no transmit in flight is a no-op.
  pub(crate) fn consume(&mut self, n: usize) {
    if let Some(front) = self.front.as_mut() {
      let total = self.slots.get(self.head).map_or(0, slot_total);
      front.consumed = front.consumed.saturating_add(n).min(total);
      front.consume_seen = true;
      front.stalled = n == 0 && front.consumed < total;
    }
  }

  /// Whether the last poll of the ring head recorded zero write progress
  /// (`consume(0)` with remaining bytes).
  pub(crate) const fn is_stalled(&self) -> bool {
    matches!(self.front, Some(f) if f.stalled)
  }

  /// Clears a zero-progress stall on the ring head after another channel made
  /// forward progress.
  pub(crate) fn clear_stall(&mut self) {
    if let Some(front) = self.front.as_mut() {
      front.stalled = false;
    }
  }

  /// Whether the in-flight head slot is the `ControlOut` setup transmit
  /// carrying our local `SETTINGS` AND the driver has reported writing all of
  /// its bytes via [`consume`](Self::consume).
  pub(crate) fn front_control_setup_completed(&self) -> bool {
    let Some(front) = self.front else {
      return false;
    };
    let Some(slot) = self.slots.get(self.head) else {
      return false;
    };
    !slot.tombstone
      && slot.setup_role == Some(StreamRole::ControlOut)
      && front.consume_seen
      && front.consumed >= slot_total(slot)
  }

  /// Consumes and returns any FIN or `PUSH_PROMISE` completion on the in-flight
  /// head slot once [`consume`](Self::consume) has acknowledged all of its bytes,
  /// clearing the per-slot completion flags so [`reclaim`](Self::reclaim) will
  /// not report the same completion twice.
  pub(crate) fn take_front_completion(&mut self) -> TxCompletion {
    let Some(front) = self.front else {
      return TxCompletion::default();
    };
    let Some(slot) = self.slots.get_mut(self.head) else {
      return TxCompletion::default();
    };
    let mut completion = TxCompletion::default();
    if !slot.tombstone
      && front.consume_seen
      && front.consumed >= slot_total(slot)
      && let StreamKind::Existing(sid) = slot.kind
    {
      if slot.fin {
        completion.fin_stream = Some(sid);
        slot.fin = false;
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if slot.is_push_promise {
        completion.push_promise_stream = Some(sid);
        slot.is_push_promise = false;
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if slot.is_max_push_id {
        completion.max_push_id = true;
        slot.is_max_push_id = false;
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if slot.qpack_token != 0 {
        completion.qpack_section = Some((sid, slot.qpack_token));
        slot.qpack_token = 0;
      }
    }
    completion
  }

  /// Extracts push wire-completion flags (`PUSH_PROMISE` / `MAX_PUSH_ID`) from
  /// an already-polled head slot that has either not recorded a partial write
  /// (implicit poll-advances acknowledgment) or recorded full consumption.
  /// Leaves explicit zero-progress (`consume(0)`), partial-write fronts, and
  /// `qpack_token` untouched so unrelated inbound reads never permanently mark
  /// an unconsumed dynamic field section transmitted.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) fn take_front_implicit_completion(&mut self) -> TxCompletion {
    let Some(front) = self.front else {
      return TxCompletion::default();
    };
    let Some(slot) = self.slots.get_mut(self.head) else {
      return TxCompletion::default();
    };
    let mut completion = TxCompletion::default();
    if !slot.tombstone
      && (!front.consume_seen || front.consumed >= slot_total(slot))
      && let StreamKind::Existing(sid) = slot.kind
    {
      if slot.is_push_promise {
        completion.push_promise_stream = Some(sid);
        slot.is_push_promise = false;
      }
      if slot.is_max_push_id {
        completion.max_push_id = true;
        slot.is_max_push_id = false;
      }
    }
    completion
  }

  /// Pure read of `(stream_id, qpack_token)` if the in-flight head slot carries
  /// an unconsumed dynamic QPACK field section (poll-advances model), without
  /// mutating the slot so a subsequent `consume(0)` revokes provisional credit.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) fn provisional_front_qpack_section(&self) -> Option<(StreamId, u16)> {
    let front = self.front?;
    let slot = self.slots.get(self.head)?;
    if !slot.tombstone
      && slot.qpack_token != 0
      && (!front.consume_seen || front.consumed >= slot_total(slot))
      && let StreamKind::Existing(sid) = slot.kind
    {
      Some((sid, slot.qpack_token))
    } else {
      None
    }
  }

  /// Whether a transmit is currently held in `front`.
  pub(crate) const fn has_front(&self) -> bool {
    self.front.is_some()
  }

  /// Whether the in-flight head slot is an unbound [`StreamKind::OpenRequest`] that
  /// has made zero write progress (`consumed == 0`), so shutdown withdrawal is still
  /// possible until the driver either binds a stream (`provide_stream`), records
  /// positive progress, or advances past it.
  pub(crate) fn has_unstarted_front_open_request(&self) -> bool {
    let Some(front) = self.front else {
      return false;
    };
    if front.consumed > 0 {
      return false;
    }
    self
      .slots
      .get(self.head)
      .is_some_and(|slot| !slot.tombstone && slot.kind == StreamKind::OpenRequest)
  }

  /// Withdraws an in-flight head [`StreamKind::OpenRequest`] that made zero
  /// progress (`consume(0)`) when no stream has been allocated yet. Returns `true`
  /// if the head slot was tombstoned and `front` cleared.
  pub(crate) fn withdraw_unstarted_front_open_request(&mut self) -> bool {
    let Some(front) = self.front else {
      return false;
    };
    if !front.consume_seen || front.consumed > 0 {
      return false;
    }
    let Some(slot) = self.slots.get_mut(self.head) else {
      return false;
    };
    if slot.tombstone || slot.kind != StreamKind::OpenRequest {
      return false;
    }
    slot.tombstone = true;
    clear_slot_body(slot);
    self.front = None;
    true
  }
}

impl<B> TxRing<'_, B>
where
  B: AsMut<[u8]>,
{
  /// The usable slot capacity, computed via `AsMut` (the write-side twin of the
  /// `AsRef` [`capacity`](TxRing::capacity) that backs `poll`).
  fn capacity_via_mut(&mut self) -> usize {
    capacity_for_len(self.bytes.as_mut().len())
  }

  /// Whether `n` more transmits would fit, preflighting a multi-slot enqueue so
  /// a caller's setup (e.g. [`start`]'s control + QPACK streams) stays
  /// all-or-nothing instead of half-queuing and then failing. `&mut` is needed
  /// only to reach `AsMut` for the capacity read; it queues nothing.
  ///
  /// [`start`]: crate::connection::Connection::start
  pub(crate) fn has_capacity_mut(&mut self, n: usize) -> bool {
    self.capacity_via_mut().saturating_sub(self.len) >= n
  }

  /// Rebinds every live [`StreamKind::OpenUni`]`(role)` slot in the ring to
  /// [`StreamKind::Existing`]`(id)` once the driver registers that outbound
  /// unidirectional stream via `provide_stream`. Preserves `setup_role` and `front`
  /// (including any partial-write offset) so retries resume on `Existing(id)` without
  /// asking the driver to open a duplicate critical stream, and GOAWAY still waits for
  /// `ControlOut` SETTINGS to finish.
  pub(crate) fn bind_open_uni(&mut self, role: StreamRole, id: StreamId) {
    let capacity = self.capacity_via_mut();
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      if let Some(slot) = self.slots.get_mut(index)
        && !slot.tombstone
        && slot.kind == StreamKind::OpenUni(role)
      {
        slot.kind = StreamKind::Existing(id);
      }
    }
  }

  /// Rebinds every live [`StreamKind::OpenRequest`] slot in the ring to
  /// [`StreamKind::Existing`]`(id)` once the driver registers the allocated request
  /// stream via `provide_stream`. Preserves `front` (including any partial-write
  /// offset) so subsequent polls resume on `Existing(id)` and
  /// [`purge_stream`](Self::purge_stream) drops any unwritten remainder if the
  /// stream is reset.
  pub(crate) fn bind_open_request(&mut self, id: StreamId) {
    let capacity = self.capacity_via_mut();
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      if let Some(slot) = self.slots.get_mut(index)
        && !slot.tombstone
        && slot.kind == StreamKind::OpenRequest
      {
        slot.kind = StreamKind::Existing(id);
      }
    }
  }

  /// Tombstones every unpolled [`StreamKind::OpenRequest`] transmit in the ring
  /// (skipping any in-flight `front`, whose zero-progress withdrawal is deferred until
  /// the next `poll_transmit` so a driver that already allocated the stream can still
  /// register it via `provide_stream` beforehand). Returns how many transmits were
  /// withdrawn.
  pub(crate) fn withdraw_open_requests(&mut self) -> usize {
    let capacity = self.capacity_via_mut();
    let mut withdrawn = 0usize;
    let first = usize::from(self.front.is_some());
    for offset in first..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      if let Some(slot) = self.slots.get_mut(index)
        && !slot.tombstone
        && slot.kind == StreamKind::OpenRequest
      {
        slot.tombstone = true;
        clear_slot_body(slot);
        withdrawn = withdrawn.saturating_add(1);
      }
    }
    withdrawn
  }

  /// Tombstones every queued ordinary transmit targeting request stream `id`
  /// ([`StreamKind::Existing`] DATA / FIN), freeing each held [`DataBuf`] body so a
  /// reset SUPERSEDES — not leaves behind — its stream's stale bytes.
  /// [`poll`](Self::poll) then skips the tombstones, so no `Existing(id)` transmit is
  /// ever yielded once the stream is reset (RFC 9114 §4.1.2: the reset abandons the
  /// stream's data).
  ///
  /// This is the DATA-purge half of a reset and is DECOUPLED from emitting the
  /// `RESET_STREAM`: the abort is emitted directly from the dedicated reset channel
  /// (never from this byte ring), so it reaches the wire regardless of whether/when
  /// these tombstones drain. The purge only guarantees no stale same-stream DATA is
  /// yielded; it does not gate, and is not gated by, the abort.
  ///
  /// Tombstone-and-skip rather than compaction: the byte ring is positionally indexed
  /// (slot `i`'s bytes live at `i * TX_CAP`), so removing interior slots would mean
  /// moving survivors' bytes; marking them skip-on-poll avoids that. Tombstoned slots
  /// count against `len` until `poll` drains them (a no-op to the driver: `poll` skips
  /// straight past them to the next live transmit or to empty).
  ///
  /// Held-front edge case: if the in-flight front transmit (a partial `writev` recorded
  /// via [`consume`](Self::consume)) is `id`'s data, it is tombstoned too and `front` is
  /// cleared — the already-written prefix is on the wire, but the reset abandons the
  /// stream, so the queue must yield no further `id` bytes.
  ///
  /// Returns a [`PurgeSummary`] reporting whether any **uncompleted** same-stream
  /// transmit was discarded — excluding an already-yielded head slot that
  /// [`reclaim`](Self::reclaim) would simply retire — along with any purged or
  /// already-completed `PUSH_PROMISE` and unstarted push-preamble counts.
  pub(crate) fn purge_stream(&mut self, id: StreamId) -> PurgeSummary {
    let capacity = self.capacity_via_mut();
    debug_assert!(capacity <= TX_N);
    let mut summary = PurgeSummary::default();
    let mut purged_head = false;
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      let Some(slot) = self.slots.get_mut(index) else {
        continue;
      };
      if !slot.tombstone && matches!(slot.kind, StreamKind::Existing(sid) if sid == id) {
        let head_completed = offset == 0
          && matches!(
            self.front,
            Some(f) if !f.consume_seen || f.consumed >= slot_total(slot)
          );
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        let head_started = offset == 0
          && matches!(
            self.front,
            Some(f) if !f.consume_seen || f.consumed > 0
          );
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if slot.is_push_promise {
          slot.is_push_promise = false;
          if head_completed {
            summary.completed_promises = summary.completed_promises.saturating_add(1);
          } else {
            summary.purged_promises = summary.purged_promises.saturating_add(1);
          }
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if slot.is_push_preamble {
          slot.is_push_preamble = false;
          if !head_started {
            summary.purged_unstarted_preamble = true;
          }
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if slot.qpack_token != 0 {
          let tok = slot.qpack_token;
          slot.qpack_token = 0;
          if head_completed {
            summary.completed_qpack_token = tok;
          } else if !head_started {
            let idx = usize::from(summary.purged_qpack_count);
            if let Some(dst) = summary.purged_qpack_tokens.get_mut(idx) {
              *dst = tok;
              summary.purged_qpack_count = summary.purged_qpack_count.saturating_add(1);
            }
          }
        }
        slot.tombstone = true;
        clear_slot_body(slot);
        if !head_completed {
          summary.purged_uncompleted = true;
        }
        if offset == 0 {
          purged_head = true;
        }
      }
    }
    // The in-flight front transmit was just tombstoned: drop its partial-write cursor so
    // the next `poll` starts fresh on the new head (and does not re-yield a freed slot).
    if purged_head {
      self.front = None;
    }
    summary
  }

  /// Reserves the next free slot's writable buffer and metadata, calling `fill`
  /// to write the bytes (it returns the number written). Errors if the ring is
  /// full or `fill` errors.
  ///
  /// `fill` receives the slot's full `[u8; TX_CAP]` buffer; the connection's
  /// frame writers bounds-check against it and surface a too-large error.
  pub(crate) fn enqueue<E>(
    &mut self,
    kind: StreamKind,
    fin: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
  ) -> Result<(), TxError<E>> {
    let capacity = self.capacity_via_mut();
    // `capacity_for_len` caps at `TX_N`, so `tail`/`head` below stay in range of
    // the fixed `slots` array.
    debug_assert!(capacity <= TX_N);
    if capacity == 0 || self.len >= capacity {
      return Err(TxError::Full);
    }
    let tail = wrap_add(self.head, self.len, capacity);
    let range = slot_range(tail, TX_CAP).ok_or(TxError::Full)?;
    let slot_bytes = self.bytes.as_mut().get_mut(range).ok_or(TxError::Full)?;
    let written = fill(slot_bytes).map_err(TxError::Fill)?;
    let slot = self.slots.get_mut(tail).ok_or(TxError::Full)?;
    slot.len = written.min(TX_CAP);
    slot.kind = kind;
    slot.fin = fin;
    slot.tombstone = false;
    slot.setup_role = match kind {
      StreamKind::OpenUni(role) => Some(role),
      _ => None,
    };
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      slot.is_push_promise = false;
      slot.is_push_preamble = false;
      slot.is_max_push_id = false;
      slot.qpack_token = 0;
    }
    clear_slot_body(slot);
    self.len = self.len.saturating_add(1);
    Ok(())
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
impl<B> TxRing<'_, B>
where
  B: AsMut<[u8]>,
{
  /// Enqueues an outbound server `PUSH_PROMISE` frame on `request_stream`,
  /// tagging the slot so completion acknowledges wire transmission and a
  /// pre-transmission purge rolls back the queued promise.
  pub(crate) fn enqueue_push_promise<E>(
    &mut self,
    request_stream: StreamId,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
  ) -> Result<(), TxError<E>> {
    self.enqueue(StreamKind::Existing(request_stream), false, fill)?;
    let capacity = self.capacity_via_mut();
    let idx = wrap_add(self.head, self.len.saturating_sub(1), capacity);
    if let Some(slot) = self.slots.get_mut(idx) {
      slot.is_push_promise = true;
    }
    Ok(())
  }

  /// Enqueues the leading `[0x01][push_id]` preamble of an outbound server push
  /// stream, tagging the slot so a pre-transmission withdrawal knows whether
  /// zero bytes reached QUIC.
  pub(crate) fn enqueue_push_preamble<E>(
    &mut self,
    push_stream: StreamId,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
  ) -> Result<(), TxError<E>> {
    self.enqueue(StreamKind::Existing(push_stream), false, fill)?;
    let capacity = self.capacity_via_mut();
    let idx = wrap_add(self.head, self.len.saturating_sub(1), capacity);
    if let Some(slot) = self.slots.get_mut(idx) {
      slot.is_push_preamble = true;
    }
    Ok(())
  }

  /// Enqueues an outbound client `MAX_PUSH_ID` control frame, tagging the slot
  /// so inbound push credit advances only once the frame completes transmission.
  pub(crate) fn enqueue_max_push_id<E>(
    &mut self,
    control: StreamId,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
  ) -> Result<(), TxError<E>> {
    self.enqueue(StreamKind::Existing(control), false, fill)?;
    let capacity = self.capacity_via_mut();
    let idx = wrap_add(self.head, self.len.saturating_sub(1), capacity);
    if let Some(slot) = self.slots.get_mut(idx) {
      slot.is_max_push_id = true;
    }
    Ok(())
  }

  /// Tags the most recently enqueued transmit slot with a non-zero QPACK
  /// dynamic section rollback token so pre-transmission withdrawal or purging
  /// releases only that section's encoder references.
  pub(crate) fn tag_last_qpack_token(&mut self, token: u16) {
    if token == 0 || self.len == 0 {
      return;
    }
    let capacity = self.capacity_via_mut();
    if capacity == 0 {
      return;
    }
    let idx = wrap_add(self.head, self.len.saturating_sub(1), capacity);
    if let Some(slot) = self.slots.get_mut(idx) {
      slot.qpack_token = token;
    }
  }

  /// Withdraws every wholly unstarted outbound server `PUSH_PROMISE` slot in
  /// the ring on receipt of peer `GOAWAY` (RFC 9114 §5.2), preserving any
  /// head transmit that already started writing (`!consume_seen || consumed > 0`).
  /// Invokes `on_purged` with each withdrawn promise's request stream ID and
  /// QPACK section rollback token (`0` when statically encoded) in ring order.
  pub(crate) fn withdraw_unstarted_push_promises(
    &mut self,
    mut on_purged: impl FnMut(StreamId, u16),
  ) {
    let capacity = self.capacity_via_mut();
    let mut purged_head = false;
    for offset in 0..self.len.min(capacity) {
      let index = wrap_add(self.head, offset, capacity);
      let Some(slot) = self.slots.get_mut(index) else {
        continue;
      };
      if !slot.tombstone && slot.is_push_promise {
        let started = offset == 0
          && matches!(
            self.front,
            Some(f) if !f.consume_seen || f.consumed > 0
          );
        if !started {
          slot.is_push_promise = false;
          let token = slot.qpack_token;
          slot.qpack_token = 0;
          slot.tombstone = true;
          clear_slot_body(slot);
          if offset == 0 {
            purged_head = true;
          }
          if let StreamKind::Existing(sid) = slot.kind {
            on_purged(sid, token);
          }
        }
      }
    }
    if purged_head {
      self.front = None;
    }
  }

  /// Enqueues a **vectored** DATA transmit: `fill` writes just the DATA frame
  /// header into the slot's byte-ring workspace (returning its length) and `body`
  /// is held zero-copy as segment 1 (a cheap clone of the caller's [`DataBuf`], not
  /// a memcpy into the ring). [`poll`](Self::poll) then yields `[header, body]`.
  ///
  /// Only the small frame header is bounded by [`TX_CAP`]; the body's size is
  /// bounded by the held [`DataBuf`], not the ring.
  pub(crate) fn enqueue_data<E>(
    &mut self,
    kind: StreamKind,
    fin: bool,
    body: DataBuf,
    fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
  ) -> Result<(), TxError<E>> {
    let capacity = self.capacity_via_mut();
    debug_assert!(capacity <= TX_N);
    if capacity == 0 || self.len >= capacity {
      return Err(TxError::Full);
    }
    let tail = wrap_add(self.head, self.len, capacity);
    let range = slot_range(tail, TX_CAP).ok_or(TxError::Full)?;
    let slot_bytes = self.bytes.as_mut().get_mut(range).ok_or(TxError::Full)?;
    let written = fill(slot_bytes).map_err(TxError::Fill)?;
    let slot = self.slots.get_mut(tail).ok_or(TxError::Full)?;
    slot.len = written.min(TX_CAP);
    slot.kind = kind;
    slot.fin = fin;
    slot.tombstone = false;
    slot.setup_role = None;
    slot.is_push_promise = false;
    slot.is_push_preamble = false;
    slot.is_max_push_id = false;
    slot.qpack_token = 0;
    slot.body = Some(body);
    self.len = self.len.saturating_add(1);
    Ok(())
  }
}

fn slot_range(index: usize, len: usize) -> Option<Range<usize>> {
  let start = index.checked_mul(TX_CAP)?;
  let end = start.checked_add(len)?;
  Some(start..end)
}

/// The total byte length (header in the ring + any held body) of `slot`.
fn slot_total(slot: &TxMeta) -> usize {
  slot.len.saturating_add(body_len(slot))
}

/// The length of `slot`'s held DATA body (`0` when there is none / on bare).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn body_len(slot: &TxMeta) -> usize {
  use core::ops::Deref;
  slot.body.as_ref().map_or(0, |b| b.deref().len())
}

#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
fn body_len(_slot: &TxMeta) -> usize {
  0
}

/// Drops any held DATA body, so a reused slot does not pin a stale buffer.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn clear_slot_body(slot: &mut TxMeta) {
  slot.body = None;
}

#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
fn clear_slot_body(_slot: &mut TxMeta) {}

/// Builds the lent [`Transmit`] for `slot`, with `header` its frame-header /
/// single-segment bytes from the ring, skipping the first `consumed` bytes across
/// the (header, body) segments.
///
/// On the heap tiers a DATA slot is two segments (`[header, body]`); `consumed`
/// trims the header first, then the body, so a partial write resumes mid-body
/// once the header is fully written. Every other slot is one segment trimmed by
/// `consumed`.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn transmit_for_slot<'a>(
  slot: &'a TxMeta,
  header: &'a [u8],
  consumed: usize,
) -> Option<Transmit<'a>> {
  use core::ops::Deref;
  match slot.body.as_ref() {
    Some(body) => {
      let body = body.deref();
      let hdr_rem = header.get(consumed.min(header.len())..).unwrap_or(&[]);
      let body_skip = consumed.saturating_sub(header.len());
      let body_rem = body.get(body_skip.min(body.len())..).unwrap_or(&[]);
      Some(Transmit::with_segments(
        slot.kind,
        [hdr_rem, body_rem],
        2,
        slot.fin,
      ))
    }
    None => {
      let rem = header.get(consumed.min(header.len())..).unwrap_or(&[]);
      Some(Transmit::new(slot.kind, rem, slot.fin))
    }
  }
}

#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
fn transmit_for_slot<'a>(
  slot: &'a TxMeta,
  header: &'a [u8],
  consumed: usize,
) -> Option<Transmit<'a>> {
  let rem = header.get(consumed.min(header.len())..).unwrap_or(&[]);
  Some(Transmit::new(slot.kind, rem, slot.fin))
}

/// An error enqueuing a transmit: the ring was full, or the fill closure failed.
pub(crate) enum TxError<E> {
  /// No free transmit slot.
  Full,
  /// The fill closure (frame writer) failed.
  Fill(E),
}
