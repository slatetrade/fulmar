//! RFC 9114 §4.6 / §6.2.2 / §7.2.3 / §7.2.5 / §7.2.7 HTTP/3 Server Push
//! state tracker.
//!
//! Tracks `MAX_PUSH_ID`, promised Push IDs (with order-sensitive field-section
//! fingerprints for RFC 9114 §7.2.5 duplicate-promise consistency checks),
//! queued vs. transmitted outbound promises, cancelled Push IDs (including
//! bounded cancelled-without-stream history so cancellations release active
//! credit without losing late-stream tolerance or duplicate-ID rejection),
//! unidirectional push-stream bindings, contiguous retired push-ID compaction,
//! bounded push-owned abort/event queues with Push ID correlation surviving
//! stream closure, and the client's RFC 9114 §5.2 `GOAWAY` push-ID watermark.
//!
//! On heap tiers (`std` / `alloc` / `no-atomic`), `Connection` stores this
//! tracker lazily behind `HeapExtras`, keeping idle and `Tunnel` connections at
//! zero heap allocations when push is unused.

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
use crate::{error::H3Error, event::StreamId, validate::FieldFingerprint, varint};

/// Maximum number of unretired Push IDs tracked concurrently on heap tiers.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub const MAX_TRACKED_PUSHES: usize = 64;

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const NONE_U64: u64 = u64::MAX;

/// Upper bound on retired client Push IDs that were cancelled before any
/// server `0x01` push stream arrived (so the first late `0x01` gets
/// `STOP_SENDING(H3_REQUEST_CANCELLED)` while a second gets `H3_ID_ERROR`,
/// without blocking client `MAX_PUSH_ID` credit replenishment).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const MAX_CANCELLED_AWAITING_STREAM: usize = MAX_TRACKED_PUSHES * 4;

/// Pending push-stream abort signal owned by [`PushTracker`] so cancelling up
/// to `MAX_TRACKED_PUSHES` active pushes in a single control-stream read never
/// overflows the 4-slot inline `PendingResets` channel.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) struct PendingPushAbort {
  pub(crate) id: StreamId,
  /// `true` for client `STOP_SENDING(H3_REQUEST_CANCELLED)` on an inbound uni
  /// push stream; `false` for server `RESET_STREAM(H3_REQUEST_CANCELLED)` on
  /// an outbound uni push stream.
  pub(crate) is_stop: bool,
}

/// Guaranteed-delivery push lifecycle notification queued in [`PushTracker`].
/// Preserves the `(StreamId, push_id)` correlation through event delivery even
/// if the push stream finishes, resets, or cancels before `poll_event()` runs,
/// while keeping public `Event` within its 16-byte size budget.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum PendingPushEvent {
  PushStream { stream_id: StreamId, push_id: u64 },
  CancelPush(u64),
}

/// Lifecycle state of one unretired tracked Push ID.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy)]
struct PushSlot {
  /// Push ID (`NONE_U64` = unoccupied slot).
  push_id: u64,
  /// Bound server-initiated unidirectional push stream ID (`NONE_U64` = none active/in-flight).
  stream_id: u64,
  /// Fingerprint of the promised request field section (valid when `promised`).
  fingerprint: FieldFingerprint,
  /// Client: at least one `PUSH_PROMISE` was received; server: at least one
  /// `PUSH_PROMISE` is queued or transmitted on wire.
  promised: bool,
  /// Server only: at least one `PUSH_PROMISE` for `push_id` has finished
  /// transmitting to QUIC (distinct from still-queued promises that a request
  /// stream reset can discard before transmission).
  tx_promised: bool,
  /// Server only: number of `PUSH_PROMISE` frames for `push_id` currently
  /// queued in `TxRing` awaiting transmission.
  queued_promises: u16,
  /// Whether a `0x01` push stream has been opened for `push_id` (at most once per RFC 9114 §6.2.2).
  stream_opened: bool,
  /// Server only: whether any byte of the opened push stream's preamble left
  /// `TxRing` (distinguishes an unstarted withdrawn push stream from one that
  /// already sent bytes on QUIC).
  stream_started_on_wire: bool,
  /// Whether the opened push stream has completed (client FIN/reset, server FIN flushed, or aborted).
  stream_done: bool,
  /// Whether `push_id` was cancelled via `CANCEL_PUSH` (sent or received) or
  /// rejected post-GOAWAY.
  cancelled: bool,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl PushSlot {
  const EMPTY: Self = Self {
    push_id: NONE_U64,
    stream_id: NONE_U64,
    fingerprint: FieldFingerprint::new(),
    promised: false,
    tx_promised: false,
    queued_promises: 0,
    stream_opened: false,
    stream_started_on_wire: false,
    stream_done: false,
    cancelled: false,
  };

  #[inline]
  const fn is_empty(&self) -> bool {
    self.push_id == NONE_U64
  }
}

/// Outcome of recording a client-side inbound `PUSH_PROMISE` or server-side
/// outbound `PUSH_PROMISE`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) enum PromiseOutcome {
  /// Valid promise recorded (or consistent duplicate); deliver/send it.
  Accepted,
  /// Push ID was already cancelled or consumed and retired; promise is
  /// syntactically valid and should be ignored without delivering.
  AlreadyCancelled,
}

/// Outcome of recording an inbound server-initiated push stream (`0x01`).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) enum PushStreamOutcome {
  /// Valid live push stream bound to `push_id`.
  Opened,
  /// Push ID was already cancelled via `CANCEL_PUSH` or rejected post-GOAWAY;
  /// send `STOP_SENDING` and ignore the stream body.
  AlreadyCancelled,
}

/// Outcome of marking a Push ID cancelled via `CANCEL_PUSH`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) struct CancelOutcome {
  /// Active or unflushed push stream bound to `push_id` that must be purged
  /// and aborted, if any.
  pub(crate) bound_stream: Option<StreamId>,
  /// Whether `push_id` newly transitioned to cancelled (suppresses duplicate
  /// `Event::CancelPush` notifications on repeated `CANCEL_PUSH` frames).
  pub(crate) newly_cancelled: bool,
}

/// Outcome when purging an uncompleted queued outbound `PUSH_PROMISE` on a
/// reset request stream leaves a Push ID with zero remaining promises.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) struct OrphanedPush {
  pub(crate) push_id: u64,
  pub(crate) bound_stream: Option<StreamId>,
}

/// Bounded RFC 9114 Server Push tracker owned by `Connection` (`General` mode).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) struct PushTracker {
  /// Client: maximum Push ID queued via `set_max_push_id` (`NONE_U64` means disabled),
  /// used for monotonic API validation and `local_max_push_id()`.
  queued_local_max_push_id: u64,
  /// Client: maximum Push ID whose `MAX_PUSH_ID` frame has completed
  /// transmission on QUIC (`NONE_U64` means not yet advertised), used for all
  /// inbound peer validation per RFC 9114 §4.6.
  local_max_push_id: u64,
  /// Server: maximum Push ID received from client's `MAX_PUSH_ID` frames (`NONE_U64` means none).
  peer_max_push_id: u64,
  /// Client: smallest Push ID strictly above every accepted promise/push stream
  /// (carried by RFC 9114 §5.2 client `GOAWAY`). `0` when push is unused.
  client_goaway_bound: u64,
  /// True if `client_goaway_bound` overflowed past `varint::MAX` (push ID `2^62 - 1` used).
  push_ids_spent: bool,
  /// Fair-scheduling toggle alternating `pending_aborts` with inline resets.
  prefer_push_abort: bool,
  /// Contiguous retired watermark: every Push ID `< retired_below` has completed
  /// or been cancelled and compacted out of `slots`.
  retired_below: u64,
  slots: [PushSlot; MAX_TRACKED_PUSHES],
  /// Client only: FIFO of queued (not-yet-transmitted) `MAX_PUSH_ID` values
  /// matching `TxRing` slots tagged `is_max_push_id`.
  queued_max_push_ids: std::collections::VecDeque<u64>,
  /// Client only: bounded sorted non-overlapping inclusive ranges `(start, end)`
  /// of Push IDs `< retired_below` cancelled before any `0x01` push stream
  /// arrived, allowing unlimited sequential cancellations while keeping the
  /// first late `0x01` -> `STOP_SENDING(H3_REQUEST_CANCELLED)` and a second ->
  /// `H3_ID_ERROR`.
  cancelled_awaiting_stream: std::collections::VecDeque<(u64, u64)>,
  /// Server only: FIFO of queued (not-yet-transmitted) outbound `PUSH_PROMISE`
  /// transmits `(push_id, request_stream)` matching `TxRing` slots tagged
  /// `is_push_promise`.
  queued_promises: std::collections::VecDeque<(u64, StreamId)>,
  /// Push-owned FIFO of pending push-stream aborts (`STOP_SENDING` / `RESET_STREAM`),
  /// deduplicated by `StreamId` and drained by `Connection::poll_transmit`.
  pending_aborts: std::collections::VecDeque<PendingPushAbort>,
  /// Guaranteed-delivery FIFO of push lifecycle events (`PushStream`, `CancelPush`),
  /// bounded via compaction/credit backpressure and drained by `Connection::poll_event`.
  pending_events: std::collections::VecDeque<PendingPushEvent>,
  /// Bounded correlation ring preserving `(stream_id, push_id)` for push streams
  /// that already closed BEFORE `poll_event()` delivered their `Event::PushStream`,
  /// so drivers calling `push_id_of(stream_id)` after draining `poll_event()` can
  /// still recover the Push ID.
  closed_polled_push_ids: std::collections::VecDeque<(StreamId, u64)>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl PushTracker {
  /// Fresh tracker with server push disabled (no `MAX_PUSH_ID` set).
  pub(crate) fn new() -> Self {
    Self {
      queued_local_max_push_id: NONE_U64,
      local_max_push_id: NONE_U64,
      peer_max_push_id: NONE_U64,
      client_goaway_bound: 0,
      push_ids_spent: false,
      prefer_push_abort: false,
      retired_below: 0,
      slots: [PushSlot::EMPTY; MAX_TRACKED_PUSHES],
      queued_max_push_ids: std::collections::VecDeque::new(),
      cancelled_awaiting_stream: std::collections::VecDeque::new(),
      queued_promises: std::collections::VecDeque::new(),
      pending_aborts: std::collections::VecDeque::new(),
      pending_events: std::collections::VecDeque::new(),
      closed_polled_push_ids: std::collections::VecDeque::new(),
    }
  }

  /// Client's queued/requested `MAX_PUSH_ID`, or `None` if push has not been enabled.
  #[inline]
  pub(crate) const fn queued_local_max_push_id(&self) -> Option<u64> {
    if self.queued_local_max_push_id == NONE_U64 {
      None
    } else {
      Some(self.queued_local_max_push_id)
    }
  }

  /// Client's transmitted/advertised `MAX_PUSH_ID`, or `None` until the first
  /// `MAX_PUSH_ID` frame completes transmission on QUIC.
  #[inline]
  pub(crate) const fn local_max_push_id(&self) -> Option<u64> {
    if self.local_max_push_id == NONE_U64 {
      None
    } else {
      Some(self.local_max_push_id)
    }
  }

  /// Server's peer-advertised `MAX_PUSH_ID`, or `None` if client has not sent one.
  #[inline]
  pub(crate) const fn peer_max_push_id(&self) -> Option<u64> {
    if self.peer_max_push_id == NONE_U64 {
      None
    } else {
      Some(self.peer_max_push_id)
    }
  }

  /// Contiguous retired Push ID watermark (all Push IDs `< retired_below` have
  /// completed or been cancelled and compacted out of `slots`).
  #[inline]
  pub(crate) const fn retired_below(&self) -> u64 {
    self.retired_below
  }

  /// Whether undrained push lifecycle events or push aborts have reached their
  /// backpressure threshold (`MAX_TRACKED_PUSHES`), pausing slot retirement and
  /// credit expansion until the driver drains `poll_event()` / `poll_transmit()`.
  #[inline]
  fn queues_backpressured(&self) -> bool {
    self.pending_events.len() >= MAX_TRACKED_PUSHES
      || self.pending_aborts.len() >= MAX_TRACKED_PUSHES
  }

  /// Client: validates a candidate `MAX_PUSH_ID` before putting it on the wire:
  /// enforces 62-bit varint range, RFC 9114 §7.2.7 monotonicity (`new_max >= prev`),
  /// undrained event/abort backpressure, and guarantees every admitted unretired
  /// Push ID in `[retired_below..=new_max]` fits within [`MAX_TRACKED_PUSHES`].
  pub(crate) fn check_local_max_push_id(&self, new_max: u64) -> Result<(), H3Error> {
    if new_max > varint::MAX {
      return Err(H3Error::IdError);
    }
    if self.queued_local_max_push_id != NONE_U64 && new_max < self.queued_local_max_push_id {
      return Err(H3Error::IdError);
    }
    if self.queues_backpressured() {
      return Err(H3Error::ExcessiveLoad);
    }
    let window = u64::try_from(MAX_TRACKED_PUSHES).unwrap_or(u64::MAX);
    if new_max >= self.retired_below.saturating_add(window) {
      return Err(H3Error::ExcessiveLoad);
    }
    Ok(())
  }

  /// Client: records a newly queued `MAX_PUSH_ID` transmit. Monotonic API checks
  /// advance immediately, while inbound credit (`local_max_push_id`) advances
  /// only when [`ack_queued_max_push_id`](Self::ack_queued_max_push_id) runs on
  /// transmit completion.
  pub(crate) fn queue_local_max_push_id(&mut self, new_max: u64) -> Result<(), H3Error> {
    self.check_local_max_push_id(new_max)?;
    self.queued_local_max_push_id = new_max;
    self.queued_max_push_ids.push_back(new_max);
    Ok(())
  }

  /// Client: advances the transmitted/advertised `local_max_push_id` once the
  /// oldest queued `MAX_PUSH_ID` frame finishes writing to QUIC.
  pub(crate) fn ack_queued_max_push_id(&mut self) {
    let Some(val) = self.queued_max_push_ids.pop_front() else {
      return;
    };
    if self.local_max_push_id == NONE_U64 || val > self.local_max_push_id {
      self.local_max_push_id = val;
    }
  }

  /// Client test helper: sets both queued and advertised `MAX_PUSH_ID` immediately.
  #[cfg(test)]
  pub(crate) fn set_local_max_push_id(&mut self, new_max: u64) -> Result<(), H3Error> {
    self.queue_local_max_push_id(new_max)?;
    self.ack_queued_max_push_id();
    Ok(())
  }

  /// Server: records an inbound `MAX_PUSH_ID`, enforcing RFC 9114 §7.2.7
  /// monotonicity (`new_max >= prev`) and returning `true` if the value changed
  /// (or was set for the first time).
  pub(crate) fn accept_peer_max_push_id(&mut self, new_max: u64) -> Result<bool, H3Error> {
    if new_max > varint::MAX {
      return Err(H3Error::IdError);
    }
    if self.peer_max_push_id != NONE_U64 {
      if new_max < self.peer_max_push_id {
        return Err(H3Error::IdError);
      }
      if new_max == self.peer_max_push_id {
        return Ok(false);
      }
    }
    self.peer_max_push_id = new_max;
    Ok(true)
  }

  /// Client's RFC 9114 §5.2 `GOAWAY` push ID (or `None` if `2^62 - 1` was
  /// already accepted and no larger varint push ID exists).
  #[inline]
  pub(crate) const fn client_goaway_id(&self) -> Option<u64> {
    if self.push_ids_spent {
      None
    } else {
      Some(self.client_goaway_bound)
    }
  }

  /// Advances `client_goaway_bound` past `push_id` (for accepted client pushes).
  fn note_client_accepted(&mut self, push_id: u64) {
    match push_id.checked_add(1) {
      Some(next) if next <= varint::MAX => {
        if next > self.client_goaway_bound {
          self.client_goaway_bound = next;
        }
      }
      _ => self.push_ids_spent = true,
    }
  }

  fn find_slot(&self, push_id: u64) -> Option<usize> {
    self.slots.iter().position(|s| s.push_id == push_id)
  }

  fn find_or_alloc_slot(&mut self, push_id: u64) -> Result<usize, H3Error> {
    if let Some(idx) = self.find_slot(push_id) {
      return Ok(idx);
    }
    if let Some(idx) = self.slots.iter().position(PushSlot::is_empty) {
      if let Some(slot) = self.slots.get_mut(idx) {
        *slot = PushSlot::EMPTY;
        slot.push_id = push_id;
      }
      return Ok(idx);
    }
    Err(H3Error::ExcessiveLoad)
  }

  /// Compacts contiguous completed or cancelled slots starting at `retired_below`
  /// so long-lived connections can replenish `MAX_PUSH_ID` credit indefinitely
  /// while preserving duplicate-stream rejection, delayed first-promise delivery,
  /// late-stream tolerance after cancellation, and bounded event/abort queues.
  fn compact_retired(&mut self, is_client: bool) {
    if self.queues_backpressured() {
      return;
    }
    loop {
      let target = self.retired_below;
      let Some(idx) = self.find_slot(target) else {
        break;
      };
      let Some(slot) = self.slots.get(idx).copied() else {
        break;
      };
      if is_client {
        // Case A: completed push whose first PUSH_PROMISE has arrived and whose
        // push stream has opened and finished (never drops a delayed first
        // PUSH_PROMISE that arrives after the push stream's FIN!).
        let completed_with_promise =
          slot.promised && slot.stream_opened && slot.stream_done && slot.stream_id == NONE_U64;
        // Case B: cancelled (or post-GOAWAY rejected) push with no active stream.
        let cancelled_done = slot.cancelled && slot.stream_id == NONE_U64;
        if !completed_with_promise && !cancelled_done {
          break;
        }
        // If cancelled BEFORE any `0x01` push stream arrived, coalesce `target`
        // into the bounded sorted range set `cancelled_awaiting_stream` so
        // unlimited sequential cancellations replenish credit while keeping 1st
        // late `0x01` -> STOP_SENDING and 2nd -> H3_ID_ERROR.
        if cancelled_done && !slot.stream_opened {
          if let Some((_, last_end)) = self.cancelled_awaiting_stream.back_mut()
            && last_end.checked_add(1) == Some(target)
          {
            *last_end = target;
          } else {
            if self.cancelled_awaiting_stream.len() >= MAX_CANCELLED_AWAITING_STREAM {
              break;
            }
            self.cancelled_awaiting_stream.push_back((target, target));
          }
        }
      } else {
        // Server retires a push once no queued promises remain for it, no
        // active/unflushed stream remains, and either a wire-promised stream
        // completed or the push was cancelled (including cancelling a queued
        // promise whose request stream later reset before transmission).
        let server_done = slot.queued_promises == 0
          && slot.stream_id == NONE_U64
          && ((slot.tx_promised && slot.stream_opened && slot.stream_done) || slot.cancelled);
        if !server_done {
          break;
        }
      }
      if let Some(s) = self.slots.get_mut(idx) {
        *s = PushSlot::EMPTY;
      }
      self.retired_below = target.saturating_add(1);
    }
  }

  /// Records a client-side inbound `PUSH_PROMISE` for `push_id` with validated
  /// header fingerprint `fp`.
  ///
  /// - Enforces `push_id <= local_max_push_id` (`H3Error::IdError`).
  /// - If `push_id` was already consumed/cancelled and retired, ignores the late
  ///   promise per RFC 9114 §7.2.5 (`AlreadyCancelled`).
  /// - If `push_id` was already promised earlier, verifies `fp` matches per
  ///   RFC 9114 §7.2.5 (`H3Error::GeneralProtocol` on mismatch).
  /// - Re-runs compaction so a delayed first promise arriving after its push
  ///   stream FINs is delivered AND then immediately frees its slot.
  pub(crate) fn record_client_promise(
    &mut self,
    push_id: u64,
    fp: FieldFingerprint,
  ) -> Result<PromiseOutcome, H3Error> {
    let Some(max_id) = self.local_max_push_id() else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id {
      return Err(H3Error::IdError);
    }
    if push_id < self.retired_below {
      return Ok(PromiseOutcome::AlreadyCancelled);
    }
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.promised {
      if slot.fingerprint != fp {
        return Err(H3Error::GeneralProtocol);
      }
    } else {
      slot.promised = true;
      slot.fingerprint = fp;
    }
    let cancelled = slot.cancelled;
    self.note_client_accepted(push_id);
    self.compact_retired(true);
    Ok(if cancelled {
      PromiseOutcome::AlreadyCancelled
    } else {
      PromiseOutcome::Accepted
    })
  }

  /// Records a newly queued server-side outbound `PUSH_PROMISE` on
  /// `request_stream` for `push_id`. The promise transitions to `tx_promised`
  /// only once `TxRing` finishes writing it to QUIC; if `request_stream` is
  /// reset before transmission, `purge_queued_promise` rolls it back cleanly.
  pub(crate) fn queue_server_promise(
    &mut self,
    request_stream: StreamId,
    push_id: u64,
    fp: FieldFingerprint,
  ) -> Result<(), H3Error> {
    let Some(max_id) = self.peer_max_push_id() else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id || push_id < self.retired_below {
      return Err(H3Error::IdError);
    }
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.promised {
      if slot.fingerprint != fp {
        return Err(H3Error::GeneralProtocol);
      }
    } else {
      slot.promised = true;
      slot.fingerprint = fp;
    }
    slot.queued_promises = slot.queued_promises.saturating_add(1);
    self.queued_promises.push_back((push_id, request_stream));
    Ok(())
  }

  /// Marks the oldest queued outbound `PUSH_PROMISE` on `request_stream` as
  /// fully transmitted to QUIC (`tx_promised = true`).
  pub(crate) fn ack_queued_promise(&mut self, request_stream: StreamId) {
    let Some(pos) = self
      .queued_promises
      .iter()
      .position(|&(_, sid)| sid == request_stream)
    else {
      return;
    };
    let Some((push_id, _)) = self.queued_promises.remove(pos) else {
      return;
    };
    if let Some(idx) = self.find_slot(push_id)
      && let Some(slot) = self.slots.get_mut(idx)
    {
      slot.queued_promises = slot.queued_promises.saturating_sub(1);
      slot.tx_promised = true;
      self.compact_retired(false);
    }
  }

  /// Removes the newest uncompleted queued outbound `PUSH_PROMISE` on
  /// `request_stream` after `TxRing::purge_stream(request_stream)` discarded it
  /// before transmission. If no transmitted or remaining queued promise exists
  /// for that Push ID, invalidates its promised state and returns an
  /// [`OrphanedPush`] so the connection can withdraw any dependent push stream.
  pub(crate) fn purge_queued_promise(&mut self, request_stream: StreamId) -> Option<OrphanedPush> {
    let pos = self
      .queued_promises
      .iter()
      .rposition(|&(_, sid)| sid == request_stream)?;
    let (push_id, _) = self.queued_promises.remove(pos)?;
    let idx = self.find_slot(push_id)?;
    let slot = self.slots.get_mut(idx)?;
    slot.queued_promises = slot.queued_promises.saturating_sub(1);
    if !slot.tx_promised && slot.queued_promises == 0 {
      slot.promised = false;
      let bound_stream = if slot.stream_id == NONE_U64 {
        None
      } else {
        Some(StreamId::new(slot.stream_id))
      };
      if bound_stream.is_none() {
        if slot.cancelled {
          self.compact_retired(false);
        } else if !slot.stream_started_on_wire {
          *slot = PushSlot::EMPTY;
        } else {
          slot.cancelled = true;
          slot.stream_done = true;
          self.compact_retired(false);
        }
      }
      return Some(OrphanedPush {
        push_id,
        bound_stream,
      });
    }
    self.compact_retired(false);
    None
  }

  /// Finalizes withdrawal of a dependent server push stream after its sole
  /// queued `PUSH_PROMISE` was discarded before transmission.
  ///
  /// - If `preamble_unstarted` is `true` (zero bytes of the push stream left
  ///   `TxRing`), resets `stream_opened` and either frees the slot completely
  ///   or compacts it if already cancelled.
  /// - Otherwise some bytes already reached QUIC: marks the stream done and
  ///   cancelled and compacts contiguous retired slots.
  pub(crate) fn finish_orphaned_push_stream(&mut self, push_id: u64, preamble_unstarted: bool) {
    let Some(idx) = self.find_slot(push_id) else {
      return;
    };
    let Some(slot) = self.slots.get_mut(idx) else {
      return;
    };
    slot.stream_id = NONE_U64;
    if preamble_unstarted {
      slot.stream_opened = false;
      slot.stream_done = false;
      if !slot.promised && !slot.tx_promised {
        if slot.cancelled {
          self.compact_retired(false);
        } else {
          *slot = PushSlot::EMPTY;
        }
      }
    } else {
      slot.stream_started_on_wire = true;
      slot.stream_done = true;
      slot.cancelled = true;
      self.compact_retired(false);
    }
  }

  /// Client: records an inbound server-initiated push stream (`0x01`) for
  /// `push_id` on `stream_id`.
  ///
  /// - Always checks `push_id <= local_max_push_id` and duplicate `0x01`
  ///   stream uniqueness (`H3Error::IdError`, RFC 9114 §6.2.2) BEFORE applying
  ///   post-GOAWAY rejection (`accepted == false`), so two post-GOAWAY push
  ///   streams with the same Push ID still fail with `H3_ID_ERROR`.
  /// - When `accepted == false` (post-GOAWAY), does NOT advance
  ///   `client_goaway_bound` and returns `Ok(PushStreamOutcome::AlreadyCancelled)`.
  /// - For a retired ID `< retired_below`: if it is present in
  ///   `cancelled_awaiting_stream` (first late `0x01` after cancellation),
  ///   removes it and returns `Ok(PushStreamOutcome::AlreadyCancelled)`;
  ///   otherwise returns `Err(H3Error::IdError)` (duplicate stream).
  pub(crate) fn record_client_push_stream(
    &mut self,
    push_id: u64,
    stream_id: StreamId,
    accepted: bool,
  ) -> Result<PushStreamOutcome, H3Error> {
    let Some(max_id) = self.local_max_push_id() else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id {
      return Err(H3Error::IdError);
    }
    if push_id < self.retired_below {
      if let Some(pos) = self
        .cancelled_awaiting_stream
        .iter()
        .position(|&(s, e)| push_id >= s && push_id <= e)
      {
        let Some(&(s, e)) = self.cancelled_awaiting_stream.get(pos) else {
          return Err(H3Error::IdError);
        };
        if s == e {
          let _ = self.cancelled_awaiting_stream.remove(pos);
        } else if push_id == s {
          if let Some(range) = self.cancelled_awaiting_stream.get_mut(pos) {
            range.0 = s.saturating_add(1);
          }
        } else if push_id == e {
          if let Some(range) = self.cancelled_awaiting_stream.get_mut(pos) {
            range.1 = e.saturating_sub(1);
          }
        } else {
          if self.cancelled_awaiting_stream.len() >= MAX_CANCELLED_AWAITING_STREAM {
            return Err(H3Error::ExcessiveLoad);
          }
          if let Some(range) = self.cancelled_awaiting_stream.get_mut(pos) {
            range.1 = push_id.saturating_sub(1);
          }
          self
            .cancelled_awaiting_stream
            .insert(pos.saturating_add(1), (push_id.saturating_add(1), e));
        }
        return Ok(PushStreamOutcome::AlreadyCancelled);
      }
      return Err(H3Error::IdError);
    }
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.stream_opened {
      return Err(H3Error::IdError);
    }
    slot.stream_opened = true;
    if !accepted {
      // Post-GOAWAY push stream: mark opened+done+cancelled so a duplicate
      // stream with the same Push ID fails H3_ID_ERROR without advancing
      // `client_goaway_bound`.
      slot.stream_done = true;
      slot.cancelled = true;
      self.compact_retired(true);
      return Ok(PushStreamOutcome::AlreadyCancelled);
    }
    let cancelled = slot.cancelled;
    if cancelled {
      slot.stream_done = true;
    } else {
      slot.stream_done = false;
      slot.stream_id = stream_id.get();
    }
    self.note_client_accepted(push_id);
    if cancelled {
      self.compact_retired(true);
      Ok(PushStreamOutcome::AlreadyCancelled)
    } else {
      Ok(PushStreamOutcome::Opened)
    }
  }

  /// Server: binds an outbound unidirectional push stream (`stream_id`) to an
  /// existing uncancelled promised `push_id` (RFC 9114 §4.6 / §6.2.2).
  pub(crate) fn record_server_push_stream(
    &mut self,
    push_id: u64,
    stream_id: StreamId,
  ) -> Result<PushStreamOutcome, H3Error> {
    let Some(max_id) = self.peer_max_push_id() else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id || push_id < self.retired_below {
      return Err(H3Error::IdError);
    }
    let Some(idx) = self.find_slot(push_id) else {
      return Err(H3Error::IdError);
    };
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::IdError);
    };
    if !slot.promised || slot.stream_opened {
      return Err(H3Error::IdError);
    }
    if slot.cancelled {
      return Ok(PushStreamOutcome::AlreadyCancelled);
    }
    slot.stream_opened = true;
    slot.stream_done = false;
    slot.stream_id = stream_id.get();
    Ok(PushStreamOutcome::Opened)
  }

  /// Marks `push_id` cancelled (sent or received `CANCEL_PUSH`, RFC 9114 §7.2.3).
  ///
  /// - Enforces `push_id <= limit` (`H3Error::IdError`).
  /// - When `require_wire_promised` is `true` (inbound server `CANCEL_PUSH` per
  ///   RFC 9114 §7.2.3), requires a promise that actually reached QUIC (`tx_promised`)
  ///   or was already retired; when `require_local_promised` is `true` (outbound
  ///   server or client `cancel_push`), requires a known/queued promise.
  /// - Returns any bound active or unflushed push [`StreamId`] that the caller
  ///   must purge and abort, plus whether `push_id` newly became cancelled.
  pub(crate) fn mark_cancelled(
    &mut self,
    is_client: bool,
    push_id: u64,
    require_wire_promised: bool,
    require_local_promised: bool,
  ) -> Result<CancelOutcome, H3Error> {
    let limit = if is_client {
      self.local_max_push_id()
    } else {
      self.peer_max_push_id()
    };
    let Some(max_id) = limit else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id {
      return Err(H3Error::IdError);
    }
    if push_id < self.retired_below {
      return Ok(CancelOutcome {
        bound_stream: None,
        newly_cancelled: false,
      });
    }
    if require_wire_promised {
      let ok = self
        .find_slot(push_id)
        .and_then(|i| self.slots.get(i))
        .is_some_and(|s| s.tx_promised);
      if !ok {
        return Err(H3Error::IdError);
      }
    } else if require_local_promised {
      let ok = self
        .find_slot(push_id)
        .and_then(|i| self.slots.get(i))
        .is_some_and(|s| {
          if is_client {
            s.promised || s.stream_opened
          } else {
            s.promised
          }
        });
      if !ok {
        return Err(H3Error::IdError);
      }
    }
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    let newly_cancelled = !slot.cancelled;
    slot.cancelled = true;
    let bound_stream = if slot.stream_id == NONE_U64 {
      None
    } else {
      let sid = StreamId::new(slot.stream_id);
      slot.stream_id = NONE_U64;
      slot.stream_done = true;
      Some(sid)
    };
    self.compact_retired(is_client);
    Ok(CancelOutcome {
      bound_stream,
      newly_cancelled,
    })
  }

  /// Whether `push_id` is currently marked cancelled.
  pub(crate) fn is_cancelled(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.cancelled)
  }

  /// Whether `push_id` has an active unretired promise slot (queued or transmitted).
  pub(crate) fn is_promised(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.promised)
  }

  /// Whether `push_id` has been transmitted as a `PUSH_PROMISE` on the wire by
  /// this server (including already-retired historical Push IDs `< retired_below`).
  /// Used to validate inbound client `CANCEL_PUSH` and push `PRIORITY_UPDATE`.
  pub(crate) fn was_promised_on_wire(&self, push_id: u64) -> bool {
    push_id < self.retired_below
      || self
        .find_slot(push_id)
        .and_then(|i| self.slots.get(i))
        .is_some_and(|s| s.tx_promised)
  }

  /// Whether `push_id` has a local promise (queued, transmitted, or retired) on
  /// this server (used for outbound server `cancel_push`).
  pub(crate) fn was_promised_locally(&self, push_id: u64) -> bool {
    push_id < self.retired_below || self.is_promised(push_id)
  }

  /// Whether `push_id` is known to the client (promised, push-stream opened, or
  /// already completed and retired).
  pub(crate) fn was_known_to_client(&self, push_id: u64) -> bool {
    push_id < self.retired_below || self.is_promised(push_id) || self.is_stream_opened(push_id)
  }

  /// Whether a push stream (`0x01`) has already been opened for `push_id`.
  pub(crate) fn is_stream_opened(&self, push_id: u64) -> bool {
    push_id < self.retired_below
      || self
        .find_slot(push_id)
        .and_then(|i| self.slots.get(i))
        .is_some_and(|s| s.stream_opened)
  }

  /// Checks whether recording a promise `(push_id, fp)` will succeed without
  /// mutating state (used before committing an outbound `PUSH_PROMISE` slot).
  pub(crate) fn check_server_promise_fit(
    &self,
    push_id: u64,
    fp: FieldFingerprint,
  ) -> Result<(), H3Error> {
    let Some(max_id) = self.peer_max_push_id() else {
      return Err(H3Error::IdError);
    };
    if push_id > max_id || push_id < self.retired_below {
      return Err(H3Error::IdError);
    }
    if let Some(idx) = self.find_slot(push_id)
      && let Some(slot) = self.slots.get(idx)
    {
      if slot.promised && slot.fingerprint != fp {
        return Err(H3Error::GeneralProtocol);
      }
      return Ok(());
    }
    if self.slots.iter().any(PushSlot::is_empty) {
      Ok(())
    } else {
      Err(H3Error::ExcessiveLoad)
    }
  }

  /// Looks up the Push ID bound to an active/unflushed push stream `stream_id`,
  /// or preserved across closure for an undelivered or recently polled
  /// `Event::PushStream(stream_id)`.
  pub(crate) fn push_id_of(&self, stream_id: StreamId) -> Option<u64> {
    let raw = stream_id.get();
    if let Some(slot) = self
      .slots
      .iter()
      .find(|s| !s.is_empty() && s.stream_id == raw)
    {
      return Some(slot.push_id);
    }
    if let Some(pid) = self.pending_events.iter().find_map(|ev| match *ev {
      PendingPushEvent::PushStream {
        stream_id: sid,
        push_id,
      } if sid == stream_id => Some(push_id),
      _ => None,
    }) {
      return Some(pid);
    }
    self
      .closed_polled_push_ids
      .iter()
      .rev()
      .find_map(|&(sid, pid)| (sid == stream_id).then_some(pid))
  }

  /// Looks up the active/unflushed push stream bound to `push_id`, if any.
  pub(crate) fn stream_of(&self, push_id: u64) -> Option<StreamId> {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .filter(|s| s.stream_id != NONE_U64)
      .map(|s| StreamId::new(s.stream_id))
  }

  /// Clears the active stream binding when a push stream finishes (client FIN /
  /// reset, or server FIN fully written to QUIC / aborted), marking the stream
  /// done and compacting contiguous retired Push IDs while retaining
  /// `stream_opened` history for RFC 9114 §6.2.2 duplicate rejection.
  #[cfg(test)]
  pub(crate) fn finish_stream_binding(&mut self, is_client: bool, stream_id: StreamId) -> bool {
    self.finish_stream_binding_with_preamble(is_client, stream_id, false)
  }

  /// Clears the active stream binding with knowledge of whether a server push
  /// stream's preamble was purged before any bytes left `TxRing`.
  pub(crate) fn finish_stream_binding_with_preamble(
    &mut self,
    is_client: bool,
    stream_id: StreamId,
    preamble_unstarted: bool,
  ) -> bool {
    let raw = stream_id.get();
    for slot in &mut self.slots {
      if !slot.is_empty() && slot.stream_id == raw {
        slot.stream_id = NONE_U64;
        if !is_client && preamble_unstarted {
          slot.stream_opened = false;
          slot.stream_done = false;
          if !slot.promised && !slot.tx_promised && !slot.cancelled {
            *slot = PushSlot::EMPTY;
            return true;
          }
        } else {
          slot.stream_done = true;
          if !is_client {
            slot.stream_started_on_wire = true;
          }
        }
        self.compact_retired(is_client);
        return true;
      }
    }
    false
  }

  /// Server: reserves abort-queue capacity before opening a new push stream so
  /// `active_push_streams + pending_aborts` stays strictly bounded by
  /// [`MAX_TRACKED_PUSHES`], preventing unbounded `pending_aborts` growth across
  /// repeated orphan-withdrawal cycles.
  pub(crate) fn can_open_server_push_stream(&self) -> bool {
    let active = self
      .slots
      .iter()
      .filter(|s| !s.is_empty() && s.stream_id != NONE_U64)
      .count();
    self.pending_aborts.len().saturating_add(active) < MAX_TRACKED_PUSHES
  }

  /// Whether at least one push-stream abort is pending in `pending_aborts`.
  #[inline]
  pub(crate) fn has_pending_aborts(&self) -> bool {
    !self.pending_aborts.is_empty()
  }

  /// Alternates priority between push-owned aborts and inline stream resets
  /// when both channels have required aborts ready, preventing starvation.
  #[inline]
  pub(crate) fn take_fair_abort_turn(&mut self) -> bool {
    let take = self.prefer_push_abort;
    self.prefer_push_abort = !self.prefer_push_abort;
    take
  }

  /// Records a push-stream abort signal in the push-owned FIFO (deduplicated by
  /// `StreamId` so cancelling all `MAX_TRACKED_PUSHES` pushes in one read never
  /// overflows `PendingResets`).
  pub(crate) fn queue_abort(&mut self, id: StreamId, is_stop: bool) {
    if self.pending_aborts.iter().any(|a| a.id == id) {
      return;
    }
    self
      .pending_aborts
      .push_back(PendingPushAbort { id, is_stop });
  }

  /// Whether `id` already has a pending push abort queued.
  pub(crate) fn has_abort_for(&self, id: StreamId) -> bool {
    self.pending_aborts.iter().any(|a| a.id == id)
  }

  /// Pops the next queued push-stream abort signal in FIFO order and resumes
  /// compaction if backpressure has cleared.
  pub(crate) fn pop_abort(&mut self, is_client: bool) -> Option<PendingPushAbort> {
    let abort = self.pending_aborts.pop_front()?;
    self.compact_retired(is_client);
    Some(abort)
  }

  /// Removes a queued client `STOP_SENDING` for `id` once the peer has already
  /// closed or reset its sending half (RFC 9000 §3.5).
  pub(crate) fn clear_stop_abort(&mut self, is_client: bool, id: StreamId) {
    let before = self.pending_aborts.len();
    self.pending_aborts.retain(|a| !(a.id == id && a.is_stop));
    if self.pending_aborts.len() < before {
      self.compact_retired(is_client);
    }
  }

  /// Enqueues a guaranteed-delivery `Event::PushStream(stream_id)` paired with
  /// its `push_id` so correlation survives stream closure before `poll_event()`.
  pub(crate) fn push_stream_event(&mut self, stream_id: StreamId, push_id: u64) {
    self
      .pending_events
      .push_back(PendingPushEvent::PushStream { stream_id, push_id });
  }

  /// Enqueues a guaranteed-delivery `Event::CancelPush(push_id)`.
  pub(crate) fn push_cancel_event(&mut self, push_id: u64) {
    self
      .pending_events
      .push_back(PendingPushEvent::CancelPush(push_id));
  }

  /// Pops the next guaranteed-delivery push lifecycle event in FIFO order. If a
  /// `PushStream` event's stream already closed before `poll_event()` ran, its
  /// `(stream_id, push_id)` pair is retained in `closed_polled_push_ids` so the
  /// caller's `push_id_of(stream_id)` lookup still succeeds.
  pub(crate) fn pop_event(&mut self, is_client: bool) -> Option<crate::event::Event> {
    let ev = self.pending_events.pop_front()?;
    self.compact_retired(is_client);
    match ev {
      PendingPushEvent::PushStream { stream_id, push_id } => {
        let raw = stream_id.get();
        let still_active = self
          .slots
          .iter()
          .any(|s| !s.is_empty() && s.stream_id == raw);
        if !still_active {
          if self.closed_polled_push_ids.len() >= MAX_TRACKED_PUSHES {
            let _ = self.closed_polled_push_ids.pop_front();
          }
          self.closed_polled_push_ids.push_back((stream_id, push_id));
        }
        Some(crate::event::Event::PushStream(stream_id))
      }
      PendingPushEvent::CancelPush(pid) => Some(crate::event::Event::CancelPush(pid)),
    }
  }

  /// Clears queued aborts, events, and pending transmit queues when the
  /// connection enters `Failed`.
  pub(crate) fn clear_queues(&mut self) {
    self.queued_max_push_ids.clear();
    self.queued_promises.clear();
    self.pending_aborts.clear();
    self.pending_events.clear();
    self.closed_polled_push_ids.clear();
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc", feature = "no-atomic")))]
mod tests;
