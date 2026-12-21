//! RFC 9114 §4.6 / §6.2.2 / §7.2.3 / §7.2.5 / §7.2.7 HTTP/3 Server Push
//! state tracker.
//!
//! Tracks `MAX_PUSH_ID`, promised Push IDs (with order-sensitive field-section
//! fingerprints for RFC 9114 §7.2.5 duplicate-promise consistency checks),
//! cancelled Push IDs, unidirectional push-stream bindings, contiguous retired
//! push-ID compaction, bounded push-owned abort/event queues, and the client's
//! RFC 9114 §5.2 `GOAWAY` push-ID high-water mark.
//!
//! On heap tiers (`std` / `alloc` / `no-atomic`), `Connection` stores this
//! tracker lazily behind `HeapExtras`, keeping idle and `Tunnel` connections at
//! zero heap allocations when push is unused.

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
use crate::{error::H3Error, event::StreamId, validate::FieldFingerprint, varint};

/// Maximum number of unretired Push IDs tracked concurrently on heap tiers.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub const MAX_TRACKED_PUSHES: usize = 64;

/// Maximum number of tracked Push IDs on the bare `no_std` tier.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
pub const MAX_TRACKED_PUSHES: usize = 2;

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const NONE_U64: u64 = u64::MAX;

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
  /// Whether at least one `PUSH_PROMISE` frame has been observed/sent for `push_id`.
  promised: bool,
  /// Whether a `0x01` push stream has been opened for `push_id` (at most once per RFC 9114 §6.2.2).
  stream_opened: bool,
  /// Whether the opened push stream has completed (client FIN/reset, server FIN flushed, or aborted).
  stream_done: bool,
  /// Whether `push_id` was cancelled via `CANCEL_PUSH` (sent or received).
  cancelled: bool,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl PushSlot {
  const EMPTY: Self = Self {
    push_id: NONE_U64,
    stream_id: NONE_U64,
    fingerprint: FieldFingerprint::new(),
    promised: false,
    stream_opened: false,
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
  /// Push ID was already cancelled via `CANCEL_PUSH`; send `STOP_SENDING` and
  /// ignore the stream body.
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

/// Bounded RFC 9114 Server Push tracker owned by `Connection` (`General` mode).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) struct PushTracker {
  /// Client: maximum Push ID sent in our `MAX_PUSH_ID` frames (`NONE_U64` = disabled).
  local_max_push_id: u64,
  /// Server: maximum Push ID received from client's `MAX_PUSH_ID` frames (`NONE_U64` = none).
  peer_max_push_id: u64,
  /// Client: smallest Push ID strictly above every accepted promise/push stream
  /// (carried by RFC 9114 §5.2 client `GOAWAY`). `0` when push is unused.
  client_goaway_bound: u64,
  /// True if `client_goaway_bound` overflowed past `varint::MAX` (push ID `2^62 - 1` used).
  push_ids_spent: bool,
  /// Contiguous retired watermark: every Push ID `< retired_below` has completed
  /// and been compacted out of `slots`.
  retired_below: u64,
  slots: [PushSlot; MAX_TRACKED_PUSHES],
  /// Push-owned FIFO of pending push-stream aborts (`STOP_SENDING` / `RESET_STREAM`),
  /// deduplicated by `StreamId` and drained by `Connection::poll_transmit`.
  pending_aborts: std::collections::VecDeque<PendingPushAbort>,
  /// Guaranteed-delivery FIFO of push lifecycle events (`Event::PushStream`,
  /// `Event::CancelPush`), drained by `Connection::poll_event`.
  pending_events: std::collections::VecDeque<crate::event::Event>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl PushTracker {
  /// Fresh tracker with server push disabled (no `MAX_PUSH_ID` set).
  pub(crate) fn new() -> Self {
    Self {
      local_max_push_id: NONE_U64,
      peer_max_push_id: NONE_U64,
      client_goaway_bound: 0,
      push_ids_spent: false,
      retired_below: 0,
      slots: [PushSlot::EMPTY; MAX_TRACKED_PUSHES],
      pending_aborts: std::collections::VecDeque::new(),
      pending_events: std::collections::VecDeque::new(),
    }
  }

  /// Client's advertised `MAX_PUSH_ID`, or `None` if push has not been enabled.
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
  /// completed and been compacted out of `slots`).
  #[inline]
  pub(crate) const fn retired_below(&self) -> u64 {
    self.retired_below
  }

  /// Client: validates a candidate `MAX_PUSH_ID` before putting it on the wire:
  /// enforces 62-bit varint range, RFC 9114 §7.2.7 monotonicity (`new_max >= prev`),
  /// and guarantees every admitted unretired Push ID in `[retired_below..=new_max]`
  /// fits within [`MAX_TRACKED_PUSHES`].
  pub(crate) fn check_local_max_push_id(&self, new_max: u64) -> Result<(), H3Error> {
    if new_max > varint::MAX {
      return Err(H3Error::IdError);
    }
    if self.local_max_push_id != NONE_U64 && new_max < self.local_max_push_id {
      return Err(H3Error::IdError);
    }
    let window = u64::try_from(MAX_TRACKED_PUSHES).unwrap_or(u64::MAX);
    if new_max >= self.retired_below.saturating_add(window) {
      return Err(H3Error::ExcessiveLoad);
    }
    Ok(())
  }

  /// Client: updates our `MAX_PUSH_ID` after `check_local_max_push_id` succeeds.
  pub(crate) fn set_local_max_push_id(&mut self, new_max: u64) -> Result<(), H3Error> {
    self.check_local_max_push_id(new_max)?;
    self.local_max_push_id = new_max;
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

  /// Compacts contiguous completed slots starting at `retired_below` so
  /// long-lived connections can process unbounded sequential pushes without
  /// exhausting `MAX_TRACKED_PUSHES` while preserving duplicate-stream and
  /// promised-ID history invariants.
  fn compact_retired(&mut self, is_client: bool) {
    loop {
      let target = self.retired_below;
      let Some(idx) = self.find_slot(target) else {
        break;
      };
      let Some(slot) = self.slots.get(idx) else {
        break;
      };
      let can_retire = if is_client {
        // Client retires a push only once its push stream has actually opened
        // and completed/aborted, guaranteeing that every `id < retired_below`
        // rejects any duplicate `0x01` stream with `H3_ID_ERROR`, while a
        // cancelled push still awaiting a possible late `0x01` retains its
        // slot to respond with `STOP_SENDING(H3_REQUEST_CANCELLED)`.
        slot.stream_opened && slot.stream_done && slot.stream_id == NONE_U64
      } else {
        // Server retires a push once promised with no active/unflushed stream
        // remaining, either after its stream FIN flushed/aborted or after it
        // was cancelled.
        slot.promised
          && slot.stream_id == NONE_U64
          && ((slot.stream_opened && slot.stream_done) || slot.cancelled)
      };
      if !can_retire {
        break;
      }
      if let Some(s) = self.slots.get_mut(idx) {
        *s = PushSlot::EMPTY;
      }
      self.retired_below = target.saturating_add(1);
    }
  }

  /// Records a `PUSH_PROMISE` for `push_id` with validated header fingerprint `fp`.
  ///
  /// - Enforces `push_id <= limit` (`local_max_push_id` on client, `peer_max_push_id`
  ///   on server), returning [`H3Error::IdError`] if out of range or push is disabled.
  /// - If `push_id` was already retired and discarded on the client, ignores
  ///   the late promise per RFC 9114 §7.2.5 (`AlreadyCancelled`); on the server
  ///   refuses reusing an already-retired push ID (`H3Error::IdError`).
  /// - If `push_id` was already promised earlier, verifies `fp` matches per
  ///   RFC 9114 §7.2.5; a mismatch returns [`H3Error::GeneralProtocol`].
  pub(crate) fn record_promise(
    &mut self,
    is_client: bool,
    push_id: u64,
    fp: FieldFingerprint,
  ) -> Result<PromiseOutcome, H3Error> {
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
      return if is_client {
        // RFC 9114 §7.2.5: client ignores a PUSH_PROMISE for an already
        // consumed and discarded push ID.
        Ok(PromiseOutcome::AlreadyCancelled)
      } else {
        Err(H3Error::IdError)
      };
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
    if is_client {
      self.note_client_accepted(push_id);
    }
    Ok(if cancelled {
      PromiseOutcome::AlreadyCancelled
    } else {
      PromiseOutcome::Accepted
    })
  }

  /// Binds a server-initiated unidirectional push stream (`stream_id`) to `push_id`.
  ///
  /// - Enforces `push_id <= limit` (`H3Error::IdError`).
  /// - On the server, requires an existing uncancelled outbound promise for
  ///   `push_id` (RFC 9114 §4.6).
  /// - Rejects duplicate push streams for the same `push_id` (`H3Error::IdError`,
  ///   RFC 9114 §6.2.2), including Push IDs already compacted into `retired_below`.
  pub(crate) fn record_push_stream(
    &mut self,
    is_client: bool,
    push_id: u64,
    stream_id: StreamId,
  ) -> Result<PushStreamOutcome, H3Error> {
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
      // Every retired push ID already had its push stream opened (client) or
      // completed/cancelled (server): opening another stream is H3_ID_ERROR.
      return Err(H3Error::IdError);
    }
    if !is_client {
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
      return Ok(PushStreamOutcome::Opened);
    }
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.stream_opened {
      return Err(H3Error::IdError);
    }
    slot.stream_opened = true;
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

  /// Marks `push_id` cancelled (sent or received `CANCEL_PUSH`, RFC 9114 §7.2.3).
  ///
  /// - Enforces `push_id <= limit` (`H3Error::IdError`).
  /// - When `require_promised` is `true` (all server inbound/outbound
  ///   cancellations per RFC 9114 §7.2.3, and client outbound cancellations),
  ///   rejects unknown / unpromised Push IDs with `H3Error::IdError`.
  /// - Returns any bound active or unflushed push [`StreamId`] that the caller
  ///   must purge and abort, plus whether `push_id` newly became cancelled.
  pub(crate) fn mark_cancelled(
    &mut self,
    is_client: bool,
    push_id: u64,
    require_promised: bool,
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
      // Already completed and compacted: valid historical push ID, no active
      // stream to abort, and suppress duplicate event emission.
      return Ok(CancelOutcome {
        bound_stream: None,
        newly_cancelled: false,
      });
    }
    if require_promised {
      let known = self
        .find_slot(push_id)
        .and_then(|i| self.slots.get(i))
        .is_some_and(|s| {
          if is_client {
            s.promised || s.stream_opened
          } else {
            s.promised
          }
        });
      if !known {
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

  /// Whether `push_id` is currently marked cancelled (or already retired on server
  /// after cancellation).
  pub(crate) fn is_cancelled(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.cancelled)
  }

  /// Whether `push_id` has an active unretired promise slot.
  pub(crate) fn is_promised(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.promised)
  }

  /// Whether `push_id` was promised on the server (including already-retired
  /// historical Push IDs `< retired_below`).
  pub(crate) fn was_promised(&self, push_id: u64) -> bool {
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
  pub(crate) fn check_promise_fit(
    &self,
    is_client: bool,
    push_id: u64,
    fp: FieldFingerprint,
  ) -> Result<(), H3Error> {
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
      return if is_client {
        Ok(())
      } else {
        Err(H3Error::IdError)
      };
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

  /// Looks up the Push ID bound to an active/unflushed push stream `stream_id`.
  pub(crate) fn push_id_of(&self, stream_id: StreamId) -> Option<u64> {
    let raw = stream_id.get();
    self
      .slots
      .iter()
      .find(|s| !s.is_empty() && s.stream_id == raw)
      .map(|s| s.push_id)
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
  pub(crate) fn finish_stream_binding(&mut self, is_client: bool, stream_id: StreamId) -> bool {
    let raw = stream_id.get();
    for slot in &mut self.slots {
      if !slot.is_empty() && slot.stream_id == raw {
        slot.stream_id = NONE_U64;
        slot.stream_done = true;
        self.compact_retired(is_client);
        return true;
      }
    }
    false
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

  /// Pops the next queued push-stream abort signal in FIFO order.
  pub(crate) fn pop_abort(&mut self) -> Option<PendingPushAbort> {
    self.pending_aborts.pop_front()
  }

  /// Removes a queued client `STOP_SENDING` for `id` once the peer has already
  /// closed or reset its sending half (RFC 9000 §3.5).
  pub(crate) fn clear_stop_abort(&mut self, id: StreamId) {
    self.pending_aborts.retain(|a| !(a.id == id && a.is_stop));
  }

  /// Enqueues a guaranteed-delivery push lifecycle event (`Event::PushStream`
  /// or `Event::CancelPush`).
  pub(crate) fn push_event(&mut self, event: crate::event::Event) {
    self.pending_events.push_back(event);
  }

  /// Pops the next guaranteed-delivery push lifecycle event in FIFO order.
  pub(crate) fn pop_event(&mut self) -> Option<crate::event::Event> {
    self.pending_events.pop_front()
  }

  /// Clears queued aborts and events when the connection enters `Failed`.
  pub(crate) fn clear_queues(&mut self) {
    self.pending_aborts.clear();
    self.pending_events.clear();
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc", feature = "no-atomic")))]
mod tests;
