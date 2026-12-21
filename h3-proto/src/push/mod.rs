//! RFC 9114 §4.6 / §6.2.2 / §7.2.3 / §7.2.5 / §7.2.7 HTTP/3 Server Push
//! state tracker.
//!
//! Tracks `MAX_PUSH_ID`, promised Push IDs (with order-sensitive field-section
//! fingerprints for RFC 9114 §7.2.5 duplicate-promise consistency checks),
//! cancelled Push IDs, unidirectional push-stream bindings, and the client's
//! RFC 9114 §5.2 `GOAWAY` push-ID high-water mark.
//!
//! On heap tiers (`std` / `alloc` / `no-atomic`), `Connection` stores this
//! tracker behind `Option<Box<PushTracker>>`, keeping idle connections at 8
//! inline bytes and zero heap allocations when push is unused.

use crate::{error::H3Error, event::StreamId, validate::FieldFingerprint, varint};

/// Maximum number of tracked Push IDs retained concurrently on heap tiers.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub const MAX_TRACKED_PUSHES: usize = 64;

/// Maximum number of tracked Push IDs retained concurrently on the bare
/// `no_std` tier (keeps `Connection` well within the 1 KiB inline stack budget).
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
pub const MAX_TRACKED_PUSHES: usize = 2;

const NONE_U64: u64 = u64::MAX;

/// Lifecycle state of one tracked Push ID.
#[derive(Clone, Copy)]
struct PushSlot {
  /// Push ID (`NONE_U64` = unoccupied slot).
  push_id: u64,
  /// Bound server-initiated unidirectional push stream ID (`NONE_U64` = none yet).
  stream_id: u64,
  /// Fingerprint of the promised request field section (valid when `promised`).
  fingerprint: FieldFingerprint,
  /// Whether at least one `PUSH_PROMISE` frame has been observed/sent for `push_id`.
  promised: bool,
  /// Whether a `0x01` push stream has been opened for `push_id` (at most once per RFC 9114 §6.2.2).
  stream_opened: bool,
  /// Whether `push_id` was cancelled via `CANCEL_PUSH` (sent or received).
  cancelled: bool,
}

impl PushSlot {
  const EMPTY: Self = Self {
    push_id: NONE_U64,
    stream_id: NONE_U64,
    fingerprint: FieldFingerprint::new(),
    promised: false,
    stream_opened: false,
    cancelled: false,
  };

  #[inline]
  const fn is_empty(&self) -> bool {
    self.push_id == NONE_U64
  }
}

/// Outcome of recording a client-side inbound `PUSH_PROMISE` or server-side
/// outbound `PUSH_PROMISE`.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) enum PromiseOutcome {
  /// Valid promise recorded (or consistent duplicate); deliver/send it.
  Accepted,
  /// Push ID was already cancelled; promise is syntactically valid and
  /// consistent, and need not open a new push stream.
  AlreadyCancelled,
}

/// Outcome of recording an inbound server-initiated push stream (`0x01`).
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) enum PushStreamOutcome {
  /// Valid live push stream bound to `push_id`.
  Opened,
  /// Push ID was already cancelled via `CANCEL_PUSH`; send `STOP_SENDING` and
  /// ignore the stream body.
  AlreadyCancelled,
}

/// Bounded RFC 9114 Server Push tracker owned by `Connection` (`General` mode).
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
  slots: [PushSlot; MAX_TRACKED_PUSHES],
}

impl PushTracker {
  /// Fresh tracker with server push disabled (no `MAX_PUSH_ID` set).
  pub(crate) const fn new() -> Self {
    Self {
      local_max_push_id: NONE_U64,
      peer_max_push_id: NONE_U64,
      client_goaway_bound: 0,
      push_ids_spent: false,
      slots: [PushSlot::EMPTY; MAX_TRACKED_PUSHES],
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

  /// Client: updates our `MAX_PUSH_ID`, enforcing RFC 9114 §7.2.7 monotonicity
  /// (`new_max >= prev`) and 62-bit varint range.
  pub(crate) fn set_local_max_push_id(&mut self, new_max: u64) -> Result<(), H3Error> {
    if new_max > varint::MAX {
      return Err(H3Error::IdError);
    }
    if self.local_max_push_id != NONE_U64 && new_max < self.local_max_push_id {
      return Err(H3Error::IdError);
    }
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

  /// Records a `PUSH_PROMISE` for `push_id` with validated header fingerprint `fp`.
  ///
  /// - Enforces `push_id <= limit` (`local_max_push_id` on client, `peer_max_push_id`
  ///   on server), returning [`H3Error::IdError`] if out of range or push is disabled.
  /// - If `push_id` was already promised earlier, verifies `fp` matches per
  ///   RFC 9114 §7.2.5; a mismatch returns [`H3Error::GeneralProtocolError`].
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
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.promised {
      if slot.fingerprint != fp {
        return Err(H3Error::GeneralProtocolError);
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
  /// - Rejects duplicate push streams for the same `push_id` (`H3Error::IdError`,
  ///   RFC 9114 §6.2.2).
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
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    if slot.stream_opened {
      return Err(H3Error::IdError);
    }
    slot.stream_opened = true;
    let cancelled = slot.cancelled;
    if !cancelled {
      slot.stream_id = stream_id.get();
    }
    if is_client {
      self.note_client_accepted(push_id);
    }
    Ok(if cancelled {
      PushStreamOutcome::AlreadyCancelled
    } else {
      PushStreamOutcome::Opened
    })
  }

  /// Marks `push_id` cancelled (sent or received `CANCEL_PUSH`, RFC 9114 §7.2.3).
  ///
  /// Enforces `push_id <= limit` (`local_max_push_id` on client, `peer_max_push_id`
  /// on server), returning [`H3Error::IdError`] if out of range or disabled.
  /// Returns any bound active push [`StreamId`] that the caller should abort.
  pub(crate) fn mark_cancelled(
    &mut self,
    is_client: bool,
    push_id: u64,
  ) -> Result<Option<StreamId>, H3Error> {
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
    let idx = self.find_or_alloc_slot(push_id)?;
    let Some(slot) = self.slots.get_mut(idx) else {
      return Err(H3Error::ExcessiveLoad);
    };
    slot.cancelled = true;
    let bound = if slot.stream_id == NONE_U64 {
      None
    } else {
      let sid = StreamId::new(slot.stream_id);
      slot.stream_id = NONE_U64;
      Some(sid)
    };
    Ok(bound)
  }

  /// Whether `push_id` is currently marked cancelled.
  pub(crate) fn is_cancelled(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.cancelled)
  }

  /// Whether `push_id` has already been promised.
  pub(crate) fn is_promised(&self, push_id: u64) -> bool {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .is_some_and(|s| s.promised)
  }

  /// Whether a push stream (`0x01`) has already been opened for `push_id`.
  pub(crate) fn is_stream_opened(&self, push_id: u64) -> bool {
    self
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
    if let Some(idx) = self.find_slot(push_id)
      && let Some(slot) = self.slots.get(idx)
    {
      if slot.promised && slot.fingerprint != fp {
        return Err(H3Error::GeneralProtocolError);
      }
      return Ok(());
    }
    if self.slots.iter().any(PushSlot::is_empty) {
      Ok(())
    } else {
      Err(H3Error::ExcessiveLoad)
    }
  }

  /// Looks up the Push ID bound to an active push stream `stream_id`.
  pub(crate) fn push_id_of(&self, stream_id: StreamId) -> Option<u64> {
    let raw = stream_id.get();
    self
      .slots
      .iter()
      .find(|s| !s.is_empty() && s.stream_id == raw)
      .map(|s| s.push_id)
  }

  /// Looks up the active push stream bound to `push_id`, if any.
  pub(crate) fn stream_of(&self, push_id: u64) -> Option<StreamId> {
    self
      .find_slot(push_id)
      .and_then(|i| self.slots.get(i))
      .filter(|s| s.stream_id != NONE_U64)
      .map(|s| StreamId::new(s.stream_id))
  }

  /// Clears the active stream binding when a push stream finishes or resets,
  /// while retaining `stream_opened` so a duplicate push stream for the same
  /// `push_id` is still rejected per RFC 9114 §6.2.2.
  pub(crate) fn clear_stream_binding(&mut self, stream_id: StreamId) {
    let raw = stream_id.get();
    for slot in &mut self.slots {
      if !slot.is_empty() && slot.stream_id == raw {
        slot.stream_id = NONE_U64;
        return;
      }
    }
  }
}

#[cfg(test)]
mod tests;
