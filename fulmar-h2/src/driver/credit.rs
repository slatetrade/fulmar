//! Inbound flow-control credit protocol between body readers and the connection owner.
//!
//! Kept independent of [`Engine`] behind [`CreditSink`] so both the real driver and `loom`
//! concurrency models execute the exact same reader and owner transitions.

use crate::engine::{Engine, StreamKey};
use fulmar_proto::{
  Bytes,
  mux::{Flag, InboundCell, Sharing, Taken},
};
use std::{
  collections::VecDeque,
  task::{Context, Poll},
  time::Instant,
};

#[cfg(all(fulmar_loom, test))]
use fulmar_proto::mux::{Inbox, Threads};
#[cfg(all(fulmar_loom, test))]
use std::sync::{
  PoisonError,
  atomic::{AtomicU8, Ordering},
};

/// Sink for inbound flow-control credit collected from open body cells.
///
/// [`EngineCredit`] adapts [`Engine`] in production; `loom` models provide a lightweight
/// window tracker so the real credit protocol runs directly under `loom`.
pub(crate) trait CreditSink {
  /// Reports `octets` taken from `key`. `caught_up` is true when no unread octets remain
  /// buffered for `key` in either its port or its cell.
  fn consumed(&mut self, key: StreamKey, octets: usize, caught_up: bool);

  /// Returns `true` when the peer has less than half of the connection receive window left.
  fn window_is_low(&self) -> bool;
}

/// Adapter connecting [`Engine`] to [`CreditSink`].
pub(crate) struct EngineCredit<'a, Ro: h2_proto::Role> {
  pub(crate) engine: &'a mut Engine<Ro, Bytes>,
  pub(crate) now: Instant,
}

impl<Ro: h2_proto::Role> CreditSink for EngineCredit<'_, Ro> {
  fn consumed(&mut self, key: StreamKey, octets: usize, caught_up: bool) {
    self.engine.consumed(self.now, key, octets, caught_up);
  }

  fn window_is_low(&self) -> bool {
    self.engine.window_is_low()
  }
}

/// Deliberate single-rule fault switch compiled only for `loom` tests to prove each ordering
/// invariant is necessary.
#[cfg(all(fulmar_loom, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Fault {
  None = 0,
  SweepFirst = 1,
  EarlyLoad = 2,
  LateCheck = 3,
  NoTellAt = 4,
  TryCredit = 5,
}

#[cfg(all(fulmar_loom, test))]
static ACTIVE_FAULT: AtomicU8 = AtomicU8::new(0);

#[cfg(all(fulmar_loom, test))]
pub(crate) fn set_fault(f: Fault) {
  ACTIVE_FAULT.store(f as u8, Ordering::SeqCst);
}

#[cfg(all(fulmar_loom, test))]
pub(crate) fn fault() -> Fault {
  match ACTIVE_FAULT.load(Ordering::SeqCst) {
    1 => Fault::SweepFirst,
    2 => Fault::EarlyLoad,
    3 => Fault::LateCheck,
    4 => Fault::NoTellAt,
    5 => Fault::TryCredit,
    _ => Fault::None,
  }
}

/// Reader half of the credit protocol.
///
/// Takes chunks from `cell` (adding their length to the cell's uncollected count inside the
/// same critical section), loads `low` strictly after releasing the cell's lock, and returns
/// `(Taken, should_tell)` where `should_tell` is true if the count just reached `tell_at` or
/// `low` was up.
pub(crate) fn reader_poll_take<S: Sharing>(
  cell: &InboundCell<S>,
  low: &S::Flag,
  tell_at: usize,
  cx: &mut Context<'_>,
  into: &mut VecDeque<Bytes>,
  most: usize,
) -> Poll<(Taken, bool)> {
  #[cfg(all(fulmar_loom, test))]
  let early_low = if fault() == Fault::EarlyLoad {
    Some(low.get())
  } else {
    None
  };

  let Poll::Ready(taken) = cell.poll_take(cx, into, most) else {
    return Poll::Pending;
  };

  let bytes = taken.bytes();
  let should_tell = if bytes == 0 {
    false
  } else {
    let uncollected = taken.uncollected();
    let prev = uncollected.saturating_sub(bytes);
    let crossed = prev < tell_at && uncollected >= tell_at;
    #[cfg(all(fulmar_loom, test))]
    let crossed = crossed && fault() != Fault::NoTellAt;
    // Load `low` strictly after `poll_take` has updated the cell count and released the cell's
    // lock; the lock synchronizes this load against the owner's low-window sweep.
    #[cfg(all(fulmar_loom, test))]
    let is_low = early_low.unwrap_or_else(|| low.get());
    #[cfg(not(all(fulmar_loom, test)))]
    let is_low = low.get();
    crossed || is_low
  };

  Poll::Ready((taken, should_tell))
}

/// Owner half: collects taken octets from `cell` while waiting for the lock, updates
/// `in_cell`, and reports the collected octets to `sink`.
pub(crate) fn collect_credit<S: Sharing, C: CreditSink>(
  sink: &mut C,
  key: StreamKey,
  cell: &InboundCell<S>,
  in_cell: &mut usize,
  arrived_empty: bool,
) -> usize {
  let taken = cell.collect();
  if taken > 0 {
    *in_cell = in_cell.saturating_sub(taken);
    let caught_up = *in_cell == 0 && arrived_empty;
    sink.consumed(key, taken, caught_up);
  }
  taken
}

/// Owner half for a reader's `Credit` command: waits for `cell`'s lock so a reader's single
/// threshold crossing is never dropped while the cell is busy.
pub(crate) fn collect_on_credit<S: Sharing, C: CreditSink>(
  sink: &mut C,
  key: StreamKey,
  cell: &InboundCell<S>,
  in_cell: &mut usize,
  arrived_empty: bool,
) -> usize {
  #[cfg(all(fulmar_loom, test))]
  let taken = if fault() == Fault::TryCredit {
    let mut empty = VecDeque::new();
    cell.push(&mut empty, 0).map_or(0, |pushed| {
      let n = pushed.collected();
      let _ = pushed.into_waker();
      n
    })
  } else {
    cell.collect()
  };
  #[cfg(not(all(fulmar_loom, test)))]
  let taken = cell.collect();

  if taken > 0 {
    *in_cell = in_cell.saturating_sub(taken);
    let caught_up = *in_cell == 0 && arrived_empty;
    sink.consumed(key, taken, caught_up);
  }
  taken
}

/// Owner half for the connection low-window flag.
///
/// When `sink.window_is_low()` transitions from `false` to `true`, stores `low = true` first
/// and then calls `sweep` to collect from every open cell while waiting for each lock. The
/// cell's lock orders the store before any reader that acquires the cell after the sweep.
/// Returns `true` if the sweep collected any octets.
pub(crate) fn update_low_window<S: Sharing, C: CreditSink>(
  sink: &mut C,
  low: &S::Flag,
  was_low: &mut bool,
  mut sweep: impl FnMut(&mut C) -> usize,
) -> bool {
  let want = sink.window_is_low();
  if want && !*was_low {
    #[cfg(all(fulmar_loom, test))]
    if fault() == Fault::SweepFirst {
      let collected = sweep(sink);
      low.set(true);
      *was_low = true;
      return collected > 0;
    }
    low.set(true);
    *was_low = true;
    sweep(sink) > 0
  } else if !want && *was_low {
    low.set(false);
    *was_low = false;
    false
  } else {
    false
  }
}

#[cfg(all(fulmar_loom, test))]
pub(crate) type LatePark = loom::sync::Mutex<Option<std::task::Waker>>;

#[cfg(all(fulmar_loom, test))]
pub(crate) fn push_credit(
  inbox: &Inbox<StreamKey, Threads>,
  key: StreamKey,
  late_park: Option<&LatePark>,
) {
  let _ = inbox.push(key, None);
  if let Some(park_lock) = late_park {
    let waker = park_lock
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .take();
    if let Some(waker) = waker {
      waker.wake();
    }
  }
}

#[cfg(all(fulmar_loom, test))]
pub(crate) fn owner_poll_park(
  inbox: &Inbox<StreamKey, Threads>,
  taken: &mut Vec<StreamKey>,
  late_park: Option<&LatePark>,
  parked: &mut bool,
  cx: &mut Context<'_>,
) -> Poll<()> {
  if fault() == Fault::LateCheck
    && let Some(park_lock) = late_park
  {
    if *parked {
      return Poll::Ready(());
    }
    inbox.take(taken);
    if !taken.is_empty() {
      return Poll::Ready(());
    }
    *park_lock.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
    *parked = true;
    return Poll::Pending;
  }
  inbox.poll_park(cx)
}
