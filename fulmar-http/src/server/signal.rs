//! Shared shutdown/drain signal, active connection count, and per-address accounting for `serve`.
//!
//! All state sits behind one [`Mutex`] so tasks observe state transitions before registering any
//! waker, nobody polls in a loop, and no waker is ever called while the lock is held.

use std::{
  collections::HashMap,
  future::{Future, poll_fn},
  net::{IpAddr, Ipv4Addr},
  pin::Pin,
  sync::{Arc, Mutex, MutexGuard, PoisonError},
  task::{Context, Poll, Waker},
};

/// Monotonic lifecycle phase of a [`serve`](crate::serve) run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Phase {
  /// Accepting connections normally.
  Running = 0,
  /// `stop` has fired: listener is closed, active connections must call `shutdown` and drain.
  Stopping = 1,
  /// `drain` has ended or `serve` was dropped: every connection must drop its handler and socket.
  Over = 2,
}

/// Bucket key for `max_per_address`: canonical IPv4 address (including IPv4-mapped IPv6) or the
/// first 64 bits (`/64` prefix) of an IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AddressKey {
  V4(Ipv4Addr),
  V6Prefix([u16; 4]),
}

impl AddressKey {
  fn from_ip(ip: IpAddr) -> Self {
    match ip.to_canonical() {
      IpAddr::V4(v4) => Self::V4(v4),
      IpAddr::V6(v6) => {
        let [a, b, c, d, ..] = v6.segments();
        Self::V6Prefix([a, b, c, d])
      }
    }
  }
}

struct StateInner {
  phase: Phase,
  active: usize,
  max_connections: usize,
  max_per_address: Option<usize>,
  per_address: HashMap<AddressKey, usize>,
  slot_waker: Option<Waker>,
  empty_waker: Option<Waker>,
  next_waiter_id: u64,
  signal_waiters: HashMap<u64, (Phase, Option<Waker>)>,
}

/// Shared coordination state between [`serve`](crate::serve) and every spawned connection task.
pub(crate) struct ServeState {
  inner: Mutex<StateInner>,
}

impl ServeState {
  pub(crate) fn new(max_connections: usize, max_per_address: Option<usize>) -> Arc<Self> {
    Arc::new(Self {
      inner: Mutex::new(StateInner {
        phase: Phase::Running,
        active: 0,
        max_connections,
        max_per_address,
        per_address: HashMap::new(),
        slot_waker: None,
        empty_waker: None,
        next_waiter_id: 0,
        signal_waiters: HashMap::new(),
      }),
    })
  }

  fn lock(&self) -> MutexGuard<'_, StateInner> {
    self.inner.lock().unwrap_or_else(PoisonError::into_inner)
  }

  pub(crate) fn phase(&self) -> Phase {
    self.lock().phase
  }

  pub(crate) fn active_count(&self) -> usize {
    self.lock().active
  }

  /// Advances the lifecycle phase monotonically and wakes all tasks waiting for that phase.
  pub(crate) fn set_phase(&self, target: Phase) {
    let to_wake = {
      let mut inner = self.lock();
      if inner.phase >= target {
        return;
      }
      inner.phase = target;
      collect_signal_wakers(&mut inner)
    };
    for waker in to_wake {
      waker.wake();
    }
  }

  /// Transitions to [`Phase::Over`], returns how many connections are still active at that exact
  /// moment, and wakes every waiting connection task.
  pub(crate) fn begin_over(&self) -> usize {
    let (active, to_wake) = {
      let mut inner = self.lock();
      if inner.phase < Phase::Over {
        inner.phase = Phase::Over;
      }
      let to_wake = collect_signal_wakers(&mut inner);
      (inner.active, to_wake)
    };
    for waker in to_wake {
      waker.wake();
    }
    active
  }

  /// Waits until a connection place is free (`active < max_connections`), returning `false` if
  /// shutdown has already begun.
  pub(crate) async fn wait_for_slot(&self) -> bool {
    struct SlotGuard<'a>(&'a ServeState);
    impl Drop for SlotGuard<'_> {
      fn drop(&mut self) {
        self.0.lock().slot_waker = None;
      }
    }

    let _guard = SlotGuard(self);
    poll_fn(|cx| {
      let mut inner = self.lock();
      if inner.phase >= Phase::Stopping {
        inner.slot_waker = None;
        return Poll::Ready(false);
      }
      if inner.active < inner.max_connections {
        inner.slot_waker = None;
        return Poll::Ready(true);
      }
      inner.slot_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }

  /// Waits until every active connection task has exited and released its [`ConnectionGuard`].
  pub(crate) async fn wait_empty(&self) {
    struct EmptyGuard<'a>(&'a ServeState);
    impl Drop for EmptyGuard<'_> {
      fn drop(&mut self) {
        self.0.lock().empty_waker = None;
      }
    }

    let _guard = EmptyGuard(self);
    poll_fn(|cx| {
      let mut inner = self.lock();
      if inner.active == 0 {
        inner.empty_waker = None;
        return Poll::Ready(());
      }
      inner.empty_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }

  /// Returns a future resolving as soon as the phase reaches at least `target`.
  ///
  /// Checks the current phase under the lock before registering, so a task that begins waiting
  /// after the transition resolves immediately.
  pub(crate) fn wait_for(&self, target: Phase) -> WaitSignal<'_> {
    WaitSignal {
      state: self,
      target,
      id: None,
    }
  }

  /// Reserves one global connection place and one per-address slot (if configured).
  ///
  /// Returns `None` if `max_connections` is full or `peer_ip` has reached `max_per_address`.
  pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<ConnectionGuard> {
    let mut inner = self.lock();
    if inner.active >= inner.max_connections {
      return None;
    }
    let address_key = if let Some(limit) = inner.max_per_address {
      let key = AddressKey::from_ip(peer_ip);
      let count = inner.per_address.get(&key).copied().unwrap_or(0);
      if count >= limit {
        return None;
      }
      inner.per_address.insert(key, count.saturating_add(1));
      Some(key)
    } else {
      None
    };
    inner.active = inner.active.saturating_add(1);
    Some(ConnectionGuard {
      state: Arc::clone(self),
      address_key,
    })
  }
}

fn collect_signal_wakers(inner: &mut StateInner) -> Vec<Waker> {
  let phase = inner.phase;
  let mut to_wake = Vec::new();
  if phase >= Phase::Stopping
    && let Some(slot_waker) = inner.slot_waker.take()
  {
    to_wake.push(slot_waker);
  }
  inner.signal_waiters.retain(|_, (target, waker)| {
    if *target <= phase {
      if let Some(w) = waker.take() {
        to_wake.push(w);
      }
      false
    } else {
      true
    }
  });
  to_wake
}

/// Future returned by [`ServeState::wait_for`]. Removes its waiter entry on drop.
pub(crate) struct WaitSignal<'a> {
  state: &'a ServeState,
  target: Phase,
  id: Option<u64>,
}

impl Future for WaitSignal<'_> {
  type Output = Phase;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Phase> {
    let mut inner = self.state.lock();
    if inner.phase >= self.target {
      if let Some(id) = self.id.take() {
        inner.signal_waiters.remove(&id);
      }
      return Poll::Ready(inner.phase);
    }
    let id = match self.id {
      Some(id) => id,
      None => {
        let id = inner.next_waiter_id;
        inner.next_waiter_id = id.wrapping_add(1);
        self.id = Some(id);
        id
      }
    };
    inner
      .signal_waiters
      .insert(id, (self.target, Some(cx.waker().clone())));
    Poll::Pending
  }
}

impl Drop for WaitSignal<'_> {
  fn drop(&mut self) {
    if let Some(id) = self.id.take() {
      self.state.lock().signal_waiters.remove(&id);
    }
  }
}

/// RAII guard holding one connection place (and optional per-address count) for the lifetime of a
/// spawned connection task.
///
/// Declared as the outermost local of the connection task so the socket and handler drop before
/// the place is returned.
pub(crate) struct ConnectionGuard {
  state: Arc<ServeState>,
  address_key: Option<AddressKey>,
}

impl Drop for ConnectionGuard {
  fn drop(&mut self) {
    let (slot_waker, empty_waker) = {
      let mut inner = self.state.lock();
      inner.active = inner.active.saturating_sub(1);
      if let Some(key) = self.address_key
        && let Some(count) = inner.per_address.get_mut(&key)
      {
        *count = count.saturating_sub(1);
        if *count == 0 {
          inner.per_address.remove(&key);
        }
      }
      let slot_waker = if inner.active < inner.max_connections {
        inner.slot_waker.take()
      } else {
        None
      };
      let empty_waker = if inner.active == 0 {
        inner.empty_waker.take()
      } else {
        None
      };
      (slot_waker, empty_waker)
    };
    if let Some(waker) = slot_waker {
      waker.wake();
    }
    if let Some(waker) = empty_waker {
      waker.wake();
    }
  }
}

/// Drop guard held by [`serve`](crate::serve) so dropping `serve` before completion immediately
/// transitions the shared signal to [`Phase::Over`].
pub(crate) struct ServeDropGuard {
  state: Arc<ServeState>,
}

impl ServeDropGuard {
  pub(crate) fn new(state: Arc<ServeState>) -> Self {
    Self { state }
  }
}

impl Drop for ServeDropGuard {
  fn drop(&mut self) {
    self.state.set_phase(Phase::Over);
  }
}
