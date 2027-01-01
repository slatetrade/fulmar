//! Shared shutdown/drain signal, active connection count, and per-address accounting for `serve`.
//!
//! All state sits behind one [`Mutex`] so tasks observe state transitions before registering any
//! waker, nobody polls in a loop, and no waker is ever called while the lock is held.

use std::{
  collections::{BTreeMap, HashMap},
  future::{Future, poll_fn},
  net::{IpAddr, Ipv4Addr},
  pin::Pin,
  sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicU8, Ordering},
  },
  task::{Context, Poll, Waker},
};

/// Monotonic lifecycle phase of a [`serve`](crate::serve) run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum Phase {
  /// Accepting connections normally.
  Running = 0,
  /// `stop` has fired: listener is closed, active connections must call `shutdown` and drain.
  Stopping = 1,
  /// `drain` has ended or `serve` was dropped: every connection must drop its handler and socket.
  Over = 2,
}

impl Phase {
  fn from_u8(raw: u8) -> Self {
    match raw {
      0 => Self::Running,
      1 => Self::Stopping,
      _ => Self::Over,
    }
  }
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
  signal_waiters: BTreeMap<u64, (Phase, Option<Waker>)>,
}

/// Shared coordination state between [`serve`](crate::serve) and every spawned connection task.
pub(crate) struct ServeState {
  /// Mirror of `inner.phase`, updated under `inner` lock with `Release` (and read lock-free with
  /// `Acquire`) so steady-state request loops avoid locking the global mutex.
  phase_atomic: AtomicU8,
  inner: Mutex<StateInner>,
}

impl ServeState {
  pub(crate) fn new(max_connections: usize, max_per_address: Option<usize>) -> Arc<Self> {
    Arc::new(Self {
      phase_atomic: AtomicU8::new(Phase::Running as u8),
      inner: Mutex::new(StateInner {
        phase: Phase::Running,
        active: 0,
        max_connections,
        max_per_address,
        per_address: HashMap::new(),
        slot_waker: None,
        empty_waker: None,
        next_waiter_id: 0,
        signal_waiters: BTreeMap::new(),
      }),
    })
  }

  fn lock(&self) -> MutexGuard<'_, StateInner> {
    self.inner.lock().unwrap_or_else(PoisonError::into_inner)
  }

  #[cfg(test)]
  pub(super) fn hold_lock_for_test(&self) -> impl Drop + '_ {
    self.lock()
  }

  pub(crate) fn phase(&self) -> Phase {
    Phase::from_u8(self.phase_atomic.load(Ordering::Acquire))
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
      self.phase_atomic.store(target as u8, Ordering::Release);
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
        self
          .phase_atomic
          .store(Phase::Over as u8, Ordering::Release);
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

  /// Returns a reusable future resolving as soon as the phase reaches at least `target`.
  ///
  /// One `WaitSignal` is kept per connection and advanced from [`Phase::Stopping`] to
  /// [`Phase::Over`]; steady-state polls with an unchanged waker check the atomic phase without
  /// acquiring the global mutex.
  pub(crate) fn wait_for(&self, target: Phase) -> WaitSignal<'_> {
    WaitSignal {
      state: self,
      target,
      id: None,
      registered_target: None,
      registered_waker: None,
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

/// Reusable future returned by [`ServeState::wait_for`].
///
/// Registers at most once per `(target, waker)` pair and removes any live waiter entry on drop.
/// Subsequent polls while `state.phase() < target` with an unchanged waker return `Poll::Pending`
/// without touching `ServeState`'s mutex.
pub(crate) struct WaitSignal<'a> {
  state: &'a ServeState,
  target: Phase,
  id: Option<u64>,
  registered_target: Option<Phase>,
  registered_waker: Option<Waker>,
}

impl WaitSignal<'_> {
  /// Returns the current phase if it has already reached `self.target`, without locking.
  #[inline]
  pub(crate) fn check_ready(&self) -> Option<Phase> {
    let observed = self.state.phase();
    (observed >= self.target).then_some(observed)
  }

  /// Advances the target phase this waiter watches (for example, from [`Phase::Stopping`] to
  /// [`Phase::Over`]) so the same waiter is reused across the whole connection.
  pub(crate) fn advance_to(&mut self, target: Phase) {
    if self.target != target {
      self.target = target;
      self.registered_target = None;
      self.registered_waker = None;
    }
  }
}

impl Future for WaitSignal<'_> {
  type Output = Phase;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Phase> {
    let observed = self.state.phase();
    if observed >= self.target {
      if let Some(id) = self.id.take() {
        self.state.lock().signal_waiters.remove(&id);
      }
      self.registered_target = None;
      self.registered_waker = None;
      return Poll::Ready(observed);
    }

    // Lock-free steady-state fast path: our entry was inserted under the mutex while
    // `inner.phase < self.target`, and `collect_signal_wakers` only removes an entry when
    // `inner.phase >= self.target`, which publishes `phase_atomic >= self.target` with `Release`
    // before unlocking. Therefore, because `observed < self.target` above, our entry is still
    // registered with the exact same waker and target.
    if self.id.is_some()
      && self.registered_target == Some(self.target)
      && self
        .registered_waker
        .as_ref()
        .is_some_and(|w| w.will_wake(cx.waker()))
    {
      return Poll::Pending;
    }

    let mut inner = self.state.lock();
    if inner.phase >= self.target {
      if let Some(id) = self.id.take() {
        inner.signal_waiters.remove(&id);
      }
      self.registered_target = None;
      self.registered_waker = None;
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
    let waker = cx.waker().clone();
    inner
      .signal_waiters
      .insert(id, (self.target, Some(waker.clone())));
    self.registered_target = Some(self.target);
    self.registered_waker = Some(waker);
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

#[cfg(test)]
mod tests {
  use super::*;
  use std::{
    pin::pin,
    sync::atomic::AtomicUsize,
    task::{Wake, Waker},
  };

  struct CountingWaker(AtomicUsize);

  impl CountingWaker {
    fn new() -> Arc<Self> {
      Arc::new(Self(AtomicUsize::new(0)))
    }

    fn count(&self) -> usize {
      self.0.load(Ordering::SeqCst)
    }
  }

  impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  #[test]
  fn wait_signal_reuses_registration_without_locking_and_wakes_on_transitions() {
    let state = ServeState::new(16, None);
    let w1 = CountingWaker::new();
    let waker1 = Waker::from(Arc::clone(&w1));
    let mut cx1 = Context::from_waker(&waker1);

    let mut sig = pin!(state.wait_for(Phase::Stopping));

    // First poll registers one waiter entry under the lock.
    assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(state.lock().signal_waiters.len(), 1);
    assert_eq!(state.lock().next_waiter_id, 1);

    // Hold the mutex while polling repeatedly with the same waker to prove the steady-state fast
    // path never acquires the lock (locking again on this thread would deadlock).
    {
      let guard = state.lock();
      for _ in 0..8 {
        assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Pending);
      }
      assert_eq!(guard.signal_waiters.len(), 1);
      assert_eq!(guard.next_waiter_id, 1);
    }

    // Transitioning to `Stopping` wakes `w1`, removes the waiter, and resolves `sig`.
    state.set_phase(Phase::Stopping);
    assert_eq!(w1.count(), 1);
    assert_eq!(state.lock().signal_waiters.len(), 0);
    assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Ready(Phase::Stopping));

    // Advancing the same `WaitSignal` to `Over` registers once and stays lock-free on repeat polls.
    sig.as_mut().get_mut().advance_to(Phase::Over);
    assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(state.lock().signal_waiters.len(), 1);
    {
      let _guard = state.lock();
      assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Pending);
    }

    state.set_phase(Phase::Over);
    assert_eq!(w1.count(), 2);
    assert_eq!(state.lock().signal_waiters.len(), 0);
    assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Ready(Phase::Over));
  }

  #[test]
  fn wait_signal_reregisters_when_waker_changes() {
    let state = ServeState::new(16, None);
    let w1 = CountingWaker::new();
    let w2 = CountingWaker::new();
    let waker1 = Waker::from(Arc::clone(&w1));
    let waker2 = Waker::from(Arc::clone(&w2));
    let mut cx1 = Context::from_waker(&waker1);
    let mut cx2 = Context::from_waker(&waker2);

    let mut sig = pin!(state.wait_for(Phase::Stopping));
    assert_eq!(sig.as_mut().poll(&mut cx1), Poll::Pending);
    assert_eq!(state.lock().signal_waiters.len(), 1);

    // Polling with a different waker updates the existing slot rather than leaking a second entry.
    assert_eq!(sig.as_mut().poll(&mut cx2), Poll::Pending);
    assert_eq!(state.lock().signal_waiters.len(), 1);
    assert_eq!(state.lock().next_waiter_id, 1);

    // Subsequent polls with the new waker are lock-free again.
    {
      let _guard = state.lock();
      assert_eq!(sig.as_mut().poll(&mut cx2), Poll::Pending);
    }

    state.set_phase(Phase::Stopping);
    assert_eq!(w1.count(), 0);
    assert_eq!(w2.count(), 1);
    assert_eq!(sig.as_mut().poll(&mut cx2), Poll::Ready(Phase::Stopping));

    // Also check re-registration after advancing to `Over` and drop cleanup.
    let w3 = CountingWaker::new();
    let waker3 = Waker::from(Arc::clone(&w3));
    let mut cx3 = Context::from_waker(&waker3);
    sig.as_mut().get_mut().advance_to(Phase::Over);
    assert_eq!(sig.as_mut().poll(&mut cx2), Poll::Pending);
    assert_eq!(sig.as_mut().poll(&mut cx3), Poll::Pending);
    assert_eq!(state.lock().signal_waiters.len(), 1);

    state.set_phase(Phase::Over);
    assert_eq!(w2.count(), 1);
    assert_eq!(w3.count(), 1);
    assert_eq!(sig.as_mut().poll(&mut cx3), Poll::Ready(Phase::Over));
  }

  #[test]
  fn signal_waiters_wake_in_registration_order() {
    struct OrderWaker {
      idx: usize,
      log: Arc<Mutex<Vec<usize>>>,
    }

    impl Wake for OrderWaker {
      fn wake(self: Arc<Self>) {
        self.log.lock().unwrap().push(self.idx);
      }

      fn wake_by_ref(self: &Arc<Self>) {
        self.log.lock().unwrap().push(self.idx);
      }
    }

    let state = ServeState::new(64, None);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut waiters: Vec<_> = (0..32)
      .map(|_| Box::pin(state.wait_for(Phase::Stopping)))
      .collect();
    for (idx, waiter) in waiters.iter_mut().enumerate() {
      let waker = Waker::from(Arc::new(OrderWaker {
        idx,
        log: Arc::clone(&log),
      }));
      let mut cx = Context::from_waker(&waker);
      assert_eq!(waiter.as_mut().poll(&mut cx), Poll::Pending);
    }

    state.set_phase(Phase::Stopping);
    let expected: Vec<usize> = (0..32).collect();
    assert_eq!(*log.lock().unwrap(), expected);
  }
}
