//! Shared shutdown/drain signal, active connection count, and per-address accounting for `serve`.
//!
//! All state sits behind one [`Mutex`] so tasks observe state transitions before registering any
//! waker, nobody polls in a loop, and no waker is ever called while the lock is held.

use std::{
  collections::HashMap,
  future::{Future, poll_fn},
  net::{IpAddr, Ipv4Addr},
  pin::Pin,
  sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicU8, Ordering},
  },
  task::{Context, Poll, Waker},
};
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use std::{net::SocketAddr, sync::OnceLock};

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
  places: usize,
  h3_places: usize,
  tasks: usize,
  claim: usize,
  max_connections: usize,
  max_per_address: Option<usize>,
  per_address: HashMap<AddressKey, usize>,
  slot_waker: Option<Waker>,
  claim_waker: Option<Waker>,
  end_waker: Option<Waker>,
  next_waiter_id: u64,
  signal_waiters: HashMap<u64, (Phase, Option<Waker>)>,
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
        places: 0,
        h3_places: 0,
        tasks: 0,
        claim: 0,
        max_connections,
        max_per_address,
        per_address: HashMap::new(),
        slot_waker: None,
        claim_waker: None,
        end_waker: None,
        next_waiter_id: 0,
        signal_waiters: HashMap::new(),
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

  #[cfg(test)]
  pub(crate) fn active_count(&self) -> usize {
    self.lock().places
  }

  /// Registers one connection task spawned by `serve` and returns a guard that decrements `tasks`
  /// when that task exits or is dropped.
  pub(crate) fn start_task(self: &Arc<Self>) -> TaskGuard {
    let mut inner = self.lock();
    inner.tasks = inner.tasks.saturating_add(1);
    drop(inner);
    TaskGuard {
      state: Arc::clone(self),
    }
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

  /// Transitions to [`Phase::Over`], returns how many TCP and HTTP/3 connection places are still
  /// held at that exact moment `(tcp_places, h3_places)`, and wakes every waiting connection task.
  pub(crate) fn begin_over(&self) -> (usize, usize) {
    let (tcp_places, h3_places, to_wake) = {
      let mut inner = self.lock();
      if inner.phase < Phase::Over {
        inner.phase = Phase::Over;
        self
          .phase_atomic
          .store(Phase::Over as u8, Ordering::Release);
      }
      let to_wake = collect_signal_wakers(&mut inner);
      (
        inner.places.saturating_sub(inner.h3_places),
        inner.h3_places,
        to_wake,
      )
    };
    for waker in to_wake {
      waker.wake();
    }
    (tcp_places, h3_places)
  }

  /// Waits until a connection place is free (`places + claim < max_connections`), returning `false`
  /// if shutdown has already begun.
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
      if inner.places.saturating_add(inner.claim) < inner.max_connections {
        inner.slot_waker = None;
        return Poll::Ready(true);
      }
      inner.slot_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }

  /// The place for a socket that is accepted already. If HTTP/3 has taken the last one meanwhile,
  /// this waits, and the next one that comes back is not given to anybody else. `None`: this
  /// address has its share.
  pub(crate) async fn place_for(self: &Arc<Self>, peer: IpAddr) -> Option<ConnectionGuard> {
    struct ClaimGuard<'a> {
      state: &'a ServeState,
      claimed: bool,
    }

    impl Drop for ClaimGuard<'_> {
      fn drop(&mut self) {
        if !self.claimed {
          return;
        }
        let slot_waker = {
          let mut inner = self.state.lock();
          inner.claim = inner.claim.saturating_sub(1);
          inner.claim_waker = None;
          if inner.places.saturating_add(inner.claim) < inner.max_connections {
            inner.slot_waker.take()
          } else {
            None
          }
        };
        if let Some(waker) = slot_waker {
          waker.wake();
        }
      }
    }

    let mut guard = ClaimGuard {
      state: self,
      claimed: false,
    };

    poll_fn(|cx| {
      let mut inner = self.lock();
      let address_key = if let Some(limit) = inner.max_per_address {
        let key = AddressKey::from_ip(peer);
        let count = inner.per_address.get(&key).copied().unwrap_or(0);
        if count >= limit {
          return Poll::Ready(None);
        }
        Some(key)
      } else {
        None
      };

      if inner.places < inner.max_connections {
        if guard.claimed {
          inner.claim = inner.claim.saturating_sub(1);
          inner.claim_waker = None;
          guard.claimed = false;
        }
        if let Some(key) = address_key {
          let count = inner.per_address.get(&key).copied().unwrap_or(0);
          inner.per_address.insert(key, count.saturating_add(1));
        }
        inner.places = inner.places.saturating_add(1);
        return Poll::Ready(Some(ConnectionGuard {
          state: Arc::clone(self),
          is_h3: false,
          #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
          address: OnceLock::from(address_key),
          #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
          address_key,
        }));
      }

      if !guard.claimed {
        inner.claim = inner.claim.saturating_add(1);
        guard.claimed = true;
      }
      inner.claim_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }

  /// Waits until every connection place has been released and every spawned task has exited
  /// (`places == 0 && tasks == 0`).
  pub(crate) async fn wait_ended(&self) {
    poll_fn(|cx| {
      let mut inner = self.lock();
      if inner.places == 0 && inner.tasks == 0 {
        return Poll::Ready(());
      }
      inner.end_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }

  /// Waits until every task started by `serve` has exited (`tasks == 0`).
  pub(crate) async fn wait_tasks(&self) {
    poll_fn(|cx| {
      let mut inner = self.lock();
      if inner.tasks == 0 {
        return Poll::Ready(());
      }
      inner.end_waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }

  /// Clears any stored `end_waker` when `serve` ends or is dropped.
  fn clear_end_waker(&self) {
    self.lock().end_waker = None;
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
  #[cfg(test)]
  pub(crate) fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<ConnectionGuard> {
    self.try_acquire_kind(peer_ip, false)
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) fn h3_gate(self: &Arc<Self>, proven: bool) -> fulmar_h3::Entry {
    let mut inner = self.lock();
    let used = inner.places.saturating_add(inner.claim);
    if inner.phase >= Phase::Stopping || used >= inner.max_connections {
      return fulmar_h3::Entry::Full;
    }
    if !proven && used >= inner.max_connections.checked_div(2).unwrap_or(0) {
      return fulmar_h3::Entry::Prove;
    }
    inner.places = inner.places.saturating_add(1);
    inner.h3_places = inner.h3_places.saturating_add(1);
    fulmar_h3::Entry::Place(Arc::new(ConnectionGuard {
      state: Arc::clone(self),
      is_h3: true,
      address: OnceLock::new(),
    }))
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  pub(crate) fn try_acquire_h3(self: &Arc<Self>, peer_ip: IpAddr) -> Option<ConnectionGuard> {
    self.try_acquire_kind(peer_ip, true)
  }

  #[cfg(any(
    test,
    all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))
  ))]
  fn try_acquire_kind(self: &Arc<Self>, peer_ip: IpAddr, is_h3: bool) -> Option<ConnectionGuard> {
    let mut inner = self.lock();
    if is_h3 && inner.phase >= Phase::Stopping {
      return None;
    }
    if inner.places.saturating_add(inner.claim) >= inner.max_connections {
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
    inner.places = inner.places.saturating_add(1);
    if is_h3 {
      inner.h3_places = inner.h3_places.saturating_add(1);
    }
    Some(ConnectionGuard {
      state: Arc::clone(self),
      is_h3,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      address: OnceLock::from(address_key),
      #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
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

/// RAII guard holding one connection place (and optional per-address count).
pub(crate) struct ConnectionGuard {
  state: Arc<ServeState>,
  is_h3: bool,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  address: OnceLock<Option<AddressKey>>,
  #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  address_key: Option<AddressKey>,
}

#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
impl fulmar_h3::Place for ConnectionGuard {
  fn proven(&self, addr: SocketAddr) -> bool {
    if self.address.get().is_some() {
      return true;
    }
    let mut inner = self.state.lock();
    if self.address.get().is_some() {
      return true;
    }
    let key = if let Some(limit) = inner.max_per_address {
      let key = AddressKey::from_ip(addr.ip());
      let count = inner.per_address.get(&key).copied().unwrap_or(0);
      if count >= limit {
        return false;
      }
      inner.per_address.insert(key, count.saturating_add(1));
      Some(key)
    } else {
      None
    };
    let _ = self.address.set(key);
    true
  }
}

impl Drop for ConnectionGuard {
  fn drop(&mut self) {
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let address_key = self.address.get().copied().flatten();
    #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
    let address_key = self.address_key;

    let (claim_waker, slot_waker, end_waker) = {
      let mut inner = self.state.lock();
      inner.places = inner.places.saturating_sub(1);
      if self.is_h3 {
        inner.h3_places = inner.h3_places.saturating_sub(1);
      }
      if let Some(key) = address_key
        && let Some(count) = inner.per_address.get_mut(&key)
      {
        *count = count.saturating_sub(1);
        if *count == 0 {
          inner.per_address.remove(&key);
        }
      }
      let claim_waker = if inner.claim > 0 && inner.places < inner.max_connections {
        inner.claim_waker.take()
      } else {
        None
      };
      let slot_waker = if inner.places.saturating_add(inner.claim) < inner.max_connections {
        inner.slot_waker.take()
      } else {
        None
      };
      let end_waker = if inner.places == 0 && inner.tasks == 0 {
        inner.end_waker.take()
      } else {
        None
      };
      (claim_waker, slot_waker, end_waker)
    };
    if let Some(waker) = claim_waker {
      waker.wake();
    }
    if let Some(waker) = slot_waker {
      waker.wake();
    }
    if let Some(waker) = end_waker {
      waker.wake();
    }
  }
}

/// RAII guard counting one spawned connection task started by `serve`.
pub(crate) struct TaskGuard {
  state: Arc<ServeState>,
}

impl Drop for TaskGuard {
  fn drop(&mut self) {
    let end_waker = {
      let mut inner = self.state.lock();
      inner.tasks = inner.tasks.saturating_sub(1);
      if inner.tasks == 0 {
        inner.end_waker.take()
      } else {
        None
      }
    };
    if let Some(waker) = end_waker {
      waker.wake();
    }
  }
}

/// Drop guard held by [`serve`](crate::serve) so dropping `serve` before completion immediately
/// transitions the shared signal to [`Phase::Over`], clears any stored `end_waker`, and tightens
/// any attached HTTP/3 endpoint stop to immediate shutdown.
pub(crate) struct ServeDropGuard {
  state: Arc<ServeState>,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  h3_handle: Option<fulmar_h3::EndpointHandle>,
}

impl ServeDropGuard {
  pub(crate) fn new(
    state: Arc<ServeState>,
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    h3_handle: Option<fulmar_h3::EndpointHandle>,
  ) -> Self {
    Self {
      state,
      #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      h3_handle,
    }
  }
}

impl Drop for ServeDropGuard {
  fn drop(&mut self) {
    self.state.clear_end_waker();
    self.state.set_phase(Phase::Over);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    if let Some(handle) = &self.h3_handle {
      let mut fut = core::pin::pin!(handle.shutdown(Some(core::time::Duration::ZERO)));
      let mut cx = Context::from_waker(Waker::noop());
      let _ = fut.as_mut().poll(&mut cx);
    }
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
  fn places_and_tasks_counts_wake_wait_ended_and_wait_tasks() {
    let state = ServeState::new(4, Some(2));
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Place held without a task: `wait_tasks` is ready, `wait_ended` waits for the place.
    let place1 = state.try_acquire(ip).expect("place 1");
    assert_eq!(state.active_count(), 1);
    let w_tasks = CountingWaker::new();
    let waker_tasks = Waker::from(Arc::clone(&w_tasks));
    let mut cx_tasks = Context::from_waker(&waker_tasks);
    let mut wait_t = pin!(state.wait_tasks());
    assert_eq!(wait_t.as_mut().poll(&mut cx_tasks), Poll::Ready(()));

    let w_ended = CountingWaker::new();
    let waker_ended = Waker::from(Arc::clone(&w_ended));
    let mut cx_ended = Context::from_waker(&waker_ended);
    let mut wait_e = pin!(state.wait_ended());
    assert_eq!(wait_e.as_mut().poll(&mut cx_ended), Poll::Pending);

    drop(place1);
    assert_eq!(w_ended.count(), 1);
    assert_eq!(wait_e.as_mut().poll(&mut cx_ended), Poll::Ready(()));
    assert_eq!(state.active_count(), 0);

    // 2. Task held without a place (simulating a task dropping its place before its TaskGuard):
    //    `wait_tasks` and `wait_ended` both wait for the task, and `begin_over` reports `places`.
    let task_only = state.start_task();
    let mut wait_t = pin!(state.wait_tasks());
    let mut wait_e = pin!(state.wait_ended());
    assert_eq!(wait_t.as_mut().poll(&mut cx_tasks), Poll::Pending);
    assert_eq!(wait_e.as_mut().poll(&mut cx_ended), Poll::Pending);
    assert_eq!(state.begin_over(), (0, 0));
    drop(task_only);
    assert_eq!(wait_t.as_mut().poll(&mut cx_tasks), Poll::Ready(()));
    assert_eq!(wait_e.as_mut().poll(&mut cx_ended), Poll::Ready(()));
  }

  #[test]
  fn shared_end_waker_survives_dropping_wait_ended_while_wait_tasks_waits() {
    let state = ServeState::new(4, None);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let place = state.try_acquire(ip).expect("place");
    let task = state.start_task();

    let w = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&w));
    let mut cx = Context::from_waker(&waker);

    let mut wait_t = pin!(state.wait_tasks());
    assert_eq!(wait_t.as_mut().poll(&mut cx), Poll::Pending);
    {
      let mut wait_e = pin!(state.wait_ended());
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Pending);
      // Dropping `wait_e` (as when the grace timer wins in `drain`) must NOT erase the shared
      // `end_waker` that `wait_t` relies on.
    }

    assert_eq!(state.begin_over(), (1, 0));
    drop(task);
    assert!(
      w.count() >= 1,
      "dropping last task must wake wait_tasks even after wait_ended was dropped"
    );
    assert_eq!(wait_t.as_mut().poll(&mut cx), Poll::Ready(()));
    drop(place);
    assert_eq!(state.active_count(), 0);
  }

  #[test]
  fn both_counts_handle_place_before_task_and_task_before_place() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Order A: task drops first while an external holder keeps the place -> `wait_tasks` finishes
    // first, then `wait_ended` finishes when the external holder drops.
    {
      let state = ServeState::new(2, Some(1));
      let place = state.try_acquire(ip).expect("place");
      let task = state.start_task();
      let w = CountingWaker::new();
      let waker = Waker::from(Arc::clone(&w));
      let mut cx = Context::from_waker(&waker);

      let mut wait_t = pin!(state.wait_tasks());
      let mut wait_e = pin!(state.wait_ended());
      assert_eq!(wait_t.as_mut().poll(&mut cx), Poll::Pending);
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Pending);

      drop(task);
      assert_eq!(wait_t.as_mut().poll(&mut cx), Poll::Ready(()));
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Pending);
      assert_eq!(state.active_count(), 1);

      let before = w.count();
      drop(place);
      assert!(w.count() > before);
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Ready(()));
      assert_eq!(state.active_count(), 0);
    }

    // Order B: place drops first while the task is still unwinding -> `wait_ended` stays pending
    // until the task finishes too.
    {
      let state = ServeState::new(2, Some(1));
      let place = state.try_acquire(ip).expect("place");
      let task = state.start_task();
      let w = CountingWaker::new();
      let waker = Waker::from(Arc::clone(&w));
      let mut cx = Context::from_waker(&waker);

      let mut wait_e = pin!(state.wait_ended());
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Pending);

      drop(place);
      assert_eq!(state.active_count(), 0);
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Pending);

      let before = w.count();
      drop(task);
      assert!(w.count() > before);
      assert_eq!(wait_e.as_mut().poll(&mut cx), Poll::Ready(()));
    }
  }

  #[test]
  fn place_for_reserves_next_freed_place_over_other_callers() {
    let state = ServeState::new(1, Some(1));
    let ip_a = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    let held = state.try_acquire(ip_a).expect("initial place");

    // Same address hits per-address cap immediately (`None`) without setting `claim`.
    let w = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&w));
    let mut cx = Context::from_waker(&waker);
    {
      let mut same_addr = pin!(state.place_for(ip_a));
      assert!(matches!(
        same_addr.as_mut().poll(&mut cx),
        Poll::Ready(None)
      ));
    }
    assert_eq!(state.lock().claim, 0);

    // Different address waits on global cap and sets `claim = 1`.
    let mut waiter = pin!(state.place_for(ip_b));
    assert!(waiter.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.lock().claim, 1);

    // Drop the existing holder -> waiter is woken, and `claim == 1` reserves the freed place so
    // another caller cannot steal it before `waiter` polls again.
    let wakes_before = w.count();
    drop(held);
    assert!(w.count() > wakes_before);
    assert!(
      state
        .try_acquire(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)))
        .is_none(),
      "claimed place must not be handed to another caller"
    );

    let guard = match waiter.as_mut().poll(&mut cx) {
      Poll::Ready(Some(guard)) => guard,
      Poll::Ready(None) => panic!("place_for unexpectedly returned None"),
      Poll::Pending => panic!("place_for must complete once place freed"),
    };
    assert_eq!(state.lock().claim, 0);
    assert_eq!(state.active_count(), 1);
    drop(guard);
    assert_eq!(state.active_count(), 0);

    // Dropping a pending `place_for` clears `claim` and wakes `wait_for_slot`.
    let held2 = state.try_acquire(ip_a).expect("second place");
    let w_slot = CountingWaker::new();
    let waker_slot = Waker::from(Arc::clone(&w_slot));
    let mut cx_slot = Context::from_waker(&waker_slot);
    let mut slot_fut = pin!(state.wait_for_slot());
    assert!(slot_fut.as_mut().poll(&mut cx_slot).is_pending());
    {
      let mut dropped_waiter = pin!(state.place_for(ip_b));
      assert!(dropped_waiter.as_mut().poll(&mut cx).is_pending());
      assert_eq!(state.lock().claim, 1);
      drop(held2);
      // Still blocked because `claim == 1` covers the sole slot.
      assert!(slot_fut.as_mut().poll(&mut cx_slot).is_pending());
    }
    assert_eq!(state.lock().claim, 0);
    assert!(
      w_slot.count() >= 1,
      "dropping a claiming place_for must wake wait_for_slot"
    );
    assert_eq!(slot_fut.as_mut().poll(&mut cx_slot), Poll::Ready(true));
  }

  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[test]
  fn begin_over_counts_tcp_and_h3_places_separately() {
    let state = ServeState::new(4, None);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let tcp = state.try_acquire(ip).expect("tcp place");
    let h3_gate = match state.h3_gate(true) {
      fulmar_h3::Entry::Place(place) => place,
      _ => panic!("expected h3_gate place"),
    };
    let h3_accept = state.try_acquire_h3(ip).expect("h3 accept place");

    assert_eq!(state.active_count(), 3);
    assert_eq!(state.begin_over(), (1, 2));

    drop(h3_gate);
    assert_eq!(state.begin_over(), (1, 1));

    drop(tcp);
    assert_eq!(state.begin_over(), (0, 1));

    drop(h3_accept);
    assert_eq!(state.begin_over(), (0, 0));
    assert_eq!(state.active_count(), 0);
  }
}
