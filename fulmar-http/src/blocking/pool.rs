//! Thread-based blocking connection pool over [`fulmar_proto::pool::Pool`].
//!
//! Mirrors the async pool's locking order, permit accounting, eviction, and hand-over rules with
//! one [`Mutex`] per origin and [`std::thread::park_timeout`] / [`std::thread::Thread::unpark`]
//! for waiters. There is no background janitor thread: at most once a second a checkout sweeps
//! expired idle connections across all origins.

use fulmar_net::Parking;
use fulmar_proto::{
  Error, ErrorKind, Origin, Phase, RetryClass, Timeouts, Version,
  pool::{Checkout, Dialed, Go, Pool, PoolLimits, PoolStats, Shared, Want},
};
use std::{
  any::Any,
  collections::HashMap,
  marker::PhantomData,
  mem,
  sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
  thread::{self, Thread},
  time::{Duration, Instant},
};

/// Minimum interval between cross-origin lazy expiry sweeps.
const SWEEP_INTERVAL_MS: u64 = 1_000;

/// Sentinel stored in `Inner::last_sweep_ms` before any sweep has run.
const NEVER_SWEPT: u64 = u64::MAX;

/// Uninhabited shared-connection placeholder: every blocking pool speaks HTTP/1.1 only.
#[derive(Clone)]
pub(crate) enum NoShared {}

impl Shared for NoShared {
  fn version(&self) -> Version {
    match *self {}
  }

  fn is_open(&self) -> bool {
    match *self {}
  }

  fn free_streams(&self) -> usize {
    match *self {}
  }

  fn queued(&self) -> usize {
    match *self {}
  }
}

/// Blocking exclusive connection monitored via nonblocking [`is_spoiled`](Self::is_spoiled) checks.
pub(crate) trait BlockingExclusive: Send + 'static {
  /// Returns `true` if the peer has closed, failed, or sent unsolicited bytes.
  fn is_spoiled(&mut self) -> bool;
}

/// Blocking protocol seam used by [`BlockingPool`] to dial exclusive connections.
pub(crate) trait BlockingProtocol: Send + Sync + 'static {
  /// Exclusive connection type managed by the pool.
  type Exclusive: BlockingExclusive;

  /// Establishes a new connection to `to`, bounded by `until`.
  fn connect(&self, to: &Origin, until: Option<Instant>) -> Result<Self::Exclusive, Error>;
}

/// Underlying per-origin pool state machine.
type Machine<P> = Pool<Pooled<<P as BlockingProtocol>::Exclusive>, NoShared, usize>;

/// Order returned by the per-origin pool state machine.
type PoolGo<P> = Go<Pooled<<P as BlockingProtocol>::Exclusive>, NoShared>;

/// Minimal O(1) free-list slab for waiter entries without adding crate dependencies.
struct Entries<T> {
  slots: Vec<Option<T>>,
  free: Vec<usize>,
}

impl<T> Entries<T> {
  const fn new() -> Self {
    Self {
      slots: Vec::new(),
      free: Vec::new(),
    }
  }

  fn insert(&mut self, value: T) -> usize {
    if let Some(idx) = self.free.pop()
      && let Some(slot) = self.slots.get_mut(idx)
    {
      *slot = Some(value);
      return idx;
    }
    let idx = self.slots.len();
    self.slots.push(Some(value));
    idx
  }

  fn get_mut(&mut self, key: usize) -> Option<&mut T> {
    self.slots.get_mut(key).and_then(Option::as_mut)
  }

  fn try_remove(&mut self, key: usize) -> Option<T> {
    let slot = self.slots.get_mut(key)?;
    let val = slot.take()?;
    self.free.push(key);
    Some(val)
  }
}

/// Global permit counter bounding total live connections and active dials across all origins.
struct Permits {
  used: AtomicUsize,
  max: usize,
}

/// RAII token for one slot against [`PoolLimits::max_connections`].
struct Permit {
  permits: Arc<Permits>,
}

impl Permits {
  fn new(max: usize) -> Arc<Self> {
    Arc::new(Self {
      used: AtomicUsize::new(0),
      max,
    })
  }

  fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
    let mut current = self.used.load(Ordering::Acquire);
    loop {
      if current >= self.max {
        return None;
      }
      match self.used.compare_exchange_weak(
        current,
        current.saturating_add(1),
        Ordering::AcqRel,
        Ordering::Acquire,
      ) {
        Ok(_) => {
          return Some(Permit {
            permits: Arc::clone(self),
          });
        }
        Err(actual) => current = actual,
      }
    }
  }

  #[cfg(test)]
  fn used(&self) -> usize {
    self.used.load(Ordering::Acquire)
  }
}

impl Drop for Permit {
  fn drop(&mut self) {
    let prev = self.permits.used.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0, "permit count underflow");
  }
}

/// Exclusive connection held inside the pool machine.
struct Pooled<X> {
  connection: X,
  permit: Permit,
  used: bool,
  hint: Option<Duration>,
}

impl<X> Pooled<X> {
  /// Closes the connection first and only then releases its permit, so no limit is passed on the
  /// wire.
  fn close(self) {
    let Self {
      connection, permit, ..
    } = self;
    drop(connection);
    drop(permit);
  }
}

/// Per-waiter hand-over entry protected by the origin's slot mutex.
struct Entry<P: BlockingProtocol> {
  given: Option<PoolGo<P>>,
  error: Option<Error>,
  thread: Option<Thread>,
}

impl<P: BlockingProtocol> Entry<P> {
  fn new(thread: Option<Thread>) -> Self {
    Self {
      given: None,
      error: None,
      thread,
    }
  }
}

/// Per-origin state protected by `Slot::state`.
struct State<P: BlockingProtocol> {
  pool: Machine<P>,
  entries: Entries<Entry<P>>,
  retired: bool,
}

/// One origin's pool slot in `Inner::origins`.
struct Slot<P: BlockingProtocol> {
  state: Mutex<State<P>>,
  inner: Weak<Inner<P>>,
  origin: Origin,
  self_any: Weak<dyn Any + Send + Sync>,
}

impl<P: BlockingProtocol> Slot<P> {
  fn new(
    limits: PoolLimits,
    idle_time: Option<Duration>,
    origin: Origin,
    inner: Weak<Inner<P>>,
  ) -> Arc<Self> {
    Arc::new_cyclic(|weak| {
      let self_any: Weak<dyn Any + Send + Sync> = weak.clone();
      Self {
        state: Mutex::new(State {
          // Blocking pools always hold exclusive HTTP/1.1 connections only.
          pool: Pool::new(limits, idle_time, true),
          entries: Entries::new(),
          retired: false,
        }),
        inner,
        origin,
        self_any,
      }
    })
  }

  fn lock_state(&self) -> MutexGuard<'_, State<P>> {
    lock(&self.state)
  }
}

/// Map of active origin pool slots.
type OriginMap<P> = HashMap<Origin, Arc<Slot<P>>>;

/// Shared pool interior behind `Arc`.
struct Inner<P: BlockingProtocol> {
  protocol: P,
  limits: PoolLimits,
  pool_wait: Option<Duration>,
  idle_time: Option<Duration>,
  origins: RwLock<OriginMap<P>>,
  permits: Arc<Permits>,
  idle: AtomicUsize,
  born: Instant,
  last_sweep_ms: AtomicU64,
}

impl<P: BlockingProtocol> Inner<P> {
  fn new(protocol: P, limits: PoolLimits, timeouts: &Timeouts) -> Arc<Self> {
    Arc::new(Self {
      protocol,
      limits,
      pool_wait: timeouts.pool_wait(),
      idle_time: timeouts.idle(),
      origins: RwLock::new(HashMap::new()),
      permits: Permits::new(limits.max_connections()),
      idle: AtomicUsize::new(0),
      born: Instant::now(),
      last_sweep_ms: AtomicU64::new(NEVER_SWEPT),
    })
  }

  fn lookup_slot(self: &Arc<Self>, to: &Origin) -> Arc<Slot<P>> {
    {
      let map = read_lock(&self.origins);
      if let Some(slot) = map.get(to) {
        return Arc::clone(slot);
      }
    }
    let mut map = write_lock(&self.origins);
    if let Some(slot) = map.get(to) {
      return Arc::clone(slot);
    }
    let slot = Slot::new(
      self.limits,
      self.idle_time,
      to.clone(),
      Arc::downgrade(self),
    );
    map.insert(to.clone(), Arc::clone(&slot));
    slot
  }

  /// Retires `slot` if it is still empty and still the live map entry for its origin.
  ///
  /// Acquires the map write lock first, then the slot lock, keeping the global lock order.
  fn try_retire(&self, slot: &Arc<Slot<P>>) {
    let removed = {
      let mut map = write_lock(&self.origins);
      let mut guard = slot.lock_state();
      if !guard.retired
        && guard.pool.is_empty()
        && map
          .get(&slot.origin)
          .is_some_and(|current| Arc::ptr_eq(current, slot))
      {
        guard.retired = true;
        map.remove(&slot.origin)
      } else {
        None
      }
    };
    drop(removed);
  }

  fn snapshot_slots(&self) -> Vec<Arc<Slot<P>>> {
    let map = read_lock(&self.origins);
    map.values().cloned().collect()
  }

  fn find_oldest_idle_slot(&self) -> Option<Arc<Slot<P>>> {
    let slots = self.snapshot_slots();
    let mut best: Option<(Instant, Arc<Slot<P>>)> = None;
    for candidate in slots {
      let since = candidate.lock_state().pool.oldest_idle();
      if let Some(since) = since
        && best.as_ref().is_none_or(|(oldest, _)| since < *oldest)
      {
        best = Some((since, candidate));
      }
    }
    best.map(|(_, slot)| slot)
  }

  fn acquire_permit(&self, now: Instant) -> Option<Permit> {
    loop {
      if let Some(permit) = self.permits.try_acquire() {
        return Some(permit);
      }
      if self.idle.load(Ordering::Acquire) == 0 {
        return None;
      }
      let Some(victim) = self.find_oldest_idle_slot() else {
        return self.permits.try_acquire();
      };
      let mut after = AfterLock::new();
      let taken = {
        let mut guard = victim.lock_state();
        let state = &mut *guard;
        let idle_before = state.pool.idle();
        let taken = {
          let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after);
          state.pool.take_oldest_idle(now, &mut tell)
        };
        finish_cs(state, self, now, idle_before, &mut after);
        taken
      };
      if let Some(pooled) = taken {
        let Pooled {
          connection, permit, ..
        } = pooled;
        drop(connection);
        after.run(&victim, self);
        return Some(permit);
      }
      after.run(&victim, self);
    }
  }

  fn evict_oldest_idle(&self, now: Instant) -> bool {
    loop {
      if self.idle.load(Ordering::Acquire) == 0 {
        return false;
      }
      let Some(victim) = self.find_oldest_idle_slot() else {
        return false;
      };
      let mut after = AfterLock::new();
      let taken = {
        let mut guard = victim.lock_state();
        let state = &mut *guard;
        let idle_before = state.pool.idle();
        let taken = {
          let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after);
          state.pool.take_oldest_idle(now, &mut tell)
        };
        finish_cs(state, self, now, idle_before, &mut after);
        taken
      };
      if let Some(pooled) = taken {
        pooled.close();
        after.run(&victim, self);
        return true;
      }
      after.run(&victim, self);
    }
  }

  /// At most once a second, sweeps all origins and closes idle connections whose deadline passed.
  fn maybe_sweep(&self, now: Instant) {
    if self.idle.load(Ordering::Relaxed) == 0 {
      return;
    }
    let elapsed_ms = u64::try_from(now.saturating_duration_since(self.born).as_millis())
      .unwrap_or(NEVER_SWEPT.saturating_sub(1))
      .min(NEVER_SWEPT.saturating_sub(1));
    let prev = self.last_sweep_ms.load(Ordering::Relaxed);
    if prev != NEVER_SWEPT && elapsed_ms.saturating_sub(prev) < SWEEP_INTERVAL_MS {
      return;
    }
    if self
      .last_sweep_ms
      .compare_exchange(prev, elapsed_ms, Ordering::AcqRel, Ordering::Relaxed)
      .is_err()
    {
      return;
    }
    for slot in self.snapshot_slots() {
      let mut after = AfterLock::new();
      {
        let mut guard = slot.lock_state();
        let state = &mut *guard;
        if state.retired {
          continue;
        }
        let idle_before = state.pool.idle();
        finish_cs(state, self, now, idle_before, &mut after);
      }
      after.run(&slot, self);
    }
  }

  fn stats(&self) -> PoolStats {
    let mut dialing = 0usize;
    let mut busy = 0usize;
    let mut idle = 0usize;
    let mut shared = 0usize;
    let mut draining = 0usize;
    let mut waiting = 0usize;
    let map = read_lock(&self.origins);
    for slot in map.values() {
      let stats = lock(&slot.state).pool.stats();
      dialing = dialing.saturating_add(stats.dialing());
      busy = busy.saturating_add(stats.busy());
      idle = idle.saturating_add(stats.idle());
      shared = shared.saturating_add(stats.shared());
      draining = draining.saturating_add(stats.draining());
      waiting = waiting.saturating_add(stats.waiting());
    }
    PoolStats::default()
      .with_dialing(dialing)
      .with_busy(busy)
      .with_idle(idle)
      .with_shared(shared)
      .with_draining(draining)
      .with_waiting(waiting)
  }
}

/// Side effects collected under a slot lock and executed strictly after unlocking.
struct AfterLock<P: BlockingProtocol> {
  threads: Vec<Thread>,
  close_exclusive: Vec<Pooled<P::Exclusive>>,
  retire: bool,
}

impl<P: BlockingProtocol> AfterLock<P> {
  const fn new() -> Self {
    Self {
      threads: Vec::new(),
      close_exclusive: Vec::new(),
      retire: false,
    }
  }

  fn run(mut self, slot: &Arc<Slot<P>>, inner: &Inner<P>) {
    for pooled in self.close_exclusive.drain(..) {
      pooled.close();
    }
    for thread in self.threads.drain(..) {
      thread.unpark();
    }
    if self.retire {
      inner.try_retire(slot);
    }
  }
}

/// Records `go` in waiter `key`'s entry under the slot lock and queues its thread to unpark after
/// unlocking.
fn tell_waiter<P: BlockingProtocol>(
  entries: &mut Entries<Entry<P>>,
  key: usize,
  go: PoolGo<P>,
  dial_error: Option<&Error>,
  after: &mut AfterLock<P>,
) {
  let err = if matches!(go, Go::Fail) {
    dial_error.cloned()
  } else {
    None
  };
  if let Some(entry) = entries.get_mut(key) {
    debug_assert!(entry.given.is_none(), "waiter was told twice");
    entry.given = Some(go);
    entry.error = err;
    if let Some(thread) = entry.thread.take() {
      after.threads.push(thread);
    }
  }
}

/// Finishes every slot critical section: expires idle connections due at `now`, updates the global
/// idle count by the net delta, and marks empty slots for retirement.
fn finish_cs<P: BlockingProtocol>(
  state: &mut State<P>,
  inner: &Inner<P>,
  now: Instant,
  idle_before: usize,
  after: &mut AfterLock<P>,
) {
  while state.pool.deadline().is_some_and(|at| at <= now) {
    let expired = {
      let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, after);
      state.pool.expire(now, &mut tell)
    };
    match expired {
      Some(pooled) => after.close_exclusive.push(pooled),
      None => break,
    }
  }

  let idle_after = state.pool.idle();
  if idle_after > idle_before {
    inner
      .idle
      .fetch_add(idle_after.saturating_sub(idle_before), Ordering::AcqRel);
  } else if idle_before > idle_after {
    inner
      .idle
      .fetch_sub(idle_before.saturating_sub(idle_after), Ordering::AcqRel);
  }

  if state.pool.is_empty() && !state.retired {
    after.retire = true;
  }
}

/// Checked-out blocking connection together with its pool [`BlockingHome`].
pub(crate) struct BlockingLease<P: BlockingProtocol> {
  pub(crate) connection: P::Exclusive,
  pub(crate) home: BlockingHome<P>,
}

/// Handle returning a blocking exclusive connection to its [`BlockingPool`], or notifying the pool
/// on drop when the connection closes.
pub(crate) struct BlockingHome<P: BlockingProtocol> {
  slot: Option<Weak<dyn Any + Send + Sync>>,
  permit: Option<Permit>,
  used: bool,
  hint: Option<Duration>,
  _protocol: PhantomData<fn() -> P>,
}

impl<P: BlockingProtocol> BlockingHome<P> {
  fn new(
    slot: Weak<dyn Any + Send + Sync>,
    permit: Permit,
    used: bool,
    hint: Option<Duration>,
  ) -> Self {
    Self {
      slot: Some(slot),
      permit: Some(permit),
      used,
      hint,
      _protocol: PhantomData,
    }
  }
}

impl<P: BlockingProtocol> Parking<P::Exclusive> for BlockingHome<P> {
  fn park(mut self, connection: P::Exclusive, hint: Option<Duration>) {
    let Some(permit) = self.permit.take() else {
      drop(connection);
      return;
    };
    let Some(slot_any) = self.slot.take() else {
      drop(connection);
      drop(permit);
      return;
    };
    let effective_hint = hint.or(self.hint);
    park_exclusive::<P>(&slot_any, connection, permit, effective_hint);
  }

  fn is_reused(&self) -> bool {
    self.used
  }
}

impl<P: BlockingProtocol> Drop for BlockingHome<P> {
  fn drop(&mut self) {
    let Some(permit) = self.permit.take() else {
      return;
    };
    // Release the permit first, then notify the slot that the busy connection closed.
    drop(permit);
    if let Some(slot_any) = self.slot.take() {
      close_exclusive_in_slot::<P>(&slot_any);
    }
  }
}

/// Thread-safe blocking connection pool with no background threads.
pub(crate) struct BlockingPool<P: BlockingProtocol> {
  inner: Arc<Inner<P>>,
}

impl<P: BlockingProtocol> Clone for BlockingPool<P> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

/// Action decided under a slot lock and executed outside the lock.
enum NextAction<P: BlockingProtocol> {
  CheckExclusive(Pooled<P::Exclusive>),
  Wait {
    key: usize,
  },
  Dial {
    key: usize,
    replaced: Option<Pooled<P::Exclusive>>,
  },
  Fail(Error),
}

enum WaitOutcome<P: BlockingProtocol> {
  Action(NextAction<P>),
  TimedOut,
  Continue,
}

/// Panic-safe guard for an in-flight blocking dial.
struct DialGuard<P: BlockingProtocol> {
  slot: Weak<Slot<P>>,
  want: Want,
  key: Option<usize>,
  permit: Option<Permit>,
  armed: bool,
}

impl<P: BlockingProtocol> DialGuard<P> {
  fn new(slot: Weak<Slot<P>>, want: Want, key: Option<usize>, permit: Option<Permit>) -> Self {
    Self {
      slot,
      want,
      key,
      permit,
      armed: true,
    }
  }

  fn disarm(mut self) -> (Want, Option<usize>, Option<Permit>) {
    self.armed = false;
    (self.want, self.key.take(), self.permit.take())
  }
}

impl<P: BlockingProtocol> Drop for DialGuard<P> {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    self.armed = false;
    drop(self.permit.take());

    let Some(slot) = self.slot.upgrade() else {
      return;
    };
    let Some(inner) = slot.inner.upgrade() else {
      return;
    };
    let now = Instant::now();
    let mut after = AfterLock::new();
    {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();
      if let Some(key) = self.key.take() {
        state.pool.cancel(key);
        let _ = state.entries.try_remove(key);
      }
      {
        let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after);
        state.pool.gave_up(now, self.want, &mut tell);
      }
      finish_cs(state, &inner, now, idle_before, &mut after);
    }
    after.run(&slot, &inner);
  }
}

/// Panic-safe guard while inspecting an idle exclusive connection outside the slot lock.
struct CheckGuard<P: BlockingProtocol> {
  slot: Weak<dyn Any + Send + Sync>,
  pooled: Option<Pooled<P::Exclusive>>,
}

impl<P: BlockingProtocol> Drop for CheckGuard<P> {
  fn drop(&mut self) {
    if let Some(pooled) = self.pooled.take() {
      pooled.close();
      close_exclusive_in_slot::<P>(&self.slot);
    }
  }
}

impl<P: BlockingProtocol> BlockingPool<P> {
  pub(crate) fn new(protocol: P, limits: PoolLimits, timeouts: &Timeouts) -> Self {
    Self {
      inner: Inner::new(protocol, limits, timeouts),
    }
  }

  pub(crate) fn stats(&self) -> PoolStats {
    self.inner.stats()
  }

  #[cfg(test)]
  pub(crate) fn permits_used(&self) -> usize {
    self.inner.permits.used()
  }

  /// Checks out an exclusive connection for `to`, bounded by `pool_wait` and `total`.
  pub(crate) fn checkout(
    &self,
    to: &Origin,
    want: Want,
    total: Option<Instant>,
  ) -> Result<BlockingLease<P>, Error> {
    let started = Instant::now();
    if total.is_some_and(|at| started >= at) {
      return Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
      ));
    }

    self.inner.maybe_sweep(started);

    let pool_wait_deadline = self
      .inner
      .pool_wait
      .and_then(|limit| started.checked_add(limit));
    let wait_deadline = earlier_instant(pool_wait_deadline, total);

    let (slot, mut action) = self.step_ask(to, started, want);

    loop {
      match action {
        NextAction::CheckExclusive(pooled) => {
          if !pooled.used {
            let Pooled {
              connection,
              permit,
              used,
              hint,
            } = pooled;
            let home = BlockingHome::new(Weak::clone(&slot.self_any), permit, used, hint);
            return Ok(BlockingLease { connection, home });
          }

          let mut guard = CheckGuard::<P> {
            slot: Weak::clone(&slot.self_any),
            pooled: Some(pooled),
          };
          let is_spoiled = guard
            .pooled
            .as_mut()
            .is_none_or(|p| p.connection.is_spoiled());
          let Some(pooled) = guard.pooled.take() else {
            return Err(Error::new(ErrorKind::Internal, RetryClass::Unprocessed));
          };

          if !is_spoiled {
            let Pooled {
              connection,
              permit,
              used,
              hint,
            } = pooled;
            let home = BlockingHome::new(Weak::clone(&slot.self_any), permit, used, hint);
            return Ok(BlockingLease { connection, home });
          }

          // Dead connection: close it, release permit, and call `pool.again` so this request
          // keeps its place.
          pooled.close();
          let now = Instant::now();
          let mut after = AfterLock::new();
          action = {
            let mut state_guard = slot.lock_state();
            let state = &mut *state_guard;
            let idle_before = state.pool.idle();
            let answer = {
              let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after);
              state.pool.again(now, want, &mut tell)
            };
            let next = handle_checkout_in_lock(state, None, want, answer, None);
            finish_cs(state, &self.inner, now, idle_before, &mut after);
            next
          };
          after.run(&slot, &self.inner);
        }
        NextAction::Wait { key } => {
          action = self.step_wait(&slot, want, key, pool_wait_deadline, total, wait_deadline)?;
        }
        NextAction::Dial { key, replaced } => {
          action = self.step_dial(&slot, to, want, key, replaced, total);
        }
        NextAction::Fail(err) => return Err(err),
      }
    }
  }

  fn step_ask(&self, to: &Origin, now: Instant, want: Want) -> (Arc<Slot<P>>, NextAction<P>) {
    loop {
      let slot = self.inner.lookup_slot(to);
      let mut after = AfterLock::new();
      let action = {
        let mut guard = slot.lock_state();
        let state = &mut *guard;
        if state.retired {
          None
        } else {
          let idle_before = state.pool.idle();
          let answer = state.pool.checkout(now, want);
          let action = handle_checkout_in_lock(state, None, want, answer, None);
          finish_cs(state, &self.inner, now, idle_before, &mut after);
          Some(action)
        }
      };
      if let Some(action) = action {
        after.run(&slot, &self.inner);
        return (slot, action);
      }
    }
  }

  fn step_wait(
    &self,
    slot: &Arc<Slot<P>>,
    want: Want,
    key: usize,
    pool_wait_deadline: Option<Instant>,
    total: Option<Instant>,
    wait_deadline: Option<Instant>,
  ) -> Result<NextAction<P>, Error> {
    loop {
      let timed_out = match wait_deadline {
        Some(at) => {
          let now = Instant::now();
          match at.checked_duration_since(now) {
            Some(remains) if !remains.is_zero() => {
              thread::park_timeout(remains);
              false
            }
            _ => true,
          }
        }
        None => {
          thread::park();
          false
        }
      };

      let now = Instant::now();
      let mut after = AfterLock::new();
      let outcome = {
        let mut guard = slot.lock_state();
        let state = &mut *guard;
        let idle_before = state.pool.idle();

        // Always inspect the entry before cancelling so a gift arriving at the exact timeout
        // instant is used and never lost.
        let taken = state.entries.get_mut(key).and_then(|entry| {
          let go = entry.given.take()?;
          let err = entry.error.take();
          Some((go, err))
        });

        let outcome = if let Some((go, err)) = taken {
          WaitOutcome::Action(handle_checkout_in_lock(
            state,
            Some(key),
            want,
            Checkout::Go(go),
            err,
          ))
        } else if timed_out || wait_deadline.is_some_and(|at| now >= at) {
          state.pool.cancel(key);
          let _ = state.entries.try_remove(key);
          WaitOutcome::TimedOut
        } else {
          if let Some(entry) = state.entries.get_mut(key) {
            entry.thread = Some(thread::current());
          }
          WaitOutcome::Continue
        };

        finish_cs(state, &self.inner, now, idle_before, &mut after);
        outcome
      };
      after.run(slot, &self.inner);

      match outcome {
        WaitOutcome::Action(action) => return Ok(action),
        WaitOutcome::TimedOut => {
          return Err(wait_timeout_error(pool_wait_deadline, total));
        }
        WaitOutcome::Continue => {}
      }
    }
  }

  fn step_dial(
    &self,
    slot: &Arc<Slot<P>>,
    to: &Origin,
    want: Want,
    key: usize,
    replaced: Option<Pooled<P::Exclusive>>,
    total: Option<Instant>,
  ) -> NextAction<P> {
    let mut guard = DialGuard::new(Arc::downgrade(slot), want, Some(key), None);
    let permit = if let Some(pooled) = replaced {
      let Pooled {
        connection, permit, ..
      } = pooled;
      drop(connection);
      Some(permit)
    } else {
      self.inner.acquire_permit(Instant::now())
    };

    let Some(permit) = permit else {
      let err = Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed);
      return settle_dial(slot, &self.inner, guard, Err(err));
    };

    guard.permit = Some(permit);
    let result = self.inner.protocol.connect(to, total);
    settle_dial(slot, &self.inner, guard, result)
  }
}

fn handle_checkout_in_lock<P: BlockingProtocol>(
  state: &mut State<P>,
  existing_key: Option<usize>,
  want: Want,
  answer: Checkout<Pooled<P::Exclusive>, NoShared>,
  error: Option<Error>,
) -> NextAction<P> {
  let remove_entry = |entries: &mut Entries<Entry<P>>| {
    if let Some(key) = existing_key {
      let _ = entries.try_remove(key);
    }
  };

  match answer {
    Checkout::Go(Go::Take(pooled)) => {
      remove_entry(&mut state.entries);
      NextAction::CheckExclusive(pooled)
    }
    Checkout::Go(Go::Share(shared)) => match shared {},
    Checkout::Go(go @ (Go::Dial | Go::Replace(_))) => {
      let replaced = match go {
        Go::Replace(pooled) => Some(pooled),
        _ => None,
      };
      // Blocking dials run on the caller's thread and do not wait `Beside`, but still keep an
      // entry key for `Pool::dialed`.
      let key = match existing_key {
        Some(key) => {
          if let Some(entry) = state.entries.get_mut(key) {
            entry.thread = None;
          }
          key
        }
        None => state.entries.insert(Entry::new(None)),
      };
      NextAction::Dial { key, replaced }
    }
    Checkout::Go(Go::Fail) => {
      remove_entry(&mut state.entries);
      let err = error.unwrap_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
      NextAction::Fail(err)
    }
    Checkout::Wait(reason) => {
      let key = match existing_key {
        Some(key) => {
          if let Some(entry) = state.entries.get_mut(key) {
            entry.thread = Some(thread::current());
          }
          key
        }
        None => state.entries.insert(Entry::new(Some(thread::current()))),
      };
      state.pool.wait(want, reason, key);
      NextAction::Wait { key }
    }
    Checkout::Full => {
      remove_entry(&mut state.entries);
      NextAction::Fail(Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed))
    }
  }
}

fn settle_dial<P: BlockingProtocol>(
  slot: &Arc<Slot<P>>,
  inner: &Inner<P>,
  guard: DialGuard<P>,
  result: Result<P::Exclusive, Error>,
) -> NextAction<P> {
  let (want, key, permit) = guard.disarm();
  let (outcome, dial_error) = match result {
    Ok(connection) => match permit {
      Some(permit) => (
        Dialed::Exclusive(Pooled {
          connection,
          permit,
          used: false,
          hint: None,
        }),
        None,
      ),
      None => {
        drop(connection);
        (
          Dialed::Failed,
          Some(Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed)),
        )
      }
    },
    Err(err) => {
      drop(permit);
      (Dialed::Failed, Some(err))
    }
  };

  let now = Instant::now();
  let mut after = AfterLock::new();
  let action = {
    let mut state_guard = slot.lock_state();
    let state = &mut *state_guard;
    let idle_before = state.pool.idle();

    let mut settled = {
      let mut tell = |waiter, order| {
        tell_waiter(
          &mut state.entries,
          waiter,
          order,
          dial_error.as_ref(),
          &mut after,
        );
      };
      state.pool.dialed(now, want, key, outcome, &mut tell)
    };
    let next = match settled.next() {
      Some(next) => handle_checkout_in_lock(state, key, want, next, dial_error),
      None => {
        if let Some(k) = key {
          let _ = state.entries.try_remove(k);
        }
        NextAction::Fail(
          dial_error.unwrap_or_else(|| Error::new(ErrorKind::Internal, RetryClass::Unprocessed)),
        )
      }
    };
    finish_cs(state, inner, now, idle_before, &mut after);
    next
  };
  after.run(slot, inner);
  action
}

fn park_exclusive<P: BlockingProtocol>(
  slot_any: &Weak<dyn Any + Send + Sync>,
  connection: P::Exclusive,
  permit: Permit,
  hint: Option<Duration>,
) {
  let Some(slot) = upgrade_slot::<P>(slot_any) else {
    drop(connection);
    drop(permit);
    return;
  };
  let Some(inner) = slot.inner.upgrade() else {
    drop(connection);
    drop(permit);
    return;
  };

  let now = Instant::now();
  let pooled = Pooled {
    connection,
    permit,
    used: true,
    hint,
  };

  let mut after = AfterLock::new();
  let went_idle = {
    let mut guard = slot.lock_state();
    let state = &mut *guard;
    let idle_before = state.pool.idle();
    let back = {
      let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after);
      state.pool.park(now, pooled, hint, &mut tell)
    };
    let went_idle = back.is_none() && state.pool.idle() > idle_before;
    if let Some(rejected) = back {
      after.close_exclusive.push(rejected);
    }
    finish_cs(state, &inner, now, idle_before, &mut after);
    went_idle
  };
  after.run(&slot, &inner);

  if went_idle {
    while inner.idle.load(Ordering::Acquire) > inner.limits.max_idle() {
      if !inner.evict_oldest_idle(now) {
        break;
      }
    }
  }
}

fn close_exclusive_in_slot<P: BlockingProtocol>(slot_any: &Weak<dyn Any + Send + Sync>) {
  let Some(slot) = upgrade_slot::<P>(slot_any) else {
    return;
  };
  let Some(inner) = slot.inner.upgrade() else {
    return;
  };

  let now = Instant::now();
  let mut after = AfterLock::new();
  {
    let mut guard = slot.lock_state();
    let state = &mut *guard;
    let idle_before = state.pool.idle();
    {
      let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after);
      state.pool.closed(now, &mut tell);
    }
    finish_cs(state, &inner, now, idle_before, &mut after);
  }
  after.run(&slot, &inner);
}

fn upgrade_slot<P: BlockingProtocol>(
  slot_any: &Weak<dyn Any + Send + Sync>,
) -> Option<Arc<Slot<P>>> {
  slot_any.upgrade()?.downcast::<Slot<P>>().ok()
}

fn earlier_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
  match (a, b) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (a, b) => a.or(b),
  }
}

fn wait_timeout_error(pool_wait: Option<Instant>, total: Option<Instant>) -> Error {
  let is_total = match (pool_wait, total) {
    (Some(pw), Some(tot)) => tot <= pw,
    (None, Some(_)) => true,
    (_, None) => false,
  };
  let phase = if is_total {
    Phase::Total
  } else {
    Phase::PoolWait
  };
  Error::new(ErrorKind::Timeout(phase), RetryClass::Unprocessed)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
  rw.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
  rw.write().unwrap_or_else(PoisonError::into_inner)
}
