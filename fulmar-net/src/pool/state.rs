//! Shared pool state, per-origin slots, permits, marks, and post-lock effects.
//!
//! Lock order: always the origin map first, then at most one origin slot. A holder of a slot lock
//! never touches the map, never locks a second slot, never wakes or drops a replaced waker, never
//! drops a connection, and never acquires a permit. The way to the janitor has a lock of its own,
//! and whoever holds that one takes no other.

use super::{
  checkout::LateDial,
  janitor::Handover,
  sync::{
    self, AtomicBool, AtomicUsize, AtomicWaker, MapState, Mutex, MutexGuard, Ordering, RwLock,
  },
};
use crate::Protocol;
use fulmar_proto::{
  Error, Origin, Version,
  pool::{Go, Pool, PoolLimits, PoolStats, Shared},
};
use slab::Slab;
use std::{
  any::Any,
  collections::HashMap,
  sync::{Arc, Weak},
  task::{Wake, Waker},
  time::{Duration, Instant},
};

/// The underlying per-origin state machine type.
pub(super) type Machine<P> =
  Pool<Pooled<<P as Protocol>::Exclusive>, Kept<<P as Protocol>::Shared>, usize>;

/// Order produced by the state machine for a waiter or caller.
pub(super) type PoolGo<P> = Go<Pooled<<P as Protocol>::Exclusive>, Kept<<P as Protocol>::Shared>>;

/// Test-only fault-injection switches for verifying that `loom` catches missing hand-over rules.
#[cfg(all(test, fulmar_loom))]
#[derive(Clone, Copy, Default)]
pub(super) struct Faults {
  /// Writes the waiter's gift into its entry only after releasing the slot lock.
  pub(super) fill_after_unlock: bool,
  /// Skips inspecting a waiter's entry when the waiter future is dropped.
  pub(super) drop_forgets_entry: bool,
  /// Removes an empty slot from the map without marking it as retired.
  pub(super) retire_without_mark: bool,
}

/// Global permit counter across all origins: every live connection and every active dial holds one.
pub(super) struct Permits {
  used: AtomicUsize,
  max: usize,
}

/// RAII token representing one slot against [`PoolLimits::max_connections`].
pub(super) struct Permit {
  permits: Arc<Permits>,
}

impl Permits {
  /// Creates a permit pool allowing at most `max` concurrent permits.
  pub(super) fn new(max: usize) -> Arc<Self> {
    Arc::new(Self {
      used: AtomicUsize::new(0),
      max,
    })
  }

  /// Acquires one permit without blocking if fewer than `max` are in use.
  pub(super) fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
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

  /// Whether there is one more.
  pub(super) fn is_one_left(&self) -> bool {
    self.used.load(Ordering::Acquire) < self.max
  }

  /// Number of permits currently held.
  #[cfg(all(test, any(fulmar_loom, feature = "tokio")))]
  pub(super) fn used(&self) -> usize {
    self.used.load(Ordering::Acquire)
  }
}

impl Drop for Permit {
  fn drop(&mut self) {
    let prev = self.permits.used.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(prev > 0, "permit count underflow");
  }
}

/// Published sleep state of the background janitor task.
#[derive(Clone, Copy)]
enum JanitorDeadline {
  /// The janitor is mid-round (or not yet asleep), so any newly parked deadline wakes it.
  Any,
  /// The janitor is asleep until the given instant, or indefinitely when `None`.
  Sleeping(Option<Instant>),
}

/// Shared coordination state between the pool, connection marks, and the janitor task.
pub(super) struct Janitor {
  pub(super) waker: AtomicWaker,
  pub(super) running: AtomicBool,
  deadline: Mutex<JanitorDeadline>,
  #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
  wakes: AtomicUsize,
  #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
  rounds: AtomicUsize,
}

impl Janitor {
  /// Creates an idle janitor coordination block.
  pub(super) fn new() -> Arc<Self> {
    Arc::new(Self {
      waker: AtomicWaker::new(),
      running: AtomicBool::new(false),
      deadline: Mutex::new(JanitorDeadline::Any),
      #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
      wakes: AtomicUsize::new(0),
      #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
      rounds: AtomicUsize::new(0),
    })
  }

  /// Wakes the janitor task if one is parked.
  pub(super) fn wake(&self) {
    #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
    self.wakes.fetch_add(1, Ordering::Relaxed);
    self.waker.wake();
  }

  /// Publishes that the janitor is currently scanning and should be woken for any new deadline.
  pub(super) fn publish_any(&self) {
    *sync::lock(&self.deadline) = JanitorDeadline::Any;
  }

  /// Publishes the earliest idle deadline the janitor is about to sleep for.
  pub(super) fn publish_sleeping(&self, at: Option<Instant>) {
    *sync::lock(&self.deadline) = JanitorDeadline::Sleeping(at);
  }

  /// Returns whether a connection parked with `deadline` needs to wake the janitor.
  pub(super) fn should_wake_for(&self, deadline: Option<Instant>) -> bool {
    let Some(at) = deadline else {
      return false;
    };
    match *sync::lock(&self.deadline) {
      JanitorDeadline::Any | JanitorDeadline::Sleeping(None) => true,
      JanitorDeadline::Sleeping(Some(published)) => published > at,
    }
  }

  /// Records that the janitor began a sweep round.
  #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
  pub(super) fn note_round(&self) {
    self.rounds.fetch_add(1, Ordering::Relaxed);
  }

  /// Number of times [`wake`](Self::wake) was called.
  #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
  pub(super) fn wakes(&self) -> usize {
    self.wakes.load(Ordering::Relaxed)
  }

  /// Number of sweep rounds the janitor has executed.
  #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
  pub(super) fn rounds(&self) -> usize {
    self.rounds.load(Ordering::Relaxed)
  }

  /// Whether a janitor future is currently alive.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn is_running(&self) -> bool {
    self.running.load(Ordering::Acquire)
  }
}

/// Clears the janitor's running flag if the janitor future completes or is dropped with its runtime.
pub(super) struct JanitorGuard {
  pub(super) janitor: Arc<Janitor>,
}

impl JanitorGuard {
  /// Wraps the janitor state so its running flag is always released on drop.
  pub(super) fn new(janitor: Arc<Janitor>) -> Self {
    Self { janitor }
  }
}

impl Drop for JanitorGuard {
  fn drop(&mut self) {
    self.janitor.waker.clear();
    self.janitor.publish_any();
    self.janitor.running.store(false, Ordering::Release);
  }
}

/// Per-connection waker target: records that the connection had an event and wakes the janitor.
pub(super) struct Mark {
  set: AtomicBool,
  janitor: Arc<Janitor>,
}

impl Mark {
  /// Creates an unset mark.
  pub(super) fn new(janitor: Arc<Janitor>) -> Arc<Self> {
    Arc::new(Self {
      set: AtomicBool::new(false),
      janitor,
    })
  }

  /// Creates a mark that starts set, so the janitor polls the connection on its next round.
  pub(super) fn new_set(janitor: Arc<Janitor>) -> Arc<Self> {
    Arc::new(Self {
      set: AtomicBool::new(true),
      janitor,
    })
  }

  /// Returns whether the mark is currently set.
  pub(super) fn is_set(&self) -> bool {
    self.set.load(Ordering::SeqCst)
  }

  /// Clears the mark and returns whether it was set.
  pub(super) fn take(&self) -> bool {
    if !self.set.load(Ordering::SeqCst) {
      return false;
    }
    self.set.swap(false, Ordering::SeqCst)
  }
}

impl Wake for Mark {
  fn wake(self: Arc<Self>) {
    self.wake_by_ref();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.set.store(true, Ordering::SeqCst);
    self.janitor.wake();
  }
}

/// An exclusive connection stored inside the pool machine.
pub(super) struct Pooled<X> {
  pub(super) connection: X,
  pub(super) permit: Permit,
  pub(super) used: bool,
  pub(super) hint: Option<Duration>,
  pub(super) mark: Arc<Mark>,
}

impl<X> Pooled<X> {
  /// Closes the connection first and only then releases its permit, so no limit is passed on the
  /// wire.
  pub(super) fn close(self) {
    let Self {
      connection, permit, ..
    } = self;
    drop(connection);
    drop(permit);
  }
}

/// A shared connection stored inside the pool machine.
pub(super) struct Kept<S> {
  pub(super) handle: S,
  pub(super) permit: Arc<Permit>,
  pub(super) born: Instant,
  pub(super) born_epoch: usize,
  pub(super) mark: Arc<Mark>,
}

impl<S: Clone> Clone for Kept<S> {
  fn clone(&self) -> Self {
    Self {
      handle: self.handle.clone(),
      permit: Arc::clone(&self.permit),
      born: self.born,
      born_epoch: self.born_epoch,
      mark: Arc::clone(&self.mark),
    }
  }
}

impl<S: Shared> Shared for Kept<S> {
  fn version(&self) -> Version {
    self.handle.version()
  }

  fn is_open(&self) -> bool {
    self.handle.is_open()
  }

  fn free_streams(&self) -> usize {
    self.handle.free_streams()
  }

  fn queued(&self) -> usize {
    self.handle.queued()
  }
}

/// Per-waiter slot stored behind the origin's mutex.
pub(super) struct Entry<P: Protocol> {
  pub(super) given: Option<PoolGo<P>>,
  pub(super) error: Option<Error>,
  pub(super) waker: Option<Waker>,
}

impl<P: Protocol> Entry<P> {
  /// Creates an entry with no gift yet and an optional initial waker.
  pub(super) fn new(waker: Option<Waker>) -> Self {
    Self {
      given: None,
      error: None,
      waker,
    }
  }
}

/// Per-origin state protected by [`Slot::state`].
pub(super) struct State<P: Protocol> {
  pub(super) pool: Machine<P>,
  pub(super) entries: Slab<Entry<P>>,
  pub(super) retired: bool,
}

/// One origin's pool slot in [`Inner::origins`].
pub(super) struct Slot<P: Protocol> {
  pub(super) id: u64,
  pub(super) state: Mutex<State<P>>,
  pub(super) inner: Weak<Inner<P>>,
  pub(super) origin: Origin,
  /// Type-erased weak self-reference used by [`Home`](super::Home) to avoid recursive auto-trait
  /// cycles when a `Protocol::Exclusive` stores `Home<Self>`.
  pub(super) self_any: Weak<dyn Any + Send + Sync>,
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  locks: AtomicUsize,
}

impl<P: Protocol> Slot<P> {
  /// Allocates a fresh slot for `origin`.
  pub(super) fn new(
    id: u64,
    limits: PoolLimits,
    idle_time: Option<Duration>,
    only_exclusive: bool,
    origin: Origin,
    inner: Weak<Inner<P>>,
  ) -> Arc<Self> {
    Arc::new_cyclic(|weak| {
      let self_any: Weak<dyn Any + Send + Sync> = weak.clone();
      Self {
        id,
        state: Mutex::new(State {
          pool: Pool::new(limits, idle_time, only_exclusive),
          entries: Slab::new(),
          retired: false,
        }),
        inner,
        origin,
        self_any,
        #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
        locks: AtomicUsize::new(0),
      }
    })
  }

  /// Locks this slot's state for a pool operation.
  pub(super) fn lock_state(&self) -> MutexGuard<'_, State<P>> {
    #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
    self.locks.fetch_add(1, Ordering::Relaxed);
    sync::lock(&self.state)
  }

  /// Number of operational locks taken on this slot.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn lock_count(&self) -> usize {
    self.locks.load(Ordering::Relaxed)
  }
}

struct Origins<P: Protocol> {
  map: HashMap<Origin, Arc<Slot<P>>, MapState>,
  next_slot_id: u64,
}

/// Shared pool interior behind `Arc`. Dropping the last handle drops all idle connections and wakes
/// the janitor so it exits.
pub(super) struct Inner<P: Protocol> {
  pub(super) protocol: P,
  pub(super) limits: PoolLimits,
  pub(super) pool_wait: Option<Duration>,
  pub(super) idle_time: Option<Duration>,
  pub(super) now: fn() -> Instant,
  origins: RwLock<Origins<P>>,
  pub(super) permits: Arc<Permits>,
  pub(super) idle: AtomicUsize,
  shared_epoch: AtomicUsize,
  pub(super) janitor: Arc<Janitor>,
  /// How a dial whose request has gone comes to the janitor.
  pub(super) handover: Mutex<Handover<LateDial<P>>>,
  #[cfg(all(test, fulmar_loom))]
  pub(super) faults: Faults,
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  map_reads: AtomicUsize,
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  map_writes: AtomicUsize,
}

impl<P: Protocol> Drop for Inner<P> {
  fn drop(&mut self) {
    // Wake the janitor so it observes that the pool is gone and ends.
    self.janitor.wake();
  }
}

impl<P: Protocol> Inner<P> {
  /// Creates a new pool interior.
  pub(super) fn new(
    protocol: P,
    limits: PoolLimits,
    pool_wait: Option<Duration>,
    idle_time: Option<Duration>,
    now: fn() -> Instant,
    #[cfg(all(test, fulmar_loom))] faults: Faults,
  ) -> Arc<Self> {
    Arc::new(Self {
      protocol,
      limits,
      pool_wait,
      idle_time,
      now,
      origins: RwLock::new(Origins {
        map: HashMap::default(),
        next_slot_id: 0,
      }),
      permits: Permits::new(limits.max_connections()),
      idle: AtomicUsize::new(0),
      shared_epoch: AtomicUsize::new(0),
      janitor: Janitor::new(),
      handover: Mutex::new(Handover::new()),
      #[cfg(all(test, fulmar_loom))]
      faults,
      #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
      map_reads: AtomicUsize::new(0),
      #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
      map_writes: AtomicUsize::new(0),
    })
  }

  /// Current epoch for ordering shared connection births relative to checkout starts when two
  /// timestamps share the same `Instant`.
  pub(super) fn shared_epoch(&self) -> usize {
    self.shared_epoch.load(Ordering::Acquire)
  }

  /// Advances and returns the next shared connection birth epoch.
  pub(super) fn next_shared_epoch(&self) -> usize {
    self
      .shared_epoch
      .fetch_add(1, Ordering::AcqRel)
      .wrapping_add(1)
  }

  /// Looks up `to` in the origin map, inserting an empty slot if missing.
  ///
  /// Releases the map lock before returning so no slot lock is taken while holding the map.
  pub(super) fn lookup_slot(self: &Arc<Self>, to: &Origin) -> Arc<Slot<P>> {
    {
      let origins = sync::read(&self.origins);
      #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
      self.map_reads.fetch_add(1, Ordering::Relaxed);
      if let Some(slot) = origins.map.get(to) {
        return Arc::clone(slot);
      }
    }
    let mut origins = sync::write(&self.origins);
    #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
    self.map_writes.fetch_add(1, Ordering::Relaxed);
    if let Some(slot) = origins.map.get(to) {
      return Arc::clone(slot);
    }
    let id = origins.next_slot_id;
    origins.next_slot_id = origins.next_slot_id.wrapping_add(1);
    let slot = Slot::new(
      id,
      self.limits,
      self.idle_time,
      self.protocol.only_exclusive(to),
      to.clone(),
      Arc::downgrade(self),
    );
    origins.map.insert(to.clone(), Arc::clone(&slot));
    slot
  }

  /// Retires `slot` if it is still empty and still the live entry for its origin.
  ///
  /// Acquires the map write lock first and then the slot lock, keeping the global lock order.
  pub(super) fn try_retire(&self, slot: &Arc<Slot<P>>) {
    let removed = {
      let mut origins = sync::write(&self.origins);
      #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
      self.map_writes.fetch_add(1, Ordering::Relaxed);
      let mut guard = slot.lock_state();
      if !guard.retired
        && guard.pool.is_empty()
        && origins
          .map
          .get(&slot.origin)
          .is_some_and(|current| Arc::ptr_eq(current, slot))
      {
        #[cfg(all(test, fulmar_loom))]
        let should_mark = !self.faults.retire_without_mark;
        #[cfg(not(all(test, fulmar_loom)))]
        let should_mark = true;
        if should_mark {
          guard.retired = true;
        }
        origins.map.remove(&slot.origin)
      } else {
        None
      }
    };
    drop(removed);
  }

  /// Sums pool statistics over all active origins.
  pub(super) fn stats(&self) -> PoolStats {
    let mut dialing = 0usize;
    let mut busy = 0usize;
    let mut idle = 0usize;
    let mut shared = 0usize;
    let mut draining = 0usize;
    let mut waiting = 0usize;
    let origins = sync::read(&self.origins);
    for slot in origins.map.values() {
      let stats = sync::lock(&slot.state).pool.stats();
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

  /// Snapshots all slots currently in the origin map in creation order without holding the map
  /// lock afterwards.
  pub(super) fn snapshot_slots(&self) -> Vec<Arc<Slot<P>>> {
    let mut slots: Vec<Arc<Slot<P>>> = {
      let origins = sync::read(&self.origins);
      #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
      self.map_reads.fetch_add(1, Ordering::Relaxed);
      origins.map.values().cloned().collect()
    };
    slots.sort_unstable_by_key(|slot| slot.id);
    slots
  }

  /// Finds the slot holding the longest-idle connection across all origins, one lock at a time.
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

  /// Acquires a permit for a new dial, evicting the longest-idle exclusive connection across all
  /// origins if `max_connections` is reached and an idle exclusive connection exists.
  ///
  /// Idle shared connections (such as HTTP/2) do not currently evict to make room under
  /// `max_connections`; when no idle exclusive connection exists (`idle == 0`), returns `None`
  /// immediately without locking any other slot.
  pub(super) fn acquire_permit(&self, now: Instant) -> Option<Permit> {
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
          let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, self);
          state.pool.take_oldest_idle(now, &mut tell)
        };
        finish_cs(state, self, now, idle_before, &mut after);
        taken
      };
      if let Some(pooled) = taken {
        let Pooled {
          connection, permit, ..
        } = pooled;
        // Close the evicted connection before waking waiters or starting the new dial.
        drop(connection);
        after.run(&victim, self);
        return Some(permit);
      }
      after.run(&victim, self);
    }
  }

  /// Evicts the single longest-idle connection across all origins and frees its permit.
  ///
  /// Returns `false` if no idle connection remains anywhere in the pool.
  pub(super) fn evict_oldest_idle(&self, now: Instant) -> bool {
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
          let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, self);
          state.pool.take_oldest_idle(now, &mut tell)
        };
        finish_cs(state, self, now, idle_before, &mut after);
        taken
      };
      if let Some(pooled) = taken {
        // Close the connection and release its permit before waking any waiter on the victim slot.
        pooled.close();
        after.run(&victim, self);
        return true;
      }
      after.run(&victim, self);
    }
  }

  /// Number of read locks taken on the origin map.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn map_reads(&self) -> usize {
    self.map_reads.load(Ordering::Relaxed)
  }

  /// Number of write locks taken on the origin map.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn map_writes(&self) -> usize {
    self.map_writes.load(Ordering::Relaxed)
  }

  /// Number of origins currently present in the map.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn origins_len(&self) -> usize {
    sync::read(&self.origins).map.len()
  }

  /// Operational lock count for a specific origin's slot, if present.
  #[cfg(all(test, not(fulmar_loom), feature = "tokio"))]
  pub(super) fn slot_lock_count(&self, origin: &Origin) -> Option<usize> {
    sync::read(&self.origins)
      .map
      .get(origin)
      .map(|slot| slot.lock_count())
  }
}

/// Side effects collected under a slot lock and executed strictly after unlocking.
pub(super) struct AfterLock<P: Protocol> {
  pub(super) wakers: Vec<Waker>,
  pub(super) dropped_wakers: Vec<Waker>,
  pub(super) close_exclusive: Vec<Pooled<P::Exclusive>>,
  pub(super) close_shared: Vec<Kept<P::Shared>>,
  #[cfg(all(test, fulmar_loom))]
  deferred_fills: Vec<(usize, PoolGo<P>, Option<Error>)>,
  pub(super) retire: bool,
}

impl<P: Protocol> AfterLock<P> {
  /// Creates an empty effect bag without allocating.
  pub(super) fn new() -> Self {
    Self {
      wakers: Vec::new(),
      dropped_wakers: Vec::new(),
      close_exclusive: Vec::new(),
      close_shared: Vec::new(),
      #[cfg(all(test, fulmar_loom))]
      deferred_fills: Vec::new(),
      retire: false,
    }
  }

  /// Returns whether `mark` belongs to an exclusive connection scheduled to close in this batch.
  pub(super) fn will_close_mark(&self, mark: &Arc<Mark>) -> bool {
    self
      .close_exclusive
      .iter()
      .any(|pooled| Arc::ptr_eq(&pooled.mark, mark))
  }

  /// Executes all collected side effects outside of any lock.
  pub(super) fn run(mut self, slot: &Arc<Slot<P>>, inner: &Inner<P>) {
    #[cfg(all(test, fulmar_loom))]
    if !self.deferred_fills.is_empty() {
      let mut dropped = Vec::new();
      {
        let mut guard = slot.lock_state();
        for (key, go, err) in self.deferred_fills.drain(..) {
          if let Some(entry) = guard.entries.get_mut(key) {
            entry.given = Some(go);
            entry.error = err;
            if let Some(waker) = entry.waker.take() {
              self.wakers.push(waker);
            }
          } else {
            dropped.push(go);
          }
        }
      }
      drop(dropped);
    }

    drop(self.dropped_wakers);

    // Close removed connections and release their permits before waking waiters that may dial.
    for pooled in self.close_exclusive.drain(..) {
      pooled.close();
    }
    drop(self.close_shared);

    for waker in self.wakers.drain(..) {
      waker.wake();
    }

    if self.retire {
      inner.try_retire(slot);
    }
  }
}

/// Replaces a stored waker unless the existing one already wakes the same task, deferring the drop
/// of any replaced waker until after the lock is released.
pub(super) fn park_waker(place: &mut Option<Waker>, waker: &Waker, dropped: &mut Vec<Waker>) {
  match place {
    Some(existing) if existing.will_wake(waker) => {}
    _ => {
      if let Some(old) = place.replace(waker.clone()) {
        dropped.push(old);
      }
    }
  }
}

/// Records `go` into waiter `key`'s entry under the slot lock and queues its waker to run after
/// unlocking, marking any [`Go::Take`] exclusive connection as reused.
pub(super) fn tell_waiter<P: Protocol>(
  entries: &mut Slab<Entry<P>>,
  key: usize,
  mut go: PoolGo<P>,
  dial_error: Option<&Error>,
  after: &mut AfterLock<P>,
  inner: &Inner<P>,
) {
  if let Go::Take(pooled) = &mut go {
    pooled.used = true;
  }
  tell_waiter_fresh(entries, key, go, dial_error, after, inner);
}

/// Records `go` into waiter `key`'s entry under the slot lock and queues its waker to run after
/// unlocking, preserving `used` on a freshly dialled exclusive handoff.
pub(super) fn tell_waiter_fresh<P: Protocol>(
  entries: &mut Slab<Entry<P>>,
  key: usize,
  go: PoolGo<P>,
  dial_error: Option<&Error>,
  after: &mut AfterLock<P>,
  inner: &Inner<P>,
) {
  let err = if matches!(go, Go::Fail) {
    dial_error.cloned()
  } else {
    None
  };
  #[cfg(not(all(test, fulmar_loom)))]
  let _ = inner;
  #[cfg(all(test, fulmar_loom))]
  if inner.faults.fill_after_unlock {
    if let Some(entry) = entries.get_mut(key)
      && let Some(waker) = entry.waker.take()
    {
      after.wakers.push(waker);
    }
    after.deferred_fills.push((key, go, err));
    return;
  }
  if let Some(entry) = entries.get_mut(key) {
    debug_assert!(entry.given.is_none(), "waiter was told twice");
    entry.given = Some(go);
    entry.error = err;
    if let Some(waker) = entry.waker.take() {
      after.wakers.push(waker);
    }
  }
}

/// Finishes every slot critical section: expires any idle connections due at `now`, adjusts the
/// global idle count by the net change, and marks the slot for retirement if empty.
pub(super) fn finish_cs<P: Protocol>(
  state: &mut State<P>,
  inner: &Inner<P>,
  now: Instant,
  idle_before: usize,
  after: &mut AfterLock<P>,
) {
  while state.pool.deadline().is_some_and(|at| at <= now) {
    let expired = {
      let mut tell = |key, go| tell_waiter(&mut state.entries, key, go, None, after, inner);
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
