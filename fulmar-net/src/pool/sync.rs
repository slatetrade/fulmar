//! Synchronization primitives: `std` and `futures_util`, or `loom` under `cfg(fulmar_loom)`.
//!
//! `Arc` and `Weak` always come from `std::sync`, because `loom` has no `Weak`.

use std::{sync::PoisonError, task::Waker};

#[cfg(fulmar_loom)]
pub(super) use loom::sync::{
  Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[cfg(not(fulmar_loom))]
pub(super) use std::sync::{
  Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard,
  atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// How the pool's map of origins hashes. A `loom` model runs the same code again and again, and the
/// order of the map must be the same each time.
#[cfg(not(fulmar_loom))]
pub(super) type MapState = std::collections::hash_map::RandomState;
#[cfg(fulmar_loom)]
pub(super) type MapState = std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>;

/// An atomic slot for a single [`Waker`].
pub(super) struct AtomicWaker {
  #[cfg(fulmar_loom)]
  inner: loom::future::AtomicWaker,
  #[cfg(not(fulmar_loom))]
  inner: futures_util::task::AtomicWaker,
}

impl AtomicWaker {
  /// Creates an empty waker slot.
  pub(super) fn new() -> Self {
    Self {
      #[cfg(fulmar_loom)]
      inner: loom::future::AtomicWaker::new(),
      #[cfg(not(fulmar_loom))]
      inner: futures_util::task::AtomicWaker::new(),
    }
  }

  /// Registers `waker` to be woken by the next [`wake`](Self::wake).
  pub(super) fn register_by_ref(&self, waker: &Waker) {
    #[cfg(fulmar_loom)]
    self.inner.register(waker.clone());
    #[cfg(not(fulmar_loom))]
    self.inner.register(waker);
  }

  /// Wakes and removes the registered waker, if any.
  pub(super) fn wake(&self) {
    self.inner.wake();
  }

  /// Removes and drops any registered waker without waking it.
  pub(super) fn clear(&self) {
    #[cfg(fulmar_loom)]
    let _ = self.inner.take_waker();
    #[cfg(not(fulmar_loom))]
    let _ = self.inner.take();
  }
}

/// Acquires a mutex, taking poisoned state as it is so drops never panic.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a read lock, taking poisoned state as it is so drops never panic.
pub(super) fn read<T>(rwlock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
  rwlock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a write lock, taking poisoned state as it is so drops never panic.
pub(super) fn write<T>(rwlock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
  rwlock.write().unwrap_or_else(PoisonError::into_inner)
}
