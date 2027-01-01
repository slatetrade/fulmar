//! Synchronization primitives: `std` and `futures_util`, or `loom` under `cfg(fulmar_loom)`.
//!
//! `Arc` always comes from `std::sync`.

use std::{sync::PoisonError, task::Waker};

#[cfg(fulmar_loom)]
pub(crate) use loom::sync::{Mutex, MutexGuard, atomic::AtomicBool};

#[cfg(not(fulmar_loom))]
pub(crate) use std::sync::{Mutex, MutexGuard, atomic::AtomicBool};

pub(crate) use std::sync::atomic::Ordering;

/// An atomic slot for a single [`Waker`].
pub(crate) struct AtomicWaker {
  #[cfg(fulmar_loom)]
  inner: loom::future::AtomicWaker,
  #[cfg(not(fulmar_loom))]
  inner: futures_util::task::AtomicWaker,
}

impl AtomicWaker {
  /// Creates an empty waker slot.
  pub(crate) fn new() -> Self {
    Self {
      #[cfg(fulmar_loom)]
      inner: loom::future::AtomicWaker::new(),
      #[cfg(not(fulmar_loom))]
      inner: futures_util::task::AtomicWaker::new(),
    }
  }

  /// Registers `waker` to be woken by the next [`wake`](Self::wake).
  pub(crate) fn register_by_ref(&self, waker: &Waker) {
    #[cfg(fulmar_loom)]
    self.inner.register(waker.clone());
    #[cfg(not(fulmar_loom))]
    self.inner.register(waker);
  }

  /// Wakes and removes the registered waker, if any.
  pub(crate) fn wake(&self) {
    self.inner.wake();
  }

  /// Removes and returns any registered waker without waking it, so the caller
  /// can drop it after releasing a mutex.
  pub(crate) fn take(&self) -> Option<Waker> {
    #[cfg(fulmar_loom)]
    {
      self.inner.take_waker()
    }
    #[cfg(not(fulmar_loom))]
    {
      self.inner.take()
    }
  }
}

/// Acquires a mutex, taking poisoned state as it is so drops never panic.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
