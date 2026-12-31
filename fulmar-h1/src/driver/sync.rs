//! Synchronization primitives: `std`, or `loom` under `cfg(fulmar_loom)`.
//!
//! `Arc` always comes from `std::sync`.

use std::sync::PoisonError;

#[cfg(fulmar_loom)]
pub(crate) use loom::sync::{Mutex, MutexGuard, atomic::AtomicBool};

#[cfg(not(fulmar_loom))]
pub(crate) use std::sync::{Mutex, MutexGuard, atomic::AtomicBool};

pub(crate) use std::sync::atomic::Ordering;

/// Acquires a mutex, taking poisoned state as it is so drops never panic.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
