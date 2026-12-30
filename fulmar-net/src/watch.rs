//! One stable waker per connection.

use crate::probe::{WatchProbe, epoch_ms, register_watch, unregister_watch};
use futures_util::task::AtomicWaker;
use std::{
  fmt,
  sync::{Arc, OnceLock, atomic::Ordering},
  task::{Wake, Waker},
};

/// Shared slot behind [`Watch`]'s cached waker.
struct Slot {
  waker: AtomicWaker,
  probe: OnceLock<Arc<WatchProbe>>,
}

impl Wake for Slot {
  fn wake(self: Arc<Self>) {
    if let Some(p) = self.probe.get() {
      p.wake_count.fetch_add(1, Ordering::Relaxed);
      p.last_wake_ms.store(epoch_ms(), Ordering::Relaxed);
    }
    self.waker.wake();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    if let Some(p) = self.probe.get() {
      p.wake_count.fetch_add(1, Ordering::Relaxed);
      p.last_wake_ms.store(epoch_ms(), Ordering::Relaxed);
    }
    self.waker.wake();
  }
}

/// The one waker that a connection gives to its socket and its timer, whoever holds the connection
/// at the moment.
///
/// Storing a new waker with [`register`](Self::register) does not change [`waker`](Self::waker).
/// On runtimes whose reactor wakes the previous waker when another one replaces it, keeping one
/// waker avoids spurious wakeups when ownership of a connection changes hands.
pub struct Watch {
  slot: Arc<Slot>,
  waker: Waker,
}

impl Watch {
  /// Creates a watch with no registered task waker.
  pub fn new() -> Self {
    let slot = Arc::new(Slot {
      waker: AtomicWaker::new(),
      probe: OnceLock::new(),
    });
    let waker = Waker::from(Arc::clone(&slot));
    let _ = slot.probe.set(register_watch(waker.data() as usize));
    Self { slot, waker }
  }

  /// Registers whom to wake from now on.
  ///
  /// Call this first in every poll, before inspecting the socket or timer.
  pub fn register(&self, waker: &Waker) {
    if let Some(p) = self.slot.probe.get() {
      p.registered_data
        .store(waker.data() as usize, Ordering::Relaxed);
      p.registered_vtable.store(
        std::ptr::from_ref(waker.vtable()) as usize,
        Ordering::Relaxed,
      );
      p.register_count.fetch_add(1, Ordering::Relaxed);
      p.last_register_ms.store(epoch_ms(), Ordering::Relaxed);
    }
    self.slot.waker.register(waker);
  }

  /// Clears any registered waker so later wakeups notify nobody.
  pub fn clear(&self) {
    if let Some(p) = self.slot.probe.get() {
      p.clear_count.fetch_add(1, Ordering::Relaxed);
    }
    let _ = self.slot.waker.take();
  }

  /// Lends the connection's stable waker, always the same for the whole life of the watch.
  pub fn waker(&self) -> &Waker {
    &self.waker
  }
}

impl Drop for Watch {
  fn drop(&mut self) {
    unregister_watch(self.waker.data() as usize);
  }
}

impl Default for Watch {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for Watch {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Watch").finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests;
