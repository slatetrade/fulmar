//! A global allocator that counts what a test asks of it.

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
};

thread_local! {
  /// How many blocks this thread has asked for, while somebody counts.
  static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

struct Counting;

// SAFETY: every method passes its arguments to `System` and returns what that
// returns, so it keeps the contract as `System` does. The counter is a
// thread-local that needs no allocation, so it cannot come back in here.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    count();
    // SAFETY: the caller's promises are passed on.
    unsafe { System.alloc(layout) }
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    count();
    // SAFETY: the caller's promises are passed on.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    count();
    // SAFETY: the caller's promises are passed on.
    unsafe { System.realloc(ptr, layout, new_size) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    // SAFETY: the caller's promises are passed on.
    unsafe { System.dealloc(ptr, layout) }
  }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count() {
  // The thread-local is gone while a thread ends, and an allocator must not
  // panic.
  let _ = COUNT.try_with(|count| count.set(count.get().map(|count| count + 1)));
}

/// How many blocks `run` asks the global heap for, and what it gives.
pub fn allocations<T>(run: impl FnOnce() -> T) -> (usize, T) {
  COUNT.set(Some(0));
  let value = run();
  (COUNT.replace(None).unwrap(), value)
}
