//! What a connection does with the heap: nothing at all for each record, and
//! nothing that it leaves behind.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use common::{
  Local, Peer, connected_over, data,
  failing::{FAULTS, Fault, SECRET, contains, fail_after, failing, failing_server, secret},
  serving_over,
};
use fulmar_tls::{
  RecordIoError, RxEvent,
  rustls::{Error, SideData, SupportedCipherSuite},
  sealed_capacity,
};
use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
  slice,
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

/// How many blocks `run` asks for.
fn allocations(run: impl FnOnce()) -> usize {
  COUNT.set(Some(0));
  run();
  COUNT.replace(None).unwrap()
}

#[test]
fn the_counter_counts() {
  let mut kept = Vec::new();
  assert_eq!(allocations(|| kept = vec![1u8; 100]), 1);
  assert_eq!(allocations(|| kept.reserve(1_000)), 1);
  assert_eq!(allocations(|| kept.clear()), 0);
}

/// Receives `sealed`, and consumes all but three bytes of each plaintext, so
/// that every record finds a leftover to join.
fn receive(local: &mut Local, sealed: &[u8]) {
  local.rx.extend_from_slice(sealed);
  loop {
    match local.io.process(&mut local.rx, &mut local.out).unwrap() {
      RxEvent::Plaintext => {
        let len = local.io.plaintext_len();
        local
          .io
          .consume(&mut local.rx, len.saturating_sub(3))
          .unwrap();
      }
      RxEvent::NeedInput(_) => return,
      event => panic!("{event:?}"),
    }
  }
}

#[test]
fn a_record_is_opened_without_an_allocation() {
  for (suite, provider) in common::suites() {
    opened(suite, connected_over(&provider));
    opened(suite, serving_over(&provider));
  }
}

fn opened<S: SideData>(suite: SupportedCipherSuite, (mut local, mut peer): (Local, Peer<S>)) {
  let lens = [1, 100, 1_500, 16_000, 40_000];
  let wire: Vec<Vec<u8>> = (0..50)
    .map(|turn| peer.seal(&data(lens[turn % lens.len()])))
    .collect();
  // The window grows until it has held each size once.
  let (first, rest) = wire.split_at(2 * lens.len());
  for sealed in first {
    receive(&mut local, sealed);
  }
  let blocks = allocations(|| {
    for sealed in rest {
      receive(&mut local, sealed);
    }
  });
  assert_eq!(blocks, 0, "{suite:?}");
  assert_eq!(local.io.plaintext_len(), 3);
  assert!(local.out.is_empty());
}

/// `sealed_capacity` is enough, for every suite and any length.
#[test]
fn a_record_is_sealed_without_an_allocation() {
  for (suite, provider) in common::suites() {
    sealed(suite, connected_over(&provider).0);
    sealed(suite, serving_over(&provider).0);
  }
}

fn sealed(suite: SupportedCipherSuite, mut local: Local) {
  for len in [
    1, 100, 16_360, 16_361, 16_367, 16_368, 16_369, 65_536, 200_000,
  ] {
    let bytes = data(len);
    let (head, body) = bytes.split_at(len / 3);
    let mut out = b"unsent".to_vec();
    out.reserve_exact(sealed_capacity(len));
    let blocks = allocations(|| {
      for _ in 0..20 {
        out.truncate(6);
        let _ = local.io.seal(&[head, body], &mut out).unwrap();
        out.truncate(6);
        let _ = local.io.seal(&[&bytes], &mut out).unwrap();
      }
    });
    assert_eq!(blocks, 0, "{suite:?} with {len} bytes");
    assert!(out.len() > len);
  }
}

/// What a failed seal had written is not only cut off. It is overwritten, because
/// the caller goes on using the buffer.
#[test]
fn what_is_cut_off_is_wiped() {
  for (suite, provider) in common::suites() {
    for fault in FAULTS {
      wiped(suite, fault, failing(&provider).0);
      wiped(suite, fault, failing_server(&provider).0);
    }
  }
}

fn wiped(suite: SupportedCipherSuite, fault: Fault, mut local: Local) {
  const LEN: usize = 100_000;
  let mut out = vec![0u8; LEN];
  out.clear();
  let start = out.as_ptr();
  fail_after(1, fault);
  let error = RecordIoError::Tls(Error::EncryptError);
  assert_eq!(local.io.seal(&[&secret(40_000)], &mut out), Err(error));
  assert_eq!(out.as_ptr(), start, "the buffer has moved");

  // SAFETY: the block has at least `LEN` bytes, because `out` was made with that
  // length and has not been reallocated since. All of them were initialized then,
  // and only bytes have been written there. `out` is not used while `all` lives.
  let all = unsafe { slice::from_raw_parts(out.as_ptr(), LEN) };
  assert!(!contains(all, SECRET), "{suite:?} {fault:?}");
}
