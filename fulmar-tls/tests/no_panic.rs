//! Link-time proofs that the bookkeeping of `fulmar-tls` cannot panic.
//!
//! The lints at the crate root deny every construct that may panic. These proofs
//! add that none is left after compilation: each shim is a
//! [`no_panic::no_panic`] function, and a release build with fat LTO fails to
//! link when one can reach a panic.
//!
//! # What is proven
//!
//! For any arguments, and for the cursor in any state:
//!
//! - the cursor, together with the step that carries out its plans on a `VecRx`;
//! - `sealed_capacity`;
//! - the walks over records: what a failed seal may keep, with the cut and the
//!   wipe that follow, and `plaintext_in`.
//!
//! # What is not
//!
//! `process` and `seal` as a whole. They run rustls, which has assertions of its
//! own, and no proof can remove those. What must hold for rustls not to reach
//! them is the business of the cursor's checks, which are proven here, and of the
//! tests that play arbitrary bytes to a connection.
//!
//! # Every argument goes through `black_box`
//!
//! Otherwise the compiler would work out a call with constants by itself, and
//! the proof would cover those constants only. The answer goes into an assertion
//! or into `black_box` as well, or the call could be removed. `xtask shim-check`
//! holds both, and that each shim is in the binary at all.
//!
//! # Running it
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p fulmar-tls --release --features test-no-panic --test no_panic
//!
//! # This one must fail to link:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p fulmar-tls --release --features test-no-panic-lie --test no_panic
//! ```
#![cfg(feature = "test-no-panic")]

// The attribute only makes sense once the optimizer has removed the branches
// that cannot be taken, so it is there in release builds alone. A debug build
// runs the shims as ordinary functions.
macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::hint::black_box;
use fulmar_tls::{
  __no_panic_internals::{AnyCursor, cut_after_failure, is_whole, plaintext_in},
  RxBuf, VecRx, sealed_capacity,
};

/// Offsets around the ends of the windows below, and the ones that overflow.
const OFFSETS: [usize; 9] = [0, 1, 5, 16, 17, 40, 41, usize::MAX - 1, usize::MAX];

fn window(len: usize) -> VecRx {
  let mut rx = VecRx::new();
  rx.extend_from_slice(&vec![7; len]);
  rx
}

no_panic_shim! {
  /// The checks that every call begins with.
  fn shim_enter(cursor: &mut AnyCursor, window: &[u8]) -> bool {
    cursor.enter(window)
  }
}

no_panic_shim! {
  /// The placement of a plaintext, with the move and the advance.
  fn shim_place(
    cursor: &mut AnyCursor,
    buf: &mut VecRx,
    start: usize,
    end: usize,
    released: usize
  ) -> bool {
    cursor.place(buf, start..end, released)
  }
}

no_panic_shim! {
  /// The end of a `process` that placed nothing.
  fn shim_settle(cursor: &mut AnyCursor, buf: &mut VecRx, released: usize) -> bool {
    cursor.settle(buf, released)
  }
}

no_panic_shim! {
  /// `consume`, with the move and the advance.
  fn shim_consume(cursor: &mut AnyCursor, buf: &mut VecRx, count: usize) -> bool {
    cursor.consume(buf, count)
  }
}

no_panic_shim! {
  /// `sealed_capacity`.
  fn shim_sealed_capacity(len: usize) -> usize {
    sealed_capacity(len)
  }
}

no_panic_shim! {
  /// The cut after a failed seal, and the wipe.
  fn shim_cut_after_failure(out: &mut Vec<u8>, start: usize, closes: bool) -> usize {
    cut_after_failure(out, start, closes)
  }
}

no_panic_shim! {
  /// The check of what a failed `process` appended.
  fn shim_is_whole(bytes: &[u8]) -> bool {
    is_whole(bytes)
  }
}

no_panic_shim! {
  /// The walk of `plaintext_in`.
  fn shim_plaintext_in(sealed: &[u8], overhead: usize) -> (usize, usize) {
    plaintext_in(sealed, overhead)
  }
}

#[test]
fn the_cursor_is_panic_free() {
  for plaintext in OFFSETS {
    for tls in OFFSETS {
      for len in OFFSETS {
        let mut rx = window(40);
        let mut cursor = AnyCursor::new(plaintext, tls, len);
        black_box(shim_enter(black_box(&mut cursor), black_box(rx.window())));
        for offset in OFFSETS {
          let mut rx = window(40);
          let mut cursor = AnyCursor::new(plaintext, tls, len);
          black_box(shim_place(
            black_box(&mut cursor),
            black_box(&mut rx),
            black_box(offset),
            black_box(offset.wrapping_add(3)),
            black_box(offset.wrapping_add(20)),
          ));

          let mut rx = window(40);
          let mut cursor = AnyCursor::new(plaintext, tls, len);
          black_box(shim_settle(
            black_box(&mut cursor),
            black_box(&mut rx),
            black_box(offset),
          ));

          let mut rx = window(40);
          let mut cursor = AnyCursor::new(plaintext, tls, len);
          black_box(shim_consume(
            black_box(&mut cursor),
            black_box(&mut rx),
            black_box(offset),
          ));
        }
      }
    }
  }
}

/// The states that calls do leave behind go through as well, so the runs above
/// are not refusals alone.
#[test]
fn the_cursor_works() {
  let mut rx = window(40);
  let mut cursor = AnyCursor::new(0, 0, 0);
  assert!(shim_enter(black_box(&mut cursor), black_box(rx.window())));
  assert!(shim_place(
    black_box(&mut cursor),
    black_box(&mut rx),
    black_box(5),
    black_box(15),
    black_box(32),
  ));
  assert!(shim_consume(
    black_box(&mut cursor),
    black_box(&mut rx),
    black_box(4),
  ));
  assert!(shim_settle(
    black_box(&mut cursor),
    black_box(&mut rx),
    black_box(8),
  ));
  assert!(!shim_consume(
    black_box(&mut cursor),
    black_box(&mut rx),
    black_box(7),
  ));
}

#[test]
fn the_capacity_is_panic_free() {
  assert_eq!(shim_sealed_capacity(black_box(0)), 0);
  assert_eq!(shim_sealed_capacity(black_box(16_361)), 2 * 16_389);
  assert_eq!(shim_sealed_capacity(black_box(usize::MAX)), usize::MAX);
}

#[test]
fn the_walks_over_records_are_panic_free() {
  let whole = [23, 3, 3, 0, 2, 0xaa, 0xaa];
  let part = [23, 3, 3, 0, 9, 0xaa];
  let foreign = [1, 2, 3, 4, 5, 6];
  let largest = [23, 3, 3, 0xff, 0xff, 0];
  for last in [&whole[..], &part, &foreign, &largest, &[]] {
    let bytes = [&whole[..], &whole, last].concat();
    assert_eq!(
      shim_is_whole(black_box(&bytes)),
      last.is_empty() || last == whole
    );
    let (_, walked) = black_box(shim_plaintext_in(black_box(&bytes), black_box(1)));
    assert!(walked >= 14);
    for start in [0, 7, 14, 15, bytes.len(), bytes.len() + 1, usize::MAX] {
      for closes in [false, true] {
        let mut out = bytes.clone();
        assert!(
          shim_cut_after_failure(black_box(&mut out), black_box(start), black_box(closes))
            <= bytes.len()
        );
      }
    }
  }
}

// The control: a shim with a reachable panic, called as the real ones are. The
// build with it must fail to link. If it linked, the proofs above would prove
// nothing.
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// Panics when `input` is empty.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x")), b'x');
}
