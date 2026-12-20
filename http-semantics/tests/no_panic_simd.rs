//! Link-time panic-freedom verification for `http-semantics`'s opt-in
//! `fearless_simd` hot-path scanners.
//!
//! Kept separate from `tests/no_panic.rs` so `xtask shim-check` continues to
//! verify the zero-dependency `test-no-panic` binary without `simd` enabled.
//!
//! `SimdLevel::new()` caches runtime CPU feature detection in a
//! `std::sync::LazyLock` on x86, whose poisoning branch lives in precompiled
//! `libstd` and cannot be proven unreachable across the crate boundary. Each
//! test therefore obtains the CPU level OUTSIDE the shim and passes it through
//! `black_box`, so the optimizer must compile and prove every dispatched
//! backend arm (`Sse2`, `Sse4_2`, `Avx2`, `Avx512` on x86_64; `Neon` on
//! aarch64) panic-free with no constant folding.
#![cfg(all(feature = "test-no-panic", feature = "simd"))]
#![forbid(unsafe_code)]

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
use http_semantics::__no_panic_internals::{
  SimdLevel, find_byte_with_level, find_crlf_with_level, skip_to_cr_with_level,
  validate_field_value_with_level,
};

no_panic_shim! {
  fn shim_validate_field_value_simd(v: &[u8], level: SimdLevel) -> Result<(), usize> {
    validate_field_value_with_level(v, level)
  }
}

no_panic_shim! {
  fn shim_find_byte_simd(needle: u8, haystack: &[u8], level: SimdLevel) -> Option<usize> {
    find_byte_with_level(needle, haystack, level)
  }
}

no_panic_shim! {
  fn shim_find_crlf_simd(haystack: &[u8], level: SimdLevel) -> Option<usize> {
    find_crlf_with_level(haystack, level)
  }
}

no_panic_shim! {
  fn shim_skip_to_cr_simd(input: &[u8], pos: usize, level: SimdLevel) -> (usize, bool) {
    skip_to_cr_with_level(input, pos, level)
  }
}

#[test]
fn simd_validate_field_value_is_panic_free() {
  for level in [SimdLevel::baseline(), SimdLevel::new()] {
    for (value, want) in [
      (b"".as_slice(), Ok(())),
      (b"0123456789abcdef", Ok(())),
      (
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\t\x80\xFF",
        Ok(()),
      ),
      (b"0123456789abcde\x7F", Err(15)),
      (
        b"0123456789abcdef0123456789abcde\x000123456789abcdef",
        Err(31),
      ),
      (
        b"01234567\t9abcdef0123456789abcdef0123456789abcdef\x7Ftail",
        Err(48),
      ),
    ] {
      assert_eq!(
        shim_validate_field_value_simd(black_box(value), black_box(level)),
        want
      );
    }
  }
}

#[test]
fn simd_multipart_scanners_are_panic_free() {
  let payload = b"0123456789abcdef0123456789abcde\r\
    0123456789abcdef0123456789abcd\r\r\n\
    0123456789abcdef0123456789abcdef\r\n--B--\r\n";

  for level in [SimdLevel::baseline(), SimdLevel::new()] {
    assert_eq!(
      shim_find_byte_simd(
        black_box(b'\r'),
        black_box(b"".as_slice()),
        black_box(level)
      ),
      None
    );
    assert_eq!(
      shim_find_byte_simd(
        black_box(b'\r'),
        black_box(payload.as_slice()),
        black_box(level)
      ),
      Some(31)
    );
    assert_eq!(
      shim_find_byte_simd(
        black_box(b'Z'),
        black_box(payload.as_slice()),
        black_box(level)
      ),
      None
    );

    assert_eq!(
      shim_find_crlf_simd(black_box(b"".as_slice()), black_box(level)),
      None
    );
    assert_eq!(
      shim_find_crlf_simd(black_box(payload.as_slice()), black_box(level)),
      Some(63)
    );
    assert_eq!(
      shim_find_crlf_simd(
        black_box(b"0123456789abcdef0123456789abcdef\r".as_slice()),
        black_box(level)
      ),
      None
    );

    assert_eq!(
      shim_skip_to_cr_simd(
        black_box(payload.as_slice()),
        black_box(0),
        black_box(level)
      ),
      (98, true)
    );
    assert_eq!(
      shim_skip_to_cr_simd(
        black_box(payload.as_slice()),
        black_box(payload.len()),
        black_box(level)
      ),
      (payload.len(), false)
    );
    assert_eq!(
      shim_skip_to_cr_simd(
        black_box(payload.as_slice()),
        black_box(payload.len() + 8),
        black_box(level)
      ),
      (payload.len(), false)
    );
  }
}
