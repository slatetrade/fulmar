//! Link-time panic-freedom verification for `uri-proto`'s `cower` bare-tier
//! `try_*_to_cower` entry points.
//!
//! Kept separate from `tests/no_panic.rs` so `xtask shim-check` continues to
//! verify the zero-dependency `test-no-panic` binary without `cower` enabled.
#![cfg(all(feature = "test-no-panic", feature = "cower"))]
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
use uri_proto::{BaseEndpoint, Endpoint, pct};

struct InlinePolicy<const N: usize>;

struct InlineString<const N: usize> {
  buf: [u8; N],
  len: usize,
}

impl<const N: usize> Default for InlineString<N> {
  fn default() -> Self {
    Self {
      buf: [0u8; N],
      len: 0,
    }
  }
}

impl<const N: usize> core::borrow::Borrow<str> for InlineString<N> {
  fn borrow(&self) -> &str {
    self
      .buf
      .get(..self.len)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      .unwrap_or("")
  }
}

impl<const N: usize> core::fmt::Write for InlineString<N> {
  fn write_str(&mut self, s: &str) -> core::fmt::Result {
    let bytes = s.as_bytes();
    let Some(tail) = self.buf.get_mut(self.len..) else {
      return Err(core::fmt::Error);
    };
    let Some((dst, _)) = tail.split_at_mut_checked(bytes.len()) else {
      return Err(core::fmt::Error);
    };
    dst.copy_from_slice(bytes);
    self.len = self.len.saturating_add(bytes.len());
    Ok(())
  }
}

impl<const N: usize> cower::ToOwned<InlinePolicy<N>> for str {
  type Owned = InlineString<N>;
  type Storage<'a> = cower::CowRepr<'a, Self, InlinePolicy<N>>;
}

fn cower_summary(res: Result<cower::Cow<'_, str, InlinePolicy<32>>, core::fmt::Error>) -> usize {
  match res {
    Ok(cow) => cow
      .as_ref()
      .len()
      .wrapping_add(usize::from(cow.is_borrowed())),
    Err(core::fmt::Error) => 0,
  }
}

no_panic_shim! {
  fn shim_pct_try_encode_to_cower(input: &[u8], set: pct::EncodeSet) -> usize {
    cower_summary(pct::try_encode_to_cower::<InlinePolicy<32>>(input, set))
  }
}

no_panic_shim! {
  fn shim_request_target_try_to_cower(s: &str) -> usize {
    match Endpoint::parse(s) {
      Ok(ep) => cower_summary(ep.request_target().try_to_cower::<InlinePolicy<32>>()),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  fn shim_joined_try_to_cower(base: &str, path: &str) -> usize {
    let b = match BaseEndpoint::parse(base) {
      Ok(b) => b,
      Err(err) => return err.at(),
    };
    match b.join(path) {
      Ok(joined) => match joined.try_to_cower::<InlinePolicy<64>>() {
        Ok(cow) => cow.as_ref().len().wrapping_add(usize::from(cow.is_borrowed())),
        Err(core::fmt::Error) => 0,
      },
      Err(err) => err.at(),
    }
  }
}

#[test]
fn pct_try_encode_to_cower_is_panic_free() {
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box(b"abc".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED)
    ),
    4
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box(b"a b%c".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED)
    ),
    9
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box(b"".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED)
    ),
    1
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box(b"\xFF".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED)
    ),
    3
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box(b"this input has spaces and overflows 32 bytes".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED)
    ),
    0
  );
}

#[test]
fn request_target_try_to_cower_is_panic_free() {
  assert_eq!(
    shim_request_target_try_to_cower(black_box("https://h/a?b")),
    5
  );
  assert_eq!(shim_request_target_try_to_cower(black_box("https://h")), 2);
  assert_eq!(
    shim_request_target_try_to_cower(black_box("https://h?q")),
    3
  );
  assert_eq!(
    shim_request_target_try_to_cower(black_box("https://h?query_exceeding_32_bytes_easily")),
    0
  );
  assert_eq!(shim_request_target_try_to_cower(black_box("1bad")), 0);
}

#[test]
fn joined_try_to_cower_is_panic_free() {
  assert_eq!(
    shim_joined_try_to_cower(black_box("https://h/v1"), black_box("")),
    13
  );
  assert_eq!(
    shim_joined_try_to_cower(black_box("https://h/v1"), black_box("orders")),
    19
  );
  assert_eq!(
    shim_joined_try_to_cower(black_box("https://h"), black_box("orders")),
    16
  );
  assert_eq!(
    shim_joined_try_to_cower(
      black_box("https://h/v1"),
      black_box("very_long_relative_path_that_definitely_exceeds_sixty_four_bytes_capacity")
    ),
    0
  );
  assert_eq!(
    shim_joined_try_to_cower(black_box("1bad"), black_box("x")),
    0
  );
  assert_eq!(
    shim_joined_try_to_cower(black_box("https://h/v1"), black_box("../x")),
    0
  );
}
