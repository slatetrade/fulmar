//! Link-time panic-freedom verification for `iri-proto`'s `cower` bare-tier
//! `try_*_cower` entry points.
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
use iri_proto::{Iri, IriRef, pct, uri};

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

fn cower_summary<const N: usize>(
  res: Result<cower::Cow<'_, str, InlinePolicy<N>>, core::fmt::Error>,
) -> usize {
  match res {
    Ok(cow) => cow
      .as_ref()
      .len()
      .wrapping_add(usize::from(cow.is_borrowed())),
    Err(core::fmt::Error) => 0,
  }
}

no_panic_shim! {
  fn shim_iri_try_to_uri_cower(s: &str) -> usize {
    match Iri::parse(s) {
      Ok(iri) => cower_summary(iri.try_to_uri_cower::<InlinePolicy<64>>()),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  fn shim_iri_ref_try_to_uri_cower(s: &str) -> usize {
    match IriRef::parse(s) {
      Ok(iri_ref) => cower_summary(iri_ref.try_to_uri_cower::<InlinePolicy<64>>()),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  fn shim_iri_try_from_uri_cower(s: &str) -> usize {
    match uri::Uri::parse(s) {
      Ok(u) => cower_summary(Iri::try_from_uri_cower::<InlinePolicy<64>>(u)),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  fn shim_iri_ref_try_from_uri_cower(s: &str) -> usize {
    match uri::UriRef::parse(s) {
      Ok(u) => cower_summary(IriRef::try_from_uri_cower::<InlinePolicy<64>>(u)),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  fn shim_pct_try_encode_to_cower(input: &str, set: pct::IriEncodeSet) -> usize {
    cower_summary(pct::try_encode_to_cower::<InlinePolicy<32>>(input, set))
  }
}

#[test]
fn iri_try_to_uri_cower_is_panic_free() {
  assert_eq!(
    shim_iri_try_to_uri_cower(black_box("http://example.com/a")),
    21
  );
  assert_eq!(
    shim_iri_try_to_uri_cower(black_box("http://résumé.example.org")),
    35
  );
  assert_eq!(
    shim_iri_try_to_uri_cower(black_box(
      "http://résumé.example.org/very/long/path/with/many/segments/exceeding_sixty_four"
    )),
    0
  );
  assert_eq!(shim_iri_try_to_uri_cower(black_box("1bad")), 0);
}

#[test]
fn iri_ref_try_to_uri_cower_is_panic_free() {
  assert_eq!(shim_iri_ref_try_to_uri_cower(black_box("/a/b")), 5);
  assert_eq!(shim_iri_ref_try_to_uri_cower(black_box("/café")), 10);
  assert_eq!(
    shim_iri_ref_try_to_uri_cower(black_box(
      "/café/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )),
    0
  );
  assert_eq!(shim_iri_ref_try_to_uri_cower(black_box("/bad space")), 4);
}

#[test]
fn iri_try_from_uri_cower_is_panic_free() {
  assert_eq!(
    shim_iri_try_from_uri_cower(black_box("http://example.com/a")),
    21
  );
  assert_eq!(
    shim_iri_try_from_uri_cower(black_box("http://www.example.org/D%C3%BCrst")),
    29
  );
  assert_eq!(
    shim_iri_try_from_uri_cower(black_box(
      "http://www.example.org/D%C3%BCrst/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )),
    0
  );
  assert_eq!(shim_iri_try_from_uri_cower(black_box("1bad")), 0);
}

#[test]
fn iri_ref_try_from_uri_cower_is_panic_free() {
  assert_eq!(shim_iri_ref_try_from_uri_cower(black_box("/a/b")), 5);
  assert_eq!(shim_iri_ref_try_from_uri_cower(black_box("/D%C3%BCrst")), 7);
  assert_eq!(
    shim_iri_ref_try_from_uri_cower(black_box(
      "/D%C3%BCrst/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )),
    0
  );
  assert_eq!(shim_iri_ref_try_from_uri_cower(black_box("/%ZZ")), 1);
}

#[test]
fn pct_try_encode_to_cower_is_panic_free() {
  assert_eq!(
    shim_pct_try_encode_to_cower(black_box("café"), black_box(pct::IUNRESERVED)),
    6
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(black_box("café 1"), black_box(pct::IUNRESERVED)),
    9
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(black_box("b=\u{202E}"), black_box(pct::IQUERY)),
    11
  );
  assert_eq!(
    shim_pct_try_encode_to_cower(
      black_box("this input has spaces and overflows 32 bytes"),
      black_box(pct::IUNRESERVED)
    ),
    0
  );
}
