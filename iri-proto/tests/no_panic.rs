//! Link-time panic-freedom verification for `iri-proto` leaf parsers,
//! validators, and zero-reparse conversions.
//!
//! The crate's panic-freedom is enforced statically by the clippy lint wall
//! (`unwrap_used`, `indexing_slicing`, `arithmetic_side_effects`, …) in
//! `lib.rs`. This test adds the link-time proof: it wraps the crate's leaf
//! entry points in [`no_panic::no_panic`] shims and `#[test]` callers so that
//! building the test binary in **release** with fat LTO fails the link if any
//! panic branch survives optimization.
//!
//! # Coverage
//!
//! Shims in this file cover:
//! - [`Iri::parse`] and every accessor on `Iri`, `IriAuthority`, and `IriHost`;
//! - [`IriRef::parse`], [`Iri::try_from`], and every accessor on `IriRef`;
//! - [`IriAuthority::parse`] and every accessor on `IriAuthority` and `IriHost`;
//! - [`validate::iri`], [`validate::iri_reference`], [`validate::absolute_iri`],
//!   [`validate::irelative_ref`], [`validate::iauthority`],
//!   [`validate::iuserinfo`], [`validate::ireg_name`], [`validate::ipath`],
//!   [`validate::iquery`], [`validate::ifragment`], and scalar predicates;
//! - zero-reparse `From<uri_proto::*>` upcasts;
//! - `has_bidi_format_chars` across `Iri`, `IriRef`, and `IriAuthority`;
//! - RFC 3987 §3.1 IRI-to-URI (`uri_len`, `as_uri`, `write_uri_into`, `to_uri_into`);
//! - RFC 3987 §3.2 URI-to-IRI (`from_uri_len`, `from_uri_into`);
//! - RFC 3987 §6.5 / RFC 3986 §5.2 reference resolution (`resolved_max_len`, `resolve_into`);
//! - RFC 3987 §5.3 normalisation and bufferless `eq_normalized` (`normalized_max_len`,
//!   `normalize_into`, `eq_normalized`);
//! - IRI percent-encoding (`pct::encoded_len`, `pct::encode_into`).
//!
//! **What is NOT shimmed:**
//! - `Display` and `Debug` implementations (`core::fmt::Formatter` internals);
//! - heap helpers (allocations can panic on capacity overflow).
//!
//! # Running it
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p iri-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p iri-proto --release --features test-no-panic-lie --test no_panic
//! ```
#![cfg(feature = "test-no-panic")]

// `no-panic` only proves anything once the optimizer has pruned provably-dead
// panic branches, so the link-time assertion is applied **in release only**
// (`cargo test --release …`). In debug the shims still run — exercising the
// code — but without the link guard, which would otherwise false-positive.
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
use iri_proto::{
  Iri, IriAuthority, IriHost, IriRef, NormalizeError, NormalizeMode, ResolveError, pct, uri,
  validate,
};

fn authority_sum(auth: IriAuthority<'_>) -> usize {
  let mut sum = auth.as_str().len();
  sum = sum.wrapping_add(usize::from(auth.is_ascii()));
  sum = sum.wrapping_add(auth.userinfo().map_or(0, str::len));
  sum = sum.wrapping_add(auth.host_str().len());
  let host = auth.host();
  sum = sum.wrapping_add(host.as_str().len());
  sum = sum.wrapping_add(usize::from(host.is_ascii()));
  sum = sum.wrapping_add(auth.port_str().map_or(0, str::len));
  if let Ok(Some(port)) = auth.port() {
    sum = sum.wrapping_add(usize::from(port));
  }
  sum
}

no_panic_shim! {
  /// Shim over `Iri::parse` and all `Iri`, `IriAuthority`, and `IriHost` accessors.
  fn shim_iri_parse(s: &str, scheme_cmp: &str) -> usize {
    match Iri::parse(s) {
      Ok(iri) => {
        let mut sum = iri.as_str().len();
        sum = sum.wrapping_add(usize::from(iri.is_ascii()));
        sum = sum.wrapping_add(iri.as_ref_iri().as_str().len());
        sum = sum.wrapping_add(iri.scheme().len());
        sum = sum.wrapping_add(usize::from(iri.scheme_is(scheme_cmp)));
        if let Some(auth) = iri.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum = sum.wrapping_add(iri.path().len());
        sum = sum.wrapping_add(iri.query().map_or(0, str::len));
        sum = sum.wrapping_add(iri.fragment().map_or(0, str::len));
        sum
      }
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `IriRef::parse`, `TryFrom<IriRef> for Iri`, and all `IriRef` accessors.
  fn shim_iri_ref_parse(s: &str, scheme_cmp: &str) -> usize {
    match IriRef::parse(s) {
      Ok(ir) => {
        let mut sum = ir.as_str().len();
        sum = sum.wrapping_add(usize::from(ir.is_ascii()));
        sum = sum.wrapping_add(usize::from(ir.is_relative()));
        sum = sum.wrapping_add(usize::from(ir.as_iri().is_some()));
        sum = sum.wrapping_add(usize::from(Iri::try_from(ir).is_ok()));
        sum = sum.wrapping_add(ir.scheme().map_or(0, str::len));
        sum = sum.wrapping_add(usize::from(ir.scheme_is(scheme_cmp)));
        if let Some(auth) = ir.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum = sum.wrapping_add(ir.path().len());
        sum = sum.wrapping_add(ir.query().map_or(0, str::len));
        sum = sum.wrapping_add(ir.fragment().map_or(0, str::len));
        sum
      }
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `IriAuthority::parse` and all `IriAuthority` and `IriHost` accessors.
  fn shim_iri_authority_parse(s: &str) -> usize {
    match IriAuthority::parse(s) {
      Ok(auth) => authority_sum(auth),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `validate::{iri, iri_reference, absolute_iri, irelative_ref, iauthority, iuserinfo, ireg_name, ipath, ifragment}`.
  fn shim_validate_iri(s: &str) -> usize {
    let mut mask = 0usize;
    if validate::iri(s).is_ok() {
      mask |= 1 << 0;
    }
    if validate::iri_reference(s).is_ok() {
      mask |= 1 << 1;
    }
    if validate::absolute_iri(s).is_ok() {
      mask |= 1 << 2;
    }
    if validate::irelative_ref(s).is_ok() {
      mask |= 1 << 3;
    }
    if validate::iauthority(s).is_ok() {
      mask |= 1 << 4;
    }
    if validate::iuserinfo(s).is_ok() {
      mask |= 1 << 5;
    }
    if validate::ireg_name(s).is_ok() {
      mask |= 1 << 6;
    }
    if validate::ipath(s).is_ok() {
      mask |= 1 << 7;
    }
    if validate::ifragment(s).is_ok() {
      mask |= 1 << 8;
    }
    mask
  }
}

no_panic_shim! {
  /// Shim over `validate::iquery` and the three RFC 3987 / bidi scalar predicates.
  fn shim_validate_iquery(s: &str, ch: char) -> usize {
    let mut acc = usize::from(validate::iquery(s).is_ok());
    acc = acc.wrapping_add(usize::from(validate::is_ucschar(ch)));
    acc = acc.wrapping_add(usize::from(validate::is_iprivate(ch)));
    acc = acc.wrapping_add(usize::from(validate::is_bidi_format_char(ch)));
    acc
  }
}

no_panic_shim! {
  /// Shim over zero-reparse `From<uri_proto::*>` upcasts.
  fn shim_from_uri_upcast(s: &str) -> usize {
    let mut sum = 0usize;
    if let Ok(u) = uri::Uri::parse(s) {
      let iri = Iri::from(u);
      sum = sum.wrapping_add(iri.as_str().len());
      sum = sum.wrapping_add(usize::from(iri.is_ascii()));
      if let Some(auth) = iri.authority() {
        sum = sum.wrapping_add(authority_sum(auth));
      }
    }
    if let Ok(ur) = uri::UriRef::parse(s) {
      let iref = IriRef::from(ur);
      sum = sum.wrapping_add(iref.path().len());
    }
    if let Ok(a) = uri::Authority::parse(s) {
      let ia = IriAuthority::from(a);
      let ih = IriHost::from(a.host());
      sum = sum.wrapping_add(ia.host_str().len());
      sum = sum.wrapping_add(ih.as_str().len());
    }
    sum
  }
}

no_panic_shim! {
  /// Shim over `has_bidi_format_chars` across `Iri`, `IriRef`, and `IriAuthority`.
  fn shim_has_bidi(s: &str) -> usize {
    let mut bits = 0usize;
    if let Ok(iri) = Iri::parse(s) {
      if iri.has_bidi_format_chars() {
        bits |= 1 << 0;
      }
      if let Some(auth) = iri.authority()
        && auth.has_bidi_format_chars()
      {
        bits |= 1 << 1;
      }
    }
    if let Ok(ir) = IriRef::parse(s)
      && ir.has_bidi_format_chars()
    {
      bits |= 1 << 2;
    }
    if let Ok(auth) = IriAuthority::parse(s)
      && auth.has_bidi_format_chars()
    {
      bits |= 1 << 3;
    }
    bits
  }
}

#[test]
fn iri_parse_is_panic_free() {
  for s in [
    "http://ü@résumé.example.org:8080/a/b?q=\u{E000}#f",
    "https://192.0.2.1:443/",
    "http://[2001:db8::1]:80/é",
    "http://[v1.fe80:a]/é",
    "mailto:user@example.com",
    "http://東京.jp:99999999999999999999/",
  ] {
    assert!(shim_iri_parse(black_box(s), black_box("http")) > 0);
  }
  assert_eq!(shim_iri_parse(black_box("é:foo"), black_box("http")), 0);
  assert_eq!(
    shim_iri_parse(black_box("http://h/é%2"), black_box("http")),
    11
  );
}

#[test]
fn iri_ref_parse_is_panic_free() {
  for s in [
    "//ü@[::1]:8080/パス?q#f",
    "/a/é?q#f",
    "./é:foo",
    "http://résumé.example.org/",
    "?q=\u{E000}",
    "#フラグ",
  ] {
    assert!(shim_iri_ref_parse(black_box(s), black_box("https")) > 0);
  }
  assert_eq!(shim_iri_ref_parse(black_box(""), black_box("https")), 2);
  assert_eq!(
    shim_iri_ref_parse(black_box("é:foo"), black_box("https")),
    2
  );
}

#[test]
fn iri_authority_parse_is_panic_free() {
  for s in [
    "üser:pw@東京.jp:443",
    "127.0.0.1:8080",
    "[::1]:9001",
    "[v1.a]:",
    "résumé.example.org",
  ] {
    assert!(shim_iri_authority_parse(black_box(s)) > 0);
  }
  assert_eq!(shim_iri_authority_parse(black_box("")), 2);
  assert_eq!(shim_iri_authority_parse(black_box("a é@c")), 1);
}

#[test]
fn validators_and_upcasts_are_panic_free() {
  for s in [
    "http://東京.jp/パス?q=\u{E000}#f",
    "http://東京.jp/パス?q=\u{E000}",
    "/パス/é",
    "üser:pw@東京.jp:8080",
    "é:foo",
  ] {
    let _ = black_box(shim_validate_iri(black_box(s)));
  }
  assert!(shim_validate_iquery(black_box("k=\u{E000}&v=é"), black_box('\u{202E}')) > 0);
  assert_eq!(shim_validate_iquery(black_box("a#b"), black_box('A')), 0);

  for s in [
    "http://u@example.com:8080/a?q#f",
    "//[::1]/p",
    "192.0.2.1:80",
    "[v1.a]",
  ] {
    assert!(shim_from_uri_upcast(black_box(s)) > 0);
  }

  assert_eq!(
    shim_has_bidi(black_box("http://example.com/\u{202E}")),
    0b0101
  );
  assert_eq!(shim_has_bidi(black_box("a\u{2066}b.example")), 0b1100);
  assert_eq!(shim_has_bidi(black_box("http://example.com/ascii")), 0);
}

no_panic_shim! {
  /// Shim over `Iri::to_uri_into`, `Iri::as_uri`, and `Iri::uri_len`.
  fn shim_iri_to_uri_into(s: &str, out: &mut [u8]) -> usize {
    let iri = match Iri::parse(s) {
      Ok(iri) => iri,
      Err(err) => return err.at(),
    };
    let mut sum = iri.uri_len();
    sum = sum.wrapping_add(iri.as_uri().map_or(0, |u| u.as_str().len()));
    match iri.to_uri_into(out) {
      Ok(u) => sum.wrapping_add(u.as_str().len()),
      Err(err) => sum.wrapping_add(err.need),
    }
  }
}

no_panic_shim! {
  /// Shim over `Iri::write_uri_into`.
  fn shim_iri_write_uri_into(s: &str, out: &mut [u8]) -> usize {
    let iri = match Iri::parse(s) {
      Ok(iri) => iri,
      Err(err) => return err.at(),
    };
    match iri.write_uri_into(out) {
      Ok(n) => n,
      Err(err) => err.need,
    }
  }
}

no_panic_shim! {
  /// Shim over `IriRef::to_uri_into`, `IriRef::as_uri`, and `IriRef::uri_len`.
  fn shim_iri_ref_to_uri_into(s: &str, out: &mut [u8]) -> usize {
    let ir = match IriRef::parse(s) {
      Ok(ir) => ir,
      Err(err) => return err.at(),
    };
    let mut sum = ir.uri_len();
    sum = sum.wrapping_add(ir.as_uri().map_or(0, |u| u.as_str().len()));
    match ir.to_uri_into(out) {
      Ok(u) => sum.wrapping_add(u.as_str().len()),
      Err(err) => sum.wrapping_add(err.need),
    }
  }
}

no_panic_shim! {
  /// Shim over `Iri::from_uri_into`.
  fn shim_iri_from_uri_into(s: &str, out: &mut [u8]) -> usize {
    let u = match uri::Uri::parse(s) {
      Ok(u) => u,
      Err(err) => return err.at(),
    };
    match Iri::from_uri_into(u, out) {
      Ok(iri) => {
        let mut sum = iri.as_str().len();
        if let Some(auth) = iri.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum
      }
      Err(err) => err.need,
    }
  }
}

no_panic_shim! {
  /// Shim over `IriRef::from_uri_into` and `IriRef::from_uri_len`.
  fn shim_iri_ref_from_uri_into(s: &str, out: &mut [u8]) -> usize {
    let ur = match uri::UriRef::parse(s) {
      Ok(ur) => ur,
      Err(err) => return err.at(),
    };
    let need = IriRef::from_uri_len(ur);
    match IriRef::from_uri_into(ur, out) {
      Ok(ir) => need.wrapping_add(ir.as_str().len()),
      Err(err) => need.wrapping_add(err.need),
    }
  }
}

no_panic_shim! {
  /// Shim over `Iri::from_uri_len`.
  fn shim_iri_from_uri_len(s: &str) -> usize {
    match uri::Uri::parse(s) {
      Ok(u) => Iri::from_uri_len(u),
      Err(err) => err.at(),
    }
  }
}

#[test]
fn iri_uri_conversions_are_panic_free() {
  let mut out = [0u8; 128];
  let mut tiny = [0u8; 4];

  for s in [
    "http://résumé.example.org/Dürst?q=\u{E000}#é",
    "http://example.com/ascii?a=1#f",
    "http://example.com/\u{10300}\u{10301}",
    "é:bad",
  ] {
    let _ = black_box(shim_iri_to_uri_into(
      black_box(s),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_to_uri_into(
      black_box(s),
      black_box(tiny.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_write_uri_into(
      black_box(s),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_write_uri_into(
      black_box(s),
      black_box(tiny.as_mut_slice()),
    ));
  }

  for s in [
    "//東京.jp/パス?q=\u{E000}#f",
    "/ascii/path",
    "http://résumé.example.org/",
    "é:bad",
  ] {
    let _ = black_box(shim_iri_ref_to_uri_into(
      black_box(s),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_ref_to_uri_into(
      black_box(s),
      black_box(tiny.as_mut_slice()),
    ));
  }

  for s in [
    "http://www.example.org/D%C3%BCrst?%EE%80%80#%E2%80%AE",
    "http://%31.2.3.4/%C3%C3%A9%ED%A0%80",
    "http://example.com/plain",
    "1bad",
  ] {
    let _ = black_box(shim_iri_from_uri_into(
      black_box(s),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_from_uri_into(
      black_box(s),
      black_box(tiny.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_from_uri_len(black_box(s)));
  }

  for s in [
    "//r%C3%A9sum%C3%A9.org/p%C3%A4th?%EE%80%80#%C3%B6",
    "/plain",
    "http://example.com/%7e%2f",
    ":bad",
  ] {
    let _ = black_box(shim_iri_ref_from_uri_into(
      black_box(s),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_ref_from_uri_into(
      black_box(s),
      black_box(tiny.as_mut_slice()),
    ));
  }
}

no_panic_shim! {
  /// Shim over `Iri::resolved_max_len`.
  fn shim_iri_resolved_max_len(base: &str, reference: &str) -> usize {
    let b = match Iri::parse(base) {
      Ok(b) => b,
      Err(err) => return err.at(),
    };
    let r = match IriRef::parse(reference) {
      Ok(r) => r,
      Err(err) => return err.at(),
    };
    b.resolved_max_len(r)
  }
}

no_panic_shim! {
  /// Shim over `Iri::resolve_into`.
  fn shim_iri_resolve_into(base: &str, reference: &str, out: &mut [u8]) -> usize {
    let b = match Iri::parse(base) {
      Ok(b) => b,
      Err(err) => return err.at(),
    };
    let r = match IriRef::parse(reference) {
      Ok(r) => r,
      Err(err) => return err.at(),
    };
    match b.resolve_into(r, out) {
      Ok(res) => {
        let mut sum = res.as_str().len().wrapping_add(usize::from(res.is_ascii()));
        if let Some(auth) = res.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum
      }
      Err(ResolveError::BufferTooSmall(err)) => err.need,
      Err(ResolveError::AuthoritylessDoubleSlash) => 1,
      Err(_) => 2,
    }
  }
}

#[test]
fn iri_resolution_is_panic_free() {
  let mut out = [0u8; 128];
  let mut tiny = [0u8; 2];

  for (base, reference) in [
    ("http://résumé.example.org/α/β/γ", "../δ"),
    ("http://résumé.example.org/α/β", "//東京.jp/パス/../ア"),
    ("http://a/b", "x:/.//é"),
    ("s:é", "//ü/.//x"),
    ("s:é/ü", "..//ö"),
    ("http://é", "g"),
    ("http://a/b?q=\u{E000}#é", ""),
    ("1bad", "x"),
    ("http://a/b", "é:bad"),
  ] {
    let _ = black_box(shim_iri_resolved_max_len(
      black_box(base),
      black_box(reference),
    ));
    let _ = black_box(shim_iri_resolve_into(
      black_box(base),
      black_box(reference),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_resolve_into(
      black_box(base),
      black_box(reference),
      black_box(tiny.as_mut_slice()),
    ));
  }
}

no_panic_shim! {
  /// Shim over `Iri::normalized_max_len`.
  fn shim_iri_normalized_max_len(s: &str, mode: NormalizeMode) -> usize {
    match Iri::parse(s) {
      Ok(iri) => iri.normalized_max_len(mode),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `Iri::normalize_into`.
  fn shim_iri_normalize_into(s: &str, mode: NormalizeMode, out: &mut [u8]) -> usize {
    let iri = match Iri::parse(s) {
      Ok(iri) => iri,
      Err(err) => return err.at(),
    };
    match iri.normalize_into(mode, out) {
      Ok(norm) => {
        let mut sum = norm.as_str().len().wrapping_add(usize::from(norm.is_ascii()));
        if let Some(auth) = norm.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum
      }
      Err(NormalizeError::BufferTooSmall(err)) => err.need,
      Err(NormalizeError::AuthoritylessDoubleSlash) => 1,
      Err(_) => 2,
    }
  }
}

no_panic_shim! {
  /// Shim over `Iri::eq_normalized`.
  fn shim_iri_eq_normalized(a: &str, b: &str, mode: NormalizeMode) -> bool {
    let Ok(ia) = Iri::parse(a) else {
      return false;
    };
    let Ok(ib) = Iri::parse(b) else {
      return false;
    };
    ia.eq_normalized(&ib, mode)
  }
}

no_panic_shim! {
  /// Shim over `pct::encoded_len`.
  fn shim_iri_pct_encoded_len(input: &str, set: pct::IriEncodeSet) -> Option<usize> {
    pct::encoded_len(input, set)
  }
}

no_panic_shim! {
  /// Shim over `pct::encode_into`.
  fn shim_iri_pct_encode_into(input: &str, set: pct::IriEncodeSet, out: &mut [u8]) -> usize {
    match pct::encode_into(input, set, out) {
      Ok(n) => n,
      Err(err) => err.need,
    }
  }
}

#[test]
fn iri_normalize_and_pct_are_panic_free() {
  let mut out = [0u8; 128];
  let mut tiny = [0u8; 2];

  for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
    for s in [
      "eXAMPLE://a/./b/../b/%63/%7bfoo%7d/ros%C3%A9",
      "HTTP://résumé.example.org:0080",
      "http://%31%32%37%2e%30%2e%30%2e%31/",
      "http://example.org/%e2%80%ae/%EE%80%80?%EE%80%80",
      "s:/%2e//é",
      "HTTPS://[2001:DB8::1]:443",
      "1bad",
    ] {
      let _ = black_box(shim_iri_normalized_max_len(black_box(s), black_box(mode)));
      let _ = black_box(shim_iri_normalize_into(
        black_box(s),
        black_box(mode),
        black_box(out.as_mut_slice()),
      ));
      let _ = black_box(shim_iri_normalize_into(
        black_box(s),
        black_box(mode),
        black_box(tiny.as_mut_slice()),
      ));
    }

    assert!(shim_iri_eq_normalized(
      black_box("http://résumé.EXAMPLE.org/"),
      black_box("http://r%c3%a9sum%C3%A9.EXAMPLE.org/"),
      black_box(mode),
    ));
    assert!(shim_iri_eq_normalized(
      black_box("s:/.//é"),
      black_box("s:/b/..//%c3%a9"),
      black_box(mode),
    ));
    assert!(!shim_iri_eq_normalized(
      black_box("s:/.//é"),
      black_box("s://é"),
      black_box(mode),
    ));
  }

  for (input, set) in [
    ("café 100%/a?b#c", pct::IUNRESERVED),
    ("üser:p@ss", pct::IUSERINFO),
    ("bücher.de:80/a", pct::IREG_NAME),
    ("/パス/a b/\u{E000}/\u{202E}", pct::IPATH),
    ("q=東京&p=\u{E000}&b=\u{202E}", pct::IQUERY),
    ("résumé/\u{E000}#frag", pct::IFRAGMENT),
  ] {
    let _ = black_box(shim_iri_pct_encoded_len(black_box(input), black_box(set)));
    let _ = black_box(shim_iri_pct_encode_into(
      black_box(input),
      black_box(set),
      black_box(out.as_mut_slice()),
    ));
    let _ = black_box(shim_iri_pct_encode_into(
      black_box(input),
      black_box(set),
      black_box(tiny.as_mut_slice()),
    ));
  }
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a REACHABLE panic, fed the same way the real ones are.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` MUST FAIL to
/// link. See the module doc above.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x")), b'x');
}
