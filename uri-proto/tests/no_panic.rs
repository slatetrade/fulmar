//! Link-time panic-freedom verification for `uri-proto` leaf parsers and
//! validators.
//!
//! The crate's panic-freedom is a *production* guarantee enforced statically by
//! the clippy lint wall (`unwrap_used`, `indexing_slicing`,
//! `arithmetic_side_effects`, …) in `lib.rs`. That wall is necessary but not
//! sufficient: a lint-clean expression can still lower to a panicking branch
//! (slice bounds the optimizer cannot prove away, `core` intrinsics). This test
//! adds the *sufficient* half — it wraps the crate's leaf entry points in
//! [`no_panic::no_panic`] shims and `#[test]` callers, so that building the
//! test binary in **release** with fat LTO forces the linker to materialize
//! their code. If a shim contains a reachable panic, the link fails with a
//! `no-panic` error naming the symbol.
//!
//! # Coverage
//!
//! Shims in this file cover:
//! - [`Uri::parse`], [`Uri::without_fragment`], [`Uri::resolved_max_len`],
//!   [`Uri::resolve_into`], [`Uri::normalized_max_len`],
//!   [`Uri::normalize_into`], [`Uri::eq_normalized`], and every accessor on
//!   `Uri`, `Authority`, and `Host`, including `Authority::port`;
//! - [`UriRef::parse`] and every accessor on `UriRef` (`is_relative`,
//!   `as_uri`, `scheme`, `scheme_is`, `authority`, `path`, `query`, `fragment`);
//! - [`Authority::parse`] and every accessor on `Authority` and `Host`;
//! - [`validate::origin_form`], [`validate::query`], and [`validate::host_port`];
//! - [`pct::encoded_len`], [`pct::encode_into`], [`pct::decoded_len`],
//!   [`pct::decode_into`], and [`pct::decode`];
//! - [`Endpoint::parse`], [`Endpoint::from_uri`],
//!   [`Endpoint::normalized_max_len`], [`Endpoint::normalize_into`],
//!   `RequestTarget::write_into`, [`BaseEndpoint::parse`],
//!   [`BaseEndpoint::from_endpoint`], [`BaseEndpoint::join`], `Joined::write_into`,
//!   and their accessors.
//!
//! **What is NOT shimmed:**
//! - every `Display` implementation (`core::fmt::Formatter` internals);
//! - every `Debug` implementation;
//! - heap helpers (`Uri::resolve_to_string`, `Uri::normalize_to_string`,
//!   `RequestTarget::to_cow`, `pct::encode_to_cow`, `pct::decode_to_vec`,
//!   `pct::decode_utf8`: allocations can panic on capacity overflow).
//!
//! # Every argument goes through `black_box`
//!
//! Without [`core::hint::black_box`] at every argument and answer, LLVM
//! constant-folds calls made with literals before `no-panic`'s guard is
//! evaluated, leaving the proof empty while appearing to pass. Every call site
//! below wraps every argument in `black_box` and consumes the return value
//! directly in an assertion or `black_box`.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent check that this still
//! holds: under the internal `test-no-panic-lie` feature the file grows one
//! shim with a deliberately reachable panic, fed through `black_box` exactly as
//! the real ones are, and BUILDING IT MUST FAIL.
//!
//! # Running it
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p uri-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p uri-proto --release --features test-no-panic-lie --test no_panic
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
use uri_proto::{
  Authority, BaseEndpoint, DefaultPort, Endpoint, EndpointErrorKind, JoinErrorKind, NormalizeError,
  NormalizeMode, ResolveError, Uri, UriRef, pct, validate,
};

fn authority_sum(auth: Authority<'_>) -> usize {
  let mut sum = auth.as_str().len();
  sum = sum.wrapping_add(auth.userinfo().map_or(0, str::len));
  sum = sum.wrapping_add(auth.host_str().len());
  sum = sum.wrapping_add(auth.host().as_str().len());
  sum = sum.wrapping_add(auth.port_str().map_or(0, str::len));
  if let Ok(Some(port)) = auth.port() {
    sum = sum.wrapping_add(usize::from(port));
  }
  sum
}

fn uri_sum(u: Uri<'_>, scheme_cmp: &str) -> usize {
  let mut sum = u.as_str().len();
  sum = sum.wrapping_add(u.scheme().len());
  sum = sum.wrapping_add(usize::from(u.scheme_is(scheme_cmp)));
  if let Some(auth) = u.authority() {
    sum = sum.wrapping_add(authority_sum(auth));
  }
  sum = sum.wrapping_add(u.path().len());
  sum = sum.wrapping_add(u.query().map_or(0, str::len));
  sum = sum.wrapping_add(u.fragment().map_or(0, str::len));
  sum
}

no_panic_shim! {
  /// Shim over `Uri::parse` and all `Uri`, `Authority`, and `Host` accessors.
  fn shim_uri_parse(s: &str, scheme_cmp: &str) -> usize {
    match Uri::parse(s) {
      Ok(u) => uri_sum(u, scheme_cmp),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `UriRef::parse` and all `UriRef`, `Authority`, and `Host` accessors.
  fn shim_uri_ref_parse(s: &str, scheme_cmp: &str) -> usize {
    match UriRef::parse(s) {
      Ok(ur) => {
        let mut sum = ur.as_str().len();
        sum = sum.wrapping_add(usize::from(ur.is_relative()));
        sum = sum.wrapping_add(usize::from(ur.as_uri().is_some()));
        sum = sum.wrapping_add(ur.scheme().map_or(0, str::len));
        sum = sum.wrapping_add(usize::from(ur.scheme_is(scheme_cmp)));
        if let Some(auth) = ur.authority() {
          sum = sum.wrapping_add(authority_sum(auth));
        }
        sum = sum.wrapping_add(ur.path().len());
        sum = sum.wrapping_add(ur.query().map_or(0, str::len));
        sum = sum.wrapping_add(ur.fragment().map_or(0, str::len));
        sum
      }
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `Authority::parse` and all `Authority` and `Host` accessors.
  fn shim_authority_parse(s: &str) -> usize {
    match Authority::parse(s) {
      Ok(auth) => authority_sum(auth),
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `validate::origin_form`.
  fn shim_validate_origin_form(s: &str) -> bool {
    validate::origin_form(s).is_ok()
  }
}

no_panic_shim! {
  /// Shim over `validate::query`.
  fn shim_validate_query(s: &str) -> bool {
    validate::query(s).is_ok()
  }
}

no_panic_shim! {
  /// Shim over `validate::host_port`.
  fn shim_validate_host_port(s: &str) -> bool {
    validate::host_port(s).is_ok()
  }
}

#[test]
fn uri_parse_is_panic_free() {
  for s in [
    "http://u@example.com:8080/a/b?q=1#f",
    "https://192.0.2.1:443/",
    "http://[2001:db8::1]:80/p",
    "http://[v1.fe80::a]/",
    "mailto:user@example.com",
    "http://h:99999999999999999999/",
  ] {
    assert!(shim_uri_parse(black_box(s), black_box("http")) > 0);
  }
  assert!(shim_uri_parse(black_box("https://example.com/"), black_box("https")) > 0);
  assert_eq!(shim_uri_parse(black_box("1bad"), black_box("http")), 0);
  assert_eq!(
    shim_uri_parse(black_box("http://h/%"), black_box("http")),
    9
  );
}

#[test]
fn uri_ref_parse_is_panic_free() {
  for s in [
    "//u@[::1]:8080/p?q#f",
    "/a/b?q#f",
    "./p:q",
    "http://example.com/",
    "?q",
    "#f",
  ] {
    assert!(shim_uri_ref_parse(black_box(s), black_box("https")) > 0);
  }
  assert_eq!(shim_uri_ref_parse(black_box(""), black_box("https")), 1);
  assert_eq!(shim_uri_ref_parse(black_box("1:a"), black_box("https")), 1);
}

#[test]
fn authority_parse_is_panic_free() {
  for s in [
    "user:pw@example.com:443",
    "127.0.0.1:8080",
    "[::1]:9001",
    "[v1.a]:",
    "example.com",
  ] {
    assert!(shim_authority_parse(black_box(s)) > 0);
  }
  assert_eq!(shim_authority_parse(black_box("")), 0);
  assert_eq!(shim_authority_parse(black_box("a b@c")), 1);
}

#[test]
fn validators_are_panic_free() {
  assert!(shim_validate_origin_form(black_box("/chat?x=1")));
  assert!(!shim_validate_origin_form(black_box("/a#b")));
  assert!(shim_validate_query(black_box("a=1&b=2?c")));
  assert!(!shim_validate_query(black_box("a#b")));
  assert!(shim_validate_host_port(black_box("[::1]:8080")));
  assert!(!shim_validate_host_port(black_box("user@host")));
}

no_panic_shim! {
  /// Shim over `pct::encoded_len` with an opaque `EncodeSet`.
  fn shim_encoded_len(input: &[u8], set: pct::EncodeSet) -> Option<usize> {
    pct::encoded_len(input, set)
  }
}

no_panic_shim! {
  /// Shim over `pct::encode_into` with an opaque `EncodeSet`.
  fn shim_encode_into(input: &[u8], set: pct::EncodeSet, out: &mut [u8]) -> usize {
    match pct::encode_into(input, set, out) {
      Ok(n) => n,
      Err(err) => err.need,
    }
  }
}

no_panic_shim! {
  /// Shim over `pct::decoded_len`.
  fn shim_decoded_len(input: &[u8]) -> usize {
    match pct::decoded_len(input) {
      Ok(n) => n,
      Err(err) => err.at(),
    }
  }
}

no_panic_shim! {
  /// Shim over `pct::decode_into`.
  fn shim_decode_into(input: &[u8], out: &mut [u8]) -> usize {
    match pct::decode_into(input, out) {
      Ok(n) => n,
      Err(pct::DecodeIntoError::Invalid(err)) => err.at(),
      Err(pct::DecodeIntoError::BufferTooSmall(err)) => err.need,
    }
  }
}

no_panic_shim! {
  /// Shim over `pct::decode`, folding the iterator until its first `Err`.
  fn shim_decode_iter(input: &[u8]) -> usize {
    let mut acc: usize = 0;
    for item in pct::decode(input) {
      match item {
        Ok(b) => acc = acc.wrapping_add(usize::from(b)),
        Err(err) => return err.at(),
      }
    }
    acc
  }
}

#[test]
fn pct_encode_is_panic_free() {
  for (input, set, want) in [
    (b"a b".as_slice(), pct::EncodeSet::UNRESERVED, 5usize),
    (b"a/b c".as_slice(), pct::EncodeSet::PATH, 7),
    (b"a&b=c".as_slice(), pct::EncodeSet::QUERY, 5),
    (b"u:p@h".as_slice(), pct::EncodeSet::USERINFO, 7),
    (b"a/b".as_slice(), pct::EncodeSet::PCHAR, 5),
  ] {
    assert_eq!(
      shim_encoded_len(black_box(input), black_box(set)),
      Some(want)
    );
    let mut buf = [0u8; 32];
    assert_eq!(
      shim_encode_into(
        black_box(input),
        black_box(set),
        black_box(buf.as_mut_slice())
      ),
      want
    );
  }
  let mut short = [0u8; 2];
  assert_eq!(
    shim_encode_into(
      black_box(b"a b".as_slice()),
      black_box(pct::EncodeSet::UNRESERVED),
      black_box(short.as_mut_slice()),
    ),
    5
  );
}

#[test]
fn pct_decode_is_panic_free() {
  assert_eq!(shim_decoded_len(black_box(b"a%20b".as_slice())), 3);
  assert_eq!(shim_decoded_len(black_box(b"ok%4".as_slice())), 2);
  assert_eq!(shim_decoded_len(black_box(b"%ZZ".as_slice())), 0);

  let mut out = [0u8; 16];
  assert_eq!(
    shim_decode_into(
      black_box(b"%41%42".as_slice()),
      black_box(out.as_mut_slice())
    ),
    2
  );
  assert_eq!(
    shim_decode_into(
      black_box(b"ok%ZZ".as_slice()),
      black_box(out.as_mut_slice())
    ),
    2
  );
  let mut short = [0u8; 1];
  assert_eq!(
    shim_decode_into(
      black_box(b"%41%42".as_slice()),
      black_box(short.as_mut_slice())
    ),
    2
  );

  assert!(shim_decode_iter(black_box(b"%41%42".as_slice())) > 0);
  assert_eq!(shim_decode_iter(black_box(b"ok%4".as_slice())), 2);
  assert_eq!(shim_decode_iter(black_box(b"%ZZ".as_slice())), 0);
}

no_panic_shim! {
  /// Shim over `Endpoint::parse`, `Endpoint::from_uri`,
  /// `BaseEndpoint::from_endpoint`, `host_for_dial`, both `host_header` modes,
  /// and `RequestTarget::write_into`.
  fn shim_endpoint_parse(s: &str, out: &mut [u8]) -> usize {
    match Endpoint::parse(s) {
      Ok(ep) => {
        let ep = match Endpoint::from_uri(ep.uri()) {
          Ok(from_uri) => from_uri,
          Err(err) => return err.at(),
        };
        let mut sum = ep.as_str().len();
        sum = sum.wrapping_add(ep.uri().scheme().len());
        sum = sum.wrapping_add(usize::from(ep.scheme().default_port()));
        sum = sum.wrapping_add(ep.scheme().as_str().len());
        sum = sum.wrapping_add(usize::from(ep.is_tls()));
        sum = sum.wrapping_add(usize::from(ep.scheme().is_websocket()));
        sum = sum.wrapping_add(usize::from(ep.port()));
        sum = sum.wrapping_add(ep.host().as_str().len());
        sum = sum.wrapping_add(ep.host_for_dial().len());
        sum = sum.wrapping_add(ep.host_header(DefaultPort::Keep).len());
        sum = sum.wrapping_add(ep.host_header(DefaultPort::Omit).len());
        sum = sum.wrapping_add(ep.path().len());
        sum = sum.wrapping_add(ep.query().map_or(0, str::len));
        sum = sum.wrapping_add(ep.path_and_query().len());
        let rt = ep.request_target();
        sum = sum.wrapping_add(rt.as_str().map_or(0, str::len));
        sum = sum.wrapping_add(rt.rendered_len());
        let wrote = match rt.write_into(out) {
          Ok(n) => n,
          Err(err) => err.need,
        };
        sum = sum.wrapping_add(wrote);
        match BaseEndpoint::from_endpoint(ep) {
          Ok(base) => sum.wrapping_add(base.as_str().len()),
          Err(err) => sum.wrapping_add(err.at()),
        }
      }
      Err(err) => err
        .at()
        .wrapping_add(usize::from(err.kind() == EndpointErrorKind::EmptyHost)),
    }
  }
}

no_panic_shim! {
  /// Shim over `BaseEndpoint::parse`, `BaseEndpoint::join`,
  /// `Joined::write_into`, and `Joined::target().write_into`.
  fn shim_base_join(base: &str, path: &str, out: &mut [u8]) -> usize {
    let b = match BaseEndpoint::parse(base) {
      Ok(b) => b,
      Err(err) => return err.at(),
    };
    let mut sum = b.as_str().len();
    sum = sum.wrapping_add(usize::from(b.endpoint().port()));
    match b.join(path) {
      Ok(joined) => {
        sum = sum.wrapping_add(joined.rendered_len());
        let wrote_uri = match joined.write_into(out) {
          Ok(n) => n,
          Err(err) => err.need,
        };
        sum = sum.wrapping_add(wrote_uri);
        let target = joined.target();
        sum = sum.wrapping_add(target.as_str().map_or(0, str::len));
        sum = sum.wrapping_add(target.rendered_len());
        let wrote_target = match target.write_into(out) {
          Ok(n) => n,
          Err(err) => err.need,
        };
        sum.wrapping_add(wrote_target)
      }
      Err(err) => err
        .at()
        .wrapping_add(usize::from(err.kind() == JoinErrorKind::DotSegment)),
    }
  }
}

#[test]
fn endpoint_and_base_join_are_panic_free() {
  let mut out = [0u8; 64];
  for s in [
    "http://example.com",
    "https://mainnet.helius-rpc.com?api-key=k",
    "http://[::1]:8080/v1/orders",
    "ws://h:/",
    "wss://h/p?",
    "https://user:pass@h/",
    "https://host:0/p",
    "https://host/a b",
  ] {
    assert!(shim_endpoint_parse(black_box(s), black_box(out.as_mut_slice())) > 0);
  }
  let mut tiny = [0u8; 1];
  assert!(shim_endpoint_parse(black_box("https://h?q=1"), black_box(tiny.as_mut_slice())) > 0);

  for (base, path) in [
    ("https://api.venue.com/v1", "/orders"),
    ("https://api.venue.com/v1/", "/orders"),
    ("https://api.venue.com", "orders"),
    ("https://api.venue.com", ""),
    ("wss://h/v1", "chat?"),
    ("https://api.venue.com/v1", "../admin"),
    ("https://api.venue.com/v1", "x/..%2F..%2Fadmin"),
    ("https://api.venue.com/v1", "orders#x"),
    ("https://h/v1?q=1", "orders"),
  ] {
    assert!(
      shim_base_join(
        black_box(base),
        black_box(path),
        black_box(out.as_mut_slice())
      ) > 0
    );
  }
  assert!(
    shim_base_join(
      black_box("https://api.venue.com/v1"),
      black_box("orders"),
      black_box(tiny.as_mut_slice())
    ) > 0
  );
}

no_panic_shim! {
  /// Shim over `Uri::without_fragment` and all returned `Uri`, `Authority`, and `Host` accessors.
  fn shim_uri_without_fragment(s: &str, scheme_cmp: &str) -> usize {
    match Uri::parse(s) {
      Ok(u) => uri_sum(u.without_fragment(), scheme_cmp),
      Err(err) => err.at(),
    }
  }
}

#[test]
fn without_fragment_is_panic_free() {
  for s in [
    "https://example.org/People.html#tim",
    "https://example.org/People.html?q=1#tim",
    "https://example.org/People.html#",
    "https://example.org/People.html?#",
    "https://example.org/People.html",
    "urn:example:animal#top",
  ] {
    assert!(shim_uri_without_fragment(black_box(s), black_box("https")) > 0);
  }
}

no_panic_shim! {
  /// Shim over `Uri::resolved_max_len`.
  fn shim_resolved_max_len(base: &str, reference: &str) -> usize {
    let Ok(b) = Uri::parse(base) else {
      return 0;
    };
    let Ok(r) = UriRef::parse(reference) else {
      return 0;
    };
    b.resolved_max_len(r)
  }
}

no_panic_shim! {
  /// Shim over `Uri::resolve_into` and all returned `Uri`, `Authority`, and `Host` accessors.
  fn shim_resolve_into(base: &str, reference: &str, scheme_cmp: &str, out: &mut [u8]) -> usize {
    let Ok(b) = Uri::parse(base) else {
      return 0;
    };
    let Ok(r) = UriRef::parse(reference) else {
      return 0;
    };
    match b.resolve_into(r, out) {
      Ok(u) => uri_sum(u, scheme_cmp),
      Err(ResolveError::BufferTooSmall(err)) => err.need.wrapping_add(err.have),
      Err(ResolveError::AuthoritylessDoubleSlash) => 1,
      Err(_) => 2,
    }
  }
}

#[test]
fn resolve_is_panic_free() {
  let mut out = [0u8; 64];
  let mut tiny = [0u8; 2];
  let mut empty = [0u8; 0];

  for (base, reference) in [
    ("http://a/b", "x:a/./b/../c"),
    ("http://a/b", "x:/.//y"),
    ("http://a/b", "//u:p@g:80/a/../b"),
    ("http://a/b?q#f", ""),
    ("http://a/b?q#f", "#s"),
    ("http://a/b", "/./g"),
    ("s:a", "/.//b"),
    ("http://a", "g"),
    ("http://u:p@a:80/b/c", "../g?y#z"),
    ("s:a/b", ".."),
    ("s:", ".///bar"),
  ] {
    assert!(shim_resolved_max_len(black_box(base), black_box(reference)) > 0);
    assert!(
      shim_resolve_into(
        black_box(base),
        black_box(reference),
        black_box("http"),
        black_box(out.as_mut_slice()),
      ) > 0
    );
  }
  assert!(
    shim_resolve_into(
      black_box("http://a/b/c"),
      black_box("../g"),
      black_box("http"),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_resolve_into(
      black_box("s:"),
      black_box(".///bar"),
      black_box("s"),
      black_box(empty.as_mut_slice()),
    ),
    1
  );
}

no_panic_shim! {
  /// Shim over `Uri::normalized_max_len`.
  fn shim_normalized_max_len(s: &str, mode: NormalizeMode) -> usize {
    let Ok(u) = Uri::parse(s) else {
      return 0;
    };
    u.normalized_max_len(mode)
  }
}

no_panic_shim! {
  /// Shim over `Uri::normalize_into` and all returned `Uri`, `Authority`, and `Host` accessors.
  fn shim_normalize_into(s: &str, mode: NormalizeMode, scheme_cmp: &str, out: &mut [u8]) -> usize {
    let Ok(u) = Uri::parse(s) else {
      return 0;
    };
    match u.normalize_into(mode, out) {
      Ok(norm) => uri_sum(norm, scheme_cmp),
      Err(NormalizeError::BufferTooSmall(err)) => err.need.wrapping_add(err.have),
      Err(NormalizeError::AuthoritylessDoubleSlash) => 1,
      Err(_) => 2,
    }
  }
}

no_panic_shim! {
  /// Shim over `Uri::eq_normalized`.
  fn shim_eq_normalized(a: &str, b: &str, mode: NormalizeMode) -> bool {
    let (Ok(ua), Ok(ub)) = (Uri::parse(a), Uri::parse(b)) else {
      return false;
    };
    ua.eq_normalized(&ub, mode)
  }
}

no_panic_shim! {
  /// Shim over `Endpoint::normalized_max_len`, `Endpoint::normalize_into`, and endpoint accessors.
  fn shim_endpoint_normalize_into(s: &str, out: &mut [u8]) -> usize {
    let Ok(ep) = Endpoint::parse(s) else {
      return 0;
    };
    let max_len = ep.normalized_max_len();
    match ep.normalize_into(out) {
      Ok(norm) => max_len
        .wrapping_add(norm.as_str().len())
        .wrapping_add(usize::from(norm.port()))
        .wrapping_add(norm.host_for_dial().len())
        .wrapping_add(norm.host_header(DefaultPort::Keep).len())
        .wrapping_add(norm.host_header(DefaultPort::Omit).len())
        .wrapping_add(norm.path_and_query().len())
        .wrapping_add(norm.request_target().rendered_len()),
      Err(err) => max_len.wrapping_add(err.need).wrapping_add(err.have),
    }
  }
}

#[test]
fn normalize_and_eq_normalized_are_panic_free() {
  let mut out = [0u8; 96];
  let mut tiny = [0u8; 2];
  let mut empty = [0u8; 0];

  for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
    for s in [
      "HTTP://U%73er:%7e@Example.COM:0080/a/%2e%2E/b%7e?q=%7e#f=%41",
      "http://%31.2.3.4/",
      "http://[::FFFF:1.2.3.4]:80/",
      "http://[V1.AbC]/",
      "ws://H:",
      "wss://H:443?q",
      "s:a/../b",
      "s:/.//a",
      "s:/%2e//a",
    ] {
      assert!(shim_normalized_max_len(black_box(s), black_box(mode)) > 0);
      assert!(
        shim_normalize_into(
          black_box(s),
          black_box(mode),
          black_box("http"),
          black_box(out.as_mut_slice()),
        ) > 0
      );
    }
    assert!(
      shim_normalize_into(
        black_box("http://h/a"),
        black_box(mode),
        black_box("http"),
        black_box(tiny.as_mut_slice()),
      ) > 0
    );
    assert_eq!(
      shim_normalize_into(
        black_box("s:/.//a"),
        black_box(mode),
        black_box("s"),
        black_box(empty.as_mut_slice()),
      ),
      1
    );
  }

  for (mode, a, b, want) in [
    (
      NormalizeMode::Syntax,
      "eXAMPLE://a/./b/../b/%63/%7bfoo%7d",
      "example://a/b/c/%7Bfoo%7D",
      true,
    ),
    (NormalizeMode::Syntax, "s:/.//a", "s:/b/..//a", true),
    (NormalizeMode::Syntax, "s:/.//a", "s://a", false),
    (NormalizeMode::Scheme, "http://h:0080", "HTTP://H:/", true),
    (
      NormalizeMode::Scheme,
      "http://h:8080/",
      "http://h:08080/",
      false,
    ),
  ] {
    assert_eq!(
      shim_eq_normalized(black_box(a), black_box(b), black_box(mode)),
      want
    );
  }
}

#[test]
fn endpoint_normalize_is_panic_free() {
  let mut out = [0u8; 96];
  let mut tiny = [0u8; 2];

  for s in [
    "HTTPS://Example.COM:0443/a/../b%7e?k=%7e",
    "http://127.0.0.1:0080",
    "ws://[::FFFF:1.2.3.4]:80/chat",
    "wss://h:/?q",
  ] {
    assert!(shim_endpoint_normalize_into(black_box(s), black_box(out.as_mut_slice())) > 0);
  }
  assert!(
    shim_endpoint_normalize_into(
      black_box("https://example.com/"),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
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
