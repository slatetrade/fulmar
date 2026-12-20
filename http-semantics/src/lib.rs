#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

// Aliased so the heap-gated modules can name heap items via `std::` on the
// `std`, `no_std + alloc`, and `no-atomic` (a no-`std` heap) tiers — the
// spelling this code carried in `h1-proto`, which runs the same alias for
// the same reason. The only consumers today are the heap-gated test modules, so
// a non-test build of a heap tier has none and the unused-crate lint is
// suppressed here rather than letting the gate drift between tiers.
#[allow(unused_extern_crates)]
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// Each module below carries its own summary as an inner doc, and takes no doc
// comment HERE. A doc comment on the DECLARATION resolves the whole merged
// block in the crate root's scope rather than in the module's own, and
// `media`'s summary links `media_type`, `accept` and `weight_for` as the
// siblings they are — names this root does not re-export. In `h1-proto` the
// same three links resolved only because that root re-exports all three, so the
// summary read as self-contained while depending on a list one file away.
pub mod auth;
pub mod conditional;
pub mod date;
pub mod forwarding;
pub mod grammar;
pub mod media;
pub mod method;
pub mod multipart;
pub mod negotiation;
pub mod range;
pub mod retry_after;
pub mod status;
pub mod te;
/// RFC 3986 URI parsing, HTTP(S)/WS(S) endpoints, and percent-encoding,
/// re-exported from [`uri_proto`].
///
/// The items live in `uri-proto` because RFC 3986 is independent of HTTP
/// semantics; this crate re-exports them so `http-semantics` callers — and
/// [`grammar`] itself, whose request-target validators delegate there — need
/// no second dependency. **`uri-proto` is where the documentation and the RFC
/// citations for these items live** — a change to what any of them means is
/// made there, and this path follows it.
pub use uri_proto as uri;
pub mod validator;

// Test-only: the fixed-buffer formatter the `Debug` redaction tests share. It
// allocates nothing, so those tests run on the bare `no_std` tier as well.
#[cfg(test)]
mod debug_probe;

/// Leaf-path forwarders for the `no-panic` link-time test. Gated behind
/// `test-no-panic`, doc-hidden, and exempt from semver.
// The module name carries the leading-underscore marker `h1-proto` and
// `h3-proto` use for this same module; the FILE is named without it, so the
// path is spelled out.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
#[path = "no_panic_internals.rs"]
pub mod __no_panic_internals;

/// Returns the active SIMD level for opt-in acceleration on little-endian
/// targets: runtime CPU feature detection when `std` is enabled, or the static
/// compile-time baseline on `no_std`. Big-endian targets route directly to
/// SWAR because `fearless_simd` 1.3's NEON `to_bitmask` assumes little-endian
/// lane-to-integer reinterpretation.
#[cfg(all(feature = "simd", target_endian = "little"))]
#[inline]
pub(crate) fn simd_level() -> fearless_simd::Level {
  #[cfg(feature = "std")]
  {
    fearless_simd::Level::new()
  }
  #[cfg(not(feature = "std"))]
  {
    fearless_simd::Level::baseline()
  }
}

#[cfg(test)]
mod tests {
  #[test]
  fn reexports_uri() {
    let parsed = crate::uri::Uri::parse("https://example.com/p?q=1#f").expect("valid URI");
    assert_eq!(parsed.scheme(), "https");
    assert_eq!(parsed.path(), "/p");
    assert_eq!(parsed.query(), Some("q=1"));
    assert_eq!(parsed.fragment(), Some("f"));

    let ep = crate::uri::Endpoint::parse("wss://example.com:8443/ws").expect("valid endpoint");
    assert_eq!(ep.port(), 8443);

    assert_eq!(
      crate::uri::pct::encoded_len(b"a b", crate::uri::pct::EncodeSet::UNRESERVED),
      Some(5)
    );
  }
}
