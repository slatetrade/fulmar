#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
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

// Aliased so heap-gated modules can name heap items via `std::` on `std`,
// `no_std + alloc`, and `no-atomic` tiers.
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// Must precede any module that uses `cfg_heap!` (e.g. `backend`).
#[macro_use]
mod macros;

/// Storage-backend alias for outbound DATA payload bytes (tier-selected).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod backend;

/// Cross-cutting error building blocks, RFC 9113 §7 error codes, and frame errors.
pub mod error;
pub use error::{
  BufferTooSmallDetail, Error, ErrorScope, FrameError, H2Error, StreamErrorDetail, TruncatedDetail,
};

/// Validated 31-bit HTTP/2 stream identifier (RFC 9113 §5.1.1).
pub mod stream_id;
pub use stream_id::{MAX_STREAM_ID, StreamId};

/// HTTP/2 9-octet frame headers and RFC 9113 §6 / RFC 9218 §7.1 wire codecs.
pub mod frame;
pub use frame::{Flags, FrameHeader, FrameType, RawFrame, Setting, Settings, SettingsUpdate};

// Carries its own inner `//!` module doc (with sibling intra-doc links) so
// rustdoc resolves those links in `hpack`'s own scope across all Rust versions.
pub mod hpack;
pub use hpack::{DecodeStatus, HeaderField, HpackError, HuffmanMode, IndexingPolicy};

pub mod headers;
pub use headers::Headers;

// `continuation`, `validate`, `flow` and `stream` serve `connection`, which a
// build without a heap does not have: most of them has no caller there. They are
// compiled and tested in that build all the same.
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub(crate) mod continuation;

#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub(crate) mod validate;
pub use validate::{ValidatedMeta, ValidationError};

#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub(crate) mod flow;
pub use flow::MAX_WINDOW_SIZE;

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic", test))]
pub(crate) mod stream_store;

#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub(crate) mod stream;
pub use stream::{ClosedReason, StreamState};

pub mod priority;
pub use priority::{
  DEFAULT_INCREMENTAL, DEFAULT_URGENCY, MAX_URGENCY, MIN_URGENCY, Priority, PriorityError,
  PriorityOverride,
};

pub mod limits;
pub use limits::{DEFAULT_CONNECTION_WINDOW_SIZE, Limits};

pub mod event;
pub use event::{
  ConnErrorEvent, DataItem, Event, GoAwayEvent, GoAwayItem, HeaderFieldItem, HeadersCompleteItem,
  HeadersTooLargeItem, InboundItem, PingEvent, PriorityUpdateEvent, RstStreamEvent, SettingsEvent,
  StreamErrorEvent, StreamGoAwayEvent, Transmit, WindowUpdateEvent,
};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod connection;
cfg_heap! {
  pub use connection::{Client, Connection, DataStart, InboundState, Role, Server, StreamView};
}

/// Shared version-independent HTTP semantics re-exported from [`http_semantics`].
pub use http_semantics as semantics;

/// The version of this crate, as `Cargo.toml` declares it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The 24-octet HTTP/2 client connection preface sequence (RFC 9113 §3.4).
pub const CLIENT_CONNECTION_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Fixed length in octets of an HTTP/2 frame header (RFC 9113 §4.1).
pub const FRAME_HEADER_LEN: usize = 9;

/// Default maximum HTTP/2 frame payload length (`SETTINGS_MAX_FRAME_SIZE`, RFC 9113 §6.5.2).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// Upper bound on `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2).
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// Default initial stream flow-control window size (`SETTINGS_INITIAL_WINDOW_SIZE`, RFC 9113 §6.5.2).
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// Default HPACK dynamic table size (`SETTINGS_HEADER_TABLE_SIZE`, RFC 9113 §6.5.2).
pub const DEFAULT_HEADER_TABLE_SIZE: u32 = 4_096;

/// TLS ALPN protocol identifier for HTTP/2 over TLS (RFC 9113 §3.3).
pub const ALPN_H2: &[u8] = b"h2";

/// Leaf-path forwarders for the `no-panic` link-time test (`tests/no_panic.rs`).
/// Gated behind `test-no-panic`, doc-hidden, and exempt from semver.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
#[path = "no_panic_internals.rs"]
pub mod __no_panic_internals;

#[cfg(test)]
mod debug_probe;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn wire_constants_match_rfc_9113() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(CLIENT_CONNECTION_PREFACE.len(), 24);
    assert_eq!(FRAME_HEADER_LEN, 9);
    assert_eq!(DEFAULT_MAX_FRAME_SIZE, 1 << 14);
    assert_eq!(MAX_MAX_FRAME_SIZE, (1 << 24) - 1);
    assert_eq!(DEFAULT_INITIAL_WINDOW_SIZE, (1 << 16) - 1);
    assert_eq!(DEFAULT_HEADER_TABLE_SIZE, 4096);
    assert_eq!(ALPN_H2, b"h2");
    assert_eq!(semantics::status::Status::Ok.code(), 200);
  }
}
