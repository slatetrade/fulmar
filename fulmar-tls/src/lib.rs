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
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
  )
)]

#[cfg(all(not(feature = "std"), not(test), feature = "alloc"))]
extern crate alloc as std;

#[cfg(any(feature = "std", test))]
extern crate std;

/// rustls 0.24, at the version this crate pins.
#[cfg(feature = "rustls")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
pub use rustls;

/// The `aws-lc-rs` crypto provider for [`rustls`].
#[cfg(feature = "tls-aws-lc-rs")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls-aws-lc-rs")))]
pub use rustls_aws_lc_rs;

/// The `ring` crypto provider for [`rustls`].
#[cfg(feature = "tls-ring")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls-ring")))]
pub use rustls_ring;

// Only a TLS connection uses all of these three. They need neither rustls nor
// the heap, so every tier builds them, and their tests and their link proofs run
// without a TLS peer.
#[cfg_attr(
  not(all(feature = "rustls", any(feature = "std", feature = "alloc"))),
  allow(dead_code)
)]
mod cursor;
#[cfg_attr(
  not(all(feature = "rustls", any(feature = "std", feature = "alloc"))),
  allow(dead_code)
)]
mod error;
#[cfg_attr(
  not(all(feature = "rustls", any(feature = "std", feature = "alloc"))),
  allow(dead_code)
)]
mod wire;

#[cfg(all(feature = "rustls", feature = "std"))]
mod clock;
#[cfg(all(feature = "std", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
mod config;
#[cfg(all(feature = "rustls", any(feature = "std", feature = "alloc")))]
mod input;
#[cfg(all(
  any(feature = "std", feature = "alloc"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
mod provider;
#[cfg(all(feature = "rustls", feature = "std"))]
mod quic;
#[cfg(any(feature = "std", feature = "alloc"))]
mod record_io;
mod rx;
#[cfg(all(feature = "rustls", any(feature = "std", feature = "alloc")))]
mod tls;
#[cfg(any(feature = "std", feature = "alloc"))]
mod vec_rx;

/// What a crate that writes its own receive window tests it with. **For tests
/// only:** it is no part of what the API promises, and changes without notice.
#[cfg(feature = "test-harness")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-harness")))]
pub mod harness;

/// Forwarders for the link proofs in `tests/no_panic.rs`, exempt from semver.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
#[path = "no_panic_internals.rs"]
pub mod __no_panic_internals;

#[cfg(all(feature = "rustls", feature = "std"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "rustls", feature = "std"))))]
pub use clock::SystemClock;
#[cfg(all(
  feature = "platform-roots",
  feature = "std",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "platform-roots",
    feature = "std",
    any(feature = "tls-ring", feature = "tls-aws-lc-rs")
  )))
)]
pub use config::platform::platform_client_config;
#[cfg(all(feature = "std", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "std", any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))
)]
pub use config::{default_client_config, default_quic_client_config, server_config_builder};
pub use error::{ConsumeOverrun, InvalidAlpn, RecordIoError, TlsPendingTooLarge, WindowShrunk};
#[cfg(all(
  any(feature = "std", feature = "alloc"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    any(feature = "std", feature = "alloc"),
    any(feature = "tls-ring", feature = "tls-aws-lc-rs")
  )))
)]
pub use provider::default_provider;
#[cfg(all(feature = "rustls", feature = "std"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "rustls", feature = "std"))))]
pub use quic::{quic_client_config, quic_server_config};
#[cfg(any(feature = "std", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "std", feature = "alloc"))))]
pub use record_io::{Passthrough, RecordIo, Sealed};
pub use rx::{AdvanceRefused, Eof, NeedInput, RxBuf, RxEvent};
#[cfg(all(feature = "rustls", any(feature = "std", feature = "alloc")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "rustls", any(feature = "std", feature = "alloc"))))
)]
pub use tls::Tls;
#[cfg(any(feature = "std", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "std", feature = "alloc"))))]
pub use vec_rx::VecRx;
#[cfg(any(feature = "std", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "std", feature = "alloc"))))]
pub use wire::WholeRecords;

/// The largest TLS record on the wire, its header included: 5 + 2^14 + 2048
/// bytes (RFC 5246 section 6.2.3).
///
/// A receive window has to have room for one, beside the plaintext that the
/// caller has not consumed.
pub const MAX_RECORD_WIRE: usize = 5 + 16_384 + 2_048;

/// The most TLS bytes that a client holds while it makes no progress.
///
/// Only a handshake message that spans records is held, and what follows it in
/// the same flight. This lets through every flight of at most 79 867 bytes on
/// the wire, with a record of the largest size behind it. rustls's own buffer
/// stops at 65 535 bytes.
pub const MAX_TLS_PENDING_CLIENT: usize = 96 * 1024;

/// The most TLS bytes that a server holds while it makes no progress.
///
/// It is less than on a client, because a server's peer has proven nothing yet,
/// and the bound is multiplied by the number of connections.
pub const MAX_TLS_PENDING_SERVER: usize = 0xffff;

/// The largest ALPN list that a connection offers, encoded: each id counts its
/// length and one byte more.
pub const MAX_ALPN_BYTES: usize = 1024;

/// The plaintext in one full record of TLS 1.3, at the default fragment size:
/// 16 384 bytes without the record's inner type and its tag.
///
/// Bulk data sealed in multiples of it leaves no short record.
pub const RECORD_PLAINTEXT_TLS13: usize = 16_384 - (1 + 16);

/// The spare capacity that `out` needs before `plaintext_len` bytes are sealed,
/// so that it does not grow.
///
/// rustls reserves room for all the records of one call at once, and more than
/// it writes. This is that number for TLS 1.2 with AES-GCM, and an upper bound
/// for every other suite of the two providers that this crate re-exports. It
/// holds at the default fragment size: a configuration with a smaller
/// `max_fragment_size` makes more records.
///
/// The arithmetic saturates.
#[inline]
pub const fn sealed_capacity(plaintext_len: usize) -> usize {
  /// What a record of TLS 1.2 with AES-GCM adds to its plaintext: the header,
  /// the nonce and the tag.
  const OVERHEAD: usize = 5 + 8 + 16;
  /// The plaintext in a full one.
  const FULL: usize = 16_384 - (8 + 16);

  let largest = if plaintext_len < FULL {
    plaintext_len
  } else {
    FULL
  };
  plaintext_len
    .div_ceil(FULL)
    .saturating_mul(largest.saturating_add(OVERHEAD))
}

#[cfg(test)]
mod tests;
