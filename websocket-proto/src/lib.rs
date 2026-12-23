#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
// Panic-freedom restriction lints are a PRODUCTION concern (this is a no_std /
// no-panic-capable core); test code legitimately uses unwrap/expect/panic/etc.,
// so gate the denies on `not(test)` (mirrors the `unsafe_code` split above).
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
    clippy::string_slice,
    // Catches `assert!(true)` / `assert!(false)` and nothing more — verified
    // against this toolchain's `-W help` list, no clippy lint on 1.91 denies a
    // bare `assert!` outside a `Result`-returning function, so this is the only
    // assertion-shaped lint there is to add. `src/contract.rs` states what that
    // leaves uncovered and what actually covers callees.
    clippy::assertions_on_constants
  )
)]

#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// `deflate` implies `alloc`, whose `bytes`/`smol_str` backends require native
// atomic CAS — the exact capability the `no-atomic` tier exists to avoid. The
// combination would silently select the atomic backend and either fail to
// build on the CAS-less target or violate the tier guarantee, so it is a hard
// error. (`std` is exempt: `--all-features` runs on hosts, where the atomic
// backend wins by the documented precedence and `no-atomic` is inert.)
#[cfg(all(feature = "no-atomic", feature = "deflate", not(feature = "std")))]
compile_error!(
  "feature `no-atomic` is incompatible with `deflate` (permessage-deflate needs the \
   atomic `alloc` storage backend); drop one of the two features"
);

// `cfg_heap!` — declared first so it is in textual scope for
// every module below.
#[macro_use]
mod macros;

/// The HTTP/1.1 core this crate's h1 handshakes are built on.
///
/// Re-exported because the h1 handshake surface NAMES its types:
/// [`UpgradeOffer::accept`](handshake::h1::UpgradeOffer::accept) takes a
/// `Connection<Server, General>` by value and hands it back, with a
/// `TunnelWithRefused`, inside an
/// [`AcceptRefused`](handshake::h1::AcceptRefused),
/// [`UpgradeOffer::from_head`](handshake::h1::UpgradeOffer::from_head) and
/// [`classify`](handshake::h1::ServerHandshake::classify) take a `HeadView`,
/// [`ServerHandshake::adopt`](handshake::h1::ServerHandshake::adopt) takes a
/// `Connection<Server, Tunnel>` by value,
/// [`with_connection`](handshake::h1::ClientHandshake::with_connection) takes a
/// `Connection<Client, Tunnel>`, and
/// [`ClientProgress`](handshake::h1::ClientProgress) hands back each head it
/// consumes as a `HeadView`, and an interim response or a refusal also hands
/// back its `StatusLine`, whose `version` is a `Version`. A type a caller cannot
/// name is one it cannot store, or build an argument out of.
///
/// Reaching them through HERE is also what makes them the same types: a
/// downstream that depends on `h1-proto` directly agrees with this crate only
/// while the two version requirements resolve to one crate. The day they do not,
/// the two `Connection`s are distinct types printed with the same name, and the
/// mismatch surfaces as the notoriously unhelpful "expected `Connection`, found
/// `Connection`". This path cannot drift, because it IS the copy this crate
/// compiled against.
///
/// ```
/// use websocket_proto::handshake::h1::ServerHandshake;
/// use websocket_proto::h1_proto::{Connection, Server, Tunnel};
///
/// // The argument `adopt` takes, built entirely through this re-export. The
/// // call is the proof: were this path ever a DIFFERENT `h1-proto` from the
/// // one the signature was compiled against, it would not type-check.
/// let connection: Connection<Server, Tunnel> = Connection::new();
/// let _handshake = ServerHandshake::adopt(connection);
/// ```
pub use h1_proto;

/// Protocol-level constants (RFC 6455 limits and well-known values).
pub mod constants;

cfg_heap! {
  // Refcounted text / binary storage-backend aliases (atomic vs portable-atomic).
  mod backend;
}

/// Monotonic time abstraction.
pub mod time;

pub use time::Instant;

/// Cross-cutting error types.
pub mod error;

pub use error::BufferTooSmallDetail;

/// Caller-contract violations, and the one place the crate decides whether
/// they return or panic (`assert-contracts`).
mod contract;

mod base64;

mod utf8;

// Test-only: the check the `Debug` redaction tests share. Gated on `std` with
// the rest of this crate's tests, which format into a `String`.
#[cfg(all(test, feature = "std"))]
mod debug_probe;

/// WebSocket frame codec — lossless RFC 6455 §5.2 parsing and serialization.
pub mod frame;

/// Opening handshakes (RFC 6455 §4) and their completion type.
pub mod handshake;

/// Handshake-result negotiation: subprotocols and (plan 3b) extensions.
pub mod negotiation;

pub use negotiation::Negotiated;

/// The transport-blind connection state machine.
pub mod connection;

pub use connection::{Connection, ConnectionConfig};

/// Message assembly over connection events.
pub mod message;

pub use message::{AssembleError, MessageRef, SliceAssembler};

cfg_heap! {
  pub use message::{BinaryBuf, Message, MessageAssembler, TextBuf};
}

/// Internal hot-path accessors for the `no-panic` link-time test
/// (`tests/no_panic.rs`). Gated behind `test-no-panic`, doc-hidden, and exempt
/// from semver: these `pub` wrappers expose otherwise-`pub(crate)` hot paths so
/// the panic-freedom test can wrap them in `#[no_panic]` shims. A `pub use` of
/// a `pub(crate)` item is illegal (E0364/E0365), so they are thin forwarders.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
pub mod __no_panic_internals {
  /// Forwards to the crate-internal base64 encoder. `#[inline]` so the
  /// no-panic link test can prove the wrapped body panic-free at the call site.
  #[inline]
  pub fn base64_encode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    crate::base64::encode(input, out)
  }

  /// A `pub` newtype over the crate-internal streaming UTF-8 validator,
  /// exposing only the `feed` hot path the no-panic test exercises.
  pub struct Utf8Validator(crate::utf8::Utf8Validator);

  impl Utf8Validator {
    /// A fresh validator at a character boundary.
    #[inline]
    pub fn new() -> Self {
      Self(crate::utf8::Utf8Validator::new())
    }

    /// Validates `input`, returning whether it was accepted (the no-panic
    /// shim only needs the panic-free verdict, not the detail).
    #[inline]
    pub fn feed(&mut self, input: &[u8]) -> bool {
      self.0.feed(input).is_ok()
    }
  }

  impl Default for Utf8Validator {
    fn default() -> Self {
      Self::new()
    }
  }
}
