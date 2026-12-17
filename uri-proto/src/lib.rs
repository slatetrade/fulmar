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

// Aliased so heap-gated helpers can name heap items via `std::` on the
// `std`, `no_std + alloc`, and `no-atomic` (a no-`std` heap) tiers, matching
// `http-semantics` and `h1-proto`. The alias has no user until heap helpers
// land, so the workspace's `unused_extern_crates` lint is suppressed here.
#[allow(unused_extern_crates)]
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

mod class;
mod error;
mod uri;
pub mod validate;

pub use error::{BufferTooSmall, UriError, UriErrorKind};
pub use uri::{Authority, Host, PortTooLarge, Uri, UriRef};

// Test-only: the fixed-buffer formatter the `Debug` redaction tests share. It
// allocates nothing, so those tests run on the bare `no_std` tier as well.
#[cfg(test)]
mod debug_probe;
