#![doc = include_str!("../README.md")]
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

// Aliased so heap-gated items can name heap types via `std::` on the `std`,
// `no_std + alloc`, and `no-atomic` (a no-`std` heap) tiers, the spelling
// `http-semantics` and `h1-proto` use for the same reason. A build whose items
// name nothing through the alias must still pass `-Dwarnings`, so the
// unused-crate lint is allowed on it.
#[allow(unused_extern_crates)]
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

mod boundary;
mod error;
mod limits;
mod reader;

pub use boundary::{MAX_BOUNDARY, read_boundary};
pub use error::{DecodeTooLong, FormDataError, PartField};
pub use limits::Limits;
pub use reader::{Flavour, FormData};
