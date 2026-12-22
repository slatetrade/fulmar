//! Bounded HTTP content-coding planning and streaming response decompression
//! (RFC 9110 §8.4, RFC 1950, RFC 1951, RFC 1952).
//!
//! This module splits cleanly across the crate's dependency boundary:
//!
//! - **Always available (zero external dependencies, bare `no_std + no_alloc`):**
//!   `Content-Encoding` header parsing ([`parse_content_encoding`], [`Coding`],
//!   [`CodingStack`], [`CodingError`]), RFC 9110 `Content-Encoding` and `Range`
//!   planning ([`ResponseCodingPlan`], [`ResponseAction`],
//!   [`PartialContentPolicy`]), [`DeflateMode`], and decompression-bomb limits
//!   ([`DecompressLimits`]).
//! - **Opt-in `decompress` feature (`dep:miniz_oxide`, still bare
//!   `no_std + no_alloc`):** the Sans-I/O streaming `Decompressor`,
//!   `DecompressStep`, `StepStatus`, `DecompressError`, and `WINDOW_SIZE`.
//!
//! Transport framing (`Content-Length` and chunked `Transfer-Encoding`) always
//! governs the wire representation strictly before content decoding runs
//! (RFC 9110 §8.4: "Unlike Transfer-Encoding (Section 6.1 of \[HTTP/1.1\]), the
//! codings listed in Content-Encoding are a characteristic of the
//! representation; the representation is defined in terms of the coded form,
//! and all other metadata about the representation is about the coded form
//! unless otherwise noted in the metadata definition."). [`ResponseCodingPlan`]
//! never decides HTTP message framing or where a message ends; the transport
//! layer (`h1`, `h2`, `h3`) determines message boundaries.

#[cfg(feature = "decompress")]
pub(crate) mod crc32;
#[cfg(feature = "decompress")]
mod decompress;
#[cfg(feature = "decompress")]
pub(crate) mod gzip;
mod header;
mod limits;
mod plan;
#[cfg(feature = "decompress")]
pub(crate) mod zlib;

#[cfg(feature = "decompress")]
#[cfg_attr(docsrs, doc(cfg(feature = "decompress")))]
pub use decompress::{DecompressError, DecompressStep, Decompressor, StepStatus, WINDOW_SIZE};
#[cfg(all(feature = "decompress", feature = "test-no-panic"))]
pub(crate) use decompress::{check_input_limit, check_output_limits};
pub use header::{
  Coding, CodingError, CodingStack, DEFAULT_MAX_CODING_STACK, DeflateMode,
  MAX_CODING_STACK_CAPACITY, parse_content_encoding,
};
pub use limits::{
  DEFAULT_MAX_EXPANSION_RATIO, DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_RATIO_FLOOR_BYTES, DecompressLimits,
};
pub use plan::{PartialContentPolicy, ResponseAction, ResponseCodingPlan};

#[cfg(test)]
mod tests;
