//! QPACK header compression (RFC 9204): static-table zero-alloc codec on all
//! tiers, plus optional dynamic table, encoder/decoder streams, and bounded
//! blocked-stream support on heap tiers.

mod decode;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod dynamic;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod dynamic_table;
mod encode;
mod huffman;
mod int;
/// Static-table index lookups, exposed only so the QPACK static-lookup benchmark
/// can measure them. Not part of the stable public API.
#[doc(hidden)]
pub mod static_table;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod stream_codec;

#[cfg(test)]
pub(crate) use decode::SECTION_CACHE_CAP;
#[cfg(any(feature = "std", feature = "alloc"))]
pub use decode::decode_field_section;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) use decode::field_lines_from_dynamic;
pub(crate) use decode::{
  DecodeSectionError, SectionCache, decode_and_cache, field_lines_from_cache,
};
pub use decode::{FieldLines, Pair, decode_field_section_into};
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) use dynamic::collect_headers_with_limit;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub use dynamic::{
  DynamicDecodeError, DynamicPrefix, DynamicQpack, MAX_BLOCKED_TAIL_BYTES, MAX_DECODED_FIELD_LINES,
  MAX_DECODED_FIELD_SECTION_BYTES, MAX_QPACK_OUT_BYTES, QpackDecoder, QpackEncoder,
  decode_field_section_dynamic, parse_dynamic_prefix,
};
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub use dynamic_table::{
  DynamicTable, ENTRY_OVERHEAD, MAX_DYNAMIC_TABLE_CAPACITY, MAX_QPACK_STRING_LEN,
  decode_required_insert_count, encode_required_insert_count, entry_size,
};
pub use encode::{EncodeError, encode_field_section, encode_field_section_from};
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub use stream_codec::{
  DecoderInstruction, DecoderStreamDecoder, EncoderInstruction, EncoderStreamDecoder,
  InsertLiteral, InsertNameRef, push_duplicate, push_insert_count_increment, push_insert_literal,
  push_insert_name_ref, push_section_ack, push_set_capacity, push_stream_cancellation,
};

use crate::error::{BufferTooSmallDetail, TruncatedDetail};

/// A QPACK error (field-section coding + Huffman string literals).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum QpackError {
  /// The output buffer was too small.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// Huffman padding was longer than 7 bits or not all-ones (RFC 7541 §5.2).
  #[error("invalid huffman padding")]
  HuffmanPadding,
  /// The Huffman EOS symbol appeared in the input (RFC 7541 §5.2).
  #[error("huffman eos symbol in input")]
  HuffmanEos,
  /// No valid Huffman code matched (incomplete or overlong sequence).
  #[error("invalid huffman code")]
  HuffmanInvalid,
  /// A prefixed integer was malformed or overflowed.
  #[error("invalid qpack integer")]
  BadInteger,
  /// The input ended mid-field-line.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// A dynamic-table reference (or non-zero Required Insert Count / Base) was
  /// used; this decoder is static-table-only.
  #[error("qpack dynamic table reference rejected")]
  DynamicReference,
  /// A static index was out of range (>= 99).
  #[error("qpack static index out of range")]
  BadStaticIndex,
  /// A dynamic-table capacity update exceeded the advertised ceiling.
  #[error("qpack dynamic table capacity exceeds maximum")]
  InvalidCapacity,
  /// A dynamic-table entry exceeded the active capacity or string size limit.
  #[error("qpack dynamic table entry too large")]
  EntryTooLarge,
  /// Evicting an entry was blocked by an active unacknowledged reference.
  #[error("qpack dynamic table eviction blocked by referenced entry")]
  EvictionBlocked,
  /// A dynamic-table index was evicted, out of bounds, or `>= ric`.
  #[error("qpack dynamic table index out of range")]
  BadDynamicIndex,
  /// A field section would exceed the negotiated `SETTINGS_QPACK_BLOCKED_STREAMS`
  /// ceiling (RFC 9204 §2.1.2).
  #[error("qpack blocked streams limit exceeded")]
  BlockedStreamsExceeded,
  /// A decoded string was not valid UTF-8.
  #[error("qpack string is not valid utf-8")]
  InvalidString,
}

impl QpackError {
  /// Maps any QPACK error to the connection-level HTTP/3 error code
  /// (all decompression failures collapse to `QPACK_DECOMPRESSION_FAILED`).
  pub const fn to_h3(self) -> crate::error::H3Error {
    crate::error::H3Error::QpackDecompressionFailed
  }

  /// Maps a QPACK error for the connection layer: caller scratch-buffer exhaustion
  /// ([`Self::Buffer`]) and local UTF-8 string representation rejection
  /// ([`Self::InvalidString`], since RFC 9204 §4.1.2 / RFC 9110 §8.8.3 allow non-UTF-8
  /// octets in QPACK string literals and HTTP field values) become `H3_EXCESSIVE_LOAD`
  /// (stream-scoped in `General` mode so a local limit never closes unrelated streams),
  /// while every peer wire decompression violation becomes `QPACK_DECOMPRESSION_FAILED`
  /// (connection-fatal per RFC 9204 §3.1 / §4.5.1 / §7.4).
  pub(crate) const fn to_connection_h3(self) -> crate::error::H3Error {
    match self {
      Self::Buffer(_) | Self::InvalidString => crate::error::H3Error::ExcessiveLoad,
      _ => crate::error::H3Error::QpackDecompressionFailed,
    }
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod dynamic_tests;
#[cfg(test)]
mod tests;
