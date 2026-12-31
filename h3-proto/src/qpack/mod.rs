//! QPACK header compression (RFC 9204): static-table zero-alloc codec on all
//! tiers, plus optional dynamic table, encoder/decoder streams, and bounded
//! blocked-stream support with a heap.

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

/// The largest decoded field section that a connection takes unless its `Limits` say
/// otherwise: the sum of `name.len() + value.len() + 32` of its lines (RFC 9114 §4.2.2).
/// It is announced as `SETTINGS_MAX_FIELD_SECTION_SIZE` (64 KiB).
pub const MAX_DECODED_FIELD_SECTION_BYTES: usize = 65_536;

/// The most field lines of such a section unless a connection's `Limits` say otherwise.
pub(crate) const MAX_DECODED_FIELD_LINES: usize = 512;

/// The largest field section that is taken from a peer, once it is decoded.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct SectionLimits {
  /// Octets as RFC 9114 §4.2.2 counts them: the name, the value and 32 for each line.
  pub(crate) bytes: usize,
  /// Field lines.
  pub(crate) lines: usize,
}

impl SectionLimits {
  pub(crate) const DEFAULT: Self = Self {
    bytes: MAX_DECODED_FIELD_SECTION_BYTES,
    lines: MAX_DECODED_FIELD_LINES,
  };
}

/// Per-field decoded overhead defined by RFC 9114 §4.2.2 / RFC 9204 §3.2.1 (32 octets).
pub(crate) const FIELD_LINE_OVERHEAD: usize = 32;

/// Built-in sensitive header names that MUST be encoded as never-indexed
/// literals (never-indexed bit set) and never inserted into the dynamic table (RFC 9204 §7.1).
#[inline]
pub(crate) fn is_sensitive_header(name: &str) -> bool {
  matches!(
    name,
    "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
  )
}

/// Compact validation metadata carried on decoded field lines so HTTP/3
/// message validation can skip redundant byte scans on pre-validated
/// static-table and dynamic-table entries.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) struct FieldTag(u8);

impl FieldTag {
  /// Unchecked or special field (pseudo-header, `host`, `content-length`,
  /// `te`, forbidden connection-specific header, or invalid syntax):
  /// validator runs the full check path.
  pub(crate) const UNKNOWN: Self = Self(0);
  /// Name is a valid lowercase RFC 9110 token, not a pseudo-header, not a
  /// connection-specific header, not `te`, not `host`, and not
  /// `content-length`.
  const NAME_VALID_REGULAR: u8 = 0x01;
  /// Value has no leading/trailing SP/HTAB and passes
  /// `http_semantics::grammar::validate_field_value`.
  const VALUE_VALID: u8 = 0x02;
  /// Name is `content-type` (forbidden on Capsule Protocol messages per
  /// RFC 9297 §3.2, otherwise a valid regular header name).
  const FORBIDDEN_CAPSULE: u8 = 0x04;

  /// Plain regular field name already validated; value still needs checking.
  #[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) const PLAIN_VALID_NAME: Self = Self(Self::NAME_VALID_REGULAR);
  /// Plain regular field name and value both already validated.
  pub(crate) const PLAIN_VALID_PAIR: Self = Self(Self::NAME_VALID_REGULAR | Self::VALUE_VALID);
  /// `content-type` name already validated; value still needs checking.
  #[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub(crate) const CAPSULE_VALID_NAME: Self =
    Self(Self::NAME_VALID_REGULAR | Self::FORBIDDEN_CAPSULE);
  /// `content-type` name and value both already validated.
  pub(crate) const CAPSULE_VALID_PAIR: Self =
    Self(Self::NAME_VALID_REGULAR | Self::VALUE_VALID | Self::FORBIDDEN_CAPSULE);

  /// Clears [`Self::VALUE_VALID`], keeping only name-level validation facts.
  #[inline]
  pub(crate) const fn name_only(self) -> Self {
    Self(self.0 & !Self::VALUE_VALID)
  }

  /// Sets [`Self::VALUE_VALID`] when `self` already certifies the name.
  #[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[inline]
  pub(crate) const fn with_valid_value(self) -> Self {
    if self.has_valid_regular_name() {
      Self(self.0 | Self::VALUE_VALID)
    } else {
      self
    }
  }

  /// Whether the field name is certified valid, lowercase, non-pseudo, and not
  /// connection-specific, `te`, `host`, or `content-length`.
  #[inline]
  pub(crate) const fn has_valid_regular_name(self) -> bool {
    (self.0 & Self::NAME_VALID_REGULAR) != 0
  }

  /// Whether the field value is certified free of CTLs and leading/trailing OWS.
  #[inline]
  pub(crate) const fn has_valid_value(self) -> bool {
    (self.0 & Self::VALUE_VALID) != 0
  }

  /// Whether the field name is `content-type` (forbidden on Capsule Protocol).
  #[inline]
  pub(crate) const fn is_forbidden_capsule(self) -> bool {
    (self.0 & Self::FORBIDDEN_CAPSULE) != 0
  }
}

/// Owned `(name, value, never_index)` field used internally by the QPACK dynamic
/// codec. Field values are raw bytes so RFC 9110 §5.5 `obs-text`
/// (`0x80..=0xFF`) is preserved verbatim.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone)]
pub(crate) struct OwnedHeaderField {
  pub(crate) name: std::string::String,
  pub(crate) value: std::vec::Vec<u8>,
  pub(crate) never_index: bool,
  pub(crate) tag: FieldTag,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl PartialEq for OwnedHeaderField {
  fn eq(&self, other: &Self) -> bool {
    self.name == other.name && self.value == other.value && self.never_index == other.never_index
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl Eq for OwnedHeaderField {}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl core::fmt::Debug for OwnedHeaderField {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("OwnedHeaderField")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .field("never_index", &self.never_index)
      .finish_non_exhaustive()
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl OwnedHeaderField {
  #[inline]
  pub(crate) fn new(name: &str, value: &[u8], never_index: bool) -> Self {
    Self::with_tag(name, value, never_index, FieldTag::UNKNOWN)
  }

  #[inline]
  pub(crate) fn with_tag(name: &str, value: &[u8], never_index: bool, tag: FieldTag) -> Self {
    Self {
      name: std::string::String::from(name),
      value: value.to_vec(),
      never_index,
      tag,
    }
  }
}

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
pub use dynamic::MAX_QPACK_BLOCKED_STREAMS;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) use dynamic::{
  DynamicDecodeError, DynamicPrefix, DynamicQpack, MAX_SENT_FIELD_SECTION_BYTES, QpackDecoder,
  QpackEncoder, collect_headers_with_limit,
};
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) use dynamic::{decode_field_section_dynamic, parse_dynamic_prefix};
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) use dynamic_table::DynamicTable;
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub use dynamic_table::MAX_DYNAMIC_TABLE_CAPACITY;
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) use dynamic_table::{decode_required_insert_count, encode_required_insert_count};
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) use encode::encode_field_section_behind;
pub use encode::{EncodeError, encode_field_section, encode_field_section_from};
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) use stream_codec::{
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
  /// Maps a field-section QPACK error to the connection-level HTTP/3 error code
  /// (`QPACK_DECOMPRESSION_FAILED`, RFC 9204 §6).
  pub const fn to_h3(self) -> crate::error::H3Error {
    crate::error::H3Error::QpackDecompressionFailed
  }

  /// Maps a QPACK error for the connection layer:
  /// - caller scratch-buffer exhaustion ([`Self::Buffer`]) becomes
  ///   `H3_EXCESSIVE_LOAD` (stream-scoped in `General` mode so a local limit
  ///   never closes unrelated streams);
  /// - a non-UTF-8 field name ([`Self::InvalidString`], since HTTP field names
  ///   must be ASCII lowercase tokens per RFC 9114 §4.2 while field values carry
  ///   raw bytes including RFC 9110 §5.5 `obs-text`) becomes `H3_MESSAGE_ERROR`
  ///   (stream-scoped in `General` mode);
  /// - every peer wire decompression violation becomes
  ///   `QPACK_DECOMPRESSION_FAILED` (connection-fatal per RFC 9204 §3.1 / §4.5.1
  ///   / §7.4).
  pub(crate) const fn to_connection_h3(self) -> crate::error::H3Error {
    match self {
      Self::Buffer(_) => crate::error::H3Error::ExcessiveLoad,
      Self::InvalidString => crate::error::H3Error::MessageError,
      _ => crate::error::H3Error::QpackDecompressionFailed,
    }
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod dynamic_tests;
#[cfg(all(test, feature = "std"))]
mod interop_tests;
#[cfg(test)]
mod tests;
