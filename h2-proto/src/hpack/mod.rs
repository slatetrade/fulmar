//! RFC 7541 HPACK header compression for HTTP/2.
//!
//! Provides complete RFC 7541 compression and decompression across all
//! capability tiers (`std`, `alloc`, and bare zero-alloc `no_std`):
//! - [`int`]: RFC 7541 §5.1 prefixed integer codec (`1..=8`-bit prefix).
//! - [`huffman`]: RFC 7541 Appendix B Huffman code, which HPACK shares with QPACK.
//! - [`static_table`]: 1-indexed 61-entry RFC 7541 Appendix A static table.
//! - [`DynamicTable`]: FIFO ring dynamic table with 32-octet entry overhead
//!   supporting bare caller-supplied buffers, disabled zero-size mode, and
//!   lazy heap storage.
//! - [`Decoder`]: stateful push-callback HPACK decoder with RFC 7541 §4.2/§6.3
//!   table-size update verification and strict decoded header-list size cap.
//! - [`Encoder`]: stateful HPACK encoder with atomic per-field buffer checks,
//!   indexing policies, Huffman auto-selection, and dynamic size update
//!   emission.

mod choose;
mod decode;
mod encode;
pub mod huffman;
mod index;
pub mod int;
mod octets;
pub mod static_table;
mod table;

use core::fmt;

use derive_more::{IsVariant, TryUnwrap};

use crate::error::{BufferTooSmallDetail, H2Error, TruncatedDetail};

pub use decode::{DecodeStatus, Decoder};
pub use encode::Encoder;
pub use table::{DynamicTable, EntryMeta, max_entries_for_size};

cfg_heap! {
  pub(crate) use decode::{OwnedDecoder, decoder_memory};
  pub(crate) use encode::{OwnedEncoder, encoder_memory};
}

/// What whoever checks fields has noted about the octets of one. A table keeps it with the
/// entry and hands it out with the field, and never looks into it.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub(crate) struct Tag(u16);

impl Tag {
  /// Nothing is known.
  pub(crate) const NONE: Self = Self(0);

  #[inline]
  pub(crate) const fn new(note: u16) -> Self {
    Self(note)
  }

  #[inline]
  pub(crate) const fn get(self) -> u16 {
    self.0
  }

  #[inline]
  pub(crate) const fn is_none(self) -> bool {
    self.0 == 0
  }
}

/// Per-entry overhead in octets defined by RFC 7541 §4.1 and RFC 9113 §6.5.2.
pub const ENTRY_OVERHEAD: usize = 32;

/// Default decoded header-list size cap (`64 KiB`) applied by [`Decoder`] to
/// guard against HPACK amplification (RFC 9113 §10.5.1).
pub const DEFAULT_MAX_HEADER_LIST_SIZE: usize = 65_536;

/// How far past `max_header_list_size` a header list may go before it ends the
/// connection instead of its stream.
///
/// A list over the limit but within this factor of it ends only its stream
/// (RFC 9113 §10.5.1 calls the limit advisory). Beyond it, measured on the
/// compressed block or on the names and values as they are decoded, the
/// connection ends with `ENHANCE_YOUR_CALM`, which bounds the work one block
/// can cause.
pub(crate) const HEADER_LIST_OVERRUN_FACTOR: usize = 4;

/// An HPACK encoding or decoding error (RFC 7541).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum HpackError {
  /// The caller's destination or scratch buffer was too small.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// The input ended before an integer, string literal, or field representation
  /// finished.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// A prefixed integer was malformed, used an invalid prefix width, or
  /// overflowed `u64` (RFC 7541 §5.1).
  #[error("invalid HPACK integer")]
  BadInteger,
  /// Huffman trailing padding exceeded 7 bits or was not all ones
  /// (RFC 7541 §5.2).
  #[error("invalid HPACK Huffman padding")]
  HuffmanPadding,
  /// The Huffman EOS symbol appeared in the encoded input (RFC 7541 §5.2).
  #[error("HPACK Huffman EOS symbol in input")]
  HuffmanEos,
  /// A static or dynamic table index was `0` or out of range (RFC 7541 §2.3.3).
  #[error("HPACK table index out of range")]
  InvalidIndex,
  /// A dynamic table size update appeared after a header field, exceeded the
  /// negotiated protocol limit, or failed to acknowledge a pending reduction
  /// (RFC 7541 §4.2 / §6.3).
  #[error("invalid HPACK dynamic table size update")]
  InvalidTableSizeUpdate,
  /// Backing storage for a bare or disabled dynamic table cannot hold the
  /// requested maximum table size.
  #[error("HPACK dynamic table backing storage too small for requested size")]
  TableCapacityExceeded,
  /// The encoder was invalidated after a partial block-encoding failure and
  /// must not be reused to emit further header blocks.
  #[error("HPACK encoder invalidated after partial block failure")]
  EncoderInvalidated,
  /// The decoder was invalidated after an earlier decoding error and must not
  /// be reused to decode further header blocks (RFC 9113 §4.3).
  #[error("HPACK decoder invalidated after decoding error")]
  DecoderInvalidated,
  /// The names and values decoded from one header block passed four times
  /// `max_header_list_size` (RFC 9113 §10.5.1).
  #[error("HPACK header list far over max_header_list_size")]
  HeaderListOverrun,
}

impl HpackError {
  /// Maps an HPACK error to the corresponding HTTP/2 connection error code
  /// (RFC 9113 §4.3 / §10.5.1).
  #[inline]
  pub const fn to_h2(self) -> H2Error {
    match self {
      Self::Truncated(_)
      | Self::BadInteger
      | Self::HuffmanPadding
      | Self::HuffmanEos
      | Self::InvalidIndex
      | Self::InvalidTableSizeUpdate
      // RFC 9113 §4.3: whoever does not decompress a block ends the connection
      // with this, whatever the reason.
      | Self::Buffer(_)
      | Self::TableCapacityExceeded
      | Self::DecoderInvalidated => H2Error::CompressionError,
      Self::EncoderInvalidated => H2Error::InternalError,
      Self::HeaderListOverrun => H2Error::EnhanceYourCalm,
    }
  }
}

/// A decoded or outbound HPACK header field borrowing raw name and value octets.
///
/// Field names and values are raw byte slices so HPACK decompression remains
/// decoupled from HTTP/2 semantic validation (RFC 9113 §8).
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct HeaderField<'a> {
  name: &'a [u8],
  value: &'a [u8],
  never_index: bool,
}

impl fmt::Debug for HeaderField<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HeaderField")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .field("never_index", &self.never_index)
      .finish_non_exhaustive()
  }
}

impl<'a> HeaderField<'a> {
  /// Constructs a regular header field (`never_index == false`).
  #[inline]
  pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
    Self {
      name,
      value,
      never_index: false,
    }
  }

  /// Constructs a sensitive header field marked never-indexed
  /// (RFC 7541 §6.2.3 / §7.1.3).
  #[inline]
  pub const fn never_indexed(name: &'a [u8], value: &'a [u8]) -> Self {
    Self {
      name,
      value,
      never_index: true,
    }
  }

  /// Returns the raw header field name bytes.
  #[inline]
  pub const fn name(&self) -> &'a [u8] {
    self.name
  }

  /// Returns the raw header field value bytes.
  #[inline]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }

  /// Returns `true` when this field was encoded with the never-indexed
  /// representation (RFC 7541 §6.2.3).
  #[inline]
  pub const fn never_index(&self) -> bool {
    self.never_index
  }

  /// Returns the RFC 7541 §4.1 / RFC 9113 §6.5.2 entry size
  /// (`name.len() + value.len() + 32`), or `None` on `usize` overflow.
  #[inline]
  pub const fn encoded_size(&self) -> Option<usize> {
    let Some(raw) = self.name.len().checked_add(self.value.len()) else {
      return None;
    };
    raw.checked_add(ENTRY_OVERHEAD)
  }
}

/// Outbound indexing policy for a single header field (RFC 7541 §6.2).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash, IsVariant)]
#[non_exhaustive]
pub enum IndexingPolicy {
  /// The encoder chooses, by the name of the field and by what it has seen before.
  ///
  /// - `authorization` and `proxy-authorization` go out as with
  ///   [`NeverIndex`](Self::NeverIndex).
  /// - `cookie` goes out as with [`Index`](Self::Index), since each cookie may have a field
  ///   of its own (RFC 9113 §8.2.3).
  /// - Of the others, what seldom comes twice stays out of the dynamic table: `age`,
  ///   `etag`, `if-modified-since`, `if-none-match`, `last-modified`, `location` and
  ///   `set-cookie`, and a field that would take more than three quarters of the table.
  /// - A value that changes with each message stays out as well, whatever its name is:
  ///   if the last value of that name went in and was never used, the next one only goes
  ///   in when it comes back.
  /// - Everything else goes in.
  ///
  /// Which fields these are may change from one version to the next.
  #[default]
  Auto,
  /// Use incremental indexing (`0x40`) when the field is not already indexed
  /// and fits within the dynamic table.
  Index,
  /// Do not insert this field into the dynamic table (`0x00`), while still
  /// allowing exact indexed matches already present in the static or dynamic
  /// table.
  WithoutIndexing,
  /// Always emit a literal never-indexed representation (`0x10`, RFC 7541
  /// §6.2.3 / §7.1.3) so intermediaries never compress this sensitive value.
  NeverIndex,
}

/// Outbound Huffman string-literal encoding strategy (RFC 7541 §5.2).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash, IsVariant)]
#[non_exhaustive]
pub enum HuffmanMode {
  /// Use Huffman encoding only when strictly shorter than the raw bytes.
  #[default]
  Auto,
  /// Always emit raw unencoded string literals.
  Never,
  /// Always emit Huffman-encoded string literals.
  Always,
}

#[cfg(test)]
mod tests;
