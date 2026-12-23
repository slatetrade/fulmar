//! RFC 7541 HPACK header compression for HTTP/2.
//!
//! Provides complete RFC 7541 compression and decompression across all four
//! capability tiers (`std`, `alloc`, `no-atomic`, and bare zero-alloc
//! `no_std`):
//! - [`int`]: RFC 7541 §5.1 prefixed integer codec (`1..=8`-bit prefix).
//! - [`huffman`]: RFC 7541 Appendix B 4-bit nibble DFA Huffman decoder and
//!   canonical MSB-first encoder.
//! - [`static_table`]: 1-indexed 61-entry RFC 7541 Appendix A static table.
//! - [`DynamicTable`]: FIFO ring dynamic table with 32-octet entry overhead
//!   supporting bare caller-supplied buffers, disabled zero-size mode, and
//!   lazy heap storage.
//! - [`Decoder`]: stateful push-callback HPACK decoder with RFC 7541 §4.2/§6.3
//!   table-size update verification and strict decoded header-list size cap.
//! - [`Encoder`]: stateful HPACK encoder with atomic per-field buffer checks,
//!   indexing policies, Huffman auto-selection, and dynamic size update
//!   emission.

mod decode;
mod encode;
pub mod huffman;
pub mod int;
pub mod static_table;
mod table;

use core::fmt;

use derive_more::{IsVariant, TryUnwrap};

use crate::error::{BufferTooSmallDetail, H2Error, TruncatedDetail};

pub use decode::{DecodeStatus, Decoder};
pub use encode::Encoder;
pub use table::{DynamicTable, EntryMeta, max_entries_for_size};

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

cfg_heap! {
  /// Capacity threshold above which reusable heap decode/assembly buffers are
  /// shrunk once a frame or header block completes (`4 KiB`).
  pub(crate) const IDLE_BUF_SHRINK_THRESHOLD: usize = 4_096;

  /// Resizes `vec` up to `new_len` using fallible exact reservation so
  /// allocation failure or 32-bit `isize::MAX` overflow returns
  /// [`HpackError::Buffer`] instead of panicking and capacity never overshoots
  /// `new_len`.
  #[inline]
  pub(crate) fn try_resize_exact<T: Copy>(
    vec: &mut std::vec::Vec<T>,
    new_len: usize,
    fill: T,
  ) -> Result<(), HpackError> {
    if new_len > vec.len() {
      if new_len > vec.capacity() {
        let additional = new_len.saturating_sub(vec.len());
        let cap = vec.capacity();
        vec
          .try_reserve_exact(additional)
          .map_err(|_| HpackError::Buffer(BufferTooSmallDetail::new(new_len, cap)))?;
      }
      while vec.len() < new_len && vec.len() < vec.capacity() {
        vec.push(fill);
      }
    }
    Ok(())
  }

  /// Resizes `vec` up to `new_len` using fallible amortized reservation with an
  /// exact-fit fallback so repeated appends stay O(1) amortized while
  /// constrained heaps and 32-bit `isize::MAX` boundaries still succeed
  /// whenever `new_len` itself is representable and allocatable.
  #[inline]
  pub(crate) fn try_resize_amortized<T: Copy>(
    vec: &mut std::vec::Vec<T>,
    new_len: usize,
    fill: T,
  ) -> Result<(), HpackError> {
    if new_len > vec.len() {
      if new_len > vec.capacity() {
        let additional = new_len.saturating_sub(vec.len());
        let cap = vec.capacity();
        if vec.try_reserve(additional).is_err() {
          vec
            .try_reserve_exact(additional)
            .map_err(|_| HpackError::Buffer(BufferTooSmallDetail::new(new_len, cap)))?;
        }
      }
      while vec.len() < new_len && vec.len() < vec.capacity() {
        vec.push(fill);
      }
    }
    Ok(())
  }

  /// Attempts to shrink `vec` to exact capacity `target_cap` without aborting
  /// on allocation failure.
  ///
  /// When `target_cap == 0` and `vec.is_empty()`, replaces `vec` with an empty
  /// vector (deallocating without reallocating). Otherwise allocates a fresh
  /// buffer via `try_reserve_exact`, keeping the existing buffer intact if
  /// allocation fails.
  #[inline]
  pub(crate) fn try_shrink_exact<T: Copy>(vec: &mut std::vec::Vec<T>, target_cap: usize) {
    let cap = target_cap.max(vec.len());
    if vec.capacity() <= cap {
      return;
    }
    if cap == 0 {
      *vec = std::vec::Vec::new();
      return;
    }
    let mut fresh = std::vec::Vec::new();
    if fresh.try_reserve_exact(cap).is_ok() && vec.len() <= fresh.capacity() {
      for &item in vec.as_slice() {
        if fresh.len() < fresh.capacity() {
          fresh.push(item);
        }
      }
      *vec = fresh;
    }
  }
}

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
      | Self::InvalidTableSizeUpdate => H2Error::CompressionError,
      Self::Buffer(_)
      | Self::TableCapacityExceeded
      | Self::EncoderInvalidated
      | Self::DecoderInvalidated => H2Error::InternalError,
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
  /// Use incremental indexing (`0x40`) when the field is not already indexed
  /// and fits within the dynamic table.
  #[default]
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
