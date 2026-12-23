//! Stateful RFC 7541 HPACK push-callback decoder with strict
//! `max_header_list_size` anti-amplification enforcement and RFC 7541 §4.2/§6.3
//! / RFC 9113 §4.3.1 dynamic table size update verification.

use core::fmt;

use derive_more::{IsVariant, TryUnwrap};

use super::{
  DEFAULT_MAX_HEADER_LIST_SIZE, DynamicTable, ENTRY_OVERHEAD, EntryMeta,
  HEADER_LIST_OVERRUN_FACTOR, HeaderField, HpackError, huffman, int, max_entries_for_size,
  static_table::{self, STATIC_TABLE_LEN},
  table::validate_buffers,
};
use crate::{
  DEFAULT_HEADER_TABLE_SIZE,
  error::{BufferTooSmallDetail, TruncatedDetail},
};

/// Outcome of decoding a complete HPACK header block.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant, TryUnwrap)]
#[non_exhaustive]
pub enum DecodeStatus {
  /// All header fields were delivered within `max_header_list_size`.
  Complete,
  /// The decoded header list exceeded `max_header_list_size`.
  ///
  /// Decoding continued to the end of the block so the dynamic table stayed
  /// synchronized with the peer, suppressing `on_field` callbacks once the
  /// limit was exceeded. Carries the overflowing byte total.
  HeaderListTooLarge(usize),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum LiteralMode {
  Index,
  WithoutIndex,
  NeverIndex,
}

#[derive(Debug, Copy, Clone)]
enum OverBudgetName<'b> {
  Static(&'static [u8]),
  Raw(&'b [u8]),
  Huffman(&'b [u8], usize),
  Dynamic(usize, usize),
}

impl OverBudgetName<'_> {
  #[inline]
  const fn len(self) -> usize {
    match self {
      Self::Static(s) => s.len(),
      Self::Raw(s) => s.len(),
      Self::Huffman(_, n) | Self::Dynamic(_, n) => n,
    }
  }
}

#[derive(Debug, Copy, Clone)]
enum OverBudgetVal<'b> {
  Raw(&'b [u8]),
  Huffman(&'b [u8], usize),
}

impl OverBudgetVal<'_> {
  #[inline]
  const fn len(self) -> usize {
    match self {
      Self::Raw(s) => s.len(),
      Self::Huffman(_, n) => n,
    }
  }
}

#[derive(Debug, Copy, Clone)]
enum NameSrc<'b> {
  Static(&'static [u8]),
  Block(&'b [u8]),
  Scratch(usize),
  DynamicIndex(usize),
}

#[derive(Debug, Copy, Clone)]
enum ValSrc<'b> {
  Block(&'b [u8]),
  Scratch(usize, usize),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum HuffOutcome {
  Fit(usize),
  OverBudget(usize),
  ScratchTooSmall {
    decoded_len: usize,
    needed_scratch: usize,
    have_scratch: usize,
  },
}

trait DecodeScratch {
  fn as_slice(&self) -> &[u8];
  fn copy_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, HpackError>;
  fn decode_exact_huffman(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_len: usize,
  ) -> Result<(), HpackError>;
  fn decode_huffman_at(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_list_size: usize,
    already_field_bytes: usize,
    max_header_list_size: Option<usize>,
  ) -> Result<HuffOutcome, HpackError>;
}

struct FixedScratch<'s>(&'s mut [u8]);

impl DecodeScratch for FixedScratch<'_> {
  #[inline]
  fn as_slice(&self) -> &[u8] {
    self.0
  }

  #[inline]
  fn copy_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, HpackError> {
    let have = self.0.len();
    let needed =
      offset
        .checked_add(src.len())
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          have,
        )))?;
    let Some(rest) = self.0.get_mut(offset..) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    dst.copy_from_slice(src);
    Ok(src.len())
  }

  #[inline]
  fn decode_exact_huffman(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_len: usize,
  ) -> Result<(), HpackError> {
    let have = self.0.len();
    let end =
      offset
        .checked_add(decoded_len)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          have,
        )))?;
    let Some(dst) = self.0.get_mut(offset..end) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(end, have)));
    };
    let _ = huffman::decode(raw, dst)?;
    Ok(())
  }

  #[inline]
  fn decode_huffman_at(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_list_size: usize,
    already_field_bytes: usize,
    max_header_list_size: Option<usize>,
  ) -> Result<HuffOutcome, HpackError> {
    let have = self.0.len();
    let tail = self.0.get_mut(offset..).unwrap_or(&mut []);
    match huffman::decode(raw, tail) {
      Ok(n) => {
        if field_size_exceeds(
          decoded_list_size,
          already_field_bytes,
          n,
          max_header_list_size,
        )
        .is_some()
        {
          return Ok(HuffOutcome::OverBudget(n));
        }
        Ok(HuffOutcome::Fit(n))
      }
      Err(HpackError::Buffer(detail)) => {
        let decoded_len = detail.needed();
        if field_size_exceeds(
          decoded_list_size,
          already_field_bytes,
          decoded_len,
          max_header_list_size,
        )
        .is_some()
        {
          return Ok(HuffOutcome::OverBudget(decoded_len));
        }
        Ok(HuffOutcome::ScratchTooSmall {
          decoded_len,
          needed_scratch: offset.saturating_add(decoded_len),
          have_scratch: have,
        })
      }
      Err(err) => Err(err),
    }
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
struct GrowableScratch<'s>(&'s mut std::vec::Vec<u8>);

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
impl DecodeScratch for GrowableScratch<'_> {
  #[inline]
  fn as_slice(&self) -> &[u8] {
    self.0.as_slice()
  }

  #[inline]
  fn copy_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, HpackError> {
    let cur_len = self.0.len();
    let needed =
      offset
        .checked_add(src.len())
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          cur_len,
        )))?;
    if needed > self.0.len() {
      if needed > self.0.capacity() {
        let additional = needed.saturating_sub(self.0.len());
        let cap = self.0.capacity();
        self
          .0
          .try_reserve(additional)
          .map_err(|_| HpackError::Buffer(BufferTooSmallDetail::new(needed, cap)))?;
      }
      while self.0.len() < needed && self.0.len() < self.0.capacity() {
        self.0.push(0);
      }
    }
    let have = self.0.len();
    let Some(rest) = self.0.get_mut(offset..) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    dst.copy_from_slice(src);
    Ok(src.len())
  }

  #[inline]
  fn decode_exact_huffman(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_len: usize,
  ) -> Result<(), HpackError> {
    let cur_len = self.0.len();
    let end =
      offset
        .checked_add(decoded_len)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          cur_len,
        )))?;
    if end > self.0.len() {
      if end > self.0.capacity() {
        let additional = end.saturating_sub(self.0.len());
        let cap = self.0.capacity();
        self
          .0
          .try_reserve(additional)
          .map_err(|_| HpackError::Buffer(BufferTooSmallDetail::new(end, cap)))?;
      }
      while self.0.len() < end && self.0.len() < self.0.capacity() {
        self.0.push(0);
      }
    }
    let have = self.0.len();
    let Some(dst) = self.0.get_mut(offset..end) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(end, have)));
    };
    let _ = huffman::decode(raw, dst)?;
    Ok(())
  }

  #[inline]
  fn decode_huffman_at(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_list_size: usize,
    already_field_bytes: usize,
    max_header_list_size: Option<usize>,
  ) -> Result<HuffOutcome, HpackError> {
    // If the field already overflows the header-list limit even at zero
    // decoded octets, validate Huffman framing without allocating.
    if field_size_exceeds(
      decoded_list_size,
      already_field_bytes,
      0,
      max_header_list_size,
    )
    .is_some()
    {
      return classify_unwritten_huffman(
        raw,
        offset,
        self.0.capacity(),
        decoded_list_size,
        already_field_bytes,
        max_header_list_size,
      );
    }

    // Shortest RFC 7541 Huffman code is 5 bits, so decoded length <= 8/5 * raw.len() <= 2 * raw.len().
    let max_decoded = raw.len().checked_mul(2);
    let capped_budget = max_header_list_size.map(|limit| {
      limit
        .saturating_sub(decoded_list_size)
        .saturating_sub(ENTRY_OVERHEAD)
        .saturating_sub(already_field_bytes)
    });
    let maybe_target = match (max_decoded, capped_budget) {
      (Some(md), Some(budget)) => offset.checked_add(md.min(budget)),
      (Some(md), None) => offset.checked_add(md),
      (None, Some(budget)) => offset.checked_add(budget),
      (None, None) => None,
    };

    let target_end = match maybe_target {
      Some(end) => {
        if end > self.0.len() {
          if end > self.0.capacity() {
            let additional = end.saturating_sub(self.0.len());
            if self.0.try_reserve(additional).is_err() {
              return classify_unwritten_huffman(
                raw,
                offset,
                self.0.capacity(),
                decoded_list_size,
                already_field_bytes,
                max_header_list_size,
              );
            }
          }
          while self.0.len() < end && self.0.len() < self.0.capacity() {
            self.0.push(0);
          }
        }
        end
      }
      None => {
        return classify_unwritten_huffman(
          raw,
          offset,
          self.0.capacity(),
          decoded_list_size,
          already_field_bytes,
          max_header_list_size,
        );
      }
    };

    let have = self.0.len();
    let Some(slice) = self.0.get_mut(offset..target_end) else {
      return classify_unwritten_huffman(
        raw,
        offset,
        have,
        decoded_list_size,
        already_field_bytes,
        max_header_list_size,
      );
    };
    match huffman::decode(raw, slice) {
      Ok(n) => {
        if field_size_exceeds(
          decoded_list_size,
          already_field_bytes,
          n,
          max_header_list_size,
        )
        .is_some()
        {
          return Ok(HuffOutcome::OverBudget(n));
        }
        Ok(HuffOutcome::Fit(n))
      }
      Err(HpackError::Buffer(detail)) => {
        let decoded_len = detail.needed();
        if field_size_exceeds(
          decoded_list_size,
          already_field_bytes,
          decoded_len,
          max_header_list_size,
        )
        .is_some()
        {
          return Ok(HuffOutcome::OverBudget(decoded_len));
        }
        Ok(HuffOutcome::ScratchTooSmall {
          decoded_len,
          needed_scratch: offset.saturating_add(decoded_len),
          have_scratch: have,
        })
      }
      Err(err) => Err(err),
    }
  }
}

/// Validates Huffman input without allocating and classifies whether the valid
/// decoded length exceeds the header-list limit or merely scratch capacity.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cold]
#[inline(never)]
fn classify_unwritten_huffman(
  raw: &[u8],
  offset: usize,
  have_scratch: usize,
  decoded_list_size: usize,
  already_field_bytes: usize,
  max_header_list_size: Option<usize>,
) -> Result<HuffOutcome, HpackError> {
  let decoded_len = measure_huffman_len(raw)?;
  if field_size_exceeds(
    decoded_list_size,
    already_field_bytes,
    decoded_len,
    max_header_list_size,
  )
  .is_some()
  {
    return Ok(HuffOutcome::OverBudget(decoded_len));
  }
  Ok(HuffOutcome::ScratchTooSmall {
    decoded_len,
    needed_scratch: offset.saturating_add(decoded_len),
    have_scratch,
  })
}

struct DecoderCore<'a> {
  table: DynamicTable<'a>,
  wire_table_size: u32,
  protocol_max_size: u32,
  pending_min_table_size: Option<u32>,
  max_header_list_size: Option<usize>,
  invalidated: bool,
}

/// Stateful RFC 7541 HPACK header-block decoder.
///
/// Tracks the HTTP/2 wire active dynamic table size (initially `4_096` octets
/// per RFC 9113 §6.5.2 / §4.3.1) independently of the acknowledged local
/// `SETTINGS_HEADER_TABLE_SIZE` protocol limit:
/// - When constructed with `protocol_max_size < 4_096` (including
///   [`Decoder::disabled`]), requires the first header block to begin with a
///   dynamic table size update `<= protocol_max_size`.
/// - When constructed with `protocol_max_size > 4_096`, keeps active table
///   eviction at `4_096` until the peer sends a dynamic table size update
///   raising it (up to `protocol_max_size`).
///
/// Decodes an entire header block atomically through an infallible push
/// callback (`FnMut(HeaderField<'_>)`) so higher-level HTTP/2 semantic errors
/// (which are stream-scoped per RFC 9113 §8) can record their failure while
/// letting HPACK finish updating the dynamic table in sync with the peer.
///
/// When a header list exceeds `max_header_list_size`, decoding continues to the
/// end of the block without invoking `on_field`, keeping the dynamic table
/// synchronized with the peer, and returns
/// `Ok(DecodeStatus::HeaderListTooLarge(total))` without invalidating the
/// decoder. Once the names and values decoded from one block pass four times
/// `max_header_list_size`, decoding stops with
/// [`HpackError::HeaderListOverrun`] instead, which bounds the work one block
/// can cause.
///
/// Any `Err(HpackError)` returned from [`decode_into`] (or `decode` on heap
/// tiers) stops before the end of the header block and permanently latches the
/// decoder as invalidated ([`Decoder::is_invalidated`]), causing all subsequent
/// decode calls to fail with [`HpackError::DecoderInvalidated`].
///
/// [`decode_into`]: Decoder::decode_into
pub struct Decoder<'a> {
  core: DecoderCore<'a>,
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  scratch: std::vec::Vec<u8>,
}

impl fmt::Debug for Decoder<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Decoder")
      .field("table", &self.core.table)
      .field("wire_table_size", &self.core.wire_table_size)
      .field("protocol_max_size", &self.core.protocol_max_size)
      .field("max_header_list_size", &self.core.max_header_list_size)
      .field("invalidated", &self.core.invalidated)
      .finish_non_exhaustive()
  }
}

impl Decoder<'static> {
  /// Constructs a decoder with dynamic indexing disabled
  /// (`protocol_max_size == 0`) and the default decoded header-list cap
  /// ([`DEFAULT_MAX_HEADER_LIST_SIZE`]).
  ///
  /// Because HTTP/2 starts at `4_096` octets (RFC 9113 §4.3.1), requires the
  /// first decoded header block to begin with a `0`-octet dynamic table size
  /// update (`0x20`).
  #[inline]
  pub const fn disabled() -> Self {
    Self {
      core: DecoderCore {
        table: DynamicTable::disabled(),
        wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
        protocol_max_size: 0,
        pending_min_table_size: Some(0),
        max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
        invalidated: false,
      },
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      scratch: std::vec::Vec::new(),
    }
  }
}

cfg_heap! {
  impl Decoder<'static> {
    /// Constructs a lazily heap-backed decoder with acknowledged protocol
    /// dynamic table limit `protocol_max_size` (typically `4_096`, RFC 9113
    /// §6.5.2) and the default decoded header-list cap
    /// ([`DEFAULT_MAX_HEADER_LIST_SIZE`]).
    ///
    /// Keeps the active wire dynamic table size at `4_096` per RFC 9113 §4.3.1:
    /// if `protocol_max_size < 4_096`, requires the first block to begin with
    /// a size update `<= protocol_max_size`; if `protocol_max_size > 4_096`,
    /// evicts at `4_096` until the peer sends a size update raising it.
    #[inline]
    pub const fn new(protocol_max_size: u32) -> Self {
      let initial_table_max = if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
        protocol_max_size
      } else {
        DEFAULT_HEADER_TABLE_SIZE
      };
      let pending_min = if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
        Some(protocol_max_size)
      } else {
        None
      };
      Self {
        core: DecoderCore {
          table: DynamicTable::new(initial_table_max),
          wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
          protocol_max_size,
          pending_min_table_size: pending_min,
          max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
          invalidated: false,
        },
        scratch: std::vec::Vec::new(),
      }
    }
  }

  impl Decoder<'_> {
    /// Decodes a complete HPACK header block using the decoder's reusable
    /// internal scratch buffer, invoking `on_field` for every decoded
    /// [`HeaderField`] while the cumulative list size remains within
    /// `max_header_list_size`.
    ///
    /// Returns [`DecodeStatus::HeaderListTooLarge`] when the list exceeds
    /// `max_header_list_size` after finishing the block with the dynamic table
    /// synchronized. Any `Err` permanently invalidates the decoder.
    #[inline]
    pub fn decode<F>(&mut self, block: &[u8], on_field: F) -> Result<DecodeStatus, HpackError>
    where
      F: FnMut(HeaderField<'_>),
    {
      if self.core.invalidated {
        return Err(HpackError::DecoderInvalidated);
      }
      let mut scratch = GrowableScratch(&mut self.scratch);
      let res = self.core.decode::<false, _, _>(block, &mut scratch, on_field);
      if res.is_err() {
        self.core.invalidated = true;
      }
      self.scratch.clear();
      if self.scratch.capacity() > super::IDLE_BUF_SHRINK_THRESHOLD {
        super::try_shrink_exact(&mut self.scratch, super::IDLE_BUF_SHRINK_THRESHOLD);
      }
      res
    }

    #[cfg(test)]
    pub(crate) fn scratch_capacity_for_test(&self) -> usize {
      self.scratch.capacity()
    }
  }
}

impl<'a> Decoder<'a> {
  /// Constructs a bare `no_std` decoder backed by caller-owned dynamic table
  /// slices sized for `protocol_max_size`.
  ///
  /// Keeps the active wire dynamic table size at `4_096` per RFC 9113 §4.3.1:
  /// if `protocol_max_size < 4_096`, requires the first block to begin with a
  /// size update `<= protocol_max_size`; if `protocol_max_size > 4_096`,
  /// verifies `table_bytes` and `table_meta` hold `protocol_max_size` while
  /// starting active eviction at `4_096` until the peer sends a size update.
  #[inline(always)]
  pub fn from_buffers(
    protocol_max_size: u32,
    table_bytes: &'a mut [u8],
    table_meta: &'a mut [EntryMeta],
  ) -> Result<Self, HpackError> {
    let proto_usize =
      usize::try_from(protocol_max_size).map_err(|_| HpackError::TableCapacityExceeded)?;
    if table_bytes.len() < proto_usize || table_meta.len() < max_entries_for_size(proto_usize) {
      return Err(HpackError::TableCapacityExceeded);
    }
    let initial_table_max = if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
      protocol_max_size
    } else {
      DEFAULT_HEADER_TABLE_SIZE
    };
    let pending_min = if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
      Some(protocol_max_size)
    } else {
      None
    };
    let (table_bytes, table_meta) = validate_buffers(initial_table_max, table_bytes, table_meta)?;
    let table = DynamicTable::from_validated_buffers(initial_table_max, table_bytes, table_meta);
    Ok(Self {
      core: DecoderCore {
        table,
        wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
        protocol_max_size,
        pending_min_table_size: pending_min,
        max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
        invalidated: false,
      },
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      scratch: std::vec::Vec::new(),
    })
  }

  /// Returns `true` after any `decode` or `decode_into` call returned `Err`.
  ///
  /// Once invalidated, all subsequent decode calls return
  /// [`HpackError::DecoderInvalidated`].
  #[inline]
  pub const fn is_invalidated(&self) -> bool {
    self.core.invalidated
  }

  /// Sets the decoded header-list size cap (`Σ (name.len() + value.len() + 32)`,
  /// RFC 9113 §6.5.2 / §10.5.1). `None` disables the cap.
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, max: Option<usize>) -> Self {
    self.core.max_header_list_size = max;
    self
  }

  /// Updates the decoded header-list size cap in place.
  #[inline]
  pub fn set_max_header_list_size(&mut self, max: Option<usize>) {
    self.core.max_header_list_size = max;
  }

  /// Returns the current decoded header-list size cap (`None` means unlimited).
  #[inline]
  pub const fn max_header_list_size(&self) -> Option<usize> {
    self.core.max_header_list_size
  }

  /// Returns the negotiated protocol dynamic table size limit
  /// (`SETTINGS_HEADER_TABLE_SIZE`).
  #[inline]
  pub const fn protocol_max_size(&self) -> u32 {
    self.core.protocol_max_size
  }

  /// Returns a shared reference to the underlying [`DynamicTable`].
  #[inline]
  pub const fn dynamic_table(&self) -> &DynamicTable<'a> {
    &self.core.table
  }

  /// Records a new acknowledged local `SETTINGS_HEADER_TABLE_SIZE` limit
  /// (RFC 7541 §4.2 / RFC 9113 §4.3.1).
  ///
  /// When `new_max` is below the active wire dynamic table size, requires the
  /// peer's next header block to begin with a dynamic table size update
  /// `<= new_max` (tracking the smallest intermediate value across multiple
  /// settings changes).
  #[inline]
  pub fn set_protocol_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    if self.core.invalidated {
      return Err(HpackError::DecoderInvalidated);
    }
    let _ = usize::try_from(new_max).map_err(|_| HpackError::TableCapacityExceeded)?;
    if let Some(limit) = self.core.table.max_capacity_limit()
      && new_max > limit
    {
      return Err(HpackError::TableCapacityExceeded);
    }
    if new_max < self.core.wire_table_size {
      self.core.pending_min_table_size = Some(
        self
          .core
          .pending_min_table_size
          .map_or(new_max, |prev| prev.min(new_max)),
      );
    }
    self.core.protocol_max_size = new_max;
    Ok(())
  }

  /// Decodes a complete HPACK header block without heap allocation using
  /// caller-provided `scratch`, invoking `on_field` for every decoded
  /// [`HeaderField`] while the cumulative list size remains within
  /// `max_header_list_size`.
  ///
  /// `scratch` is reused for each header field (it only needs to hold one
  /// Huffman-decoded field or dynamic-indexed name at a time). Returns
  /// [`DecodeStatus::HeaderListTooLarge`] when the list exceeds
  /// `max_header_list_size` after finishing the block with the dynamic table
  /// synchronized. Any `Err` permanently invalidates the decoder.
  #[inline(always)]
  pub fn decode_into<F>(
    &mut self,
    block: &[u8],
    scratch: &mut [u8],
    on_field: F,
  ) -> Result<DecodeStatus, HpackError>
  where
    F: FnMut(HeaderField<'_>),
  {
    if self.core.invalidated {
      return Err(HpackError::DecoderInvalidated);
    }
    let mut fixed = FixedScratch(scratch);
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    let res = if self.core.table.is_borrowed_or_disabled() {
      self.core.decode::<true, _, _>(block, &mut fixed, on_field)
    } else {
      self.core.decode::<false, _, _>(block, &mut fixed, on_field)
    };
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    let res = self.core.decode::<true, _, _>(block, &mut fixed, on_field);
    if res.is_err() {
      self.core.invalidated = true;
    }
    res
  }
}

/// Splits an RFC 7541 §5.2 string literal `(H-bit + 7-bit length + octets)`
/// from the front of `input`, returning `(is_huffman, raw_bytes, total_consumed)`.
#[inline]
fn split_wire_string(input: &[u8]) -> Result<(bool, &[u8], usize), HpackError> {
  let &first = input
    .first()
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  let is_huffman = (first & 0x80) != 0;
  let (int_len, str_len_u64) = int::decode(input, 7)?;
  let str_len = usize::try_from(str_len_u64).map_err(|_| HpackError::BadInteger)?;
  let total = int_len.checked_add(str_len).ok_or(HpackError::BadInteger)?;
  if input.len() < total {
    return Err(HpackError::Truncated(TruncatedDetail::new(
      total.saturating_sub(input.len()),
    )));
  }
  let raw = input
    .get(int_len..total)
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  Ok((is_huffman, raw, total))
}

#[inline]
fn lookup_pair<'t>(
  table: &'t DynamicTable<'_>,
  index: usize,
) -> Result<(&'t [u8], &'t [u8]), HpackError> {
  if index == 0 {
    return Err(HpackError::InvalidIndex);
  }
  if index <= STATIC_TABLE_LEN {
    static_table::entry(index).ok_or(HpackError::InvalidIndex)
  } else {
    table.get_hpack(index).ok_or(HpackError::InvalidIndex)
  }
}

#[inline]
fn measure_huffman_len(raw: &[u8]) -> Result<usize, HpackError> {
  match huffman::decode(raw, &mut []) {
    Ok(n) => Ok(n),
    Err(HpackError::Buffer(detail)) => Ok(detail.needed()),
    Err(err) => Err(err),
  }
}

#[inline]
fn parse_over_budget_val<'b>(rest: &mut &'b [u8]) -> Result<OverBudgetVal<'b>, HpackError> {
  let (val_huff, raw_val, consumed) = split_wire_string(rest)?;
  *rest = rest
    .get(consumed..)
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  if val_huff {
    let n = measure_huffman_len(raw_val)?;
    Ok(OverBudgetVal::Huffman(raw_val, n))
  } else {
    Ok(OverBudgetVal::Raw(raw_val))
  }
}

#[inline]
fn field_size_exceeds(
  current: usize,
  name_len: usize,
  val_len: usize,
  limit: Option<usize>,
) -> Option<usize> {
  let Some(total) = name_len
    .checked_add(val_len)
    .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
    .and_then(|f| current.checked_add(f))
  else {
    return Some(usize::MAX);
  };
  if let Some(cap) = limit
    && total > cap
  {
    return Some(total);
  }
  None
}

#[inline]
const fn saturating_add_field_size(current: usize, name_len: usize, val_len: usize) -> usize {
  current
    .saturating_add(name_len)
    .saturating_add(val_len)
    .saturating_add(ENTRY_OVERHEAD)
}

#[inline]
fn add_decoded_field_size(
  current: usize,
  name_len: usize,
  val_len: usize,
  overrun_cap: Option<usize>,
) -> Result<usize, HpackError> {
  let next = saturating_add_field_size(current, name_len, val_len);
  if let Some(cap) = overrun_cap
    && next > cap
  {
    return Err(HpackError::HeaderListOverrun);
  }
  Ok(next)
}

impl DecoderCore<'_> {
  #[inline]
  fn insert_over_budget<const BARE_ONLY: bool, S: DecodeScratch>(
    &mut self,
    scratch: &mut S,
    name_spec: OverBudgetName<'_>,
    val_spec: OverBudgetVal<'_>,
  ) -> Result<(), HpackError> {
    let name_len = name_spec.len();
    let val_len = val_spec.len();
    let table_max = usize::try_from(self.table.max_size()).unwrap_or(usize::MAX);
    let entry_size = name_len
      .checked_add(val_len)
      .and_then(|n| n.checked_add(ENTRY_OVERHEAD));
    if entry_size.is_none_or(|sz| sz > table_max) {
      self.table.clear();
      return Ok(());
    }
    let mut scratch_off = 0usize;
    match name_spec {
      OverBudgetName::Static(_) | OverBudgetName::Raw(_) => {}
      OverBudgetName::Huffman(raw_n, n) => {
        scratch.decode_exact_huffman(0, raw_n, n)?;
        scratch_off = n;
      }
      OverBudgetName::Dynamic(idx, _) => {
        let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
        let copied = scratch.copy_at(0, d_name)?;
        scratch_off = copied;
      }
    }
    if let OverBudgetVal::Huffman(raw_v, v) = val_spec {
      scratch.decode_exact_huffman(scratch_off, raw_v, v)?;
    }
    let scratch_slice = scratch.as_slice();
    let name_slice = match name_spec {
      OverBudgetName::Static(s) => s,
      OverBudgetName::Raw(b) => b,
      OverBudgetName::Huffman(_, n) | OverBudgetName::Dynamic(_, n) => scratch_slice
        .get(..n)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          n,
          scratch_slice.len(),
        )))?,
    };
    let val_slice = match val_spec {
      OverBudgetVal::Raw(b) => b,
      OverBudgetVal::Huffman(_, v) => scratch_slice
        .get(scratch_off..scratch_off.saturating_add(v))
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          scratch_off.saturating_add(v),
          scratch_slice.len(),
        )))?,
    };
    if BARE_ONLY {
      self.table.insert_bare(name_slice, val_slice)
    } else {
      self.table.insert(name_slice, val_slice)
    }
  }

  #[inline]
  fn decode<const BARE_ONLY: bool, S: DecodeScratch, F>(
    &mut self,
    block: &[u8],
    scratch: &mut S,
    mut on_field: F,
  ) -> Result<DecodeStatus, HpackError>
  where
    F: FnMut(HeaderField<'_>),
  {
    let mut rest = block;
    let mut seen_header_field = false;
    let mut decoded_list_size: usize = 0;
    let mut overflowed = false;
    let overrun_cap = self
      .max_header_list_size
      .map(|limit| limit.saturating_mul(HEADER_LIST_OVERRUN_FACTOR));

    while let Some(&first) = rest.first() {
      if (first & 0x80) != 0 {
        // RFC 7541 §6.1: Indexed Header Field Representation (7-bit prefix).
        if self.pending_min_table_size.is_some() {
          return Err(HpackError::InvalidTableSizeUpdate);
        }
        seen_header_field = true;
        let (consumed, idx_u64) = int::decode(rest, 7)?;
        rest = rest
          .get(consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
        let idx = usize::try_from(idx_u64).map_err(|_| HpackError::InvalidIndex)?;
        let (name, value) = lookup_pair(&self.table, idx)?;
        if field_size_exceeds(
          decoded_list_size,
          name.len(),
          value.len(),
          self.max_header_list_size,
        )
        .is_some()
        {
          overflowed = true;
        }
        decoded_list_size =
          add_decoded_field_size(decoded_list_size, name.len(), value.len(), overrun_cap)?;
        if !overflowed {
          on_field(HeaderField::new(name, value));
        }
      } else if (first & 0xe0) == 0x20 {
        // RFC 7541 §6.3: Dynamic Table Size Update (5-bit prefix).
        if seen_header_field {
          return Err(HpackError::InvalidTableSizeUpdate);
        }
        let (consumed, new_size_u64) = int::decode(rest, 5)?;
        rest = rest
          .get(consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
        if new_size_u64 > u64::from(self.protocol_max_size) {
          return Err(HpackError::InvalidTableSizeUpdate);
        }
        let new_size =
          u32::try_from(new_size_u64).map_err(|_| HpackError::InvalidTableSizeUpdate)?;
        // RFC 9113 §4.3.1 / RFC 7541 §4.2: when a protocol reduction is pending,
        // the very first dynamic table size update MUST satisfy that reduction.
        if let Some(req_min) = self.pending_min_table_size
          && new_size > req_min
        {
          return Err(HpackError::InvalidTableSizeUpdate);
        }
        if BARE_ONLY {
          self.table.set_max_size_bare(new_size)?;
        } else {
          self.table.set_max_size(new_size)?;
        }
        self.wire_table_size = new_size;
        self.pending_min_table_size = None;
      } else {
        // RFC 7541 §6.2: Literal Header Field Representation.
        if self.pending_min_table_size.is_some() {
          return Err(HpackError::InvalidTableSizeUpdate);
        }
        seen_header_field = true;
        let (prefix_bits, mode) = if (first & 0xc0) == 0x40 {
          (6u32, LiteralMode::Index)
        } else if (first & 0xf0) == 0x10 {
          (4u32, LiteralMode::NeverIndex)
        } else {
          (4u32, LiteralMode::WithoutIndex)
        };

        let (consumed, name_idx_u64) = int::decode(rest, prefix_bits)?;
        rest = rest
          .get(consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;

        if overflowed {
          let name_spec = if name_idx_u64 == 0 {
            let (is_huff, raw_name, str_consumed) = split_wire_string(rest)?;
            rest = rest
              .get(str_consumed..)
              .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
            if is_huff {
              let n = measure_huffman_len(raw_name)?;
              OverBudgetName::Huffman(raw_name, n)
            } else {
              OverBudgetName::Raw(raw_name)
            }
          } else {
            let idx = usize::try_from(name_idx_u64).map_err(|_| HpackError::InvalidIndex)?;
            if idx <= STATIC_TABLE_LEN {
              let (s_name, _) = static_table::entry(idx).ok_or(HpackError::InvalidIndex)?;
              OverBudgetName::Static(s_name)
            } else {
              let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
              OverBudgetName::Dynamic(idx, d_name.len())
            }
          };
          let val_spec = parse_over_budget_val(&mut rest)?;
          decoded_list_size = add_decoded_field_size(
            decoded_list_size,
            name_spec.len(),
            val_spec.len(),
            overrun_cap,
          )?;
          if mode == LiteralMode::Index {
            self.insert_over_budget::<BARE_ONLY, _>(scratch, name_spec, val_spec)?;
          }
          continue;
        }

        let mut scratch_used: usize = 0;
        let name_spec: OverBudgetName<'_>;
        let (name_src, name_len) = if name_idx_u64 == 0 {
          let (is_huff, raw_name, str_consumed) = split_wire_string(rest)?;
          rest = rest
            .get(str_consumed..)
            .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
          if is_huff {
            let huff_outcome = scratch.decode_huffman_at(
              0,
              raw_name,
              decoded_list_size,
              0,
              self.max_header_list_size,
            )?;
            match huff_outcome {
              HuffOutcome::Fit(n) => {
                scratch_used = n;
                name_spec = OverBudgetName::Huffman(raw_name, n);
                (NameSrc::Scratch(n), n)
              }
              HuffOutcome::OverBudget(n) => {
                let val_spec = parse_over_budget_val(&mut rest)?;
                overflowed = true;
                decoded_list_size =
                  add_decoded_field_size(decoded_list_size, n, val_spec.len(), overrun_cap)?;
                if mode == LiteralMode::Index {
                  self.insert_over_budget::<BARE_ONLY, _>(
                    scratch,
                    OverBudgetName::Huffman(raw_name, n),
                    val_spec,
                  )?;
                }
                continue;
              }
              HuffOutcome::ScratchTooSmall {
                decoded_len,
                needed_scratch,
                have_scratch,
              } => {
                let val_spec = parse_over_budget_val(&mut rest)?;
                if field_size_exceeds(
                  decoded_list_size,
                  decoded_len,
                  val_spec.len(),
                  self.max_header_list_size,
                )
                .is_some()
                {
                  overflowed = true;
                  decoded_list_size = add_decoded_field_size(
                    decoded_list_size,
                    decoded_len,
                    val_spec.len(),
                    overrun_cap,
                  )?;
                  if mode == LiteralMode::Index {
                    self.insert_over_budget::<BARE_ONLY, _>(
                      scratch,
                      OverBudgetName::Huffman(raw_name, decoded_len),
                      val_spec,
                    )?;
                  }
                  continue;
                }
                let total_scratch = match val_spec {
                  OverBudgetVal::Huffman(_, v) => needed_scratch.saturating_add(v),
                  OverBudgetVal::Raw(_) => needed_scratch,
                };
                return Err(HpackError::Buffer(BufferTooSmallDetail::new(
                  total_scratch,
                  have_scratch,
                )));
              }
            }
          } else {
            name_spec = OverBudgetName::Raw(raw_name);
            (NameSrc::Block(raw_name), raw_name.len())
          }
        } else {
          let idx = usize::try_from(name_idx_u64).map_err(|_| HpackError::InvalidIndex)?;
          if idx <= STATIC_TABLE_LEN {
            let (s_name, _) = static_table::entry(idx).ok_or(HpackError::InvalidIndex)?;
            name_spec = OverBudgetName::Static(s_name);
            (NameSrc::Static(s_name), s_name.len())
          } else {
            let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
            let len = d_name.len();
            if mode == LiteralMode::Index {
              // RFC 7541 §4.4: copy referenced dynamic name before inserting so
              // evicting the source entry cannot invalidate the name bytes.
              if field_size_exceeds(decoded_list_size, len, 0, self.max_header_list_size).is_some()
              {
                let val_spec = parse_over_budget_val(&mut rest)?;
                overflowed = true;
                decoded_list_size =
                  add_decoded_field_size(decoded_list_size, len, val_spec.len(), overrun_cap)?;
                self.insert_over_budget::<BARE_ONLY, _>(
                  scratch,
                  OverBudgetName::Dynamic(idx, len),
                  val_spec,
                )?;
                continue;
              }
              match scratch.copy_at(0, d_name) {
                Ok(copied) => {
                  scratch_used = copied;
                  name_spec = OverBudgetName::Dynamic(idx, copied);
                  (NameSrc::Scratch(copied), copied)
                }
                Err(HpackError::Buffer(detail)) => {
                  let val_spec = parse_over_budget_val(&mut rest)?;
                  if field_size_exceeds(
                    decoded_list_size,
                    len,
                    val_spec.len(),
                    self.max_header_list_size,
                  )
                  .is_some()
                  {
                    overflowed = true;
                    decoded_list_size =
                      add_decoded_field_size(decoded_list_size, len, val_spec.len(), overrun_cap)?;
                    self.insert_over_budget::<BARE_ONLY, _>(
                      scratch,
                      OverBudgetName::Dynamic(idx, len),
                      val_spec,
                    )?;
                    continue;
                  }
                  let total_scratch = match val_spec {
                    OverBudgetVal::Huffman(_, v) => detail.needed().saturating_add(v),
                    OverBudgetVal::Raw(_) => detail.needed(),
                  };
                  return Err(HpackError::Buffer(BufferTooSmallDetail::new(
                    total_scratch,
                    detail.have(),
                  )));
                }
                Err(err) => return Err(err),
              }
            } else {
              name_spec = OverBudgetName::Dynamic(idx, len);
              (NameSrc::DynamicIndex(idx), len)
            }
          }
        };

        let (val_huff, raw_val, val_consumed) = split_wire_string(rest)?;
        rest = rest
          .get(val_consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
        let (val_src, val_len) = if val_huff {
          let val_outcome = scratch.decode_huffman_at(
            scratch_used,
            raw_val,
            decoded_list_size,
            name_len,
            self.max_header_list_size,
          )?;
          match val_outcome {
            HuffOutcome::Fit(n) => (ValSrc::Scratch(scratch_used, n), n),
            HuffOutcome::OverBudget(n) => {
              overflowed = true;
              decoded_list_size =
                add_decoded_field_size(decoded_list_size, name_len, n, overrun_cap)?;
              if mode == LiteralMode::Index {
                self.insert_over_budget::<BARE_ONLY, _>(
                  scratch,
                  name_spec,
                  OverBudgetVal::Huffman(raw_val, n),
                )?;
              }
              continue;
            }
            HuffOutcome::ScratchTooSmall {
              needed_scratch,
              have_scratch,
              ..
            } => {
              return Err(HpackError::Buffer(BufferTooSmallDetail::new(
                needed_scratch,
                have_scratch,
              )));
            }
          }
        } else {
          (ValSrc::Block(raw_val), raw_val.len())
        };

        let field_over = field_size_exceeds(
          decoded_list_size,
          name_len,
          val_len,
          self.max_header_list_size,
        )
        .is_some();
        decoded_list_size =
          add_decoded_field_size(decoded_list_size, name_len, val_len, overrun_cap)?;
        if field_over {
          overflowed = true;
        }

        match mode {
          LiteralMode::Index => {
            if overflowed {
              let table_max = usize::try_from(self.table.max_size()).unwrap_or(usize::MAX);
              let entry_size = name_len
                .checked_add(val_len)
                .and_then(|n| n.checked_add(ENTRY_OVERHEAD));
              if entry_size.is_none_or(|sz| sz > table_max) {
                self.table.clear();
                continue;
              }
            }
            let deliver = !overflowed;
            let scratch_slice = scratch.as_slice();
            let val_slice =
              match val_src {
                ValSrc::Block(b) => b,
                ValSrc::Scratch(off, len) => scratch_slice
                  .get(off..off.saturating_add(len))
                  .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
                    off.saturating_add(len),
                    scratch_slice.len(),
                  )))?,
              };
            let name_slice = match name_src {
              NameSrc::Static(s) => s,
              NameSrc::Block(b) => b,
              NameSrc::Scratch(len) => {
                scratch_slice
                  .get(..len)
                  .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
                    len,
                    scratch_slice.len(),
                  )))?
              }
              NameSrc::DynamicIndex(_) => return Err(HpackError::InvalidIndex),
            };
            if BARE_ONLY {
              self.table.insert_bare(name_slice, val_slice)?;
            } else {
              self.table.insert(name_slice, val_slice)?;
            }
            if deliver {
              on_field(HeaderField::new(name_slice, val_slice));
            }
          }
          LiteralMode::WithoutIndex | LiteralMode::NeverIndex => {
            if !overflowed {
              let scratch_slice = scratch.as_slice();
              let val_slice = match val_src {
                ValSrc::Block(b) => b,
                ValSrc::Scratch(off, len) => scratch_slice
                  .get(off..off.saturating_add(len))
                  .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
                    off.saturating_add(len),
                    scratch_slice.len(),
                  )))?,
              };
              let name_slice =
                match name_src {
                  NameSrc::Static(s) => s,
                  NameSrc::Block(b) => b,
                  NameSrc::Scratch(len) => scratch_slice.get(..len).ok_or(HpackError::Buffer(
                    BufferTooSmallDetail::new(len, scratch_slice.len()),
                  ))?,
                  NameSrc::DynamicIndex(idx) => {
                    let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
                    d_name
                  }
                };
              let field = if mode == LiteralMode::NeverIndex {
                HeaderField::never_indexed(name_slice, val_slice)
              } else {
                HeaderField::new(name_slice, val_slice)
              };
              on_field(field);
            }
          }
        }
      }
    }

    // RFC 7541 §4.2: a pending reduction MUST have been signaled in this block.
    if self.pending_min_table_size.is_some() {
      return Err(HpackError::InvalidTableSizeUpdate);
    }

    if overflowed {
      Ok(DecodeStatus::HeaderListTooLarge(decoded_list_size))
    } else {
      Ok(DecodeStatus::Complete)
    }
  }
}

#[cfg(test)]
pub(crate) fn check_huffman_overflow_precedence_for_test(
  raw: &[u8],
  decoded_list_size: usize,
  already_field_bytes: usize,
  max_header_list_size: Option<usize>,
) -> bool {
  let mut empty = [0u8; 0];
  let mut one = [0u8; 1];
  let r0 = FixedScratch(&mut empty).decode_huffman_at(
    0,
    raw,
    decoded_list_size,
    already_field_bytes,
    max_header_list_size,
  );
  let r1 = FixedScratch(&mut one).decode_huffman_at(
    0,
    raw,
    decoded_list_size,
    already_field_bytes,
    max_header_list_size,
  );
  let fixed_ok =
    matches!(r0, Ok(HuffOutcome::OverBudget(1))) && matches!(r1, Ok(HuffOutcome::OverBudget(1)));
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  let heap_ok = {
    let mut v = std::vec::Vec::new();
    let rh = GrowableScratch(&mut v).decode_huffman_at(
      0,
      raw,
      decoded_list_size,
      already_field_bytes,
      max_header_list_size,
    );
    matches!(rh, Ok(HuffOutcome::OverBudget(1))) && v.capacity() == 0
  };
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  let heap_ok = true;
  fixed_ok && heap_ok
}
