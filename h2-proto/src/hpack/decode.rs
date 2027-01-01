//! Stateful RFC 7541 HPACK push-callback decoder with strict
//! `max_header_list_size` anti-amplification enforcement and RFC 7541 §4.2/§6.3
//! / RFC 9113 §4.3.1 dynamic table size update verification.

use core::fmt;
#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::{Allocator, Global};

use derive_more::{IsVariant, TryUnwrap};

#[cfg(any(feature = "alloc", feature = "std"))]
use super::table::{Blocks, memory};
use super::{
  DEFAULT_MAX_HEADER_LIST_SIZE, DynamicTable, ENTRY_OVERHEAD, EntryMeta,
  HEADER_LIST_OVERRUN_FACTOR, HeaderField, HpackError, Tag, huffman, int,
  static_table::{self, STATIC_TABLE_LEN},
  table::{AnyTable, Memory, Table, on_table, validate_buffers},
};
use crate::{
  DEFAULT_HEADER_TABLE_SIZE,
  error::{BufferTooSmallDetail, TruncatedDetail},
};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{
  block::{Block, Reserved},
  error::NoMemory,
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

cfg_heap! {
  /// A block grows with what is written into it. When it cannot, the slice that it
  /// is says how much is missing.
  impl<A: Allocator> DecodeScratch for Block<u8, A> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
      self.as_slice()
    }

    #[inline]
    fn copy_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, HpackError> {
      let _ = self.ensure(offset.saturating_add(src.len()));
      FixedScratch(self.as_mut()).copy_at(offset, src)
    }

    #[inline]
    fn decode_exact_huffman(
      &mut self,
      offset: usize,
      raw: &[u8],
      decoded_len: usize,
    ) -> Result<(), HpackError> {
      let _ = self.ensure(offset.saturating_add(decoded_len));
      FixedScratch(self.as_mut()).decode_exact_huffman(offset, raw, decoded_len)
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
      // The shortest code of RFC 7541 has 5 bits, so what comes out is never longer
      // than twice what goes in. Nor is more written than the list still allows.
      let Some(already) = decoded_list_size
        .checked_add(already_field_bytes)
        .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
      else {
        return classify_unwritten_huffman(
          raw,
          offset,
          self.len(),
          decoded_list_size,
          already_field_bytes,
          max_header_list_size,
        );
      };
      let budget = match max_header_list_size {
        Some(limit) => {
          let Some(rem) = limit.checked_sub(already) else {
            return classify_unwritten_huffman(
              raw,
              offset,
              self.len(),
              decoded_list_size,
              already_field_bytes,
              max_header_list_size,
            );
          };
          rem
        }
        None => usize::MAX.saturating_sub(already),
      };
      let end = offset.saturating_add(raw.len().saturating_mul(2).min(budget));
      if self.ensure(end).is_err() {
        return classify_unwritten_huffman(
          raw,
          offset,
          self.len(),
          decoded_list_size,
          already_field_bytes,
          max_header_list_size,
        );
      }
      // What is behind `end` makes the last octets faster, and says nothing.
      let have = self.len();
      let tail = self.as_mut().get_mut(offset..).unwrap_or(&mut []);
      match huffman::decode(raw, tail) {
        Ok(n) => {
          if n > budget {
            Ok(HuffOutcome::OverBudget(n))
          } else {
            Ok(HuffOutcome::Fit(n))
          }
        }
        Err(HpackError::Buffer(detail)) => {
          let decoded_len = detail.needed();
          if decoded_len > budget {
            Ok(HuffOutcome::OverBudget(decoded_len))
          } else {
            Ok(HuffOutcome::ScratchTooSmall {
              decoded_len,
              needed_scratch: offset.saturating_add(decoded_len),
              have_scratch: have,
            })
          }
        }
        Err(err) => Err(err),
      }
    }
  }
}

/// Validates Huffman input without allocating and classifies whether the valid
/// decoded length exceeds the header-list limit or merely scratch capacity.
#[cfg(any(feature = "alloc", feature = "std"))]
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
  let decoded_len = huffman::decoded_len(raw)?;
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

/// What a decoder knows apart from its table.
struct DecoderState {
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
  state: DecoderState,
  table: DynamicTable<'a>,
  #[cfg(any(feature = "alloc", feature = "std"))]
  scratch: Block<u8>,
}

impl fmt::Debug for Decoder<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Decoder")
      .field("table", &self.table)
      .field("wire_table_size", &self.state.wire_table_size)
      .field("protocol_max_size", &self.state.protocol_max_size)
      .field("max_header_list_size", &self.state.max_header_list_size)
      .field("invalidated", &self.state.invalidated)
      .finish_non_exhaustive()
  }
}

impl DecoderState {
  /// The state before the first block. RFC 9113 §4.3.1: the peer's table has
  /// `4_096` octets until it says otherwise, and has to say so in its first block if
  /// `protocol_max_size` is less.
  const fn new(protocol_max_size: u32) -> Self {
    Self {
      wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
      protocol_max_size,
      pending_min_table_size: if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
        Some(protocol_max_size)
      } else {
        None
      },
      max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
      invalidated: false,
    }
  }

  /// The size of our table before the first block.
  const fn first_table_size(protocol_max_size: u32) -> u32 {
    if protocol_max_size < DEFAULT_HEADER_TABLE_SIZE {
      protocol_max_size
    } else {
      DEFAULT_HEADER_TABLE_SIZE
    }
  }

  fn set_protocol_max_size(&mut self, new_max: u32, limit: u32) -> Result<(), HpackError> {
    if self.invalidated {
      return Err(HpackError::DecoderInvalidated);
    }
    if new_max > limit || usize::try_from(new_max).is_err() {
      return Err(HpackError::TableCapacityExceeded);
    }
    if new_max < self.wire_table_size {
      self.pending_min_table_size = Some(
        self
          .pending_min_table_size
          .map_or(new_max, |prev| prev.min(new_max)),
      );
    }
    self.protocol_max_size = new_max;
    Ok(())
  }

  /// Decodes a complete header block. An error invalidates the decoder.
  #[inline(always)]
  fn decode<M: Memory, S: DecodeScratch, F>(
    &mut self,
    table: &mut Table<M>,
    block: &[u8],
    scratch: &mut S,
    on_field: F,
  ) -> Result<DecodeStatus, HpackError>
  where
    F: FnMut(HeaderField<'_>, Tag) -> Tag,
  {
    if self.invalidated {
      return Err(HpackError::DecoderInvalidated);
    }
    let res = self.decode_block(table, block, scratch, on_field);
    if res.is_err() {
      self.invalidated = true;
    }
    res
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
      state: DecoderState::new(0),
      table: DynamicTable::disabled(),
      #[cfg(any(feature = "alloc", feature = "std"))]
      scratch: Block::new(usize::MAX),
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
      Self {
        state: DecoderState::new(protocol_max_size),
        table: DynamicTable::new(DecoderState::first_table_size(protocol_max_size)),
        scratch: Block::new(usize::MAX),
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
    pub fn decode<F>(
      &mut self,
      block: &[u8],
      mut on_field: F,
    ) -> Result<DecodeStatus, HpackError>
    where
      F: FnMut(HeaderField<'_>),
    {
      let res = on_table!(&mut self.table.0, table => {
        self.state.decode(table, block, &mut self.scratch, |field, _| {
          on_field(field);
          Tag::NONE
        })
      });
      self.scratch.idle();
      res
    }

    #[cfg(test)]
    pub(crate) fn scratch_len(&self) -> usize {
      self.scratch.len()
    }
  }

  /// The decoder of a connection. Its table and its scratch come from one allocator.
  pub(crate) struct OwnedDecoder<A: Allocator = Global> {
    state: DecoderState,
    table: Table<Blocks<A>>,
    scratch: Block<u8, A>,
  }

  /// How large the tables and the scratch of an [`OwnedDecoder`] can get.
  #[derive(Copy, Clone)]
  struct Largest {
    table: u32,
    scratch: usize,
  }

  impl Largest {
    const fn new(table: u32, list: usize) -> Self {
      // RFC 9113 §4.3.1: a table of 4,096 octets, whatever our SETTINGS say, until
      // the peer has acknowledged them.
      let table = if table < DEFAULT_HEADER_TABLE_SIZE {
        DEFAULT_HEADER_TABLE_SIZE
      } else {
        table
      };
      // A field over the limit still has to go into the table, if it fits there.
      let scratch = if list < table as usize {
        table as usize
      } else {
        list
      };
      Self { table, scratch }
    }
  }

  /// `so_far` and what [`OwnedDecoder::new_in`] can need with the same numbers.
  pub(crate) const fn decoder_memory(
    largest_table: u32,
    largest_list: usize,
    so_far: Reserved,
  ) -> Reserved {
    let largest = Largest::new(largest_table, largest_list);
    memory(largest.table, so_far).and::<u8>(largest.scratch)
  }

  impl<A: Allocator + Clone> OwnedDecoder<A> {
    /// A decoder in memory of `alloc`, for the tables and the header lists that our
    /// `SETTINGS` can ever allow.
    pub(crate) fn new_in(largest_table: u32, largest_list: usize, alloc: A) -> Self {
      let largest = Largest::new(largest_table, largest_list);
      let mut state = DecoderState::new(DEFAULT_HEADER_TABLE_SIZE);
      state.max_header_list_size = Some(largest_list);
      Self {
        state,
        table: Table::new_in(DEFAULT_HEADER_TABLE_SIZE, largest.table, alloc.clone()),
        scratch: Block::new_in(largest.scratch, alloc),
      }
    }
  }

  impl<A: Allocator> OwnedDecoder<A> {
    /// Takes all the memory that the decoder can need, and keeps it.
    pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
      self.table.take_all()?;
      self.scratch.take_all()
    }

    /// Gives back the memory that the dynamic table and scratch hold beyond
    /// live entries. In fixed memory it does nothing.
    pub(crate) fn shrink_to_fit(&mut self)
    where
      A: Clone,
    {
      self.table.shrink_to_fit();
      self.scratch.release();
    }

    /// The entry of the table with 0-based index `rel_index`, `0` being the newest.
    #[cfg(test)]
    pub(crate) fn table_tag(&self, rel_index: usize) -> Option<Tag> {
      self.table.get_tagged(rel_index).map(|(_, _, tag)| tag)
    }

    #[cfg(test)]
    pub(crate) fn table_entry(&self, rel_index: usize) -> Option<(&[u8], &[u8])> {
      self.table.get(rel_index)
    }

    #[cfg(test)]
    pub(crate) fn table_len(&self) -> usize {
      self.table.len()
    }

    #[cfg(test)]
    pub(crate) fn live_octets(&self) -> usize {
      self.table.live_octets()
    }

    #[cfg(test)]
    pub(crate) fn capacities(&self) -> (usize, usize, usize) {
      let (octets, entries) = self.table.capacities();
      (octets, entries, self.scratch.len())
    }

    /// As [`Decoder::set_max_header_list_size`].
    #[inline]
    pub(crate) fn set_max_header_list_size(&mut self, max: Option<usize>) {
      self.state.max_header_list_size = max;
    }

    /// As [`Decoder::set_protocol_max_size`].
    #[inline]
    pub(crate) fn set_protocol_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
      let limit = self.table.limit();
      self.state.set_protocol_max_size(new_max, limit)
    }

    /// As [`Decoder::decode`].
    #[inline]
    pub(crate) fn decode<F>(&mut self, block: &[u8], on_field: F) -> Result<DecodeStatus, HpackError>
    where
      F: FnMut(HeaderField<'_>, Tag) -> Tag,
    {
      let res = self
        .state
        .decode(&mut self.table, block, &mut self.scratch, on_field);
      self.scratch.idle();
      res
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
    let (table_bytes, table_meta) = validate_buffers(protocol_max_size, table_bytes, table_meta)?;
    let first = DecoderState::first_table_size(protocol_max_size);
    Ok(Self {
      state: DecoderState::new(protocol_max_size),
      table: DynamicTable::from_validated_buffers(first, table_bytes, table_meta),
      #[cfg(any(feature = "alloc", feature = "std"))]
      scratch: Block::new(usize::MAX),
    })
  }

  /// Returns `true` after any `decode` or `decode_into` call returned `Err`.
  ///
  /// Once invalidated, all subsequent decode calls return
  /// [`HpackError::DecoderInvalidated`].
  #[inline]
  pub const fn is_invalidated(&self) -> bool {
    self.state.invalidated
  }

  /// Sets the decoded header-list size cap (`Σ (name.len() + value.len() + 32)`,
  /// RFC 9113 §6.5.2 / §10.5.1). `None` disables the cap.
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, max: Option<usize>) -> Self {
    self.state.max_header_list_size = max;
    self
  }

  /// Updates the decoded header-list size cap in place.
  #[inline]
  pub fn set_max_header_list_size(&mut self, max: Option<usize>) {
    self.state.max_header_list_size = max;
  }

  /// Returns the current decoded header-list size cap (`None` means unlimited).
  #[inline]
  pub const fn max_header_list_size(&self) -> Option<usize> {
    self.state.max_header_list_size
  }

  /// Returns the negotiated protocol dynamic table size limit
  /// (`SETTINGS_HEADER_TABLE_SIZE`).
  #[inline]
  pub const fn protocol_max_size(&self) -> u32 {
    self.state.protocol_max_size
  }

  /// Returns a shared reference to the underlying [`DynamicTable`].
  #[inline]
  pub const fn dynamic_table(&self) -> &DynamicTable<'a> {
    &self.table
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
    let limit = on_table!(&self.table.0, table => table.limit());
    self.state.set_protocol_max_size(new_max, limit)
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
    mut on_field: F,
  ) -> Result<DecodeStatus, HpackError>
  where
    F: FnMut(HeaderField<'_>),
  {
    let mut scratch = FixedScratch(scratch);
    on_table!(&mut self.table.0, table => {
      self.state.decode(table, block, &mut scratch, |field, _| {
        on_field(field);
        Tag::NONE
      })
    })
  }
}

/// Splits an RFC 7541 §5.2 string literal `(H-bit + 7-bit length + octets)`
/// from the front of `input`, returning `(is_huffman, raw_bytes, total_consumed)`.
#[inline(always)]
fn split_wire_string(input: &[u8]) -> Result<(bool, &[u8], usize), HpackError> {
  let &first = input
    .first()
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  let is_huffman = (first & 0x80) != 0;
  let low = first & 0x7f;
  let (int_len, str_len) = if low < 0x7f {
    (1usize, usize::from(low))
  } else {
    let (int_len, str_len_u64) = int::decode(input, 7)?;
    let str_len = usize::try_from(str_len_u64).map_err(|_| HpackError::BadInteger)?;
    (int_len, str_len)
  };
  let total = int_len.checked_add(str_len).ok_or(HpackError::BadInteger)?;
  let Some(raw) = input.get(int_len..total) else {
    return Err(HpackError::Truncated(TruncatedDetail::new(
      total.saturating_sub(input.len()),
    )));
  };
  Ok((is_huffman, raw, total))
}

#[inline]
fn lookup_pair<M: Memory>(
  table: &Table<M>,
  index: usize,
) -> Result<(&[u8], &[u8], Tag), HpackError> {
  if index == 0 {
    return Err(HpackError::InvalidIndex);
  }
  if index <= STATIC_TABLE_LEN {
    let (name, value) = static_table::entry(index).ok_or(HpackError::InvalidIndex)?;
    Ok((name, value, static_table::tag(index)))
  } else {
    table
      .get_hpack_tagged(index)
      .ok_or(HpackError::InvalidIndex)
  }
}

#[inline]
fn parse_over_budget_val<'b>(rest: &mut &'b [u8]) -> Result<OverBudgetVal<'b>, HpackError> {
  let (val_huff, raw_val, consumed) = split_wire_string(rest)?;
  *rest = rest
    .get(consumed..)
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  if val_huff {
    let n = huffman::decoded_len(raw_val)?;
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

impl DecoderState {
  #[inline]
  fn insert_over_budget<M: Memory, S: DecodeScratch>(
    table: &mut Table<M>,
    scratch: &mut S,
    name_spec: OverBudgetName<'_>,
    val_spec: OverBudgetVal<'_>,
  ) -> Result<(), HpackError> {
    let name_len = name_spec.len();
    let val_len = val_spec.len();
    let table_max = usize::try_from(table.max_size()).unwrap_or(usize::MAX);
    let entry_size = name_len
      .checked_add(val_len)
      .and_then(|n| n.checked_add(ENTRY_OVERHEAD));
    if entry_size.is_none_or(|sz| sz > table_max) {
      table.clear();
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
        let (d_name, _) = table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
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
    table.insert(name_slice, val_slice, Tag::NONE)
  }

  #[inline]
  fn decode_block<M: Memory, S: DecodeScratch, F>(
    &mut self,
    table: &mut Table<M>,
    block: &[u8],
    scratch: &mut S,
    mut on_field: F,
  ) -> Result<DecodeStatus, HpackError>
  where
    F: FnMut(HeaderField<'_>, Tag) -> Tag,
  {
    let mut rest = block;
    let mut decoded_list_size: usize = 0;
    let mut overflowed = false;
    let overrun_cap = self
      .max_header_list_size
      .map(|limit| limit.saturating_mul(HEADER_LIST_OVERRUN_FACTOR));

    // RFC 7541 §4.2 / §6.3: Dynamic table size updates may only appear at the
    // beginning of a header block, before any header field representation.
    while let Some(&first) = rest.first() {
      if (first & 0xe0) != 0x20 {
        break;
      }
      let (consumed, new_size_u64) = int::decode(rest, 5)?;
      rest = rest
        .get(consumed..)
        .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
      if new_size_u64 > u64::from(self.protocol_max_size) {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      let new_size = u32::try_from(new_size_u64).map_err(|_| HpackError::InvalidTableSizeUpdate)?;
      // RFC 9113 §4.3.1 / RFC 7541 §4.2: when a protocol reduction is pending,
      // the very first dynamic table size update MUST satisfy that reduction.
      if let Some(req_min) = self.pending_min_table_size
        && new_size > req_min
      {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      table.set_max_size(new_size)?;
      self.wire_table_size = new_size;
      self.pending_min_table_size = None;
    }

    // RFC 7541 §4.2: a pending reduction MUST have been signaled in this block.
    if self.pending_min_table_size.is_some() {
      return Err(HpackError::InvalidTableSizeUpdate);
    }

    let limit = self.max_header_list_size.unwrap_or(usize::MAX);

    while let Some(&first) = rest.first() {
      if (first & 0x80) != 0 {
        // RFC 7541 §6.1: Indexed Header Field Representation (7-bit prefix).
        if !overflowed {
          while let Some(&b) = rest.first() {
            if (b & 0x80) == 0 {
              break;
            }
            let low = b & 0x7f;
            let idx = if low < 0x7f {
              rest = rest.get(1..).unwrap_or(&[]);
              usize::from(low)
            } else {
              let (consumed, idx_u64) = int::decode(rest, 7)?;
              rest = rest
                .get(consumed..)
                .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
              usize::try_from(idx_u64).map_err(|_| HpackError::InvalidIndex)?
            };
            let (name, value, tag) = lookup_pair(table, idx)?;
            let next = name
              .len()
              .checked_add(value.len())
              .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
              .and_then(|f| decoded_list_size.checked_add(f));
            if let Some(next) = next
              && next <= limit
            {
              decoded_list_size = next;
              let _ = on_field(HeaderField::new(name, value), tag);
            } else {
              overflowed = true;
              decoded_list_size =
                add_decoded_field_size(decoded_list_size, name.len(), value.len(), overrun_cap)?;
              break;
            }
          }
        } else {
          let low = first & 0x7f;
          let idx = if low < 0x7f {
            rest = rest.get(1..).unwrap_or(&[]);
            usize::from(low)
          } else {
            let (consumed, idx_u64) = int::decode(rest, 7)?;
            rest = rest
              .get(consumed..)
              .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
            usize::try_from(idx_u64).map_err(|_| HpackError::InvalidIndex)?
          };
          let (name, value, _) = lookup_pair(table, idx)?;
          decoded_list_size =
            add_decoded_field_size(decoded_list_size, name.len(), value.len(), overrun_cap)?;
        }
      } else if (first & 0xe0) == 0x20 {
        // Any leading size update was already consumed; a size update after a
        // header field violates RFC 7541 §4.2.
        return Err(HpackError::InvalidTableSizeUpdate);
      } else {
        // RFC 7541 §6.2: Literal Header Field Representation.
        let (prefix_bits, prefix_mask, mode) = if (first & 0xc0) == 0x40 {
          (6u32, 0x3fu8, LiteralMode::Index)
        } else if (first & 0xf0) == 0x10 {
          (4u32, 0x0fu8, LiteralMode::NeverIndex)
        } else {
          (4u32, 0x0fu8, LiteralMode::WithoutIndex)
        };

        let low = first & prefix_mask;
        let name_idx_u64 = if low < prefix_mask {
          rest = rest.get(1..).unwrap_or(&[]);
          u64::from(low)
        } else {
          let (consumed, idx_u64) = int::decode(rest, prefix_bits)?;
          rest = rest
            .get(consumed..)
            .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
          idx_u64
        };

        if overflowed {
          let name_spec = if name_idx_u64 == 0 {
            let (is_huff, raw_name, str_consumed) = split_wire_string(rest)?;
            rest = rest
              .get(str_consumed..)
              .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
            if is_huff {
              let n = huffman::decoded_len(raw_name)?;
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
              let (d_name, _) = table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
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
            Self::insert_over_budget(table, scratch, name_spec, val_spec)?;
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
                  Self::insert_over_budget(
                    table,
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
                    Self::insert_over_budget(
                      table,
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
            let (d_name, _) = table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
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
                Self::insert_over_budget(
                  table,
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
                    Self::insert_over_budget(
                      table,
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
                Self::insert_over_budget(
                  table,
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

        if val_huff {
          // `HuffOutcome::Fit` already verified `decoded_list_size + name_len + val_len + 32 <= limit`.
          decoded_list_size = saturating_add_field_size(decoded_list_size, name_len, val_len);
        } else {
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
        }

        match mode {
          LiteralMode::Index => {
            if overflowed {
              let table_max = usize::try_from(table.max_size()).unwrap_or(usize::MAX);
              let entry_size = name_len
                .checked_add(val_len)
                .and_then(|n| n.checked_add(ENTRY_OVERHEAD));
              if entry_size.is_none_or(|sz| sz > table_max) {
                table.clear();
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
            let tag = if deliver {
              on_field(HeaderField::new(name_slice, val_slice), Tag::NONE)
            } else {
              Tag::NONE
            };
            table.insert(name_slice, val_slice, tag)?;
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
                    let (d_name, _) = table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
                    d_name
                  }
                };
              let field = if mode == LiteralMode::NeverIndex {
                HeaderField::never_indexed(name_slice, val_slice)
              } else {
                HeaderField::new(name_slice, val_slice)
              };
              let _ = on_field(field, Tag::NONE);
            }
          }
        }
      }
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
  #[cfg(any(feature = "alloc", feature = "std"))]
  let heap_ok = {
    let mut v = Block::<u8>::new(usize::MAX);
    let rh = v.decode_huffman_at(
      0,
      raw,
      decoded_list_size,
      already_field_bytes,
      max_header_list_size,
    );
    matches!(rh, Ok(HuffOutcome::OverBudget(1))) && v.len() == 0
  };
  #[cfg(not(any(feature = "alloc", feature = "std")))]
  let heap_ok = true;
  fixed_ok && heap_ok
}
