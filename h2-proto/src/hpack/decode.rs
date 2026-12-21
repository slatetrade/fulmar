//! Stateful RFC 7541 HPACK push-callback decoder with strict
//! `max_header_list_size` anti-amplification enforcement and RFC 7541 §4.2/§6.3
//! dynamic table size update verification.

use super::{
  DEFAULT_MAX_HEADER_LIST_SIZE, DynamicTable, ENTRY_OVERHEAD, EntryMeta, HeaderField, HpackError,
  huffman, int,
  static_table::{self, STATIC_TABLE_LEN},
};
use crate::error::{BufferTooSmallDetail, TruncatedDetail};

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum LiteralMode {
  Index,
  WithoutIndex,
  NeverIndex,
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
}

enum Scratch<'s> {
  Fixed(&'s mut [u8]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Growable(&'s mut std::vec::Vec<u8>),
}

impl Scratch<'_> {
  #[inline]
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Fixed(buf) => buf,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Growable(vec) => vec.as_slice(),
    }
  }

  #[inline]
  fn copy_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, HpackError> {
    let cur_len = self.as_slice().len();
    let needed =
      offset
        .checked_add(src.len())
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          cur_len,
        )))?;
    match self {
      Self::Fixed(buf) => {
        let have = buf.len();
        let Some(rest) = buf.get_mut(offset..) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        dst.copy_from_slice(src);
        Ok(src.len())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Growable(vec) => {
        if vec.len() < needed {
          vec.resize(needed, 0);
        }
        let have = vec.len();
        let Some(rest) = vec.get_mut(offset..) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        dst.copy_from_slice(src);
        Ok(src.len())
      }
    }
  }

  /// Decodes a Huffman string `raw` into scratch at `offset`.
  ///
  /// Returns [`HuffOutcome::OverBudget`] (carrying the exact validated decoded
  /// length) when a valid Huffman string exceeds the remaining
  /// `max_header_list_size` budget, allowing callers to still validate any
  /// trailing value wire framing before reporting
  /// [`HpackError::HeaderListTooLarge`].
  fn decode_huffman_at(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_list_size: usize,
    already_field_bytes: usize,
    max_header_list_size: Option<usize>,
  ) -> Result<HuffOutcome, HpackError> {
    match self {
      Self::Fixed(buf) => {
        let have = buf.len();
        let tail = buf
          .get_mut(offset..)
          .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
            offset.saturating_add(raw.len()),
            have,
          )))?;
        match huffman::decode(raw, tail) {
          Ok(n) => {
            if let Some(cap) = max_header_list_size {
              let total = decoded_list_size
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(already_field_bytes)
                .saturating_add(n);
              if total > cap {
                return Ok(HuffOutcome::OverBudget(n));
              }
            }
            Ok(HuffOutcome::Fit(n))
          }
          Err(HpackError::Buffer(detail)) => {
            if let Some(cap) = max_header_list_size {
              let overflow_total = decoded_list_size
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(already_field_bytes)
                .saturating_add(detail.needed());
              if overflow_total > cap {
                return Ok(HuffOutcome::OverBudget(detail.needed()));
              }
            }
            Err(HpackError::Buffer(BufferTooSmallDetail::new(
              offset.saturating_add(detail.needed()),
              have,
            )))
          }
          Err(err) => Err(err),
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Growable(vec) => {
        // Shortest RFC 7541 Huffman code is 5 bits, so decoded length <= 8/5 * raw.len() <= 2 * raw.len().
        let max_decoded = raw.len().saturating_mul(2);
        let capped_budget = max_header_list_size.map(|limit| {
          limit
            .saturating_sub(decoded_list_size)
            .saturating_sub(ENTRY_OVERHEAD)
            .saturating_sub(already_field_bytes)
        });
        let alloc_for_str = match capped_budget {
          Some(budget) => max_decoded.min(budget),
          None => max_decoded,
        };
        let target_end = offset
          .checked_add(alloc_for_str)
          .ok_or(HpackError::HeaderListTooLarge(usize::MAX))?;
        if vec.len() < target_end {
          vec.resize(target_end, 0);
        }
        let have = vec.len();
        let Some(slice) = vec.get_mut(offset..target_end) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(
            target_end, have,
          )));
        };
        match huffman::decode(raw, slice) {
          Ok(n) => {
            if let Some(cap) = max_header_list_size {
              let total = decoded_list_size
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(already_field_bytes)
                .saturating_add(n);
              if total > cap {
                return Ok(HuffOutcome::OverBudget(n));
              }
            }
            Ok(HuffOutcome::Fit(n))
          }
          Err(HpackError::Buffer(detail)) => Ok(HuffOutcome::OverBudget(detail.needed())),
          Err(err) => Err(err),
        }
      }
    }
  }
}

/// Stateful RFC 7541 HPACK header-block decoder.
///
/// Decodes an entire header block atomically through an infallible push
/// callback (`FnMut(HeaderField<'_>)`) so higher-level HTTP/2 semantic errors
/// (which are stream-scoped per RFC 9113 §8) can record their failure while
/// letting HPACK finish updating the dynamic table in sync with the peer.
///
/// Any `Err(HpackError)` returned from [`decode_into`] (or `decode` on heap
/// tiers) stops before the end of the header block; per RFC 9113 §4.3 the
/// connection MUST be closed rather than reusing the decoder.
///
/// [`decode_into`]: Self::decode_into
#[derive(Debug)]
pub struct Decoder<'a> {
  table: DynamicTable<'a>,
  protocol_max_size: u32,
  pending_min_table_size: Option<u32>,
  max_header_list_size: Option<usize>,
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  scratch: std::vec::Vec<u8>,
}

impl Decoder<'static> {
  /// Constructs a decoder with dynamic indexing disabled (`max_size == 0`) and
  /// the default decoded header-list cap ([`DEFAULT_MAX_HEADER_LIST_SIZE`]).
  #[inline]
  pub const fn disabled() -> Self {
    Self {
      table: DynamicTable::disabled(),
      protocol_max_size: 0,
      pending_min_table_size: None,
      max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      scratch: std::vec::Vec::new(),
    }
  }
}

cfg_heap! {
  impl Decoder<'static> {
    /// Constructs a lazily heap-backed decoder with protocol dynamic table
    /// limit `protocol_max_size` (typically `4_096`, RFC 9113 §6.5.2) and the
    /// default decoded header-list cap ([`DEFAULT_MAX_HEADER_LIST_SIZE`]).
    #[inline]
    pub const fn new(protocol_max_size: u32) -> Self {
      Self {
        table: DynamicTable::new(protocol_max_size),
        protocol_max_size,
        pending_min_table_size: None,
        max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
        scratch: std::vec::Vec::new(),
      }
    }
  }

  impl<'a> Decoder<'a> {
    /// Decodes a complete HPACK header block using the decoder's reusable
    /// internal scratch buffer, invoking `on_field` for every decoded
    /// [`HeaderField`].
    #[inline]
    pub fn decode<F>(&mut self, block: &[u8], on_field: F) -> Result<(), HpackError>
    where
      F: FnMut(HeaderField<'_>),
    {
      let mut scratch = Scratch::Growable(&mut self.scratch);
      decode_core(
        &mut self.table,
        self.protocol_max_size,
        &mut self.pending_min_table_size,
        self.max_header_list_size,
        block,
        &mut scratch,
        on_field,
      )
    }
  }
}

impl<'a> Decoder<'a> {
  /// Constructs a bare `no_std` decoder backed by caller-owned dynamic table
  /// slices.
  #[inline]
  pub fn from_buffers(
    protocol_max_size: u32,
    table_bytes: &'a mut [u8],
    table_meta: &'a mut [EntryMeta],
  ) -> Result<Self, HpackError> {
    let table = DynamicTable::from_buffers(protocol_max_size, table_bytes, table_meta)?;
    Ok(Self {
      table,
      protocol_max_size,
      pending_min_table_size: None,
      max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      scratch: std::vec::Vec::new(),
    })
  }

  /// Sets the decoded header-list size cap (`Σ (name.len() + value.len() + 32)`,
  /// RFC 9113 §6.5.2 / §10.5.1). `None` disables the cap.
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, max: Option<usize>) -> Self {
    self.max_header_list_size = max;
    self
  }

  /// Updates the decoded header-list size cap in place.
  #[inline]
  pub fn set_max_header_list_size(&mut self, max: Option<usize>) {
    self.max_header_list_size = max;
  }

  /// Returns the current decoded header-list size cap (`None` means unlimited).
  #[inline]
  pub const fn max_header_list_size(&self) -> Option<usize> {
    self.max_header_list_size
  }

  /// Returns the negotiated protocol dynamic table size limit
  /// (`SETTINGS_HEADER_TABLE_SIZE`).
  #[inline]
  pub const fn protocol_max_size(&self) -> u32 {
    self.protocol_max_size
  }

  /// Returns a shared reference to the underlying [`DynamicTable`].
  #[inline]
  pub const fn dynamic_table(&self) -> &DynamicTable<'a> {
    &self.table
  }

  /// Records a new acknowledged local `SETTINGS_HEADER_TABLE_SIZE` limit
  /// (RFC 7541 §4.2).
  ///
  /// When `new_max` is below the current active dynamic table maximum size,
  /// requires the peer's next header block to begin with a dynamic table size
  /// update `<= new_max` (tracking the smallest intermediate value across
  /// multiple settings changes per RFC 7541 §4.2).
  #[inline]
  pub fn set_protocol_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    if let Some(limit) = self.table.max_capacity_limit()
      && new_max > limit
    {
      return Err(HpackError::TableCapacityExceeded);
    }
    if new_max < self.table.max_size() {
      self.pending_min_table_size = Some(
        self
          .pending_min_table_size
          .map_or(new_max, |prev| prev.min(new_max)),
      );
    }
    self.protocol_max_size = new_max;
    Ok(())
  }

  /// Decodes a complete HPACK header block without heap allocation using
  /// caller-provided `scratch`, invoking `on_field` for every decoded
  /// [`HeaderField`].
  ///
  /// `scratch` is reused for each header field (it only needs to hold one
  /// Huffman-decoded field or dynamic-indexed name at a time).
  #[inline]
  pub fn decode_into<F>(
    &mut self,
    block: &[u8],
    scratch: &mut [u8],
    on_field: F,
  ) -> Result<(), HpackError>
  where
    F: FnMut(HeaderField<'_>),
  {
    let mut fixed = Scratch::Fixed(scratch);
    decode_core(
      &mut self.table,
      self.protocol_max_size,
      &mut self.pending_min_table_size,
      self.max_header_list_size,
      block,
      &mut fixed,
      on_field,
    )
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
fn account_field_size(
  current: usize,
  name_len: usize,
  val_len: usize,
  limit: Option<usize>,
) -> Result<usize, HpackError> {
  let Some(total) = name_len
    .checked_add(val_len)
    .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
    .and_then(|f| current.checked_add(f))
  else {
    return Err(HpackError::HeaderListTooLarge(usize::MAX));
  };
  if let Some(cap) = limit
    && total > cap
  {
    return Err(HpackError::HeaderListTooLarge(total));
  }
  Ok(total)
}

/// Validates the value string literal without allocating once a valid name
/// already exceeds `max_header_list_size`, ensuring wire truncation or Huffman
/// errors are never masked behind [`HpackError::HeaderListTooLarge`].
#[cold]
#[inline(never)]
fn validate_value_then_overflow(
  rest: &[u8],
  decoded_list_size: usize,
  name_len: usize,
) -> HpackError {
  let (val_huff, raw_val, _) = match split_wire_string(rest) {
    Ok(parts) => parts,
    Err(err) => return err,
  };
  let val_len = if val_huff {
    match huffman::decode(raw_val, &mut []) {
      Ok(n) => n,
      Err(HpackError::Buffer(detail)) => detail.needed(),
      Err(err) => return err,
    }
  } else {
    raw_val.len()
  };
  let total = decoded_list_size
    .saturating_add(ENTRY_OVERHEAD)
    .saturating_add(name_len)
    .saturating_add(val_len);
  HpackError::HeaderListTooLarge(total)
}

fn decode_core<F>(
  table: &mut DynamicTable<'_>,
  protocol_max_size: u32,
  pending_min_table_size: &mut Option<u32>,
  max_header_list_size: Option<usize>,
  block: &[u8],
  scratch: &mut Scratch<'_>,
  mut on_field: F,
) -> Result<(), HpackError>
where
  F: FnMut(HeaderField<'_>),
{
  let mut rest = block;
  let mut seen_header_field = false;
  let mut decoded_list_size: usize = 0;

  while let Some(&first) = rest.first() {
    if (first & 0x80) != 0 {
      // RFC 7541 §6.1: Indexed Header Field Representation (7-bit prefix).
      if pending_min_table_size.is_some() {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      seen_header_field = true;
      let (consumed, idx_u64) = int::decode(rest, 7)?;
      rest = rest
        .get(consumed..)
        .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
      let idx = usize::try_from(idx_u64).map_err(|_| HpackError::InvalidIndex)?;
      let (name, value) = lookup_pair(table, idx)?;
      decoded_list_size = account_field_size(
        decoded_list_size,
        name.len(),
        value.len(),
        max_header_list_size,
      )?;
      on_field(HeaderField::new(name, value));
    } else if (first & 0xe0) == 0x20 {
      // RFC 7541 §6.3: Dynamic Table Size Update (5-bit prefix).
      if seen_header_field {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      let (consumed, new_size_u64) = int::decode(rest, 5)?;
      rest = rest
        .get(consumed..)
        .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
      if new_size_u64 > u64::from(protocol_max_size) {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      let new_size = u32::try_from(new_size_u64).map_err(|_| HpackError::InvalidTableSizeUpdate)?;
      // RFC 9113 §4.3.1 / RFC 7541 §4.2: when a protocol reduction is pending,
      // the very first dynamic table size update MUST satisfy that reduction.
      if let Some(req_min) = *pending_min_table_size
        && new_size > req_min
      {
        return Err(HpackError::InvalidTableSizeUpdate);
      }
      table.set_max_size(new_size)?;
      *pending_min_table_size = None;
    } else {
      // RFC 7541 §6.2: Literal Header Field Representation.
      if pending_min_table_size.is_some() {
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

      let mut scratch_used: usize = 0;
      let (name_src, name_len) = if name_idx_u64 == 0 {
        let (is_huff, raw_name, str_consumed) = split_wire_string(rest)?;
        rest = rest
          .get(str_consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
        if is_huff {
          match scratch.decode_huffman_at(
            0,
            raw_name,
            decoded_list_size,
            0,
            max_header_list_size,
          )? {
            HuffOutcome::Fit(n) => {
              scratch_used = n;
              (NameSrc::Scratch(n), n)
            }
            HuffOutcome::OverBudget(n) => {
              return Err(validate_value_then_overflow(rest, decoded_list_size, n));
            }
          }
        } else {
          (NameSrc::Block(raw_name), raw_name.len())
        }
      } else {
        let idx = usize::try_from(name_idx_u64).map_err(|_| HpackError::InvalidIndex)?;
        if idx <= STATIC_TABLE_LEN {
          let (s_name, _) = static_table::entry(idx).ok_or(HpackError::InvalidIndex)?;
          (NameSrc::Static(s_name), s_name.len())
        } else {
          let (d_name, _) = table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
          let len = d_name.len();
          if mode == LiteralMode::Index {
            // RFC 7541 §4.4: copy referenced dynamic name before inserting so
            // evicting the source entry cannot invalidate the name bytes.
            if let Some(cap) = max_header_list_size
              && decoded_list_size
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(len)
                > cap
            {
              return Err(validate_value_then_overflow(rest, decoded_list_size, len));
            }
            let copied = scratch.copy_at(0, d_name)?;
            scratch_used = copied;
            (NameSrc::Scratch(copied), copied)
          } else {
            (NameSrc::DynamicIndex(idx), len)
          }
        }
      };

      let (val_huff, raw_val, val_consumed) = split_wire_string(rest)?;
      rest = rest
        .get(val_consumed..)
        .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
      let (val_src, val_len) = if val_huff {
        match scratch.decode_huffman_at(
          scratch_used,
          raw_val,
          decoded_list_size,
          name_len,
          max_header_list_size,
        )? {
          HuffOutcome::Fit(n) => (ValSrc::Scratch(scratch_used, n), n),
          HuffOutcome::OverBudget(n) => {
            let total = decoded_list_size
              .saturating_add(ENTRY_OVERHEAD)
              .saturating_add(name_len)
              .saturating_add(n);
            return Err(HpackError::HeaderListTooLarge(total));
          }
        }
      } else {
        (ValSrc::Block(raw_val), raw_val.len())
      };

      decoded_list_size =
        account_field_size(decoded_list_size, name_len, val_len, max_header_list_size)?;

      let scratch_slice = scratch.as_slice();
      let val_slice = match val_src {
        ValSrc::Block(b) => b,
        ValSrc::Scratch(off, len) => {
          scratch_slice
            .get(off..off.saturating_add(len))
            .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
              off.saturating_add(len),
              scratch_slice.len(),
            )))?
        }
      };

      match mode {
        LiteralMode::Index => {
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
          table.insert(name_slice, val_slice)?;
          on_field(HeaderField::new(name_slice, val_slice));
        }
        LiteralMode::WithoutIndex | LiteralMode::NeverIndex => {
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
          on_field(field);
        }
      }
    }
  }

  // RFC 7541 §4.2: a pending reduction MUST have been signaled in this block.
  if pending_min_table_size.is_some() {
    return Err(HpackError::InvalidTableSizeUpdate);
  }

  Ok(())
}
