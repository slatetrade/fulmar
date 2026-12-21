//! Stateful RFC 7541 HPACK push-callback decoder with strict
//! `max_header_list_size` anti-amplification enforcement and RFC 7541 §4.2/§6.3
//! / RFC 9113 §4.3.1 dynamic table size update verification.

use super::{
  DEFAULT_MAX_HEADER_LIST_SIZE, DynamicTable, ENTRY_OVERHEAD, EntryMeta, HeaderField, HpackError,
  huffman, int, max_entries_for_size,
  static_table::{self, STATIC_TABLE_LEN},
};
use crate::{
  DEFAULT_HEADER_TABLE_SIZE,
  error::{BufferTooSmallDetail, TruncatedDetail},
};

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

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug, Copy, Clone)]
enum NameReplay<'b> {
  Static(&'static [u8]),
  Raw(&'b [u8]),
  Huffman(&'b [u8], usize),
  Dynamic(usize, usize),
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug, Copy, Clone)]
enum ValReplay<'b> {
  Raw(&'b [u8]),
  Huffman(&'b [u8], usize),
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

enum Scratch<'s> {
  Fixed {
    buf: &'s mut [u8],
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    idle_heap: Option<&'s mut std::vec::Vec<u8>>,
  },
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Growable(&'s mut std::vec::Vec<u8>),
}

impl<'s> Scratch<'s> {
  #[cfg(any(
    test,
    not(any(feature = "alloc", feature = "std", feature = "no-atomic"))
  ))]
  #[inline]
  const fn fixed(buf: &'s mut [u8]) -> Self {
    Self::Fixed {
      buf,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      idle_heap: None,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn fixed_with_idle(buf: &'s mut [u8], idle_heap: &'s mut std::vec::Vec<u8>) -> Self {
    Self::Fixed {
      buf,
      idle_heap: Some(idle_heap),
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn is_growable(&self) -> bool {
    matches!(self, Self::Growable(_))
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Fixed { buf, .. } => buf,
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
      Self::Fixed { buf, .. } => {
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
        if let Err(err) = super::try_resize_exact(vec, needed, 0) {
          if offset == 0 && vec.capacity() > 0 && needed > vec.capacity() {
            **vec = std::vec::Vec::new();
            super::try_resize_exact(vec, needed, 0)?;
          } else {
            return Err(err);
          }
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
  /// When `exact_growth` is `true` (used for incremental-indexing fields whose
  /// scratch competes with dynamic-table insertion), fresh or growing scratch
  /// is sized to the exact validated decoded length instead of reserving a
  /// speculative 2x wire-length estimate.
  ///
  /// Returns [`HuffOutcome::OverBudget`] when a valid Huffman string exceeds
  /// `max_header_list_size` (or overflows `usize` accounting), and
  /// [`HuffOutcome::ScratchTooSmall`] when fixed or growable scratch cannot
  /// hold a valid Huffman string within budget, so callers can finish
  /// validating any trailing value wire framing before returning an error.
  fn decode_huffman_at(
    &mut self,
    offset: usize,
    raw: &[u8],
    decoded_list_size: usize,
    already_field_bytes: usize,
    max_header_list_size: Option<usize>,
    exact_growth: bool,
  ) -> Result<HuffOutcome, HpackError> {
    match self {
      Self::Fixed { buf, .. } => {
        let _ = exact_growth;
        let have = buf.len();
        let tail = buf.get_mut(offset..).unwrap_or(&mut []);
        match huffman::decode(raw, tail) {
          Ok(n) => {
            if account_field_size(
              decoded_list_size,
              already_field_bytes,
              n,
              max_header_list_size,
            )
            .is_err()
            {
              return Ok(HuffOutcome::OverBudget(n));
            }
            Ok(HuffOutcome::Fit(n))
          }
          Err(HpackError::Buffer(detail)) => {
            let decoded_len = detail.needed();
            if account_field_size(
              decoded_list_size,
              already_field_bytes,
              decoded_len,
              max_header_list_size,
            )
            .is_err()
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
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Growable(vec) => {
        // If the field already overflows the header-list limit even at zero
        // decoded octets, validate Huffman framing without allocating.
        if account_field_size(
          decoded_list_size,
          already_field_bytes,
          0,
          max_header_list_size,
        )
        .is_err()
        {
          return classify_unwritten_huffman(
            raw,
            offset,
            vec.capacity(),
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

        // When existing scratch already has reusable capacity past `offset` and
        // the conservative estimate exceeds it, decode directly into existing
        // storage first (zero allocation) so strings that actually fit never
        // trigger speculative growth (important on bump/constrained allocators).
        if vec.capacity() > offset && maybe_target.is_none_or(|t| t > vec.capacity()) {
          let existing_cap = vec.capacity();
          if vec.len() < existing_cap {
            vec.resize(existing_cap, 0);
          }
          if let Some(existing_slice) = vec.get_mut(offset..existing_cap) {
            match huffman::decode(raw, existing_slice) {
              Ok(n) => {
                if account_field_size(
                  decoded_list_size,
                  already_field_bytes,
                  n,
                  max_header_list_size,
                )
                .is_err()
                {
                  return Ok(HuffOutcome::OverBudget(n));
                }
                return Ok(HuffOutcome::Fit(n));
              }
              Err(HpackError::Buffer(detail)) => {
                let decoded_len = detail.needed();
                if account_field_size(
                  decoded_list_size,
                  already_field_bytes,
                  decoded_len,
                  max_header_list_size,
                )
                .is_err()
                {
                  return Ok(HuffOutcome::OverBudget(decoded_len));
                }
                let Some(exact_end) = offset.checked_add(decoded_len) else {
                  return Ok(HuffOutcome::ScratchTooSmall {
                    decoded_len,
                    needed_scratch: usize::MAX,
                    have_scratch: existing_cap,
                  });
                };
                let grow_res = if exact_growth {
                  super::try_resize_exact(vec, exact_end, 0)
                } else {
                  super::try_resize_amortized(vec, exact_end, 0)
                };
                if grow_res.is_err() {
                  if offset == 0 {
                    **vec = std::vec::Vec::new();
                    if super::try_resize_exact(vec, exact_end, 0).is_err() {
                      return Ok(HuffOutcome::ScratchTooSmall {
                        decoded_len,
                        needed_scratch: exact_end,
                        have_scratch: 0,
                      });
                    }
                  } else {
                    return Ok(HuffOutcome::ScratchTooSmall {
                      decoded_len,
                      needed_scratch: exact_end,
                      have_scratch: existing_cap,
                    });
                  }
                }
                if let Some(slice) = vec.get_mut(offset..exact_end) {
                  let n = huffman::decode(raw, slice)?;
                  return Ok(HuffOutcome::Fit(n));
                }
                return Ok(HuffOutcome::ScratchTooSmall {
                  decoded_len,
                  needed_scratch: exact_end,
                  have_scratch: vec.capacity(),
                });
              }
              Err(err) => return Err(err),
            }
          }
        }

        // For incremental-indexing fields requiring fresh or larger scratch,
        // compute the exact validated decoded length before allocating so
        // speculative 2x scratch never starves dynamic-table insertion on a
        // non-reclaiming bump heap.
        if exact_growth && maybe_target.is_none_or(|t| t > vec.capacity()) {
          let outcome = classify_unwritten_huffman(
            raw,
            offset,
            vec.capacity(),
            decoded_list_size,
            already_field_bytes,
            max_header_list_size,
          )?;
          if let HuffOutcome::ScratchTooSmall { decoded_len, .. } = outcome
            && let Some(exact_end) = offset.checked_add(decoded_len)
          {
            let mut resized = super::try_resize_exact(vec, exact_end, 0).is_ok();
            if !resized && offset == 0 && vec.capacity() > 0 && exact_end > vec.capacity() {
              **vec = std::vec::Vec::new();
              resized = super::try_resize_exact(vec, exact_end, 0).is_ok();
            }
            if resized && let Some(slice) = vec.get_mut(offset..exact_end) {
              let n = huffman::decode(raw, slice)?;
              return Ok(HuffOutcome::Fit(n));
            }
          }
          return Ok(outcome);
        }

        let reserved_target = match maybe_target {
          Some(target_end) if super::try_resize_amortized(vec, target_end, 0).is_ok() => {
            Some(target_end)
          }
          _ => None,
        };

        let Some(target_end) = reserved_target else {
          // Conservative reservation failed or overflowed: validate wire
          // Huffman and check exact decoded length without allocating first so
          // wire errors and header-list limits always win over `Buffer`.
          let outcome = classify_unwritten_huffman(
            raw,
            offset,
            vec.capacity(),
            decoded_list_size,
            already_field_bytes,
            max_header_list_size,
          )?;
          if let HuffOutcome::ScratchTooSmall { decoded_len, .. } = outcome
            && let Some(exact_end) = offset.checked_add(decoded_len)
          {
            let fits_existing = exact_end <= vec.capacity();
            let drop_stale = offset == 0 && vec.capacity() > 0 && !fits_existing;
            if fits_existing || drop_stale || maybe_target.is_none_or(|t| exact_end < t) {
              if drop_stale {
                **vec = std::vec::Vec::new();
              }
              if super::try_resize_exact(vec, exact_end, 0).is_ok()
                && let Some(slice) = vec.get_mut(offset..exact_end)
              {
                let n = huffman::decode(raw, slice)?;
                return Ok(HuffOutcome::Fit(n));
              }
            }
          }
          return Ok(outcome);
        };

        let have = vec.len();
        let Some(slice) = vec.get_mut(offset..target_end) else {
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
            if account_field_size(
              decoded_list_size,
              already_field_bytes,
              n,
              max_header_list_size,
            )
            .is_err()
            {
              return Ok(HuffOutcome::OverBudget(n));
            }
            Ok(HuffOutcome::Fit(n))
          }
          Err(HpackError::Buffer(detail)) => {
            let decoded_len = detail.needed();
            if account_field_size(
              decoded_list_size,
              already_field_bytes,
              decoded_len,
              max_header_list_size,
            )
            .is_err()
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
  let decoded_len = match huffman::decode(raw, &mut []) {
    Ok(n) => n,
    Err(HpackError::Buffer(detail)) => detail.needed(),
    Err(err) => return Err(err),
  };
  if account_field_size(
    decoded_list_size,
    already_field_bytes,
    decoded_len,
    max_header_list_size,
  )
  .is_err()
  {
    return Ok(HuffOutcome::OverBudget(decoded_len));
  }
  Ok(HuffOutcome::ScratchTooSmall {
    decoded_len,
    needed_scratch: offset.saturating_add(decoded_len),
    have_scratch,
  })
}

#[derive(Debug)]
struct DecoderCore<'a> {
  table: DynamicTable<'a>,
  wire_table_size: u32,
  protocol_max_size: u32,
  pending_min_table_size: Option<u32>,
  max_header_list_size: Option<usize>,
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
/// Any `Err(HpackError)` returned from [`decode_into`] (or `decode` on heap
/// tiers) stops before the end of the header block; per RFC 9113 §4.3 the
/// connection MUST be closed rather than reusing the decoder.
///
/// [`decode_into`]: Decoder::decode_into
#[derive(Debug)]
pub struct Decoder<'a> {
  core: DecoderCore<'a>,
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  scratch: std::vec::Vec<u8>,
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
        },
        scratch: std::vec::Vec::new(),
      }
    }
  }

  impl Decoder<'_> {
    /// Decodes a complete HPACK header block using the decoder's reusable
    /// internal scratch buffer, invoking `on_field` for every decoded
    /// [`HeaderField`].
    #[inline]
    pub fn decode<F>(&mut self, block: &[u8], on_field: F) -> Result<(), HpackError>
    where
      F: FnMut(HeaderField<'_>),
    {
      let mut scratch = Scratch::Growable(&mut self.scratch);
      self.core.decode(block, &mut scratch, on_field)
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
  #[inline]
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
    let table = DynamicTable::from_buffers(initial_table_max, table_bytes, table_meta)?;
    Ok(Self {
      core: DecoderCore {
        table,
        wire_table_size: DEFAULT_HEADER_TABLE_SIZE,
        protocol_max_size,
        pending_min_table_size: pending_min,
        max_header_list_size: Some(DEFAULT_MAX_HEADER_LIST_SIZE),
      },
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      scratch: std::vec::Vec::new(),
    })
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
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    let mut fixed = Scratch::fixed_with_idle(scratch, &mut self.scratch);
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    let mut fixed = Scratch::fixed(scratch);
    self.core.decode(block, &mut fixed, on_field)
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
/// already exceeds `max_header_list_size` or fixed scratch capacity, ensuring
/// wire truncation, Huffman errors, and header-list limits always take
/// precedence over [`HpackError::Buffer`].
#[cold]
#[inline(never)]
fn validate_value_then_error(
  rest: &[u8],
  decoded_list_size: usize,
  name_len: usize,
  max_header_list_size: Option<usize>,
  scratch_short: Option<(usize, usize)>,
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
  if let Err(err) = account_field_size(decoded_list_size, name_len, val_len, max_header_list_size) {
    return err;
  }
  if let Some((needed_name_scratch, have_scratch)) = scratch_short {
    let total_scratch = if val_huff {
      needed_name_scratch.saturating_add(val_len)
    } else {
      needed_name_scratch
    };
    return HpackError::Buffer(BufferTooSmallDetail::new(total_scratch, have_scratch));
  }
  let total = decoded_list_size
    .saturating_add(ENTRY_OVERHEAD)
    .saturating_add(name_len)
    .saturating_add(val_len);
  HpackError::HeaderListTooLarge(total)
}

impl DecoderCore<'_> {
  fn decode<F>(
    &mut self,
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
        decoded_list_size = account_field_size(
          decoded_list_size,
          name.len(),
          value.len(),
          self.max_header_list_size,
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
        self.table.set_max_size(new_size)?;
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

        let mut scratch_used: usize = 0;
        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        let name_replay;
        let (name_src, name_len) = if name_idx_u64 == 0 {
          let (is_huff, raw_name, str_consumed) = split_wire_string(rest)?;
          rest = rest
            .get(str_consumed..)
            .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
          if is_huff {
            let exact_growth = mode == LiteralMode::Index;
            #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
            if rest.first().is_some_and(|&b| (b & 0x80) != 0)
              && let Scratch::Growable(vec) = scratch
            {
              match classify_unwritten_huffman(
                raw_name,
                0,
                vec.capacity(),
                decoded_list_size,
                0,
                self.max_header_list_size,
              )? {
                HuffOutcome::OverBudget(n) => {
                  return Err(validate_value_then_error(
                    rest,
                    decoded_list_size,
                    n,
                    self.max_header_list_size,
                    None,
                  ));
                }
                HuffOutcome::ScratchTooSmall { decoded_len, .. }
                | HuffOutcome::Fit(decoded_len) => {
                  self.presize_combined_scratch(vec, decoded_len, rest, decoded_list_size)?;
                }
              }
            }
            let huff_outcome = scratch.decode_huffman_at(
              0,
              raw_name,
              decoded_list_size,
              0,
              self.max_header_list_size,
              exact_growth,
            )?;
            #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
            let huff_outcome = if matches!(huff_outcome, HuffOutcome::ScratchTooSmall { .. })
              && scratch.is_growable()
            {
              self.table.reclaim_slack();
              scratch.decode_huffman_at(
                0,
                raw_name,
                decoded_list_size,
                0,
                self.max_header_list_size,
                exact_growth,
              )?
            } else {
              huff_outcome
            };
            match huff_outcome {
              HuffOutcome::Fit(n) => {
                scratch_used = n;
                #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
                {
                  name_replay = NameReplay::Huffman(raw_name, n);
                }
                (NameSrc::Scratch(n), n)
              }
              HuffOutcome::OverBudget(n) => {
                return Err(validate_value_then_error(
                  rest,
                  decoded_list_size,
                  n,
                  self.max_header_list_size,
                  None,
                ));
              }
              HuffOutcome::ScratchTooSmall {
                decoded_len,
                needed_scratch,
                have_scratch,
              } => {
                return Err(validate_value_then_error(
                  rest,
                  decoded_list_size,
                  decoded_len,
                  self.max_header_list_size,
                  Some((needed_scratch, have_scratch)),
                ));
              }
            }
          } else {
            #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
            {
              name_replay = NameReplay::Raw(raw_name);
            }
            (NameSrc::Block(raw_name), raw_name.len())
          }
        } else {
          let idx = usize::try_from(name_idx_u64).map_err(|_| HpackError::InvalidIndex)?;
          if idx <= STATIC_TABLE_LEN {
            let (s_name, _) = static_table::entry(idx).ok_or(HpackError::InvalidIndex)?;
            #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
            {
              name_replay = NameReplay::Static(s_name);
            }
            (NameSrc::Static(s_name), s_name.len())
          } else {
            let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
            let len = d_name.len();
            if mode == LiteralMode::Index {
              // RFC 7541 §4.4: copy referenced dynamic name before inserting so
              // evicting the source entry cannot invalidate the name bytes.
              if account_field_size(decoded_list_size, len, 0, self.max_header_list_size).is_err() {
                return Err(validate_value_then_error(
                  rest,
                  decoded_list_size,
                  len,
                  self.max_header_list_size,
                  None,
                ));
              }
              #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
              if rest.first().is_some_and(|&b| (b & 0x80) != 0)
                && let Scratch::Growable(vec) = scratch
              {
                self.presize_combined_scratch(vec, len, rest, decoded_list_size)?;
              }
              let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
              let copy_res = scratch.copy_at(0, d_name);
              #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
              let copy_res =
                if matches!(copy_res, Err(HpackError::Buffer(_))) && scratch.is_growable() {
                  self.table.reclaim_slack();
                  let (d_name_retry, _) =
                    self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
                  scratch.copy_at(0, d_name_retry)
                } else {
                  copy_res
                };
              match copy_res {
                Ok(copied) => {
                  scratch_used = copied;
                  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
                  {
                    name_replay = NameReplay::Dynamic(idx, copied);
                  }
                  (NameSrc::Scratch(copied), copied)
                }
                Err(HpackError::Buffer(detail)) => {
                  return Err(validate_value_then_error(
                    rest,
                    decoded_list_size,
                    len,
                    self.max_header_list_size,
                    Some((detail.needed(), detail.have())),
                  ));
                }
                Err(err) => return Err(err),
              }
            } else {
              #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
              {
                name_replay = NameReplay::Dynamic(idx, len);
              }
              (NameSrc::DynamicIndex(idx), len)
            }
          }
        };

        let (val_huff, raw_val, val_consumed) = split_wire_string(rest)?;
        rest = rest
          .get(val_consumed..)
          .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        let val_replay;
        let (val_src, val_len) = if val_huff {
          let exact_growth = mode == LiteralMode::Index;
          let val_outcome = scratch.decode_huffman_at(
            scratch_used,
            raw_val,
            decoded_list_size,
            name_len,
            self.max_header_list_size,
            exact_growth,
          )?;
          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          let val_outcome = if matches!(val_outcome, HuffOutcome::ScratchTooSmall { .. })
            && scratch.is_growable()
          {
            self.table.reclaim_slack();
            let retry = scratch.decode_huffman_at(
              scratch_used,
              raw_val,
              decoded_list_size,
              name_len,
              self.max_header_list_size,
              exact_growth,
            )?;
            if let HuffOutcome::ScratchTooSmall { decoded_len, .. } = retry
              && scratch_used > 0
              && let Scratch::Growable(vec) = scratch
            {
              // Releasing the replayable name allocation frees its bytes
              // before allocating one exact combined scratch buffer under
              // allocate-copy-free allocators.
              self.replay_name_and_huffman_value(
                vec,
                name_replay,
                scratch_used,
                raw_val,
                decoded_len,
              )?
            } else {
              retry
            }
          } else {
            val_outcome
          };
          match val_outcome {
            HuffOutcome::Fit(n) => {
              #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
              {
                val_replay = ValReplay::Huffman(raw_val, n);
              }
              (ValSrc::Scratch(scratch_used, n), n)
            }
            HuffOutcome::OverBudget(n) => {
              let total = decoded_list_size
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(name_len)
                .saturating_add(n);
              return Err(HpackError::HeaderListTooLarge(total));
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
          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          {
            val_replay = ValReplay::Raw(raw_val);
          }
          (ValSrc::Block(raw_val), raw_val.len())
        };

        decoded_list_size = account_field_size(
          decoded_list_size,
          name_len,
          val_len,
          self.max_header_list_size,
        )?;

        match mode {
          LiteralMode::Index => {
            let insert_res = {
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
                  NameSrc::DynamicIndex(_) => return Err(HpackError::InvalidIndex),
                };
              match self.table.insert(name_slice, val_slice) {
                Ok(()) => {
                  on_field(HeaderField::new(name_slice, val_slice));
                  Ok(())
                }
                Err(err) => Err(err),
              }
            };
            #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
            if let Err(HpackError::TableCapacityExceeded) = insert_res {
              match scratch {
                Scratch::Growable(vec) => {
                  if self.retry_index_with_exact_scratch(
                    vec,
                    name_replay,
                    val_replay,
                    &mut on_field,
                  )? {
                    continue;
                  }
                }
                Scratch::Fixed {
                  buf,
                  idle_heap: Some(idle),
                } if idle.capacity() > 0 => {
                  **idle = std::vec::Vec::new();
                  self.table.reclaim_slack();
                  let scratch_slice: &[u8] = buf;
                  let val_slice = match val_src {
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
                    NameSrc::Scratch(len) => scratch_slice.get(..len).ok_or(HpackError::Buffer(
                      BufferTooSmallDetail::new(len, scratch_slice.len()),
                    ))?,
                    NameSrc::DynamicIndex(_) => return Err(HpackError::InvalidIndex),
                  };
                  self.table.insert(name_slice, val_slice)?;
                  on_field(HeaderField::new(name_slice, val_slice));
                  continue;
                }
                Scratch::Fixed { .. } => {}
              }
            }
            insert_res?;
          }
          LiteralMode::WithoutIndex | LiteralMode::NeverIndex => {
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

    // RFC 7541 §4.2: a pending reduction MUST have been signaled in this block.
    if self.pending_min_table_size.is_some() {
      return Err(HpackError::InvalidTableSizeUpdate);
    }

    Ok(())
  }

  /// Pre-sizes growable scratch once for any literal field whose name needs
  /// `name_scratch` bytes and whose value is Huffman-coded.
  ///
  /// Avoids wasting an intermediate name-only scratch allocation on bump heaps
  /// across all literal modes (`Index`, `WithoutIndex`, `NeverIndex`) and lets
  /// stale scratch plus table slack be reclaimed together before allocating the
  /// combined buffer on allocate-copy-free heaps, while preserving existing
  /// scratch capacity when it already fits.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn presize_combined_scratch(
    &mut self,
    vec: &mut std::vec::Vec<u8>,
    name_scratch: usize,
    rest: &[u8],
    decoded_list_size: usize,
  ) -> Result<(), HpackError> {
    let (val_huff, raw_val, _) = split_wire_string(rest)?;
    if !val_huff {
      return Ok(());
    }
    let val_len = match huffman::decode(raw_val, &mut []) {
      Ok(n) => n,
      Err(HpackError::Buffer(detail)) => detail.needed(),
      Err(err) => return Err(err),
    };
    let _ = account_field_size(
      decoded_list_size,
      name_scratch,
      val_len,
      self.max_header_list_size,
    )?;
    let Some(exact_total) = name_scratch.checked_add(val_len) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(
        usize::MAX,
        vec.capacity(),
      )));
    };
    if exact_total <= vec.capacity() {
      return Ok(());
    }
    if super::try_resize_exact(vec, exact_total, 0).is_err() {
      *vec = std::vec::Vec::new();
      self.table.reclaim_slack();
      super::try_resize_exact(vec, exact_total, 0)?;
    }
    Ok(())
  }

  /// Releases the current scratch buffer holding a replayable name prefix,
  /// reclaims dynamic-table slack now that scratch is empty, allocates one
  /// exact buffer sized for `name_scratch + decoded_val_len`, replays the name,
  /// and decodes the already-validated Huffman value into it.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cold]
  #[inline(never)]
  fn replay_name_and_huffman_value(
    &mut self,
    vec: &mut std::vec::Vec<u8>,
    name_replay: NameReplay<'_>,
    name_scratch: usize,
    raw_val: &[u8],
    decoded_val_len: usize,
  ) -> Result<HuffOutcome, HpackError> {
    let Some(exact_total) = name_scratch.checked_add(decoded_val_len) else {
      return Ok(HuffOutcome::ScratchTooSmall {
        decoded_len: decoded_val_len,
        needed_scratch: usize::MAX,
        have_scratch: vec.capacity(),
      });
    };
    if vec.capacity() < exact_total {
      *vec = std::vec::Vec::new();
      self.table.reclaim_slack();
    }
    if super::try_resize_exact(vec, exact_total, 0).is_err() {
      return Ok(HuffOutcome::ScratchTooSmall {
        decoded_len: decoded_val_len,
        needed_scratch: exact_total,
        have_scratch: vec.capacity(),
      });
    }
    match name_replay {
      NameReplay::Huffman(raw_n, n) => {
        let have = vec.len();
        let dst = vec
          .get_mut(..n)
          .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(n, have)))?;
        let decoded_n = huffman::decode(raw_n, dst)?;
        if decoded_n != n {
          return Err(HpackError::HuffmanPadding);
        }
      }
      NameReplay::Dynamic(idx, n) => {
        let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
        let have = vec.len();
        let dst = vec
          .get_mut(..n)
          .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(n, have)))?;
        if d_name.len() != dst.len() {
          return Err(HpackError::InvalidIndex);
        }
        dst.copy_from_slice(d_name);
      }
      NameReplay::Static(_) | NameReplay::Raw(_) => {}
    }
    let have = vec.len();
    let val_dst = vec
      .get_mut(name_scratch..exact_total)
      .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
        exact_total,
        have,
      )))?;
    let n = huffman::decode(raw_val, val_dst)?;
    Ok(HuffOutcome::Fit(n))
  }

  /// Releases scratch capacity, reclaims table slack, reserves minimum table
  /// storage from the decoded field lengths FIRST (while scratch is empty so
  /// table reallocation does not compete with live scratch), then rebuilds
  /// exact scratch, replays the field, inserts it, and invokes `on_field` once.
  ///
  /// Returns `Ok(true)` if the retry succeeded and invoked `on_field`,
  /// `Ok(false)` if `vec` had no live allocation to release, or `Err(err)` if
  /// table-first recovery still failed.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cold]
  #[inline(never)]
  fn retry_index_with_exact_scratch<F>(
    &mut self,
    vec: &mut std::vec::Vec<u8>,
    name_replay: NameReplay<'_>,
    val_replay: ValReplay<'_>,
    on_field: &mut F,
  ) -> Result<bool, HpackError>
  where
    F: FnMut(HeaderField<'_>),
  {
    if vec.capacity() == 0 {
      return Ok(false);
    }
    let name_len = match name_replay {
      NameReplay::Static(s) | NameReplay::Raw(s) => s.len(),
      NameReplay::Huffman(_, n) | NameReplay::Dynamic(_, n) => n,
    };
    let val_len = match val_replay {
      ValReplay::Raw(s) => s.len(),
      ValReplay::Huffman(_, n) => n,
    };
    let name_scratch = match name_replay {
      NameReplay::Huffman(_, n) | NameReplay::Dynamic(_, n) => n,
      NameReplay::Static(_) | NameReplay::Raw(_) => 0,
    };
    let val_scratch = match val_replay {
      ValReplay::Huffman(_, n) => n,
      ValReplay::Raw(_) => 0,
    };
    let exact_scratch = name_scratch.saturating_add(val_scratch);
    *vec = std::vec::Vec::new();
    self.table.reclaim_slack();
    self.table.reserve_min_for_lengths(name_len, val_len)?;
    if exact_scratch > 0 {
      if super::try_resize_exact(vec, exact_scratch, 0).is_err() {
        self.table.release_if_empty();
        return Err(HpackError::TableCapacityExceeded);
      }
      match name_replay {
        NameReplay::Huffman(raw_n, n) => {
          let have = vec.len();
          let dst = vec
            .get_mut(..n)
            .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(n, have)))?;
          let decoded_n = huffman::decode(raw_n, dst)?;
          if decoded_n != n {
            return Err(HpackError::HuffmanPadding);
          }
        }
        NameReplay::Dynamic(idx, n) => {
          let (d_name, _) = self.table.get_hpack(idx).ok_or(HpackError::InvalidIndex)?;
          let have = vec.len();
          let dst = vec
            .get_mut(..n)
            .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(n, have)))?;
          if d_name.len() != dst.len() {
            return Err(HpackError::InvalidIndex);
          }
          dst.copy_from_slice(d_name);
        }
        NameReplay::Static(_) | NameReplay::Raw(_) => {}
      }
      if let ValReplay::Huffman(raw_v, vlen) = val_replay {
        let have = vec.len();
        let dst = vec
          .get_mut(name_scratch..exact_scratch)
          .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
            exact_scratch,
            have,
          )))?;
        let decoded_v = huffman::decode(raw_v, dst)?;
        if decoded_v != vlen {
          return Err(HpackError::HuffmanPadding);
        }
      }
    }
    let s = vec.as_slice();
    let name_slice = match name_replay {
      NameReplay::Static(st) => st,
      NameReplay::Raw(b) => b,
      NameReplay::Huffman(_, n) | NameReplay::Dynamic(_, n) => s
        .get(..n)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(n, s.len())))?,
    };
    let val_slice = match val_replay {
      ValReplay::Raw(b) => b,
      ValReplay::Huffman(_, _) => s
        .get(name_scratch..exact_scratch)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          exact_scratch,
          s.len(),
        )))?,
    };
    self.table.insert(name_slice, val_slice)?;
    on_field(HeaderField::new(name_slice, val_slice));
    Ok(true)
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
  let r0 = Scratch::fixed(&mut empty).decode_huffman_at(
    0,
    raw,
    decoded_list_size,
    already_field_bytes,
    max_header_list_size,
    false,
  );
  let r1 = Scratch::fixed(&mut one).decode_huffman_at(
    0,
    raw,
    decoded_list_size,
    already_field_bytes,
    max_header_list_size,
    false,
  );
  let fixed_ok =
    matches!(r0, Ok(HuffOutcome::OverBudget(1))) && matches!(r1, Ok(HuffOutcome::OverBudget(1)));
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  let heap_ok = {
    let mut v = std::vec::Vec::new();
    let rh = Scratch::Growable(&mut v).decode_huffman_at(
      0,
      raw,
      decoded_list_size,
      already_field_bytes,
      max_header_list_size,
      false,
    );
    let rh_exact = Scratch::Growable(&mut v).decode_huffman_at(
      0,
      raw,
      decoded_list_size,
      already_field_bytes,
      max_header_list_size,
      true,
    );
    matches!(rh, Ok(HuffOutcome::OverBudget(1)))
      && matches!(rh_exact, Ok(HuffOutcome::OverBudget(1)))
      && v.capacity() == 0
  };
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  let heap_ok = true;
  fixed_ok && heap_ok
}
