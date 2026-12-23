//! Stateful RFC 7541 HPACK encoder with atomic per-field buffer checks,
//! indexing policies, Huffman mode selection, and RFC 7541 §4.2 dynamic table
//! size update emission.

use core::fmt;

use super::{
  DynamicTable, ENTRY_OVERHEAD, EntryMeta, HpackError, HuffmanMode, IndexingPolicy, huffman, int,
  max_entries_for_size, static_table,
  table::{DynamicLookup, validate_buffers},
};
use crate::{DEFAULT_HEADER_TABLE_SIZE, error::BufferTooSmallDetail};

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum EncodedFieldPlan {
  Indexed(usize),
  Literal {
    prefix_bits: u32,
    prefix_flags: u8,
    name_index: usize,
    insert: bool,
  },
}

/// Stateful RFC 7541 HPACK header-block encoder.
///
/// Every slice-writing method ([`encode_field`] and
/// [`flush_table_size_updates`]) pre-computes the exact encoded wire length
/// before mutating either the destination slice or the encoder's internal
/// dynamic table state, so an undersized destination buffer leaves both the
/// caller's slice and the HPACK context completely unchanged.
///
/// If a multi-field `encode_block` call fails mid-block after earlier fields
/// mutated the dynamic table or pending size updates, the destination vector
/// is rolled back to its original length and the encoder is marked invalidated
/// ([`is_invalidated`]), rejecting all subsequent encoding calls with
/// [`HpackError::EncoderInvalidated`] so unsent dynamic table mutations can
/// never desynchronize the peer.
///
/// [`encode_field`]: Encoder::encode_field
/// [`flush_table_size_updates`]: Encoder::flush_table_size_updates
/// [`is_invalidated`]: Encoder::is_invalidated
pub struct Encoder<'a> {
  table: DynamicTable<'a>,
  huffman: HuffmanMode,
  peer_max_table_size: u32,
  desired_table_size: u32,
  target_table_size: u32,
  pending_min_update: Option<u32>,
  pending_final_update: Option<u32>,
  invalidated: bool,
}

impl fmt::Debug for Encoder<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Encoder")
      .field("table", &self.table)
      .field("huffman", &self.huffman)
      .field("peer_max_table_size", &self.peer_max_table_size)
      .field("desired_table_size", &self.desired_table_size)
      .field("target_table_size", &self.target_table_size)
      .field("invalidated", &self.invalidated)
      .finish_non_exhaustive()
  }
}

impl Encoder<'static> {
  /// Constructs an encoder with dynamic indexing disabled (`target == 0`)
  /// using zero backing memory.
  ///
  /// Tracks the RFC 9113 §6.5.2 initial HTTP/2 peer table limit (`4_096`) and
  /// queues an initial `0`-octet dynamic table size update (`0x20`) on the
  /// first emitted header block so a peer initialized at `4_096` (including one
  /// that reduces `SETTINGS_HEADER_TABLE_SIZE` from `4_096` to `0`) receives a
  /// compliant RFC 9113 §4.3.1 size update.
  #[inline]
  pub const fn disabled() -> Self {
    Self {
      table: DynamicTable::disabled(),
      huffman: HuffmanMode::Auto,
      peer_max_table_size: DEFAULT_HEADER_TABLE_SIZE,
      desired_table_size: 0,
      target_table_size: 0,
      pending_min_update: Some(0),
      pending_final_update: None,
      invalidated: false,
    }
  }
}

cfg_heap! {
  impl Encoder<'static> {
    /// Constructs a lazily heap-backed encoder desiring up to `max_table_size`
    /// octets.
    ///
    /// Per RFC 9113 §6.5.2 and RFC 7541 §4.2, the peer's initial
    /// `SETTINGS_HEADER_TABLE_SIZE` limit is `4_096`:
    /// - If `max_table_size < 4_096`, queues an initial size update on the
    ///   first emitted header block.
    /// - If `max_table_size > 4_096`, clamps the active table size to `4_096`
    ///   until [`set_peer_max_table_size`] raises the peer limit.
    ///
    /// [`set_peer_max_table_size`]: Encoder::set_peer_max_table_size
    #[inline]
    pub const fn new(max_table_size: u32) -> Self {
      let active = if max_table_size < DEFAULT_HEADER_TABLE_SIZE {
        max_table_size
      } else {
        DEFAULT_HEADER_TABLE_SIZE
      };
      let pending = if active < DEFAULT_HEADER_TABLE_SIZE {
        Some(active)
      } else {
        None
      };
      Self {
        table: DynamicTable::new(active),
        huffman: HuffmanMode::Auto,
        peer_max_table_size: DEFAULT_HEADER_TABLE_SIZE,
        desired_table_size: max_table_size,
        target_table_size: active,
        pending_min_update: pending,
        pending_final_update: None,
        invalidated: false,
      }
    }
  }

  impl Encoder<'_> {
    /// Appends any pending RFC 7541 §4.2 dynamic table size updates followed
    /// by one encoded header field to `out`.
    ///
    /// If you abandon a partially encoded header block without sending it, call
    /// [`Encoder::invalidate`] so unsent dynamic-table mutations cannot
    /// desynchronize the peer.
    #[inline]
    pub fn encode_field_vec(
      &mut self,
      name: &[u8],
      value: &[u8],
      policy: IndexingPolicy,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<usize, HpackError> {
      self
        .encode_field_vec_tracked(name, value, policy, out)
        .map(|(written, _)| written)
    }

    /// Internal twin of [`Encoder::encode_field_vec`] that also reports whether
    /// this field mutated encoder compression state (inserted into the dynamic
    /// table or consumed pending size updates).
    #[inline]
    pub(super) fn encode_field_vec_tracked(
      &mut self,
      name: &[u8],
      value: &[u8],
      policy: IndexingPolicy,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(usize, bool), HpackError> {
      if self.invalidated {
        return Err(HpackError::EncoderInvalidated);
      }
      let had_pending = self.pending_min_update.is_some() || self.pending_final_update.is_some();
      let plan = self.plan_field(name, value, policy);
      let did_insert = matches!(plan, EncodedFieldPlan::Literal { insert: true, .. });
      let needed = self.planned_wire_len(name, value, plan)?;
      let start = out.len();
      let end = start
        .checked_add(needed)
        .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
          usize::MAX,
          start,
        )))?;
      // Fast path: when this field inserts into the dynamic table and `out`
      // needs to grow, secure minimum table storage BEFORE attempting amortized
      // `out` growth so speculative output doubling cannot starve the table.
      // If EITHER initial table reservation or output growth fails, route
      // through unified exact recovery (trimming `out` to `start`, reclaiming
      // table slack, and trying both table-first and out-first exact orders).
      if did_insert && end > out.capacity() {
        let fast_ok = self.table.reserve_min_for_insert(name, value).is_ok()
          && super::try_resize_amortized(out, end, 0).is_ok();
        if !fast_ok {
          self.recover_insert_and_output(name, value, start, end, out)?;
        }
      } else {
        self.grow_output_only(start, end, out)?;
      }
      let have = out.len();
      let Some(dst) = out.get_mut(start..end) else {
        out.truncate(start);
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(end, have)));
      };
      match self.write_planned::<false>(name, value, plan, needed, dst) {
        Ok(written) => {
          out.truncate(start.saturating_add(written));
          Ok((written, did_insert || had_pending))
        }
        Err(HpackError::TableCapacityExceeded) if did_insert && !self.invalidated => {
          // `out` may hold dispensable excess capacity (`cap > start`, even
          // when `cap >= end`) that starved table insertion: trim `out` to its
          // live prefix `start`, reclaim table slack, coordinate exact
          // minimums in peak-minimizing order, and retry once.
          self.recover_insert_and_output(name, value, start, end, out)?;
          let retry_have = out.len();
          let Some(retry_dst) = out.get_mut(start..end) else {
            out.truncate(start);
            return Err(HpackError::Buffer(BufferTooSmallDetail::new(
              end, retry_have,
            )));
          };
          match self.write_planned::<false>(name, value, plan, needed, retry_dst) {
            Ok(written) => {
              out.truncate(start.saturating_add(written));
              Ok((written, true))
            }
            Err(err) => {
              out.truncate(start);
              Err(err)
            }
          }
        }
        Err(err) => {
          out.truncate(start);
          Err(err)
        }
      }
    }

    /// Grows `out` to hold `end` bytes for an operation that does not insert
    /// into the dynamic table, reclaiming idle buffers, output excess capacity
    /// (preserving `out[..start]`), and table slack in sequence on allocation
    /// pressure.
    fn grow_output_only(
      &mut self,
      start: usize,
      end: usize,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(), HpackError> {
      if super::try_resize_amortized(out, end, 0).is_ok() {
        return Ok(());
      }
      if start == 0 && out.capacity() > 0 {
        *out = std::vec::Vec::new();
      }
      self.table.reclaim_slack();
      if super::try_resize_exact(out, end, 0).is_ok() {
        return Ok(());
      }
      // Trim excess capacity from a nonempty prefix, reclaim table slack again
      // now that shrinking `out` may have freed space for table replacement
      // allocations, and retry exact resize.
      self.trim_output_and_table_slack(start, out);
      super::try_resize_exact(out, end, 0)
    }

    /// Drops idle output and table buffers first, then trims excess capacity
    /// from `out` (preserving `out[..start]`) and `self.table` (preserving live
    /// entries).
    #[cold]
    #[inline(never)]
    fn trim_output_and_table_slack(&mut self, start: usize, out: &mut std::vec::Vec<u8>) {
      out.truncate(start);
      if start == 0 {
        *out = std::vec::Vec::new();
      }
      self.table.release_if_empty();
      if start > 0 && out.capacity() > start {
        super::try_shrink_exact(out, start);
      }
      self.table.reclaim_slack();
      if start > 0 && out.capacity() > start {
        super::try_shrink_exact(out, start);
      }
    }

    /// Reclaims excess capacity from both `out` (preserving only `out[..start]`)
    /// and `self.table` (preserving live entries and pending updates), then
    /// secures exact minimum storage for both table insertion and `out[..end]`
    /// trying both table-first and output-first orders to minimize peak live
    /// allocation under allocate-copy-free allocators.
    #[cold]
    #[inline(never)]
    fn recover_insert_and_output(
      &mut self,
      name: &[u8],
      value: &[u8],
      start: usize,
      end: usize,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(), HpackError> {
      self.trim_output_and_table_slack(start, out);

      let table_first_ok = self.table.reserve_min_for_insert(name, value).is_ok()
        && super::try_resize_exact(out, end, 0).is_ok();
      if table_first_ok {
        return Ok(());
      }

      // Reclaim any partial reservation and retry output-first exact order.
      self.trim_output_and_table_slack(start, out);

      if let Err(err) = super::try_resize_exact(out, end, 0) {
        self.table.release_if_empty();
        return Err(err);
      }
      if let Err(err) = self.table.reserve_min_for_insert(name, value) {
        out.truncate(start);
        self.table.release_if_empty();
        return Err(err);
      }
      Ok(())
    }

    /// Appends a complete sequence of `(name, value, policy)` fields to `out`,
    /// emitting any pending dynamic table size updates first.
    ///
    /// On error, rolls `out` back to its initial length. If at least one prior
    /// field in the block mutated dynamic-table or pending size-update state,
    /// marks the encoder invalidated ([`Encoder::is_invalidated`]) so
    /// subsequent calls return [`HpackError::EncoderInvalidated`] instead of
    /// emitting references desynchronized from the peer; if the rolled-back
    /// prefix did not change compression state (for example, static-only
    /// indexed fields with no pending updates), the encoder stays reusable.
    #[inline]
    pub fn encode_block<'b, I>(
      &mut self,
      fields: I,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<usize, HpackError>
    where
      I: IntoIterator<Item = (&'b [u8], &'b [u8], IndexingPolicy)>,
    {
      if self.invalidated {
        return Err(HpackError::EncoderInvalidated);
      }
      let start = out.len();
      let mut total = 0usize;
      let mut state_changed = false;
      for (name, value, policy) in fields {
        match self.encode_field_vec_tracked(name, value, policy, out) {
          Ok((written, changed)) => {
            total = total.saturating_add(written);
            state_changed |= changed;
          }
          Err(err) => {
            out.truncate(start);
            if state_changed {
              self.invalidated = true;
            }
            return Err(err);
          }
        }
      }
      if total == 0 && self.pending_min_update.is_some() {
        let upd_len = self.pending_updates_len()?;
        let end = start
          .checked_add(upd_len)
          .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
            usize::MAX,
            start,
          )))?;
        self.grow_output_only(start, end, out)?;
        let have = out.len();
        let Some(dst) = out.get_mut(start..end) else {
          out.truncate(start);
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(end, have)));
        };
        match self.flush_table_size_updates(dst) {
          Ok(written) => {
            out.truncate(start.saturating_add(written));
            total = written;
          }
          Err(err) => {
            out.truncate(start);
            return Err(err);
          }
        }
      }
      Ok(total)
    }
  }
}

impl<'a> Encoder<'a> {
  /// Constructs a bare `no_std` encoder backed by caller-owned dynamic table
  /// slices sized for up to `max_table_size` octets.
  ///
  /// Initializes the peer limit to `4_096` (RFC 9113 §6.5.2): if
  /// `max_table_size < 4_096`, queues an initial size update; if
  /// `max_table_size > 4_096`, verifies the buffers hold `max_table_size` and
  /// clamps active encoding to `4_096` until [`set_peer_max_table_size`] raises
  /// the peer limit.
  ///
  /// [`set_peer_max_table_size`]: Encoder::set_peer_max_table_size
  #[inline(always)]
  pub fn from_buffers(
    max_table_size: u32,
    table_bytes: &'a mut [u8],
    table_meta: &'a mut [EntryMeta],
  ) -> Result<Self, HpackError> {
    let desired_usize =
      usize::try_from(max_table_size).map_err(|_| HpackError::TableCapacityExceeded)?;
    if table_bytes.len() < desired_usize || table_meta.len() < max_entries_for_size(desired_usize) {
      return Err(HpackError::TableCapacityExceeded);
    }
    let active = if max_table_size < DEFAULT_HEADER_TABLE_SIZE {
      max_table_size
    } else {
      DEFAULT_HEADER_TABLE_SIZE
    };
    let pending = if active < DEFAULT_HEADER_TABLE_SIZE {
      Some(active)
    } else {
      None
    };
    let (table_bytes, table_meta) = validate_buffers(active, table_bytes, table_meta)?;
    let table = DynamicTable::from_validated_buffers(active, table_bytes, table_meta);
    Ok(Self {
      table,
      huffman: HuffmanMode::Auto,
      peer_max_table_size: DEFAULT_HEADER_TABLE_SIZE,
      desired_table_size: max_table_size,
      target_table_size: active,
      pending_min_update: pending,
      pending_final_update: None,
      invalidated: false,
    })
  }

  /// Configures the outbound Huffman encoding mode ([`HuffmanMode::Auto`] by
  /// default).
  #[must_use]
  #[inline]
  pub const fn with_huffman_mode(mut self, mode: HuffmanMode) -> Self {
    self.huffman = mode;
    self
  }

  /// Updates the outbound Huffman encoding mode in place.
  #[inline]
  pub fn set_huffman_mode(&mut self, mode: HuffmanMode) {
    self.huffman = mode;
  }

  /// Returns the current outbound Huffman encoding mode.
  #[inline]
  pub const fn huffman_mode(&self) -> HuffmanMode {
    self.huffman
  }

  /// Returns the peer's advertised `SETTINGS_HEADER_TABLE_SIZE` upper bound.
  #[inline]
  pub const fn peer_max_table_size(&self) -> u32 {
    self.peer_max_table_size
  }

  /// Returns the active target dynamic table size (`<= peer_max_table_size()`).
  #[inline]
  pub const fn target_table_size(&self) -> u32 {
    self.target_table_size
  }

  /// Returns a shared reference to the underlying [`DynamicTable`].
  #[inline]
  pub const fn dynamic_table(&self) -> &DynamicTable<'a> {
    &self.table
  }

  /// Returns `true` when this encoder was invalidated by a partial
  /// block-encoding failure or an explicit [`Encoder::invalidate`] call and can
  /// no longer emit HPACK blocks safely.
  #[inline]
  pub const fn is_invalidated(&self) -> bool {
    self.invalidated
  }

  /// Marks this encoder as permanently invalidated so all subsequent encoding
  /// calls return [`HpackError::EncoderInvalidated`].
  ///
  /// Call this whenever a partially encoded header block produced with
  /// [`Encoder::encode_field`] (or `encode_field_vec`) is abandoned without
  /// being transmitted to the peer, so unsent dynamic-table updates can never
  /// desynchronize the compression context.
  #[inline]
  pub fn invalidate(&mut self) {
    self.invalidated = true;
  }

  /// Records a new peer `SETTINGS_HEADER_TABLE_SIZE` limit (RFC 7541 §4.2 /
  /// RFC 9113 §4.3.1).
  ///
  /// Adjusts the active dynamic table size to `desired.min(peer_max)` (growing
  /// up to the constructor's desired limit if the peer raised its cap, or
  /// shrinking immediately if the peer lowered it) and ensures a compliant
  /// size update is scheduled whenever `peer_max` decreases below the previous
  /// `peer_max_table_size()`. Leaves all encoder state unchanged on error.
  #[inline]
  pub fn set_peer_max_table_size(&mut self, peer_max: u32) -> Result<(), HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    let prev_peer_max = self.peer_max_table_size;
    let next_target = self.desired_table_size.min(peer_max);
    if next_target != self.target_table_size {
      self.apply_target_size(next_target)?;
    } else if peer_max < prev_peer_max && self.pending_min_update.is_none() {
      self.pending_min_update = Some(self.target_table_size);
      self.pending_final_update = None;
    }
    self.peer_max_table_size = peer_max;
    Ok(())
  }

  /// Changes the encoder's active dynamic table maximum size to `new_size`
  /// (`<= peer_max_table_size()`) and records the RFC 7541 §4.2 dynamic table
  /// size update(s) to emit at the start of the next header block. Leaves all
  /// encoder state unchanged on error.
  #[inline]
  pub fn set_max_table_size(&mut self, new_size: u32) -> Result<(), HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    if new_size > self.peer_max_table_size {
      return Err(HpackError::InvalidTableSizeUpdate);
    }
    self.apply_target_size(new_size)?;
    self.desired_table_size = new_size;
    Ok(())
  }

  fn apply_target_size(&mut self, new_size: u32) -> Result<(), HpackError> {
    if new_size == self.target_table_size {
      return Ok(());
    }
    self.table.set_max_size(new_size)?;
    match self.pending_min_update {
      None => {
        self.pending_min_update = Some(new_size);
        self.pending_final_update = None;
      }
      Some(prev_min) => {
        if new_size < prev_min {
          self.pending_min_update = Some(new_size);
          self.pending_final_update = None;
        } else if new_size == prev_min {
          self.pending_final_update = None;
        } else {
          self.pending_final_update = Some(new_size);
        }
      }
    }
    self.target_table_size = new_size;
    Ok(())
  }

  /// Emits any pending RFC 7541 §4.2 dynamic table size updates into `out`,
  /// returning the octets written (`0` if none are pending).
  ///
  /// Leaves both `out` and pending update state untouched on
  /// [`HpackError::Buffer`].
  #[inline]
  pub fn flush_table_size_updates(&mut self, out: &mut [u8]) -> Result<usize, HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    let needed = self.pending_updates_len()?;
    if needed == 0 {
      return Ok(0);
    }
    if out.len() < needed {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let written = self.write_pending_updates(out)?;
    self.pending_min_update = None;
    self.pending_final_update = None;
    Ok(written)
  }

  /// Encodes any pending dynamic table size updates followed by one header
  /// field `(name, value)` under `policy` into `out`, returning the octets
  /// written.
  ///
  /// Pre-validates destination capacity before mutating `out`, pending size
  /// updates, or the dynamic table, so an [`HpackError::Buffer`] return leaves
  /// the encoder and `out` completely unchanged and reports the exact required
  /// length in [`BufferTooSmallDetail::needed`]. If you abandon a partially
  /// encoded header block without sending it, call [`Encoder::invalidate`] so
  /// unsent dynamic-table mutations cannot desynchronize the peer.
  #[inline(always)]
  pub fn encode_field(
    &mut self,
    name: &[u8],
    value: &[u8],
    policy: IndexingPolicy,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    if !self.table.is_borrowed_or_disabled() {
      return self.encode_field_inner::<false>(name, value, policy, out);
    }
    self.encode_field_inner::<true>(name, value, policy, out)
  }

  #[inline]
  fn encode_field_inner<const BARE_ONLY: bool>(
    &mut self,
    name: &[u8],
    value: &[u8],
    policy: IndexingPolicy,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    let plan = self.plan_field(name, value, policy);
    let needed = self.planned_wire_len(name, value, plan)?;
    if out.len() < needed {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    self.write_planned::<BARE_ONLY>(name, value, plan, needed, out)
  }

  fn pending_updates_len(&self) -> Result<usize, HpackError> {
    let mut len = 0usize;
    if let Some(min) = self.pending_min_update {
      len = len.saturating_add(int::encoded_len(u64::from(min), 5)?);
    }
    if let Some(final_size) = self.pending_final_update {
      len = len.saturating_add(int::encoded_len(u64::from(final_size), 5)?);
    }
    Ok(len)
  }

  fn write_pending_updates(&self, out: &mut [u8]) -> Result<usize, HpackError> {
    let have = out.len();
    let mut at = 0usize;
    if let Some(min) = self.pending_min_update {
      let Some(rest) = out.get_mut(at..) else {
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(
          at.saturating_add(1),
          have,
        )));
      };
      let n = int::encode(u64::from(min), 5, 0x20, rest)?;
      at = at.saturating_add(n);
    }
    if let Some(final_size) = self.pending_final_update {
      let Some(rest) = out.get_mut(at..) else {
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(
          at.saturating_add(1),
          have,
        )));
      };
      let n = int::encode(u64::from(final_size), 5, 0x20, rest)?;
      at = at.saturating_add(n);
    }
    Ok(at)
  }

  fn choose_huffman(&self, bytes: &[u8]) -> Result<(bool, usize), HpackError> {
    match self.huffman {
      HuffmanMode::Never => Ok((false, bytes.len())),
      HuffmanMode::Always => {
        let huff_len = huffman::checked_encoded_len(bytes).ok_or(HpackError::BadInteger)?;
        Ok((true, huff_len))
      }
      HuffmanMode::Auto => match huffman::checked_encoded_len(bytes) {
        Some(huff_len) if huff_len < bytes.len() => Ok((true, huff_len)),
        _ => Ok((false, bytes.len())),
      },
    }
  }

  fn string_wire_len(&self, bytes: &[u8]) -> Result<usize, HpackError> {
    let (_, payload_len) = self.choose_huffman(bytes)?;
    let len_u64 = u64::try_from(payload_len).map_err(|_| HpackError::BadInteger)?;
    let prefix_len = int::encoded_len(len_u64, 7)?;
    prefix_len
      .checked_add(payload_len)
      .ok_or(HpackError::BadInteger)
  }

  fn write_string(&self, bytes: &[u8], out: &mut [u8]) -> Result<usize, HpackError> {
    let have = out.len();
    let (use_huff, payload_len) = self.choose_huffman(bytes)?;
    let len_u64 = u64::try_from(payload_len).map_err(|_| HpackError::BadInteger)?;
    let h_flag = if use_huff { 0x80 } else { 0x00 };
    let int_len = int::encode(len_u64, 7, h_flag, out)?;
    let Some(tail) = out.get_mut(int_len..) else {
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(
        int_len.saturating_add(payload_len),
        have,
      )));
    };
    if use_huff {
      let written = huffman::encode(bytes, tail)?;
      Ok(int_len.saturating_add(written))
    } else {
      let Some((dst, _)) = tail.split_at_mut_checked(bytes.len()) else {
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(
          int_len.saturating_add(bytes.len()),
          have,
        )));
      };
      dst.copy_from_slice(bytes);
      Ok(int_len.saturating_add(bytes.len()))
    }
  }

  fn plan_field(&self, name: &[u8], value: &[u8], policy: IndexingPolicy) -> EncodedFieldPlan {
    if policy != IndexingPolicy::NeverIndex
      && let Some(idx) = static_table::find_name_value(name, value)
    {
      return EncodedFieldPlan::Indexed(idx);
    }

    let dyn_lookup = self.table.find(name, value);
    if policy != IndexingPolicy::NeverIndex
      && let DynamicLookup::Exact(idx) = dyn_lookup
    {
      return EncodedFieldPlan::Indexed(idx);
    }

    let name_index = if let Some(idx) = static_table::find_name(name) {
      idx
    } else {
      match dyn_lookup {
        DynamicLookup::Exact(idx) | DynamicLookup::NameOnly(idx) => idx,
        DynamicLookup::None => 0,
      }
    };

    match policy {
      IndexingPolicy::Index => {
        let max_usize = usize::try_from(self.table.max_size()).unwrap_or(usize::MAX);
        let fits_table = name
          .len()
          .checked_add(value.len())
          .and_then(|n| n.checked_add(ENTRY_OVERHEAD))
          .is_some_and(|entry_size| entry_size <= max_usize);
        if fits_table {
          EncodedFieldPlan::Literal {
            prefix_bits: 6,
            prefix_flags: 0x40,
            name_index,
            insert: true,
          }
        } else {
          // Entry exceeds table max_size; emit without indexing rather than
          // flushing every existing entry in the dynamic table.
          EncodedFieldPlan::Literal {
            prefix_bits: 4,
            prefix_flags: 0x00,
            name_index,
            insert: false,
          }
        }
      }
      IndexingPolicy::WithoutIndexing => EncodedFieldPlan::Literal {
        prefix_bits: 4,
        prefix_flags: 0x00,
        name_index,
        insert: false,
      },
      IndexingPolicy::NeverIndex => EncodedFieldPlan::Literal {
        prefix_bits: 4,
        prefix_flags: 0x10,
        name_index,
        insert: false,
      },
    }
  }

  fn planned_wire_len(
    &self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
  ) -> Result<usize, HpackError> {
    let upd_len = self.pending_updates_len()?;
    let field_len = match plan {
      EncodedFieldPlan::Indexed(idx) => {
        let idx_u64 = u64::try_from(idx).map_err(|_| HpackError::InvalidIndex)?;
        int::encoded_len(idx_u64, 7)?
      }
      EncodedFieldPlan::Literal {
        prefix_bits,
        name_index,
        ..
      } => {
        let idx_u64 = u64::try_from(name_index).map_err(|_| HpackError::InvalidIndex)?;
        let mut len = int::encoded_len(idx_u64, prefix_bits)?;
        if name_index == 0 {
          let name_wire = self.string_wire_len(name)?;
          len = len.checked_add(name_wire).ok_or(HpackError::BadInteger)?;
        }
        let val_wire = self.string_wire_len(value)?;
        len.checked_add(val_wire).ok_or(HpackError::BadInteger)?
      }
    };
    upd_len.checked_add(field_len).ok_or(HpackError::BadInteger)
  }

  #[inline(always)]
  fn write_planned<const BARE_ONLY: bool>(
    &mut self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
    needed: usize,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    // Perform dynamic table insertion before mutating `out` so a fallible
    // table allocation failure leaves both `out` and `self` completely intact.
    // `plan` already captured all static/dynamic indices prior to insertion.
    let did_insert = matches!(plan, EncodedFieldPlan::Literal { insert: true, .. });
    if did_insert {
      if BARE_ONLY {
        self.table.insert_bare(name, value)?;
      } else {
        self.table.insert(name, value)?;
      }
    }

    let write_res = self.write_planned_wire(name, value, plan, needed, out);
    match write_res {
      Ok(at) => {
        self.pending_min_update = None;
        self.pending_final_update = None;
        Ok(at)
      }
      Err(err) => {
        if did_insert {
          self.invalidated = true;
        }
        Err(err)
      }
    }
  }

  fn write_planned_wire(
    &self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
    needed: usize,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    let have = out.len();
    let mut at = self.write_pending_updates(out)?;
    match plan {
      EncodedFieldPlan::Indexed(idx) => {
        let idx_u64 = u64::try_from(idx).map_err(|_| HpackError::InvalidIndex)?;
        let Some(rest) = out.get_mut(at..) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        let n = int::encode(idx_u64, 7, 0x80, rest)?;
        at = at.saturating_add(n);
      }
      EncodedFieldPlan::Literal {
        prefix_bits,
        prefix_flags,
        name_index,
        ..
      } => {
        let idx_u64 = u64::try_from(name_index).map_err(|_| HpackError::InvalidIndex)?;
        let Some(rest) = out.get_mut(at..) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        let n = int::encode(idx_u64, prefix_bits, prefix_flags, rest)?;
        at = at.saturating_add(n);

        if name_index == 0 {
          let Some(rest) = out.get_mut(at..) else {
            return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
          };
          let n = self.write_string(name, rest)?;
          at = at.saturating_add(n);
        }

        let Some(rest) = out.get_mut(at..) else {
          return Err(HpackError::Buffer(BufferTooSmallDetail::new(needed, have)));
        };
        let n = self.write_string(value, rest)?;
        at = at.saturating_add(n);
      }
    }
    Ok(at)
  }
}
