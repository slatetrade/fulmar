//! RFC 7541 §4 HPACK FIFO dynamic table across bare `no_std` and heap tiers.
//!
//! Stores header bytes in a contiguous byte arena (compacted on wrap) and entry
//! descriptors in a circular ring buffer, guaranteeing zero per-entry heap
//! allocations and zero `unsafe`.

use core::fmt;

use super::{ENTRY_OVERHEAD, HpackError, static_table::STATIC_TABLE_LEN};

/// Metadata descriptor for one entry stored in a [`DynamicTable`].
///
/// Exposed so bare `no_std` callers can allocate a fixed-size `[EntryMeta; N]`
/// backing array without heap allocation (see [`max_entries_for_size`]).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct EntryMeta {
  name_offset: u32,
  name_len: u32,
  value_len: u32,
}

/// Returns the maximum number of entries a [`DynamicTable`] of `max_size`
/// octets can hold concurrently (`floor(max_size / 32)` per RFC 7541 §4.1).
#[inline]
pub const fn max_entries_for_size(max_size: usize) -> usize {
  max_size.wrapping_shr(5)
}

/// Overflow-safe circular-ring slot lookup (`(head + offset) % cap` where
/// `head < cap` and `offset < cap`).
#[inline]
const fn ring_slot(head: usize, offset: usize, cap: usize) -> usize {
  let rem = cap.saturating_sub(head);
  if offset >= rem {
    offset.saturating_sub(rem)
  } else {
    head.saturating_add(offset)
  }
}

/// Result of scanning the dynamic table for an outbound `(name, value)` pair.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum DynamicLookup {
  /// Neither the name nor the value is in the dynamic table.
  None,
  /// First (newest) dynamic entry matching `name` only (1-based HPACK index `>= 62`).
  NameOnly(usize),
  /// First (newest) dynamic entry matching both `name` and `value` (1-based HPACK index `>= 62`).
  Exact(usize),
}

/// Post-eviction occupancy computed read-only during insertion preflight.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct InsertSim {
  sim_count: usize,
  sim_write_pos: usize,
  compacted_end: usize,
}

/// Shared arena-placement decision computed once during preflight and executed
/// verbatim after eviction so preflight and insertion can never diverge.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ArenaPlan {
  /// Append at `write_pos` using existing byte-arena length.
  Append,
  /// Grow the owned byte arena to the pre-reserved length and append.
  GrowAppend(usize),
  /// Compact live bytes to offset `0` and append inside existing storage.
  Compact,
  /// Compact live bytes to offset `0`, then grow the owned arena to the
  /// pre-reserved length.
  CompactGrow(usize),
}

/// Secures the minimum heap capacity required for inserting one entry with
/// `sim_count` surviving entries and `raw_len`/`compacted_end` byte bounds.
///
/// When `live_count == 0` (including after `clear()`), reclaims any retained
/// idle arena/metadata allocations and retries once at exact minimum size if
/// an initial minimum reservation fails, guaranteeing empty tables never fail
/// due to stale speculative capacity. When `live_count > 0`, leaves all live
/// entries and ring order completely untouched on error.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn reserve_owned_minimums(
  bytes: &mut std::vec::Vec<u8>,
  meta: &mut std::vec::Vec<EntryMeta>,
  live_count: usize,
  sim: InsertSim,
  raw_len: usize,
  arena_cap: usize,
) -> Result<(), HpackError> {
  let try_once =
    |b: &mut std::vec::Vec<u8>, m: &mut std::vec::Vec<EntryMeta>| -> Result<(), HpackError> {
      let can_append = sim
        .sim_write_pos
        .checked_add(raw_len)
        .is_some_and(|end| end <= b.len());
      let need_bytes = !can_append && sim.compacted_end > b.len();
      if need_bytes && sim.compacted_end > arena_cap {
        return Err(HpackError::TableCapacityExceeded);
      }
      let min_slots = sim.sim_count.saturating_add(1);
      let need_meta_alloc = sim.sim_count >= m.len() && min_slots > m.capacity();
      let need_bytes_alloc = need_bytes && sim.compacted_end > b.capacity();

      if need_meta_alloc && need_bytes_alloc {
        // Under allocate-copy-free reallocation, growing buffer A then B peaks at
        // `H + max(new_a, (new_a - old_a) + new_b)`. Pick the order with the
        // smaller peak live footprint so neither replacement blocks the other.
        let meta_elem = core::mem::size_of::<EntryMeta>();
        let old_m = m.capacity().saturating_mul(meta_elem);
        let new_m = min_slots.saturating_mul(meta_elem);
        let old_b = b.capacity();
        let new_b = sim.compacted_end;
        let peak_meta_first = new_m.max(new_m.saturating_sub(old_m).saturating_add(new_b));
        let peak_bytes_first = new_b.max(new_b.saturating_sub(old_b).saturating_add(new_m));
        if peak_bytes_first < peak_meta_first {
          b.try_reserve_exact(sim.compacted_end.saturating_sub(b.len()))
            .map_err(|_| HpackError::TableCapacityExceeded)?;
          m.try_reserve_exact(min_slots.saturating_sub(m.len()))
            .map_err(|_| HpackError::TableCapacityExceeded)?;
        } else {
          m.try_reserve_exact(min_slots.saturating_sub(m.len()))
            .map_err(|_| HpackError::TableCapacityExceeded)?;
          b.try_reserve_exact(sim.compacted_end.saturating_sub(b.len()))
            .map_err(|_| HpackError::TableCapacityExceeded)?;
        }
      } else if need_meta_alloc {
        m.try_reserve_exact(min_slots.saturating_sub(m.len()))
          .map_err(|_| HpackError::TableCapacityExceeded)?;
      } else if need_bytes_alloc {
        b.try_reserve_exact(sim.compacted_end.saturating_sub(b.len()))
          .map_err(|_| HpackError::TableCapacityExceeded)?;
      }
      Ok(())
    };

  if try_once(bytes, meta).is_ok() {
    return Ok(());
  }

  if live_count == 0 {
    // Table has zero live entries: drop any retained speculative arena/meta
    // capacity and retry once with exact minimum storage (`1` slot + `raw_len`).
    *bytes = std::vec::Vec::new();
    *meta = std::vec::Vec::new();
    if try_once(bytes, meta).is_ok() {
      return Ok(());
    }
    *bytes = std::vec::Vec::new();
    *meta = std::vec::Vec::new();
  }
  Err(HpackError::TableCapacityExceeded)
}

enum TableStorage<'a> {
  Disabled,
  Borrowed {
    bytes: &'a mut [u8],
    meta: &'a mut [EntryMeta],
  },
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Owned {
    bytes: std::vec::Vec<u8>,
    meta: std::vec::Vec<EntryMeta>,
  },
}

/// Metadata cursor state kept separate from [`TableStorage`] so bare
/// operations borrow the backing slices and cursor disjointly without touching
/// the storage enum discriminant.
#[derive(Copy, Clone)]
struct TableState {
  max_size: u32,
  size: usize,
  head: usize,
  count: usize,
  read_pos: usize,
  write_pos: usize,
}

impl TableState {
  #[inline]
  const fn new(max_size: u32) -> Self {
    Self {
      max_size,
      size: 0,
      head: 0,
      count: 0,
      read_pos: 0,
      write_pos: 0,
    }
  }

  #[inline]
  fn clear(&mut self) {
    self.size = 0;
    self.head = 0;
    self.count = 0;
    self.read_pos = 0;
    self.write_pos = 0;
  }

  /// Simulates post-eviction arena and ring occupancy without mutating `self`.
  #[inline]
  fn simulate_insert(
    &self,
    meta: &[EntryMeta],
    raw_len: usize,
    target_size: usize,
  ) -> Result<InsertSim, HpackError> {
    let mut sim_size = self.size;
    let mut sim_count = self.count;
    let mut sim_head = self.head;
    let mut sim_read_pos = self.read_pos;
    let mut sim_write_pos = self.write_pos;
    let cap = meta.len();
    while sim_size > target_size && sim_count > 0 {
      let Some(&oldest) = meta.get(sim_head) else {
        sim_count = 0;
        sim_read_pos = 0;
        sim_write_pos = 0;
        break;
      };
      let old_raw = usize::try_from(oldest.name_len)
        .unwrap_or(0)
        .saturating_add(usize::try_from(oldest.value_len).unwrap_or(0));
      sim_size = sim_size.saturating_sub(old_raw.saturating_add(ENTRY_OVERHEAD));
      sim_count = sim_count.saturating_sub(1);
      if sim_count == 0 {
        sim_read_pos = 0;
        sim_write_pos = 0;
      } else {
        let next_head = sim_head.saturating_add(1);
        sim_head = if next_head >= cap { 0 } else { next_head };
        if let Some(next_entry) = meta.get(sim_head) {
          sim_read_pos = usize::try_from(next_entry.name_offset).unwrap_or(0);
        } else {
          sim_count = 0;
          sim_read_pos = 0;
          sim_write_pos = 0;
          break;
        }
      }
    }
    let sim_live_len = sim_write_pos.saturating_sub(sim_read_pos);
    let compacted_end = sim_live_len
      .checked_add(raw_len)
      .ok_or(HpackError::TableCapacityExceeded)?;
    Ok(InsertSim {
      sim_count,
      sim_write_pos,
      compacted_end,
    })
  }

  /// Evicts the oldest entry (FIFO head). Returns `false` if already empty.
  #[inline]
  fn evict_one(&mut self, meta: &[EntryMeta]) -> bool {
    if self.count == 0 {
      return false;
    }
    let Some(&oldest) = meta.get(self.head) else {
      self.clear();
      return false;
    };
    let cap = meta.len();
    let raw_len = usize::try_from(oldest.name_len)
      .unwrap_or(0)
      .saturating_add(usize::try_from(oldest.value_len).unwrap_or(0));
    let entry_size = raw_len.saturating_add(ENTRY_OVERHEAD);
    self.size = self.size.saturating_sub(entry_size);
    self.count = self.count.saturating_sub(1);
    if self.count == 0 {
      self.head = 0;
      self.read_pos = 0;
      self.write_pos = 0;
      return true;
    }
    let next_head = self.head.saturating_add(1);
    self.head = if next_head >= cap { 0 } else { next_head };
    if let Some(next_entry) = meta.get(self.head) {
      self.read_pos = usize::try_from(next_entry.name_offset).unwrap_or(0);
    } else {
      self.clear();
    }
    true
  }

  #[inline]
  fn evict_to_target(&mut self, meta: &[EntryMeta], target_size: usize) {
    while self.size > target_size {
      if !self.evict_one(meta) {
        self.clear();
        break;
      }
    }
  }

  /// Compacts live bytes `[read_pos..write_pos]` down to offset `0` and
  /// rebases every live `EntryMeta::name_offset`.
  #[inline]
  fn compact(&mut self, bytes: &mut [u8], meta: &mut [EntryMeta]) {
    if self.count == 0 {
      self.read_pos = 0;
      self.write_pos = 0;
      self.head = 0;
      return;
    }
    if self.read_pos == 0 {
      return;
    }
    let shift = self.read_pos;
    let shift_u32 = u32::try_from(shift).unwrap_or(0);
    let live_len = self.write_pos.saturating_sub(shift);
    let count = self.count;
    let head = self.head;
    let write_pos = self.write_pos;
    if shift > 0
      && shift < write_pos
      && let Some(window) = bytes.get_mut(..write_pos)
    {
      let mut dst_off = 0usize;
      while let Some(rest) = window.get_mut(dst_off..) {
        let Some((dst_chunk, src_tail)) = rest.split_at_mut_checked(shift) else {
          break;
        };
        if src_tail.is_empty() {
          break;
        }
        let n = dst_chunk.len().min(src_tail.len());
        if let (Some((d, _)), Some((s, _))) = (
          dst_chunk.split_at_mut_checked(n),
          src_tail.split_at_checked(n),
        ) {
          d.copy_from_slice(s);
        }
        dst_off = dst_off.saturating_add(n);
      }
    }
    let cap = meta.len();
    if cap > 0 {
      for i in 0..count {
        let slot = ring_slot(head, i, cap);
        if let Some(entry) = meta.get_mut(slot) {
          entry.name_offset = entry.name_offset.saturating_sub(shift_u32);
        }
      }
    }
    self.read_pos = 0;
    self.write_pos = live_len;
  }

  #[inline]
  fn write_entry(
    &mut self,
    bytes: &mut [u8],
    meta: &mut [EntryMeta],
    name: &[u8],
    value: &[u8],
    entry_size: usize,
  ) -> Result<(), HpackError> {
    let raw_len = name
      .len()
      .checked_add(value.len())
      .ok_or(HpackError::TableCapacityExceeded)?;
    let name_len_u32 = u32::try_from(name.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    let val_len_u32 = u32::try_from(value.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    let start = self.write_pos;
    let start_u32 = u32::try_from(start).map_err(|_| HpackError::TableCapacityExceeded)?;
    let head = self.head;
    let count = self.count;
    let dst = bytes
      .get_mut(start..)
      .ok_or(HpackError::TableCapacityExceeded)?;
    let (name_dst, after_name) = dst
      .split_at_mut_checked(name.len())
      .ok_or(HpackError::TableCapacityExceeded)?;
    name_dst.copy_from_slice(name);
    let (val_dst, _) = after_name
      .split_at_mut_checked(value.len())
      .ok_or(HpackError::TableCapacityExceeded)?;
    val_dst.copy_from_slice(value);

    let slot = ring_slot(head, count, meta.len());
    let meta_slot = meta
      .get_mut(slot)
      .ok_or(HpackError::TableCapacityExceeded)?;
    *meta_slot = EntryMeta {
      name_offset: start_u32,
      name_len: name_len_u32,
      value_len: val_len_u32,
    };

    self.write_pos = start.saturating_add(raw_len);
    self.count = count.saturating_add(1);
    self.size = self.size.saturating_add(entry_size);
    Ok(())
  }

  fn insert_borrowed(
    &mut self,
    bytes: &mut [u8],
    meta: &mut [EntryMeta],
    name: &[u8],
    value: &[u8],
  ) -> Result<(), HpackError> {
    let max_usize = usize::try_from(self.max_size).unwrap_or(usize::MAX);
    let Some(raw_len) = name.len().checked_add(value.len()) else {
      self.clear();
      return Ok(());
    };
    let Some(entry_size) = raw_len.checked_add(ENTRY_OVERHEAD) else {
      self.clear();
      return Ok(());
    };
    if entry_size > max_usize {
      self.clear();
      return Ok(());
    }
    let _ = u32::try_from(name.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    let _ = u32::try_from(value.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    let target_size = max_usize.saturating_sub(entry_size);
    let sim = self.simulate_insert(meta, raw_len, target_size)?;
    if sim.sim_count >= meta.len() {
      return Err(HpackError::TableCapacityExceeded);
    }
    let need_compact = if sim
      .sim_write_pos
      .checked_add(raw_len)
      .is_some_and(|end| end <= bytes.len())
    {
      false
    } else if sim.compacted_end <= bytes.len() {
      true
    } else {
      return Err(HpackError::TableCapacityExceeded);
    };
    self.evict_to_target(meta, target_size);
    if need_compact {
      self.compact(bytes, meta);
    }
    self.write_entry(bytes, meta, name, value, entry_size)
  }
}

/// RFC 7541 §4 FIFO dynamic header table with exact 32-octet per-entry
/// overhead accounting.
///
/// Supports three backing modes:
/// - [`DynamicTable::disabled`]: zero-size table (`max_size == 0`, zero memory).
/// - [`DynamicTable::from_buffers`]: bare `no_std` table backed by caller
///   slices with zero heap allocation.
/// - `DynamicTable::new` (on `std`, `alloc`, and `no-atomic` tiers): lazy heap
///   storage that allocates nothing until entries are inserted and never
///   exceeds `max_size`.
pub struct DynamicTable<'a> {
  storage: TableStorage<'a>,
  state: TableState,
}

impl fmt::Debug for DynamicTable<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DynamicTable")
      .field("size", &self.state.size)
      .field("max_size", &self.state.max_size)
      .field("len", &self.state.count)
      .finish_non_exhaustive()
  }
}

impl DynamicTable<'static> {
  /// Constructs a zero-capacity dynamic table (`max_size == 0`) using no
  /// backing buffer or heap allocation.
  #[inline]
  pub const fn disabled() -> Self {
    Self {
      storage: TableStorage::Disabled,
      state: TableState::new(0),
    }
  }
}

cfg_heap! {
  impl DynamicTable<'static> {
    /// Constructs a lazily allocated heap-backed dynamic table with initial
    /// maximum size `max_size` (typically `4_096`, RFC 9113 §6.5.2).
    ///
    /// Allocates no memory until entries are inserted.
    #[inline]
    pub const fn new(max_size: u32) -> Self {
      Self {
        storage: TableStorage::Owned {
          bytes: std::vec::Vec::new(),
          meta: std::vec::Vec::new(),
        },
        state: TableState::new(max_size),
      }
    }
  }
}

/// Rotates `slice` left by `mid` using three in-place reverses so no panicking
/// `slice::rotate_left` bounds check is emitted.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[inline]
fn rotate_left_no_panic<T>(slice: &mut [T], mid: usize) {
  if let Some((left, right)) = slice.split_at_mut_checked(mid) {
    left.reverse();
    right.reverse();
    slice.reverse();
  }
}

/// Validates and caps caller-owned bare dynamic table buffers.
#[inline(always)]
pub(super) fn validate_buffers<'a>(
  max_size: u32,
  bytes: &'a mut [u8],
  meta: &'a mut [EntryMeta],
) -> Result<(&'a mut [u8], &'a mut [EntryMeta]), HpackError> {
  let max_usize = usize::try_from(max_size).map_err(|_| HpackError::TableCapacityExceeded)?;
  if bytes.len() < max_usize || meta.len() < max_entries_for_size(max_usize) {
    return Err(HpackError::TableCapacityExceeded);
  }
  // Cap the borrowed byte arena at `u32::MAX` octets so every arena offset
  // stays representable in `EntryMeta::name_offset` (`u32`) on 64-bit
  // targets and compaction triggers before `write_pos` can exceed `u32::MAX`.
  let max_arena = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
  let capped_len = bytes.len().min(max_arena);
  let bytes = bytes
    .get_mut(..capped_len)
    .ok_or(HpackError::TableCapacityExceeded)?;
  Ok((bytes, meta))
}

impl<'a> DynamicTable<'a> {
  /// Constructs a bare table from slices already validated by
  /// [`validate_buffers`].
  #[inline(always)]
  pub(super) const fn from_validated_buffers(
    max_size: u32,
    bytes: &'a mut [u8],
    meta: &'a mut [EntryMeta],
  ) -> Self {
    Self {
      storage: TableStorage::Borrowed { bytes, meta },
      state: TableState::new(max_size),
    }
  }

  /// Constructs a bare `no_std` dynamic table backed by caller-owned slices.
  ///
  /// Requires `bytes.len() >= max_size` and
  /// `meta.len() >= max_entries_for_size(max_size)` so subsequent insertions
  /// within `max_size` can never fail due to insufficient backing storage.
  #[inline(always)]
  pub fn from_buffers(
    max_size: u32,
    bytes: &'a mut [u8],
    meta: &'a mut [EntryMeta],
  ) -> Result<Self, HpackError> {
    let (bytes, meta) = validate_buffers(max_size, bytes, meta)?;
    Ok(Self::from_validated_buffers(max_size, bytes, meta))
  }

  /// Returns `true` when this table is backed by caller slices or disabled
  /// (never allocates on the heap).
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline(always)]
  pub(super) const fn is_borrowed_or_disabled(&self) -> bool {
    matches!(
      self.storage,
      TableStorage::Disabled | TableStorage::Borrowed { .. }
    )
  }

  /// Returns the number of live entries in the dynamic table.
  #[inline]
  pub const fn len(&self) -> usize {
    self.state.count
  }

  /// Returns `true` when the dynamic table holds no entries.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.state.count == 0
  }

  /// Returns the current RFC 7541 §4.1 dynamic table size in octets
  /// (`Σ (name.len() + value.len() + 32)`).
  #[inline]
  pub const fn size(&self) -> usize {
    self.state.size
  }

  /// Returns the current maximum dynamic table size in octets.
  #[inline]
  pub const fn max_size(&self) -> u32 {
    self.state.max_size
  }

  #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  pub(crate) fn owned_capacities(&self) -> Option<(usize, usize)> {
    match &self.storage {
      TableStorage::Owned { bytes, meta } => Some((bytes.capacity(), meta.capacity())),
      _ => None,
    }
  }

  /// Returns the fixed backing capacity upper bound (`Some(limit)`) for bare
  /// or disabled tables, or `None` for heap-backed tables.
  #[inline]
  pub(crate) fn max_capacity_limit(&self) -> Option<u32> {
    match &self.storage {
      TableStorage::Disabled => Some(0),
      TableStorage::Borrowed { bytes, meta } => {
        let meta_cap = meta
          .len()
          .saturating_mul(ENTRY_OVERHEAD)
          .saturating_add(ENTRY_OVERHEAD.saturating_sub(1));
        let cap = bytes.len().min(meta_cap);
        Some(u32::try_from(cap).unwrap_or(u32::MAX))
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      TableStorage::Owned { .. } => None,
    }
  }

  /// Empties all entries from the dynamic table without changing `max_size`.
  #[inline]
  pub fn clear(&mut self) {
    self.state.clear();
  }

  /// Returns the `(name, value)` slices for 0-based dynamic index `rel_index`,
  /// where `0` is the most recently inserted entry (HPACK wire index `62`).
  #[inline]
  pub fn get(&self, rel_index: usize) -> Option<(&[u8], &[u8])> {
    if rel_index >= self.state.count {
      return None;
    }
    let (bytes, meta) = self.slices();
    if meta.is_empty() {
      return None;
    }
    let offset_from_head = self.state.count.saturating_sub(1).saturating_sub(rel_index);
    let slot = ring_slot(self.state.head, offset_from_head, meta.len());
    let entry = *meta.get(slot)?;
    let start = usize::try_from(entry.name_offset).ok()?;
    let name_len = usize::try_from(entry.name_len).ok()?;
    let val_len = usize::try_from(entry.value_len).ok()?;
    let mid = start.checked_add(name_len)?;
    let end = mid.checked_add(val_len)?;
    let name = bytes.get(start..mid)?;
    let value = bytes.get(mid..end)?;
    Some((name, value))
  }

  /// Looks up a 1-based HPACK dynamic index (`>= 62`), returning `None` if
  /// `hpack_index <= 61` or past the end of the table.
  #[inline]
  pub fn get_hpack(&self, hpack_index: usize) -> Option<(&[u8], &[u8])> {
    let rel = hpack_index.checked_sub(STATIC_TABLE_LEN.saturating_add(1))?;
    self.get(rel)
  }

  /// Scans live entries from newest to oldest, returning the first exact
  /// `(name, value)` match or else the first `name`-only match as a 1-based
  /// HPACK index (`>= 62`).
  #[inline]
  pub(crate) fn find(&self, name: &[u8], value: &[u8]) -> DynamicLookup {
    let mut name_only: Option<usize> = None;
    let base = STATIC_TABLE_LEN.saturating_add(1);
    for rel in 0..self.state.count {
      let Some((entry_name, entry_val)) = self.get(rel) else {
        break;
      };
      if entry_name == name {
        let hpack_idx = base.saturating_add(rel);
        if entry_val == value {
          return DynamicLookup::Exact(hpack_idx);
        }
        if name_only.is_none() {
          name_only = Some(hpack_idx);
        }
      }
    }
    match name_only {
      Some(idx) => DynamicLookup::NameOnly(idx),
      None => DynamicLookup::None,
    }
  }

  /// Updates `max_size` on a bare or disabled table without pulling in heap
  /// reallocation code.
  #[inline(always)]
  pub(super) fn set_max_size_bare(&mut self, new_max: u32) -> Result<(), HpackError> {
    let new_max_usize = usize::try_from(new_max).map_err(|_| HpackError::TableCapacityExceeded)?;
    if let Some(limit) = self.max_capacity_limit()
      && new_max > limit
    {
      return Err(HpackError::TableCapacityExceeded);
    }
    self.state.max_size = new_max;
    match &self.storage {
      TableStorage::Disabled => self.state.clear(),
      TableStorage::Borrowed { meta, .. } => {
        self.state.evict_to_target(meta, new_max_usize);
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      TableStorage::Owned { .. } => return Err(HpackError::TableCapacityExceeded),
    }
    Ok(())
  }

  /// Updates the dynamic table maximum size per RFC 7541 §4.3, evicting oldest
  /// entries until `self.size() <= new_max`.
  ///
  /// Returns [`HpackError::TableCapacityExceeded`] without modifying `self` if
  /// a bare or disabled table's backing slices cannot hold `new_max`.
  #[inline(always)]
  pub fn set_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    if !self.is_borrowed_or_disabled() {
      return self.set_max_size_owned(new_max);
    }
    self.set_max_size_bare(new_max)
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn set_max_size_owned(&mut self, new_max: u32) -> Result<(), HpackError> {
    let new_max_usize = usize::try_from(new_max).map_err(|_| HpackError::TableCapacityExceeded)?;
    self.state.max_size = new_max;
    if let TableStorage::Owned { bytes, meta } = &mut self.storage {
      self.state.evict_to_target(meta, new_max_usize);
      if new_max_usize == 0 {
        self.state.clear();
        // Replacing with fresh empty vectors only deallocates and cannot
        // fail or abort on allocation failure.
        *bytes = std::vec::Vec::new();
        *meta = std::vec::Vec::new();
      } else {
        let max_slots = max_entries_for_size(new_max_usize);
        let max_arena = new_max_usize
          .saturating_mul(2)
          .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX));
        // Relocate live bytes ONLY when `write_pos` exceeds the new arena
        // bound, avoiding O(N^2) compaction across gradual table reductions.
        if self.state.write_pos > max_arena {
          self.state.compact(bytes, meta);
        }
        if bytes.len() > max_arena {
          bytes.truncate(max_arena);
        }
        if bytes.capacity() > max_arena.saturating_mul(2) {
          super::try_shrink_exact(bytes, max_arena);
        }
        // Shrink metadata ring geometrically once capacity exceeds 2x the new
        // slot bound so gradual draining performs O(N) total rotations, using
        // fallible replacement allocation so OOM keeps live entries intact.
        if meta.capacity() > max_slots.saturating_mul(2) {
          if self.state.count == 0 {
            meta.clear();
            super::try_shrink_exact(meta, max_slots);
          } else {
            if self.state.head > 0 && self.state.head < meta.len() {
              rotate_left_no_panic(meta.as_mut_slice(), self.state.head);
            }
            self.state.head = 0;
            let keep = max_slots.max(self.state.count);
            meta.truncate(keep);
            super::try_shrink_exact(meta, keep);
          }
        }
      }
    }
    Ok(())
  }

  /// Releases idle owned heap buffers when the table currently holds zero live
  /// entries.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn release_if_empty(&mut self) {
    if self.state.count == 0
      && let TableStorage::Owned { bytes, meta } = &mut self.storage
    {
      *bytes = std::vec::Vec::new();
      *meta = std::vec::Vec::new();
    }
  }

  /// Fallibly compacts live entries and trims speculative slack capacity from
  /// owned heap storage, releasing both buffers completely when `self.count == 0`.
  ///
  /// Shrinks whichever buffer has the smaller live replacement footprint first
  /// so the smaller replacement fits under tight heap budgets and frees slack
  /// before trimming the larger buffer. Preserves every live entry and its
  /// HPACK index even if replacement allocation fails.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cold]
  #[inline(never)]
  pub(crate) fn reclaim_slack(&mut self) {
    let TableStorage::Owned { bytes, meta } = &mut self.storage else {
      return;
    };
    if self.state.count == 0 {
      self.state.clear();
      *bytes = std::vec::Vec::new();
      *meta = std::vec::Vec::new();
      return;
    }
    self.state.compact(bytes, meta);
    let live_bytes = self.state.write_pos;
    let live_count = self.state.count;
    if bytes.len() > live_bytes {
      bytes.truncate(live_bytes);
    }
    if self.state.head > 0 && self.state.head < meta.len() {
      rotate_left_no_panic(meta.as_mut_slice(), self.state.head);
    }
    self.state.head = 0;
    if meta.len() > live_count {
      meta.truncate(live_count);
    }
    let bytes_replacement = live_bytes;
    let meta_replacement = live_count.saturating_mul(core::mem::size_of::<EntryMeta>());
    if bytes_replacement <= meta_replacement {
      super::try_shrink_exact(bytes, live_bytes);
      super::try_shrink_exact(meta, live_count);
    } else {
      super::try_shrink_exact(meta, live_count);
      super::try_shrink_exact(bytes, live_bytes);
    }
  }

  /// Secures minimum owned heap capacity for an insertion, reclaiming idle or
  /// speculative slack capacity and re-simulating once if initial minimum
  /// reservation fails. Preserves all live entries and ring order on error.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn ensure_owned_minimums_with_reclaim(
    &mut self,
    raw_len: usize,
    target_size: usize,
    arena_cap: usize,
  ) -> Result<InsertSim, HpackError> {
    let live_count = self.state.count;
    let sim = if let TableStorage::Owned { meta, .. } = &self.storage {
      self.state.simulate_insert(meta, raw_len, target_size)?
    } else {
      return Err(HpackError::TableCapacityExceeded);
    };
    let first_ok = if let TableStorage::Owned { bytes, meta } = &mut self.storage {
      reserve_owned_minimums(bytes, meta, live_count, sim, raw_len, arena_cap).is_ok()
    } else {
      return Ok(sim);
    };
    if first_ok {
      return Ok(sim);
    }
    // Initial minimum reservation failed on a live table (empty tables already
    // reclaimed and retried inside `reserve_owned_minimums`): trim slack from
    // both buffers around live entries, re-simulate against the compacted
    // offsets, and retry exact minimums once.
    if live_count > 0 {
      self.reclaim_slack();
      let live_count2 = self.state.count;
      if let TableStorage::Owned { bytes, meta } = &mut self.storage {
        let sim2 = self.state.simulate_insert(meta, raw_len, target_size)?;
        reserve_owned_minimums(bytes, meta, live_count2, sim2, raw_len, arena_cap)?;
        return Ok(sim2);
      }
    }
    Err(HpackError::TableCapacityExceeded)
  }

  /// Secures the minimum heap storage needed to insert an entry with
  /// `name_len` and `value_len` bytes without evicting, mutating live entries,
  /// or performing speculative geometric growth.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn reserve_min_for_lengths(
    &mut self,
    name_len: usize,
    value_len: usize,
  ) -> Result<(), HpackError> {
    let max_usize = usize::try_from(self.state.max_size).unwrap_or(usize::MAX);
    let Some(raw_len) = name_len.checked_add(value_len) else {
      return Ok(());
    };
    let Some(entry_size) = raw_len.checked_add(ENTRY_OVERHEAD) else {
      return Ok(());
    };
    if entry_size > max_usize {
      return Ok(());
    }
    let _ = u32::try_from(name_len).map_err(|_| HpackError::TableCapacityExceeded)?;
    let _ = u32::try_from(value_len).map_err(|_| HpackError::TableCapacityExceeded)?;
    let target_size = max_usize.saturating_sub(entry_size);
    let alloc_limit = usize::try_from(u32::MAX)
      .unwrap_or(usize::MAX)
      .min(usize::try_from(isize::MAX).unwrap_or(usize::MAX));
    let arena_cap = max_usize.saturating_mul(2).min(alloc_limit);
    let _ = self.ensure_owned_minimums_with_reclaim(raw_len, target_size, arena_cap)?;
    Ok(())
  }

  /// Secures the minimum heap storage needed to insert `(name, value)` without
  /// evicting, mutating live entries, or performing speculative geometric
  /// growth. Used by [`super::Encoder`] to coordinate output-buffer and table
  /// minimums before attempting amortized output growth.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn reserve_min_for_insert(
    &mut self,
    name: &[u8],
    value: &[u8],
  ) -> Result<(), HpackError> {
    self.reserve_min_for_lengths(name.len(), value.len())
  }

  /// Inserts `(name, value)` on a bare or disabled table without pulling in
  /// heap allocation code.
  #[inline(always)]
  pub(super) fn insert_bare(&mut self, name: &[u8], value: &[u8]) -> Result<(), HpackError> {
    match &mut self.storage {
      TableStorage::Borrowed { bytes, meta } => {
        self.state.insert_borrowed(bytes, meta, name, value)
      }
      TableStorage::Disabled => {
        // `max_size == 0` so every entry (`>= 32` octets) clears per RFC 7541 §4.4.
        self.state.clear();
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      TableStorage::Owned { .. } => Err(HpackError::TableCapacityExceeded),
    }
  }

  /// Inserts `(name, value)` at the front of the dynamic table (HPACK index
  /// `62`), evicting oldest entries as required by RFC 7541 §4.4.
  ///
  /// Per RFC 7541 §4.4, attempting to insert an entry larger than `max_size()`
  /// is not an error: it empties the dynamic table and returns `Ok(())`.
  ///
  /// On allocation or capacity failure, leaves all existing entries unchanged.
  #[inline(always)]
  pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<(), HpackError> {
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    if !self.is_borrowed_or_disabled() {
      return self.insert_owned(name, value);
    }
    self.insert_bare(name, value)
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn insert_owned(&mut self, name: &[u8], value: &[u8]) -> Result<(), HpackError> {
    let max_usize = usize::try_from(self.state.max_size).unwrap_or(usize::MAX);
    let Some(raw_len) = name.len().checked_add(value.len()) else {
      self.state.clear();
      return Ok(());
    };
    let Some(entry_size) = raw_len.checked_add(ENTRY_OVERHEAD) else {
      self.state.clear();
      return Ok(());
    };
    if entry_size > max_usize {
      self.state.clear();
      return Ok(());
    }

    let _ = u32::try_from(name.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    let _ = u32::try_from(value.len()).map_err(|_| HpackError::TableCapacityExceeded)?;
    // `entry_size <= max_usize` was checked above, so `max_usize - entry_size`
    // is exact and avoids `usize::MAX` saturation on 32-bit targets with
    // `max_size == u32::MAX`.
    let target_size = max_usize.saturating_sub(entry_size);
    let alloc_limit = usize::try_from(u32::MAX)
      .unwrap_or(usize::MAX)
      .min(usize::try_from(isize::MAX).unwrap_or(usize::MAX));
    let arena_cap = max_usize.saturating_mul(2).min(alloc_limit);

    // Phase 1: secure minimum required storage for both buffers (reclaiming
    // idle or speculative slack capacity if needed) before attempting optional
    // geometric growth.
    let InsertSim {
      sim_count,
      sim_write_pos,
      compacted_end,
    } = self.ensure_owned_minimums_with_reclaim(raw_len, target_size, arena_cap)?;

    let TableStorage::Owned { bytes, meta } = &mut self.storage else {
      return Err(HpackError::TableCapacityExceeded);
    };

    // Phase 2: both minimum requirements are now satisfied; optionally grow
    // geometrically for amortized O(1) steady-state throughput, falling back
    // to the already-secured minimums.
    let mut meta_target: Option<usize> = None;
    let min_slots = sim_count.saturating_add(1);
    if sim_count >= meta.len() {
      let max_slots = max_entries_for_size(max_usize);
      let geom_slots = meta
        .len()
        .max(4)
        .saturating_mul(2)
        .min(max_slots)
        .max(min_slots);
      let chosen = if geom_slots <= meta.capacity()
        || meta
          .try_reserve_exact(geom_slots.saturating_sub(meta.len()))
          .is_ok()
      {
        geom_slots
      } else {
        min_slots
      };
      meta_target = Some(chosen);
    }

    let need_write_end = sim_write_pos.checked_add(raw_len);
    let arena_plan = if need_write_end.is_some_and(|end| end <= bytes.len()) {
      ArenaPlan::Append
    } else if let Some(end) = need_write_end
      && end <= arena_cap
    {
      let geom = bytes
        .len()
        .max(256)
        .saturating_mul(2)
        .max(end)
        .min(arena_cap);
      let geom_reserved = geom <= bytes.capacity()
        || bytes
          .try_reserve_exact(geom.saturating_sub(bytes.len()))
          .is_ok();
      if geom_reserved {
        ArenaPlan::GrowAppend(geom)
      } else if compacted_end <= bytes.len() {
        ArenaPlan::Compact
      } else {
        ArenaPlan::CompactGrow(compacted_end)
      }
    } else if compacted_end <= bytes.len() {
      ArenaPlan::Compact
    } else {
      ArenaPlan::CompactGrow(compacted_end)
    };

    self.state.evict_to_target(meta, target_size);

    match arena_plan {
      ArenaPlan::Append => {}
      ArenaPlan::GrowAppend(target) => {
        while bytes.len() < target && bytes.len() < bytes.capacity() {
          bytes.push(0);
        }
      }
      ArenaPlan::Compact => {
        self.state.compact(bytes, meta);
      }
      ArenaPlan::CompactGrow(target) => {
        self.state.compact(bytes, meta);
        while bytes.len() < target && bytes.len() < bytes.capacity() {
          bytes.push(0);
        }
      }
    }

    if let Some(target_slots) = meta_target {
      if self.state.head > 0 && self.state.head < meta.len() {
        rotate_left_no_panic(meta.as_mut_slice(), self.state.head);
      }
      self.state.head = 0;
      while meta.len() < target_slots && meta.len() < meta.capacity() {
        meta.push(EntryMeta::default());
      }
    }

    self.state.write_entry(bytes, meta, name, value, entry_size)
  }

  #[inline]
  fn slices(&self) -> (&[u8], &[EntryMeta]) {
    match &self.storage {
      TableStorage::Disabled => (&[], &[]),
      TableStorage::Borrowed { bytes, meta } => (bytes, meta),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      TableStorage::Owned { bytes, meta } => (bytes, meta),
    }
  }
}
