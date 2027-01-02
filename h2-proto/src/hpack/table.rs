//! RFC 7541 §4 HPACK FIFO dynamic table across bare `no_std` and heap tiers.
//!
//! Stores header bytes in a contiguous byte arena (compacted on wrap) and entry
//! descriptors in a circular ring buffer, guaranteeing zero per-entry heap
//! allocations and zero `unsafe`.
//!
//! One algorithm works on both slices, whoever owns them: the caller
//! ([`Slices`]), or the table itself (`Blocks`), which asks for more memory before
//! an entry goes in.

use core::fmt;
#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::{Allocator, Global};

use super::{
  ENTRY_OVERHEAD, HpackError, Tag, choose::Seen, octets::same, static_table::STATIC_TABLE_LEN,
};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{
  block::{Block, Reserved},
  error::NoMemory,
};

/// Metadata descriptor for one entry stored in a [`DynamicTable`].
///
/// Exposed so bare `no_std` callers can allocate a fixed-size `[EntryMeta; N]`
/// backing array without heap allocation (see [`max_entries_for_size`]).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct EntryMeta {
  name_offset: u32,
  name_len: u32,
  value_len: u32,
  tag: Tag,
  seen: Seen,
}

impl EntryMeta {
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  pub(super) const EMPTY: Self = Self {
    name_offset: 0,
    name_len: 0,
    value_len: 0,
    tag: Tag::NONE,
    seen: Seen::EMPTY,
  };

  #[inline]
  pub(super) const fn tag(&self) -> Tag {
    self.tag
  }

  #[inline]
  pub(super) const fn seen(&self) -> Seen {
    self.seen
  }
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

/// Post-eviction occupancy computed read-only during insertion preflight.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct InsertSim {
  sim_count: usize,
  sim_write_pos: usize,
  compacted_end: usize,
}

/// Where a table keeps the octets of its entries, and where each of them lies.
pub(super) trait Memory {
  /// Whether it can ever have more than it has now.
  const GROWS: bool;

  fn parts(&self) -> (&[u8], &[EntryMeta]);
  fn parts_mut(&mut self) -> (&mut [u8], &mut [EntryMeta]);

  /// The largest `max_size` that there can be memory for.
  fn limit(&self) -> u32;

  /// Asks for `need` octets, better for `ample` of them. `false` changes nothing.
  fn grow_octets(&mut self, need: usize, ample: usize) -> bool;

  /// Asks for `need` places for entries, better for `ample` of them.
  fn grow_entries(&mut self, need: usize, ample: usize) -> bool;

  /// Gives back what can be given back. The table is empty.
  fn release(&mut self);
}

/// Two slices of the caller.
pub(super) struct Slices<'a> {
  octets: &'a mut [u8],
  entries: &'a mut [EntryMeta],
}

impl Memory for Slices<'_> {
  const GROWS: bool = false;

  #[inline]
  fn parts(&self) -> (&[u8], &[EntryMeta]) {
    (self.octets, self.entries)
  }

  #[inline]
  fn parts_mut(&mut self) -> (&mut [u8], &mut [EntryMeta]) {
    (self.octets, self.entries)
  }

  #[inline]
  fn limit(&self) -> u32 {
    let entries = self
      .entries
      .len()
      .saturating_mul(ENTRY_OVERHEAD)
      .saturating_add(ENTRY_OVERHEAD.saturating_sub(1));
    u32::try_from(self.octets.len().min(entries)).unwrap_or(u32::MAX)
  }

  #[inline]
  fn grow_octets(&mut self, _: usize, _: usize) -> bool {
    false
  }

  #[inline]
  fn grow_entries(&mut self, _: usize, _: usize) -> bool {
    false
  }

  #[inline]
  fn release(&mut self) {}
}

cfg_heap! {
  /// Two blocks, which grow with what is inserted.
  pub(super) struct Blocks<A: Allocator = Global> {
    octets: Block<u8, A>,
    entries: Block<EntryMeta, A>,
    largest: u32,
  }

  impl<A: Allocator> Memory for Blocks<A> {
    const GROWS: bool = true;

    #[inline]
    fn parts(&self) -> (&[u8], &[EntryMeta]) {
      (self.octets.as_slice(), self.entries.as_slice())
    }

    #[inline]
    fn parts_mut(&mut self) -> (&mut [u8], &mut [EntryMeta]) {
      (self.octets.as_mut(), self.entries.as_mut())
    }

    #[inline]
    fn limit(&self) -> u32 {
      self.largest
    }

    #[inline]
    fn grow_octets(&mut self, need: usize, ample: usize) -> bool {
      self.octets.grow(need, ample).is_ok()
    }

    #[inline]
    fn grow_entries(&mut self, need: usize, ample: usize) -> bool {
      self.entries.grow(need, ample).is_ok()
    }

    #[inline]
    fn release(&mut self) {
      self.octets.release();
      self.entries.release();
    }
  }
}

/// How the next entry gets its place, once there is memory for it.
struct Placement {
  /// The size of the entry in the sense of RFC 7541 §4.1.
  entry_size: usize,
  /// What the older entries may still have after the eviction.
  target_size: usize,
  /// The octets have to move to the front first.
  compacts: bool,
}

/// Result of a single-pass bare-table scan for a field and its name.
pub(super) enum ScanMatch<'a> {
  Exact(usize, &'a EntryMeta),
  NameOnly(usize, &'a EntryMeta),
  None,
}

/// Metadata cursor state kept separate from the [`Memory`] so that the backing
/// slices and the cursor are borrowed disjointly.
#[derive(Copy, Clone)]
struct TableState {
  max_size: u32,
  /// How many entries have gone in since the start, as far as the number goes.
  inserted: usize,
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
      inserted: 0,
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

  /// Puts an entry in front if there is room for it as everything lies, and changes
  /// nothing otherwise.
  #[inline]
  fn append(
    &mut self,
    bytes: &mut [u8],
    meta: &mut [EntryMeta],
    name: &[u8],
    value: &[u8],
    tag: Tag,
  ) -> Option<()> {
    let raw_len = name.len().checked_add(value.len())?;
    let size = self
      .size
      .checked_add(raw_len)?
      .checked_add(ENTRY_OVERHEAD)?;
    if size > self.max_size as usize || self.count >= meta.len() {
      return None;
    }
    let end = self.write_pos.checked_add(raw_len)?;
    let (its_name, rest) = bytes
      .get_mut(self.write_pos..end)?
      .split_at_mut_checked(name.len())?;
    let (its_value, _) = rest.split_at_mut_checked(value.len())?;
    let slot = meta.get_mut(ring_slot(self.head, self.count, meta.len()))?;
    // The size of a table fits in 32 bits, so the lengths do.
    *slot = EntryMeta {
      name_offset: u32::try_from(self.write_pos).ok()?,
      name_len: name.len() as u32,
      value_len: value.len() as u32,
      tag,
      seen: Seen::default(),
    };
    its_name.copy_from_slice(name);
    its_value.copy_from_slice(value);
    self.write_pos = end;
    self.inserted = self.inserted.wrapping_add(1);
    self.count = self.count.saturating_add(1);
    self.size = size;
    Some(())
  }

  #[inline]
  fn write_entry(
    &mut self,
    bytes: &mut [u8],
    meta: &mut [EntryMeta],
    name: &[u8],
    value: &[u8],
    entry_size: usize,
    tag: Tag,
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
      tag,
      seen: Seen::default(),
    };

    self.write_pos = start.saturating_add(raw_len);
    self.inserted = self.inserted.wrapping_add(1);
    self.count = count.saturating_add(1);
    self.size = self.size.saturating_add(entry_size);
    Ok(())
  }

  /// Lays the ring out from the front, oldest entry first, so that more places can
  /// be put behind it.
  fn unroll(&mut self, meta: &mut [EntryMeta]) {
    // Three reversals in place of `slice::rotate_left`, which can panic.
    if self.head > 0
      && let Some((left, right)) = meta.split_at_mut_checked(self.head)
    {
      left.reverse();
      right.reverse();
      meta.reverse();
      self.head = 0;
    }
  }
}

/// How many places and octets a table asks for first. A head has about as many.
const FIRST_ENTRIES: usize = 16;
const FIRST_OCTETS: usize = 1_024;

/// A dynamic table over memory of one kind.
pub(super) struct Table<M> {
  memory: M,
  state: TableState,
}

impl<M: Memory> Table<M> {
  /// The entry with 0-based index `rel_index`, `0` being the newest.
  #[inline]
  pub(super) fn get(&self, rel_index: usize) -> Option<(&[u8], &[u8])> {
    let (name, value, _) = self.get_tagged(rel_index)?;
    Some((name, value))
  }

  /// As [`get`](Self::get), with the tag of the entry.
  #[inline]
  pub(super) fn get_tagged(&self, rel_index: usize) -> Option<(&[u8], &[u8], Tag)> {
    let entry = self.entry(rel_index)?;
    let (name, value) = self.octets_of(entry)?;
    Some((name, value, entry.tag))
  }

  #[inline]
  fn entry(&self, rel_index: usize) -> Option<&EntryMeta> {
    let (_, entries) = self.memory.parts();
    entries.get(self.slot(rel_index, entries.len())?)
  }

  /// Returns the live entry descriptor at `rel_index` without comparing octets.
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  #[inline]
  pub(super) fn entry_for_test(&self, rel_index: usize) -> Option<&EntryMeta> {
    self.entry(rel_index)
  }

  /// Where the entry lies in the ring, which has `cap` places.
  #[inline]
  fn slot(&self, rel_index: usize, cap: usize) -> Option<usize> {
    if rel_index >= self.state.count {
      return None;
    }
    let offset_from_head = self.state.count.saturating_sub(1).saturating_sub(rel_index);
    Some(ring_slot(self.state.head, offset_from_head, cap))
  }

  /// The name and the value of `entry`.
  #[inline]
  fn octets_of(&self, entry: &EntryMeta) -> Option<(&[u8], &[u8])> {
    let (octets, _) = self.memory.parts();
    let octets = octets.get(entry.name_offset as usize..)?;
    let (name, octets) = octets.split_at_checked(entry.name_len as usize)?;
    Some((name, octets.get(..entry.value_len as usize)?))
  }

  /// The entry at `rel_index`, if there is one with this name and value.
  #[inline(always)]
  pub(super) fn with_field(
    &self,
    rel_index: usize,
    name: &[u8],
    value: &[u8],
  ) -> Option<&EntryMeta> {
    let entry = self.entry(rel_index)?;
    // The lengths lie beside each other, and nearly always settle it.
    if entry.value_len as usize != value.len() || entry.name_len as usize != name.len() {
      return None;
    }
    let (its_name, its_value) = self.octets_of(entry)?;
    (same(its_value, value) && same(its_name, name)).then_some(entry)
  }

  /// The entry at `rel_index`, if there is one with this name.
  #[inline]
  pub(super) fn with_name(&self, rel_index: usize, name: &[u8]) -> Option<&EntryMeta> {
    let entry = self.entry(rel_index)?;
    if entry.name_len as usize != name.len() {
      return None;
    }
    let (its_name, _) = self.octets_of(entry)?;
    same(its_name, name).then_some(entry)
  }

  /// Single-pass scan over the table for a bare encoder without hash places,
  /// returning an exact `(name, value)` match or the newest name-only match.
  #[inline]
  pub(super) fn scan_field_or_name(
    &self,
    name: &[u8],
    value: &[u8],
    want_name: bool,
  ) -> ScanMatch<'_> {
    let mut first_name = None;
    let (octets, entries) = self.memory.parts();
    let cap = entries.len();
    let count = self.state.count;
    let head = self.state.head;
    for rel_index in 0..count {
      let offset = count.saturating_sub(1).saturating_sub(rel_index);
      let Some(entry) = entries.get(ring_slot(head, offset, cap)) else {
        continue;
      };
      if entry.name_len as usize != name.len() {
        continue;
      }
      let val_matches_len = entry.value_len as usize == value.len();
      if !val_matches_len && (!want_name || first_name.is_some()) {
        continue;
      }
      let Some(slice) = octets.get(entry.name_offset as usize..) else {
        continue;
      };
      let Some((its_name, rest)) = slice.split_at_checked(entry.name_len as usize) else {
        continue;
      };
      if !same(its_name, name) {
        continue;
      }
      if val_matches_len
        && let Some(its_value) = rest.get(..entry.value_len as usize)
        && same(its_value, value)
      {
        return ScanMatch::Exact(rel_index, entry);
      }
      if want_name && first_name.is_none() {
        first_name = Some((rel_index, entry));
      }
    }
    match first_name {
      Some((at, entry)) => ScanMatch::NameOnly(at, entry),
      None => ScanMatch::None,
    }
  }

  /// Notes `seen` with the entry at `rel_index`.
  #[inline]
  pub(super) fn remember(&mut self, rel_index: usize, seen: Seen) {
    let cap = self.memory.parts().1.len();
    if let Some(slot) = self.slot(rel_index, cap)
      && let Some(entry) = self.memory.parts_mut().1.get_mut(slot)
    {
      entry.seen = seen;
    }
  }

  /// The number of the newest entry, as far as 16 bits go. Each one that goes in gets
  /// the next, and one that is taken back leaves its number to another.
  #[inline]
  pub(super) const fn number(&self) -> u16 {
    self.state.inserted as u16
  }

  /// Counts from `inserted`. The table is empty.
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  pub(super) fn start_at(&mut self, inserted: usize) {
    assert_eq!(self.state.count, 0);
    self.state.inserted = inserted;
  }

  /// Makes sure that there is memory for an entry of these lengths, and says how it
  /// gets its place. `None` means that the entry is larger than the whole table.
  ///
  /// No entry is evicted or changed here, so after an error the table is what it
  /// was.
  fn make_room(
    &mut self,
    name_len: usize,
    value_len: usize,
  ) -> Result<Option<Placement>, HpackError> {
    let max = usize::try_from(self.state.max_size).unwrap_or(usize::MAX);
    let Some(raw_len) = name_len.checked_add(value_len) else {
      return Ok(None);
    };
    let Some(entry_size) = raw_len.checked_add(ENTRY_OVERHEAD) else {
      return Ok(None);
    };
    if entry_size > max {
      return Ok(None);
    }
    let target_size = max.saturating_sub(entry_size);
    let (octets, entries) = self.memory.parts();
    let have = octets.len();
    let places = entries.len();
    // Twice the size of the table is the most that the octets take: then a move to
    // the front frees at least as much as it moves.
    let most = max
      .saturating_mul(2)
      .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX));
    // Once backing storage covers `max` and a ring slot is guaranteed free after
    // eviction, eviction and compaction cannot fail, so skip the preflight walk.
    let has_slot = self.state.count < places
      || (places > 0 && self.state.count == places && self.state.size > target_size);
    if have >= max && has_slot {
      let fits_tail = self
        .state
        .write_pos
        .checked_add(raw_len)
        .is_some_and(|end| end <= have);
      if fits_tail || !M::GROWS || have >= most {
        return Ok(Some(Placement {
          entry_size,
          target_size,
          compacts: !fits_tail,
        }));
      }
    }
    self.make_room_slow(raw_len, entry_size, target_size, max, most)
  }

  /// Preflight simulation and growth path for [`make_room`](Self::make_room)
  /// when backing storage may still need to grow or reject an entry.
  #[cold]
  fn make_room_slow(
    &mut self,
    raw_len: usize,
    entry_size: usize,
    target_size: usize,
    max: usize,
    most: usize,
  ) -> Result<Option<Placement>, HpackError> {
    let (octets, entries) = self.memory.parts();
    let have = octets.len();
    let places = entries.len();
    let sim = self.state.simulate_insert(entries, raw_len, target_size)?;

    if sim.sim_count >= places {
      if !M::GROWS {
        return Err(HpackError::TableCapacityExceeded);
      }
      let need = sim.sim_count.saturating_add(1);
      let ample = places
        .saturating_mul(2)
        .max(FIRST_ENTRIES)
        .min(max_entries_for_size(max));
      self.state.unroll(self.memory.parts_mut().1);
      if !self.memory.grow_entries(need, ample) {
        return Err(HpackError::TableCapacityExceeded);
      }
    }

    let ample = have.saturating_mul(2).max(FIRST_OCTETS).min(most);
    let end = sim.sim_write_pos.saturating_add(raw_len);
    let compacts = if end <= have || (end <= most && self.memory.grow_octets(end, ample)) {
      false
    } else if sim.compacted_end <= have || self.memory.grow_octets(sim.compacted_end, ample) {
      true
    } else {
      return Err(HpackError::TableCapacityExceeded);
    };
    Ok(Some(Placement {
      entry_size,
      target_size,
      compacts,
    }))
  }

  #[inline]
  pub(super) const fn max_size(&self) -> u32 {
    self.state.max_size
  }

  /// How many entries there are.
  #[inline]
  pub(super) const fn len(&self) -> usize {
    self.state.count
  }

  /// The largest `max_size` that there can be memory for.
  #[inline]
  pub(super) fn limit(&self) -> u32 {
    self.memory.limit()
  }

  /// Looks up a 1-based HPACK dynamic index (`>= 62`).
  #[inline]
  pub(super) fn get_hpack(&self, hpack_index: usize) -> Option<(&[u8], &[u8])> {
    self.get(hpack_index.checked_sub(STATIC_TABLE_LEN.saturating_add(1))?)
  }

  /// As [`get_hpack`](Self::get_hpack), with the tag of the entry.
  #[inline]
  pub(super) fn get_hpack_tagged(&self, hpack_index: usize) -> Option<(&[u8], &[u8], Tag)> {
    self.get_tagged(hpack_index.checked_sub(STATIC_TABLE_LEN.saturating_add(1))?)
  }

  #[inline]
  pub(super) fn clear(&mut self) {
    self.state.clear();
  }

  /// Evicts what is too much for `new_max` (RFC 7541 §4.3). A table that is empty
  /// then gives its memory back.
  pub(super) fn set_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    let max = usize::try_from(new_max).map_err(|_| HpackError::TableCapacityExceeded)?;
    if new_max > self.memory.limit() {
      return Err(HpackError::TableCapacityExceeded);
    }
    self.state.max_size = new_max;
    self.state.evict_to_target(self.memory.parts().1, max);
    if self.state.count == 0 {
      self.state.clear();
      self.memory.release();
    }
    Ok(())
  }

  /// Planted-fault helper: lowers `max_size` without evicting entries that no
  /// longer fit.
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  pub(super) fn set_max_size_without_evict_for_test(
    &mut self,
    new_max: u32,
  ) -> Result<(), HpackError> {
    if new_max > self.memory.limit() {
      return Err(HpackError::TableCapacityExceeded);
    }
    self.state.max_size = new_max;
    Ok(())
  }

  /// Where [`undo`](Self::undo) goes back to.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(super) fn mark(&self) -> usize {
    self.state.inserted
  }

  /// Takes out what has gone in since `mark`. What was evicted for it stays out.
  ///
  /// A peer that never saw these entries still has the evicted ones. That does no
  /// harm: an index counts from the newest entry, and an entry lives as long as all in
  /// front of it leave room for it. So both sides agree on every entry that this table
  /// still has, now and after whatever goes in next.
  #[cfg(any(feature = "alloc", feature = "std"))]
  pub(super) fn undo(&mut self, mark: usize) {
    let since = self.state.inserted.wrapping_sub(mark);
    let (_, entries) = self.memory.parts();
    for _ in 0..since {
      let Some(newest) = self.state.count.checked_sub(1) else {
        break;
      };
      let slot = ring_slot(self.state.head, newest, entries.len());
      let Some(entry) = entries.get(slot) else {
        break;
      };
      let size = (entry.name_len as usize)
        .saturating_add(entry.value_len as usize)
        .saturating_add(ENTRY_OVERHEAD);
      self.state.size = self.state.size.saturating_sub(size);
      self.state.write_pos = entry.name_offset as usize;
      self.state.count = newest;
    }
    self.state.inserted = mark;
    if self.state.count == 0 {
      self.state.clear();
    }
  }

  /// Puts `(name, value)` in front, and evicts what has no place behind it
  /// (RFC 7541 §4.4). An error changes nothing.
  #[inline]
  pub(super) fn insert(&mut self, name: &[u8], value: &[u8], tag: Tag) -> Result<(), HpackError> {
    let (octets, entries) = self.memory.parts_mut();
    match self.state.append(octets, entries, name, value, tag) {
      Some(()) => Ok(()),
      None => self.insert_after_all(name, value, tag),
    }
  }

  /// As [`insert`](Self::insert), when something has to make room first.
  fn insert_after_all(&mut self, name: &[u8], value: &[u8], tag: Tag) -> Result<(), HpackError> {
    let Some(place) = self.make_room(name.len(), value.len())? else {
      // RFC 7541 §4.4: an entry larger than the table empties it.
      self.state.clear();
      return Ok(());
    };
    let (octets, entries) = self.memory.parts_mut();
    self.state.evict_to_target(entries, place.target_size);
    if place.compacts {
      self.state.compact(octets, entries);
    }
    self
      .state
      .write_entry(octets, entries, name, value, place.entry_size, tag)
  }
}

/// RFC 7541 §4 FIFO dynamic header table with exact 32-octet per-entry
/// overhead accounting.
///
/// Supports three backing modes:
/// - [`DynamicTable::disabled`]: zero-size table (`max_size == 0`, zero memory).
/// - [`DynamicTable::from_buffers`]: bare `no_std` table backed by caller
///   slices with zero heap allocation.
/// - `DynamicTable::new` (on `std` and `alloc` tiers): lazy heap
///   storage that allocates nothing until entries are inserted and never
///   exceeds `max_size`.
pub struct DynamicTable<'a>(pub(super) AnyTable<'a>);

/// Which memory a [`DynamicTable`] has. Those who care for the difference match on
/// it once, and work on one of the two then.
pub(super) enum AnyTable<'a> {
  Slices(Table<Slices<'a>>),
  #[cfg(any(feature = "alloc", feature = "std"))]
  Blocks(Table<Blocks>),
}

/// Runs the same expression on the table inside, whichever it is.
macro_rules! on_table {
  ($table:expr, $inner:ident => $body:expr) => {
    match $table {
      AnyTable::Slices($inner) => $body,
      #[cfg(any(feature = "alloc", feature = "std"))]
      AnyTable::Blocks($inner) => $body,
    }
  };
}
pub(super) use on_table;

impl fmt::Debug for DynamicTable<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DynamicTable")
      .field("size", &self.size())
      .field("max_size", &self.max_size())
      .field("len", &self.len())
      .finish_non_exhaustive()
  }
}

impl DynamicTable<'static> {
  /// Constructs a zero-capacity dynamic table (`max_size == 0`) using no
  /// backing buffer or heap allocation.
  #[inline]
  pub const fn disabled() -> Self {
    Self::from_validated_buffers(0, &mut [], &mut [])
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
      Self(AnyTable::Blocks(Table::<Blocks>::new(max_size, u32::MAX)))
    }
  }

  /// The most octets of the names and values in a table of `largest`: twice that,
  /// see `Table::make_room`.
  const fn most_octets(largest: u32) -> usize {
    (largest as usize).saturating_mul(2)
  }

  /// `so_far` and what a table can need whose size never goes above `largest`.
  pub(super) const fn memory(largest: u32, so_far: Reserved) -> Reserved {
    so_far
      .and::<u8>(most_octets(largest))
      .and::<EntryMeta>(max_entries_for_size(largest as usize))
  }

  impl Table<Blocks> {
    /// An empty table of the global heap, whose `max_size` never goes above
    /// `largest`.
    pub(super) const fn new(max_size: u32, largest: u32) -> Self {
      Self {
        memory: Blocks {
          octets: Block::new(most_octets(largest)),
          entries: Block::new(max_entries_for_size(largest as usize)),
          largest,
        },
        state: TableState::new(max_size),
      }
    }
  }

  impl<A: Allocator + Clone> Table<Blocks<A>> {
    /// An empty table in memory of `alloc`, whose `max_size` never goes above
    /// `largest`.
    pub(super) fn new_in(max_size: u32, largest: u32, alloc: A) -> Self {
      Self {
        memory: Blocks {
          octets: Block::new_in(most_octets(largest), alloc.clone()),
          entries: Block::new_in(max_entries_for_size(largest as usize), alloc),
          largest,
        },
        state: TableState::new(max_size),
      }
    }
  }

  impl<A: Allocator> Table<Blocks<A>> {
    /// Takes all the memory that the table can need, and keeps it.
    pub(super) fn take_all(&mut self) -> Result<(), NoMemory> {
      self.state.unroll(self.memory.entries.as_mut());
      self.memory.octets.take_all()?;
      self.memory.entries.take_all()
    }

    /// Compacts the live octets, unrolls the ring, and gives back everything the
    /// live entries do not need. In fixed memory it does nothing.
    pub(super) fn shrink_to_fit(&mut self)
    where
      A: Clone,
    {
      if self.memory.octets.is_kept() || self.memory.entries.is_kept() {
        return;
      }
      if self.state.count == 0 {
        self.state.clear();
        self.memory.release();
        return;
      }
      self
        .state
        .compact(self.memory.octets.as_mut(), self.memory.entries.as_mut());
      self.state.unroll(self.memory.entries.as_mut());
      self.memory.octets.shrink_to(self.state.write_pos);
      self.memory.entries.shrink_to(self.state.count);
    }

    #[cfg(test)]
    pub(super) fn capacities(&self) -> (usize, usize) {
      (self.memory.octets.len(), self.memory.entries.len())
    }

    #[cfg(test)]
    pub(super) const fn live_octets(&self) -> usize {
      self.state.write_pos.saturating_sub(self.state.read_pos)
    }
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
    octets: &'a mut [u8],
    entries: &'a mut [EntryMeta],
  ) -> Self {
    Self(AnyTable::Slices(Table {
      memory: Slices { octets, entries },
      state: TableState::new(max_size),
    }))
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

  #[inline]
  const fn state(&self) -> &TableState {
    on_table!(&self.0, table => &table.state)
  }

  /// Returns the number of live entries in the dynamic table.
  #[inline]
  pub const fn len(&self) -> usize {
    self.state().count
  }

  /// Returns `true` when the dynamic table holds no entries.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.state().count == 0
  }

  /// Returns the current RFC 7541 §4.1 dynamic table size in octets
  /// (`Σ (name.len() + value.len() + 32)`).
  #[inline]
  pub const fn size(&self) -> usize {
    self.state().size
  }

  /// Returns the current maximum dynamic table size in octets.
  #[inline]
  pub const fn max_size(&self) -> u32 {
    self.state().max_size
  }

  /// How many octets, and places for entries, there is memory for.
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  pub(crate) fn capacities(&self) -> (usize, usize) {
    let (octets, entries) = on_table!(&self.0, table => table.memory.parts());
    (octets.len(), entries.len())
  }

  /// Empties all entries from the dynamic table without changing `max_size`.
  #[inline]
  pub fn clear(&mut self) {
    on_table!(&mut self.0, table => table.state.clear());
  }

  /// Returns the `(name, value)` slices for 0-based dynamic index `rel_index`,
  /// where `0` is the most recently inserted entry (HPACK wire index `62`).
  #[inline]
  pub fn get(&self, rel_index: usize) -> Option<(&[u8], &[u8])> {
    on_table!(&self.0, table => table.get(rel_index))
  }

  /// Looks up a 1-based HPACK dynamic index (`>= 62`), returning `None` if
  /// `hpack_index <= 61` or past the end of the table.
  #[inline]
  pub fn get_hpack(&self, hpack_index: usize) -> Option<(&[u8], &[u8])> {
    on_table!(&self.0, table => table.get_hpack(hpack_index))
  }

  /// Updates the dynamic table maximum size per RFC 7541 §4.3, evicting oldest
  /// entries until `self.size() <= new_max`. A table that is empty then gives its
  /// memory back.
  ///
  /// Returns [`HpackError::TableCapacityExceeded`] without modifying `self` if
  /// a bare or disabled table's backing slices cannot hold `new_max`.
  #[inline(always)]
  pub fn set_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    on_table!(&mut self.0, table => table.set_max_size(new_max))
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
    on_table!(&mut self.0, table => table.insert(name, value, Tag::NONE))
  }
}
