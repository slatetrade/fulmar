//! RFC 9204 §3.2 QPACK Dynamic Table: bounded FIFO ring with exact 32-byte
//! per-entry overhead accounting, reference-count eviction protection, and
//! absolute / encoder-relative / pre-base / post-base index conversions.

use std::{collections::VecDeque, vec::Vec};

use super::{FieldTag, QpackError, static_table};
use crate::backend::{self, DataBuf};

/// Per-entry fixed overhead defined by RFC 9204 §3.2.1 (32 octets).
pub(crate) const ENTRY_OVERHEAD: usize = 32;

/// Maximum local dynamic table capacity that `Limits` take (64 KiB), to bound memory and lookup cost even when a peer advertises a larger
/// limit.
pub const MAX_DYNAMIC_TABLE_CAPACITY: usize = 65_536;

/// One entry in the QPACK dynamic table: its name and its value, each held in a
/// tier-selected refcounted byte buffer, so RFC 9204 §4.3.4 `Duplicate` clones both
/// and §4.3.2 Insert with Name Reference clones the referenced name, in O(1) without
/// copying bytes; plus its active reference count on the encoder.
struct DynamicEntry {
  name: DataBuf,
  value: DataBuf,
  /// Number of unacknowledged encoded field sections currently referencing this
  /// entry (encoder side only; always 0 on the decoder).
  refs: usize,
  /// Pre-validated HTTP/3 field metadata (computed once on decoder table
  /// insert; always `UNKNOWN` on encoder tables).
  tag: FieldTag,
}

impl DynamicEntry {
  fn new(name: &[u8], value: &[u8], tag: FieldTag) -> Result<Self, QpackError> {
    name
      .len()
      .checked_add(value.len())
      .ok_or(QpackError::EntryTooLarge)?;
    Ok(Self::with_shared_name(
      backend::copy_from_slice(name),
      value,
      tag,
    ))
  }

  /// An entry that shares the buffer `name` (a handle cloned from a live entry)
  /// and copies only `value`.
  fn with_shared_name(name: DataBuf, value: &[u8], tag: FieldTag) -> Self {
    Self {
      name,
      value: backend::copy_from_slice(value),
      refs: 0,
      tag,
    }
  }

  /// Zero-copy O(1) clone with `refs` reset to `0`, for `Duplicate` (§4.3.4).
  #[inline]
  fn clone_unreferenced(&self) -> Self {
    Self {
      name: self.name.clone(),
      value: self.value.clone(),
      refs: 0,
      tag: self.tag,
    }
  }

  #[inline]
  fn name(&self) -> &[u8] {
    &self.name
  }

  #[inline]
  fn value(&self) -> &[u8] {
    &self.value
  }

  #[inline]
  fn entry_size(&self) -> usize {
    self
      .name
      .len()
      .saturating_add(self.value.len())
      .saturating_add(ENTRY_OVERHEAD)
  }
}

/// One atomic reversible table mutation recorded by [`InsertJournal`].
enum TableOp {
  Evicted(DynamicEntry),
  Inserted,
}

/// Undo log recording entries evicted and inserted during a staged encoder
/// pass so failed field-section framing restores the exact prior table state
/// in O(changes) without cloning live entries.
pub(crate) struct InsertJournal {
  ops: Vec<TableOp>,
}

impl InsertJournal {
  pub(crate) const fn new() -> Self {
    Self { ops: Vec::new() }
  }
}

/// Computes the RFC 9204 §3.2.1 size of a dynamic table entry (`name.len() +
/// value.len() + 32`), returning `None` on overflow.
#[inline]
pub(crate) fn entry_size(name_len: usize, value_len: usize) -> Option<usize> {
  name_len.checked_add(value_len)?.checked_add(ENTRY_OVERHEAD)
}

/// RFC 9204 §3.2 FIFO QPACK Dynamic Table.
///
/// Tracks `insert_count` (total entries ever inserted), `dropped_count` (total
/// entries ever evicted), current byte `size`, active `capacity`, and the
/// configured ceiling `max_capacity`. Used symmetrically by both the QPACK
/// encoder (which additionally tracks `refs` and `known_received_count`) and
/// the QPACK decoder.
pub(crate) struct DynamicTable {
  entries: VecDeque<DynamicEntry>,
  size: usize,
  capacity: usize,
  max_capacity: usize,
  insert_count: u64,
  dropped_count: u64,
  known_received_count: u64,
  enforce_known_received: bool,
}

impl DynamicTable {
  /// Constructs a fresh dynamic table with ceiling `max_capacity` and initial
  /// active capacity `0` (per RFC 9204 §3.2.3, active capacity starts at 0
  /// until a `Set Dynamic Table Capacity` instruction is applied).
  ///
  /// Decoder-oriented default: eviction checks active reference counts only.
  /// For an encoder table that must also forbid evicting entries not yet known
  /// to be received (RFC 9204 §2.1.1), use [`new_encoder`](Self::new_encoder).
  pub fn new(max_capacity: usize) -> Self {
    Self {
      entries: VecDeque::new(),
      size: 0,
      capacity: 0,
      max_capacity,
      insert_count: 0,
      dropped_count: 0,
      known_received_count: 0,
      enforce_known_received: false,
    }
  }

  /// Constructs a fresh encoder-side dynamic table with ceiling `max_capacity`
  /// and initial active capacity `0` that additionally forbids evicting any
  /// entry whose absolute index is at or above `known_received_count`
  /// (RFC 9204 §2.1.1).
  pub fn new_encoder(max_capacity: usize) -> Self {
    Self {
      enforce_known_received: true,
      ..Self::new(max_capacity)
    }
  }

  /// Constructs a fresh dynamic table with active capacity already initialized
  /// to `capacity` (clamped to `max_capacity` via validation).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn with_capacity(max_capacity: usize, capacity: usize) -> Result<Self, QpackError> {
    if capacity > max_capacity {
      return Err(QpackError::InvalidCapacity);
    }
    let mut table = Self::new(max_capacity);
    table.capacity = capacity;
    Ok(table)
  }

  /// Configured maximum capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`).
  #[inline]
  pub(crate) const fn max_capacity(&self) -> usize {
    self.max_capacity
  }

  /// Current active table capacity (`<= max_capacity`).
  #[inline]
  pub(crate) const fn capacity(&self) -> usize {
    self.capacity
  }

  /// Current occupied byte size (sum of `name.len() + value.len() + 32` across
  /// live entries).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn size(&self) -> usize {
    self.size
  }

  /// Number of live entries currently stored in the table.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.entries.len()
  }

  /// Sum of active unacknowledged references across all live entries.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn total_refs(&self) -> u64 {
    self
      .entries
      .iter()
      .map(|e| u64::try_from(e.refs).unwrap_or(u64::MAX))
      .sum()
  }

  /// Snapshot of live `(name, value)` entries in FIFO order.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn entries_snapshot(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
    self
      .entries
      .iter()
      .map(|e| (e.name().to_vec(), e.value().to_vec()))
      .collect()
  }

  /// Total number of entries ever inserted (absolute index of the next insert).
  #[inline]
  pub(crate) const fn insert_count(&self) -> u64 {
    self.insert_count
  }

  /// Total number of entries ever evicted (absolute index of the oldest live entry).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn dropped_count(&self) -> u64 {
    self.dropped_count
  }

  /// Encoder-tracked Known Received Count (`<= insert_count`, RFC 9204 §2.1.4).
  #[inline]
  pub(crate) const fn known_received_count(&self) -> u64 {
    self.known_received_count
  }

  /// Advances `known_received_count` by `inc`, rejecting `0` or overflow past
  /// `max_allowed.min(self.insert_count)` (used by the encoder to reject
  /// increments acknowledging inserts that have not yet been transmitted,
  /// RFC 9204 §4.4.3).
  pub(crate) fn increment_known_received_up_to(
    &mut self,
    inc: u64,
    max_allowed: u64,
  ) -> Result<(), QpackError> {
    if inc == 0 {
      return Err(QpackError::BadInteger);
    }
    let next = self
      .known_received_count
      .checked_add(inc)
      .ok_or(QpackError::BadInteger)?;
    let ceiling = max_allowed.min(self.insert_count);
    if next > ceiling {
      return Err(QpackError::BadInteger);
    }
    self.known_received_count = next;
    Ok(())
  }

  /// Updates `known_received_count` to `max(current, ric)` after acknowledging
  /// a section with Required Insert Count `ric`.
  pub fn note_acknowledged_ric(&mut self, ric: u64) {
    if ric > self.known_received_count && ric <= self.insert_count {
      self.known_received_count = ric;
    }
  }

  /// Computes `MaxEntries` (`floor(max_capacity / 32)`, RFC 9204 §4.5.1.1).
  #[inline]
  pub fn max_entries(&self) -> u64 {
    u64::try_from(self.max_capacity)
      .unwrap_or(u64::MAX)
      .wrapping_shr(5)
  }

  /// Checks whether evicting down to `target_size` would disturb any referenced
  /// entry (`refs > 0`) or, on an encoder table, any entry not yet known to be
  /// received (`abs >= known_received_count`, RFC 9204 §2.1.1).
  fn can_evict_to(&self, target_size: usize) -> bool {
    let mut rem = self.size;
    let mut abs = self.dropped_count;
    for entry in &self.entries {
      if rem <= target_size {
        return true;
      }
      if entry.refs > 0 || (self.enforce_known_received && abs >= self.known_received_count) {
        return false;
      }
      rem = rem.saturating_sub(entry.entry_size());
      abs = abs.saturating_add(1);
    }
    rem <= target_size
  }

  /// Evicts oldest entries until `self.size <= target_size`. Caller must have
  /// checked [`can_evict_to`](Self::can_evict_to) first.
  fn evict_to(&mut self, target_size: usize) {
    while self.size > target_size {
      let Some(old) = self.entries.pop_front() else {
        self.size = 0;
        break;
      };
      self.size = self.size.saturating_sub(old.entry_size());
      self.dropped_count = self.dropped_count.saturating_add(1);
    }
  }

  /// Applies a `Set Dynamic Table Capacity` instruction (RFC 9204 §3.2.3 /
  /// §4.3.1), rejecting `new_cap > max_capacity` or eviction of referenced
  /// entries.
  pub fn set_capacity(&mut self, new_cap: usize) -> Result<(), QpackError> {
    if new_cap > self.max_capacity {
      return Err(QpackError::InvalidCapacity);
    }
    if !self.can_evict_to(new_cap) {
      return Err(QpackError::EvictionBlocked);
    }
    self.evict_to(new_cap);
    self.capacity = new_cap;
    Ok(())
  }

  fn insert_entry(&mut self, entry: DynamicEntry) -> Result<u64, QpackError> {
    let need = entry.entry_size();
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let next_ic = self
      .insert_count
      .checked_add(1)
      .ok_or(QpackError::BadInteger)?;
    let target = self.capacity.saturating_sub(need);
    if !self.can_evict_to(target) {
      return Err(QpackError::EvictionBlocked);
    }
    self.evict_to(target);
    let abs = self.insert_count;
    self.size = self.size.saturating_add(need);
    self.entries.push_back(entry);
    self.insert_count = next_ic;
    Ok(abs)
  }

  fn insert_entry_staged(
    &mut self,
    entry: DynamicEntry,
    journal: &mut InsertJournal,
  ) -> Result<u64, QpackError> {
    let need = entry.entry_size();
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let next_ic = self
      .insert_count
      .checked_add(1)
      .ok_or(QpackError::BadInteger)?;
    let target = self.capacity.saturating_sub(need);
    if !self.can_evict_to(target) {
      return Err(QpackError::EvictionBlocked);
    }
    while self.size > target {
      let Some(old) = self.entries.pop_front() else {
        self.size = 0;
        break;
      };
      self.size = self.size.saturating_sub(old.entry_size());
      self.dropped_count = self.dropped_count.saturating_add(1);
      journal.ops.push(TableOp::Evicted(old));
    }
    let abs = self.insert_count;
    self.size = self.size.saturating_add(need);
    self.entries.push_back(entry);
    self.insert_count = next_ic;
    journal.ops.push(TableOp::Inserted);
    Ok(abs)
  }

  /// Inserts `(name, value)` into the dynamic table (RFC 9204 §3.2.2),
  /// evicting oldest unreferenced entries as needed, and returns the new
  /// entry's absolute index.
  pub(crate) fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, QpackError> {
    let need = entry_size(name.len(), value.len()).ok_or(QpackError::EntryTooLarge)?;
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let tag = if self.enforce_known_received {
      FieldTag::UNKNOWN
    } else {
      crate::validate::classify_regular_field(name, value)
    };
    let entry = DynamicEntry::new(name, value, tag)?;
    self.insert_entry(entry)
  }

  /// Inserts an entry whose name comes from QPACK static-table `static_idx`
  /// (RFC 9204 §4.3.2), reusing the compile-time static name tag on decoder
  /// tables so only `value` is scanned.
  pub(crate) fn insert_with_static_name(
    &mut self,
    static_idx: usize,
    name: &[u8],
    value: &[u8],
  ) -> Result<u64, QpackError> {
    let need = entry_size(name.len(), value.len()).ok_or(QpackError::EntryTooLarge)?;
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let tag = if self.enforce_known_received {
      FieldTag::UNKNOWN
    } else {
      crate::validate::promote_value_tag(static_table::name_tag(static_idx), value)
    };
    let entry = DynamicEntry::new(name, value, tag)?;
    self.insert_entry(entry)
  }

  /// Inserts `(name, value)` like [`insert`](Self::insert) while recording all
  /// evictions and the insertion into `journal` so [`rollback_staged`](Self::rollback_staged)
  /// can restore the exact prior table state if framing fails.
  pub(crate) fn insert_staged(
    &mut self,
    name: &[u8],
    value: &[u8],
    journal: &mut InsertJournal,
  ) -> Result<u64, QpackError> {
    let need = entry_size(name.len(), value.len()).ok_or(QpackError::EntryTooLarge)?;
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let entry = DynamicEntry::new(name, value, FieldTag::UNKNOWN)?;
    self.insert_entry_staged(entry, journal)
  }

  /// Reverts every mutation recorded in `journal` in strict LIFO order,
  /// restoring `entries`, `size`, `insert_count`, and `dropped_count` exactly.
  pub(crate) fn rollback_staged(&mut self, mut journal: InsertJournal) {
    while let Some(op) = journal.ops.pop() {
      match op {
        TableOp::Inserted => {
          if let Some(entry) = self.entries.pop_back() {
            self.size = self.size.saturating_sub(entry.entry_size());
            self.insert_count = self.insert_count.saturating_sub(1);
          }
        }
        TableOp::Evicted(old) => {
          self.size = self.size.saturating_add(old.entry_size());
          self.dropped_count = self.dropped_count.saturating_sub(1);
          self.entries.push_front(old);
        }
      }
    }
  }

  /// Inserts an entry whose name is that of the live entry at encoder-relative index
  /// `rel_index` and whose value is `value` (RFC 9204 §4.3.2, Insert with Name
  /// Reference to the dynamic table), and returns its absolute index. The name's
  /// buffer handle is cloned BEFORE eviction, so referencing the oldest entry stays
  /// valid even if the insert evicts it, and no name byte is copied.
  pub(crate) fn insert_with_name_ref(
    &mut self,
    rel_index: u64,
    value: &[u8],
  ) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let (name, src_name_tag) = {
      let src = self
        .entries
        .get(offset)
        .ok_or(QpackError::BadDynamicIndex)?;
      (src.name.clone(), src.tag.name_only())
    };
    let need = entry_size(name.len(), value.len()).ok_or(QpackError::EntryTooLarge)?;
    if need > self.capacity {
      return Err(QpackError::EntryTooLarge);
    }
    let tag = if self.enforce_known_received {
      FieldTag::UNKNOWN
    } else {
      crate::validate::promote_value_tag(src_name_tag, value)
    };
    self.insert_entry(DynamicEntry::with_shared_name(name, value, tag))
  }

  /// The position in `entries` of the live entry at encoder-relative index `rel`
  /// (RFC 9204 §3.2.4: absolute index `insert_count - 1 - rel`).
  fn encoder_relative_offset(&self, rel: u64) -> Result<usize, QpackError> {
    let abs = self
      .insert_count
      .checked_sub(1)
      .and_then(|top| top.checked_sub(rel))
      .ok_or(QpackError::BadDynamicIndex)?;
    if abs < self.dropped_count || abs >= self.insert_count {
      return Err(QpackError::BadDynamicIndex);
    }
    usize::try_from(abs.saturating_sub(self.dropped_count)).map_err(|_| QpackError::BadDynamicIndex)
  }

  /// Duplicates an existing dynamic entry by encoder-relative index (RFC 9204
  /// §3.2.2 / §4.3.4) in O(1) with zero byte copy by cloning its refcounted
  /// buffer BEFORE eviction so duplicating the oldest entry succeeds even if
  /// inserting the duplicate evicts it.
  pub(crate) fn duplicate(&mut self, rel_index: u64) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let dup = self
      .entries
      .get(offset)
      .ok_or(QpackError::BadDynamicIndex)?
      .clone_unreferenced();
    self.insert_entry(dup)
  }

  /// Staged twin of [`duplicate`](Self::duplicate) recording mutations into
  /// `journal` for rollback if section framing fails.
  pub(crate) fn duplicate_staged(
    &mut self,
    rel_index: u64,
    journal: &mut InsertJournal,
  ) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let dup = self
      .entries
      .get(offset)
      .ok_or(QpackError::BadDynamicIndex)?
      .clone_unreferenced();
    self.insert_entry_staged(dup, journal)
  }

  /// Returns `true` when live entry `abs` sits in the oldest quarter of active
  /// dynamic-table capacity (RFC 9204 §2.1.1.1 draining region) so the encoder
  /// should duplicate it instead of extending references that stall eviction.
  pub(crate) fn is_draining(&self, abs: u64) -> bool {
    let keep = self.capacity.saturating_sub(self.capacity.wrapping_shr(2));
    let drain_limit = self.size.saturating_sub(keep);
    if drain_limit == 0 || abs < self.dropped_count || abs >= self.insert_count {
      return false;
    }
    let Ok(offset) = usize::try_from(abs.saturating_sub(self.dropped_count)) else {
      return false;
    };
    let mut older = 0usize;
    for (idx, entry) in self.entries.iter().enumerate() {
      if idx == offset {
        return older < drain_limit;
      }
      older = older.saturating_add(entry.entry_size());
      if older >= drain_limit {
        return false;
      }
    }
    false
  }

  /// Returns the RFC 9204 §3.2.1 byte size of live entry `abs`, if present.
  pub(crate) fn entry_size_at(&self, abs: u64) -> Option<usize> {
    if abs < self.dropped_count || abs >= self.insert_count {
      return None;
    }
    let offset = usize::try_from(abs.saturating_sub(self.dropped_count)).ok()?;
    self.entries.get(offset).map(DynamicEntry::entry_size)
  }

  /// Looks up a live entry by absolute index (`dropped_count <= abs < insert_count`),
  /// returning `(name, value, tag)`.
  pub(crate) fn get_abs_tagged(&self, abs: u64) -> Result<(&[u8], &[u8], FieldTag), QpackError> {
    if abs < self.dropped_count || abs >= self.insert_count {
      return Err(QpackError::BadDynamicIndex);
    }
    let offset = usize::try_from(abs.saturating_sub(self.dropped_count))
      .map_err(|_| QpackError::BadDynamicIndex)?;
    let entry = self
      .entries
      .get(offset)
      .ok_or(QpackError::BadDynamicIndex)?;
    Ok((entry.name(), entry.value(), entry.tag))
  }

  /// Looks up a live entry by absolute index (`dropped_count <= abs < insert_count`).
  pub fn get_abs(&self, abs: u64) -> Result<(&[u8], &[u8]), QpackError> {
    let (name, value, _) = self.get_abs_tagged(abs)?;
    Ok((name, value))
  }

  /// Looks up a live entry by encoder-stream relative index (RFC 9204 §3.2.4:
  /// `insert_count - 1 - rel`).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub fn get_encoder_relative(&self, rel: u64) -> Result<(&[u8], &[u8]), QpackError> {
    let abs = self
      .insert_count
      .checked_sub(1)
      .and_then(|top| top.checked_sub(rel))
      .ok_or(QpackError::BadDynamicIndex)?;
    self.get_abs(abs)
  }

  /// Looks up a live entry by field-section pre-base relative index (RFC 9204
  /// §3.2.5: `base - 1 - rel`, enforcing `abs < ric`), returning `(name, value, tag)`.
  pub(crate) fn get_pre_base_tagged(
    &self,
    base: u64,
    ric: u64,
    rel: u64,
  ) -> Result<(&[u8], &[u8], FieldTag), QpackError> {
    let abs = base
      .checked_sub(1)
      .and_then(|top| top.checked_sub(rel))
      .ok_or(QpackError::BadDynamicIndex)?;
    if abs >= ric {
      return Err(QpackError::BadDynamicIndex);
    }
    self.get_abs_tagged(abs)
  }

  /// Looks up a live entry by field-section post-base index (RFC 9204 §3.2.6:
  /// `base + post_base`, enforcing `abs < ric`), returning `(name, value, tag)`.
  pub(crate) fn get_post_base_tagged(
    &self,
    base: u64,
    ric: u64,
    post_base: u64,
  ) -> Result<(&[u8], &[u8], FieldTag), QpackError> {
    let abs = base
      .checked_add(post_base)
      .ok_or(QpackError::BadDynamicIndex)?;
    if abs >= ric {
      return Err(QpackError::BadDynamicIndex);
    }
    self.get_abs_tagged(abs)
  }

  /// Increments the encoder reference count of live entry `abs`.
  pub fn add_ref(&mut self, abs: u64) -> Result<(), QpackError> {
    if abs < self.dropped_count || abs >= self.insert_count {
      return Err(QpackError::BadDynamicIndex);
    }
    let offset = usize::try_from(abs.saturating_sub(self.dropped_count))
      .map_err(|_| QpackError::BadDynamicIndex)?;
    let entry = self
      .entries
      .get_mut(offset)
      .ok_or(QpackError::BadDynamicIndex)?;
    entry.refs = entry.refs.checked_add(1).ok_or(QpackError::BadInteger)?;
    Ok(())
  }

  /// Decrements the encoder reference count of entry `abs` (a no-op if already
  /// evicted or zero).
  pub fn release_ref(&mut self, abs: u64) {
    if abs < self.dropped_count || abs >= self.insert_count {
      return;
    }
    if let Ok(offset) = usize::try_from(abs.saturating_sub(self.dropped_count))
      && let Some(entry) = self.entries.get_mut(offset)
    {
      entry.refs = entry.refs.saturating_sub(1);
    }
  }

  /// Searches live entries newest-to-oldest for an exact `(name, value)` match
  /// with absolute index `< max_abs_exclusive`, returning its absolute index.
  pub fn find_name_value(&self, name: &[u8], value: &[u8], max_abs_exclusive: u64) -> Option<u64> {
    let upper = self.insert_count.min(max_abs_exclusive);
    if upper <= self.dropped_count {
      return None;
    }
    let count = usize::try_from(upper.saturating_sub(self.dropped_count)).ok()?;
    let mut i = count;
    while i > 0 {
      i = i.saturating_sub(1);
      if let Some(entry) = self.entries.get(i)
        && entry.name() == name
        && entry.value() == value
      {
        return self.dropped_count.checked_add(u64::try_from(i).ok()?);
      }
    }
    None
  }

  /// Searches live entries newest-to-oldest for a `name` match with absolute
  /// index `< max_abs_exclusive`, returning its absolute index.
  pub fn find_name(&self, name: &[u8], max_abs_exclusive: u64) -> Option<u64> {
    let upper = self.insert_count.min(max_abs_exclusive);
    if upper <= self.dropped_count {
      return None;
    }
    let count = usize::try_from(upper.saturating_sub(self.dropped_count)).ok()?;
    let mut i = count;
    while i > 0 {
      i = i.saturating_sub(1);
      if let Some(entry) = self.entries.get(i)
        && entry.name() == name
      {
        return self.dropped_count.checked_add(u64::try_from(i).ok()?);
      }
    }
    None
  }
}

/// Encodes `Required Insert Count` per RFC 9204 §4.5.1.1 without integer
/// division: `0` encodes as `0`; non-zero encodes as
/// `(ric mod (2 * MaxEntries)) + 1`, using the full advertised `u64`
/// `max_table_capacity`.
pub(crate) fn encode_required_insert_count(
  ric: u64,
  max_table_capacity: u64,
) -> Result<u64, QpackError> {
  if ric == 0 {
    return Ok(0);
  }
  let max_entries = max_table_capacity.wrapping_shr(5);
  if max_entries == 0 {
    return Err(QpackError::DynamicReference);
  }
  let full_range = max_entries.checked_mul(2).ok_or(QpackError::BadInteger)?;
  let rem = ric.checked_rem(full_range).ok_or(QpackError::BadInteger)?;
  rem.checked_add(1).ok_or(QpackError::BadInteger)
}

/// Decodes `EncodedInsertCount` into `Required Insert Count` per RFC 9204
/// §4.5.1.1 using checked arithmetic (`checked_div`, no `/` operator) and the
/// full advertised `u64` `max_table_capacity`.
pub(crate) fn decode_required_insert_count(
  encoded_ric: u64,
  max_table_capacity: u64,
  total_insert_count: u64,
) -> Result<u64, QpackError> {
  if encoded_ric == 0 {
    return Ok(0);
  }
  let max_entries = max_table_capacity.wrapping_shr(5);
  if max_entries == 0 {
    return Err(QpackError::DynamicReference);
  }
  let full_range = max_entries.checked_mul(2).ok_or(QpackError::BadInteger)?;
  if encoded_ric > full_range {
    return Err(QpackError::BadInteger);
  }
  let max_value = total_insert_count
    .checked_add(max_entries)
    .ok_or(QpackError::BadInteger)?;
  let quot = max_value
    .checked_div(full_range)
    .ok_or(QpackError::BadInteger)?;
  let max_wrapped = quot.checked_mul(full_range).ok_or(QpackError::BadInteger)?;
  let mut ric = max_wrapped
    .checked_add(encoded_ric)
    .and_then(|v| v.checked_sub(1))
    .ok_or(QpackError::BadInteger)?;
  if ric > max_value {
    if ric <= full_range {
      return Err(QpackError::BadInteger);
    }
    ric = ric.checked_sub(full_range).ok_or(QpackError::BadInteger)?;
  }
  if ric == 0 {
    return Err(QpackError::BadInteger);
  }
  Ok(ric)
}
