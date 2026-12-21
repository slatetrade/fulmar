//! RFC 9204 §3.2 QPACK Dynamic Table: bounded FIFO ring with exact 32-byte
//! per-entry overhead accounting, reference-count eviction protection, and
//! absolute / encoder-relative / pre-base / post-base index conversions.

use std::{boxed::Box, collections::VecDeque, vec::Vec};

use super::QpackError;

/// Per-entry fixed overhead defined by RFC 9204 §3.2.1 (32 octets).
pub const ENTRY_OVERHEAD: usize = 32;

/// Upper bound on a single QPACK encoder-stream string literal (name or value)
/// to cap per-instruction memory cleanly.
pub const MAX_QPACK_STRING_LEN: usize = 16_384;

/// Maximum local dynamic table capacity accepted by `Connection::configure_qpack`
/// (1 MiB) to bound memory even when a peer advertises a larger limit.
pub const MAX_DYNAMIC_TABLE_CAPACITY: usize = 1_048_576;

/// One entry in the QPACK dynamic table, stored as a single contiguous heap
/// allocation (`name || value`) plus its active reference count on the encoder.
struct DynamicEntry {
  data: Box<[u8]>,
  name_len: usize,
  /// Number of unacknowledged encoded field sections currently referencing this
  /// entry (encoder side only; always 0 on the decoder).
  refs: usize,
}

impl DynamicEntry {
  fn new(name: &[u8], value: &[u8]) -> Result<Self, QpackError> {
    let total = name
      .len()
      .checked_add(value.len())
      .ok_or(QpackError::EntryTooLarge)?;
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(name);
    buf.extend_from_slice(value);
    Ok(Self {
      data: buf.into_boxed_slice(),
      name_len: name.len(),
      refs: 0,
    })
  }

  #[inline]
  fn name(&self) -> &[u8] {
    self.data.get(..self.name_len).unwrap_or(&[])
  }

  #[inline]
  fn value(&self) -> &[u8] {
    self.data.get(self.name_len..).unwrap_or(&[])
  }

  #[inline]
  fn entry_size(&self) -> usize {
    self.data.len().saturating_add(ENTRY_OVERHEAD)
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
pub fn entry_size(name_len: usize, value_len: usize) -> Option<usize> {
  name_len.checked_add(value_len)?.checked_add(ENTRY_OVERHEAD)
}

/// RFC 9204 §3.2 FIFO QPACK Dynamic Table.
///
/// Tracks `insert_count` (total entries ever inserted), `dropped_count` (total
/// entries ever evicted), current byte `size`, active `capacity`, and the
/// configured ceiling `max_capacity`. Used symmetrically by both the QPACK
/// encoder (which additionally tracks `refs` and `known_received_count`) and
/// the QPACK decoder.
pub struct DynamicTable {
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
  pub fn with_capacity(max_capacity: usize, capacity: usize) -> Result<Self, QpackError> {
    if capacity > max_capacity {
      return Err(QpackError::InvalidCapacity);
    }
    let mut table = Self::new(max_capacity);
    table.capacity = capacity;
    Ok(table)
  }

  /// Configured maximum capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`).
  #[inline]
  pub const fn max_capacity(&self) -> usize {
    self.max_capacity
  }

  /// Current active table capacity (`<= max_capacity`).
  #[inline]
  pub const fn capacity(&self) -> usize {
    self.capacity
  }

  /// Current occupied byte size (sum of `name.len() + value.len() + 32` across
  /// live entries).
  #[inline]
  pub const fn size(&self) -> usize {
    self.size
  }

  /// Number of live entries currently stored in the table.
  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Whether the dynamic table holds zero live entries.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  /// Total number of entries ever inserted (absolute index of the next insert).
  #[inline]
  pub const fn insert_count(&self) -> u64 {
    self.insert_count
  }

  /// Total number of entries ever evicted (absolute index of the oldest live entry).
  #[inline]
  pub const fn dropped_count(&self) -> u64 {
    self.dropped_count
  }

  /// Encoder-tracked Known Received Count (`<= insert_count`, RFC 9204 §2.1.4).
  #[inline]
  pub const fn known_received_count(&self) -> u64 {
    self.known_received_count
  }

  /// Advances `known_received_count` by `inc`, rejecting `0` or overflow past
  /// `insert_count` per RFC 9204 §4.4.3.
  pub fn increment_known_received(&mut self, inc: u64) -> Result<(), QpackError> {
    self.increment_known_received_up_to(inc, self.insert_count)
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

  /// Inserts `(name, value)` into the dynamic table (RFC 9204 §3.2.2),
  /// evicting oldest unreferenced entries as needed, and returns the new
  /// entry's absolute index.
  pub fn insert(&mut self, name: &[u8], value: &[u8]) -> Result<u64, QpackError> {
    let need = entry_size(name.len(), value.len()).ok_or(QpackError::EntryTooLarge)?;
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
    let entry = DynamicEntry::new(name, value)?;
    self.evict_to(target);
    let abs = self.insert_count;
    self.size = self.size.saturating_add(entry.entry_size());
    self.entries.push_back(entry);
    self.insert_count = next_ic;
    Ok(abs)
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
    let next_ic = self
      .insert_count
      .checked_add(1)
      .ok_or(QpackError::BadInteger)?;
    let target = self.capacity.saturating_sub(need);
    if !self.can_evict_to(target) {
      return Err(QpackError::EvictionBlocked);
    }
    let entry = DynamicEntry::new(name, value)?;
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
    self.size = self.size.saturating_add(entry.entry_size());
    self.entries.push_back(entry);
    self.insert_count = next_ic;
    journal.ops.push(TableOp::Inserted);
    Ok(abs)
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

  /// Duplicates an existing dynamic entry by encoder-relative index (RFC 9204
  /// §3.2.2 / §4.3.4): clones `(name, value)` BEFORE eviction so duplicating
  /// the oldest entry succeeds even if inserting the duplicate evicts it.
  pub fn duplicate(&mut self, rel_index: u64) -> Result<u64, QpackError> {
    let (name_copy, value_copy) = {
      let (name, value) = self.get_encoder_relative(rel_index)?;
      (name.to_vec(), value.to_vec())
    };
    self.insert(&name_copy, &value_copy)
  }

  /// Looks up a live entry by absolute index (`dropped_count <= abs < insert_count`).
  pub fn get_abs(&self, abs: u64) -> Result<(&[u8], &[u8]), QpackError> {
    if abs < self.dropped_count || abs >= self.insert_count {
      return Err(QpackError::BadDynamicIndex);
    }
    let offset = usize::try_from(abs.saturating_sub(self.dropped_count))
      .map_err(|_| QpackError::BadDynamicIndex)?;
    let entry = self
      .entries
      .get(offset)
      .ok_or(QpackError::BadDynamicIndex)?;
    Ok((entry.name(), entry.value()))
  }

  /// Looks up a live entry by encoder-stream relative index (RFC 9204 §3.2.4:
  /// `insert_count - 1 - rel`).
  pub fn get_encoder_relative(&self, rel: u64) -> Result<(&[u8], &[u8]), QpackError> {
    let abs = self
      .insert_count
      .checked_sub(1)
      .and_then(|top| top.checked_sub(rel))
      .ok_or(QpackError::BadDynamicIndex)?;
    self.get_abs(abs)
  }

  /// Looks up a live entry by field-section pre-base relative index (RFC 9204
  /// §3.2.5: `base - 1 - rel`, enforcing `abs < ric`).
  pub fn get_pre_base(&self, base: u64, ric: u64, rel: u64) -> Result<(&[u8], &[u8]), QpackError> {
    let abs = base
      .checked_sub(1)
      .and_then(|top| top.checked_sub(rel))
      .ok_or(QpackError::BadDynamicIndex)?;
    if abs >= ric {
      return Err(QpackError::BadDynamicIndex);
    }
    self.get_abs(abs)
  }

  /// Looks up a live entry by field-section post-base index (RFC 9204 §3.2.6:
  /// `base + post_base`, enforcing `abs < ric`).
  pub fn get_post_base(
    &self,
    base: u64,
    ric: u64,
    post_base: u64,
  ) -> Result<(&[u8], &[u8]), QpackError> {
    let abs = base
      .checked_add(post_base)
      .ok_or(QpackError::BadDynamicIndex)?;
    if abs >= ric {
      return Err(QpackError::BadDynamicIndex);
    }
    self.get_abs(abs)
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
pub fn encode_required_insert_count(ric: u64, max_table_capacity: u64) -> Result<u64, QpackError> {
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
pub fn decode_required_insert_count(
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
