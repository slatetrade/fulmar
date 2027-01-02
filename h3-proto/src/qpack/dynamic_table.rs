//! RFC 9204 §3.2 QPACK Dynamic Table: bounded FIFO ring with exact 32-byte
//! per-entry overhead accounting, reference-count eviction protection, and
//! absolute / encoder-relative / pre-base / post-base index conversions.

use std::{collections::VecDeque, vec::Vec};

use super::{FieldTag, QpackError, static_table};

/// Per-entry fixed overhead defined by RFC 9204 §3.2.1 (32 octets).
pub(crate) const ENTRY_OVERHEAD: usize = 32;

/// Maximum local dynamic table capacity that `Limits` take (64 KiB), to bound memory and lookup cost even when a peer advertises a larger
/// limit.
pub const MAX_DYNAMIC_TABLE_CAPACITY: usize = 65_536;

/// Minimum byte-arena compaction threshold so tiny test tables avoid compacting
/// on every single insert.
const MIN_ARENA_COMPACT_BYTES: usize = 1024;

const HASH_SEED: u64 = 0x517c_c1b7_2722_0a95;
const HASH_PRIME: u64 = 0x9e37_79b9_7f4a_7c15;
const MIN_INDEX_BUCKETS: usize = 64;
const MAX_INDEX_BUCKETS: usize = 2_048;

#[inline]
fn hash_bytes(mut h: u64, bytes: &[u8]) -> u64 {
  let (chunks, tail) = bytes.as_chunks::<8>();
  for chunk in chunks {
    h = (h ^ u64::from_le_bytes(*chunk)).wrapping_mul(HASH_PRIME);
    h ^= h.wrapping_shr(32);
  }
  for &b in tail {
    h = (h ^ u64::from(b)).wrapping_mul(HASH_PRIME);
  }
  h ^ h.wrapping_shr(32)
}

#[inline]
fn hash_name(name: &[u8]) -> u64 {
  let len = u64::try_from(name.len()).unwrap_or(u64::MAX);
  hash_bytes(HASH_SEED ^ len, name)
}

#[inline]
fn hash_name_value(name_hash: u64, value: &[u8]) -> u64 {
  let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
  hash_bytes(name_hash.rotate_left(17) ^ len, value)
}

#[inline]
fn bucket_of(hash: u64, mask: usize) -> usize {
  // `mask < MAX_INDEX_BUCKETS <= 2_048`, so the low 16 bits always cover it on
  // 16-, 32-, and 64-bit targets without truncation or panic.
  usize::from(u16::try_from(hash & 0xffff).unwrap_or(0)) & mask
}

#[inline]
fn u32_to_usize(v: u32) -> usize {
  usize::try_from(v).unwrap_or(usize::MAX)
}

/// One entry in the QPACK dynamic table: compact offsets into the table's
/// contiguous byte arena plus its active reference count and encoder index links.
struct DynamicEntry {
  name_off: u32,
  name_len: u32,
  val_off: u32,
  val_len: u32,
  /// Number of unacknowledged encoded field sections currently referencing this
  /// entry (encoder side only; always 0 on the decoder).
  refs: usize,
  /// Cumulative inserted bytes strictly preceding this entry (`older_bytes + evicted_bytes`).
  cum_bytes_before: u64,
  /// Cached hashes and newest-to-oldest intrusive bucket links (`abs + 1`, `0` = none)
  /// populated on encoder tables when the bucket index is active.
  name_hash: u64,
  nv_hash: u64,
  prev_name: u64,
  prev_nv: u64,
  /// Pre-validated HTTP/3 field metadata (computed once on decoder table
  /// insert; always `UNKNOWN` on encoder tables).
  tag: FieldTag,
}

impl DynamicEntry {
  #[inline]
  const fn new_meta(
    name_off: u32,
    name_len: u32,
    val_off: u32,
    val_len: u32,
    tag: FieldTag,
  ) -> Self {
    Self {
      name_off,
      name_len,
      val_off,
      val_len,
      refs: 0,
      cum_bytes_before: 0,
      name_hash: 0,
      nv_hash: 0,
      prev_name: 0,
      prev_nv: 0,
      tag,
    }
  }
  #[inline]
  fn name_in<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
    let start = u32_to_usize(self.name_off);
    let end = start.saturating_add(u32_to_usize(self.name_len));
    buf.get(start..end).unwrap_or(&[])
  }

  #[inline]
  fn value_in<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
    let start = u32_to_usize(self.val_off);
    let end = start.saturating_add(u32_to_usize(self.val_len));
    buf.get(start..end).unwrap_or(&[])
  }

  #[inline]
  fn entry_size(&self) -> usize {
    u32_to_usize(self.name_len)
      .saturating_add(u32_to_usize(self.val_len))
      .saturating_add(ENTRY_OVERHEAD)
  }
}

/// One atomic reversible table mutation recorded by [`InsertJournal`].
enum TableOp {
  Evicted(DynamicEntry),
  Inserted { prev_buf_len: usize },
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
  buf: Vec<u8>,
  size: usize,
  capacity: usize,
  max_capacity: usize,
  insert_count: u64,
  dropped_count: u64,
  known_received_count: u64,
  enforce_known_received: bool,
  inserted_bytes: u64,
  evicted_bytes: u64,
  /// Encoder-only power-of-2 bucket heads storing `abs + 1` (`0` = empty) in
  /// newest-to-oldest order. Always empty on decoder tables.
  name_heads: Vec<u64>,
  nv_heads: Vec<u64>,
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  compacted_bytes_moved: u64,
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  last_compacted_len: usize,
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
      buf: Vec::new(),
      size: 0,
      capacity: 0,
      max_capacity,
      insert_count: 0,
      dropped_count: 0,
      known_received_count: 0,
      enforce_known_received: false,
      inserted_bytes: 0,
      evicted_bytes: 0,
      name_heads: Vec::new(),
      nv_heads: Vec::new(),
      #[cfg(all(test, any(feature = "std", feature = "alloc")))]
      compacted_bytes_moved: 0,
      #[cfg(all(test, any(feature = "std", feature = "alloc")))]
      last_compacted_len: 0,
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

  /// Current byte length of the backing contiguous arena.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn buf_len(&self) -> usize {
    self.buf.len()
  }

  /// Current allocated capacity of the backing contiguous arena.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn buf_capacity(&self) -> usize {
    self.buf.capacity()
  }

  /// Allocated bucket capacity of the lazy encoder hash index (`0` until first insertion).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn index_buckets(&self) -> usize {
    self.nv_heads.capacity().max(self.name_heads.capacity())
  }

  /// Current compaction threshold in bytes.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn compact_threshold_bytes(&self) -> usize {
    self.compact_threshold()
  }

  /// Cumulative bytes copied by [`compact`](Self::compact).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn compacted_bytes_moved(&self) -> u64 {
    self.compacted_bytes_moved
  }

  /// Arena byte length immediately after the most recent [`compact`](Self::compact).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn last_compacted_len(&self) -> usize {
    self.last_compacted_len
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
      .map(|e| {
        (
          e.name_in(&self.buf).to_vec(),
          e.value_in(&self.buf).to_vec(),
        )
      })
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

  #[inline]
  fn ensure_encoder_index(&mut self, cap: usize) {
    if !self.enforce_known_received || cap == 0 {
      return;
    }
    let desired = cap
      .wrapping_shr(4)
      .clamp(MIN_INDEX_BUCKETS, MAX_INDEX_BUCKETS)
      .next_power_of_two();
    if self.nv_heads.len() >= desired {
      return;
    }
    self.rebuild_encoder_index(desired);
  }

  #[cold]
  fn rebuild_encoder_index(&mut self, desired: usize) {
    self.name_heads.clear();
    self.name_heads.resize(desired, 0);
    self.nv_heads.clear();
    self.nv_heads.resize(desired, 0);
    let mask = desired.saturating_sub(1);
    let mut abs = self.dropped_count;
    for entry in &mut self.entries {
      let nh = hash_name(entry.name_in(&self.buf));
      let nvh = hash_name_value(nh, entry.value_in(&self.buf));
      entry.name_hash = nh;
      entry.nv_hash = nvh;
      let tag = abs.wrapping_add(1);
      let nb = bucket_of(nh, mask);
      if let Some(head) = self.name_heads.get_mut(nb) {
        entry.prev_name = *head;
        *head = tag;
      }
      let nvb = bucket_of(nvh, mask);
      if let Some(head) = self.nv_heads.get_mut(nvb) {
        entry.prev_nv = *head;
        *head = tag;
      }
      abs = abs.saturating_add(1);
    }
  }

  fn link_inserted(&mut self, entry: &mut DynamicEntry, abs: u64) {
    if self.nv_heads.is_empty() {
      return;
    }
    let mask = self.nv_heads.len().saturating_sub(1);
    let nh = hash_name(entry.name_in(&self.buf));
    let nvh = hash_name_value(nh, entry.value_in(&self.buf));
    entry.name_hash = nh;
    entry.nv_hash = nvh;
    let tag = abs.wrapping_add(1);
    let nb = bucket_of(nh, mask);
    if let Some(head) = self.name_heads.get_mut(nb) {
      entry.prev_name = *head;
      *head = tag;
    }
    let nvb = bucket_of(nvh, mask);
    if let Some(head) = self.nv_heads.get_mut(nvb) {
      entry.prev_nv = *head;
      *head = tag;
    }
  }

  fn unlink_evicted(&mut self, old: &DynamicEntry, old_abs: u64) {
    if self.nv_heads.is_empty() {
      return;
    }
    let mask = self.nv_heads.len().saturating_sub(1);
    let old_tag = old_abs.wrapping_add(1);
    let nb = bucket_of(old.name_hash, mask);
    if let Some(head) = self.name_heads.get_mut(nb)
      && *head == old_tag
    {
      *head = 0;
    }
    let nvb = bucket_of(old.nv_hash, mask);
    if let Some(head) = self.nv_heads.get_mut(nvb)
      && *head == old_tag
    {
      *head = 0;
    }
  }

  fn evict_one(&mut self) -> Option<DynamicEntry> {
    let old = self.entries.pop_front()?;
    let old_abs = self.dropped_count;
    let old_sz = old.entry_size();
    self.size = self.size.saturating_sub(old_sz);
    self.evicted_bytes = self
      .evicted_bytes
      .saturating_add(u64::try_from(old_sz).unwrap_or(u64::MAX));
    self.unlink_evicted(&old, old_abs);
    self.dropped_count = self.dropped_count.saturating_add(1);
    Some(old)
  }

  fn push_inserted(&mut self, mut entry: DynamicEntry, next_ic: u64) -> u64 {
    let abs = self.insert_count;
    let need = entry.entry_size();
    entry.cum_bytes_before = self.inserted_bytes;
    self.inserted_bytes = self
      .inserted_bytes
      .saturating_add(u64::try_from(need).unwrap_or(u64::MAX));
    self.link_inserted(&mut entry, abs);
    self.size = self.size.saturating_add(need);
    self.entries.push_back(entry);
    self.insert_count = next_ic;
    abs
  }

  /// Evicts oldest entries until `self.size <= target_size`. Caller must have
  /// checked [`can_evict_to`](Self::can_evict_to) first.
  fn evict_to(&mut self, target_size: usize) {
    while self.size > target_size {
      if self.evict_one().is_none() {
        self.size = 0;
        break;
      }
    }
  }

  /// Byte length at which [`compact`](Self::compact) reclaims dead prefix bytes
  /// left behind by evicted entries (at least 2× active capacity).
  #[inline]
  fn compact_threshold(&self) -> usize {
    self.capacity.saturating_mul(2).max(MIN_ARENA_COMPACT_BYTES)
  }

  /// Compacts `self.buf` if appending `incoming_bytes` would push it past
  /// [`compact_threshold`](Self::compact_threshold).
  #[inline]
  pub(crate) fn maybe_compact(&mut self, incoming_bytes: usize) {
    if self.buf.len().saturating_add(incoming_bytes) > self.compact_threshold() {
      self.compact();
    }
  }

  /// Reclaims dead arena bytes so at most half of [`compact_threshold`](Self::compact_threshold)
  /// remains occupied: shifts live bytes down to offset 0 when that leaves at most half the
  /// threshold, and otherwise densely repacks all live entries (`<= self.size <= self.capacity`).
  /// Must NOT be called while an active [`InsertJournal`] holds evicted entries whose bytes must
  /// remain intact for rollback.
  fn compact(&mut self) {
    let threshold = self.compact_threshold();
    if self.entries.is_empty() {
      self.buf.clear();
    } else {
      let mut min_off = u32::MAX;
      for entry in &self.entries {
        let lo = entry.name_off.min(entry.val_off);
        if lo < min_off {
          min_off = lo;
        }
      }
      let shift = u32_to_usize(min_off);
      let half = threshold.wrapping_shr(1);
      let left = self.buf.len().saturating_sub(shift);
      if left <= half {
        if shift > 0 && shift <= self.buf.len() {
          #[cfg(all(test, any(feature = "std", feature = "alloc")))]
          {
            self.compacted_bytes_moved = self
              .compacted_bytes_moved
              .saturating_add(u64::try_from(left).unwrap_or(u64::MAX));
          }
          self.buf.copy_within(shift.., 0);
          self.buf.truncate(left);
          for entry in &mut self.entries {
            entry.name_off = entry.name_off.saturating_sub(min_off);
            entry.val_off = entry.val_off.saturating_sub(min_off);
          }
        }
      } else {
        let mut packed = Vec::with_capacity(self.size);
        for entry in &mut self.entries {
          let n_start = u32_to_usize(entry.name_off);
          let n_end = n_start.saturating_add(u32_to_usize(entry.name_len));
          let v_start = u32_to_usize(entry.val_off);
          let v_end = v_start.saturating_add(u32_to_usize(entry.val_len));
          let new_n_off = u32::try_from(packed.len()).unwrap_or(u32::MAX);
          if let Some(nb) = self.buf.get(n_start..n_end) {
            packed.extend_from_slice(nb);
          }
          let new_v_off = u32::try_from(packed.len()).unwrap_or(u32::MAX);
          if let Some(vb) = self.buf.get(v_start..v_end) {
            packed.extend_from_slice(vb);
          }
          entry.name_off = new_n_off;
          entry.val_off = new_v_off;
        }
        #[cfg(all(test, any(feature = "std", feature = "alloc")))]
        {
          self.compacted_bytes_moved = self
            .compacted_bytes_moved
            .saturating_add(u64::try_from(packed.len()).unwrap_or(u64::MAX));
        }
        self.buf = packed;
      }
    }
    #[cfg(all(test, any(feature = "std", feature = "alloc")))]
    {
      self.last_compacted_len = self.buf.len();
    }
    let most = threshold.saturating_add(self.capacity);
    if self.buf.capacity() > most {
      self.buf.shrink_to(most);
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
    if self.entries.is_empty() {
      self.buf.clear();
      if new_cap == 0 {
        self.buf.shrink_to_fit();
      } else {
        let most = self.compact_threshold().saturating_add(self.capacity);
        if self.buf.capacity() > most {
          self.buf.shrink_to(most);
        }
      }
    } else {
      self.maybe_compact(0);
    }
    Ok(())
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
    self.insert_with_tag(name, value, need, tag)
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
    self.insert_with_tag(name, value, need, tag)
  }

  fn insert_with_tag(
    &mut self,
    name: &[u8],
    value: &[u8],
    need: usize,
    tag: FieldTag,
  ) -> Result<u64, QpackError> {
    let next_ic = self
      .insert_count
      .checked_add(1)
      .ok_or(QpackError::BadInteger)?;
    let target = self.capacity.saturating_sub(need);
    if !self.can_evict_to(target) {
      return Err(QpackError::EvictionBlocked);
    }
    let incoming = name.len().saturating_add(value.len());
    self.maybe_compact(incoming);
    let name_len = u32::try_from(name.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let val_len = u32::try_from(value.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let _ = u32::try_from(self.buf.len().saturating_add(incoming))
      .map_err(|_| QpackError::EntryTooLarge)?;
    self.ensure_encoder_index(self.capacity);
    self.evict_to(target);
    if self.entries.is_empty() {
      self.buf.clear();
    }
    let name_off = u32::try_from(self.buf.len()).map_err(|_| QpackError::EntryTooLarge)?;
    self.buf.extend_from_slice(name);
    let val_off = u32::try_from(self.buf.len()).map_err(|_| QpackError::EntryTooLarge)?;
    self.buf.extend_from_slice(value);
    Ok(self.push_inserted(
      DynamicEntry::new_meta(name_off, name_len, val_off, val_len, tag),
      next_ic,
    ))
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
    let incoming = name.len().saturating_add(value.len());
    if journal.ops.is_empty() {
      self.ensure_encoder_index(self.capacity);
      self.maybe_compact(incoming);
    }
    let name_off = u32::try_from(self.buf.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let name_len = u32::try_from(name.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let val_off = u32::try_from(self.buf.len().saturating_add(name.len()))
      .map_err(|_| QpackError::EntryTooLarge)?;
    let val_len = u32::try_from(value.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let _ = u32::try_from(self.buf.len().saturating_add(incoming))
      .map_err(|_| QpackError::EntryTooLarge)?;
    while self.size > target {
      let Some(old) = self.evict_one() else {
        self.size = 0;
        break;
      };
      journal.ops.push(TableOp::Evicted(old));
    }
    let prev_buf_len = self.buf.len();
    self.buf.extend_from_slice(name);
    self.buf.extend_from_slice(value);
    let abs = self.push_inserted(
      DynamicEntry::new_meta(name_off, name_len, val_off, val_len, FieldTag::UNKNOWN),
      next_ic,
    );
    journal.ops.push(TableOp::Inserted { prev_buf_len });
    Ok(abs)
  }

  /// Reverts every mutation recorded in `journal` in strict LIFO order,
  /// restoring `entries`, `buf`, `size`, `insert_count`, `dropped_count`,
  /// cumulative byte counters, and the encoder bucket index exactly.
  pub(crate) fn rollback_staged(&mut self, mut journal: InsertJournal) {
    let has_index = !self.nv_heads.is_empty();
    let mask = self.nv_heads.len().saturating_sub(1);
    while let Some(op) = journal.ops.pop() {
      match op {
        TableOp::Inserted { prev_buf_len } => {
          if let Some(entry) = self.entries.pop_back() {
            let sz = entry.entry_size();
            self.size = self.size.saturating_sub(sz);
            self.inserted_bytes = self
              .inserted_bytes
              .saturating_sub(u64::try_from(sz).unwrap_or(u64::MAX));
            self.insert_count = self.insert_count.saturating_sub(1);
            if has_index {
              let nb = bucket_of(entry.name_hash, mask);
              if let Some(head) = self.name_heads.get_mut(nb) {
                *head = entry.prev_name;
              }
              let nvb = bucket_of(entry.nv_hash, mask);
              if let Some(head) = self.nv_heads.get_mut(nvb) {
                *head = entry.prev_nv;
              }
            }
          }
          self.buf.truncate(prev_buf_len);
        }
        TableOp::Evicted(old) => {
          let sz = old.entry_size();
          self.size = self.size.saturating_add(sz);
          self.evicted_bytes = self
            .evicted_bytes
            .saturating_sub(u64::try_from(sz).unwrap_or(u64::MAX));
          self.dropped_count = self.dropped_count.saturating_sub(1);
          if has_index {
            let tag = self.dropped_count.wrapping_add(1);
            let nb = bucket_of(old.name_hash, mask);
            if let Some(head) = self.name_heads.get_mut(nb)
              && *head == 0
            {
              *head = tag;
            }
            let nvb = bucket_of(old.nv_hash, mask);
            if let Some(head) = self.nv_heads.get_mut(nvb)
              && *head == 0
            {
              *head = tag;
            }
          }
          self.entries.push_front(old);
        }
      }
    }
  }

  /// Inserts an entry whose name is that of the live entry at encoder-relative index
  /// `rel_index` and whose value is `value` (RFC 9204 §4.3.2, Insert with Name
  /// Reference to the dynamic table), and returns its absolute index. Shares the
  /// referenced name slice directly inside the contiguous arena in O(1) with zero
  /// name-byte copy, surviving self-eviction because eviction leaves arena bytes
  /// intact until compaction.
  pub(crate) fn insert_with_name_ref(
    &mut self,
    rel_index: u64,
    value: &[u8],
  ) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let (src_name_off, src_name_len, src_name_tag) = {
      let src = self
        .entries
        .get(offset)
        .ok_or(QpackError::BadDynamicIndex)?;
      (src.name_off, src.name_len, src.tag.name_only())
    };
    let src_len = u32_to_usize(src_name_len);
    let need = entry_size(src_len, value.len()).ok_or(QpackError::EntryTooLarge)?;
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
    let val_off = u32::try_from(self.buf.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let val_len = u32::try_from(value.len()).map_err(|_| QpackError::EntryTooLarge)?;
    let _ = u32::try_from(self.buf.len().saturating_add(value.len()))
      .map_err(|_| QpackError::EntryTooLarge)?;
    let tag = if self.enforce_known_received {
      FieldTag::UNKNOWN
    } else {
      crate::validate::promote_value_tag(src_name_tag, value)
    };
    self.ensure_encoder_index(self.capacity);
    self.evict_to(target);
    self.buf.extend_from_slice(value);
    let abs = self.push_inserted(
      DynamicEntry::new_meta(src_name_off, src_name_len, val_off, val_len, tag),
      next_ic,
    );
    self.maybe_compact(0);
    Ok(abs)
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
  /// §3.2.2 / §4.3.4) in O(1) with zero byte copy by sharing its arena slices,
  /// surviving self-eviction because eviction leaves arena bytes intact until
  /// compaction.
  pub(crate) fn duplicate(&mut self, rel_index: u64) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let (name_off, name_len, val_off, val_len, need, src_tag) = {
      let src = self
        .entries
        .get(offset)
        .ok_or(QpackError::BadDynamicIndex)?;
      (
        src.name_off,
        src.name_len,
        src.val_off,
        src.val_len,
        src.entry_size(),
        src.tag,
      )
    };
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
    self.ensure_encoder_index(self.capacity);
    self.evict_to(target);
    let abs = self.push_inserted(
      DynamicEntry::new_meta(name_off, name_len, val_off, val_len, src_tag),
      next_ic,
    );
    self.maybe_compact(0);
    Ok(abs)
  }

  /// Staged twin of [`duplicate`](Self::duplicate) recording mutations into
  /// `journal` for rollback if section framing fails.
  pub(crate) fn duplicate_staged(
    &mut self,
    rel_index: u64,
    journal: &mut InsertJournal,
  ) -> Result<u64, QpackError> {
    let offset = self.encoder_relative_offset(rel_index)?;
    let need = self
      .entries
      .get(offset)
      .ok_or(QpackError::BadDynamicIndex)?
      .entry_size();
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
    if journal.ops.is_empty() {
      self.ensure_encoder_index(self.capacity);
      self.maybe_compact(0);
    }
    let (name_off, name_len, val_off, val_len) = {
      let src = self
        .entries
        .get(offset)
        .ok_or(QpackError::BadDynamicIndex)?;
      (src.name_off, src.name_len, src.val_off, src.val_len)
    };
    let prev_buf_len = self.buf.len();
    while self.size > target {
      let Some(old) = self.evict_one() else {
        self.size = 0;
        break;
      };
      journal.ops.push(TableOp::Evicted(old));
    }
    let abs = self.push_inserted(
      DynamicEntry::new_meta(name_off, name_len, val_off, val_len, FieldTag::UNKNOWN),
      next_ic,
    );
    journal.ops.push(TableOp::Inserted { prev_buf_len });
    Ok(abs)
  }

  /// Returns `true` when live entry `abs` sits in the oldest quarter of active
  /// dynamic-table capacity (RFC 9204 §2.1.1.1 draining region) so the encoder
  /// should duplicate it instead of extending references that stall eviction.
  #[inline]
  pub(crate) fn is_draining(&self, abs: u64) -> bool {
    let keep = self.capacity.saturating_sub(self.capacity.wrapping_shr(2));
    let drain_limit = self.size.saturating_sub(keep);
    if drain_limit == 0 || abs < self.dropped_count || abs >= self.insert_count {
      return false;
    }
    let Ok(offset) = usize::try_from(abs.saturating_sub(self.dropped_count)) else {
      return false;
    };
    let Some(entry) = self.entries.get(offset) else {
      return false;
    };
    let older = entry.cum_bytes_before.saturating_sub(self.evicted_bytes);
    older < u64::try_from(drain_limit).unwrap_or(u64::MAX)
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
    Ok((
      entry.name_in(&self.buf),
      entry.value_in(&self.buf),
      entry.tag,
    ))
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
    if !self.nv_heads.is_empty() {
      let mask = self.nv_heads.len().saturating_sub(1);
      let nh = hash_name(name);
      let nvh = hash_name_value(nh, value);
      let bucket = bucket_of(nvh, mask);
      let mut cur = self.nv_heads.get(bucket).copied().unwrap_or(0);
      while cur > 0 {
        let abs = cur.saturating_sub(1);
        if abs < self.dropped_count {
          break;
        }
        let Ok(offset) = usize::try_from(abs.saturating_sub(self.dropped_count)) else {
          break;
        };
        let Some(entry) = self.entries.get(offset) else {
          break;
        };
        if abs < upper
          && entry.nv_hash == nvh
          && entry.name_in(&self.buf) == name
          && entry.value_in(&self.buf) == value
        {
          return Some(abs);
        }
        cur = entry.prev_nv;
      }
      return None;
    }
    let count = usize::try_from(upper.saturating_sub(self.dropped_count)).ok()?;
    let mut i = count;
    while i > 0 {
      i = i.saturating_sub(1);
      if let Some(entry) = self.entries.get(i)
        && entry.name_in(&self.buf) == name
        && entry.value_in(&self.buf) == value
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
    if !self.name_heads.is_empty() {
      let mask = self.name_heads.len().saturating_sub(1);
      let nh = hash_name(name);
      let bucket = bucket_of(nh, mask);
      let mut cur = self.name_heads.get(bucket).copied().unwrap_or(0);
      while cur > 0 {
        let abs = cur.saturating_sub(1);
        if abs < self.dropped_count {
          break;
        }
        let Ok(offset) = usize::try_from(abs.saturating_sub(self.dropped_count)) else {
          break;
        };
        let Some(entry) = self.entries.get(offset) else {
          break;
        };
        if abs < upper && entry.name_hash == nh && entry.name_in(&self.buf) == name {
          return Some(abs);
        }
        cur = entry.prev_name;
      }
      return None;
    }
    let count = usize::try_from(upper.saturating_sub(self.dropped_count)).ok()?;
    let mut i = count;
    while i > 0 {
      i = i.saturating_sub(1);
      if let Some(entry) = self.entries.get(i)
        && entry.name_in(&self.buf) == name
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
