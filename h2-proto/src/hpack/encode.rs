//! Stateful RFC 7541 HPACK encoder with atomic per-field buffer checks,
//! indexing policies, Huffman mode selection, and RFC 7541 §4.2 dynamic table
//! size update emission.

use core::fmt;
#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::{Allocator, Global};

use super::{
  DynamicTable, EntryMeta, HeaderField, HpackError, HuffmanMode, IndexingPolicy, Tag,
  choose::{Choice, Seen},
  huffman,
  index::{Indexed, Key, NoPlaces, Places},
  int,
  static_table::{self, STATIC_TABLE_LEN},
  table::{AnyTable, Memory, validate_buffers},
};
#[cfg(any(feature = "alloc", feature = "std"))]
use super::{
  index::places_for,
  table::{Blocks, Table, memory},
};
use crate::{DEFAULT_HEADER_TABLE_SIZE, error::BufferTooSmallDetail};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{
  block::{Block, Reserved},
  error::NoMemory,
};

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

impl EncodedFieldPlan {
  #[inline]
  const fn inserts(self) -> bool {
    matches!(self, Self::Literal { insert: true, .. })
  }

  /// A literal of the same field that does not go into the table.
  #[inline]
  const fn without_indexing(self) -> Self {
    match self {
      Self::Literal { name_index, .. } => Self::Literal {
        prefix_bits: 4,
        prefix_flags: 0x00,
        name_index,
        insert: false,
      },
      Self::Indexed(_) => self,
    }
  }
}

/// How a field goes out, and what the table has to do with it.
#[derive(Copy, Clone)]
struct Plan {
  wire: EncodedFieldPlan,
  /// What is known about the field.
  tag: Tag,
  /// What an entry of the table is to remember, and which one.
  seen: Option<(usize, Seen)>,
  /// Set if the field goes into the table.
  key: Key,
}

impl Plan {
  /// A field that the static table has at `index`.
  #[inline]
  fn of_static(index: usize) -> Self {
    Self {
      wire: EncodedFieldPlan::Indexed(index),
      tag: static_table::tag(index),
      seen: None,
      key: Key::default(),
    }
  }

  /// A field that entry `at` of the dynamic table has.
  #[inline]
  fn of_entry(at: usize, tag: Tag) -> Self {
    Self {
      wire: EncodedFieldPlan::Indexed(hpack_index(at)),
      tag,
      seen: Some((at, Seen::USED)),
      key: Key::default(),
    }
  }

  /// A literal that no table gets. `is_secret` forbids that to everyone.
  #[inline]
  fn literal(name_index: usize, is_secret: bool) -> Self {
    Self {
      wire: EncodedFieldPlan::Literal {
        prefix_bits: 4,
        prefix_flags: if is_secret { 0x10 } else { 0x00 },
        name_index,
        insert: false,
      },
      tag: Tag::NONE,
      seen: None,
      key: Key::default(),
    }
  }

  /// A literal that goes into the table.
  #[inline]
  fn inserted(name_index: usize, key: Key) -> Self {
    Self {
      wire: EncodedFieldPlan::Literal {
        prefix_bits: 6,
        prefix_flags: 0x40,
        name_index,
        insert: true,
      },
      tag: Tag::NONE,
      seen: None,
      key,
    }
  }
}

/// The index on the wire of entry `at` of the dynamic table, `0` being the newest.
#[inline]
const fn hpack_index(at: usize) -> usize {
  at.saturating_add(STATIC_TABLE_LEN).saturating_add(1)
}

/// Stateful RFC 7541 HPACK header-block encoder.
///
/// Every slice-writing method ([`encode_field`] and
/// [`flush_table_size_updates`]) pre-computes the exact encoded wire length
/// before mutating either the destination slice or the encoder's internal
/// dynamic table state, so an undersized destination buffer leaves both the
/// caller's slice and the HPACK context completely unchanged.
///
/// A field that should go into the dynamic table, and for which there is no
/// memory, is sent without indexing. That is no error: the peer's table does not
/// get it either.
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
  state: EncoderState,
  table: DynamicTable<'a>,
  /// They lead to the entries of a table on the heap, and stay empty for another one.
  #[cfg(any(feature = "alloc", feature = "std"))]
  places: Block<u64>,
}

/// Runs the same expression on the encoder's table, whichever it is.
macro_rules! on_indexed {
  ($encoder:expr, $table:ident => $body:expr) => {
    match &mut $encoder.table.0 {
      AnyTable::Slices(table) => {
        let mut places = NoPlaces;
        let $table = &mut Indexed::new(table, &mut places);
        $body
      }
      #[cfg(any(feature = "alloc", feature = "std"))]
      AnyTable::Blocks(table) => {
        let $table = &mut Indexed::new(table, &mut $encoder.places);
        $body
      }
    }
  };
}

/// What an encoder knows apart from its table.
#[derive(Copy, Clone)]
struct EncoderState {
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
      .field("huffman", &self.state.huffman)
      .field("peer_max_table_size", &self.state.peer_max_table_size)
      .field("desired_table_size", &self.state.desired_table_size)
      .field("target_table_size", &self.state.target_table_size)
      .field("invalidated", &self.state.invalidated)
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
      state: EncoderState::new(0),
      table: DynamicTable::disabled(),
      #[cfg(any(feature = "alloc", feature = "std"))]
      places: Block::new(0),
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
      let state = EncoderState::new(max_table_size);
      let table = DynamicTable::new(state.target_table_size);
      let places = Block::new(places_for(u32::MAX));
      Self {
        state,
        table,
        places,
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
    pub(super) fn encode_field_vec_tracked(
      &mut self,
      name: &[u8],
      value: &[u8],
      policy: IndexingPolicy,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(usize, bool), HpackError> {
      on_indexed!(self, table => self.state.encode_field_vec(table, name, value, policy, out))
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
      if self.state.invalidated {
        return Err(HpackError::EncoderInvalidated);
      }
      let start = out.len();
      let mut state_changed = false;
      for (name, value, policy) in fields {
        match self.encode_field_vec_tracked(name, value, policy, out) {
          Ok((_, changed)) => state_changed |= changed,
          Err(err) => {
            out.truncate(start);
            if state_changed {
              self.state.invalidated = true;
            }
            return Err(err);
          }
        }
      }
      if out.len() == start {
        let needed = self.state.pending_updates_len()?;
        extend_zeroed(out, needed)?;
        let dst = out.get_mut(start..).unwrap_or(&mut []);
        if let Err(err) = self.state.flush_table_size_updates(dst) {
          out.truncate(start);
          return Err(err);
        }
      }
      Ok(out.len().saturating_sub(start))
    }
  }

  /// Makes `out` longer by `more` octets, or refuses and leaves it as it is.
  fn extend_zeroed(out: &mut std::vec::Vec<u8>, more: usize) -> Result<(), HpackError> {
    let end = out.len().saturating_add(more);
    if out.try_reserve(more).is_err() && out.try_reserve_exact(more).is_err() {
      let have = out.capacity();
      return Err(HpackError::Buffer(BufferTooSmallDetail::new(end, have)));
    }
    // The room is there, so this only writes.
    out.resize(end, 0);
    Ok(())
  }

  impl EncoderState {
    fn encode_field_vec<M: Memory, P: Places>(
      &mut self,
      table: &mut Indexed<'_, M, P>,
      name: &[u8],
      value: &[u8],
      policy: IndexingPolicy,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(usize, bool), HpackError> {
      if self.invalidated {
        return Err(HpackError::EncoderInvalidated);
      }
      let had_pending = self.pending_min_update.is_some() || self.pending_final_update.is_some();
      let mut plan = self.plan_field(table, name, value, policy);
      plan.tag = Tag::NONE;
      let needed = self.most_wire_len(name, value, plan.wire)?;
      let start = out.len();
      // One octet to spare: without a place in the table, the index of the name can
      // be that much longer.
      extend_zeroed(out, needed.saturating_add(1))?;
      let dst = out.get_mut(start..).unwrap_or(&mut []);
      match self.write_field(table, HeaderField::new(name, value), plan, needed, dst) {
        Ok((written, did_insert)) => {
          out.truncate(start.saturating_add(written));
          Ok((written, did_insert || had_pending))
        }
        Err(err) => {
          out.truncate(start);
          Err(err)
        }
      }
    }
  }

  /// A state of an [`OwnedEncoder`] to go back to.
  pub(crate) struct Mark {
    state: EncoderState,
    inserted: usize,
  }

  /// The encoder of a connection. Its table comes from one allocator.
  pub(crate) struct OwnedEncoder<A: Allocator = Global> {
    state: EncoderState,
    table: Table<Blocks<A>>,
    /// They lead to the entries of the table.
    places: Block<u64, A>,
  }

  /// `so_far` and what [`OwnedEncoder::new_in`] can need with the same number.
  pub(crate) const fn encoder_memory(max_table_size: u32, so_far: Reserved) -> Reserved {
    memory(max_table_size, so_far).and::<u64>(places_for(max_table_size))
  }

  impl<A: Allocator + Clone> OwnedEncoder<A> {
    /// An encoder in memory of `alloc`, whose table is never larger than
    /// `max_table_size`, whatever the peer allows.
    pub(crate) fn new_in(max_table_size: u32, alloc: A) -> Self {
      let state = EncoderState::new(max_table_size);
      let table = Table::new_in(state.target_table_size, max_table_size, alloc.clone());
      let places = Block::new_in(places_for(max_table_size), alloc);
      Self {
        state,
        table,
        places,
      }
    }
  }

  #[cfg(test)]
  impl OwnedEncoder {
    /// An encoder that may have a table of `max_table_size`, and whose memory ends
    /// at a table of `memory`.
    pub(crate) fn starved(max_table_size: u32, memory: u32) -> Self {
      Self {
        state: EncoderState::new(max_table_size),
        table: Table::<Blocks>::new(max_table_size.min(DEFAULT_HEADER_TABLE_SIZE), memory),
        places: Block::new(places_for(memory)),
      }
    }
  }

  impl<A: Allocator> OwnedEncoder<A> {
    /// Takes all the memory that the encoder can need, and keeps it.
    pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
      self.table.take_all()?;
      self.places.take_all()
    }

    /// What the encoder is now, for [`undo`](Self::undo).
    #[inline]
    pub(crate) fn mark(&self) -> Mark {
      Mark {
        state: self.state,
        inserted: self.table.mark(),
      }
    }

    /// Goes back to `mark`, as if nothing had been encoded since. The octets since then
    /// may not go to the peer. The table may have fewer entries than it had, which costs
    /// some compression and nothing else.
    #[cold]
    pub(crate) fn undo(&mut self, mark: Mark) {
      self.state = mark.state;
      self.table.undo(mark.inserted);
    }

    /// As [`Encoder::is_invalidated`].
    #[cfg(test)]
    pub(crate) const fn is_invalidated(&self) -> bool {
      self.state.invalidated
    }

    /// As [`Encoder::set_peer_max_table_size`].
    pub(crate) fn set_peer_max_table_size(&mut self, peer_max: u32) -> Result<(), HpackError> {
      let table = &mut Indexed::new(&mut self.table, &mut self.places);
      self.state.set_peer_max_table_size(table, peer_max)
    }

    /// As [`Encoder::flush_table_size_updates`].
    pub(crate) fn flush_table_size_updates(&mut self, out: &mut [u8]) -> Result<usize, HpackError> {
      self.state.flush_table_size_updates(out)
    }

    /// As [`Encoder::encode_field`].
    #[inline]
    pub(crate) fn encode_field(
      &mut self,
      name: &[u8],
      value: &[u8],
      policy: IndexingPolicy,
      out: &mut [u8],
      check: impl FnOnce(Tag) -> Tag,
    ) -> Result<usize, HpackError> {
      let table = &mut Indexed::new(&mut self.table, &mut self.places);
      self
        .state
        .encode_field(table, name, value, policy, out, check)
    }

    /// How many entries the table has.
    #[cfg(test)]
    pub(crate) fn table_entry(&self, rel_index: usize) -> Option<(&[u8], &[u8])> {
      self.table.get(rel_index)
    }

    #[cfg(test)]
    pub(crate) fn table_len(&self) -> usize {
      self.table.len()
    }

    /// Goes on as if `inserted` entries had gone in already.
    #[cfg(test)]
    pub(crate) fn start_at(&mut self, inserted: usize) {
      self.table.start_at(inserted);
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
    let (table_bytes, table_meta) = validate_buffers(max_table_size, table_bytes, table_meta)?;
    let state = EncoderState::new(max_table_size);
    let table =
      DynamicTable::from_validated_buffers(state.target_table_size, table_bytes, table_meta);
    Ok(Self {
      state,
      table,
      #[cfg(any(feature = "alloc", feature = "std"))]
      places: Block::new(0),
    })
  }

  /// Configures the outbound Huffman encoding mode ([`HuffmanMode::Auto`] by
  /// default).
  #[must_use]
  #[inline]
  pub const fn with_huffman_mode(mut self, mode: HuffmanMode) -> Self {
    self.state.huffman = mode;
    self
  }

  /// Updates the outbound Huffman encoding mode in place.
  #[inline]
  pub fn set_huffman_mode(&mut self, mode: HuffmanMode) {
    self.state.huffman = mode;
  }

  /// Returns the current outbound Huffman encoding mode.
  #[inline]
  pub const fn huffman_mode(&self) -> HuffmanMode {
    self.state.huffman
  }

  /// Returns the peer's advertised `SETTINGS_HEADER_TABLE_SIZE` upper bound.
  #[inline]
  pub const fn peer_max_table_size(&self) -> u32 {
    self.state.peer_max_table_size
  }

  /// Returns the active target dynamic table size (`<= peer_max_table_size()`).
  #[inline]
  pub const fn target_table_size(&self) -> u32 {
    self.state.target_table_size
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
    self.state.invalidated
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
    self.state.invalidated = true;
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
    on_indexed!(self, table => self.state.set_peer_max_table_size(table, peer_max))
  }

  /// Changes the encoder's active dynamic table maximum size to `new_size`
  /// (`<= peer_max_table_size()`) and records the RFC 7541 §4.2 dynamic table
  /// size update(s) to emit at the start of the next header block. Leaves all
  /// encoder state unchanged on error.
  #[inline]
  pub fn set_max_table_size(&mut self, new_size: u32) -> Result<(), HpackError> {
    on_indexed!(self, table => self.state.set_max_table_size(table, new_size))
  }

  /// Emits any pending RFC 7541 §4.2 dynamic table size updates into `out`,
  /// returning the octets written (`0` if none are pending).
  ///
  /// Leaves both `out` and pending update state untouched on
  /// [`HpackError::Buffer`].
  #[inline]
  pub fn flush_table_size_updates(&mut self, out: &mut [u8]) -> Result<usize, HpackError> {
    self.state.flush_table_size_updates(out)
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
    on_indexed!(self, table => {
      self
        .state
        .encode_field(table, name, value, policy, out, |_| Tag::NONE)
    })
  }
}

/// Returns how long a string of `len` octets is with its length in front.
#[inline]
fn literal_len(len: usize) -> Result<usize, HpackError> {
  let prefix = int::encoded_len(len as u64, 7)?;
  prefix.checked_add(len).ok_or(HpackError::BadInteger)
}

impl EncoderState {
  /// The state before the first block. RFC 9113 §6.5.2: the peer's table has
  /// `4_096` octets until its SETTINGS say otherwise, so a smaller one has to be
  /// announced.
  const fn new(max_table_size: u32) -> Self {
    let is_small = max_table_size < DEFAULT_HEADER_TABLE_SIZE;
    Self {
      huffman: HuffmanMode::Auto,
      peer_max_table_size: DEFAULT_HEADER_TABLE_SIZE,
      desired_table_size: max_table_size,
      target_table_size: if is_small {
        max_table_size
      } else {
        DEFAULT_HEADER_TABLE_SIZE
      },
      pending_min_update: if is_small { Some(max_table_size) } else { None },
      pending_final_update: None,
      invalidated: false,
    }
  }

  #[inline]
  fn set_peer_max_table_size<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    peer_max: u32,
  ) -> Result<(), HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    let prev_peer_max = self.peer_max_table_size;
    let next_target = self.desired_table_size.min(peer_max);
    if next_target != self.target_table_size {
      self.apply_target_size(table, next_target)?;
    } else if peer_max < prev_peer_max && self.pending_min_update.is_none() {
      self.pending_min_update = Some(self.target_table_size);
      self.pending_final_update = None;
    }
    self.peer_max_table_size = peer_max;
    Ok(())
  }

  #[inline]
  fn set_max_table_size<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    new_size: u32,
  ) -> Result<(), HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    if new_size > self.peer_max_table_size {
      return Err(HpackError::InvalidTableSizeUpdate);
    }
    self.apply_target_size(table, new_size)?;
    self.desired_table_size = new_size;
    Ok(())
  }

  fn apply_target_size<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    new_size: u32,
  ) -> Result<(), HpackError> {
    if new_size == self.target_table_size {
      return Ok(());
    }
    table.set_max_size(new_size)?;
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

  #[inline]
  fn flush_table_size_updates(&mut self, out: &mut [u8]) -> Result<usize, HpackError> {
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

  /// `check` hears what is known about the field, and says what is to be known with the
  /// entry that it may become. It is called once, before anything changes.
  #[inline]
  fn encode_field<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    name: &[u8],
    value: &[u8],
    policy: IndexingPolicy,
    out: &mut [u8],
    check: impl FnOnce(Tag) -> Tag,
  ) -> Result<usize, HpackError> {
    if self.invalidated {
      return Err(HpackError::EncoderInvalidated);
    }
    let mut plan = self.plan_field(table, name, value, policy);
    plan.tag = check(plan.tag);
    if let EncodedFieldPlan::Indexed(index) = plan.wire
      && self.pending_min_update.is_none()
      && self.pending_final_update.is_none()
    {
      let written = int::encode(index as u64, 7, 0x80, out)?;
      if let Some((at, seen)) = plan.seen {
        table.remember(at, seen);
      }
      return Ok(written);
    }
    // Counting a string in Huffman code costs as much as writing it. So it is only
    // counted when the room may be too short.
    let mut needed = self.most_wire_len(name, value, plan.wire)?;
    if out.len() < needed {
      needed = self.planned_wire_len(name, value, plan.wire)?;
      if out.len() < needed {
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(
          needed,
          out.len(),
        )));
      }
    }
    self
      .write_field(table, HeaderField::new(name, value), plan, needed, out)
      .map(|(written, _)| written)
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

  /// Returns how long a string is on the wire, with its length in front.
  fn string_wire_len(&self, string: &[u8]) -> Result<usize, HpackError> {
    let len = match self.huffman {
      HuffmanMode::Never => string.len(),
      HuffmanMode::Always => huffman::encoded_len(string),
      HuffmanMode::Auto => huffman::encoded_len(string).min(string.len()),
    };
    literal_len(len)
  }

  /// Writes a string with its length in front (RFC 7541 §5.2).
  #[inline]
  fn write_string(&self, string: &[u8], out: &mut [u8]) -> Result<usize, HpackError> {
    if self.huffman != HuffmanMode::Never
      && let Some(written) = self.write_huffman(string, out)?
    {
      return Ok(written);
    }
    let have = out.len();
    let len = string.len();
    let prefix = int::encode(len as u64, 7, 0x00, out)?;
    let too_small = || {
      let needed = prefix.saturating_add(len);
      HpackError::Buffer(BufferTooSmallDetail::new(needed, have))
    };
    let room = out.get_mut(prefix..).ok_or_else(too_small)?;
    let room = room.get_mut(..len).ok_or_else(too_small)?;
    room.copy_from_slice(string);
    Ok(prefix.saturating_add(len))
  }

  /// Writes a string in Huffman code, or answers `None` if it gets no shorter by that.
  /// `out` may have changed then.
  #[inline]
  fn write_huffman(&self, string: &[u8], out: &mut [u8]) -> Result<Option<usize>, HpackError> {
    let is_auto = self.huffman == HuffmanMode::Auto;
    // The length stands in front, and is known at the end. How many octets it takes is
    // known before, but for a few strings: no octet has less than five bits, and only a
    // string that gets shorter counts.
    let most = int::encoded_len(string.len() as u64, 7)?;
    let least = int::encoded_len(string.len().wrapping_shr(3).wrapping_mul(5) as u64, 7)?;
    let prefix = if is_auto && least == most {
      most
    } else {
      let len = huffman::encoded_len(string);
      if is_auto && len >= string.len() {
        return Ok(None);
      }
      int::encoded_len(len as u64, 7)?
    };
    let Some(room) = out.get_mut(prefix..) else {
      return Ok(None);
    };
    let len = match huffman::encode(string, room) {
      Ok(len) => len,
      // Then the string itself is the shorter one, or finds no room either.
      Err(_) if is_auto => return Ok(None),
      Err(err) => return Err(err),
    };
    if is_auto && len >= string.len() {
      return Ok(None);
    }
    int::encode(len as u64, 7, 0x80, out)?;
    Ok(Some(prefix.saturating_add(len)))
  }

  /// Decides how a field goes out. Nothing changes by that.
  #[inline]
  fn plan_field<M: Memory, P: Places>(
    &self,
    table: &Indexed<'_, M, P>,
    name: &[u8],
    value: &[u8],
    policy: IndexingPolicy,
  ) -> Plan {
    let known = static_table::find_name(name);
    let choice = match policy {
      IndexingPolicy::Auto => Choice::by_name(known.unwrap_or(0)),
      IndexingPolicy::Index => Choice::Always,
      IndexingPolicy::WithoutIndexing => Choice::Never,
      IndexingPolicy::NeverIndex => Choice::Secret,
    };
    if choice == Choice::Secret {
      let name_index = known.or_else(|| {
        let (at, _) = table.find_name(Key::new(0, name, &[]), name)?;
        Some(hpack_index(at))
      });
      return Plan::literal(name_index.unwrap_or(0), true);
    }
    if let Some(first) = known {
      if let Some(index) = static_table::with_value(first, value) {
        return Plan::of_static(index);
      }
      if choice == Choice::Never && policy == IndexingPolicy::Auto {
        return Plan::literal(first, false);
      }
    }

    // An entry larger than the table would empty it (RFC 7541, section 4.4).
    let max = usize::try_from(table.table().max_size()).unwrap_or(usize::MAX);
    let most = match choice {
      Choice::Always => max,
      Choice::ByUse => max.saturating_sub(max.div_ceil(4)),
      Choice::Never | Choice::Secret => 0,
    };
    let size = HeaderField::new(name, value).encoded_size();
    let fits = size.is_some_and(|size| size <= most);
    if !fits && table.table().len() == 0 {
      return Plan::literal(known.unwrap_or(0), false);
    }

    let key = Key::new(known.unwrap_or(0), name, value);
    if let Some((at, tag)) = table.find_field(key, name, value) {
      return Plan::of_entry(at, tag);
    }
    let last = match known {
      Some(_) if choice != Choice::ByUse => None,
      _ => table.find_name(key, name),
    };
    let name_index = match (known, last) {
      (Some(index), _) => index,
      (None, Some((at, _))) => hpack_index(at),
      (None, None) => 0,
    };
    if !fits {
      return Plan::literal(name_index, false);
    }
    if choice == Choice::ByUse
      && let Some((at, seen)) = last
      && let Err(seen) = seen.admits(key.field())
    {
      let mut plan = Plan::literal(name_index, false);
      plan.seen = Some((at, seen));
      return plan;
    }
    Plan::inserted(name_index, key)
  }

  /// Returns how many octets [`write_field`](Self::write_field) writes at most.
  #[inline]
  fn most_wire_len(
    &self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
  ) -> Result<usize, HpackError> {
    self.wire_len(name, value, plan, |string| match self.huffman {
      // Octets with long codes make the string longer.
      HuffmanMode::Always => self.string_wire_len(string),
      HuffmanMode::Auto | HuffmanMode::Never => literal_len(string.len()),
    })
  }

  /// Returns how many octets [`write_field`](Self::write_field) writes.
  #[inline]
  fn planned_wire_len(
    &self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
  ) -> Result<usize, HpackError> {
    self.wire_len(name, value, plan, |string| self.string_wire_len(string))
  }

  #[inline(always)]
  fn wire_len(
    &self,
    name: &[u8],
    value: &[u8],
    plan: EncodedFieldPlan,
    string_wire_len: impl Fn(&[u8]) -> Result<usize, HpackError>,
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
          let name_wire = string_wire_len(name)?;
          len = len.checked_add(name_wire).ok_or(HpackError::BadInteger)?;
        }
        let val_wire = string_wire_len(value)?;
        len.checked_add(val_wire).ok_or(HpackError::BadInteger)?
      }
    };
    upd_len.checked_add(field_len).ok_or(HpackError::BadInteger)
  }

  /// Puts the field into the table if `plan` says so, and writes it to `out`, which
  /// has the `needed` octets. Returns how many were written, and whether the table
  /// has the field now.
  #[inline(always)]
  fn write_field<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    field: HeaderField<'_>,
    planned: Plan,
    mut needed: usize,
    out: &mut [u8],
  ) -> Result<(usize, bool), HpackError> {
    let (name, value) = (field.name(), field.value());
    let mut plan = planned.wire;
    if let Some((at, seen)) = planned.seen {
      table.remember(at, seen);
    }
    // `plan` has all indices already, as they were before the insertion.
    if plan.inserts() && table.insert(name, value, planned.tag, planned.key).is_err() {
      // No memory. The slice may be an octet too short now, and then nothing has
      // changed.
      plan = plan.without_indexing();
      needed = self.planned_wire_len(name, value, plan)?;
      if out.len() < needed {
        return Err(HpackError::Buffer(BufferTooSmallDetail::new(
          needed,
          out.len(),
        )));
      }
    }
    let written = self.write_planned_wire(name, value, plan, needed, out);
    if written.is_ok() {
      self.pending_min_update = None;
      self.pending_final_update = None;
    } else if plan.inserts() {
      self.invalidated = true;
    }
    Ok((written?, plan.inserts()))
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
