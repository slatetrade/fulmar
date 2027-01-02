//! Stateful RFC 7541 HPACK encoder with atomic per-field buffer checks,
//! indexing policies, Huffman mode selection, and RFC 7541 §4.2 dynamic table
//! size update emission.

use core::fmt;
#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::{Allocator, Global};

#[cfg(all(test, any(feature = "alloc", feature = "std")))]
use super::index::Faults;
use super::{
  DynamicTable, EntryMeta, HeaderField, HpackError, HuffmanMode, IndexingPolicy, Tag,
  choose::{Choice, Seen},
  huffman,
  index::{Indexed, Key, NoPlaces, Places},
  int,
  static_table::{self, STATIC_TABLE_LEN},
  table::{AnyTable, Memory, ScanMatch, validate_buffers},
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

/// What a field takes beside the octets of its name and its value, at most, if no update
/// of the table's size waits: an index and two lengths.
const MOST_BESIDE_STRINGS: usize = 32;

/// For how many fields of a head the encoder remembers which entries they were.
const POSITIONS: usize = 8;

/// How a field goes out for which there is no entry.
#[derive(Copy, Clone)]
struct Literal {
  /// The bits of the representation (RFC 7541, section 6.2).
  flags: u8,
  /// The index of an entry with the same name, or 0.
  name_index: usize,
}

impl Literal {
  /// The peer puts it into its table, and we do.
  const INDEXED: u8 = 0x40;
  /// It goes into no table.
  const PLAIN: u8 = 0x00;
  /// Nobody on the way may put it into a table either.
  const NEVER_INDEXED: u8 = 0x10;

  /// How many bits of the first octet the index has.
  #[inline]
  const fn prefix_bits(self) -> u32 {
    if self.flags == Self::INDEXED { 6 } else { 4 }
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
  /// Set only if the other one is.
  pending_final_update: Option<u32>,
  invalidated: bool,
  /// The number of the entry that the next field probably has. Heads name their fields in
  /// the same order, so it is the one behind the last that was used.
  expected: u16,
  /// The numbers of the entries that the first fields of the last heads were, by their
  /// position in the head. These are tried first: a new `date` gets an entry in front of all
  /// others, and then the fields of a head do not lie behind one another any more.
  had: [u16; POSITIONS],
  /// The position of the next field in its head, as far as it counts.
  position: u8,
  /// How many fields were not where they were expected.
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  searched: usize,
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
      let had_updates = self.has_updates();
      let newest = table.table().number();
      let most = self.most_wire_len(name, value)?;
      let start = out.len();
      extend_zeroed(out, most)?;
      let dst = out.get_mut(start..).unwrap_or(&mut []);
      let written = self.encode_field(table, name, value, policy, dst, |_| Tag::NONE);
      out.truncate(start.saturating_add(*written.as_ref().unwrap_or(&0)));
      let has_changed = had_updates || table.table().number() != newest;
      written.map(|written| (written, has_changed))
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
    #[cfg(test)]
    faults: Faults,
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
        #[cfg(test)]
        faults: Faults::default(),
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
        faults: Faults::default(),
      }
    }

    pub(super) fn set_faults(&mut self, faults: Faults) {
      self.faults = faults;
    }
  }

  impl<A: Allocator> OwnedEncoder<A> {
    /// Takes all the memory that the encoder can need, and keeps it.
    pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
      self.table.take_all()?;
      self.places.take_all()
    }

    /// Says that a head begins. Its first fields are probably the entries that they were in
    /// the last one, whatever has changed in front of them.
    #[inline]
    pub(crate) fn begin_block(&mut self) {
      self.state.position = 0;
    }

    /// Gives back the memory that the dynamic table and its lookup index hold
    /// beyond live entries. In fixed memory it does nothing.
    pub(crate) fn shrink_to_fit(&mut self)
    where
      A: Clone,
    {
      self.table.shrink_to_fit();
      self.places.release();
    }

    /// Rebuilds the lookup index all at once when the table holds live entries
    /// whose places were released by [`shrink_to_fit`](Self::shrink_to_fit).
    #[inline]
    pub(crate) fn ensure_places(&mut self) {
      if self.places.len() == 0 && self.table.len() > 0 {
        self.restore_places();
      }
    }

    #[cold]
    #[inline(never)]
    fn restore_places(&mut self) {
      #[cfg(test)]
      let mut table = Indexed::with_faults(&mut self.table, &mut self.places, self.faults);
      #[cfg(not(test))]
      let mut table = Indexed::new(&mut self.table, &mut self.places);
      table.restore_places();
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
      #[cfg(test)]
      let table = &mut Indexed::with_faults(&mut self.table, &mut self.places, self.faults);
      #[cfg(not(test))]
      let table = &mut Indexed::new(&mut self.table, &mut self.places);
      self.state.set_peer_max_table_size(table, peer_max)
    }

    /// How many octets [`flush_table_size_updates`](Self::flush_table_size_updates) would
    /// write.
    pub(crate) fn pending_updates_len(&self) -> Result<usize, HpackError> {
      self.state.pending_updates_len()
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
      #[cfg(test)]
      let table = &mut Indexed::with_faults(&mut self.table, &mut self.places, self.faults);
      #[cfg(not(test))]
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

    /// How many fields were not where they were expected.
    #[cfg(test)]
    pub(crate) fn searched(&self) -> usize {
      self.state.searched
    }

    #[cfg(test)]
    pub(crate) fn live_octets(&self) -> usize {
      self.table.live_octets()
    }

    #[cfg(test)]
    pub(crate) fn capacities(&self) -> (usize, usize, usize) {
      let (octets, entries) = self.table.capacities();
      (octets, entries, self.places.len())
    }

    #[cfg(test)]
    pub(crate) fn set_huffman_mode(&mut self, mode: HuffmanMode) {
      self.state.huffman = mode;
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

  /// Lets the next field stand at `position` in its head.
  #[cfg(feature = "test-no-panic")]
  #[inline]
  pub(crate) fn set_position(&mut self, position: u8) {
    self.state.position = position;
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
  /// written. What `out` holds behind them is not specified.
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

/// Returns `out` if it has the `needed` octets.
#[inline]
fn with_room(out: &mut [u8], needed: usize) -> Result<&mut [u8], HpackError> {
  if out.len() < needed {
    let detail = BufferTooSmallDetail::new(needed, out.len());
    return Err(HpackError::Buffer(detail));
  }
  Ok(out)
}

/// What is left of `out` behind the first `at` octets.
#[inline]
fn rest_of(out: &mut [u8], at: usize) -> &mut [u8] {
  out.get_mut(at..).unwrap_or(&mut [])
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
      expected: 0,
      had: [0; POSITIONS],
      // Nobody has said where a head begins.
      position: POSITIONS as u8,
      #[cfg(all(test, any(feature = "alloc", feature = "std")))]
      searched: 0,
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
    if policy != IndexingPolicy::NeverIndex
      && !self.has_updates()
      && !self.invalidated
      && let Some(first) = out.first_mut()
    {
      // Nearly every answer begins with a status that the static table has.
      if name == b":status"
        && let Some(index) = static_table::status(value)
      {
        check(static_table::tag(usize::from(index)));
        self.take_position();
        *first = 0x80 | index;
        return Ok(1);
      }
      // Most other fields are where the last head had them, and then they take one octet.
      if let Some((at, entry)) = self.guess(table, name, value)
        && let index @ ..127 = hpack_index(at)
        && !(policy == IndexingPolicy::Auto && Choice::is_secret(name))
      {
        let seen = entry.seen();
        check(entry.tag());
        if seen != Seen::USED {
          table.remember(at, Seen::USED);
        }
        let number = table.number_at(at);
        let position = self.take_position();
        self.note(position, number);
        self.expected = number.wrapping_add(1);
        *first = 0x80 | index as u8;
        return Ok(1);
      }
    }
    self.encode_another(table, name, value, policy, out, check)
  }

  /// The entry that the field is, if nothing has changed since the last head: the one in the
  /// same position there, or the one behind the last that was used. Where it is comes with it.
  #[inline(always)]
  fn guess<'t, M: Memory, P: Places>(
    &self,
    table: &'t Indexed<'_, M, P>,
    name: &[u8],
    value: &[u8],
  ) -> Option<(usize, &'t EntryMeta)> {
    if let Some(&number) = self.had.get(usize::from(self.position))
      && let Some(found) = table.numbered(number, name, value)
    {
      return Some(found);
    }
    table.numbered(self.expected, name, value)
  }

  /// The position of a field that goes out now. The next one is one further.
  #[inline]
  fn take_position(&mut self) -> usize {
    let position = usize::from(self.position);
    if position < POSITIONS {
      self.position = self.position.wrapping_add(1);
    }
    position
  }

  /// Remembers that the field at `position` was entry `number`.
  #[inline]
  fn note(&mut self, position: usize, number: u16) {
    if let Some(had) = self.had.get_mut(position) {
      *had = number;
    }
  }

  /// As [`encode_field`](Self::encode_field), for a field that is not the expected entry.
  #[inline(never)]
  fn encode_another<M: Memory, P: Places>(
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
    #[cfg(all(test, any(feature = "alloc", feature = "std")))]
    {
      self.searched = self.searched.saturating_add(1);
    }
    let position = self.take_position();
    let known = static_table::find_name(name);
    let choice = match policy {
      IndexingPolicy::Auto => Choice::by_name(known.unwrap_or(0)),
      IndexingPolicy::Index => Choice::Always,
      IndexingPolicy::WithoutIndexing => Choice::Never,
      IndexingPolicy::NeverIndex => Choice::Secret,
    };
    if let Some(first) = known
      && choice != Choice::Secret
      && let Some(index) = static_table::with_value(first, value)
    {
      check(static_table::tag(index));
      return self.write_index(index, out);
    }

    // The value of this field has changed, or it is not where it was expected.
    let expected = table.at(self.expected);
    let has_changed = table.table().with_name(expected, name).is_some();
    let next = self.expected.wrapping_add(u16::from(has_changed));

    // An entry larger than the table would empty it (RFC 7541, section 4.4).
    let max = table.table().max_size() as usize;
    let most = match choice {
      Choice::Always => max,
      Choice::ByUse => max.saturating_sub(max.div_ceil(4)),
      Choice::Never | Choice::Secret => 0,
    };
    let field = HeaderField::new(name, value);
    let fits = field.encoded_size().is_some_and(|size| size <= most);

    let mut literal = Literal {
      flags: Literal::PLAIN,
      name_index: known.unwrap_or(0),
    };
    let mut new_key = None;
    let mut refused = None;
    if choice == Choice::Secret {
      literal.flags = Literal::NEVER_INDEXED;
      if known.is_none() {
        let key = if P::HAS_PLACES {
          Key::new(0, name, &[])
        } else {
          Key::default()
        };
        let last = table.find_name(key, name);
        literal.name_index = last.map_or(0, |(at, _)| hpack_index(at));
      }
    } else if choice == Choice::Never && policy == IndexingPolicy::Auto && known.is_some() {
      // Nothing with this name goes in, so nobody asks.
    } else if fits || table.table().len() > 0 {
      if !P::HAS_PLACES {
        return self.encode_without_places(
          table,
          (known, choice, fits),
          (field, literal),
          (has_changed, next),
          out,
          check,
        );
      }
      let key = Key::new(known.unwrap_or(0), name, value);
      if let Some((at, entry)) = table.find_field(key, name, value) {
        let seen = entry.seen();
        check(entry.tag());
        let number = table.number_at(at);
        let next = if has_changed {
          next
        } else {
          number.wrapping_add(1)
        };
        let written = self.write_entry(table, (at, seen), next, out)?;
        self.note(position, number);
        return Ok(written);
      }
      let mut last = None;
      if known.is_none() || choice == Choice::ByUse {
        last = table.find_name(key, name);
      }
      if known.is_none()
        && let Some((at, _)) = last
      {
        literal.name_index = hpack_index(at);
      }
      if choice == Choice::ByUse
        && let Some((at, entry)) = last
        && let Err(seen) = entry.seen().admits(key.field())
      {
        refused = Some((at, seen));
      } else if fits {
        literal.flags = Literal::INDEXED;
        new_key = Some(key);
      }
    }

    let tag = check(Tag::NONE);
    let written = self.write_literal(table, field, literal, (new_key, tag), out)?;
    if let Some((at, seen)) = refused {
      table.remember(at, seen);
    }
    if new_key.is_some() {
      // Without memory nothing went in, and this is the number of another entry.
      self.note(position, table.table().number());
    }
    self.expected = next;
    Ok(written)
  }

  /// Dynamic-table lookup and emission for bare encoders without hash places.
  #[inline]
  fn encode_without_places<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    (known, choice, fits): (Option<usize>, Choice, bool),
    (field, mut literal): (HeaderField<'_>, Literal),
    (has_changed, next): (bool, u16),
    out: &mut [u8],
    check: impl FnOnce(Tag) -> Tag,
  ) -> Result<usize, HpackError> {
    let (name, value) = (field.name(), field.value());
    let mut new_key = None;
    let mut refused = None;
    let mut last = None;
    if table.table().len() > 0 {
      let want_name = known.is_none() || choice == Choice::ByUse;
      match table.scan_field_or_name(name, value, want_name) {
        ScanMatch::Exact(at, entry) => {
          let seen = entry.seen();
          check(entry.tag());
          let next = if has_changed {
            next
          } else {
            table.number_at(at).wrapping_add(1)
          };
          return self.write_entry(table, (at, seen), next, out);
        }
        ScanMatch::NameOnly(at, entry) => last = Some((at, entry)),
        ScanMatch::None => {}
      }
    }
    if known.is_none()
      && let Some((at, _)) = last
    {
      literal.name_index = hpack_index(at);
    }
    if choice == Choice::ByUse
      && let Some((at, entry)) = last
      && let Err(seen) = entry
        .seen()
        .admits(Key::new(known.unwrap_or(0), name, value).field())
    {
      refused = Some((at, seen));
    } else if fits {
      literal.flags = Literal::INDEXED;
      new_key = Some(Key::default());
    }
    let tag = check(Tag::NONE);
    let written = self.write_literal(table, field, literal, (new_key, tag), out)?;
    if let Some((at, seen)) = refused {
      table.remember(at, seen);
    }
    self.expected = next;
    Ok(written)
  }

  /// Whether an update of the table's size waits for the next block.
  #[inline]
  const fn has_updates(&self) -> bool {
    self.pending_min_update.is_some()
  }

  /// Writes the index of entry `at` of the dynamic table, which was `seen` so far. The
  /// field after it is expected to be entry number `next`.
  #[inline]
  fn write_entry<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    (at, seen): (usize, Seen),
    next: u16,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    let written = self.write_index(hpack_index(at), out)?;
    if seen != Seen::USED {
      table.remember(at, Seen::USED);
    }
    self.expected = next;
    Ok(written)
  }

  /// Writes a field that a table has (RFC 7541, section 6.1).
  #[inline]
  fn write_index(&mut self, index: usize, out: &mut [u8]) -> Result<usize, HpackError> {
    if self.has_updates() {
      return self.write_index_after_updates(index, out);
    }
    if index < 127
      && let Some(first) = out.first_mut()
    {
      *first = 0x80 | (index as u8);
      return Ok(1);
    }
    int::encode(index as u64, 7, 0x80, out)
  }

  #[cold]
  fn write_index_after_updates(
    &mut self,
    index: usize,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    let len = int::encoded_len(index as u64, 7)?;
    let needed = self.pending_updates_len()?.saturating_add(len);
    let out = with_room(out, needed)?;
    let updates = self.flush_table_size_updates(out)?;
    let written = int::encode(index as u64, 7, 0x80, rest_of(out, updates))?;
    Ok(updates.saturating_add(written))
  }

  /// Writes a field with its value (RFC 7541, section 6.2), and puts it into the table if
  /// there is a key for that.
  #[inline(always)]
  fn write_literal<M: Memory, P: Places>(
    &mut self,
    table: &mut Indexed<'_, M, P>,
    field: HeaderField<'_>,
    mut literal: Literal,
    (key, tag): (Option<Key>, Tag),
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    let (name, value) = (field.name(), field.value());
    // Counting a string in Huffman code costs as much as writing it. So it is only
    // counted when the room may be too short.
    let is_ample = !self.has_updates()
      && self.huffman != HuffmanMode::Always
      && out.len().saturating_sub(MOST_BESIDE_STRINGS) >= name.len().saturating_add(value.len());
    if !is_ample {
      with_room(out, self.literal_wire_len(name, value, literal)?)?;
    }
    // `literal` has the index already, as it was before the insertion.
    if let Some(key) = key
      && table.insert(name, value, tag, key).is_err()
    {
      // There is no memory. The slice may be an octet too short now, and then nothing has
      // changed.
      literal.flags = Literal::PLAIN;
      if !is_ample {
        with_room(out, self.literal_wire_len(name, value, literal)?)?;
      }
    }
    let written = self.write_parts(name, value, literal, out);
    if written.is_err() && literal.flags == Literal::INDEXED {
      self.invalidated = true;
    }
    written
  }

  /// Writes everything behind each other. There is room for it.
  #[inline(always)]
  fn write_parts(
    &mut self,
    name: &[u8],
    value: &[u8],
    literal: Literal,
    out: &mut [u8],
  ) -> Result<usize, HpackError> {
    let mut at = 0;
    if self.has_updates() {
      at = self.flush_table_size_updates(out)?;
    }
    let index = literal.name_index;
    let max_one = if literal.flags == Literal::INDEXED {
      63
    } else {
      15
    };
    if index < max_one
      && let Some(slot) = out.get_mut(at)
    {
      *slot = literal.flags | (index as u8);
      at = at.saturating_add(1);
    } else {
      let written = int::encode(
        index as u64,
        literal.prefix_bits(),
        literal.flags,
        rest_of(out, at),
      )?;
      at = at.saturating_add(written);
    }
    if index == 0 {
      at = at.saturating_add(self.write_string(name, rest_of(out, at))?);
    }
    Ok(at.saturating_add(self.write_string(value, rest_of(out, at))?))
  }

  /// Returns how many octets a literal takes, with the updates in front of it.
  #[cold]
  fn literal_wire_len(
    &self,
    name: &[u8],
    value: &[u8],
    literal: Literal,
  ) -> Result<usize, HpackError> {
    let mut len = self.pending_updates_len()?;
    let index = int::encoded_len(literal.name_index as u64, literal.prefix_bits())?;
    len = len.saturating_add(index);
    if literal.name_index == 0 {
      len = len.saturating_add(self.string_wire_len(name)?);
    }
    Ok(len.saturating_add(self.string_wire_len(value)?))
  }

  /// Returns how many octets a field takes at most, however it goes out.
  #[cfg(any(feature = "alloc", feature = "std"))]
  fn most_wire_len(&self, name: &[u8], value: &[u8]) -> Result<usize, HpackError> {
    let mut most = self
      .pending_updates_len()?
      .saturating_add(MOST_BESIDE_STRINGS);
    for string in [name, value] {
      most = most.saturating_add(match self.huffman {
        // Octets with long codes make the string longer.
        HuffmanMode::Always => huffman::encoded_len(string),
        HuffmanMode::Auto | HuffmanMode::Never => string.len(),
      });
    }
    Ok(most)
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
    let len = string.len();
    if len < 127
      && let Some((first, rest)) = out.split_first_mut()
      && let Some(room) = rest.get_mut(..len)
    {
      *first = len as u8;
      room.copy_from_slice(string);
      return Ok(len.saturating_add(1));
    }
    let have = out.len();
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
    if is_auto && string.len() < 127 {
      // A 0- or 1-octet string never shrinks under RFC 7541 Huffman coding.
      if string.len() <= 1 {
        return Ok(None);
      }
      let Some((first, room)) = out.split_first_mut() else {
        return Ok(None);
      };
      let Ok(len) = huffman::encode(string, room) else {
        return Ok(None);
      };
      if len >= string.len() {
        return Ok(None);
      }
      *first = 0x80 | (len as u8);
      return Ok(Some(len.saturating_add(1)));
    }
    let len = huffman::encoded_len(string);
    if is_auto && len >= string.len() {
      return Ok(None);
    }
    let prefix = int::encoded_len(len as u64, 7)?;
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
}
