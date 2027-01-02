//! How the encoder finds a field in its table without a look at every entry.
//!
//! The entries are numbered in the order in which they go in. An entry leaves its
//! number in two places: one that the hash of its name and value points to, and one
//! for its name alone. A place holds four numbers, the newest first, and a fifth
//! pushes the oldest out.
//!
//! **The places may forget an entry, and never make one up.** What they lead to is
//! compared with the field, octet for octet, and it has to be alive. So nobody cleans
//! up: a number whose entry was evicted, or taken back, or is another one by now,
//! costs a comparison. An entry that was pushed out is not found, and the field goes
//! in again, which costs some octets. That is all that somebody gains who looks for
//! fields with the same hash, so the hash has no secret.

#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::Allocator;

use super::{
  HpackError, Tag,
  choose::Seen,
  octets::ends,
  static_table,
  table::{EntryMeta, Memory, ScanMatch, Table, max_entries_for_size},
};
#[cfg(any(feature = "alloc", feature = "std"))]
use crate::block::Block;

/// The most places that a table gets, 16 KiB. The entries of a table with more than
/// 131,071 octets have to share them.
const MOST_PLACES: usize = 2_048;

/// How many places a table of `max_size` gets: room for four numbers for each entry of
/// the smallest size, which leaves two.
pub(super) const fn places_for(max_size: u32) -> usize {
  let places = max_entries_for_size(max_size as usize)
    .saturating_add(1)
    .wrapping_shr(1);
  if places < MOST_PLACES {
    places
  } else {
    MOST_PLACES
  }
}

/// The memory of the places.
pub(super) trait Places {
  /// Whether this storage holds hash places rather than falling back to scans.
  const HAS_PLACES: bool;

  fn all(&self) -> &[u64];
  fn all_mut(&mut self) -> &mut [u64];

  /// Asks for `need` places. `false` changes nothing.
  fn grow(&mut self, need: usize) -> bool;

  /// Gives back what can be given back. The table is empty.
  fn release(&mut self);
}

/// A table in memory of the caller has no places, and is searched from the front.
pub(super) struct NoPlaces;

impl Places for NoPlaces {
  const HAS_PLACES: bool = false;

  #[inline]
  fn all(&self) -> &[u64] {
    &[]
  }

  #[inline]
  fn all_mut(&mut self) -> &mut [u64] {
    &mut []
  }

  #[inline]
  fn grow(&mut self, _: usize) -> bool {
    false
  }

  #[inline]
  fn release(&mut self) {}
}

cfg_heap! {
  impl<A: Allocator> Places for Block<u64, A> {
    const HAS_PLACES: bool = true;

    #[inline]
    fn all(&self) -> &[u64] {
      self.as_slice()
    }

    #[inline]
    fn all_mut(&mut self) -> &mut [u64] {
      self.as_mut()
    }

    #[inline]
    fn grow(&mut self, need: usize) -> bool {
      Block::grow(self, need, need).is_ok()
    }

    #[inline]
    fn release(&mut self) {
      Block::release(self);
    }
  }
}

/// Any numbers with as many ones as zeros.
const FACTORS: [u64; 3] = [
  0x9e37_79b9_7f4a_7c15,
  0xe703_7ed1_a0b4_28db,
  0x8ebc_6af0_9c88_c6e3,
];

/// The product of both, folded in half.
#[inline]
const fn fold(a: u64, b: u64) -> u64 {
  let product = (a as u128).wrapping_mul(b as u128);
  (product as u64) ^ (product.wrapping_shr(64) as u64)
}

/// A hash of `octets`. No product waits for another one, so a long string takes hardly
/// longer than a short one.
#[inline]
fn hash(octets: &[u8]) -> u64 {
  let [mut first, second, step] = FACTORS;
  let mut sum = (octets.len() as u64).wrapping_mul(step);
  let (blocks, rest) = octets.as_chunks::<16>();
  for block in blocks {
    let block = u128::from_le_bytes(*block);
    let (low, high) = (block as u64, block.wrapping_shr(64) as u64);
    sum = sum.wrapping_add(fold(low ^ first, high ^ second));
    // Blocks that change places give another sum.
    first = first.wrapping_add(step);
  }
  let (low, high) = ends(rest);
  sum.wrapping_add(fold(low ^ first, high ^ second))
}

/// The hashes of a field.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub(super) struct Key {
  name: u64,
  field: u64,
}

impl Key {
  /// `known` is the index of the name in the static table, or `0`.
  #[inline]
  pub(super) fn new(known: usize, name: &[u8], value: &[u8]) -> Self {
    let [first, second, _] = FACTORS;
    let name = if known == 0 {
      hash(name)
    } else {
      (known as u64).wrapping_mul(first)
    };
    Self {
      name,
      field: fold(hash(value) ^ name.rotate_left(32), second),
    }
  }

  /// The hash of name and value.
  #[inline]
  pub(super) const fn field(self) -> u64 {
    self.field
  }

  /// Leaves `number` in both places of the field.
  #[inline]
  fn leave(self, places: &mut [u64], number: u16) {
    let len = places.len();
    for hash in [self.name, self.field] {
      if let Some(place) = places.get_mut(place_of(hash, len)) {
        *place = place.wrapping_shl(16) | u64::from(number);
      }
    }
  }
}

/// The place of a hash among `len` of them, by its upper half.
#[inline]
const fn place_of(hash: u64, len: usize) -> usize {
  hash
    .wrapping_shr(32)
    .wrapping_mul(len as u64)
    .wrapping_shr(32) as usize
}

/// Test-only switches for planted mistakes in the encoder index.
#[cfg(all(test, any(feature = "alloc", feature = "std")))]
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub(super) struct Faults {
  /// Trust a place whose number points to an entry that is already gone.
  pub(super) stale_place: bool,
  /// Trust a hash match in a place without comparing field octets.
  pub(super) same_hash: bool,
  /// Leave evicted entries addressable after the table has just become smaller.
  pub(super) after_shrink: bool,
  /// Trust a number that was guessed without comparing field octets.
  pub(super) any_guess: bool,
}

/// The table of an encoder, with the places that lead to its entries.
///
/// `at` is a 0-based index here, and `0` the newest entry.
pub(super) struct Indexed<'t, M, P> {
  table: &'t mut Table<M>,
  places: &'t mut P,
  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  faults: Faults,
}

impl<'t, M: Memory, P: Places> Indexed<'t, M, P> {
  #[inline]
  pub(super) const fn new(table: &'t mut Table<M>, places: &'t mut P) -> Self {
    Self {
      table,
      places,
      #[cfg(all(test, any(feature = "alloc", feature = "std")))]
      faults: Faults {
        stale_place: false,
        same_hash: false,
        after_shrink: false,
        any_guess: false,
      },
    }
  }

  #[cfg(all(test, any(feature = "alloc", feature = "std")))]
  #[inline]
  pub(super) const fn with_faults(
    table: &'t mut Table<M>,
    places: &'t mut P,
    faults: Faults,
  ) -> Self {
    Self {
      table,
      places,
      faults,
    }
  }

  #[inline]
  pub(super) const fn table(&self) -> &Table<M> {
    self.table
  }

  /// Finds the newest entry that `is_it` agrees to, among those that `hash` leads to.
  /// Without places that is any entry.
  #[inline]
  fn find<'a>(
    &'a self,
    hash: u64,
    is_it: impl Fn(&'a Table<M>, usize) -> Option<&'a EntryMeta>,
  ) -> Option<(usize, &'a EntryMeta)> {
    let table: &Table<M> = self.table;
    let places = self.places.all();
    if places.is_empty() {
      return (0..table.len()).find_map(|at| Some((at, is_it(table, at)?)));
    }
    let mut numbers = *places.get(place_of(hash, places.len()))?;
    while numbers != 0 {
      let at = self.at(numbers as u16);
      #[cfg(all(test, any(feature = "alloc", feature = "std")))]
      if self.faults.stale_place && at >= table.len() {
        return Some((at, &EntryMeta::EMPTY));
      }
      if let Some(entry) = is_it(table, at) {
        return Some((at, entry));
      }
      numbers = numbers.wrapping_shr(16);
    }
    None
  }

  /// Brings the places back all at once when the table has entries and no places.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[cold]
  pub(super) fn restore_places(&mut self) {
    if !P::HAS_PLACES || self.table.len() == 0 {
      return;
    }
    let want = places_for(self.table.max_size());
    if self.places.all().len() < want && self.places.grow(want) {
      self.lead_to_all();
    }
  }

  /// Where the entry with this number is, if it is alive.
  #[inline]
  pub(super) const fn at(&self, number: u16) -> usize {
    self.table.number().wrapping_sub(number) as usize
  }

  /// The number of the entry at `at`.
  #[inline]
  pub(super) const fn number_at(&self, at: usize) -> u16 {
    self.table.number().wrapping_sub(at as u16)
  }

  /// The entry with this number, if it is alive and has this name and value. Where it is
  /// comes with it.
  #[inline(always)]
  pub(super) fn numbered(
    &self,
    number: u16,
    name: &[u8],
    value: &[u8],
  ) -> Option<(usize, &EntryMeta)> {
    let at = self.at(number);
    #[cfg(all(test, any(feature = "alloc", feature = "std")))]
    if self.faults.any_guess {
      return Some((at, self.table.entry_for_test(at)?));
    }
    Some((at, self.table.with_field(at, name, value)?))
  }

  /// Finds the entry with this name and value.
  #[inline]
  pub(super) fn find_field(
    &self,
    key: Key,
    name: &[u8],
    value: &[u8],
  ) -> Option<(usize, &EntryMeta)> {
    #[cfg(all(test, any(feature = "alloc", feature = "std")))]
    if self.faults.same_hash {
      return self.find(key.field, |table, at| table.entry_for_test(at));
    }
    self.find(key.field, |table, at| table.with_field(at, name, value))
  }

  /// Finds the newest entry with this name.
  #[inline]
  pub(super) fn find_name(&self, key: Key, name: &[u8]) -> Option<(usize, &EntryMeta)> {
    self.find(key.name, |table, at| table.with_name(at, name))
  }

  /// Single-pass scan for bare encoders without hash places.
  #[inline]
  pub(super) fn scan_field_or_name(
    &self,
    name: &[u8],
    value: &[u8],
    want_name: bool,
  ) -> ScanMatch<'_> {
    self.table.scan_field_or_name(name, value, want_name)
  }

  #[inline]
  pub(super) fn remember(&mut self, at: usize, seen: Seen) {
    self.table.remember(at, seen);
  }

  /// As [`Table::insert`]. `key` belongs to the field.
  pub(super) fn insert(
    &mut self,
    name: &[u8],
    value: &[u8],
    tag: Tag,
    key: Key,
  ) -> Result<(), HpackError> {
    self.table.insert(name, value, tag)?;
    if !P::HAS_PLACES {
      return Ok(());
    }
    let want = places_for(self.table.max_size());
    if self.places.all().len() < want && self.places.grow(want) {
      self.lead_to_all();
    } else {
      key.leave(self.places.all_mut(), self.table.number());
    }
    Ok(())
  }

  /// Fills the places anew. With another number of them, a hash leads to another one.
  #[cold]
  fn lead_to_all(&mut self) {
    let places = self.places.all_mut();
    places.fill(0);
    let mut number = self.table.number().wrapping_sub(self.table.len() as u16);
    for at in (0..self.table.len()).rev() {
      number = number.wrapping_add(1);
      if let Some((name, value)) = self.table.get(at) {
        let known = static_table::find_name(name).unwrap_or(0);
        Key::new(known, name, value).leave(places, number);
      }
    }
  }

  /// As [`Table::set_max_size`].
  pub(super) fn set_max_size(&mut self, new_max: u32) -> Result<(), HpackError> {
    #[cfg(all(test, any(feature = "alloc", feature = "std")))]
    if self.faults.after_shrink && new_max < self.table.max_size() {
      return self.table.set_max_size_without_evict_for_test(new_max);
    }
    self.table.set_max_size(new_max)?;
    if self.table.len() == 0 {
      self.places.release();
    }
    Ok(())
  }
}

#[cfg(all(test, any(feature = "alloc", feature = "std")))]
mod tests;
