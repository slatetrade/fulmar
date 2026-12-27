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
  static_table,
  table::{Memory, Table, max_entries_for_size},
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

const FACTORS: [u64; 2] = [0x9e37_79b9_7f4a_7c15, 0xe703_7ed1_a0b4_28db];

/// The product of both, folded in half.
#[inline]
const fn fold(a: u64, b: u64) -> u64 {
  let product = (a as u128).wrapping_mul(b as u128);
  (product as u64) ^ (product.wrapping_shr(64) as u64)
}

/// A hash of `octets` that begins with `seed`.
#[inline]
fn hash(seed: u64, octets: &[u8]) -> u64 {
  let [first, second] = FACTORS;
  let mut state = fold(seed ^ octets.len() as u64, first);
  let (blocks, rest) = octets.as_chunks::<16>();
  for block in blocks {
    let block = u128::from_le_bytes(*block);
    state = fold(state ^ block as u64, second ^ block.wrapping_shr(64) as u64);
  }
  // The length is in the hash already, so octets may be read twice.
  let (a, b) = if let (Some(a), Some(b)) = (rest.first_chunk(), rest.last_chunk()) {
    (u64::from_le_bytes(*a), u64::from_le_bytes(*b))
  } else if let (Some(a), Some(b)) = (rest.first_chunk(), rest.last_chunk()) {
    (
      u64::from(u32::from_le_bytes(*a)),
      u64::from(u32::from_le_bytes(*b)),
    )
  } else {
    let few = |all: u64, &octet: &u8| all.wrapping_shl(8) | u64::from(octet);
    (rest.iter().fold(0, few), 0)
  };
  fold(state ^ a, second ^ b)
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
    let [first, second] = FACTORS;
    let name = if known == 0 {
      hash(first, name)
    } else {
      fold(known as u64 ^ first, second)
    };
    Self {
      name,
      field: hash(name, value),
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

/// The table of an encoder, with the places that lead to its entries.
///
/// `at` is a 0-based index here, and `0` the newest entry.
pub(super) struct Indexed<'t, M, P> {
  table: &'t mut Table<M>,
  places: &'t mut P,
}

impl<'t, M: Memory, P: Places> Indexed<'t, M, P> {
  #[inline]
  pub(super) const fn new(table: &'t mut Table<M>, places: &'t mut P) -> Self {
    Self { table, places }
  }

  #[inline]
  pub(super) const fn table(&self) -> &Table<M> {
    self.table
  }

  /// Finds the newest entry that `is_it` agrees to, among those that `hash` leads to.
  /// Without places that is any entry.
  #[inline]
  fn find<T>(
    &self,
    hash: u64,
    is_it: impl Fn(&Table<M>, usize) -> Option<T>,
  ) -> Option<(usize, T)> {
    let places = self.places.all();
    if places.is_empty() {
      return (0..self.table.len()).find_map(|at| Some((at, is_it(self.table, at)?)));
    }
    let newest = self.table.number();
    let mut numbers = *places.get(place_of(hash, places.len()))?;
    while numbers != 0 {
      let at = usize::from(newest.wrapping_sub(numbers as u16));
      if let Some(found) = is_it(self.table, at) {
        return Some((at, found));
      }
      numbers = numbers.wrapping_shr(16);
    }
    None
  }

  /// Finds the entry with this name and value, and what is noted about it.
  #[inline]
  pub(super) fn find_field(&self, key: Key, name: &[u8], value: &[u8]) -> Option<(usize, Tag)> {
    self.find(key.field, |table, at| table.has_field(at, name, value))
  }

  /// Finds the newest entry with this name, and what became of it.
  #[inline]
  pub(super) fn find_name(&self, key: Key, name: &[u8]) -> Option<(usize, Seen)> {
    self.find(key.name, |table, at| table.has_name(at, name))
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
    self.table.set_max_size(new_max)?;
    if self.table.len() == 0 {
      self.places.release();
    }
    Ok(())
  }
}

#[cfg(all(test, any(feature = "alloc", feature = "std")))]
mod tests;
