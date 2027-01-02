//! RFC 7541 Appendix A HPACK static table (61 entries, 1-indexed `1..=61`).

mod generated;

use super::{Tag, octets::same};
use crate::validate::STATIC_TAGS;

/// Number of entries in the RFC 7541 Appendix A static table (`61`).
pub const STATIC_TABLE_LEN: usize = generated::STATIC_TABLE_LEN;

/// The entries by their index. None is at 0.
static ENTRIES: [(&[u8], &[u8]); STATIC_TABLE_LEN + 1] = entries();

/// The first index of each name at the place that [`place_of`] gives it, and 0 where no
/// name is.
static BY_NAME: [u8; 256] = by_name();

/// The compiler runs this.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn entries() -> [(&'static [u8], &'static [u8]); STATIC_TABLE_LEN + 1] {
  let none: &[u8] = &[];
  let mut entries = [(none, none); STATIC_TABLE_LEN + 1];
  let mut index = 1;
  while index < entries.len() {
    if let Some(entry) = generated::entry(index) {
      entries[index] = entry;
    }
    index += 1;
  }
  entries
}

/// The compiler runs this, so two names with the same place do not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn by_name() -> [u8; 256] {
  let entries = entries();
  let mut places = [0; 256];
  let mut index = entries.len() - 1;
  // From the last to the first, so that the first with a name stays.
  while index > 0 {
    let (name, _) = entries[index];
    let place = place_of(name) as usize;
    let other = places[place] as usize;
    assert!(other == 0 || is_same(entries[other].0, name));
    places[place] = index as u8;
    index -= 1;
  }
  places
}

/// `==`, for the compiler.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn is_same(a: &[u8], b: &[u8]) -> bool {
  let mut at = 0;
  while at < a.len() && at < b.len() && a[at] == b[at] {
    at += 1;
  }
  at == a.len() && at == b.len()
}

/// A place for a name, by its length, its second octet and its last. No two names of the
/// table have the same.
#[inline]
const fn place_of(name: &[u8]) -> u8 {
  let [_, second, .., last] = name else {
    return 0;
  };
  (name.len() as u8)
    .wrapping_add(second.wrapping_mul(18))
    .wrapping_add(last.wrapping_mul(15))
}

/// Returns the tag of the entry at the 1-based `index`.
#[inline]
pub(super) fn tag(index: usize) -> Tag {
  STATIC_TAGS.get(index).copied().unwrap_or(Tag::NONE)
}

/// Returns the entry that has `value`, among those with the same name as the one at
/// `first`, which has to be the first of them, as [`find_name`] returns it.
#[inline]
pub(super) fn with_value(first: usize, value: &[u8]) -> Option<usize> {
  let entries = match first {
    // `:method`, `:path`, `:scheme`
    2 | 4 | 6 => 2,
    // `:status`
    8 => 7,
    _ => 1,
  };
  let end = first.saturating_add(entries);
  (first..end).find(|&index| ENTRIES.get(index).is_some_and(|entry| same(entry.1, value)))
}

/// Returns the index of the entry for this `:status`, if there is one.
#[inline]
pub(super) const fn status(value: &[u8]) -> Option<u8> {
  Some(match value {
    b"200" => 8,
    b"204" => 9,
    b"206" => 10,
    b"304" => 11,
    b"400" => 12,
    b"404" => 13,
    b"500" => 14,
    _ => return None,
  })
}

/// Returns the `(name, value)` pair at 1-based static index `index` (`1..=61`),
/// or `None` for `0` or any index above `61`.
#[inline]
pub fn entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
  generated::entry(index)
}

/// Returns the 1-based static table index (`1..=61`) whose `(name, value)`
/// both match, if any.
#[inline]
pub fn find_name_value(name: &[u8], value: &[u8]) -> Option<usize> {
  generated::find_name_value(name, value)
}

/// Returns the lowest 1-based static table index (`1..=61`) whose name
/// matches, if any.
#[inline]
pub fn find_name(name: &[u8]) -> Option<usize> {
  let index = usize::from(*BY_NAME.get(usize::from(place_of(name)))?);
  let (its_name, _) = ENTRIES.get(index)?;
  (index > 0 && same(its_name, name)).then_some(index)
}
