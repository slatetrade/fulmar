//! RFC 7541 Appendix A HPACK static table (61 entries, 1-indexed `1..=61`).

mod generated;

use super::Tag;
use crate::validate::STATIC_TAGS;

/// Number of entries in the RFC 7541 Appendix A static table (`61`).
pub const STATIC_TABLE_LEN: usize = generated::STATIC_TABLE_LEN;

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
  (first..first.saturating_add(entries)).find(|&index| entry(index).is_some_and(|e| e.1 == value))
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
  generated::find_name(name)
}
