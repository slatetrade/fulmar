//! Vectors that say so when there is no memory, and never abort.

use std::{alloc::Allocator, ops::Range};

/// The allocator did not have what was asked of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NoMemory;

/// Makes room for `more` items behind those that are there.
#[inline]
pub(crate) fn reserve<T, A: Allocator>(vec: &mut Vec<T, A>, more: usize) -> Result<(), NoMemory> {
  // The first way takes twice what there is, so that the next items do not move everything again. A
  // small arena may have no more than what is needed.
  vec
    .try_reserve(more)
    .or_else(|_| vec.try_reserve_exact(more))
    .map_err(|_| NoMemory)
}

/// Puts `new` in the place of `range`, and moves what stands behind it. Nothing has changed after
/// an error, and there is none if `new` is not longer than what it replaces.
pub(crate) fn splice<A: Allocator>(
  text: &mut Vec<u8, A>,
  range: Range<usize>,
  new: &[u8],
) -> Result<(), NoMemory> {
  let len = text.len();
  let more = new.len().saturating_sub(range.len());
  reserve(text, more)?;
  if range.start == len {
    // Nothing stands there, and nothing behind it.
    text.extend_from_slice(new);
    return Ok(());
  }
  text.resize(len.saturating_add(more), 0);
  let end = range.start.saturating_add(new.len());
  let behind = len.saturating_sub(range.end);
  text.copy_within(range.end..len, end);
  text.truncate(end.saturating_add(behind));
  if let Some(place) = text.get_mut(range.start..end) {
    place.copy_from_slice(new);
  }
  Ok(())
}

#[cfg(test)]
mod tests;
