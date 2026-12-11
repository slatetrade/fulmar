use core::iter::FusedIterator;

/// Allocates outbound request ids.
///
/// Ids start at 1, never repeat, and never wrap: after `u64::MAX` the
/// allocator yields `None` forever. A client that runs out opens a new
/// connection.
#[derive(Debug, Clone)]
pub struct IdAllocator {
  /// The next id to hand out; 0 means exhausted.
  next: u64,
}

impl IdAllocator {
  /// A fresh allocator whose first id is 1.
  #[inline]
  pub const fn new() -> Self {
    Self { next: 1 }
  }
}

impl Default for IdAllocator {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl Iterator for IdAllocator {
  type Item = u64;

  #[inline]
  fn next(&mut self) -> Option<u64> {
    if self.next == 0 {
      return None;
    }
    let id = self.next;
    self.next = id.checked_add(1).unwrap_or(0);
    Some(id)
  }
}

impl FusedIterator for IdAllocator {}

#[cfg(test)]
mod tests;
