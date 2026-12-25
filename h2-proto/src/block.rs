//! Memory that can be refused.
//!
//! What a connection keeps lies in a [`Block`]: a slice that the allocator has
//! given, and that can grow up to a bound. The algorithms work on the slice, and
//! never see where it comes from. No call here panics or aborts when there is no
//! memory.

use std::{
  alloc::{Allocator, Global},
  vec::Vec,
};

/// A buffer that is empty between two frames keeps no more items than this.
pub(crate) const MOST_IDLE: usize = 4_096;

/// The allocator has refused, or the bound of the block is reached.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct NoMemory;

/// A slice that can grow. All of it is always filled, so whoever writes into it
/// keeps count of what is his.
pub(crate) struct Block<T, A: Allocator = Global> {
  items: Vec<T, A>,
  most: usize,
}

impl<T> Block<T> {
  /// An empty block of the global heap, which grows up to `most` items.
  #[inline]
  pub(crate) const fn new(most: usize) -> Self {
    Self {
      items: Vec::new(),
      most,
    }
  }
}

impl<T: Copy + Default, A: Allocator> Block<T, A> {
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.items.len()
  }

  #[inline]
  pub(crate) fn as_slice(&self) -> &[T] {
    &self.items
  }

  #[inline]
  pub(crate) fn as_mut(&mut self) -> &mut [T] {
    &mut self.items
  }

  /// Makes the block at least `need` items long. When it has to grow, it takes
  /// twice what it had, if there is that much.
  #[inline]
  pub(crate) fn ensure(&mut self, need: usize) -> Result<(), NoMemory> {
    if need <= self.items.len() {
      return Ok(());
    }
    self.grow(need, self.items.len().saturating_mul(2))
  }

  /// Makes the block `ample` items long, or `need` if there is less, or refuses
  /// and stays as it is. It never gets shorter, and never longer than its bound.
  #[cold]
  pub(crate) fn grow(&mut self, need: usize, ample: usize) -> Result<(), NoMemory> {
    let len = self.items.len();
    if need <= len {
      return Ok(());
    }
    if need > self.most {
      return Err(NoMemory);
    }
    let ample = ample.max(need).min(self.most);
    let target = if self.reserve(ample) {
      ample
    } else if self.reserve(need) {
      need
    } else {
      return Err(NoMemory);
    };
    // The room is there, so this only writes.
    self.items.resize(target, T::default());
    Ok(())
  }

  fn reserve(&mut self, len: usize) -> bool {
    let more = len.saturating_sub(self.items.len());
    self.items.try_reserve_exact(more).is_ok()
  }

  /// Gives the memory back. The block is empty then, and can grow again.
  #[inline]
  pub(crate) fn release(&mut self) {
    self.items.clear();
    // To nothing, which is a deallocation and cannot fail.
    self.items.shrink_to(0);
  }

  /// Gives the memory back if there is more than [`MOST_IDLE`] of it. Nobody needs
  /// the content any more.
  #[inline]
  pub(crate) fn idle(&mut self) {
    if self.items.len() > MOST_IDLE {
      self.release();
    }
  }
}

#[cfg(test)]
mod tests;
