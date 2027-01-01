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

use crate::error::NoMemory;

/// A buffer that is empty between two frames keeps no more items than this.
pub(crate) const MOST_IDLE: usize = 4_096;

/// How much memory a connection can need: what `Connection::with_reserved` takes,
/// and what one that grows never passes between two calls.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Reserved {
  octets: usize,
  pieces: usize,
}

impl Reserved {
  /// What each piece is rounded up to.
  const ALIGNED_TO: usize = 16;

  pub(crate) const NOTHING: Self = Self {
    octets: 0,
    pieces: 0,
  };

  /// This, and a piece for `most` items.
  pub(crate) const fn and<T>(self, most: usize) -> Self {
    let octets = most.saturating_mul(size_of::<T>());
    if octets == 0 {
      return self;
    }
    let octets = match octets.checked_next_multiple_of(Self::ALIGNED_TO) {
      Some(octets) => octets,
      None => usize::MAX,
    };
    Self {
      octets: self.octets.saturating_add(octets),
      pieces: self.pieces.saturating_add(1),
    }
  }

  /// Returns how many octets that is, with each piece rounded up to a multiple of
  /// 16. A number that does not fit is `usize::MAX`.
  #[inline]
  pub const fn octets(&self) -> usize {
    self.octets
  }

  /// Returns how many pieces it comes in. No piece asks for more than an alignment
  /// of 16.
  #[inline]
  pub const fn pieces(&self) -> usize {
    self.pieces
  }
}

/// A slice that can grow. All of it is always filled, so whoever writes into it
/// keeps count of what is his.
pub(crate) struct Block<T, A: Allocator = Global> {
  items: Vec<T, A>,
  most: usize,
  /// All of the memory is there, and none of it goes back.
  is_kept: bool,
}

impl<T> Block<T> {
  /// An empty block of the global heap, which grows up to `most` items.
  #[inline]
  pub(crate) const fn new(most: usize) -> Self {
    Self {
      items: Vec::new(),
      most,
      is_kept: false,
    }
  }
}

impl<T, A: Allocator> Block<T, A> {
  /// An empty block of `alloc`, which grows up to `most` items.
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    Self {
      items: Vec::new_in(alloc),
      most,
      is_kept: false,
    }
  }

  /// Returns how many items there can be.
  #[inline]
  pub(crate) const fn most(&self) -> usize {
    self.most
  }

  /// Returns `true` when this block has taken all its memory and keeps it.
  #[inline]
  pub(crate) const fn is_kept(&self) -> bool {
    self.is_kept
  }
}

impl<T: Copy + Default, A: Allocator> Block<T, A> {
  /// Takes all the memory that the block can have, and keeps it for good.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.grow(self.most, self.most)?;
    self.is_kept = true;
    Ok(())
  }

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
    } else if need < ample && self.reserve(need) {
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

  /// Gives the memory back. The block is empty then, and can grow again. One that
  /// has taken all its memory keeps it.
  #[inline]
  pub(crate) fn release(&mut self) {
    if self.is_kept {
      return;
    }
    self.items.clear();
    // To nothing, which is a deallocation and cannot fail.
    self.items.shrink_to(0);
  }

  /// Cuts the block down to its first `len` items and gives the rest back. One
  /// that has taken all its memory keeps it. If the allocator refuses, the block
  /// stays as it is.
  #[cold]
  pub(crate) fn shrink_to(&mut self, len: usize)
  where
    A: Clone,
  {
    if self.is_kept {
      return;
    }
    if len == 0 {
      self.release();
      return;
    }
    if len >= self.items.capacity() {
      return;
    }
    let Some(live) = self.items.get(..len) else {
      return;
    };
    let mut fresh = Vec::new_in(self.items.allocator().clone());
    if fresh.try_reserve_exact(len).is_err() {
      return;
    }
    fresh.extend_from_slice(live);
    self.items = fresh;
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
