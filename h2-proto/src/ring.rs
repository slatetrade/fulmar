//! A queue whose memory can be refused.
//!
//! What waits in a connection waits in a [`Ring`] over a [`Block`]. Whoever queues
//! something asks for its place first, before anything else happens for its sake.

use std::alloc::{Allocator, Global};

use crate::{block::Block, error::NoMemory};

/// How many items a queue makes room for first.
const FIRST: usize = 8;

/// A queue that goes round in a block.
pub(crate) struct Ring<T, A: Allocator = Global> {
  items: Block<T, A>,
  /// Where the first item lies.
  head: usize,
  len: usize,
}

impl<T, A: Allocator> Ring<T, A> {
  /// An empty queue in memory of `alloc`, for at most `most` items.
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    Self {
      items: Block::new_in(most, alloc),
      head: 0,
      len: 0,
    }
  }
}

impl<T: Copy + Default, A: Allocator> Ring<T, A> {
  /// Takes the memory for all the items that there can be, and keeps it.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    let all = self.items.most().saturating_sub(self.len);
    if !self.has_places(all) {
      return Err(NoMemory);
    }
    self.items.take_all()
  }

  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.len
  }

  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Makes sure that `more` items can be queued. Those that wait stay as they are.
  #[inline]
  pub(crate) fn has_places(&mut self, more: usize) -> bool {
    self.len.saturating_add(more) <= self.items.len() || self.make_places(more)
  }

  #[cold]
  fn make_places(&mut self, more: usize) -> bool {
    // A block grows at its end, and there no item may follow on the last one.
    let items = self.items.as_mut();
    if self.head < items.len() {
      items.rotate_left(self.head);
      self.head = 0;
    }
    let ample = items.len().saturating_mul(2).max(FIRST);
    self
      .items
      .grow(self.len.saturating_add(more), ample)
      .is_ok()
  }

  /// Where the item `at` places behind the first one lies.
  #[inline]
  fn place(&self, at: usize) -> usize {
    let behind = self.items.len().saturating_sub(self.head);
    if at < behind {
      self.head.saturating_add(at)
    } else {
      at.saturating_sub(behind)
    }
  }

  /// Returns the item `at` places behind the first one.
  #[inline]
  pub(crate) fn get(&self, at: usize) -> Option<&T> {
    if at < self.len {
      self.items.as_slice().get(self.place(at))
    } else {
      None
    }
  }

  /// Returns the item `at` places behind the first one.
  #[inline]
  pub(crate) fn get_mut(&mut self, at: usize) -> Option<&mut T> {
    let place = self.place(at);
    if at < self.len {
      self.items.as_mut().get_mut(place)
    } else {
      None
    }
  }

  /// Queues `item`. `false` means that nobody has asked
  /// [`has_places`](Self::has_places), and nothing has changed.
  #[inline]
  pub(crate) fn push_back(&mut self, item: T) -> bool {
    let place = self.place(self.len);
    if self.len < self.items.len()
      && let Some(room) = self.items.as_mut().get_mut(place)
    {
      *room = item;
      self.len = self.len.saturating_add(1);
      return true;
    }
    false
  }

  /// Queues `item` so that `at` others stay in front of it, and says `false` as
  /// [`push_back`](Self::push_back) does.
  #[inline]
  pub(crate) fn insert(&mut self, at: usize, item: T) -> bool {
    if !self.push_back(item) {
      return false;
    }
    let mut to = self.len.saturating_sub(1);
    while to > at {
      let from = to.saturating_sub(1);
      if let Some(&moved) = self.get(from)
        && let Some(room) = self.get_mut(to)
      {
        *room = moved;
      }
      to = from;
    }
    if let Some(room) = self.get_mut(to) {
      *room = item;
    }
    true
  }

  /// Takes the first item out.
  #[inline]
  pub(crate) fn pop_front(&mut self) -> Option<T> {
    let first = *self.get(0)?;
    self.len = self.len.saturating_sub(1);
    self.head = if self.len == 0 { 0 } else { self.place(1) };
    Some(first)
  }

  /// Gives the backing memory back when no items wait. One that has taken all
  /// its memory keeps it.
  #[cold]
  pub(crate) fn release(&mut self) {
    if self.is_empty() {
      self.head = 0;
      self.items.release();
    }
  }
}

#[cfg(test)]
mod tests;
