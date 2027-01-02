//! Fallible allocation helpers and the contiguous sliding-front [`Belt`] buffer.

use std::{
  alloc::{Allocator, Global},
  fmt,
};

/// The allocator did not have the memory that was asked of it.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub(crate) struct NoMemory;

impl fmt::Display for NoMemory {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("allocator returned no memory")
  }
}

impl std::error::Error for NoMemory {}

#[cfg(test)]
mod fault {
  use std::cell::Cell;

  thread_local! {
    /// `Some(n)` allows the next `n` growing reserves on this thread and refuses every one after.
    static ALLOW: Cell<Option<usize>> = const { Cell::new(None) };
  }

  pub(crate) fn refuse_after(after: usize) {
    ALLOW.with(|cell| cell.set(Some(after)));
  }

  pub(crate) fn allow_all() {
    ALLOW.with(|cell| cell.set(None));
  }

  pub(crate) fn should_refuse() -> bool {
    ALLOW.with(|cell| match cell.get() {
      None => false,
      Some(0) => true,
      Some(left) => {
        cell.set(Some(left.saturating_sub(1)));
        false
      }
    })
  }
}

/// Allows the next `after` growing allocations on the current thread and refuses every one behind
/// them.
#[cfg(test)]
pub(crate) fn refuse_after(after: usize) {
  fault::refuse_after(after);
}

/// Clears any active allocation refusal on the current thread.
#[cfg(test)]
pub(crate) fn allow_all() {
  fault::allow_all();
}

/// Restores normal allocation on drop so a panicking test cannot poison later tests on the same
/// worker thread.
#[cfg(test)]
pub(crate) struct AllowOnDrop;

#[cfg(test)]
impl Drop for AllowOnDrop {
  fn drop(&mut self) {
    allow_all();
  }
}

/// Ensures `items` can hold at least `more` additional elements without aborting on OOM.
///
/// Tries amortized growth via `try_reserve`, falling back to `try_reserve_exact` for tight
/// arenas. Leaves `items` untouched on error.
pub(crate) fn reserve<T, A: Allocator>(items: &mut Vec<T, A>, more: usize) -> Result<(), NoMemory> {
  if more <= items.capacity().saturating_sub(items.len()) {
    return Ok(());
  }
  #[cfg(test)]
  if fault::should_refuse() {
    return Err(NoMemory);
  }
  items
    .try_reserve(more)
    .or_else(|_| items.try_reserve_exact(more))
    .map_err(|_| NoMemory)
}

/// A contiguous list filled at its end and consumed from its front, over one `Vec<T, A>`.
///
/// After [`reserve`](Self::reserve) for `n` items, the backing buffer holds at least `2 * n`
/// slots. Whenever the tail runs out of room while at least half of the used prefix has been
/// dropped, the live suffix slides back to index 0 in place instead of allocating.
pub(crate) struct Belt<T, A: Allocator = Global> {
  buf: Vec<T, A>,
  head: usize,
}

impl<T: Copy> Belt<T> {
  /// Creates an empty belt on the global allocator.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn new() -> Self {
    Self::new_in(Global)
  }
}

impl<T: Copy, A: Allocator> Belt<T, A> {
  /// Creates an empty belt backed by `alloc`.
  pub(crate) fn new_in(alloc: A) -> Self {
    Self {
      buf: Vec::new_in(alloc),
      head: 0,
    }
  }

  /// Reserves room so that holding up to `items` elements never allocates again.
  ///
  /// Ensures capacity for `2 * items` slots so compaction at the tail always reclaims at least
  /// `items` slots without growing.
  pub(crate) fn reserve(&mut self, items: usize) -> Result<(), NoMemory> {
    let want = items.checked_mul(2).ok_or(NoMemory)?;
    if self.buf.capacity() >= want {
      return Ok(());
    }
    let more = want.saturating_sub(self.buf.len());
    reserve(&mut self.buf, more)
  }

  /// Ensures at least `add` elements can be appended at the back without allocating.
  ///
  /// Compacts in place when the dropped prefix is at least as large as the live suffix; if growth
  /// is still required, reserves before mutating so a refusal leaves the belt unchanged.
  pub(crate) fn ensure_spare(&mut self, add: usize) -> Result<(), NoMemory> {
    if add == 0 {
      return Ok(());
    }
    let tail_spare = self.buf.capacity().saturating_sub(self.buf.len());
    if add <= tail_spare {
      return Ok(());
    }
    let len = self.len();
    let total_spare = self.buf.capacity().saturating_sub(len);
    if self.head >= len {
      if add <= total_spare {
        self.compact();
        return Ok(());
      }
      // `add > total_spare >= self.head`, so `len + add` is `add - self.head` past `buf.len()`.
      let more = add.saturating_sub(self.head);
      reserve(&mut self.buf, more)?;
      self.compact();
      return Ok(());
    }
    reserve(&mut self.buf, add)
  }

  /// Number of live items in the belt.
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.buf.len().saturating_sub(self.head)
  }

  /// Whether the belt holds no live items.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Live items in order.
  #[inline]
  pub(crate) fn items(&self) -> &[T] {
    self.buf.get(self.head..).unwrap_or_default()
  }

  /// Backing allocator of this belt.
  #[inline]
  pub(crate) fn allocator(&self) -> &A {
    self.buf.allocator()
  }

  /// Mutable view of the live items in order.
  #[inline]
  pub(crate) fn items_mut(&mut self) -> &mut [T] {
    self.buf.get_mut(self.head..).unwrap_or_default()
  }

  /// Appends `items` to the back of the belt. Leaves the belt unchanged on [`NoMemory`].
  pub(crate) fn append(&mut self, items: &[T]) -> Result<(), NoMemory> {
    if items.is_empty() {
      return Ok(());
    }
    self.ensure_spare(items.len())?;
    self.buf.extend_from_slice(items);
    Ok(())
  }

  /// Appends one `item` to the back of the belt. Leaves the belt unchanged on [`NoMemory`].
  pub(crate) fn push(&mut self, item: T) -> Result<(), NoMemory> {
    self.ensure_spare(1)?;
    self.buf.push(item);
    Ok(())
  }

  /// Inserts `item` at index `at`, clamping `at` beyond the end to the end, and shifting the
  /// shorter side. Leaves the belt unchanged on [`NoMemory`].
  pub(crate) fn insert(&mut self, at: usize, item: T) -> Result<(), NoMemory> {
    let len = self.len();
    let at = at.min(len);
    let right = len.saturating_sub(at);
    if at < right && self.head > 0 {
      let new_head = self.head.saturating_sub(1);
      let split = self.head.saturating_add(at);
      if at > 0 {
        self.buf.copy_within(self.head..split, new_head);
      }
      self.head = new_head;
      let pos = new_head.saturating_add(at);
      if let Some(slot) = self.buf.get_mut(pos) {
        *slot = item;
      }
      return Ok(());
    }
    self.ensure_spare(1)?;
    let pos = self.head.saturating_add(at);
    let old_end = self.buf.len();
    self.buf.push(item);
    if pos < old_end {
      self.buf.copy_within(pos..old_end, pos.saturating_add(1));
      if let Some(slot) = self.buf.get_mut(pos) {
        *slot = item;
      }
    }
    Ok(())
  }

  /// Removes and returns the element at `at`, shifting the shorter side. Resets to index 0 when
  /// the last element is removed.
  pub(crate) fn remove(&mut self, at: usize) -> Option<T> {
    let len = self.len();
    if at >= len {
      return None;
    }
    let pos = self.head.saturating_add(at);
    let item = *self.buf.get(pos)?;
    if len == 1 {
      self.buf.clear();
      self.head = 0;
      return Some(item);
    }
    let right = len.saturating_sub(at).saturating_sub(1);
    if at <= right {
      if at > 0 {
        self
          .buf
          .copy_within(self.head..pos, self.head.saturating_add(1));
      }
      self.head = self.head.saturating_add(1);
    } else {
      let end = self.buf.len();
      self.buf.copy_within(pos.saturating_add(1)..end, pos);
      let _ = self.buf.pop();
    }
    Some(item)
  }

  /// Drops up to `items` elements from the front. Dropping all resets the cursor to 0.
  pub(crate) fn drop_front(&mut self, items: usize) {
    if items >= self.len() {
      self.buf.clear();
      self.head = 0;
    } else {
      self.head = self.head.saturating_add(items);
    }
  }

  /// Releases backing memory if the belt is empty.
  pub(crate) fn shrink(&mut self) {
    if self.is_empty() {
      self.buf.clear();
      self.head = 0;
      self.buf.shrink_to_fit();
    }
  }

  /// Whether capacity grew past `2 * keep_items`.
  #[inline]
  pub(crate) fn is_over(&self, keep_items: usize) -> bool {
    self.buf.capacity() > keep_items.saturating_mul(2)
  }

  /// Releases backing memory when empty if capacity grew past `2 * keep_items`.
  pub(crate) fn shrink_if_over(&mut self, keep_items: usize) {
    if self.is_empty() && self.is_over(keep_items) {
      self.shrink();
    }
  }

  fn compact(&mut self) {
    if self.head == 0 {
      return;
    }
    let len = self.len();
    if len == 0 {
      self.buf.clear();
      self.head = 0;
      return;
    }
    let end = self.buf.len();
    self.buf.copy_within(self.head..end, 0);
    self.buf.truncate(len);
    self.head = 0;
  }

  #[inline]
  pub(crate) fn capacity(&self) -> usize {
    self.buf.capacity()
  }

  #[cfg(test)]
  pub(crate) fn head(&self) -> usize {
    self.head
  }
}

#[cfg(test)]
mod tests;
