//! Per-tier storage for active HTTP/2 streams, keyed by [`StreamId`].
//!
//! Mirrors `h3-proto::stream_store` so the connection layer stays completely
//! allocation-agnostic:
//! - bare `no_std`: fixed inline `[ArraySlot<S>; N]` or caller-provided
//!   `&mut [ArraySlot<S>]`, linear scan + slot reuse, zero heap.
//! - heap tiers (`std`, `alloc`, `no-atomic`): `SlabStore` — `slab::Slab` +
//!   hash index (`std::collections::HashMap` on `std`, `hashbrown::HashMap` on
//!   `alloc` / `no-atomic`), O(1) lookup, insertion, and removal.

use crate::stream_id::StreamId;

#[cfg(test)]
mod tests;

/// One slot in a bare stream store, holding either nothing or `(StreamId, S)`.
#[derive(Debug, Clone, Copy)]
pub struct ArraySlot<S> {
  entry: Option<(StreamId, S)>,
}

impl<S> ArraySlot<S> {
  /// An empty slot for initializing caller-owned bare backing slices.
  pub const EMPTY: Self = Self { entry: None };

  #[inline]
  pub(crate) const fn is_occupied(&self) -> bool {
    self.entry.is_some()
  }

  #[inline]
  pub(crate) fn entry_ref(&self) -> Option<(StreamId, &S)> {
    self.entry.as_ref().map(|(id, s)| (*id, s))
  }

  #[inline]
  pub(crate) fn entry_mut(&mut self) -> Option<(StreamId, &mut S)> {
    self.entry.as_mut().map(|(id, s)| (*id, s))
  }

  #[inline]
  pub(crate) fn clear(&mut self) {
    self.entry = None;
  }

  #[inline]
  pub(crate) fn set(&mut self, id: StreamId, value: S) {
    self.entry = Some((id, value));
  }

  #[inline]
  pub(crate) fn take(&mut self) -> Option<(StreamId, S)> {
    self.entry.take()
  }
}

impl<S> Default for ArraySlot<S> {
  #[inline]
  fn default() -> Self {
    Self::EMPTY
  }
}

#[cfg(test)]
#[derive(Debug)]
enum Slots<'a, S, const N: usize> {
  Inline([ArraySlot<S>; N]),
  Borrowed(&'a mut [ArraySlot<S>]),
}

#[cfg(test)]
impl<S, const N: usize> Slots<'_, S, N> {
  #[inline]
  fn as_slice(&self) -> &[ArraySlot<S>] {
    match self {
      Self::Inline(a) => a,
      Self::Borrowed(s) => s,
    }
  }

  #[inline]
  fn as_mut_slice(&mut self) -> &mut [ArraySlot<S>] {
    match self {
      Self::Inline(a) => a,
      Self::Borrowed(s) => s,
    }
  }
}

/// Zero-allocation fixed-capacity stream store backed by either an inline
/// `[ArraySlot<S>; N]` or a caller-provided `&mut [ArraySlot<S>]`.
#[cfg(any(test, feature = "test-no-panic"))]
#[derive(Debug)]
pub struct ArrayStore<'a, S, const N: usize = 0> {
  #[cfg(test)]
  slots: Slots<'a, S, N>,
  #[cfg(not(test))]
  slots: [ArraySlot<S>; N],
  #[cfg(not(test))]
  _marker: core::marker::PhantomData<&'a mut [ArraySlot<S>]>,
  len: usize,
}

#[cfg(any(test, feature = "test-no-panic"))]
impl<S: Copy, const N: usize> ArrayStore<'_, S, N> {
  /// Creates an empty store backed by an inline `[ArraySlot<S>; N]`.
  #[inline]
  pub const fn new() -> Self {
    Self {
      #[cfg(test)]
      slots: Slots::Inline([ArraySlot::EMPTY; N]),
      #[cfg(not(test))]
      slots: [ArraySlot::EMPTY; N],
      #[cfg(not(test))]
      _marker: core::marker::PhantomData,
      len: 0,
    }
  }
}

#[cfg(any(test, feature = "test-no-panic"))]
impl<S, const N: usize> ArrayStore<'_, S, N> {
  #[inline]
  fn slots_mut(&mut self) -> &mut [ArraySlot<S>] {
    #[cfg(test)]
    {
      self.slots.as_mut_slice()
    }
    #[cfg(not(test))]
    {
      &mut self.slots
    }
  }

  /// Returns a mutable reference to the stream stored under `id`, if present.
  pub(crate) fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
    self
      .slots_mut()
      .iter_mut()
      .find_map(|s| match &mut s.entry {
        Some((sid, v)) if *sid == id => Some(v),
        _ => None,
      })
  }

  /// Inserts `s` under `id`, returning `Err(s)` if full.
  pub(crate) fn insert(&mut self, id: StreamId, s: S) -> Result<(), S> {
    let slots = self.slots_mut();
    if let Some(slot) = slots
      .iter_mut()
      .find(|slot| matches!(&slot.entry, Some((sid, _)) if *sid == id))
    {
      slot.entry = Some((id, s));
      return Ok(());
    }
    match slots.iter_mut().find(|slot| slot.entry.is_none()) {
      Some(slot) => {
        slot.entry = Some((id, s));
        self.len = self.len.saturating_add(1);
        Ok(())
      }
      None => Err(s),
    }
  }

  /// Returns the number of streams currently stored.
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.len
  }
}

#[cfg(any(test, feature = "test-no-panic"))]
impl<S: Copy, const N: usize> Default for ArrayStore<'_, S, N> {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
impl<'a, S> ArrayStore<'a, S, 0> {
  /// Creates a store backed by caller-provided `slots`, clearing any existing
  /// contents so `ArrayStore::len` starts accurately at `0`.
  #[inline]
  pub fn with_slots(slots: &'a mut [ArraySlot<S>]) -> Self {
    for slot in slots.iter_mut() {
      slot.entry = None;
    }
    Self {
      slots: Slots::Borrowed(slots),
      len: 0,
    }
  }
}

#[cfg(test)]
impl<S, const N: usize> ArrayStore<'_, S, N> {
  fn get(&self, id: StreamId) -> Option<&S> {
    self.slots.as_slice().iter().find_map(|s| match &s.entry {
      Some((sid, v)) if *sid == id => Some(v),
      _ => None,
    })
  }

  fn remove(&mut self, id: StreamId) -> Option<S> {
    let slots = self.slots.as_mut_slice();
    let slot = slots
      .iter_mut()
      .find(|slot| matches!(&slot.entry, Some((sid, _)) if *sid == id))?;
    let v = slot.entry.take().map(|(_, v)| v);
    if v.is_some() {
      self.len = self.len.saturating_sub(1);
    }
    v
  }

  fn iter_mut<'s>(&'s mut self) -> impl Iterator<Item = (StreamId, &'s mut S)>
  where
    S: 's,
  {
    self
      .slots
      .as_mut_slice()
      .iter_mut()
      .filter_map(|s| s.entry.as_mut().map(|(id, v)| (*id, v)))
  }

  #[inline]
  fn capacity(&self) -> Option<usize> {
    Some(self.slots.as_slice().len())
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.len == 0
  }
}

cfg_heap! {
  #[cfg(feature = "std")]
  type StreamMap = std::collections::HashMap<StreamId, usize>;
  #[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
  type StreamMap = hashbrown::HashMap<StreamId, usize>;

  /// Dynamically growing O(1) stream store backed by `slab::Slab` and a
  /// hash map index.
  #[derive(Debug)]
  pub struct SlabStore<S> {
    slab: slab::Slab<(StreamId, S)>,
    index: StreamMap,
  }

  impl<S> SlabStore<S> {
    /// Creates an empty slab store.
    #[inline]
    pub fn new() -> Self {
      Self {
        slab: slab::Slab::new(),
        index: StreamMap::default(),
      }
    }

    /// Returns a shared reference to the stream stored under `id`, if present.
    pub(crate) fn get(&self, id: StreamId) -> Option<&S> {
      self
        .index
        .get(&id)
        .and_then(|&k| self.slab.get(k))
        .map(|(_, s)| s)
    }

    /// Returns a mutable reference to the stream stored under `id`, if present.
    pub(crate) fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
      let k = *self.index.get(&id)?;
      self.slab.get_mut(k).map(|(_, s)| s)
    }

    /// Inserts `s` under `id`.
    pub(crate) fn insert(&mut self, id: StreamId, s: S) -> Result<(), S> {
      if let Some(&k) = self.index.get(&id)
        && let Some(slot) = self.slab.get_mut(k)
      {
        slot.1 = s;
        return Ok(());
      }
      let k = self.slab.insert((id, s));
      self.index.insert(id, k);
      Ok(())
    }

    /// Removes and returns the stream stored under `id`.
    pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
      let k = self.index.remove(&id)?;
      self.slab.try_remove(k).map(|(_, s)| s)
    }

    /// Visits every stored `(StreamId, &mut S)`.
    pub(crate) fn iter_mut<'s>(&'s mut self) -> impl Iterator<Item = (StreamId, &'s mut S)>
    where
      S: 's,
    {
      self.slab.iter_mut().map(|(_, (id, s))| (*id, s))
    }

    /// Returns the number of streams currently stored.
    #[inline]
    pub(crate) fn len(&self) -> usize {
      self.slab.len()
    }

    /// Removes every entry satisfying `predicate` in a single O(N) pass,
    /// passing each removed `(StreamId, S)` to `on_removed`.
    pub(crate) fn drain_where<P, F>(&mut self, mut predicate: P, mut on_removed: F)
    where
      P: FnMut(StreamId, &S) -> bool,
      F: FnMut(StreamId, S),
    {
      let slab = &mut self.slab;
      self.index.retain(|&id, &mut key| {
        let remove = slab.get(key).is_some_and(|(_, s)| predicate(id, s));
        if remove {
          if let Some((_, removed)) = slab.try_remove(key) {
            on_removed(id, removed);
          }
          false
        } else {
          true
        }
      });
    }
  }

  impl<S> Default for SlabStore<S> {
    #[inline]
    fn default() -> Self {
      Self::new()
    }
  }

  #[cfg(test)]
  impl<S> SlabStore<S> {
    fn iter<'s>(&'s self) -> impl Iterator<Item = (StreamId, &'s S)>
    where
      S: 's,
    {
      self.slab.iter().map(|(_, (id, s))| (*id, s))
    }

    #[inline]
    fn capacity(&self) -> Option<usize> {
      None
    }

    #[inline]
    fn is_empty(&self) -> bool {
      self.slab.is_empty()
    }
  }
}
