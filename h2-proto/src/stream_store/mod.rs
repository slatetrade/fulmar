//! Per-tier storage for active HTTP/2 streams, keyed by [`StreamId`].
//!
//! Mirrors `h3-proto::stream_store` so the connection layer stays completely
//! allocation-agnostic:
//! - bare `no_std`: [`ArrayStore`] — fixed inline `[ArraySlot<S>; N]` or
//!   caller-provided `&mut [ArraySlot<S>]`, linear scan + slot reuse, zero heap.
//! - heap tiers (`std`, `alloc`, `no-atomic`): `SlabStore` — `slab::Slab` +
//!   hash index (`std::collections::HashMap` on `std`, `hashbrown::HashMap` on
//!   `alloc` / `no-atomic`), O(1) lookup, insertion, and removal.

use crate::stream_id::StreamId;

#[cfg(test)]
mod tests;

pub(crate) mod sealed {
  use crate::stream_id::StreamId;

  /// Unnameable capability token gating crate-internal indexed slot helpers.
  pub struct StoreToken(());

  /// Crate-internal sealed supertrait for [`StreamStore`](super::StreamStore).
  pub trait Sealed<S> {
    fn get_mut_indexed(&mut self, id: StreamId, token: StoreToken) -> Option<(usize, &mut S)>;
    fn get_at_mut(&mut self, index: usize, token: StoreToken) -> Option<&mut S>;
    fn remove_at(&mut self, index: usize, token: StoreToken) -> Option<(StreamId, S)>;
  }
}

/// Per-tier keyed storage for active HTTP/2 streams.
///
/// Sealed: only [`ArrayStore`] and (on heap tiers) `SlabStore` implement it.
pub trait StreamStore<S>: sealed::Sealed<S> {
  /// Returns a shared reference to the stream stored under `id`, if present.
  fn get(&self, id: StreamId) -> Option<&S>;
  /// Returns a mutable reference to the stream stored under `id`, if present.
  fn get_mut(&mut self, id: StreamId) -> Option<&mut S>;
  /// Inserts `s` under `id`, returning `Err(s)` if a fixed-capacity store is
  /// full.
  fn insert(&mut self, id: StreamId, s: S) -> Result<(), S>;
  /// Removes and returns the stream stored under `id`, freeing its slot.
  fn remove(&mut self, id: StreamId) -> Option<S>;
  /// Visits every stored `(StreamId, &S)`.
  fn iter<'s>(&'s self) -> impl Iterator<Item = (StreamId, &'s S)>
  where
    S: 's;
  /// Visits every stored `(StreamId, &mut S)` (used for connection-wide
  /// `SETTINGS_INITIAL_WINDOW_SIZE` stream-window adjustments).
  fn iter_mut<'s>(&'s mut self) -> impl Iterator<Item = (StreamId, &'s mut S)>
  where
    S: 's;
  /// Returns the fixed slot capacity of the store, or `None` when unbounded.
  fn capacity(&self) -> Option<usize>;
  /// Returns the number of streams currently stored.
  fn len(&self) -> usize;
  /// Returns `true` when no streams are stored.
  #[inline]
  fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

/// One slot in an [`ArrayStore`], holding either nothing or `(StreamId, S)`.
#[derive(Debug, Clone, Copy)]
pub struct ArraySlot<S> {
  entry: Option<(StreamId, S)>,
}

impl<S> ArraySlot<S> {
  /// An empty slot for initializing caller-owned bare backing slices.
  pub const EMPTY: Self = Self { entry: None };
}

impl<S> Default for ArraySlot<S> {
  #[inline]
  fn default() -> Self {
    Self::EMPTY
  }
}

#[derive(Debug)]
enum Slots<'a, S, const N: usize> {
  Inline([ArraySlot<S>; N]),
  Borrowed(&'a mut [ArraySlot<S>]),
}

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

/// Zero-allocation fixed-capacity [`StreamStore`] backed by either an inline
/// `[ArraySlot<S>; N]` or a caller-provided `&mut [ArraySlot<S>]`.
#[derive(Debug)]
pub struct ArrayStore<'a, S, const N: usize = 0> {
  slots: Slots<'a, S, N>,
  len: usize,
}

impl<S: Copy, const N: usize> ArrayStore<'_, S, N> {
  /// Creates an empty store backed by an inline `[ArraySlot<S>; N]`.
  #[inline]
  pub const fn new() -> Self {
    Self {
      slots: Slots::Inline([ArraySlot::EMPTY; N]),
      len: 0,
    }
  }
}

impl<S: Copy, const N: usize> Default for ArrayStore<'_, S, N> {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl<'a, S, const N: usize> ArrayStore<'a, S, N> {
  /// Creates a store backed by caller-provided `slots`, clearing any existing
  /// contents so [`ArrayStore::len`] starts accurately at `0`.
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

impl<S, const N: usize> sealed::Sealed<S> for ArrayStore<'_, S, N> {
  fn get_mut_indexed(
    &mut self,
    id: StreamId,
    _token: sealed::StoreToken,
  ) -> Option<(usize, &mut S)> {
    self
      .slots
      .as_mut_slice()
      .iter_mut()
      .enumerate()
      .find_map(|(i, s)| match &mut s.entry {
        Some((sid, v)) if *sid == id => Some((i, v)),
        _ => None,
      })
  }

  fn get_at_mut(&mut self, index: usize, _token: sealed::StoreToken) -> Option<&mut S> {
    self
      .slots
      .as_mut_slice()
      .get_mut(index)
      .and_then(|s| s.entry.as_mut().map(|(_, v)| v))
  }

  fn remove_at(&mut self, index: usize, _token: sealed::StoreToken) -> Option<(StreamId, S)> {
    let slot = self.slots.as_mut_slice().get_mut(index)?;
    let entry = slot.entry.take()?;
    self.len = self.len.saturating_sub(1);
    Some(entry)
  }
}

impl<S, const N: usize> StreamStore<S> for ArrayStore<'_, S, N> {
  fn get(&self, id: StreamId) -> Option<&S> {
    self.slots.as_slice().iter().find_map(|s| match &s.entry {
      Some((sid, v)) if *sid == id => Some(v),
      _ => None,
    })
  }

  fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
    self
      .slots
      .as_mut_slice()
      .iter_mut()
      .find_map(|s| match &mut s.entry {
        Some((sid, v)) if *sid == id => Some(v),
        _ => None,
      })
  }

  fn insert(&mut self, id: StreamId, s: S) -> Result<(), S> {
    let slots = self.slots.as_mut_slice();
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

  fn iter<'s>(&'s self) -> impl Iterator<Item = (StreamId, &'s S)>
  where
    S: 's,
  {
    self
      .slots
      .as_slice()
      .iter()
      .filter_map(|s| s.entry.as_ref().map(|(id, v)| (*id, v)))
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
  fn len(&self) -> usize {
    self.len
  }
}

cfg_heap! {
  #[cfg(feature = "std")]
  type StreamMap = std::collections::HashMap<StreamId, usize>;
  #[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
  type StreamMap = hashbrown::HashMap<StreamId, usize>;

  /// Dynamically growing O(1) [`StreamStore`] backed by `slab::Slab` and a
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
  }

  impl<S> Default for SlabStore<S> {
    #[inline]
    fn default() -> Self {
      Self::new()
    }
  }

  impl<S> sealed::Sealed<S> for SlabStore<S> {
    fn get_mut_indexed(
      &mut self,
      id: StreamId,
      _token: sealed::StoreToken,
    ) -> Option<(usize, &mut S)> {
      let k = *self.index.get(&id)?;
      self.slab.get_mut(k).map(|(_, s)| (k, s))
    }

    fn get_at_mut(&mut self, index: usize, _token: sealed::StoreToken) -> Option<&mut S> {
      self.slab.get_mut(index).map(|(_, s)| s)
    }

    fn remove_at(&mut self, index: usize, _token: sealed::StoreToken) -> Option<(StreamId, S)> {
      let (id, s) = self.slab.try_remove(index)?;
      self.index.remove(&id);
      Some((id, s))
    }
  }

  impl<S> StreamStore<S> for SlabStore<S> {
    fn get(&self, id: StreamId) -> Option<&S> {
      self
        .index
        .get(&id)
        .and_then(|&k| self.slab.get(k))
        .map(|(_, s)| s)
    }

    fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
      let k = *self.index.get(&id)?;
      self.slab.get_mut(k).map(|(_, s)| s)
    }

    fn insert(&mut self, id: StreamId, s: S) -> Result<(), S> {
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

    fn remove(&mut self, id: StreamId) -> Option<S> {
      let k = self.index.remove(&id)?;
      self.slab.try_remove(k).map(|(_, s)| s)
    }

    fn iter<'s>(&'s self) -> impl Iterator<Item = (StreamId, &'s S)>
    where
      S: 's,
    {
      self.slab.iter().map(|(_, (id, s))| (*id, s))
    }

    fn iter_mut<'s>(&'s mut self) -> impl Iterator<Item = (StreamId, &'s mut S)>
    where
      S: 's,
    {
      self.slab.iter_mut().map(|(_, (id, s))| (*id, s))
    }

    #[inline]
    fn capacity(&self) -> Option<usize> {
      None
    }

    #[inline]
    fn len(&self) -> usize {
      self.slab.len()
    }
  }
}
