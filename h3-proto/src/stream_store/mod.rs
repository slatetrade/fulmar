//! The connection's request/response and push streams, keyed by [`StreamId`].
//!
//! HTTP/3 has no `SETTINGS_MAX_CONCURRENT_STREAMS`; the bound is QUIC's
//! `MAX_STREAMS`, which the driver sets.

use crate::event::StreamId;

type StreamMap = hashbrown::HashMap<StreamId, usize>;

const EMPTY_SLOT: usize = usize::MAX;

/// A `slab::Slab<(StreamId, S)>` holding the streams plus a
/// `hashbrown::HashMap<StreamId, slab-key>` index: O(1) insert / remove / lookup, and it
/// grows as streams come.
///
/// A slab key is the stream's stable slot index, which the connection uses for its
/// FIFO of parked peer-reset cancellations.
///
/// `last_slot != EMPTY_SLOT` caches the most recently accessed `(StreamId, slab-key)`
/// pair in 16 bytes (no enum discriminant) so back-to-back operations on the active
/// stream skip map hashing.
pub(crate) struct SlabStore<S> {
  slab: slab::Slab<(StreamId, S)>,
  index: StreamMap,
  last_id: StreamId,
  last_slot: usize,
}

impl<S> SlabStore<S> {
  /// A fresh, empty store.
  pub(crate) fn new() -> Self {
    Self {
      slab: slab::Slab::new(),
      index: StreamMap::default(),
      last_id: StreamId::new(0),
      last_slot: EMPTY_SLOT,
    }
  }

  /// A shared reference to the stream stored under `id`, if any.
  #[inline]
  pub(crate) fn get(&self, id: StreamId) -> Option<&S> {
    let k = if self.last_slot != EMPTY_SLOT && self.last_id == id {
      self.last_slot
    } else {
      *self.index.get(&id)?
    };
    self.slab.get(k).map(|(_, s)| s)
  }

  /// A mutable reference to the stream stored under `id`, if any.
  #[inline]
  pub(crate) fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
    self.get_mut_indexed(id).map(|(_, s)| s)
  }

  /// The slot index of the stream stored under `id`, and the stream.
  #[inline]
  pub(crate) fn get_mut_indexed(&mut self, id: StreamId) -> Option<(usize, &mut S)> {
    let k = if self.last_slot != EMPTY_SLOT && self.last_id == id {
      self.last_slot
    } else {
      let k = *self.index.get(&id)?;
      self.last_id = id;
      self.last_slot = k;
      k
    };
    self.slab.get_mut(k).map(|(_, s)| (k, s))
  }

  /// The slab slot index of `id`, if stored, updating the single-entry cache.
  #[inline]
  pub(crate) fn slot_of(&mut self, id: StreamId) -> Option<usize> {
    if self.last_slot != EMPTY_SLOT && self.last_id == id {
      return Some(self.last_slot);
    }
    let &k = self.index.get(&id)?;
    self.last_id = id;
    self.last_slot = k;
    Some(k)
  }

  /// A mutable reference to the stream in slot `index`, if any.
  #[inline]
  pub(crate) fn get_at_mut(&mut self, index: usize) -> Option<&mut S> {
    self.slab.get_mut(index).map(|(_, s)| s)
  }

  /// Stores `s` under `id`, in place of a stream that is there already.
  #[inline]
  pub(crate) fn insert(&mut self, id: StreamId, s: S) {
    if let Some(slot) = self.get_mut(id) {
      *slot = s;
      return;
    }
    let k = self.slab.insert((id, s));
    self.index.insert(id, k);
    self.last_id = id;
    self.last_slot = k;
  }

  /// Removes and returns the stream stored under `id`, freeing its slot.
  #[inline]
  pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
    if self.last_slot != EMPTY_SLOT && self.last_id == id {
      self.last_slot = EMPTY_SLOT;
    }
    let k = self.index.remove(&id)?;
    self.slab.try_remove(k).map(|(_, s)| s)
  }

  /// Removes and returns the stream in slot `index`, freeing the slot.
  #[inline]
  pub(crate) fn remove_at(&mut self, index: usize) -> Option<(StreamId, S)> {
    if self.last_slot == index {
      self.last_slot = EMPTY_SLOT;
    }
    let (id, s) = self.slab.try_remove(index)?;
    self.index.remove(&id);
    Some((id, s))
  }

  /// The number of streams stored.
  #[cfg(test)]
  pub(crate) fn len(&self) -> usize {
    self.slab.len()
  }
}

#[cfg(test)]
mod tests;
