//! The connection's request/response and push streams, keyed by [`StreamId`].
//!
//! It has no bound of its own: the connection asks for one before a stream comes.

use crate::event::StreamId;

// `std` HashMap when std is on; `hashbrown` on the alloc / no-atomic heaps.
#[cfg(feature = "std")]
type StreamMap = std::collections::HashMap<StreamId, usize>;
#[cfg(not(feature = "std"))]
type StreamMap = hashbrown::HashMap<StreamId, usize>;

/// A `slab::Slab<(StreamId, S)>` holding the streams plus a
/// `HashMap<StreamId, slab-key>` index: O(1) insert / remove / lookup, and it grows as
/// streams come.
///
/// A slab key is the stream's stable slot index, which the connection uses for its
/// FIFO of parked peer-reset cancellations.
pub(crate) struct SlabStore<S> {
  slab: slab::Slab<(StreamId, S)>,
  index: StreamMap,
}

impl<S> SlabStore<S> {
  /// A fresh, empty store.
  pub(crate) fn new() -> Self {
    Self {
      slab: slab::Slab::new(),
      index: StreamMap::default(),
    }
  }

  /// A shared reference to the stream stored under `id`, if any.
  pub(crate) fn get(&self, id: StreamId) -> Option<&S> {
    self.get_indexed(id).map(|(_, s)| s)
  }

  /// The slot index of the stream stored under `id`, and the stream.
  pub(crate) fn get_indexed(&self, id: StreamId) -> Option<(usize, &S)> {
    let k = *self.index.get(&id)?;
    self.slab.get(k).map(|(_, s)| (k, s))
  }

  /// A mutable reference to the stream stored under `id`, if any.
  pub(crate) fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
    self.get_mut_indexed(id).map(|(_, s)| s)
  }

  /// The slot index of the stream stored under `id`, and the stream.
  pub(crate) fn get_mut_indexed(&mut self, id: StreamId) -> Option<(usize, &mut S)> {
    let k = *self.index.get(&id)?;
    self.slab.get_mut(k).map(|(_, s)| (k, s))
  }

  /// The stream in slot `index`, if any, and its id.
  pub(crate) fn get_at_mut(&mut self, index: usize) -> Option<(StreamId, &mut S)> {
    self.slab.get_mut(index).map(|(id, s)| (*id, s))
  }

  /// Stores `s` under `id`, and returns the stream that was there.
  pub(crate) fn insert(&mut self, id: StreamId, s: S) -> Option<S> {
    let k = self.slab.insert((id, s));
    let before = self.index.insert(id, k)?;
    self.slab.try_remove(before).map(|(_, s)| s)
  }

  /// Removes and returns the stream stored under `id`, freeing its slot.
  pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
    let k = self.index.remove(&id)?;
    self.slab.try_remove(k).map(|(_, s)| s)
  }

  /// Removes and returns the stream in slot `index`, freeing the slot.
  pub(crate) fn remove_at(&mut self, index: usize) -> Option<(StreamId, S)> {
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
