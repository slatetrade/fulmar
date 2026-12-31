//! The connection's request/response and push streams, keyed by [`StreamId`].
//!
//! HTTP/3 has no `SETTINGS_MAX_CONCURRENT_STREAMS`; the bound is QUIC's
//! `MAX_STREAMS`, which the driver sets.

use crate::event::StreamId;

type StreamMap = hashbrown::HashMap<StreamId, usize>;

/// A `slab::Slab<(StreamId, S)>` holding the streams plus a
/// `hashbrown::HashMap<StreamId, slab-key>` index: O(1) insert / remove / lookup, and it
/// grows as streams come.
///
/// A slab key is the stream's stable slot index, which the connection uses for its
/// FIFO of parked peer-reset cancellations.
///
/// Mode invariant:
/// - When `index` is empty, `slab` holds 0 or 1 stream; if 1, `last` holds its `(id, key)`.
/// - When `index` is non-empty, `index` holds every live `(id, key)` in `slab`, and `last`
///   is either `None` or one of those live `(id, key)` pairs.
pub(crate) struct SlabStore<S> {
  slab: slab::Slab<(StreamId, S)>,
  index: StreamMap,
  last: Option<(StreamId, usize)>,
}

impl<S> SlabStore<S> {
  /// A fresh, empty store.
  pub(crate) fn new() -> Self {
    Self {
      slab: slab::Slab::new(),
      index: StreamMap::default(),
      last: None,
    }
  }

  /// A shared reference to the stream stored under `id`, if any.
  #[inline]
  pub(crate) fn get(&self, id: StreamId) -> Option<&S> {
    let k = if let Some((last_id, k)) = self.last
      && last_id == id
    {
      k
    } else if self.index.is_empty() {
      return None;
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
    let k = if let Some((last_id, k)) = self.last
      && last_id == id
    {
      k
    } else if self.index.is_empty() {
      return None;
    } else {
      let k = *self.index.get(&id)?;
      self.last = Some((id, k));
      k
    };
    self.slab.get_mut(k).map(|(_, s)| (k, s))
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
    if self.index.is_empty() {
      if let Some((prev_id, prev_k)) = self.last {
        self.index.insert(prev_id, prev_k);
        self.index.insert(id, k);
      }
    } else {
      self.index.insert(id, k);
    }
    self.last = Some((id, k));
  }

  /// Removes and returns the stream stored under `id`, freeing its slot.
  #[inline]
  pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
    if self.index.is_empty() {
      let (last_id, k) = self.last?;
      if last_id != id {
        return None;
      }
      self.last = None;
      return self.slab.try_remove(k).map(|(_, s)| s);
    }
    if self.last.is_some_and(|(last_id, _)| last_id == id) {
      self.last = None;
    }
    let k = self.index.remove(&id)?;
    self.slab.try_remove(k).map(|(_, s)| s)
  }

  /// Removes and returns the stream in slot `index`, freeing the slot.
  #[inline]
  pub(crate) fn remove_at(&mut self, index: usize) -> Option<(StreamId, S)> {
    if self.last.is_some_and(|(_, k)| k == index) {
      self.last = None;
    }
    let (id, s) = self.slab.try_remove(index)?;
    if !self.index.is_empty() {
      self.index.remove(&id);
    }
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
