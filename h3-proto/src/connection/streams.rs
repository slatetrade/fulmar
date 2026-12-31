//! The streams that a connection knows, and how many of them carry a request.

use super::StreamEntry;
use crate::{event::StreamId, stream_store::SlabStore};

/// The streams of a connection: its requests, of which there may be so many at once, and
/// the pushes that belong to them.
///
/// An entry comes and goes through these calls alone, so that the count is always right.
pub(super) struct Streams {
  store: SlabStore<StreamEntry>,
  /// The entries that carry a request, with those that only wait for their reset to go out.
  requests: u32,
  max_requests: u32,
}

impl Streams {
  /// None yet, and up to `max_requests` that carry a request.
  pub(super) fn new(max_requests: u32) -> Self {
    Self {
      store: SlabStore::new(),
      requests: 0,
      max_requests,
    }
  }

  /// Whether there is a place for one more request.
  pub(super) const fn has_room(&self) -> bool {
    self.requests < self.max_requests
  }

  pub(super) fn get(&self, id: StreamId) -> Option<&StreamEntry> {
    self.store.get(id)
  }

  pub(super) fn get_mut(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
    self.store.get_mut(id)
  }

  /// The slot of the stream `id`, which stays the same as long as it is here, and its entry.
  pub(super) fn get_mut_indexed(&mut self, id: StreamId) -> Option<(usize, &mut StreamEntry)> {
    self.store.get_mut_indexed(id)
  }

  /// The entry in slot `index`.
  pub(super) fn get_at_mut(&mut self, index: usize) -> Option<&mut StreamEntry> {
    self.store.get_at_mut(index)
  }

  /// Puts `entry` into the store under `id`. The caller has asked
  /// [`has_room`](Self::has_room) for a request.
  pub(super) fn insert(&mut self, id: StreamId, entry: StreamEntry) {
    if !entry.is_push {
      self.requests = self.requests.saturating_add(1);
    }
    if let Some(before) = self.store.insert(id, entry) {
      self.has_left(&before);
    }
  }

  pub(super) fn remove(&mut self, id: StreamId) -> Option<StreamEntry> {
    let entry = self.store.remove(id)?;
    self.has_left(&entry);
    Some(entry)
  }

  /// Removes the entry in slot `index`.
  pub(super) fn remove_at(&mut self, index: usize) -> Option<(StreamId, StreamEntry)> {
    let (id, entry) = self.store.remove_at(index)?;
    self.has_left(&entry);
    Some((id, entry))
  }

  /// Gives back what `entry` had of what the streams share. It is not in the store any more.
  const fn has_left(&mut self, entry: &StreamEntry) {
    if !entry.is_push {
      self.requests = self.requests.saturating_sub(1);
    }
  }

  /// How many streams there are.
  #[cfg(test)]
  pub(super) fn len(&self) -> usize {
    self.store.len()
  }
}
