//! Generational stream table with sorted binary-search lookup by [`StreamId`].

use crate::engine::{
  key::StreamKey,
  memory::{self, Belt, NoMemory},
};
use h2_proto::StreamId;
use std::alloc::{Allocator, Global};

struct Entry<S> {
  generation: u32,
  state: SlotState<S>,
}

enum SlotState<S> {
  Occupied { id: Option<StreamId>, slot: S },
  Vacant { next_free: Option<u32> },
}

/// Slab of per-stream slots keyed by generational [`StreamKey`] and indexed by [`StreamId`].
///
/// [`insert`](Self::insert) pre-reserves the ID index so [`bind`](Self::bind) never allocates.
pub(crate) struct Streams<S, A: Allocator = Global> {
  slots: Vec<Entry<S>, A>,
  free_head: Option<u32>,
  by_id: Belt<(StreamId, u32), A>,
  len: usize,
  /// Starting generation for slots allocated after `shrink` clears the slab, ensuring keys issued
  /// before a shrink never match slots created afterwards.
  base_generation: u32,
}

impl<S> Streams<S> {
  /// Creates an empty stream table on the global allocator.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn new() -> Self {
    Self::new_in(Global)
  }
}

impl<S, A: Allocator + Clone> Streams<S, A> {
  /// Creates an empty stream table backed by `alloc`.
  pub(crate) fn new_in(alloc: A) -> Self {
    Self {
      slots: Vec::new_in(alloc.clone()),
      free_head: None,
      by_id: Belt::new_in(alloc),
      len: 0,
      base_generation: 0,
    }
  }
}

impl<S, A: Allocator> Streams<S, A> {
  /// Reserves storage for up to `streams` concurrent slots and their ID mappings.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn reserve(&mut self, streams: usize) -> Result<(), NoMemory> {
    let more_slots = streams.saturating_sub(self.slots.len());
    memory::reserve(&mut self.slots, more_slots)?;
    self.by_id.reserve(streams)
  }

  /// Inserts `slot` without a bound [`StreamId`], returning its [`StreamKey`].
  ///
  /// Returns `Err(slot)` unchanged if the allocator cannot provide room for the slot or its future
  /// ID entry.
  pub(crate) fn insert(&mut self, slot: S) -> Result<StreamKey, S> {
    let Some(new_len) = self.len.checked_add(1) else {
      return Err(slot);
    };
    if self.free_head.is_none() && u32::try_from(self.slots.len()).is_err() {
      return Err(slot);
    }
    if self.by_id.reserve(new_len).is_err() {
      return Err(slot);
    }
    if let Some(idx) = self.free_head {
      let Ok(idx_usize) = usize::try_from(idx) else {
        return Err(slot);
      };
      let Some(entry) = self.slots.get_mut(idx_usize) else {
        return Err(slot);
      };
      let next_free = match entry.state {
        SlotState::Vacant { next_free } => next_free,
        SlotState::Occupied { .. } => return Err(slot),
      };
      self.free_head = next_free;
      entry.state = SlotState::Occupied { id: None, slot };
      self.len = new_len;
      return Ok(StreamKey::new(idx, entry.generation));
    }
    if memory::reserve(&mut self.slots, 1).is_err() {
      return Err(slot);
    }
    let Ok(idx) = u32::try_from(self.slots.len()) else {
      return Err(slot);
    };
    let generation = self.base_generation;
    self.slots.push(Entry {
      generation,
      state: SlotState::Occupied { id: None, slot },
    });
    self.len = new_len;
    Ok(StreamKey::new(idx, generation))
  }

  /// Associates `id` with `key`. Never allocates because [`insert`](Self::insert) reserved room.
  ///
  /// Replaces any previous ID on `key` and moves `id` away from any other key that held it. Does
  /// nothing if `key` is stale or unknown.
  pub(crate) fn bind(&mut self, key: StreamKey, id: StreamId) {
    let Ok(idx_usize) = usize::try_from(key.index()) else {
      return;
    };
    let old_id = match self.slots.get(idx_usize) {
      Some(entry) if entry.generation == key.generation() => match &entry.state {
        SlotState::Occupied { id: cur, .. } => *cur,
        SlotState::Vacant { .. } => return,
      },
      _ => return,
    };
    if old_id == Some(id) {
      return;
    }
    if let Some(prev) = old_id {
      self.remove_id_entry(prev);
      if let Some(SlotState::Occupied { id: cur, .. }) =
        self.slots.get_mut(idx_usize).map(|entry| &mut entry.state)
      {
        *cur = None;
      }
    }
    match self
      .by_id
      .items()
      .binary_search_by_key(&id, |&(sid, _)| sid)
    {
      Ok(pos) => {
        let prev_owner = self.by_id.items().get(pos).map(|&(_, owner)| owner);
        if let Some(slot_entry) = self.by_id.items_mut().get_mut(pos) {
          slot_entry.1 = key.index();
        }
        if let Some(other_idx) = prev_owner.and_then(|owner| usize::try_from(owner).ok())
          && let Some(SlotState::Occupied { id: cur, .. }) =
            self.slots.get_mut(other_idx).map(|entry| &mut entry.state)
        {
          *cur = None;
        }
      }
      Err(pos) => {
        let inserted = self.by_id.insert(pos, (id, key.index()));
        debug_assert!(inserted.is_ok(), "by_id room was reserved during insert");
      }
    }
    if let Some(SlotState::Occupied { id: cur, .. }) =
      self.slots.get_mut(idx_usize).map(|entry| &mut entry.state)
    {
      *cur = Some(id);
    }
  }

  /// Detaches any [`StreamId`] bound to `key` while keeping its slot occupied.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn unbind(&mut self, key: StreamKey) {
    let Ok(idx_usize) = usize::try_from(key.index()) else {
      return;
    };
    let Some(entry) = self.slots.get_mut(idx_usize) else {
      return;
    };
    if entry.generation != key.generation() {
      return;
    }
    let removed = match &mut entry.state {
      SlotState::Occupied { id, .. } => id.take(),
      SlotState::Vacant { .. } => None,
    };
    if let Some(sid) = removed {
      self.remove_id_entry(sid);
    }
  }

  /// Finds the [`StreamKey`] currently bound to `id`, if any.
  pub(crate) fn find(&self, id: StreamId) -> Option<StreamKey> {
    let pos = self
      .by_id
      .items()
      .binary_search_by_key(&id, |&(sid, _)| sid)
      .ok()?;
    let &(_, idx) = self.by_id.items().get(pos)?;
    self.at(idx)
  }

  /// Returns the current [`StreamKey`] of the slot at `index`, if occupied.
  pub(crate) fn at(&self, index: u32) -> Option<StreamKey> {
    let idx_usize = usize::try_from(index).ok()?;
    let entry = self.slots.get(idx_usize)?;
    match entry.state {
      SlotState::Occupied { .. } => Some(StreamKey::new(index, entry.generation)),
      SlotState::Vacant { .. } => None,
    }
  }

  /// Returns the [`StreamId`] bound to `key`, if `key` is live and bound.
  pub(crate) fn id(&self, key: StreamKey) -> Option<StreamId> {
    let idx_usize = usize::try_from(key.index()).ok()?;
    let entry = self.slots.get(idx_usize)?;
    if entry.generation != key.generation() {
      return None;
    }
    match entry.state {
      SlotState::Occupied { id, .. } => id,
      SlotState::Vacant { .. } => None,
    }
  }

  /// Borrows the slot for `key`, if `key` is live.
  pub(crate) fn get(&self, key: StreamKey) -> Option<&S> {
    let idx_usize = usize::try_from(key.index()).ok()?;
    let entry = self.slots.get(idx_usize)?;
    if entry.generation != key.generation() {
      return None;
    }
    match &entry.state {
      SlotState::Occupied { slot, .. } => Some(slot),
      SlotState::Vacant { .. } => None,
    }
  }

  /// Mutably borrows the slot for `key`, if `key` is live.
  pub(crate) fn get_mut(&mut self, key: StreamKey) -> Option<&mut S> {
    let idx_usize = usize::try_from(key.index()).ok()?;
    let entry = self.slots.get_mut(idx_usize)?;
    if entry.generation != key.generation() {
      return None;
    }
    match &mut entry.state {
      SlotState::Occupied { slot, .. } => Some(slot),
      SlotState::Vacant { .. } => None,
    }
  }

  /// Removes the slot for `key`, detaching its ID and advancing its generation so `key` can no
  /// longer match.
  pub(crate) fn remove(&mut self, key: StreamKey) -> Option<S> {
    let idx_usize = usize::try_from(key.index()).ok()?;
    let entry = self.slots.get_mut(idx_usize)?;
    if entry.generation != key.generation() || !matches!(entry.state, SlotState::Occupied { .. }) {
      return None;
    }
    let prev = std::mem::replace(
      &mut entry.state,
      SlotState::Vacant {
        next_free: self.free_head,
      },
    );
    entry.generation = entry.generation.wrapping_add(1);
    self.free_head = Some(key.index());
    self.len = self.len.saturating_sub(1);
    match prev {
      SlotState::Occupied { id, slot } => {
        if let Some(sid) = id {
          self.remove_id_entry(sid);
        }
        Some(slot)
      }
      SlotState::Vacant { .. } => None,
    }
  }

  /// [`remove`](Self::remove) that drops the slot where it lies. Returns whether `key` was live.
  pub(crate) fn vacate(&mut self, key: StreamKey) -> bool {
    let Some(entry) = usize::try_from(key.index())
      .ok()
      .and_then(|idx| self.slots.get_mut(idx))
      .filter(|entry| entry.generation == key.generation())
    else {
      return false;
    };
    let SlotState::Occupied { id, .. } = entry.state else {
      return false;
    };
    entry.state = SlotState::Vacant {
      next_free: self.free_head,
    };
    entry.generation = entry.generation.wrapping_add(1);
    self.free_head = Some(key.index());
    self.len = self.len.saturating_sub(1);
    if let Some(sid) = id {
      self.remove_id_entry(sid);
    }
    true
  }

  /// Iterates over every live `(StreamKey, &S)` pair.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn iter(&self) -> impl Iterator<Item = (StreamKey, &S)> {
    self.slots.iter().enumerate().filter_map(|(i, entry)| {
      let idx = u32::try_from(i).ok()?;
      match &entry.state {
        SlotState::Occupied { slot, .. } => Some((StreamKey::new(idx, entry.generation), slot)),
        SlotState::Vacant { .. } => None,
      }
    })
  }

  /// Iterates mutably over every live `(StreamKey, &mut S)` pair.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (StreamKey, &mut S)> {
    self.slots.iter_mut().enumerate().filter_map(|(i, entry)| {
      let idx = u32::try_from(i).ok()?;
      match &mut entry.state {
        SlotState::Occupied { slot, .. } => Some((StreamKey::new(idx, entry.generation), slot)),
        SlotState::Vacant { .. } => None,
      }
    })
  }

  /// Number of occupied slots.
  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.len
  }

  /// Whether no slot is occupied.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Releases backing memory if no slot is occupied.
  pub(crate) fn shrink(&mut self) {
    if self.is_empty() {
      for entry in &self.slots {
        if entry.generation != self.base_generation
          && entry.generation.wrapping_sub(self.base_generation) < 0x8000_0000
        {
          self.base_generation = entry.generation;
        }
      }
      self.slots.clear();
      self.slots.shrink_to_fit();
      self.free_head = None;
      self.by_id.shrink();
    }
  }

  /// Whether the table grew past `keep_slots`.
  #[inline]
  pub(crate) fn is_over(&self, keep_slots: usize) -> bool {
    self.slots.capacity() > keep_slots || self.by_id.is_over(keep_slots)
  }

  /// Releases backing memory when empty if the table grew past `keep_slots`.
  pub(crate) fn shrink_if_over(&mut self, keep_slots: usize) {
    if self.is_empty() && self.is_over(keep_slots) {
      self.shrink();
    }
  }

  fn remove_id_entry(&mut self, id: StreamId) {
    if let Ok(pos) = self
      .by_id
      .items()
      .binary_search_by_key(&id, |&(sid, _)| sid)
    {
      let _ = self.by_id.remove(pos);
    }
  }

  #[cfg(test)]
  pub(crate) fn capacities(&self) -> (usize, usize) {
    (self.slots.capacity(), self.by_id.capacity())
  }

  #[cfg(test)]
  pub(crate) fn by_id_items(&self) -> &[(StreamId, u32)] {
    self.by_id.items()
  }
}

#[cfg(test)]
mod tests;
