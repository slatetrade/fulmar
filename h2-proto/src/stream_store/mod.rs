//! Storage for active HTTP/2 streams, keyed by [`StreamId`].
//!
//! A stream lies in a slot, and keeps it as long as it lives. A list of
//! identifiers says in which. Only one side of a connection opens streams here,
//! since a push is refused, and its identifiers only ever rise (RFC 9113 §5.1.1).
//! So a new one goes behind the others, and the list is sorted by itself. A lookup
//! halves it.
//!
//! A stream that ends leaves its entry in the list, marked. The front of the list
//! moves past marked entries, and when the list is full they are squeezed out, at
//! least half of it at a time. So no order in which streams end costs more than
//! another.
//!
//! The algorithm works on two slices ([`Places`]). The store of a connection has
//! them from an allocator ([`StreamStore`]), and the link-time proof has two arrays.

use std::alloc::{Allocator, Global};

use crate::{
  block::{Block, Reserved},
  error::NoMemory,
  stream_id::StreamId,
};

#[cfg(test)]
mod tests;

/// No slot: the end of the list of free ones, or a stream that has ended.
const NONE: u32 = u32::MAX;

/// Room for one stream.
#[derive(Debug, Copy, Clone)]
pub enum Slot<S> {
  /// Empty, and the next one that is empty.
  Free(u32),
  /// Taken by the stream with this identifier.
  Used(StreamId, S),
}

impl<S> Default for Slot<S> {
  #[inline]
  fn default() -> Self {
    Self::Free(NONE)
  }
}

/// Where a stream lies.
#[derive(Debug, Copy, Clone)]
pub struct Place {
  id: StreamId,
  slot: u32,
}

impl Default for Place {
  #[inline]
  fn default() -> Self {
    Self {
      id: StreamId::ZERO,
      slot: NONE,
    }
  }
}

/// How far the slots and the list are in use.
#[derive(Debug, Copy, Clone)]
pub struct Cursor {
  /// Streams that live.
  live: usize,
  /// The entries of the list that count: from the first stream that lives to
  /// behind the newest one.
  front: usize,
  back: usize,
  /// The slot that was given back last.
  free: u32,
  /// Slots from here on have never been used.
  fresh: usize,
}

impl Cursor {
  pub const fn new() -> Self {
    Self {
      live: 0,
      front: 0,
      back: 0,
      free: NONE,
      fresh: 0,
    }
  }

  /// How many streams live.
  #[cfg(feature = "test-no-panic")]
  pub const fn live(&self) -> usize {
    self.live
  }
}

/// The slots and the list, with their cursor.
pub struct Places<'a, S> {
  pub slots: &'a mut [Slot<S>],
  pub list: &'a mut [Place],
  pub cursor: &'a mut Cursor,
}

/// Returns where in `list` the stream `id` is, if it lives.
#[inline]
fn find(list: &[Place], cursor: &Cursor, id: StreamId) -> Option<usize> {
  let used = list.get(cursor.front..cursor.back)?;
  let at = used
    .binary_search_by(|place| place.id.get().cmp(&id.get()))
    .ok()?;
  if used.get(at)?.slot == NONE {
    return None;
  }
  Some(cursor.front.saturating_add(at))
}

/// Returns the slot of the stream `id`, if it lives.
#[inline]
fn slot_of(list: &[Place], cursor: &Cursor, id: StreamId) -> Option<usize> {
  let slot = list.get(find(list, cursor, id)?)?.slot;
  usize::try_from(slot).ok()
}

impl<'a, S> Places<'a, S> {
  /// Returns the stream `id`, if it lives.
  #[inline]
  pub fn into_mut(self, id: StreamId) -> Option<&'a mut S> {
    match self.slots.get_mut(slot_of(self.list, self.cursor, id)?)? {
      Slot::Used(_, stream) => Some(stream),
      Slot::Free(_) => None,
    }
  }
}

impl<S: Copy> Places<'_, S> {
  /// Puts `stream` behind the others. `false` means that there is no slot or no
  /// place in the list, or that `id` is not above the last one.
  #[inline]
  pub fn insert(&mut self, id: StreamId, stream: S) -> bool {
    let last = self
      .cursor
      .back
      .checked_sub(1)
      .and_then(|last| self.list.get(last));
    if last.is_some_and(|last| last.id.get() >= id.get()) {
      return false;
    }
    let Some(place) = self.list.get_mut(self.cursor.back) else {
      return false;
    };
    let is_reused = self.cursor.free != NONE;
    let slot = if is_reused {
      usize::try_from(self.cursor.free).unwrap_or(usize::MAX)
    } else {
      self.cursor.fresh
    };
    let Ok(number) = u32::try_from(slot) else {
      return false;
    };
    let Some(room) = self.slots.get_mut(slot) else {
      return false;
    };
    if is_reused {
      self.cursor.free = match room {
        Slot::Free(next) => *next,
        Slot::Used(..) => NONE,
      };
    } else {
      self.cursor.fresh = slot.saturating_add(1);
    }
    *room = Slot::Used(id, stream);
    *place = Place { id, slot: number };
    self.cursor.back = self.cursor.back.saturating_add(1);
    self.cursor.live = self.cursor.live.saturating_add(1);
    true
  }

  /// Takes the stream `id` out.
  #[inline]
  pub fn remove(&mut self, id: StreamId) -> Option<S> {
    let at = find(self.list, self.cursor, id)?;
    self.remove_at(at)
  }

  /// Takes the stream out that the entry `at` of the list belongs to.
  fn remove_at(&mut self, at: usize) -> Option<S> {
    let place = self.list.get_mut(at)?;
    let number = place.slot;
    let room = self.slots.get_mut(usize::try_from(number).ok()?)?;
    let Slot::Used(_, stream) = *room else {
      return None;
    };
    *room = Slot::Free(self.cursor.free);
    self.cursor.free = number;
    place.slot = NONE;
    self.cursor.live = self.cursor.live.saturating_sub(1);
    if self.cursor.live == 0 {
      self.cursor.front = 0;
      self.cursor.back = 0;
    } else {
      while self.cursor.front < self.cursor.back
        && self
          .list
          .get(self.cursor.front)
          .is_some_and(|place| place.slot == NONE)
      {
        self.cursor.front = self.cursor.front.saturating_add(1);
      }
    }
    Some(stream)
  }

  /// Moves the entries of streams that live to the front of the list.
  fn squeeze(&mut self) {
    let mut kept = 0usize;
    for at in self.cursor.front..self.cursor.back {
      let Some(&place) = self.list.get(at) else {
        break;
      };
      if place.slot != NONE
        && let Some(to) = self.list.get_mut(kept)
      {
        *to = place;
        kept = kept.saturating_add(1);
      }
    }
    self.cursor.front = 0;
    self.cursor.back = kept;
  }
}

/// How many streams a store makes room for first.
const FIRST: usize = 8;

/// The streams of a connection.
pub(crate) struct StreamStore<S, A: Allocator = Global> {
  slots: Block<Slot<S>, A>,
  list: Block<Place, A>,
  cursor: Cursor,
}

/// How long the list for `most` streams is: twice as many, so that a full list
/// always has at least one half to squeeze out.
const fn most_listed(most: usize) -> usize {
  most.saturating_mul(2)
}

/// `so_far` and what a store of at most `most` streams can need.
pub(crate) const fn memory<S>(most: usize, so_far: Reserved) -> Reserved {
  so_far.and::<Slot<S>>(most).and::<Place>(most_listed(most))
}

impl<S, A: Allocator + Clone> StreamStore<S, A> {
  /// An empty store in memory of `alloc`, which never holds more than `most`
  /// streams.
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    Self {
      slots: Block::new_in(most, alloc.clone()),
      list: Block::new_in(most_listed(most), alloc),
      cursor: Cursor::new(),
    }
  }
}

impl<S: Copy, A: Allocator> StreamStore<S, A> {
  /// Takes the memory for all the streams that there can be, and keeps it.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.slots.take_all()?;
    self.list.take_all()
  }

  #[inline]
  fn places(&mut self) -> Places<'_, S> {
    Places {
      slots: self.slots.as_mut(),
      list: self.list.as_mut(),
      cursor: &mut self.cursor,
    }
  }

  /// Returns a shared reference to the stream stored under `id`, if present.
  #[inline]
  pub(crate) fn get(&self, id: StreamId) -> Option<&S> {
    match self
      .slots
      .as_slice()
      .get(slot_of(self.list.as_slice(), &self.cursor, id)?)?
    {
      Slot::Used(_, stream) => Some(stream),
      Slot::Free(_) => None,
    }
  }

  /// Returns a mutable reference to the stream stored under `id`, if present.
  #[inline]
  pub(crate) fn get_mut(&mut self, id: StreamId) -> Option<&mut S> {
    self.places().into_mut(id)
  }

  /// Makes sure that one more stream can be inserted. It is asked before anything
  /// happens for the sake of that stream.
  #[inline]
  pub(crate) fn has_place(&mut self) -> bool {
    (self.cursor.free != NONE || self.cursor.fresh < self.slots.len() || self.grow_slots())
      && (self.cursor.back < self.list.len() || self.make_place())
  }

  #[cold]
  fn grow_slots(&mut self) -> bool {
    let ample = self.slots.len().saturating_mul(2).max(FIRST);
    self
      .slots
      .grow(self.cursor.fresh.saturating_add(1), ample)
      .is_ok()
  }

  #[cold]
  fn make_place(&mut self) -> bool {
    let len = self.list.len();
    let is_half_empty = self.cursor.live.saturating_mul(2) <= len;
    if !(is_half_empty && self.cursor.live < len) {
      let ample = len.saturating_mul(2).max(FIRST);
      if self.list.grow(len.saturating_add(1), ample).is_ok() {
        return true;
      }
    }
    self.places().squeeze();
    self.cursor.back < len
  }

  /// Puts `stream` in. `id` is above that of every stream so far. `false` means
  /// that nobody has asked [`has_place`](Self::has_place), and nothing has changed.
  #[inline]
  pub(crate) fn insert(&mut self, id: StreamId, stream: S) -> bool {
    self.places().insert(id, stream)
  }

  /// Removes and returns the stream stored under `id`.
  #[inline]
  pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
    self.places().remove(id)
  }

  /// Visits every stored `(StreamId, &mut S)`.
  pub(crate) fn iter_mut<'s>(&'s mut self) -> impl Iterator<Item = (StreamId, &'s mut S)>
  where
    S: 's,
  {
    self
      .slots
      .as_mut()
      .iter_mut()
      .take(self.cursor.fresh)
      .filter_map(|slot| match slot {
        Slot::Used(id, stream) => Some((*id, stream)),
        Slot::Free(_) => None,
      })
  }

  /// Returns `true` when no stream is stored.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.cursor.live == 0
  }

  /// Gives back the backing memory of an empty store. One that has taken all
  /// its memory keeps it.
  #[cold]
  pub(crate) fn shrink_to_fit(&mut self) {
    if !self.is_empty() || self.slots.is_kept() || self.list.is_kept() {
      return;
    }
    self.slots.release();
    self.list.release();
    self.cursor = Cursor::new();
  }

  /// Removes every stream that satisfies `predicate`, in the order of the
  /// identifiers, and passes each to `on_removed`.
  pub(crate) fn drain_where<P, F>(&mut self, mut predicate: P, mut on_removed: F)
  where
    P: FnMut(StreamId, &S) -> bool,
    F: FnMut(StreamId, S),
  {
    let mut places = self.places();
    for at in places.cursor.front..places.cursor.back {
      let slot = places
        .list
        .get(at)
        .and_then(|place| usize::try_from(place.slot).ok());
      let Some(Slot::Used(id, stream)) = slot.and_then(|slot| places.slots.get(slot)) else {
        continue;
      };
      let id = *id;
      if predicate(id, stream)
        && let Some(removed) = places.remove_at(at)
      {
        on_removed(id, removed);
      }
    }
  }

  /// Returns how many streams are stored.
  #[cfg(test)]
  pub(crate) const fn len(&self) -> usize {
    self.cursor.live
  }

  /// Returns how long the list is, marked entries and all.
  #[cfg(test)]
  pub(crate) const fn listed(&self) -> usize {
    self.cursor.back.saturating_sub(self.cursor.front)
  }
}
