//! The streams that a connection knows, how many of them carry a request, and the buffers
//! for heads that they share.

use super::StreamEntry;
use crate::{
  event::StreamId,
  stream::heads::{HeadBuffer, HeadBuffers, Slot},
  stream_store::SlabStore,
};

/// The streams of a connection: its requests, of which there may be so many at once, and
/// the pushes that belong to them.
///
/// An entry comes and goes through these calls alone. So the count of requests is always
/// right, and what a stream had of the buffers for heads comes back however it ends.
pub(super) struct Streams {
  store: SlabStore<StreamEntry>,
  /// The entries that carry a request, with those that only wait for their reset to go out.
  requests: u32,
  max_requests: u32,
  /// The buffers for heads. The line of the streams that wait for one goes through their
  /// entries, by slot.
  heads: HeadBuffers,
}

impl Streams {
  /// None yet, up to `max_requests` that carry a request, and `heads` buffers.
  pub(super) fn new(max_requests: u32, heads: usize) -> Self {
    Self {
      store: SlabStore::new(),
      requests: 0,
      max_requests,
      heads: HeadBuffers::new(u32::try_from(heads).unwrap_or(u32::MAX)),
    }
  }

  /// Whether there is a place for one more request.
  #[inline]
  pub(super) const fn has_room(&self) -> bool {
    self.requests < self.max_requests
  }

  #[inline]
  pub(super) fn get(&self, id: StreamId) -> Option<&StreamEntry> {
    self.store.get(id)
  }

  #[inline]
  pub(super) fn get_mut(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
    self.store.get_mut(id)
  }

  /// The slot of the stream `id`, which stays the same as long as it is here, and its entry.
  #[inline]
  pub(super) fn get_indexed(&self, id: StreamId) -> Option<(usize, &StreamEntry)> {
    self.store.get_indexed(id)
  }

  /// [`get_indexed`](Self::get_indexed) for a change.
  #[inline]
  pub(super) fn get_mut_indexed(&mut self, id: StreamId) -> Option<(usize, &mut StreamEntry)> {
    self.store.get_mut_indexed(id)
  }

  /// The entry in slot `index`.
  #[inline]
  pub(super) fn get_at_mut(&mut self, index: usize) -> Option<&mut StreamEntry> {
    self.store.get_at_mut(index).map(|(_, entry)| entry)
  }

  /// The stream in slot `index` for a call that reads what has come on it, and the buffers
  /// for heads.
  #[inline]
  pub(super) fn get_with_heads(
    &mut self,
    index: usize,
  ) -> Option<(StreamId, &mut StreamEntry, &mut HeadBuffers)> {
    self.line_up();
    let (id, entry) = self.store.get_at_mut(index)?;
    Some((id, entry, &mut self.heads))
  }

  /// Puts `entry` into the store under `id`. The caller has asked
  /// [`has_room`](Self::has_room) for a request.
  #[inline]
  pub(super) fn insert(&mut self, id: StreamId, entry: StreamEntry) {
    self.line_up();
    if !entry.is_push {
      self.requests = self.requests.saturating_add(1);
    }
    if let Some(before) = self.store.insert(id, entry) {
      self.has_left(&before);
    }
  }

  #[inline]
  pub(super) fn remove(&mut self, id: StreamId) -> Option<StreamEntry> {
    self.line_up();
    let entry = self.store.remove(id)?;
    self.has_left(&entry);
    Some(entry)
  }

  /// Removes the entry in slot `index`.
  #[inline]
  pub(super) fn remove_at(&mut self, index: usize) -> Option<(StreamId, StreamEntry)> {
    self.line_up();
    let (id, entry) = self.store.remove_at(index)?;
    self.has_left(&entry);
    Some((id, entry))
  }

  /// Takes back what `entry` had of what the streams share. It is not in the store any more.
  #[inline]
  fn has_left(&mut self, entry: &StreamEntry) {
    if !entry.is_push {
      self.requests = self.requests.saturating_sub(1);
    }
    self.take_back(entry.head_buffer());
  }

  /// Nothing more is read of the stream `id`, which stays: takes back its buffer for a head,
  /// or its place in the line.
  pub(super) fn stop_reading(&mut self, id: StreamId) {
    self.line_up();
    let fsm = self.store.get_mut(id).and_then(|entry| entry.fsm.as_mut());
    if let Some(buffer) = fsm.map(crate::stream::Stream::release) {
      self.take_back(buffer);
    }
  }

  /// Whether the next field section of the stream `id` waits for a buffer.
  #[inline]
  pub(super) fn waits_for_buffer(&self, id: StreamId) -> bool {
    !self.heads.nobody_waits() && self.get(id).is_some_and(StreamEntry::waits_for_buffer)
  }

  /// Hands a buffer that is free to the first stream in the line, and says which it is.
  #[inline]
  pub(super) fn hand_on_buffer(&mut self) -> Option<StreamId> {
    self.line_up();
    let slot = self.heads.hand_on()?;
    let (id, entry) = self.store.get_at_mut(slot.index())?;
    let buffer = entry.fsm.as_mut()?.buffer_mut();
    let before = core::mem::replace(buffer, HeadBuffer::SetAside);
    self.take_back(before);
    Some(id)
  }

  /// Takes back what a stream had of the buffers for heads: one of them, or its place in the
  /// line.
  #[inline]
  fn take_back(&mut self, buffer: HeadBuffer) {
    match buffer {
      HeadBuffer::Waits { before, behind } => self.leave_line(before, behind),
      _ => self.heads.give_back(buffer),
    }
  }

  /// Gives the stream that came to wait last, if there is one, its place in the line.
  #[inline]
  fn line_up(&mut self) {
    if let Some(slot) = self.heads.newcomer.take() {
      self.join_line(slot);
    }
  }

  /// Puts the stream in `slot` at the end of the line.
  #[cold]
  fn join_line(&mut self, slot: Slot) {
    let last = self.heads.last.replace(slot);
    if let Some((before, _)) = self.neighbours(Some(slot)) {
      *before = last;
    }
    match self.neighbours(last) {
      Some((_, behind)) => *behind = Some(slot),
      None => self.heads.first = Some(slot),
    }
  }

  /// Joins the two streams between which one stood in the line that has left it.
  #[cold]
  fn leave_line(&mut self, before: Option<Slot>, behind: Option<Slot>) {
    match self.neighbours(before) {
      Some((_, next)) => *next = behind,
      None => self.heads.first = behind,
    }
    match self.neighbours(behind) {
      Some((previous, _)) => *previous = before,
      None => self.heads.last = before,
    }
  }

  /// Which streams stand in the line before the one in `slot`, and behind it.
  fn neighbours(&mut self, slot: Option<Slot>) -> Option<(&mut Option<Slot>, &mut Option<Slot>)> {
    let (_, entry) = self.store.get_at_mut(slot?.index())?;
    match entry.fsm.as_mut()?.buffer_mut() {
      HeadBuffer::Waits { before, behind } => Some((before, behind)),
      _ => None,
    }
  }

  /// How many streams there are.
  #[cfg(test)]
  pub(super) fn len(&self) -> usize {
    self.store.len()
  }

  /// The streams that wait for a buffer, in their order, and how many buffers are away.
  /// Panics if the line, the count and what the streams `ids` say do not agree.
  #[cfg(test)]
  pub(super) fn line(&mut self, ids: &[StreamId]) -> (std::vec::Vec<StreamId>, u32) {
    self.line_up();
    let mut line = std::vec::Vec::new();
    let (mut at, mut last) = (self.heads.first, None);
    while let Some(slot) = at {
      let (id, entry) = self.store.get_at_mut(slot.index()).expect("a stream");
      let HeadBuffer::Waits { before, behind } = entry.head_buffer() else {
        panic!("{id:?} stands in the line and does not wait");
      };
      assert_eq!(before, last, "before {id:?}");
      line.push(id);
      (at, last) = (behind, Some(slot));
    }
    assert_eq!(self.heads.last, last);
    let has = |id: &StreamId| {
      self
        .get(*id)
        .map_or(HeadBuffer::None, StreamEntry::head_buffer)
    };
    let waiting = ids
      .iter()
      .filter(|id| matches!(has(id), HeadBuffer::Waits { .. }));
    assert_eq!(waiting.count(), line.len());
    let away = ids
      .iter()
      .filter(|id| matches!(has(id), HeadBuffer::SetAside | HeadBuffer::Held));
    assert_eq!(away.count(), self.heads.away() as usize);
    (line, self.heads.away())
  }
}
