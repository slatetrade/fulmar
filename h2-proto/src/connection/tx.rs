//! What waits for the transport: one queue of octets (`TxEngine`), and what each
//! frame in it is.
//!
//! Outbound frames (`SETTINGS`, `SETTINGS ACK`, `PING`, `PING ACK`, `GOAWAY`,
//! `RST_STREAM`, `WINDOW_UPDATE`, `PRIORITY_UPDATE`, and indivisible `HEADERS` +
//! `CONTINUATION*` blocks) lie one behind the other, so that the transport takes all
//! of them with one call. A header block is encoded where it lies. `DATA` never
//! stands in the queue: the driver sends that itself, while the queue is empty. Nor
//! does a response that goes out in one step with its body (`frame_whole`).
//!
//! - `SETTINGS ACK` stays strictly FIFO so it never overtakes frames encoded
//!   under earlier peer limits (RFC 9113 §6.5.3 / RFC 7541 §4.2);
//! - `PING ACK` and `WINDOW_UPDATE` jump ahead of queued `HEADERS`, never splitting
//!   a header block. The octets behind them move on;
//! - the `WINDOW_UPDATE` of a stream that we open stays behind the `HEADERS` that
//!   open it while they are queued: before them the stream is idle for the peer,
//!   and the frame would be a connection error (RFC 9113 §5.1). A response and
//!   trailers do not hold it back;
//! - `RST_STREAM` jumps ahead of other streams' `HEADERS` while staying after any
//!   remaining queued frames of its own stream (RFC 9113 §6.4 / §8.1);
//! - nothing jumps ahead of what `poll_transmit` has offered until
//!   `consume_transmit` says how much of it is gone, nor ahead of a frame that has
//!   gone in part;
//! - what goes in front moves the octets behind it, and the peer says how often.
//!   That has a budget of `max_outbound_octets`, and what the transport takes
//!   gives as much of it back. While it is used up, every frame goes behind all
//!   that waits. None of them needs to be in
//!   front of a frame that waits there, and behind all of them each is still behind
//!   what it must follow: a `WINDOW_UPDATE` behind the `HEADERS` that open its
//!   stream, a `RST_STREAM` behind the frames of its stream;
//! - the entry queued by `Connection::start` (client preface, initial
//!   `SETTINGS`, and its connection `WINDOW_UPDATE`) is urgent, so no later
//!   reply is ever placed in front of it (RFC 9113 §3.4);
//! - frames that the driver asks for have a bound in octets, and wait at it.
//!   Replies to the peer do not count against it: they are at most
//!   `max_pending_control_frames`, and the peer that wants more loses the
//!   connection. So every frame of the peer finds room for its reply;
//! - at most `MAX_QUEUED_CONTROL` (256) control frames of ours wait at once, or a
//!   queue of small ones would need more memory for what they are than for their
//!   octets;
//! - at most `MAX_QUEUED_WINDOW_UPDATES` (64) locally generated
//!   `WINDOW_UPDATE` frames wait at once; further credit stays pending in the
//!   connection until the transport takes the queued ones.

use std::alloc::{Allocator, Global};

use crate::{
  FRAME_HEADER_LEN,
  block::{Block, Reserved},
  error::{BufferTooSmallDetail, Error, FrameError, H2Error, NoMemory},
  event::Transmit,
  frame::{Flags, FrameHeader, FrameType, PING_PAYLOAD_LEN, encode_header},
  limits::Limits,
  ring::Ring,
  stream_id::StreamId,
};

#[cfg(test)]
mod tests;

/// How many locally generated `WINDOW_UPDATE` frames may wait in the queue.
pub(crate) const MAX_QUEUED_WINDOW_UPDATES: usize = 64;

/// How many control frames of ours may wait in the queue.
pub(crate) const MAX_QUEUED_CONTROL: usize = 256;

/// The longest frame that answers one of the peer: a `PING`, or a `GOAWAY` without
/// debug data.
const REPLY_LEN: usize = FRAME_HEADER_LEN + PING_PAYLOAD_LEN;
const WINDOW_UPDATE_LEN: usize = FRAME_HEADER_LEN + 4;
const GOAWAY_LEN: usize = FRAME_HEADER_LEN + 8;

/// How many octets the queue takes first.
const FIRST_OCTETS: usize = 512;

/// What a frame in the queue is. It says where the frame goes, and what it counts
/// against.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Kind {
  /// What opens the connection: our preface and `SETTINGS`.
  Start,
  /// A control frame of ours that waits its turn.
  Own,
  /// The `GOAWAY` and `PING` that begin a graceful shutdown.
  Shutdown,
  /// A whole header block. `opens` says that its stream is idle before it.
  Head { opens: bool },
  /// A `RST_STREAM` of ours.
  Reset,
  /// A `RST_STREAM` that a frame of the peer has called for.
  ResetReply,
  /// A frame that answers one of the peer, in the order of those.
  Reply,
  /// The answer to a `PING`.
  PingAck,
  /// Credit for the peer.
  WindowUpdate,
  /// The `GOAWAY` of a connection that has failed. It has room of its own.
  LastGoAway,
}

impl Kind {
  /// Whether the frame counts against the octets that ours may have.
  #[inline]
  const fn is_own(self) -> bool {
    matches!(
      self,
      Self::Start | Self::Own | Self::Shutdown | Self::Head { .. } | Self::Reset
    )
  }

  /// Whether a frame of the peer has called for this one.
  #[inline]
  const fn is_reply(self) -> bool {
    matches!(self, Self::ResetReply | Self::Reply | Self::PingAck)
  }

  /// Whether the frame goes ahead of all that is not urgent.
  #[inline]
  const fn is_urgent(self) -> bool {
    matches!(self, Self::Start | Self::PingAck | Self::WindowUpdate)
  }

  #[inline]
  const fn is_reset(self) -> bool {
    matches!(self, Self::Reset | Self::ResetReply)
  }
}

/// One frame of the queue, or a header block, which is never split.
#[derive(Debug, Copy, Clone)]
struct Entry {
  len: usize,
  stream_id: StreamId,
  kind: Kind,
}

impl Default for Entry {
  /// What stands in a place that nothing waits in.
  #[inline]
  fn default() -> Self {
    Self {
      len: 0,
      stream_id: StreamId::ZERO,
      kind: Kind::Own,
    }
  }
}

/// The most octets that the queue ever holds: ours, and the room for replies that
/// [`Limits::with_max_outbound_octets`] promises.
pub(crate) const fn most_octets(limits: &Limits) -> usize {
  let replies = REPLY_LEN.saturating_mul(limits.max_pending_control_frames() as usize);
  let credit = WINDOW_UPDATE_LEN.saturating_mul(MAX_QUEUED_WINDOW_UPDATES);
  limits
    .max_outbound_octets()
    .saturating_add(replies)
    .saturating_add(credit)
    .saturating_add(GOAWAY_LEN)
}

/// The most header blocks that wait at once. A limit of none counts as one.
const fn most_header_blocks(limits: &Limits) -> usize {
  match limits.max_outbound_frames() {
    0 => 1,
    most => most,
  }
}

/// The most frames that wait at once. None of ours is shorter than its header.
const fn most_entries(limits: &Limits) -> usize {
  let own = most_header_blocks(limits).saturating_add(MAX_QUEUED_CONTROL);
  let own = match limits.max_outbound_octets().checked_div(FRAME_HEADER_LEN) {
    Some(fit) if fit < own => fit,
    _ => own,
  };
  own
    .saturating_add(limits.max_pending_control_frames() as usize)
    .saturating_add(MAX_QUEUED_WINDOW_UPDATES)
    .saturating_add(1)
}

/// `so_far` and what the queue can need under `limits`.
pub(crate) const fn memory(limits: &Limits, so_far: Reserved) -> Reserved {
  so_far
    .and::<u8>(most_octets(limits))
    .and::<Entry>(most_entries(limits))
}

/// The room of a header block that is being encoded.
pub(crate) struct HeadRoom {
  /// How many octets of the block a frame of the peer takes.
  max_frag: usize,
  /// How many octets of the block have their room.
  ready: usize,
}

impl HeadRoom {
  /// How many octets of a header block fit into `octets` with the headers of its frames.
  #[inline]
  fn without_headers(&self, octets: usize) -> usize {
    let frame = self.max_frag.saturating_add(FRAME_HEADER_LEN);
    let frames = if octets <= frame {
      1
    } else {
      octets.div_ceil(frame)
    };
    // A last frame without a place for its first octet does not count.
    octets
      .saturating_sub(frames.saturating_mul(FRAME_HEADER_LEN))
      .max(frames.saturating_sub(1).saturating_mul(self.max_frag))
  }
}

/// The queue of outbound octets.
pub(crate) struct TxEngine<A: Allocator = Global> {
  /// What waits lies in `start..end`.
  octets: Block<u8, A>,
  start: usize,
  end: usize,
  /// What that is, in the same order.
  entries: Ring<Entry, A>,
  /// How much of the first entry is gone.
  taken: usize,
  /// So many entries at the front stay where they are.
  fixed: usize,
  /// How far the octets that frames in front have moved are ahead of those that
  /// the transport has taken since.
  moved_octets: usize,
  queued_header_blocks: usize,
  max_header_blocks: usize,
  own_octets: usize,
  max_own_octets: usize,
  queued_control: usize,
  queued_window_updates: usize,
  replies: u32,
  max_replies: u32,
  /// The `PING` of a graceful shutdown waits, and nobody has seen it yet.
  shutdown_ping_waits: bool,
  shutdown_ping_transmitted: bool,
}

impl<A: Allocator + Clone> TxEngine<A> {
  /// An empty queue in memory of `alloc`, with the bounds of `limits`.
  #[inline]
  pub(crate) fn new_in(limits: &Limits, alloc: A) -> Self {
    Self {
      octets: Block::new_in(most_octets(limits), alloc.clone()),
      start: 0,
      end: 0,
      entries: Ring::new_in(most_entries(limits), alloc),
      taken: 0,
      fixed: 0,
      moved_octets: 0,
      queued_header_blocks: 0,
      max_header_blocks: most_header_blocks(limits),
      own_octets: 0,
      max_own_octets: limits.max_outbound_octets(),
      queued_control: 0,
      queued_window_updates: 0,
      replies: 0,
      max_replies: limits.max_pending_control_frames(),
      shutdown_ping_waits: false,
      shutdown_ping_transmitted: false,
    }
  }
}

impl<A: Allocator> TxEngine<A> {
  /// Takes all the memory that the queue can need, and keeps it.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.octets.take_all()?;
    self.entries.take_all()
  }

  /// Returns `true` once the `PING` of a graceful shutdown was offered by
  /// `poll_transmit`. A driver that hears of the end of a write later than of the
  /// answer to it must not miss that answer.
  #[inline]
  pub(crate) const fn shutdown_ping_transmitted(&self) -> bool {
    self.shutdown_ping_transmitted
  }

  /// Returns `true` if nothing waits.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  /// Gives back the backing memory of an empty transmit queue. One that has
  /// taken all its memory keeps it.
  #[cold]
  pub(crate) fn shrink_to_fit(&mut self) {
    if self.is_empty() && self.start == self.end {
      self.start = 0;
      self.end = 0;
      self.octets.release();
      self.entries.release();
    }
  }

  /// Returns whether one more `WINDOW_UPDATE` frame may wait. The queue stops
  /// at `MAX_QUEUED_WINDOW_UPDATES`. When it says no, the credit stays pending
  /// until the transport takes one.
  #[inline]
  pub(crate) const fn can_enqueue_window_update(&self) -> bool {
    self.queued_window_updates < MAX_QUEUED_WINDOW_UPDATES
  }

  /// Returns how many `WINDOW_UPDATE` frames wait.
  #[cfg(test)]
  pub(crate) const fn queued_window_updates(&self) -> usize {
    self.queued_window_updates
  }

  /// Returns the octets that wait in the queue, whoever has asked for them.
  #[cfg(test)]
  pub(crate) const fn queued_octets(&self) -> usize {
    self.end.saturating_sub(self.start)
  }

  /// Returns how far the octets that frames in front have moved are ahead of those
  /// that the transport has taken since.
  #[cfg(test)]
  pub(crate) const fn moved_octets(&self) -> usize {
    self.moved_octets
  }

  /// Returns how much memory the octets have.
  #[cfg(test)]
  pub(crate) fn memory(&self) -> usize {
    self.octets.len()
  }

  /// Asks whether a frame of ours with `octets` finds room now.
  /// [`Error::WouldBlock`] says that it will once the transport has taken enough,
  /// [`Error::BufferTooSmall`] that it never will.
  #[inline]
  pub(crate) fn ask_room(&self, octets: usize) -> Result<(), Error> {
    if octets <= self.max_own_octets.saturating_sub(self.own_octets) {
      Ok(())
    } else {
      Err(self.no_room(octets))
    }
  }

  #[cold]
  fn no_room(&self, octets: usize) -> Error {
    if octets > self.max_own_octets {
      Error::BufferTooSmall(BufferTooSmallDetail::new(octets, self.max_own_octets))
    } else {
      Error::WouldBlock
    }
  }

  /// Asks whether one more frame may answer the peer. A peer that wants more
  /// answers than it takes loses the connection.
  #[inline]
  pub(crate) const fn ask_reply(&self) -> Result<(), Error> {
    if self.replies < self.max_replies {
      Ok(())
    } else {
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    }
  }

  /// Queues a frame that lies in two pieces, or in one. On an error nothing has
  /// changed.
  pub(crate) fn queue(
    &mut self,
    kind: Kind,
    stream_id: StreamId,
    frame: &[u8],
    more: &[u8],
  ) -> Result<(), Error> {
    let len = frame.len().saturating_add(more.len());
    if len == 0 {
      return Ok(());
    }
    if kind.is_own() {
      self.ask_room(len)?;
      if self.queued_control >= MAX_QUEUED_CONTROL {
        return Err(Error::WouldBlock);
      }
    }
    if kind.is_reply() {
      self.ask_reply()?;
    }
    self.ask_memory(len)?;

    let at = self.place_of(kind, stream_id);
    // No entry behind that place has gone in part.
    let behind = (at..self.entries.len())
      .filter_map(|at| self.entries.get(at))
      .fold(0usize, |sum, entry| sum.saturating_add(entry.len));
    self.moved_octets = self.moved_octets.saturating_add(behind);
    let from = self.end.saturating_sub(behind);
    let octets = self.octets.as_mut();
    move_on(octets, from, behind, len);
    if let Some(room) = octets.get_mut(from..)
      && let Some((first, room)) = room.split_at_mut_checked(frame.len())
      && let Some((second, _)) = room.split_at_mut_checked(more.len())
    {
      first.copy_from_slice(frame);
      second.copy_from_slice(more);
    }
    self.end = self.end.saturating_add(len);
    let entry = Entry {
      len,
      stream_id,
      kind,
    };
    let _ = self.entries.insert(at, entry);
    self.count(entry);
    Ok(())
  }

  /// Asks whether one more header block may wait, and returns the room that it has
  /// already. Its fields are encoded where they will wait, and nothing has changed until
  /// [`TxEngine::end_header_block`].
  pub(crate) fn begin_header_block(&self, max_frag: usize) -> Result<HeadRoom, Error> {
    if self.queued_header_blocks >= self.max_header_blocks {
      return Err(Error::WouldBlock);
    }
    let mut room = HeadRoom { max_frag, ready: 0 };
    room.ready = self.ready_for_head(&room);
    Ok(room)
  }

  /// How many octets of a header block have their memory, and are within the bound of
  /// what we may send.
  #[inline]
  fn ready_for_head(&self, room: &HeadRoom) -> usize {
    let memory = self.octets.len().saturating_sub(self.end);
    room.without_headers(memory.min(self.free_for_own()))
  }

  #[inline]
  const fn free_for_own(&self) -> usize {
    self.max_own_octets.saturating_sub(self.own_octets)
  }

  /// Returns the room of a header block behind its first `at` octets: `more` at least, or
  /// all that it may still have if that is less.
  ///
  /// An empty one does not say whether the header of the first frame is within the bound. A
  /// block without an octet has to ask [`TxEngine::ask_room`] for that.
  #[inline]
  pub(crate) fn header_block_room(
    &mut self,
    room: &mut HeadRoom,
    at: usize,
    more: usize,
  ) -> Result<&mut [u8], Error> {
    // Also at zero, since the header of the first frame needs its room.
    if at.saturating_add(more) >= room.ready {
      self.grow_header_block(room, at, more)?;
    }
    let from = self.end.saturating_add(FRAME_HEADER_LEN);
    let ready = from.saturating_add(room.ready);
    let octets = self.octets.as_mut();
    Ok(
      octets
        .get_mut(from.saturating_add(at)..ready)
        .unwrap_or(&mut []),
    )
  }

  #[cold]
  fn grow_header_block(
    &mut self,
    room: &mut HeadRoom,
    at: usize,
    more: usize,
  ) -> Result<(), Error> {
    let most = room.without_headers(self.free_for_own());
    let need = framed_header_block_len(at.saturating_add(more).min(most), room.max_frag)?;
    if self.octets.len().saturating_sub(self.end) < need {
      // What the block has so far moves along.
      let begun = if at > 0 {
        FRAME_HEADER_LEN.saturating_add(at)
      } else {
        0
      };
      if !self.make_room(begun, need.saturating_sub(begun)) {
        return Err(Error::NoMemory);
      }
    }
    room.ready = self.ready_for_head(room);
    Ok(())
  }

  /// The answer for a header block of at least `len` octets that is too long for the
  /// room that ours may have.
  #[cold]
  pub(crate) fn no_header_block_room(&self, room: &HeadRoom, len: usize) -> Error {
    match framed_header_block_len(len, room.max_frag) {
      Ok(framed) => self.no_room(framed.max(self.free_for_own().saturating_add(1))),
      Err(err) => err,
    }
  }

  /// Queues the header block of `len` octets that lies where
  /// [`TxEngine::header_block_room`] has said.
  pub(crate) fn end_header_block(
    &mut self,
    stream_id: StreamId,
    len: usize,
    max_frag: usize,
    opens: bool,
    end_stream: bool,
  ) -> Result<(), Error> {
    let framed = framed_header_block_len(len, max_frag)?;
    if !self.entries.has_places(1) {
      return Err(Error::NoMemory);
    }
    let end = self.end.saturating_add(framed);
    let octets = self
      .octets
      .as_mut()
      .get_mut(self.end..end)
      .ok_or(Error::InvalidState("header block out of bounds"))?;
    frame_header_block(octets, stream_id, len, max_frag, end_stream)?;
    self.end = end;
    let entry = Entry {
      len: framed,
      stream_id,
      kind: Kind::Head { opens },
    };
    let _ = self.entries.push_back(entry);
    self.count(entry);
    Ok(())
  }

  /// Gets the memory for a run of `octets` that [`TxEngine::frame_whole`] will return. The fields
  /// that go into it ask for none then.
  #[inline]
  pub(crate) fn make_room_for_whole(&mut self, octets: usize) -> Result<(), Error> {
    // A longer head does not go out, whatever its bound is.
    let most = self.max_own_octets.saturating_add(FRAME_HEADER_LEN);
    let need = octets.min(most);
    if self.octets.len().saturating_sub(self.end) < need && !self.make_room(0, need) {
      return Err(Error::NoMemory);
    }
    Ok(())
  }

  /// Frames the header block of `len` octets that lies where
  /// [`TxEngine::header_block_room`] has said, and behind it begins a `DATA` frame of `data`
  /// octets that ends the stream. Without `data` the block ends it. Returns all of it in one
  /// run. The frames of the block take `max_head` octets at most, and
  /// [`TxEngine::make_room_for_whole`] has made the room for it all.
  ///
  /// It is for a block that does not wait: it is not in the queue, which has to be empty, and
  /// what is queued later overwrites it. [`TxEngine::whole_has_gone`] follows if it goes out.
  pub(crate) fn frame_whole(
    &mut self,
    stream_id: StreamId,
    len: usize,
    max_frag: usize,
    max_head: usize,
    data: Option<usize>,
  ) -> Result<&[u8], Error> {
    let framed = framed_header_block_len(len, max_frag)?;
    if framed > max_head {
      return Err(Error::InvalidState("the head is longer than `max_head`"));
    }
    let header = match data {
      Some(octets) => Some(build_data_header(stream_id, octets, true)?),
      None => None,
    };
    let whole = framed.saturating_add(header.map_or(0, |header| header.len()));
    let run = self.end..self.end.saturating_add(whole);
    debug_assert!(run.end <= self.octets.len(), "the room was made before");
    let (head, behind) = self
      .octets
      .as_mut()
      .get_mut(run.clone())
      .and_then(|run| run.split_at_mut_checked(framed))
      .ok_or(Error::InvalidState("header block out of bounds"))?;
    frame_header_block(head, stream_id, len, max_frag, data.is_none())?;
    if let Some(header) = header
      && let Some(behind) = behind.first_chunk_mut()
    {
      *behind = header;
    }
    self
      .octets
      .as_slice()
      .get(run)
      .ok_or(Error::InvalidState("header block out of bounds"))
  }

  /// Says that the transport has what [`TxEngine::frame_whole`] has returned. `head` is the
  /// length of the head's frames, which pays for what frames in front have moved, as if it had
  /// waited here.
  #[inline]
  pub(crate) fn whole_has_gone(&mut self, head: usize) {
    self.moved_octets = self.moved_octets.saturating_sub(head);
    self.octets.idle();
  }

  /// Returns all that waits, in one run. Until `consume_transmit` says how much of
  /// it is gone, whatever is queued goes behind it.
  #[inline]
  pub(crate) fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
    if self.entries.is_empty() {
      return None;
    }
    self.fixed = self.entries.len();
    if self.shutdown_ping_waits {
      self.shutdown_ping_waits = false;
      self.shutdown_ping_transmitted = true;
    }
    self
      .octets
      .as_slice()
      .get(self.start..self.end)
      .map(Transmit::new)
  }

  /// Takes `written` octets from the front of the queue.
  pub(crate) fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    if written == 0 {
      return Ok(());
    }
    if self.entries.is_empty() {
      return Err(Error::InvalidState("no pending transmit to consume"));
    }
    if written > self.end.saturating_sub(self.start) {
      return Err(Error::InvalidState(
        "consumed more octets than poll_transmit has offered",
      ));
    }
    self.moved_octets = self.moved_octets.saturating_sub(written);
    self.start = self.start.saturating_add(written);
    let mut gone = self.taken.saturating_add(written);
    while let Some(&front) = self.entries.get(0)
      && front.len <= gone
    {
      gone = gone.saturating_sub(front.len);
      let _ = self.entries.pop_front();
      self.uncount(front);
    }
    self.taken = gone;
    self.fixed = usize::from(gone > 0);
    if self.entries.is_empty() {
      self.start = 0;
      self.end = 0;
      self.octets.idle();
    }
    Ok(())
  }

  #[inline]
  fn count(&mut self, entry: Entry) {
    if entry.kind.is_own() {
      self.own_octets = self.own_octets.saturating_add(entry.len);
    }
    if entry.kind.is_reply() {
      self.replies = self.replies.saturating_add(1);
    }
    match entry.kind {
      Kind::Head { .. } => {
        self.queued_header_blocks = self.queued_header_blocks.saturating_add(1);
      }
      Kind::WindowUpdate => {
        self.queued_window_updates = self.queued_window_updates.saturating_add(1);
      }
      kind if kind.is_own() => {
        self.queued_control = self.queued_control.saturating_add(1);
      }
      _ => {}
    }
    if entry.kind == Kind::Shutdown {
      self.shutdown_ping_waits = true;
      self.shutdown_ping_transmitted = false;
    }
  }

  #[inline]
  fn uncount(&mut self, entry: Entry) {
    if entry.kind.is_own() {
      self.own_octets = self.own_octets.saturating_sub(entry.len);
    }
    if entry.kind.is_reply() {
      self.replies = self.replies.saturating_sub(1);
    }
    match entry.kind {
      Kind::Head { .. } => {
        self.queued_header_blocks = self.queued_header_blocks.saturating_sub(1);
      }
      Kind::WindowUpdate => {
        self.queued_window_updates = self.queued_window_updates.saturating_sub(1);
      }
      kind if kind.is_own() => {
        self.queued_control = self.queued_control.saturating_sub(1);
      }
      _ => {}
    }
    if entry.kind == Kind::Shutdown {
      self.shutdown_ping_waits = false;
      self.shutdown_ping_transmitted = true;
    }
  }

  /// Makes sure that one more entry with `more` octets has its memory.
  #[inline]
  fn ask_memory(&mut self, more: usize) -> Result<(), Error> {
    if !self.entries.has_places(1)
      || (self.octets.len().saturating_sub(self.end) < more && !self.make_room(0, more))
    {
      return Err(Error::NoMemory);
    }
    Ok(())
  }

  /// Makes room for `more` octets behind the last one and the `begun` behind that, which
  /// belong to a header block that is not in the queue yet.
  #[cold]
  fn make_room(&mut self, begun: usize, more: usize) -> bool {
    let end = self.end.saturating_add(begun);
    let waiting = end.saturating_sub(self.start);
    let have = self.octets.len();
    // Once as much is gone as still waits, a move to the front pays for itself.
    if self.start < waiting || waiting.saturating_add(more) > have {
      let ample = have.saturating_mul(2).max(FIRST_OCTETS);
      if self.octets.grow(end.saturating_add(more), ample).is_ok() {
        return true;
      }
    }
    if let Some(octets) = self.octets.as_mut().get_mut(..end)
      && self.start > 0
      && self.start <= octets.len()
    {
      octets.copy_within(self.start.., 0);
      self.end = self.end.saturating_sub(self.start);
      self.start = 0;
    }
    self
      .octets
      .grow(waiting.saturating_add(more), have.saturating_mul(2))
      .is_ok()
  }

  /// Where in the order of the entries a new one goes.
  #[inline]
  fn place_of(&self, kind: Kind, stream_id: StreamId) -> usize {
    // What the peer can make the queue move has a budget.
    if self.moved_octets > self.max_own_octets {
      return self.entries.len();
    }
    match kind {
      Kind::Own | Kind::Shutdown | Kind::Head { .. } | Kind::Reply | Kind::LastGoAway => {
        self.entries.len()
      }
      Kind::Start | Kind::PingAck => self.behind(Kind::is_urgent),
      Kind::WindowUpdate => {
        let first = self.behind(Kind::is_urgent);
        if stream_id.is_zero() {
          return first;
        }
        self.behind_last(first, |entry| {
          entry.kind == Kind::Head { opens: true } && entry.stream_id == stream_id
        })
      }
      Kind::Reset | Kind::ResetReply => {
        let first = self.behind(|kind| kind.is_urgent() || kind.is_reset());
        self.behind_last(first, |entry| entry.stream_id == stream_id)
      }
    }
  }

  /// Returns the place behind the entries that stay where they are, and behind
  /// those of the same kind that follow them.
  #[inline]
  fn behind(&self, is_same: impl Fn(Kind) -> bool) -> usize {
    (self.fixed..self.entries.len())
      .find(|&at| {
        self
          .entries
          .get(at)
          .is_none_or(|entry| !is_same(entry.kind))
      })
      .unwrap_or(self.entries.len())
  }

  /// Returns the place behind the last of the entries from `first` on that `holds`,
  /// or `first`.
  #[inline]
  fn behind_last(&self, first: usize, holds: impl Fn(&Entry) -> bool) -> usize {
    (first..self.entries.len())
      .rfind(|&at| self.entries.get(at).is_some_and(&holds))
      .map_or(first, |at| at.saturating_add(1))
  }
}

/// Moves the `len` octets at `from` on by `by`.
#[inline]
fn move_on(octets: &mut [u8], from: usize, len: usize, by: usize) {
  let end = from.saturating_add(len).saturating_add(by);
  if len > 0
    && by > 0
    && let Some(window) = octets.get_mut(from..end)
  {
    window.copy_within(..len, by);
  }
}

/// Returns the header of a `DATA` frame.
#[inline]
pub(crate) fn build_data_header(
  stream_id: StreamId,
  payload_len: usize,
  end_stream: bool,
) -> Result<[u8; FRAME_HEADER_LEN], Error> {
  let len_u32 = u32::try_from(payload_len).map_err(|_| Error::Protocol(H2Error::FrameSizeError))?;
  let flags = if end_stream {
    Flags::EMPTY.with(Flags::END_STREAM)
  } else {
    Flags::EMPTY
  };
  let hdr =
    FrameHeader::new(len_u32, FrameType::Data, flags, stream_id).map_err(frame_err_to_conn_err)?;
  let mut out = [0u8; FRAME_HEADER_LEN];
  let _ = encode_header(hdr, &mut out).map_err(frame_err_to_conn_err)?;
  Ok(out)
}

/// Computes the exact total wire byte length for `HEADERS` + `CONTINUATION*`
/// fragments split at `max_frag` (`>= 1`).
#[inline]
pub(crate) fn framed_header_block_len(block_len: usize, max_frag: usize) -> Result<usize, Error> {
  let max_frag = max_frag.max(1);
  let frames = if block_len <= max_frag {
    1usize
  } else {
    let q = block_len.checked_div(max_frag).unwrap_or(0);
    let r = block_len.checked_rem(max_frag).unwrap_or(0);
    if r == 0 { q } else { q.saturating_add(1) }
  };
  let hdr_bytes = frames
    .checked_mul(FRAME_HEADER_LEN)
    .ok_or(Error::HeaderListTooLarge)?;
  hdr_bytes
    .checked_add(block_len)
    .ok_or(Error::HeaderListTooLarge)
}

/// Writes the headers of the frames around a header block of `len` octets, which
/// lies in `octets` behind the room for the first of them.
fn frame_header_block(
  octets: &mut [u8],
  stream_id: StreamId,
  len: usize,
  max_frag: usize,
  end_stream: bool,
) -> Result<(), Error> {
  let max_frag = max_frag.max(1);
  let last = len.saturating_sub(1).checked_div(max_frag).unwrap_or(0);
  // From the last frame to the first, so that each piece has moved before the
  // header of the frame in front of it is written.
  for number in (0..=last).rev() {
    let sent = number.saturating_mul(max_frag);
    let headers = number.saturating_mul(FRAME_HEADER_LEN);
    let frag = len.saturating_sub(sent).min(max_frag);
    move_on(octets, sent.saturating_add(FRAME_HEADER_LEN), frag, headers);
    let frame_type = if number == 0 {
      FrameType::Headers
    } else {
      FrameType::Continuation
    };
    let mut flags = Flags::EMPTY;
    if number == 0 && end_stream {
      flags = flags.with(Flags::END_STREAM);
    }
    if number == last {
      flags = flags.with(Flags::END_HEADERS);
    }
    let frag = u32::try_from(frag).map_err(|_| Error::Protocol(H2Error::FrameSizeError))?;
    let header =
      FrameHeader::new(frag, frame_type, flags, stream_id).map_err(frame_err_to_conn_err)?;
    let room = octets
      .get_mut(sent.saturating_add(headers)..)
      .ok_or(Error::InvalidState("header block out of bounds"))?;
    let _ = encode_header(header, room).map_err(frame_err_to_conn_err)?;
  }
  Ok(())
}

#[inline]
fn frame_err_to_conn_err(err: FrameError) -> Error {
  match err {
    FrameError::Buffer(detail) => Error::BufferTooSmall(detail),
    other => match other.to_h2() {
      Some(code) => Error::Protocol(code),
      None => Error::InvalidState("unexpected frame error during transmit"),
    },
  }
}
