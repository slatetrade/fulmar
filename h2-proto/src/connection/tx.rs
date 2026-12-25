//! Unified ordered HTTP/2 transmission queue (`TxEngine`).
//!
//! Coordinates outbound frames (`SETTINGS`, `SETTINGS ACK`, `PING`, `PING ACK`,
//! `GOAWAY`, `RST_STREAM`, `WINDOW_UPDATE`, `PRIORITY_UPDATE`, and indivisible
//! `HEADERS` + `CONTINUATION*` blocks). `DATA` never stands in it: the driver
//! sends that itself, while the queue is empty.
//!
//! - `SETTINGS ACK` stays strictly FIFO so it never overtakes frames encoded
//!   under earlier peer limits (RFC 9113 §6.5.3 / RFC 7541 §4.2);
//! - `PING ACK` and `WINDOW_UPDATE` jump ahead of queued `HEADERS` right after any
//!   locked front entry, never splitting a header block;
//! - the `WINDOW_UPDATE` of a stream that we open stays behind the `HEADERS` that
//!   open it while they are queued: before them the stream is idle for the peer,
//!   and the frame would be a connection error (RFC 9113 §5.1). A response and
//!   trailers do not hold it back;
//! - `RST_STREAM` jumps ahead of other streams' `HEADERS` while staying after any
//!   locked front entry and after any remaining queued frames of its own stream
//!   (RFC 9113 §6.4 / §8.1);
//! - `poll_transmit(&mut self)` locks the head entry so subsequent enqueues
//!   never redirect `consume_transmit` onto a different frame;
//! - the entry queued by `Connection::start` (client preface, initial
//!   `SETTINGS`, and its connection `WINDOW_UPDATE`) is urgent, so no later
//!   reply is ever placed in front of it (RFC 9113 §3.4);
//! - frames that the driver asks for have a bound in octets, and wait at it.
//!   Replies to the peer do not count against it: they are at most
//!   `max_pending_control_frames`, and the peer that wants more loses the
//!   connection. So every frame of the peer finds room for its reply;
//! - at most `MAX_QUEUED_WINDOW_UPDATES` (64) locally generated
//!   `WINDOW_UPDATE` frames wait at once; further credit stays pending in the
//!   connection until the transport takes the queued ones.

use crate::{
  FRAME_HEADER_LEN,
  error::{BufferTooSmallDetail, Error, FrameError, H2Error},
  event::Transmit,
  frame::{Flags, FrameHeader, FrameType, encode_header},
  stream_id::StreamId,
};

/// Maximum locally generated `WINDOW_UPDATE` frames waiting in the transmit
/// queue. Without a bound, a peer that never reads can make the queue grow by
/// one frame for each padded `DATA` frame it sends into an empty window.
pub(crate) const MAX_QUEUED_WINDOW_UPDATES: usize = 64;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum QueuePlacement {
  Tail,
  Urgent,
  WindowUpdate(StreamId),
  RstStream(StreamId),
}

/// One control frame, the frames of `Connection::start` or of a graceful
/// shutdown, or an indivisible `HEADERS` + `CONTINUATION*` block.
#[derive(Debug)]
struct Entry {
  data: std::vec::Vec<u8>,
  /// Octets of `data` that the transport has taken.
  pos: usize,
  stream_id: StreamId,
  is_headers: bool,
  /// A header block of ours that opens its stream. Until the peer has it, the
  /// stream is idle there.
  opens_stream: bool,
  is_urgent: bool,
  is_rst: bool,
  is_window_update: bool,
  peer_response: bool,
  is_shutdown_ping: bool,
  /// Its octets count against `max_own_octets`.
  is_own: bool,
  locked: bool,
}

impl Entry {
  fn rest(&self) -> &[u8] {
    self.data.get(self.pos..).unwrap_or(&[])
  }
}

#[derive(Debug, Copy, Clone)]
struct PushMeta {
  stream_id: StreamId,
  is_urgent: bool,
  is_rst: bool,
  is_window_update: bool,
  peer_response: bool,
  is_shutdown_ping: bool,
  /// A frame that the driver has asked for. It has to fit into `max_own_octets`,
  /// while replies, `WINDOW_UPDATE` and the last `GOAWAY` have room of their own.
  is_own: bool,
  placement: QueuePlacement,
}

impl PushMeta {
  const CTRL_LOCAL: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: false,
    is_rst: false,
    is_window_update: false,
    peer_response: false,
    is_shutdown_ping: false,
    is_own: true,
    placement: QueuePlacement::Tail,
  };

  /// The handshake entry of `Connection::start`: urgent, so every later urgent
  /// or `RST_STREAM` insertion stays behind it.
  const START: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: true,
    is_rst: false,
    is_window_update: false,
    peer_response: false,
    is_shutdown_ping: false,
    is_own: true,
    placement: QueuePlacement::Urgent,
  };

  /// The `GOAWAY` with which a connection fails.
  const LAST_GOAWAY: Self = Self {
    is_own: false,
    ..Self::CTRL_LOCAL
  };

  const CTRL_SHUTDOWN_PHASE1: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: false,
    is_rst: false,
    is_window_update: false,
    peer_response: false,
    is_shutdown_ping: true,
    is_own: true,
    placement: QueuePlacement::Tail,
  };

  const CTRL_PEER: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: false,
    is_rst: false,
    is_window_update: false,
    peer_response: true,
    is_shutdown_ping: false,
    is_own: false,
    placement: QueuePlacement::Tail,
  };

  const PING_ACK: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: true,
    is_rst: false,
    is_window_update: false,
    peer_response: true,
    is_shutdown_ping: false,
    is_own: false,
    placement: QueuePlacement::Urgent,
  };

  const fn window_update(stream_id: StreamId) -> Self {
    Self {
      stream_id,
      is_urgent: true,
      is_rst: false,
      is_window_update: true,
      peer_response: false,
      is_shutdown_ping: false,
      is_own: false,
      placement: if stream_id.is_zero() {
        QueuePlacement::Urgent
      } else {
        QueuePlacement::WindowUpdate(stream_id)
      },
    }
  }

  const fn rst_stream(stream_id: StreamId, peer_response: bool) -> Self {
    Self {
      stream_id,
      is_urgent: false,
      is_rst: true,
      is_window_update: false,
      peer_response,
      is_shutdown_ping: false,
      is_own: !peer_response,
      placement: QueuePlacement::RstStream(stream_id),
    }
  }
}

/// Ordered HTTP/2 transmit scheduler for control frames and header blocks. No
/// octet of a payload ever stands in it.
#[derive(Debug)]
pub(crate) struct TxEngine {
  items: std::collections::VecDeque<Entry>,
  queued_header_blocks: usize,
  max_header_blocks: usize,
  /// Octets of the queued entries that the driver has asked for.
  own_octets: usize,
  max_own_octets: usize,
  queued_window_updates: usize,
  peer_triggered_pending: u32,
  max_pending_ctrl: u32,
  shutdown_ping_transmitted: bool,
}

impl TxEngine {
  #[inline]
  pub(crate) fn new(
    max_outbound_frames: usize,
    max_outbound_octets: usize,
    max_pending_ctrl: u32,
  ) -> Self {
    Self {
      items: std::collections::VecDeque::new(),
      queued_header_blocks: 0,
      max_header_blocks: max_outbound_frames.max(1),
      own_octets: 0,
      max_own_octets: max_outbound_octets,
      queued_window_updates: 0,
      peer_triggered_pending: 0,
      max_pending_ctrl,
      shutdown_ping_transmitted: false,
    }
  }

  /// Returns the current count of queued peer-triggered control responses.
  #[inline]
  pub(crate) const fn peer_triggered_pending(&self) -> u32 {
    self.peer_triggered_pending
  }

  /// Returns `true` once the phase-1 graceful shutdown `GOAWAY + PING` entry
  /// has been offered by [`TxEngine::poll_transmit`] (or finished draining).
  #[inline]
  pub(crate) const fn shutdown_ping_transmitted(&self) -> bool {
    self.shutdown_ping_transmitted
  }

  /// Returns `true` when no outbound frames remain queued.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.items.is_empty()
  }

  /// Returns `true` if one more locally generated `WINDOW_UPDATE` frame may be
  /// queued now.
  ///
  /// Asked only before queueing our own `WINDOW_UPDATE` frames, and bounds them
  /// at `MAX_QUEUED_WINDOW_UPDATES`. When it says no, the credit stays pending
  /// in the receive window and is flushed as [`TxEngine::consume_transmit`]
  /// drains the queue.
  #[inline]
  pub(crate) fn can_enqueue_window_update(&self) -> bool {
    self.queued_window_updates < MAX_QUEUED_WINDOW_UPDATES
  }

  /// Returns the number of locally generated `WINDOW_UPDATE` frames waiting in
  /// the transmit queue.
  #[cfg(test)]
  pub(crate) fn queued_window_updates(&self) -> usize {
    self.queued_window_updates
  }

  /// Asks whether `octets` of ours find room now. [`Error::WouldBlock`] is a no
  /// that passes when the transport takes what waits, and
  /// [`Error::BufferTooSmall`] one that does not.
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

  /// Returns the octets that wait in the queue, whoever has asked for them.
  #[cfg(test)]
  pub(crate) fn queued_octets(&self) -> usize {
    self.items.iter().map(|entry| entry.data.len()).sum()
  }

  /// Asks whether a header block (`HEADERS` + `CONTINUATION*`) of at most `octets`
  /// finds room now, as [`TxEngine::ask_room`] does.
  #[inline]
  pub(crate) fn ask_header_block_room(&self, octets: usize) -> Result<(), Error> {
    if self.queued_header_blocks >= self.max_header_blocks {
      return Err(Error::WouldBlock);
    }
    self.ask_room(octets)
  }

  /// Queues the handshake entry of `Connection::start` (`a` followed by `b`,
  /// either may be empty) as an urgent entry, so that no `PING ACK`,
  /// `WINDOW_UPDATE` or `RST_STREAM` queued later is placed in front of it.
  pub(crate) fn queue_start(&mut self, a: &[u8], b: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(a, b, PushMeta::START)
  }

  /// Appends a locally initiated control frame in FIFO order.
  pub(crate) fn queue_control_local(&mut self, bytes: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(bytes, &[], PushMeta::CTRL_LOCAL)
  }

  /// Atomically appends a locally initiated control frame formed from two
  /// contiguous slices (e.g. `GOAWAY` fixed header + debug data).
  pub(crate) fn queue_control_local_pair(&mut self, a: &[u8], b: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(a, b, PushMeta::CTRL_LOCAL)
  }

  /// Appends the `GOAWAY` with which a connection fails. Its room is kept for it.
  pub(crate) fn queue_last_goaway(&mut self, bytes: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(bytes, &[], PushMeta::LAST_GOAWAY)
  }

  /// Atomically appends the phase-1 graceful shutdown `GOAWAY + PING` pair and
  /// resets [`TxEngine::shutdown_ping_transmitted`] until the entry drains.
  pub(crate) fn queue_shutdown_phase1(&mut self, goaway: &[u8], ping: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(goaway, ping, PushMeta::CTRL_SHUTDOWN_PHASE1)?;
    self.shutdown_ping_transmitted = false;
    Ok(())
  }

  /// Appends a FIFO peer-triggered control response (`SETTINGS ACK`, or the second
  /// `GOAWAY` of a graceful shutdown), enforcing `max_pending_control_frames`.
  pub(crate) fn queue_control_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::CTRL_PEER)?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Inserts a peer-triggered `PING ACK` right after the locked front entry
  /// (and any prior urgent entries), ahead of queued `HEADERS`.
  pub(crate) fn queue_ping_ack_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::PING_ACK)?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Inserts a `WINDOW_UPDATE` for `stream_id` right after the locked front entry
  /// (and any prior urgent entries), ahead of queued `HEADERS`, but behind those
  /// with which we open its stream.
  pub(crate) fn queue_window_update(
    &mut self,
    stream_id: StreamId,
    bytes: &[u8],
  ) -> Result<(), Error> {
    self.push_bytes_entry(bytes, &[], PushMeta::window_update(stream_id))
  }

  /// Inserts a locally initiated `RST_STREAM` for `stream_id` after the locked
  /// front entry and after any remaining queued frames of `stream_id`, ahead of
  /// other streams' `HEADERS`.
  pub(crate) fn queue_rst_stream_local(
    &mut self,
    stream_id: StreamId,
    bytes: &[u8],
  ) -> Result<(), Error> {
    self.push_bytes_entry(bytes, &[], PushMeta::rst_stream(stream_id, false))
  }

  /// Inserts a peer-triggered `RST_STREAM` for `stream_id` after the locked
  /// front entry and after any remaining queued frames of `stream_id`,
  /// enforcing `max_pending_control_frames`.
  pub(crate) fn queue_rst_stream_peer_response(
    &mut self,
    stream_id: StreamId,
    bytes: &[u8],
  ) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::rst_stream(stream_id, true))?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Enqueues an indivisible `HEADERS` + `CONTINUATION*` sequence using a
  /// caller-preallocated `Vec<u8>` (so enqueueing cannot fail allocation after
  /// HPACK dynamic-table mutation). Its room was asked for before the block was
  /// encoded, with [`TxEngine::ask_header_block_room`]. `opens_stream` marks the
  /// block of a request of ours.
  pub(crate) fn queue_header_block_preallocated(
    &mut self,
    stream_id: StreamId,
    encoded_block: &[u8],
    opens_stream: bool,
    end_stream: bool,
    peer_max_frame_size: u32,
    mut prealloc: std::vec::Vec<u8>,
  ) -> Result<(), Error> {
    let max_frag = usize::try_from(peer_max_frame_size)
      .unwrap_or(16_384)
      .max(1);
    let total_len = framed_header_block_len(encoded_block.len(), max_frag)?;
    if prealloc.capacity() < total_len {
      let cap = prealloc.capacity();
      prealloc
        .try_reserve_exact(total_len.saturating_sub(prealloc.len()))
        .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(total_len, cap)))?;
    }
    prealloc.resize(total_len, 0);
    let written = write_header_block_frames(
      stream_id,
      encoded_block,
      end_stream,
      max_frag,
      prealloc.as_mut_slice(),
    )?;
    prealloc.truncate(written);
    self.own_octets = self.own_octets.saturating_add(prealloc.len());
    self.items.push_back(Entry {
      data: prealloc,
      pos: 0,
      stream_id,
      is_headers: true,
      opens_stream,
      is_urgent: false,
      is_rst: false,
      is_window_update: false,
      peer_response: false,
      is_shutdown_ping: false,
      is_own: true,
      locked: false,
    });
    self.queued_header_blocks = self.queued_header_blocks.saturating_add(1);
    Ok(())
  }

  /// Offers the next wire transmit and locks the head entry so subsequent
  /// enqueues cannot displace it before [`TxEngine::consume_transmit`].
  pub(crate) fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
    let front = self.items.front_mut()?;
    front.locked = true;
    if front.is_shutdown_ping {
      self.shutdown_ping_transmitted = true;
    }
    let rest = front.rest();
    if rest.is_empty() {
      None
    } else {
      Some(Transmit::new(rest))
    }
  }

  /// Advances the currently offered head entry by `written` bytes.
  pub(crate) fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    if written == 0 {
      return Ok(());
    }
    let Some(front) = self.items.front_mut() else {
      return Err(Error::InvalidState("no pending transmit to consume"));
    };
    let left = front.rest().len();
    if written > left {
      return Err(Error::InvalidState(
        "consumed more bytes than offered by poll_transmit",
      ));
    }
    front.locked = true;
    front.pos = front.pos.saturating_add(written);
    if written == left
      && let Some(popped) = self.items.pop_front()
    {
      if popped.peer_response {
        self.peer_triggered_pending = self.peer_triggered_pending.saturating_sub(1);
      }
      if popped.is_shutdown_ping {
        self.shutdown_ping_transmitted = true;
      }
      if popped.is_own {
        self.own_octets = self.own_octets.saturating_sub(popped.data.len());
      }
      if popped.is_headers {
        self.queued_header_blocks = self.queued_header_blocks.saturating_sub(1);
      }
      if popped.is_window_update {
        self.queued_window_updates = self.queued_window_updates.saturating_sub(1);
      }
    }
    Ok(())
  }

  /// Queues one control entry of `a` followed by `b`. An entry of ours asks for its
  /// room first, and without it nothing changes.
  fn push_bytes_entry(&mut self, a: &[u8], b: &[u8], meta: PushMeta) -> Result<(), Error> {
    let Some(total) = a.len().checked_add(b.len()) else {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        usize::MAX,
        0,
      )));
    };
    if total == 0 {
      return Ok(());
    }
    if meta.is_own {
      self.ask_room(total)?;
    }
    let mut data = std::vec::Vec::new();
    data
      .try_reserve_exact(total)
      .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(total, 0)))?;
    data.extend_from_slice(a);
    data.extend_from_slice(b);
    if self.items.try_reserve(1).is_err() {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        self.items.len().saturating_add(1),
        self.items.capacity(),
      )));
    }
    let insert_idx = insert_index(&self.items, meta.placement);
    self.items.insert(
      insert_idx,
      Entry {
        data,
        pos: 0,
        stream_id: meta.stream_id,
        is_headers: false,
        opens_stream: false,
        is_urgent: meta.is_urgent,
        is_rst: meta.is_rst,
        is_window_update: meta.is_window_update,
        peer_response: meta.peer_response,
        is_shutdown_ping: meta.is_shutdown_ping,
        is_own: meta.is_own,
        locked: false,
      },
    );
    if meta.is_own {
      self.own_octets = self.own_octets.saturating_add(total);
    }
    if meta.is_window_update {
      self.queued_window_updates = self.queued_window_updates.saturating_add(1);
    }
    Ok(())
  }
}

fn insert_index(items: &std::collections::VecDeque<Entry>, placement: QueuePlacement) -> usize {
  match placement {
    QueuePlacement::Tail => items.len(),
    QueuePlacement::Urgent => urgent_end(items),
    QueuePlacement::WindowUpdate(target_sid) => {
      let front = urgent_end(items);
      items
        .iter()
        .enumerate()
        .skip(front)
        .find(|(_, entry)| entry.opens_stream && entry.stream_id == target_sid)
        .map_or(front, |(idx, _)| idx.saturating_add(1))
    }
    QueuePlacement::RstStream(target_sid) => {
      let mut min_idx = 0usize;
      while let Some(entry) = items.get(min_idx) {
        if (min_idx == 0 && entry.locked) || entry.is_urgent || entry.is_rst {
          min_idx = min_idx.saturating_add(1);
        } else {
          break;
        }
      }
      let mut after_same = min_idx;
      for (idx, entry) in items.iter().enumerate() {
        if entry.stream_id == target_sid {
          let candidate = idx.saturating_add(1);
          if candidate > after_same {
            after_same = candidate;
          }
        }
      }
      after_same
    }
  }
}

/// The index behind the locked front entry and the urgent entries that follow it.
fn urgent_end(items: &std::collections::VecDeque<Entry>) -> usize {
  let mut idx = 0usize;
  while let Some(entry) = items.get(idx) {
    if (idx == 0 && entry.locked) || entry.is_urgent {
      idx = idx.saturating_add(1);
    } else {
      break;
    }
  }
  idx
}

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
  let frames = if block_len == 0 {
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

fn write_header_block_frames(
  stream_id: StreamId,
  encoded_block: &[u8],
  end_stream: bool,
  max_frag: usize,
  dst: &mut [u8],
) -> Result<usize, Error> {
  let dst_len = dst.len();
  let max_frag = max_frag.max(1);
  let mut at = 0usize;
  if encoded_block.is_empty() {
    let mut flags = Flags::EMPTY.with(Flags::END_HEADERS);
    if end_stream {
      flags = flags.with(Flags::END_STREAM);
    }
    let hdr =
      FrameHeader::new(0, FrameType::Headers, flags, stream_id).map_err(frame_err_to_conn_err)?;
    let hdr_dst = dst
      .get_mut(..FRAME_HEADER_LEN)
      .ok_or(Error::BufferTooSmall(BufferTooSmallDetail::new(
        FRAME_HEADER_LEN,
        dst_len,
      )))?;
    return encode_header(hdr, hdr_dst).map_err(frame_err_to_conn_err);
  }

  let mut offset = 0usize;
  let mut first = true;
  while offset < encoded_block.len() {
    let rem = encoded_block.len().saturating_sub(offset);
    let take = rem.min(max_frag);
    let is_last = offset.saturating_add(take) >= encoded_block.len();
    let frag = encoded_block
      .get(offset..offset.saturating_add(take))
      .ok_or(Error::InvalidState("header fragment slice out of bounds"))?;
    let take_u32 = u32::try_from(take).map_err(|_| Error::Protocol(H2Error::FrameSizeError))?;
    let (ty, mut flags) = if first {
      let mut f = Flags::EMPTY;
      if end_stream {
        f = f.with(Flags::END_STREAM);
      }
      (FrameType::Headers, f)
    } else {
      (FrameType::Continuation, Flags::EMPTY)
    };
    if is_last {
      flags = flags.with(Flags::END_HEADERS);
    }
    let hdr = FrameHeader::new(take_u32, ty, flags, stream_id).map_err(frame_err_to_conn_err)?;
    let hdr_end = at.saturating_add(FRAME_HEADER_LEN);
    let body_end = hdr_end.saturating_add(take);
    let hdr_dst =
      dst
        .get_mut(at..hdr_end)
        .ok_or(Error::BufferTooSmall(BufferTooSmallDetail::new(
          body_end, dst_len,
        )))?;
    let _ = encode_header(hdr, hdr_dst).map_err(frame_err_to_conn_err)?;
    let body_dst =
      dst
        .get_mut(hdr_end..body_end)
        .ok_or(Error::BufferTooSmall(BufferTooSmallDetail::new(
          body_end, dst_len,
        )))?;
    body_dst.copy_from_slice(frag);
    at = body_end;
    offset = offset.saturating_add(take);
    first = false;
  }
  Ok(at)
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
