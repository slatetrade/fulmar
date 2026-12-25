//! Unified ordered HTTP/2 transmission queue (`TxEngine`).
//!
//! Coordinates outbound frames (`SETTINGS`, `SETTINGS ACK`, `PING`, `PING ACK`,
//! `GOAWAY`, `RST_STREAM`, `WINDOW_UPDATE`, `PRIORITY_UPDATE`, indivisible
//! `HEADERS` + `CONTINUATION*` blocks, and zero-copy vectored `DATA` frames):
//! - `SETTINGS ACK` stays strictly FIFO so it never overtakes frames encoded
//!   under earlier peer limits (RFC 9113 §6.5.3 / RFC 7541 §4.2);
//! - `PING ACK` and `WINDOW_UPDATE` jump ahead of queued `DATA`/`HEADERS` right
//!   after any locked front entry, never splitting a header block;
//! - the `WINDOW_UPDATE` of a stream that we open stays behind the `HEADERS` that
//!   open it while they are queued: before them the stream is idle for the peer,
//!   and the frame would be a connection error (RFC 9113 §5.1). A response and
//!   trailers do not hold it back;
//! - `RST_STREAM` jumps ahead of other streams' `DATA` while staying after any
//!   locked front entry and after any remaining queued frames of its own stream
//!   (RFC 9113 §6.4 / §8.1);
//! - `poll_transmit(&mut self)` locks the head entry so subsequent enqueues
//!   never redirect `consume_transmit` onto a different frame;
//! - the entry queued by `Connection::start` (client preface, initial
//!   `SETTINGS`, and its connection `WINDOW_UPDATE`) is urgent, so no later
//!   reply is ever placed in front of it (RFC 9113 §3.4);
//! - at most `MAX_QUEUED_WINDOW_UPDATES` (64) locally generated
//!   `WINDOW_UPDATE` frames wait at once; further credit stays pending in the
//!   connection until the transport takes the queued ones.

use crate::{
  FRAME_HEADER_LEN,
  backend::DataBuf,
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

#[derive(Debug)]
enum EntryKind {
  /// Serialized control frame(s) or an indivisible `HEADERS` + `CONTINUATION*`
  /// block.
  Bytes { data: std::vec::Vec<u8>, pos: usize },
  /// Zero-copy vectored `DATA` frame: 9-octet header + shared `DataBuf` slice.
  Data {
    header: [u8; FRAME_HEADER_LEN],
    header_pos: usize,
    body: DataBuf,
    body_offset: usize,
    body_end: usize,
  },
}

#[derive(Debug)]
struct Entry {
  kind: EntryKind,
  stream_id: StreamId,
  is_stream_item: bool,
  is_data: bool,
  is_headers: bool,
  /// A header block of ours that opens its stream. Until the peer has it, the
  /// stream is idle there.
  opens_stream: bool,
  is_urgent: bool,
  is_rst: bool,
  is_window_update: bool,
  payload_len: u32,
  peer_response: bool,
  is_shutdown_ping: bool,
  locked: bool,
}

impl Entry {
  fn transmit(&self) -> Option<Transmit<'_>> {
    match &self.kind {
      EntryKind::Bytes { data, pos } => {
        let rest = data.get(*pos..)?;
        if rest.is_empty() {
          None
        } else {
          Some(Transmit::new(rest))
        }
      }
      EntryKind::Data {
        header,
        header_pos,
        body,
        body_offset,
        body_end,
      } => {
        let hdr = header.get(*header_pos..).unwrap_or(&[]);
        let slice = body.as_ref().get(*body_offset..*body_end).unwrap_or(&[]);
        match (!hdr.is_empty(), !slice.is_empty()) {
          (true, true) => Some(Transmit::with_segments([hdr, slice], 2)),
          (true, false) => Some(Transmit::new(hdr)),
          (false, true) => Some(Transmit::new(slice)),
          (false, false) => None,
        }
      }
    }
  }

  fn remaining(&self) -> usize {
    match &self.kind {
      EntryKind::Bytes { data, pos } => data.len().saturating_sub(*pos),
      EntryKind::Data {
        header_pos,
        body_offset,
        body_end,
        ..
      } => FRAME_HEADER_LEN
        .saturating_sub(*header_pos)
        .saturating_add(body_end.saturating_sub(*body_offset)),
    }
  }

  fn is_untouched(&self) -> bool {
    if self.locked {
      return false;
    }
    match &self.kind {
      EntryKind::Bytes { pos, .. } => *pos == 0,
      EntryKind::Data { header_pos, .. } => *header_pos == 0,
    }
  }

  fn consume(&mut self, mut n: usize) -> bool {
    match &mut self.kind {
      EntryKind::Bytes { data, pos } => {
        *pos = pos.saturating_add(n).min(data.len());
        *pos >= data.len()
      }
      EntryKind::Data {
        header_pos,
        body_offset,
        body_end,
        ..
      } => {
        let hdr_rem = FRAME_HEADER_LEN.saturating_sub(*header_pos);
        let take_hdr = n.min(hdr_rem);
        *header_pos = header_pos.saturating_add(take_hdr);
        n = n.saturating_sub(take_hdr);
        let body_rem = body_end.saturating_sub(*body_offset);
        let take_body = n.min(body_rem);
        *body_offset = body_offset.saturating_add(take_body);
        *header_pos >= FRAME_HEADER_LEN && *body_offset >= *body_end
      }
    }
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
    placement: QueuePlacement::Urgent,
  };

  const CTRL_SHUTDOWN_PHASE1: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: false,
    is_rst: false,
    is_window_update: false,
    peer_response: false,
    is_shutdown_ping: true,
    placement: QueuePlacement::Tail,
  };

  const CTRL_PEER: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: false,
    is_rst: false,
    is_window_update: false,
    peer_response: true,
    is_shutdown_ping: false,
    placement: QueuePlacement::Tail,
  };

  const PING_ACK: Self = Self {
    stream_id: StreamId::ZERO,
    is_urgent: true,
    is_rst: false,
    is_window_update: false,
    peer_response: true,
    is_shutdown_ping: false,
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
      placement: QueuePlacement::RstStream(stream_id),
    }
  }
}

/// Ordered HTTP/2 transmit scheduler with vectored `DATA` transmits.
#[derive(Debug)]
pub(crate) struct TxEngine {
  items: std::collections::VecDeque<Entry>,
  queued_stream_items: usize,
  max_stream_items: usize,
  queued_window_updates: usize,
  peer_triggered_pending: u32,
  max_pending_ctrl: u32,
  shutdown_ping_transmitted: bool,
}

impl TxEngine {
  #[inline]
  pub(crate) fn new(max_outbound_frames: usize, max_pending_ctrl: u32) -> Self {
    Self {
      items: std::collections::VecDeque::new(),
      queued_stream_items: 0,
      max_stream_items: max_outbound_frames.max(1),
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

  /// Returns `true` if a stream frame (`HEADERS`+`CONTINUATION*` or `DATA`) can
  /// be enqueued now.
  #[inline]
  pub(crate) fn can_enqueue_stream(&self) -> bool {
    self.queued_stream_items < self.max_stream_items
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

  /// Atomically appends the phase-1 graceful shutdown `GOAWAY + PING` pair and
  /// resets [`TxEngine::shutdown_ping_transmitted`] until the entry drains.
  pub(crate) fn queue_shutdown_phase1(&mut self, goaway: &[u8], ping: &[u8]) -> Result<(), Error> {
    self.push_bytes_entry(goaway, ping, PushMeta::CTRL_SHUTDOWN_PHASE1)?;
    self.shutdown_ping_transmitted = false;
    Ok(())
  }

  /// Appends a FIFO peer-triggered control response (`SETTINGS ACK`),
  /// enforcing `max_pending_control_frames`.
  pub(crate) fn queue_control_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::CTRL_PEER)?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Inserts a peer-triggered `PING ACK` right after the locked front entry
  /// (and any prior urgent entries), ahead of queued `DATA` and `HEADERS`.
  pub(crate) fn queue_ping_ack_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::PING_ACK)?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Inserts a `WINDOW_UPDATE` for `stream_id` right after the locked front entry
  /// (and any prior urgent entries), ahead of queued `DATA` and `HEADERS`, but
  /// behind the `HEADERS` with which we open its stream.
  pub(crate) fn queue_window_update(
    &mut self,
    stream_id: StreamId,
    bytes: &[u8],
  ) -> Result<(), Error> {
    self.push_bytes_entry(bytes, &[], PushMeta::window_update(stream_id))
  }

  /// Inserts a locally initiated `RST_STREAM` for `stream_id` after the locked
  /// front entry and after any remaining queued frames of `stream_id`, ahead of
  /// other streams' `DATA`.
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
  /// HPACK dynamic-table mutation). `opens_stream` marks the block of a request
  /// of ours.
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
    if !self.can_enqueue_stream() {
      return Err(Error::WouldBlock);
    }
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
    self.items.push_back(Entry {
      kind: EntryKind::Bytes {
        data: prealloc,
        pos: 0,
      },
      stream_id,
      is_stream_item: true,
      is_data: false,
      is_headers: true,
      opens_stream,
      is_urgent: false,
      is_rst: false,
      is_window_update: false,
      payload_len: 0,
      peer_response: false,
      is_shutdown_ping: false,
      locked: false,
    });
    self.queued_stream_items = self.queued_stream_items.saturating_add(1);
    Ok(())
  }

  /// Appends one `DATA` frame from a borrowed slice, wrapping a non-empty
  /// payload in `DataBuf`.
  pub(crate) fn queue_data_slice(
    &mut self,
    stream_id: StreamId,
    payload: &[u8],
    end_stream: bool,
  ) -> Result<(), Error> {
    let header = build_data_header(stream_id, payload.len(), end_stream)?;
    let payload_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if !self.can_enqueue_stream() {
      return Err(Error::WouldBlock);
    }
    if payload.is_empty() {
      let mut data = std::vec::Vec::new();
      data
        .try_reserve_exact(FRAME_HEADER_LEN)
        .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(FRAME_HEADER_LEN, 0)))?;
      data.extend_from_slice(&header);
      self.items.push_back(Entry {
        kind: EntryKind::Bytes { data, pos: 0 },
        stream_id,
        is_stream_item: true,
        is_data: true,
        is_headers: false,
        opens_stream: false,
        is_urgent: false,
        is_rst: false,
        is_window_update: false,
        payload_len: 0,
        peer_response: false,
        is_shutdown_ping: false,
        locked: false,
      });
    } else {
      let body = crate::backend::copy_from_slice(payload);
      let body_end = body.as_ref().len();
      self.items.push_back(Entry {
        kind: EntryKind::Data {
          header,
          header_pos: 0,
          body,
          body_offset: 0,
          body_end,
        },
        stream_id,
        is_stream_item: true,
        is_data: true,
        is_headers: false,
        opens_stream: false,
        is_urgent: false,
        is_rst: false,
        is_window_update: false,
        payload_len: payload_u32,
        peer_response: false,
        is_shutdown_ping: false,
        locked: false,
      });
    }
    self.queued_stream_items = self.queued_stream_items.saturating_add(1);
    Ok(())
  }

  /// Appends one zero-copy vectored `DATA` frame backed by
  /// `body[offset..offset + len]`.
  pub(crate) fn queue_data_buf(
    &mut self,
    stream_id: StreamId,
    body: DataBuf,
    offset: usize,
    len: usize,
    end_stream: bool,
  ) -> Result<(), Error> {
    let buf_len = body.as_ref().len();
    let start = offset.min(buf_len);
    let end = start.saturating_add(len).min(buf_len);
    let clamped = end.saturating_sub(start);
    if !self.can_enqueue_stream() {
      return Err(Error::WouldBlock);
    }
    let header = build_data_header(stream_id, clamped, end_stream)?;
    let payload_u32 = u32::try_from(clamped).unwrap_or(u32::MAX);
    if clamped == 0 {
      let mut data = std::vec::Vec::new();
      data
        .try_reserve_exact(FRAME_HEADER_LEN)
        .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(FRAME_HEADER_LEN, 0)))?;
      data.extend_from_slice(&header);
      self.items.push_back(Entry {
        kind: EntryKind::Bytes { data, pos: 0 },
        stream_id,
        is_stream_item: true,
        is_data: true,
        is_headers: false,
        opens_stream: false,
        is_urgent: false,
        is_rst: false,
        is_window_update: false,
        payload_len: 0,
        peer_response: false,
        is_shutdown_ping: false,
        locked: false,
      });
    } else {
      self.items.push_back(Entry {
        kind: EntryKind::Data {
          header,
          header_pos: 0,
          body,
          body_offset: start,
          body_end: end,
        },
        stream_id,
        is_stream_item: true,
        is_data: true,
        is_headers: false,
        opens_stream: false,
        is_urgent: false,
        is_rst: false,
        is_window_update: false,
        payload_len: payload_u32,
        peer_response: false,
        is_shutdown_ping: false,
        locked: false,
      });
    }
    self.queued_stream_items = self.queued_stream_items.saturating_add(1);
    Ok(())
  }

  /// Suppresses untouched (not-yet-offered / not-yet-written) queued `DATA`
  /// frames for `stream_id` that are NOT followed by an already-committed
  /// trailing `HEADERS` block on the same stream, and returns the sum of their
  /// payload octets so the connection send window can reclaim unused credit.
  ///
  /// Preserves:
  /// - any queued `HEADERS` frames (keeping HPACK synchronized and keeping
  ///   opening `HEADERS` ahead of `RST_STREAM`);
  /// - any `DATA` preceding already-queued trailing `HEADERS` (preventing
  ///   delivery of a completed `END_STREAM` message with missing body octets);
  /// - any locked or partially transmitted front frame.
  pub(crate) fn suppress_unsent_data(&mut self, stream_id: StreamId) -> u32 {
    let mut refunded = 0u32;
    let mut seen_later_headers = false;
    for idx in (0..self.items.len()).rev() {
      let (is_hdr, drop_it) = match self.items.get(idx) {
        Some(e) if e.stream_id == stream_id => (
          e.is_headers,
          e.is_data && !seen_later_headers && e.is_untouched(),
        ),
        _ => (false, false),
      };
      if is_hdr {
        seen_later_headers = true;
      } else if drop_it && let Some(removed) = self.items.remove(idx) {
        refunded = refunded.saturating_add(removed.payload_len);
        if removed.is_stream_item {
          self.queued_stream_items = self.queued_stream_items.saturating_sub(1);
        }
      }
    }
    refunded
  }

  /// Offers the next wire transmit and locks the head entry so subsequent
  /// enqueues cannot displace it before [`TxEngine::consume_transmit`].
  pub(crate) fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
    let front = self.items.front_mut()?;
    front.locked = true;
    if front.is_shutdown_ping {
      self.shutdown_ping_transmitted = true;
    }
    front.transmit()
  }

  /// Advances the currently offered head entry by `written` bytes.
  pub(crate) fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    if written == 0 {
      return Ok(());
    }
    let Some(front) = self.items.front_mut() else {
      return Err(Error::InvalidState("no pending transmit to consume"));
    };
    if written > front.remaining() {
      return Err(Error::InvalidState(
        "consumed more bytes than offered by poll_transmit",
      ));
    }
    front.locked = true;
    let finished = front.consume(written);
    if finished && let Some(popped) = self.items.pop_front() {
      if popped.peer_response {
        self.peer_triggered_pending = self.peer_triggered_pending.saturating_sub(1);
      }
      if popped.is_shutdown_ping {
        self.shutdown_ping_transmitted = true;
      }
      if popped.is_stream_item {
        self.queued_stream_items = self.queued_stream_items.saturating_sub(1);
      }
      if popped.is_window_update {
        self.queued_window_updates = self.queued_window_updates.saturating_sub(1);
      }
    }
    Ok(())
  }

  /// Queues one control entry of `a` followed by `b`. Never answers
  /// [`Error::WouldBlock`]: only stream frames have a bound of their own here.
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
        kind: EntryKind::Bytes { data, pos: 0 },
        stream_id: meta.stream_id,
        is_stream_item: false,
        is_data: false,
        is_headers: false,
        opens_stream: false,
        is_urgent: meta.is_urgent,
        is_rst: meta.is_rst,
        is_window_update: meta.is_window_update,
        payload_len: 0,
        peer_response: meta.peer_response,
        is_shutdown_ping: meta.is_shutdown_ping,
        locked: false,
      },
    );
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
