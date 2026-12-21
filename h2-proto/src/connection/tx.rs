//! Unified ordered HTTP/2 transmission queue (`TxEngine`).
//!
//! All outbound frames (`SETTINGS`, `SETTINGS ACK`, `PING`, `PING ACK`,
//! `GOAWAY`, `RST_STREAM`, `WINDOW_UPDATE`, `PRIORITY_UPDATE`, indivisible
//! `HEADERS` + `CONTINUATION*` blocks, and zero-copy vectored `DATA` frames)
//! travel in strict FIFO order so:
//! - `SETTINGS ACK` never overtakes frames encoded under earlier peer limits
//!   (RFC 9113 §6.5.3 / RFC 7541 §4.2);
//! - `RST_STREAM` never overtakes an unsent opening `HEADERS` frame
//!   (RFC 9113 §6.4), while unsent queued `DATA` frames for a reset stream are
//!   suppressed (unless followed by already-committed trailing `HEADERS`) and
//!   their connection flow-control credit is refunded;
//! - `poll_transmit(&mut self)` locks the head entry so subsequent enqueues
//!   never redirect `consume_transmit` onto a different frame;
//! - peer-triggered control responses (`SETTINGS ACK`, `PING ACK`, `RST_STREAM`)
//!   track per-frame completion and decrement the pending counter as soon as
//!   each individual response finishes draining;
//! - phase-1 graceful shutdown tracks exact wire transmission of the shutdown
//!   `PING` entry so earlier or unsolicited `PING ACK`s cannot finish shutdown
//!   prematurely.

use crate::{
  FRAME_HEADER_LEN,
  error::{BufferTooSmallDetail, Error, FrameError, H2Error},
  event::Transmit,
  frame::{Flags, FrameHeader, FrameType, encode_header},
  stream_id::StreamId,
};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use crate::backend::DataBuf;

/// Maximum number of queued frame entries in a bare `no_std` transmit ring.
const BARE_RING_CAP: usize = 64;

/// Minimum bare transmit buffer size (holds client preface + initial settings
/// or any control response such as `PING ACK` / `GOAWAY`).
pub(crate) const MIN_BARE_TX_BUF_LEN: usize = 128;

#[derive(Debug, Copy, Clone)]
struct BareEntry {
  len: usize,
  stream_id: StreamId,
  is_data: bool,
  is_headers: bool,
  payload_len: u32,
  peer_response: bool,
  is_shutdown_ping: bool,
  suppressed: bool,
  locked: bool,
}

impl BareEntry {
  const EMPTY: Self = Self {
    len: 0,
    stream_id: StreamId::ZERO,
    is_data: false,
    is_headers: false,
    payload_len: 0,
    peer_response: false,
    is_shutdown_ping: false,
    suppressed: false,
    locked: false,
  };
}

#[derive(Debug)]
struct BareTxState<'a> {
  buf: &'a mut [u8],
  read: usize,
  write: usize,
  entries: [BareEntry; BARE_RING_CAP],
  head: usize,
  count: usize,
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug)]
enum HeapItemKind {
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

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug)]
struct HeapEntry {
  kind: HeapItemKind,
  stream_id: StreamId,
  is_stream_item: bool,
  is_data: bool,
  is_headers: bool,
  payload_len: u32,
  peer_response: bool,
  is_shutdown_ping: bool,
  locked: bool,
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
impl HeapEntry {
  fn transmit(&self) -> Option<Transmit<'_>> {
    match &self.kind {
      HeapItemKind::Bytes { data, pos } => {
        let rest = data.get(*pos..)?;
        if rest.is_empty() {
          None
        } else {
          Some(Transmit::new(rest))
        }
      }
      HeapItemKind::Data {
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
      HeapItemKind::Bytes { data, pos } => data.len().saturating_sub(*pos),
      HeapItemKind::Data {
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
      HeapItemKind::Bytes { pos, .. } => *pos == 0,
      HeapItemKind::Data { header_pos, .. } => *header_pos == 0,
    }
  }

  fn consume(&mut self, mut n: usize) -> bool {
    match &mut self.kind {
      HeapItemKind::Bytes { data, pos } => {
        *pos = pos.saturating_add(n).min(data.len());
        *pos >= data.len()
      }
      HeapItemKind::Data {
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

#[derive(Debug)]
enum Inner<'a> {
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Bare(std::boxed::Box<BareTxState<'a>>),
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  Bare(BareTxState<'a>),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap {
    items: std::collections::VecDeque<HeapEntry>,
    queued_stream_items: usize,
    max_stream_items: usize,
  },
}

#[derive(Debug, Copy, Clone)]
struct PushMeta {
  stream_id: StreamId,
  is_stream_item: bool,
  is_data: bool,
  is_headers: bool,
  payload_len: u32,
  peer_response: bool,
  is_shutdown_ping: bool,
}

impl PushMeta {
  const CTRL_LOCAL: Self = Self {
    stream_id: StreamId::ZERO,
    is_stream_item: false,
    is_data: false,
    is_headers: false,
    payload_len: 0,
    peer_response: false,
    is_shutdown_ping: false,
  };

  const CTRL_SHUTDOWN_PHASE1: Self = Self {
    stream_id: StreamId::ZERO,
    is_stream_item: false,
    is_data: false,
    is_headers: false,
    payload_len: 0,
    peer_response: false,
    is_shutdown_ping: true,
  };

  const CTRL_PEER: Self = Self {
    stream_id: StreamId::ZERO,
    is_stream_item: false,
    is_data: false,
    is_headers: false,
    payload_len: 0,
    peer_response: true,
    is_shutdown_ping: false,
  };
}

/// Ordered HTTP/2 transmit scheduler supporting both bare `no_std` fixed
/// buffers and heap vectored `DATA` transmits.
#[derive(Debug)]
pub(crate) struct TxEngine<'a> {
  inner: Inner<'a>,
  peer_triggered_pending: u32,
  max_pending_ctrl: u32,
  shutdown_ping_transmitted: bool,
}

impl<'a> TxEngine<'a> {
  #[inline]
  pub(crate) fn bare(tx_buf: &'a mut [u8], max_pending_ctrl: u32) -> Self {
    let state = BareTxState {
      buf: tx_buf,
      read: 0,
      write: 0,
      entries: [BareEntry::EMPTY; BARE_RING_CAP],
      head: 0,
      count: 0,
    };
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    let inner = Inner::Bare(std::boxed::Box::new(state));
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    let inner = Inner::Bare(state);
    Self {
      inner,
      peer_triggered_pending: 0,
      max_pending_ctrl,
      shutdown_ping_transmitted: false,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn heap(max_outbound_frames: usize, max_pending_ctrl: u32) -> Self {
    Self {
      inner: Inner::Heap {
        items: std::collections::VecDeque::new(),
        queued_stream_items: 0,
        max_stream_items: max_outbound_frames.max(1),
      },
      peer_triggered_pending: 0,
      max_pending_ctrl,
      shutdown_ping_transmitted: false,
    }
  }

  /// Returns the total byte capacity of the bare TX buffer (`Some(len)`), or
  /// `None` for heap transmit engines.
  #[inline]
  pub(crate) fn bare_max_frame_bytes(&self) -> Option<usize> {
    match &self.inner {
      Inner::Bare(state) => Some(state.buf.len()),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap { .. } => None,
    }
  }

  /// Returns `true` once the phase-1 graceful shutdown `GOAWAY + PING` entry
  /// has finished draining via [`TxEngine::consume_transmit`].
  #[inline]
  pub(crate) const fn shutdown_ping_transmitted(&self) -> bool {
    self.shutdown_ping_transmitted
  }

  /// Returns `true` if a control frame of `bytes` octets can be enqueued now.
  #[inline]
  pub(crate) fn can_enqueue_control(&self, bytes: usize) -> bool {
    match &self.inner {
      Inner::Bare(state) => {
        let s: &BareTxState<'_> = state;
        if s.count >= BARE_RING_CAP {
          return false;
        }
        let used = s.write.saturating_sub(s.read);
        s.buf.len().saturating_sub(used) >= bytes
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap { .. } => {
        let _ = bytes;
        true
      }
    }
  }

  /// Returns `true` if a stream frame (`HEADERS`+`CONTINUATION*` or `DATA`) of
  /// up to `max_bytes` can be enqueued now.
  #[inline]
  pub(crate) fn can_enqueue_stream(&self, max_bytes: usize) -> bool {
    match &self.inner {
      Inner::Bare(state) => {
        let s: &BareTxState<'_> = state;
        if s.count >= BARE_RING_CAP {
          return false;
        }
        let used = s.write.saturating_sub(s.read);
        s.buf.len().saturating_sub(used) >= max_bytes
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap {
        queued_stream_items,
        max_stream_items,
        ..
      } => {
        let _ = max_bytes;
        *queued_stream_items < *max_stream_items
      }
    }
  }

  /// Checks whether a peer-triggered control response of `bytes` octets can be
  /// queued: returns `Err(H2Error::EnhanceYourCalm)` if the pending-response
  /// flood cap is reached, `Ok(false)` if bare buffer space is temporarily
  /// exhausted, or `Ok(true)` if space is available.
  #[inline]
  pub(crate) fn check_peer_response_capacity(&self, bytes: usize) -> Result<bool, H2Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(H2Error::EnhanceYourCalm);
    }
    Ok(self.can_enqueue_control(bytes))
  }

  /// Appends a locally initiated control frame.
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

  /// Appends a peer-triggered control response (`SETTINGS ACK`, `PING ACK`,
  /// `RST_STREAM`), enforcing `max_pending_control_frames`.
  pub(crate) fn queue_control_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_pending >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.push_bytes_entry(bytes, &[], PushMeta::CTRL_PEER)?;
    self.peer_triggered_pending = self.peer_triggered_pending.saturating_add(1);
    Ok(())
  }

  /// Enqueues an indivisible `HEADERS` + `CONTINUATION*` frame sequence into
  /// bare storage.
  pub(crate) fn queue_header_block_bare(
    &mut self,
    stream_id: StreamId,
    encoded_block: &[u8],
    end_stream: bool,
    peer_max_frame_size: u32,
  ) -> Result<(), Error> {
    let max_frag = usize::try_from(peer_max_frame_size)
      .unwrap_or(16_384)
      .max(1);
    let total_len = framed_header_block_len(encoded_block.len(), max_frag)?;
    match &mut self.inner {
      Inner::Bare(state) => {
        let s: &mut BareTxState<'_> = state;
        if total_len > s.buf.len() {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total_len,
            s.buf.len(),
          )));
        }
        if s.count >= BARE_RING_CAP {
          return Err(Error::WouldBlock);
        }
        compact_bare(s.buf, &mut s.read, &mut s.write, total_len);
        let avail = s.buf.len().saturating_sub(s.write);
        if avail < total_len {
          return Err(Error::WouldBlock);
        }
        let dst = s
          .buf
          .get_mut(s.write..s.write.saturating_add(total_len))
          .ok_or(Error::WouldBlock)?;
        let written =
          write_header_block_frames(stream_id, encoded_block, end_stream, max_frag, dst)?;
        let tail = ring_index(s.head, s.count, BARE_RING_CAP);
        if let Some(slot) = s.entries.get_mut(tail) {
          *slot = BareEntry {
            len: written,
            stream_id,
            is_data: false,
            is_headers: true,
            payload_len: 0,
            peer_response: false,
            is_shutdown_ping: false,
            suppressed: false,
            locked: false,
          };
        }
        s.write = s.write.saturating_add(written);
        s.count = s.count.saturating_add(1);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap { .. } => Err(Error::InvalidState(
        "queue_header_block_bare called on heap transmit engine",
      )),
    }
  }

  /// Enqueues an indivisible `HEADERS` + `CONTINUATION*` sequence using a
  /// caller-preallocated `Vec<u8>` (so enqueueing cannot fail allocation after
  /// HPACK dynamic-table mutation).
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  pub(crate) fn queue_header_block_preallocated(
    &mut self,
    stream_id: StreamId,
    encoded_block: &[u8],
    end_stream: bool,
    peer_max_frame_size: u32,
    mut prealloc: std::vec::Vec<u8>,
  ) -> Result<(), Error> {
    let max_frag = usize::try_from(peer_max_frame_size)
      .unwrap_or(16_384)
      .max(1);
    let total_len = framed_header_block_len(encoded_block.len(), max_frag)?;
    match &mut self.inner {
      Inner::Heap {
        items,
        queued_stream_items,
        max_stream_items,
      } => {
        if *queued_stream_items >= *max_stream_items {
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
        items.push_back(HeapEntry {
          kind: HeapItemKind::Bytes {
            data: prealloc,
            pos: 0,
          },
          stream_id,
          is_stream_item: true,
          is_data: false,
          is_headers: true,
          payload_len: 0,
          peer_response: false,
          is_shutdown_ping: false,
          locked: false,
        });
        *queued_stream_items = queued_stream_items.saturating_add(1);
        Ok(())
      }
      Inner::Bare(_) => {
        self.queue_header_block_bare(stream_id, encoded_block, end_stream, peer_max_frame_size)
      }
    }
  }

  /// Appends one `DATA` frame from a borrowed slice (bare copies into the
  /// unified TX buffer; heap wraps non-empty payloads in `DataBuf`).
  pub(crate) fn queue_data_slice(
    &mut self,
    stream_id: StreamId,
    payload: &[u8],
    end_stream: bool,
  ) -> Result<(), Error> {
    let header = build_data_header(stream_id, payload.len(), end_stream)?;
    let payload_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    match &mut self.inner {
      Inner::Bare(_) => self.push_bytes_entry(
        &header,
        payload,
        PushMeta {
          stream_id,
          is_stream_item: true,
          is_data: true,
          is_headers: false,
          payload_len: payload_u32,
          peer_response: false,
          is_shutdown_ping: false,
        },
      ),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap {
        items,
        queued_stream_items,
        max_stream_items,
      } => {
        if *queued_stream_items >= *max_stream_items {
          return Err(Error::WouldBlock);
        }
        if payload.is_empty() {
          let mut data = std::vec::Vec::new();
          data
            .try_reserve_exact(FRAME_HEADER_LEN)
            .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(FRAME_HEADER_LEN, 0)))?;
          data.extend_from_slice(&header);
          items.push_back(HeapEntry {
            kind: HeapItemKind::Bytes { data, pos: 0 },
            stream_id,
            is_stream_item: true,
            is_data: true,
            is_headers: false,
            payload_len: 0,
            peer_response: false,
            is_shutdown_ping: false,
            locked: false,
          });
        } else {
          let body = crate::backend::copy_from_slice(payload);
          let body_end = body.as_ref().len();
          items.push_back(HeapEntry {
            kind: HeapItemKind::Data {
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
            payload_len: payload_u32,
            peer_response: false,
            is_shutdown_ping: false,
            locked: false,
          });
        }
        *queued_stream_items = queued_stream_items.saturating_add(1);
        Ok(())
      }
    }
  }

  /// Appends one zero-copy vectored `DATA` frame backed by `body[..len]`.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  pub(crate) fn queue_data_buf(
    &mut self,
    stream_id: StreamId,
    body: DataBuf,
    len: usize,
    end_stream: bool,
  ) -> Result<(), Error> {
    let clamped = len.min(body.as_ref().len());
    match &mut self.inner {
      Inner::Bare(_) => {
        let slice = body.as_ref().get(..clamped).unwrap_or(&[]);
        self.queue_data_slice(stream_id, slice, end_stream)
      }
      Inner::Heap {
        items,
        queued_stream_items,
        max_stream_items,
      } => {
        if *queued_stream_items >= *max_stream_items {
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
          items.push_back(HeapEntry {
            kind: HeapItemKind::Bytes { data, pos: 0 },
            stream_id,
            is_stream_item: true,
            is_data: true,
            is_headers: false,
            payload_len: 0,
            peer_response: false,
            is_shutdown_ping: false,
            locked: false,
          });
        } else {
          items.push_back(HeapEntry {
            kind: HeapItemKind::Data {
              header,
              header_pos: 0,
              body,
              body_offset: 0,
              body_end: clamped,
            },
            stream_id,
            is_stream_item: true,
            is_data: true,
            is_headers: false,
            payload_len: payload_u32,
            peer_response: false,
            is_shutdown_ping: false,
            locked: false,
          });
        }
        *queued_stream_items = queued_stream_items.saturating_add(1);
        Ok(())
      }
    }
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
    match &mut self.inner {
      Inner::Bare(state) => {
        let s: &mut BareTxState<'_> = state;
        let mut seen_later_headers = false;
        for offset in (0..s.count).rev() {
          let idx = ring_index(s.head, offset, BARE_RING_CAP);
          if let Some(entry) = s.entries.get_mut(idx)
            && entry.stream_id == stream_id
          {
            if entry.is_headers {
              seen_later_headers = true;
            } else if entry.is_data && !seen_later_headers && !entry.locked && !entry.suppressed {
              entry.suppressed = true;
              refunded = refunded.saturating_add(entry.payload_len);
            }
          }
        }
        skip_suppressed_bare_front(
          &mut s.read,
          &mut s.write,
          &mut s.entries,
          &mut s.head,
          &mut s.count,
        );
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap {
        items,
        queued_stream_items,
        ..
      } => {
        let mut seen_later_headers = false;
        for idx in (0..items.len()).rev() {
          let (is_hdr, drop_it) = match items.get(idx) {
            Some(e) if e.stream_id == stream_id => (
              e.is_headers,
              e.is_data && !seen_later_headers && e.is_untouched(),
            ),
            _ => (false, false),
          };
          if is_hdr {
            seen_later_headers = true;
          } else if drop_it && let Some(removed) = items.remove(idx) {
            refunded = refunded.saturating_add(removed.payload_len);
            if removed.is_stream_item {
              *queued_stream_items = queued_stream_items.saturating_sub(1);
            }
          }
        }
      }
    }
    refunded
  }

  /// Offers the next wire transmit and locks the head entry so subsequent
  /// enqueues cannot displace it before [`TxEngine::consume_transmit`].
  pub(crate) fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
    match &mut self.inner {
      Inner::Bare(state) => {
        let s: &mut BareTxState<'_> = state;
        skip_suppressed_bare_front(
          &mut s.read,
          &mut s.write,
          &mut s.entries,
          &mut s.head,
          &mut s.count,
        );
        if s.count == 0 {
          return None;
        }
        let entry = s.entries.get_mut(s.head)?;
        entry.locked = true;
        let end = s.read.saturating_add(entry.len).min(s.write);
        let slice = s.buf.get(s.read..end)?;
        if slice.is_empty() {
          None
        } else {
          Some(Transmit::new(slice))
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap { items, .. } => {
        let front = items.front_mut()?;
        front.locked = true;
        front.transmit()
      }
    }
  }

  /// Advances the currently offered head entry by `written` bytes.
  pub(crate) fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    if written == 0 {
      return Ok(());
    }
    match &mut self.inner {
      Inner::Bare(state) => {
        let s: &mut BareTxState<'_> = state;
        skip_suppressed_bare_front(
          &mut s.read,
          &mut s.write,
          &mut s.entries,
          &mut s.head,
          &mut s.count,
        );
        if s.count == 0 {
          return Err(Error::InvalidState("no pending transmit to consume"));
        }
        let Some(entry) = s.entries.get_mut(s.head) else {
          return Err(Error::InvalidState("no pending transmit to consume"));
        };
        if written > entry.len {
          return Err(Error::InvalidState(
            "consumed more bytes than offered by poll_transmit",
          ));
        }
        entry.locked = true;
        s.read = s.read.saturating_add(written).min(s.write);
        entry.len = entry.len.saturating_sub(written);
        if entry.len == 0 {
          let was_peer = entry.peer_response;
          let was_shutdown_ping = entry.is_shutdown_ping;
          *entry = BareEntry::EMPTY;
          s.head = ring_index(s.head, 1, BARE_RING_CAP);
          s.count = s.count.saturating_sub(1);
          if was_peer {
            self.peer_triggered_pending = self.peer_triggered_pending.saturating_sub(1);
          }
          if was_shutdown_ping {
            self.shutdown_ping_transmitted = true;
          }
          skip_suppressed_bare_front(
            &mut s.read,
            &mut s.write,
            &mut s.entries,
            &mut s.head,
            &mut s.count,
          );
        }
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap {
        items,
        queued_stream_items,
        ..
      } => {
        let Some(front) = items.front_mut() else {
          return Err(Error::InvalidState("no pending transmit to consume"));
        };
        if written > front.remaining() {
          return Err(Error::InvalidState(
            "consumed more bytes than offered by poll_transmit",
          ));
        }
        front.locked = true;
        let finished = front.consume(written);
        if finished && let Some(popped) = items.pop_front() {
          if popped.peer_response {
            self.peer_triggered_pending = self.peer_triggered_pending.saturating_sub(1);
          }
          if popped.is_shutdown_ping {
            self.shutdown_ping_transmitted = true;
          }
          if popped.is_stream_item {
            *queued_stream_items = queued_stream_items.saturating_sub(1);
          }
        }
        Ok(())
      }
    }
  }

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
    match &mut self.inner {
      Inner::Bare(state) => {
        let s: &mut BareTxState<'_> = state;
        skip_suppressed_bare_front(
          &mut s.read,
          &mut s.write,
          &mut s.entries,
          &mut s.head,
          &mut s.count,
        );
        if total > s.buf.len() {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total,
            s.buf.len(),
          )));
        }
        if s.count >= BARE_RING_CAP {
          return Err(if meta.is_stream_item {
            Error::WouldBlock
          } else {
            Error::BufferTooSmall(BufferTooSmallDetail::new(total, 0))
          });
        }
        compact_bare(s.buf, &mut s.read, &mut s.write, total);
        let have = s.buf.len().saturating_sub(s.write);
        if have < total {
          return Err(if meta.is_stream_item {
            Error::WouldBlock
          } else {
            Error::BufferTooSmall(BufferTooSmallDetail::new(total, have))
          });
        }
        let Some(rest) = s.buf.get_mut(s.write..) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(total, 0)));
        };
        let Some((dst_a, rest)) = rest.split_at_mut_checked(a.len()) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total, have,
          )));
        };
        let Some((dst_b, _)) = rest.split_at_mut_checked(b.len()) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total, have,
          )));
        };
        dst_a.copy_from_slice(a);
        dst_b.copy_from_slice(b);
        let tail = ring_index(s.head, s.count, BARE_RING_CAP);
        if let Some(slot) = s.entries.get_mut(tail) {
          *slot = BareEntry {
            len: total,
            stream_id: meta.stream_id,
            is_data: meta.is_data,
            is_headers: meta.is_headers,
            payload_len: meta.payload_len,
            peer_response: meta.peer_response,
            is_shutdown_ping: meta.is_shutdown_ping,
            suppressed: false,
            locked: false,
          };
        }
        s.write = s.write.saturating_add(total);
        s.count = s.count.saturating_add(1);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Inner::Heap {
        items,
        queued_stream_items,
        max_stream_items,
      } => {
        if meta.is_stream_item && *queued_stream_items >= *max_stream_items {
          return Err(Error::WouldBlock);
        }
        let mut data = std::vec::Vec::new();
        data
          .try_reserve_exact(total)
          .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(total, 0)))?;
        data.extend_from_slice(a);
        data.extend_from_slice(b);
        items.push_back(HeapEntry {
          kind: HeapItemKind::Bytes { data, pos: 0 },
          stream_id: meta.stream_id,
          is_stream_item: meta.is_stream_item,
          is_data: meta.is_data,
          is_headers: meta.is_headers,
          payload_len: meta.payload_len,
          peer_response: meta.peer_response,
          is_shutdown_ping: meta.is_shutdown_ping,
          locked: false,
        });
        if meta.is_stream_item {
          *queued_stream_items = queued_stream_items.saturating_add(1);
        }
        Ok(())
      }
    }
  }
}

#[inline]
fn compact_bare(buf: &mut [u8], read: &mut usize, write: &mut usize, needed: usize) {
  if *read == *write {
    *read = 0;
    *write = 0;
    return;
  }
  let tail = buf.len().saturating_sub(*write);
  if tail < needed && *read > 0 {
    let active = write.saturating_sub(*read);
    buf.copy_within(*read..*write, 0);
    *read = 0;
    *write = active;
  }
}

fn skip_suppressed_bare_front(
  read: &mut usize,
  write: &mut usize,
  entries: &mut [BareEntry; BARE_RING_CAP],
  head: &mut usize,
  count: &mut usize,
) {
  while *count > 0 {
    let Some(entry) = entries.get_mut(*head) else {
      break;
    };
    if !entry.suppressed {
      break;
    }
    *read = read.saturating_add(entry.len).min(*write);
    *entry = BareEntry::EMPTY;
    *head = ring_index(*head, 1, BARE_RING_CAP);
    *count = count.saturating_sub(1);
  }
  if *count == 0 || *read == *write {
    *read = 0;
    *write = 0;
  }
}

#[inline]
const fn ring_index(head: usize, offset: usize, cap: usize) -> usize {
  let sum = head.saturating_add(offset);
  if sum >= cap {
    sum.saturating_sub(cap)
  } else {
    sum
  }
}

#[inline]
fn build_data_header(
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
