//! Outbound HTTP/2 transmission scheduler: high-priority control frames
//! (`SETTINGS`, `PING`, `GOAWAY`, `RST_STREAM`, `WINDOW_UPDATE`,
//! `PRIORITY_UPDATE`) prioritized ahead of stream frames (`HEADERS` +
//! `CONTINUATION*`, `DATA`) with indivisible frame boundaries and zero-copy
//! vectored `DATA` delivery on heap tiers.

use crate::{
  FRAME_HEADER_LEN,
  error::{BufferTooSmallDetail, Error, FrameError, H2Error},
  event::Transmit,
  frame::{Flags, FrameHeader, FrameType, encode_header},
  stream_id::StreamId,
};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use crate::backend::DataBuf;

/// Maximum number of indivisible stream frame entries buffered simultaneously
/// in a bare `no_std` transmit slice.
const BARE_STREAM_RING_CAP: usize = 32;

/// Tracks which transmit lane currently owns an in-flight partial write so a
/// control frame can never be interleaved mid-frame or between `HEADERS` and
/// `CONTINUATION` frames (RFC 9113 §6.10).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ActiveLane {
  None,
  Ctrl { remaining: usize },
  Stream,
}

#[derive(Debug)]
enum CtrlBuf<'a> {
  Bare {
    buf: &'a mut [u8],
    read: usize,
    write: usize,
  },
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap { buf: std::vec::Vec<u8>, read: usize },
}

impl<'a> CtrlBuf<'a> {
  #[inline]
  const fn bare(buf: &'a mut [u8]) -> Self {
    Self::Bare {
      buf,
      read: 0,
      write: 0,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn heap() -> Self {
    Self::Heap {
      buf: std::vec::Vec::new(),
      read: 0,
    }
  }

  #[inline]
  fn unread(&self) -> &[u8] {
    match self {
      Self::Bare { buf, read, write } => buf.get(*read..*write).unwrap_or(&[]),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { buf, read } => buf.get(*read..).unwrap_or(&[]),
    }
  }

  #[inline]
  fn len(&self) -> usize {
    self.unread().len()
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.len() == 0
  }

  fn compact_if_needed(&mut self, needed: usize) {
    match self {
      Self::Bare { buf, read, write } => {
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
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { buf, read } => {
        if *read >= buf.len() {
          buf.clear();
          *read = 0;
          return;
        }
        if *read > 0 && (*read >= 4096 || buf.capacity().saturating_sub(buf.len()) < needed) {
          let active = buf.len().saturating_sub(*read);
          buf.copy_within(*read.., 0);
          buf.truncate(active);
          *read = 0;
        }
      }
    }
  }

  fn push_pair(&mut self, a: &[u8], b: &[u8]) -> Result<(), Error> {
    let Some(total) = a.len().checked_add(b.len()) else {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        usize::MAX,
        0,
      )));
    };
    if total == 0 {
      return Ok(());
    }
    self.compact_if_needed(total);
    match self {
      Self::Bare { buf, write, .. } => {
        let have = buf.len().saturating_sub(*write);
        if have < total {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total, have,
          )));
        }
        let Some(rest) = buf.get_mut(*write..) else {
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
        *write = write.saturating_add(total);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { buf, .. } => {
        let cap = buf.capacity();
        if buf.try_reserve(total).is_err() {
          buf
            .try_reserve_exact(total)
            .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(total, cap)))?;
        }
        buf.extend_from_slice(a);
        buf.extend_from_slice(b);
        Ok(())
      }
    }
  }

  fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() {
      return Ok(());
    }
    self.compact_if_needed(bytes.len());
    match self {
      Self::Bare { buf, read, write } => {
        let _ = read;
        let have = buf.len().saturating_sub(*write);
        let Some(rest) = buf.get_mut(*write..) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            bytes.len(),
            0,
          )));
        };
        let Some((dst, _)) = rest.split_at_mut_checked(bytes.len()) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            bytes.len(),
            have,
          )));
        };
        dst.copy_from_slice(bytes);
        *write = write.saturating_add(bytes.len());
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { buf, .. } => {
        let cap = buf.capacity();
        if buf.try_reserve(bytes.len()).is_err() {
          buf
            .try_reserve_exact(bytes.len())
            .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(bytes.len(), cap)))?;
        }
        buf.extend_from_slice(bytes);
        Ok(())
      }
    }
  }

  fn consume(&mut self, n: usize) {
    match self {
      Self::Bare { read, write, .. } => {
        *read = read.saturating_add(n).min(*write);
        if *read == *write {
          *read = 0;
          *write = 0;
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { buf, read } => {
        *read = read.saturating_add(n).min(buf.len());
        if *read >= buf.len() {
          buf.clear();
          *read = 0;
        }
      }
    }
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[derive(Debug)]
enum HeapStreamItem {
  /// Indivisible serialized frame(s) — e.g. a complete `HEADERS` +
  /// `CONTINUATION*` sequence or an empty `DATA(END_STREAM)` frame.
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
impl HeapStreamItem {
  fn transmit(&self) -> Option<Transmit<'_>> {
    match self {
      Self::Bytes { data, pos } => {
        let rest = data.get(*pos..)?;
        if rest.is_empty() {
          None
        } else {
          Some(Transmit::new(rest))
        }
      }
      Self::Data {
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
    match self {
      Self::Bytes { data, pos } => data.len().saturating_sub(*pos),
      Self::Data {
        header_pos,
        body_offset,
        body_end,
        ..
      } => FRAME_HEADER_LEN
        .saturating_sub(*header_pos)
        .saturating_add(body_end.saturating_sub(*body_offset)),
    }
  }

  fn consume(&mut self, mut n: usize) -> bool {
    match self {
      Self::Bytes { data, pos } => {
        *pos = pos.saturating_add(n).min(data.len());
        *pos >= data.len()
      }
      Self::Data {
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
enum StreamQueue<'a> {
  Bare {
    buf: &'a mut [u8],
    read: usize,
    write: usize,
    item_lens: [usize; BARE_STREAM_RING_CAP],
    item_head: usize,
    item_count: usize,
  },
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap {
    items: std::collections::VecDeque<HeapStreamItem>,
    max_items: usize,
  },
}

impl<'a> StreamQueue<'a> {
  #[inline]
  const fn bare(buf: &'a mut [u8]) -> Self {
    Self::Bare {
      buf,
      read: 0,
      write: 0,
      item_lens: [0; BARE_STREAM_RING_CAP],
      item_head: 0,
      item_count: 0,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  fn heap(max_items: usize) -> Self {
    Self::Heap {
      items: std::collections::VecDeque::new(),
      max_items: max_items.max(1),
    }
  }

  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Bare { item_count, .. } => *item_count == 0,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, .. } => items.is_empty(),
    }
  }

  /// Checks whether one indivisible stream item of up to `max_bytes` can be
  /// enqueued right now without failing after HPACK/stream state mutation.
  fn can_enqueue(&self, max_bytes: usize) -> bool {
    match self {
      Self::Bare {
        buf,
        read,
        write,
        item_count,
        ..
      } => {
        if *item_count >= BARE_STREAM_RING_CAP {
          return false;
        }
        let used = write.saturating_sub(*read);
        buf.len().saturating_sub(used) >= max_bytes
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, max_items } => {
        let _ = max_bytes;
        items.len() < *max_items
      }
    }
  }

  fn head_transmit(&self) -> Option<Transmit<'_>> {
    match self {
      Self::Bare {
        buf,
        read,
        write,
        item_lens,
        item_head,
        item_count,
      } => {
        if *item_count == 0 {
          return None;
        }
        let item_len = *item_lens.get(*item_head)?;
        let end = read.saturating_add(item_len).min(*write);
        let slice = buf.get(*read..end)?;
        if slice.is_empty() {
          None
        } else {
          Some(Transmit::new(slice))
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, .. } => items.front().and_then(HeapStreamItem::transmit),
    }
  }

  fn head_remaining(&self) -> usize {
    match self {
      Self::Bare {
        item_lens,
        item_head,
        item_count,
        ..
      } => {
        if *item_count == 0 {
          0
        } else {
          item_lens.get(*item_head).copied().unwrap_or(0)
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, .. } => items.front().map_or(0, HeapStreamItem::remaining),
    }
  }

  fn consume_head(&mut self, n: usize) -> bool {
    match self {
      Self::Bare {
        read,
        write,
        item_lens,
        item_head,
        item_count,
        ..
      } => {
        if *item_count == 0 {
          return true;
        }
        let Some(slot) = item_lens.get_mut(*item_head) else {
          return true;
        };
        let take = n.min(*slot);
        *read = read.saturating_add(take).min(*write);
        *slot = slot.saturating_sub(take);
        if *slot == 0 {
          let next_head = item_head.saturating_add(1);
          *item_head = if next_head >= BARE_STREAM_RING_CAP {
            0
          } else {
            next_head
          };
          *item_count = item_count.saturating_sub(1);
          if *item_count == 0 || *read == *write {
            *read = 0;
            *write = 0;
          }
          true
        } else {
          false
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, .. } => {
        let Some(front) = items.front_mut() else {
          return true;
        };
        let finished = front.consume(n);
        if finished {
          let _ = items.pop_front();
        }
        finished
      }
    }
  }

  /// Appends a complete `HEADERS` + `CONTINUATION*` wire sequence split at
  /// `peer_max_frame_size` as one indivisible stream transmit item.
  fn push_header_block(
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
    match self {
      Self::Bare {
        buf,
        read,
        write,
        item_lens,
        item_head,
        item_count,
      } => {
        if *item_count >= BARE_STREAM_RING_CAP {
          return Err(Error::WouldBlock);
        }
        if *read == *write {
          *read = 0;
          *write = 0;
        } else if buf.len().saturating_sub(*write) < total_len && *read > 0 {
          let active = write.saturating_sub(*read);
          buf.copy_within(*read..*write, 0);
          *read = 0;
          *write = active;
        }
        let avail = buf.len().saturating_sub(*write);
        if avail < total_len {
          return Err(Error::WouldBlock);
        }
        let dst = buf
          .get_mut(*write..write.saturating_add(total_len))
          .ok_or(Error::WouldBlock)?;
        let written =
          write_header_block_frames(stream_id, encoded_block, end_stream, max_frag, dst)?;
        let tail_idx = ring_index(*item_head, *item_count, BARE_STREAM_RING_CAP);
        if let Some(slot) = item_lens.get_mut(tail_idx) {
          *slot = written;
        }
        *write = write.saturating_add(written);
        *item_count = item_count.saturating_add(1);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, max_items } => {
        if items.len() >= *max_items {
          return Err(Error::WouldBlock);
        }
        let mut data = std::vec::Vec::new();
        data
          .try_reserve_exact(total_len)
          .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(total_len, 0)))?;
        data.resize(total_len, 0);
        let written = write_header_block_frames(
          stream_id,
          encoded_block,
          end_stream,
          max_frag,
          data.as_mut_slice(),
        )?;
        data.truncate(written);
        items.push_back(HeapStreamItem::Bytes { data, pos: 0 });
        Ok(())
      }
    }
  }

  /// Appends one `DATA` frame from a borrowed slice (bare copies into the
  /// stream TX buffer; heap wraps into a `DataBuf`).
  fn push_data_slice(
    &mut self,
    stream_id: StreamId,
    payload: &[u8],
    end_stream: bool,
  ) -> Result<(), Error> {
    let header = build_data_header(stream_id, payload.len(), end_stream)?;
    let total_len = FRAME_HEADER_LEN
      .checked_add(payload.len())
      .ok_or(Error::Protocol(H2Error::FrameSizeError))?;
    match self {
      Self::Bare {
        buf,
        read,
        write,
        item_lens,
        item_head,
        item_count,
      } => {
        if *item_count >= BARE_STREAM_RING_CAP {
          return Err(Error::WouldBlock);
        }
        if *read == *write {
          *read = 0;
          *write = 0;
        } else if buf.len().saturating_sub(*write) < total_len && *read > 0 {
          let active = write.saturating_sub(*read);
          buf.copy_within(*read..*write, 0);
          *read = 0;
          *write = active;
        }
        let avail = buf.len().saturating_sub(*write);
        if avail < total_len {
          return Err(Error::WouldBlock);
        }
        let dst = buf
          .get_mut(*write..write.saturating_add(total_len))
          .ok_or(Error::WouldBlock)?;
        let (hdr_dst, body_dst) = dst
          .split_at_mut_checked(FRAME_HEADER_LEN)
          .ok_or(Error::WouldBlock)?;
        hdr_dst.copy_from_slice(&header);
        body_dst.copy_from_slice(payload);
        let tail_idx = ring_index(*item_head, *item_count, BARE_STREAM_RING_CAP);
        if let Some(slot) = item_lens.get_mut(tail_idx) {
          *slot = total_len;
        }
        *write = write.saturating_add(total_len);
        *item_count = item_count.saturating_add(1);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap { items, max_items } => {
        if items.len() >= *max_items {
          return Err(Error::WouldBlock);
        }
        if payload.is_empty() {
          let mut data = std::vec::Vec::new();
          data
            .try_reserve_exact(FRAME_HEADER_LEN)
            .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(FRAME_HEADER_LEN, 0)))?;
          data.extend_from_slice(&header);
          items.push_back(HeapStreamItem::Bytes { data, pos: 0 });
        } else {
          let body = crate::backend::copy_from_slice(payload);
          let body_end = body.as_ref().len();
          items.push_back(HeapStreamItem::Data {
            header,
            header_pos: 0,
            body,
            body_offset: 0,
            body_end,
          });
        }
        Ok(())
      }
    }
  }

  /// Appends one zero-copy vectored `DATA` frame backed by `body[..len]` on
  /// heap tiers.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn push_data_buf(
    &mut self,
    stream_id: StreamId,
    body: DataBuf,
    len: usize,
    end_stream: bool,
  ) -> Result<(), Error> {
    let clamped = len.min(body.as_ref().len());
    match self {
      Self::Bare { .. } => {
        let slice = body.as_ref().get(..clamped).unwrap_or(&[]);
        self.push_data_slice(stream_id, slice, end_stream)
      }
      Self::Heap { items, max_items } => {
        if items.len() >= *max_items {
          return Err(Error::WouldBlock);
        }
        let header = build_data_header(stream_id, clamped, end_stream)?;
        if clamped == 0 {
          let mut data = std::vec::Vec::new();
          data
            .try_reserve_exact(FRAME_HEADER_LEN)
            .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(FRAME_HEADER_LEN, 0)))?;
          data.extend_from_slice(&header);
          items.push_back(HeapStreamItem::Bytes { data, pos: 0 });
        } else {
          items.push_back(HeapStreamItem::Data {
            header,
            header_pos: 0,
            body,
            body_offset: 0,
            body_end: clamped,
          });
        }
        Ok(())
      }
    }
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
        dst.len(),
      )))?;
    let n = encode_header(hdr, hdr_dst).map_err(frame_err_to_conn_err)?;
    return Ok(n);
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
          body_end,
          dst.len(),
        )))?;
    let _ = encode_header(hdr, hdr_dst).map_err(frame_err_to_conn_err)?;
    let body_dst =
      dst
        .get_mut(hdr_end..body_end)
        .ok_or(Error::BufferTooSmall(BufferTooSmallDetail::new(
          body_end,
          dst.len(),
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

/// Outbound two-lane HTTP/2 transmit scheduler.
#[derive(Debug)]
pub(crate) struct TxEngine<'a> {
  ctrl: CtrlBuf<'a>,
  stream: StreamQueue<'a>,
  active: ActiveLane,
  peer_triggered_ctrl: u32,
  max_pending_ctrl: u32,
}

impl<'a> TxEngine<'a> {
  #[inline]
  pub(crate) const fn bare(
    tx_ctrl: &'a mut [u8],
    tx_stream: &'a mut [u8],
    max_pending_ctrl: u32,
  ) -> Self {
    Self {
      ctrl: CtrlBuf::bare(tx_ctrl),
      stream: StreamQueue::bare(tx_stream),
      active: ActiveLane::None,
      peer_triggered_ctrl: 0,
      max_pending_ctrl,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn heap(max_outbound_frames: usize, max_pending_ctrl: u32) -> Self {
    Self {
      ctrl: CtrlBuf::heap(),
      stream: StreamQueue::heap(max_outbound_frames),
      active: ActiveLane::None,
      peer_triggered_ctrl: 0,
      max_pending_ctrl,
    }
  }

  #[inline]
  pub(crate) fn queue_control_local(&mut self, bytes: &[u8]) -> Result<(), Error> {
    self.ctrl.push_bytes(bytes)
  }

  #[inline]
  pub(crate) fn queue_control_local_pair(&mut self, a: &[u8], b: &[u8]) -> Result<(), Error> {
    self.ctrl.push_pair(a, b)
  }

  /// Queues a peer-triggered control response (`SETTINGS ACK`, `PING ACK`,
  /// `RST_STREAM`, etc.), enforcing `max_pending_control_frames` so an unread
  /// transport cannot accumulate unbounded outbound control responses.
  #[inline]
  pub(crate) fn queue_control_peer_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
    if self.peer_triggered_ctrl >= self.max_pending_ctrl {
      return Err(Error::Protocol(H2Error::EnhanceYourCalm));
    }
    self.ctrl.push_bytes(bytes)?;
    self.peer_triggered_ctrl = self.peer_triggered_ctrl.saturating_add(1);
    Ok(())
  }

  #[inline]
  pub(crate) fn can_enqueue_stream(&self, max_bytes: usize) -> bool {
    self.stream.can_enqueue(max_bytes)
  }

  #[inline]
  pub(crate) fn queue_header_block(
    &mut self,
    stream_id: StreamId,
    encoded_block: &[u8],
    end_stream: bool,
    peer_max_frame_size: u32,
  ) -> Result<(), Error> {
    self
      .stream
      .push_header_block(stream_id, encoded_block, end_stream, peer_max_frame_size)
  }

  #[inline]
  pub(crate) fn queue_data_slice(
    &mut self,
    stream_id: StreamId,
    payload: &[u8],
    end_stream: bool,
  ) -> Result<(), Error> {
    self.stream.push_data_slice(stream_id, payload, end_stream)
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) fn queue_data_buf(
    &mut self,
    stream_id: StreamId,
    body: DataBuf,
    len: usize,
    end_stream: bool,
  ) -> Result<(), Error> {
    self.stream.push_data_buf(stream_id, body, len, end_stream)
  }

  pub(crate) fn poll_transmit(&self) -> Option<Transmit<'_>> {
    match self.active {
      ActiveLane::Ctrl { remaining } => {
        let slice = self.ctrl.unread().get(..remaining)?;
        if slice.is_empty() {
          None
        } else {
          Some(Transmit::new(slice))
        }
      }
      ActiveLane::Stream => self.stream.head_transmit(),
      ActiveLane::None => {
        if !self.ctrl.is_empty() {
          Some(Transmit::new(self.ctrl.unread()))
        } else {
          self.stream.head_transmit()
        }
      }
    }
  }

  pub(crate) fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    if written == 0 {
      return Ok(());
    }
    let lane = match self.active {
      ActiveLane::None => {
        if !self.ctrl.is_empty() {
          ActiveLane::Ctrl {
            remaining: self.ctrl.len(),
          }
        } else if !self.stream.is_empty() {
          ActiveLane::Stream
        } else {
          return Err(Error::InvalidState("no pending transmit to consume"));
        }
      }
      active => active,
    };

    match lane {
      ActiveLane::Ctrl { remaining } => {
        if written > remaining {
          return Err(Error::InvalidState(
            "consumed more bytes than offered by poll_transmit",
          ));
        }
        self.ctrl.consume(written);
        let next_rem = remaining.saturating_sub(written);
        if next_rem == 0 {
          self.active = ActiveLane::None;
          if self.ctrl.is_empty() {
            self.peer_triggered_ctrl = 0;
          }
        } else {
          self.active = ActiveLane::Ctrl {
            remaining: next_rem,
          };
        }
        Ok(())
      }
      ActiveLane::Stream => {
        let rem = self.stream.head_remaining();
        if written > rem {
          return Err(Error::InvalidState(
            "consumed more bytes than offered by poll_transmit",
          ));
        }
        let finished = self.stream.consume_head(written);
        self.active = if finished {
          ActiveLane::None
        } else {
          ActiveLane::Stream
        };
        Ok(())
      }
      ActiveLane::None => Err(Error::InvalidState("no pending transmit to consume")),
    }
  }
}
