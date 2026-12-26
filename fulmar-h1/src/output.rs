//! Ordered outbound staging queue combining a [`Window`] with zero-copy [`Bytes`] parts.

use crate::engine::{OutError, PayloadFraming};
use fulmar_proto::{Bytes, Error, buf::Window};
#[cfg(feature = "net")]
use std::task::{Context, Poll};
#[cfg(feature = "blocking")]
use std::time::Instant;
use std::{collections::VecDeque, fmt, io::IoSlice};

/// Maximum number of `IoSlice` entries handed to a single vectored write.
const MAX_WRITE_PARTS: usize = 64;

/// Payload chunks at or below this size are coalesced behind staged framing bytes
/// when the stream does not support vectored writes.
const COALESCE_LIMIT: usize = 16 * 1024;

/// Failure while staging an outbound head, chunk framing, or trailer block.
pub(crate) enum StageError {
  /// Allocation for an oversized buffer failed.
  NoMemory,
  /// The protocol engine refused the outbound operation.
  Refused(h1_proto::Error),
}

/// One queued outbound segment in FIFO transmission order.
enum Part {
  /// Next `len` consecutive bytes from the front of `Output::staged`.
  Staged(usize),
  /// Zero-copy shared bytes slice.
  Shared(Bytes),
  /// Fallback buffer for an encoded head or trailer block that did not fit in `staged`.
  Owned { data: Vec<u8>, pos: usize },
}

/// Outbound byte queue shared by HTTP/1.1 async and blocking drivers.
///
/// Heads and framing prefixes/suffixes go into a [`Window`]; payload chunks stay in
/// their [`Bytes`] handles unless coalesced behind staged framing for non-vectored
/// streams. Up to 64 parts are passed per write call.
pub(crate) struct Output {
  staged: Window,
  parts: VecDeque<Part>,
  total: usize,
}

impl Output {
  /// Creates an empty output queue with no allocated buffers.
  pub(crate) const fn new() -> Self {
    Self {
      staged: Window::new(),
      parts: VecDeque::new(),
      total: 0,
    }
  }

  /// Total bytes currently waiting to be written.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.total
  }

  /// Whether no bytes are waiting to be written.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.total == 0
  }

  /// Encodes a head or terminator directly into the staging window, falling back
  /// to an exact-sized `Vec` if the window's spare space is smaller than `need`.
  pub(crate) fn write_with(
    &mut self,
    mut encode: impl FnMut(&mut [u8]) -> Result<usize, OutError>,
  ) -> Result<(), StageError> {
    let spare = self.staged.spare();
    match encode(spare) {
      Ok(0) => Ok(()),
      Ok(written) => {
        self.staged.commit(written);
        self.push_staged(written);
        Ok(())
      }
      Err(OutError::Full(need)) => {
        let mut buf = Vec::new();
        buf
          .try_reserve_exact(need)
          .map_err(|_| StageError::NoMemory)?;
        buf.resize(need, 0);
        match encode(&mut buf) {
          Ok(0) => Ok(()),
          Ok(written) => {
            buf.truncate(written);
            self.total = self.total.saturating_add(written);
            self.parts.push_back(Part::Owned { data: buf, pos: 0 });
            Ok(())
          }
          Err(OutError::Full(_)) => Err(StageError::NoMemory),
          Err(OutError::Refused(err)) => Err(StageError::Refused(err)),
        }
      }
      Err(OutError::Refused(err)) => Err(StageError::Refused(err)),
    }
  }

  /// Encodes payload framing via `frame` and queues `prefix`, `piece`, and `suffix`
  /// in order. When `coalesce` is true (non-vectored streams) and `piece` is at most
  /// 16 KiB, `piece` is copied behind the staged prefix so both leave in one write.
  pub(crate) fn frame_and_push(
    &mut self,
    piece: Bytes,
    coalesce: bool,
    mut frame: impl FnMut(&mut [u8]) -> Result<PayloadFraming, OutError>,
  ) -> Result<(), StageError> {
    let framing = {
      let spare = self.staged.spare();
      match frame(spare) {
        Ok(framing) => {
          if framing.prefix > 0 {
            self.staged.commit(framing.prefix);
            self.push_staged(framing.prefix);
          }
          framing
        }
        Err(OutError::Full(need)) => {
          let mut buf = Vec::new();
          buf
            .try_reserve_exact(need)
            .map_err(|_| StageError::NoMemory)?;
          buf.resize(need, 0);
          let framing = match frame(&mut buf) {
            Ok(framing) => framing,
            Err(OutError::Full(_)) => return Err(StageError::NoMemory),
            Err(OutError::Refused(err)) => return Err(StageError::Refused(err)),
          };
          if framing.prefix > 0 {
            buf.truncate(framing.prefix);
            self.total = self.total.saturating_add(framing.prefix);
            self.parts.push_back(Part::Owned { data: buf, pos: 0 });
          }
          framing
        }
        Err(OutError::Refused(err)) => return Err(StageError::Refused(err)),
      }
    };

    if !piece.is_empty() {
      let copy_into_staged = coalesce && piece.len() <= COALESCE_LIMIT && self.can_append_staged();
      if copy_into_staged {
        let spare = self.staged.spare();
        if let Some(dst) = spare.get_mut(..piece.len()) {
          dst.copy_from_slice(piece.as_slice());
          let len = piece.len();
          self.staged.commit(len);
          self.push_staged(len);
        } else {
          self.push_shared(piece);
        }
      } else {
        self.push_shared(piece);
      }
    }

    if !framing.suffix.is_empty() {
      self.push_static(framing.suffix);
    }
    Ok(())
  }

  /// Writes up to 64 queued parts to an async `io` and advances past whatever `io` accepted.
  #[cfg(feature = "net")]
  pub(crate) fn poll_write<T: agnostic_net::TcpStream>(
    &mut self,
    io: &mut fulmar_net::NetStream<T>,
    cx: &mut Context<'_>,
  ) -> Poll<Result<usize, Error>> {
    if self.total == 0 {
      return Poll::Ready(Ok(0));
    }

    let mut slices = [IoSlice::new(&[]); MAX_WRITE_PARTS];
    let count = self.collect_slices(&mut slices);
    if count == 0 {
      return Poll::Ready(Ok(0));
    }

    let offered = slices.get(..count).unwrap_or_default();
    match io.poll_write(cx, offered) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
      Poll::Ready(Ok(n)) => {
        self.advance(n);
        Poll::Ready(Ok(n))
      }
    }
  }

  /// Writes up to 64 queued parts to a blocking `io` bounded by `until` and advances past whatever
  /// `io` accepted.
  #[cfg(feature = "blocking")]
  pub(crate) fn write_blocking(
    &mut self,
    io: &mut fulmar_net::blocking::NetStream,
    until: Option<Instant>,
  ) -> Result<Option<usize>, Error> {
    if self.total == 0 {
      return Ok(Some(0));
    }

    let mut slices = [IoSlice::new(&[]); MAX_WRITE_PARTS];
    let count = self.collect_slices(&mut slices);
    if count == 0 {
      return Ok(Some(0));
    }

    let offered = slices.get(..count).unwrap_or_default();
    match io.write(offered, until)? {
      None => Ok(None),
      Some(n) => {
        self.advance(n);
        Ok(Some(n))
      }
    }
  }

  /// Drops all queued parts and returns any staged memory to the thread-local pool.
  pub(crate) fn clear(&mut self) {
    self.parts.clear();
    self.total = 0;
    let buffered = self.staged.len();
    if buffered > 0 {
      self.staged.consume(buffered);
    }
    self.staged.settle();
  }

  /// Returns any lent staging buffer to the thread-local pool before returning to the caller.
  pub(crate) fn settle(&mut self) {
    self.staged.settle();
  }

  /// Allocated capacity of the internal staging window, for idle-memory assertions.
  #[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
  pub(crate) const fn staged_capacity(&self) -> usize {
    self.staged.capacity()
  }

  fn collect_slices<'a>(&'a self, slices: &mut [IoSlice<'a>; MAX_WRITE_PARTS]) -> usize {
    let staged_filled = self.staged.filled();
    let mut staged_pos = 0usize;
    let mut count = 0usize;
    for part in &self.parts {
      let bytes = match part {
        Part::Staged(len) => {
          let end = staged_pos.saturating_add(*len);
          let slice = staged_filled.get(staged_pos..end).unwrap_or_default();
          staged_pos = end;
          slice
        }
        Part::Shared(bytes) => bytes.as_slice(),
        Part::Owned { data, pos } => data.get(*pos..).unwrap_or_default(),
      };
      if bytes.is_empty() {
        continue;
      }
      let Some(slot) = slices.get_mut(count) else {
        break;
      };
      *slot = IoSlice::new(bytes);
      count = count.saturating_add(1);
    }
    count
  }

  fn can_append_staged(&self) -> bool {
    matches!(self.parts.back(), None | Some(Part::Staged(_)))
  }

  fn push_staged(&mut self, len: usize) {
    if len == 0 {
      return;
    }
    self.total = self.total.saturating_add(len);
    if let Some(Part::Staged(prev)) = self.parts.back_mut() {
      *prev = prev.saturating_add(len);
    } else {
      self.parts.push_back(Part::Staged(len));
    }
  }

  fn push_shared(&mut self, bytes: Bytes) {
    if bytes.is_empty() {
      return;
    }
    self.total = self.total.saturating_add(bytes.len());
    self.parts.push_back(Part::Shared(bytes));
  }

  fn push_static(&mut self, bytes: &'static [u8]) {
    if bytes.is_empty() {
      return;
    }
    let spare = self.staged.spare();
    if let Some(dst) = spare.get_mut(..bytes.len()) {
      dst.copy_from_slice(bytes);
      self.staged.commit(bytes.len());
      self.push_staged(bytes.len());
    } else {
      let shared = Bytes::try_from_static(bytes).unwrap_or_else(|| Bytes::copy_from_slice(bytes));
      self.push_shared(shared);
    }
  }

  fn advance(&mut self, mut n: usize) {
    while n > 0 {
      let Some(front) = self.parts.front_mut() else {
        break;
      };
      match front {
        Part::Staged(len) => {
          let take = n.min(*len);
          self.staged.consume(take);
          *len = len.saturating_sub(take);
          self.total = self.total.saturating_sub(take);
          n = n.saturating_sub(take);
          if *len == 0 {
            let _ = self.parts.pop_front();
          }
        }
        Part::Shared(bytes) => {
          let take = n.min(bytes.len());
          bytes.advance(take);
          self.total = self.total.saturating_sub(take);
          n = n.saturating_sub(take);
          if bytes.is_empty() {
            let _ = self.parts.pop_front();
          }
        }
        Part::Owned { data, pos } => {
          let avail = data.len().saturating_sub(*pos);
          let take = n.min(avail);
          *pos = pos.saturating_add(take);
          self.total = self.total.saturating_sub(take);
          n = n.saturating_sub(take);
          if *pos >= data.len() {
            let _ = self.parts.pop_front();
          }
        }
      }
    }
  }
}

impl fmt::Debug for Output {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Output")
      .field("len", &self.total)
      .field("parts", &self.parts.len())
      .field("staged", &self.staged)
      .finish()
  }
}
