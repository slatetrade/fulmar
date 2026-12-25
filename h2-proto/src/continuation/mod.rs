//! RFC 9113 §4.3 / §6.10 `CONTINUATION` field-block reassembly state machine.
//!
//! Enforces strict HTTP/2 header-block contiguity:
//! - A field block starts with a `HEADERS` or `PUSH_PROMISE` frame.
//! - If `END_HEADERS` is set on the opening frame, [`ContinuationAssembler`]
//!   returns the fragment zero-copy without touching its internal buffer.
//! - Otherwise, ONLY `CONTINUATION` frames for the exact same [`StreamId`] may
//!   follow until a `CONTINUATION` frame with `END_HEADERS` completes the
//!   block. Any intervening frame of another type or another stream returns
//!   [`ContinuationError::UnexpectedFrame`] or
//!   [`ContinuationError::StreamMismatch`], both of which map to a connection
//!   error of type [`H2Error::ProtocolError`] (RFC 9113 §6.10).
//! - Any stray `CONTINUATION` frame when idle returns
//!   [`ContinuationError::UnexpectedContinuation`] ([`H2Error::ProtocolError`]).
//! - Accumulated compressed block bytes and `CONTINUATION` frame count are both
//!   strictly bounded (`max_header_block_bytes` and `max_continuation_frames`,
//!   returning [`H2Error::EnhanceYourCalm`] on overflow to guard against
//!   unbounded continuation streams).
//!
//! A connection reassembles on the heap (`ContinuationAssembler::new`). The
//! link-time proof that no input makes the assembler panic runs over a borrowed
//! slice (`ContinuationAssembler::from_buffer`).

use core::fmt;

use crate::{
  error::{BufferTooSmallDetail, H2Error},
  frame::{ContinuationFrame, HeadersFrame, PushPromiseFrame, RawFrame},
  stream_id::StreamId,
};

#[cfg(test)]
mod tests;

/// Default cap on accumulated compressed field-block octets (`64 KiB`).
pub const DEFAULT_MAX_HEADER_BLOCK_BYTES: usize = 65_536;

/// Default cap on `CONTINUATION` frames per field block (`32`).
pub const DEFAULT_MAX_CONTINUATION_FRAMES: u32 = 32;

/// Opening frame kind for an assembled field block.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeadersKind {
  /// Opened by a `HEADERS` frame (RFC 9113 §6.2).
  Headers,
  /// Opened by a `PUSH_PROMISE` frame with the carried promised [`StreamId`]
  /// (RFC 9113 §6.6).
  PushPromise(StreamId),
}

/// A completed HPACK field block ready for decoding.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct AssembledBlock<'a> {
  stream_id: StreamId,
  kind: HeadersKind,
  end_stream: bool,
  continuation_count: u32,
  block: &'a [u8],
}

impl fmt::Debug for AssembledBlock<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AssembledBlock")
      .field("stream_id", &self.stream_id)
      .field("kind", &self.kind)
      .field("end_stream", &self.end_stream)
      .field("continuation_count", &self.continuation_count)
      .field("block_len", &self.block.len())
      .finish_non_exhaustive()
  }
}

impl<'a> AssembledBlock<'a> {
  /// Returns the stream identifier that carried the field block.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns whether the block opened with `HEADERS` or `PUSH_PROMISE`.
  #[inline]
  pub const fn kind(&self) -> HeadersKind {
    self.kind
  }

  /// Returns whether `END_STREAM` was set on the opening `HEADERS` frame
  /// (always `false` for `PUSH_PROMISE`).
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }

  /// Returns how many `CONTINUATION` frames followed the opening frame (`0` for
  /// a single-frame block).
  #[cfg(test)]
  #[inline]
  pub const fn continuation_count(&self) -> u32 {
    self.continuation_count
  }

  /// Returns the complete contiguous HPACK-encoded field block bytes.
  #[inline]
  pub const fn block(&self) -> &'a [u8] {
    self.block
  }
}

/// Result of feeding one frame into [`ContinuationAssembler`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AssemblyOutput<'a> {
  /// The assembler is idle and the frame was not `HEADERS`, `PUSH_PROMISE`, or
  /// `CONTINUATION`; the caller should dispatch it normally.
  NotHeaderFrame,
  /// The opening frame or `CONTINUATION` fragment was buffered; more
  /// `CONTINUATION` frames for the same stream are required before `END_HEADERS`.
  InProgress,
  /// A complete contiguous field block is ready for HPACK decoding.
  Complete(AssembledBlock<'a>),
}

#[cfg(test)]
impl<'a> AssemblyOutput<'a> {
  pub(crate) fn try_unwrap_complete(self) -> Result<AssembledBlock<'a>, Self> {
    match self {
      Self::Complete(block) => Ok(block),
      other => Err(other),
    }
  }
}

/// Errors from [`ContinuationAssembler`] (all connection-scoped per RFC 9113
/// §4.3 / §6.10).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ContinuationError {
  /// A non-`CONTINUATION` frame arrived while a header block was awaiting
  /// `END_HEADERS` (RFC 9113 §4.3 / §6.10).
  #[error("non-CONTINUATION frame received while header block is incomplete")]
  UnexpectedFrame,
  /// A `CONTINUATION` frame arrived with no preceding `HEADERS` or
  /// `PUSH_PROMISE` awaiting `END_HEADERS` (RFC 9113 §6.10).
  #[error("unexpected CONTINUATION frame while no header block is in progress")]
  UnexpectedContinuation,
  /// A `CONTINUATION` frame carried a different stream identifier than the
  /// in-progress header block (RFC 9113 §6.10).
  #[error("CONTINUATION frame stream identifier mismatch")]
  StreamMismatch,
  /// A header or push-promise frame carried stream identifier `0` (or a zero
  /// promised stream identifier).
  #[error("invalid zero stream identifier on header block frame")]
  InvalidStreamId,
  /// More than `max_continuation_frames` `CONTINUATION` frames were received
  /// for a single field block.
  #[error("continuation frame limit exceeded")]
  TooManyContinuations,
  /// Accumulated compressed field-block bytes exceeded `max_header_block_bytes`.
  #[error("compressed header block exceeds limit ({0} octets)")]
  HeaderBlockTooLarge(usize),
  /// The backing storage could not hold the accumulated field block.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
}

impl ContinuationError {
  /// Projects this error onto its connection-level RFC 9113 [`H2Error`] code.
  #[inline]
  pub const fn to_h2(self) -> H2Error {
    match self {
      Self::UnexpectedFrame
      | Self::UnexpectedContinuation
      | Self::StreamMismatch
      | Self::InvalidStreamId => H2Error::ProtocolError,
      Self::TooManyContinuations | Self::HeaderBlockTooLarge(_) => H2Error::EnhanceYourCalm,
      Self::Buffer(_) => H2Error::InternalError,
    }
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct ActiveBlock {
  stream_id: StreamId,
  kind: HeadersKind,
  end_stream: bool,
  continuations: u32,
  len: usize,
}

enum Storage<'a> {
  // Made by the link-time proof and by tests alone.
  #[allow(dead_code)]
  Borrowed(&'a mut [u8]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Owned(std::vec::Vec<u8>),
}

impl Storage<'_> {
  #[cfg(test)]
  #[inline]
  fn clear(&mut self) {
    match self {
      Self::Borrowed(_) => {}
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Owned(vec) => vec.clear(),
    }
  }

  #[inline]
  fn write_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, ContinuationError> {
    let end = offset
      .checked_add(src.len())
      .ok_or(ContinuationError::HeaderBlockTooLarge(usize::MAX))?;
    match self {
      Self::Borrowed(buf) => {
        let have = buf.len();
        let Some(rest) = buf.get_mut(offset..) else {
          return Err(ContinuationError::Buffer(BufferTooSmallDetail::new(
            end, have,
          )));
        };
        let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
          return Err(ContinuationError::Buffer(BufferTooSmallDetail::new(
            end, have,
          )));
        };
        dst.copy_from_slice(src);
        Ok(end)
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Owned(vec) => {
        if offset == 0 {
          vec.clear();
        } else if vec.len() != offset {
          vec.truncate(offset);
        }
        if !src.is_empty() {
          if vec.try_reserve(src.len()).is_err() {
            let cap = vec.capacity();
            vec
              .try_reserve_exact(src.len())
              .map_err(|_| ContinuationError::Buffer(BufferTooSmallDetail::new(end, cap)))?;
          }
          vec.extend_from_slice(src);
        }
        Ok(end)
      }
    }
  }

  #[inline]
  fn prefix(&self, len: usize) -> Result<&[u8], ContinuationError> {
    let slice: &[u8] = match self {
      Self::Borrowed(buf) => buf,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Owned(vec) => vec.as_slice(),
    };
    slice
      .get(..len)
      .ok_or(ContinuationError::Buffer(BufferTooSmallDetail::new(
        len,
        slice.len(),
      )))
  }
}

/// Stateful RFC 9113 §6.10 `CONTINUATION` reassembler.
///
/// Works identically over a borrowed slice ([`ContinuationAssembler::from_buffer`])
/// and on the heap (`ContinuationAssembler::new`).
pub struct ContinuationAssembler<'a> {
  storage: Storage<'a>,
  active: Option<ActiveBlock>,
  max_header_block_bytes: usize,
  max_continuation_frames: u32,
}

impl fmt::Debug for ContinuationAssembler<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ContinuationAssembler")
      .field("in_progress", &self.active.is_some())
      .field("active_stream_id", &self.active_stream_id())
      .field("buffered_len", &self.buffered_len())
      .field("max_header_block_bytes", &self.max_header_block_bytes)
      .field("max_continuation_frames", &self.max_continuation_frames)
      .finish_non_exhaustive()
  }
}

cfg_heap! {
  impl ContinuationAssembler<'static> {
    /// Creates a heap-backed `CONTINUATION` assembler with default limits
    /// ([`DEFAULT_MAX_HEADER_BLOCK_BYTES`] and [`DEFAULT_MAX_CONTINUATION_FRAMES`]).
    #[inline]
    pub const fn new() -> Self {
      Self {
        storage: Storage::Owned(std::vec::Vec::new()),
        active: None,
        max_header_block_bytes: DEFAULT_MAX_HEADER_BLOCK_BYTES,
        max_continuation_frames: DEFAULT_MAX_CONTINUATION_FRAMES,
      }
    }
  }

  impl Default for ContinuationAssembler<'static> {
    #[inline]
    fn default() -> Self {
      Self::new()
    }
  }

  impl ContinuationAssembler<'_> {
    /// Releases any retained heap buffer when idle.
    #[cfg(test)]
    #[inline]
    pub fn release_idle_buffer(&mut self) {
      if self.active.is_none()
        && let Storage::Owned(vec) = &mut self.storage
      {
        *vec = std::vec::Vec::new();
      }
    }

    /// Shrinks the retained heap reassembly buffer back to `4 KiB` once a
    /// header block finishes so a single large `CONTINUATION` sequence does not
    /// pin memory for the lifetime of the connection.
    #[inline]
    pub(crate) fn shrink_idle_buffer(&mut self) {
      if self.active.is_none()
        && let Storage::Owned(vec) = &mut self.storage
      {
        vec.clear();
        if vec.capacity() > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD {
          crate::hpack::try_shrink_exact(vec, crate::hpack::IDLE_BUF_SHRINK_THRESHOLD);
        }
      }
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity_for_test(&self) -> usize {
      match &self.storage {
        Storage::Owned(vec) => vec.capacity(),
        Storage::Borrowed(buf) => buf.len(),
      }
    }
  }
}

impl<'a> ContinuationAssembler<'a> {
  /// Creates a zero-allocation `CONTINUATION` assembler backed by caller-owned
  /// `buf` with default limits ([`DEFAULT_MAX_HEADER_BLOCK_BYTES`] and
  /// [`DEFAULT_MAX_CONTINUATION_FRAMES`]).
  #[allow(dead_code)]
  #[inline]
  pub fn from_buffer(buf: &'a mut [u8]) -> Self {
    Self {
      storage: Storage::Borrowed(buf),
      active: None,
      max_header_block_bytes: DEFAULT_MAX_HEADER_BLOCK_BYTES,
      max_continuation_frames: DEFAULT_MAX_CONTINUATION_FRAMES,
    }
  }

  /// Sets the maximum compressed field-block size in octets.
  #[must_use]
  #[inline]
  pub const fn with_max_header_block_bytes(mut self, max: usize) -> Self {
    self.max_header_block_bytes = max;
    self
  }

  /// Updates the maximum compressed field-block size in octets in place.
  #[inline]
  pub fn set_max_header_block_bytes(&mut self, max: usize) {
    self.max_header_block_bytes = max;
  }

  /// Sets the maximum number of `CONTINUATION` frames allowed per field block.
  #[must_use]
  #[inline]
  pub const fn with_max_continuation_frames(mut self, max: u32) -> Self {
    self.max_continuation_frames = max;
    self
  }

  /// Updates the maximum number of `CONTINUATION` frames allowed per field
  /// block in place.
  #[inline]
  pub fn set_max_continuation_frames(&mut self, max: u32) {
    self.max_continuation_frames = max;
  }

  /// Returns `true` while a multi-frame header block is awaiting `END_HEADERS`.
  #[inline]
  pub const fn is_in_progress(&self) -> bool {
    self.active.is_some()
  }

  /// Returns the stream identifier of the in-progress header block, if any.
  #[inline]
  pub const fn active_stream_id(&self) -> Option<StreamId> {
    match self.active {
      Some(active) => Some(active.stream_id),
      None => None,
    }
  }

  /// Returns the number of compressed bytes buffered for the active header
  /// block (`0` when idle).
  #[inline]
  pub const fn buffered_len(&self) -> usize {
    match self.active {
      Some(active) => active.len,
      None => 0,
    }
  }

  /// Resets the assembler to the idle state and clears buffered fragments.
  #[cfg(test)]
  #[inline]
  pub fn reset(&mut self) {
    self.active = None;
    self.storage.clear();
  }

  /// Feeds any decoded [`RawFrame`] into the assembler, enforcing RFC 9113
  /// §4.3 / §6.10 frame-contiguity rules across all frame types.
  #[inline]
  pub fn push_frame<'f>(
    &'f mut self,
    frame: &RawFrame<'f>,
  ) -> Result<AssemblyOutput<'f>, ContinuationError> {
    match frame {
      RawFrame::Headers(h) => self.push_headers(h),
      RawFrame::PushPromise(p) => self.push_promise(p),
      RawFrame::Continuation(c) => self.push_continuation(c),
      RawFrame::Data(_)
      | RawFrame::Priority(_)
      | RawFrame::RstStream(_)
      | RawFrame::Settings(_)
      | RawFrame::Ping(_)
      | RawFrame::GoAway(_)
      | RawFrame::WindowUpdate(_)
      | RawFrame::PriorityUpdate(_)
      | RawFrame::Unknown(_) => {
        if self.active.is_some() {
          Err(ContinuationError::UnexpectedFrame)
        } else {
          Ok(AssemblyOutput::NotHeaderFrame)
        }
      }
    }
  }

  /// Feeds a `HEADERS` frame (RFC 9113 §6.2) into the assembler.
  #[inline]
  pub fn push_headers<'f>(
    &'f mut self,
    frame: &HeadersFrame<'f>,
  ) -> Result<AssemblyOutput<'f>, ContinuationError> {
    self.start_block(
      frame.stream_id(),
      HeadersKind::Headers,
      frame.end_stream(),
      frame.end_headers(),
      frame.fragment(),
    )
  }

  /// Feeds a `PUSH_PROMISE` frame (RFC 9113 §6.6) into the assembler.
  #[inline]
  pub fn push_promise<'f>(
    &'f mut self,
    frame: &PushPromiseFrame<'f>,
  ) -> Result<AssemblyOutput<'f>, ContinuationError> {
    if frame.promised_stream_id().is_zero() {
      return Err(ContinuationError::InvalidStreamId);
    }
    self.start_block(
      frame.stream_id(),
      HeadersKind::PushPromise(frame.promised_stream_id()),
      false,
      frame.end_headers(),
      frame.fragment(),
    )
  }

  /// Feeds a `CONTINUATION` frame (RFC 9113 §6.10) into the assembler.
  pub fn push_continuation<'f>(
    &'f mut self,
    frame: &ContinuationFrame<'f>,
  ) -> Result<AssemblyOutput<'f>, ContinuationError> {
    if frame.stream_id().is_zero() {
      return Err(ContinuationError::InvalidStreamId);
    }
    let Some(mut active) = self.active else {
      return Err(ContinuationError::UnexpectedContinuation);
    };
    if frame.stream_id() != active.stream_id {
      return Err(ContinuationError::StreamMismatch);
    }
    if active.continuations >= self.max_continuation_frames {
      return Err(ContinuationError::TooManyContinuations);
    }
    let fragment = frame.fragment();
    let new_len = active
      .len
      .checked_add(fragment.len())
      .ok_or(ContinuationError::HeaderBlockTooLarge(usize::MAX))?;
    if new_len > self.max_header_block_bytes {
      return Err(ContinuationError::HeaderBlockTooLarge(new_len));
    }
    let end = self.storage.write_at(active.len, fragment)?;
    active.continuations = active.continuations.saturating_add(1);
    active.len = end;

    if frame.end_headers() {
      self.active = None;
      let block = self.storage.prefix(end)?;
      Ok(AssemblyOutput::Complete(AssembledBlock {
        stream_id: active.stream_id,
        kind: active.kind,
        end_stream: active.end_stream,
        continuation_count: active.continuations,
        block,
      }))
    } else {
      self.active = Some(active);
      Ok(AssemblyOutput::InProgress)
    }
  }

  fn start_block<'f>(
    &'f mut self,
    stream_id: StreamId,
    kind: HeadersKind,
    end_stream: bool,
    end_headers: bool,
    fragment: &'f [u8],
  ) -> Result<AssemblyOutput<'f>, ContinuationError> {
    if self.active.is_some() {
      return Err(ContinuationError::UnexpectedFrame);
    }
    if stream_id.is_zero() {
      return Err(ContinuationError::InvalidStreamId);
    }
    if fragment.len() > self.max_header_block_bytes {
      return Err(ContinuationError::HeaderBlockTooLarge(fragment.len()));
    }
    if end_headers {
      return Ok(AssemblyOutput::Complete(AssembledBlock {
        stream_id,
        kind,
        end_stream,
        continuation_count: 0,
        block: fragment,
      }));
    }
    let end = self.storage.write_at(0, fragment)?;
    self.active = Some(ActiveBlock {
      stream_id,
      kind,
      end_stream,
      continuations: 0,
      len: end,
    });
    Ok(AssemblyOutput::InProgress)
  }
}
