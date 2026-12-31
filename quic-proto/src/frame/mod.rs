//! QUIC frame codec, payload iterator, and frame classification
//! (RFC 9000 §9.1, §12.4, §13.2, §19; RFC 9221 §4–§5).
//!
//! All decoded frames borrow directly from the packet payload slice without
//! allocating. [`decode_payload`] rejects empty payloads (`PROTOCOL_VIOLATION`)
//! and merges consecutive `PADDING` octets into a single [`Frame::Padding`]
//! item. [`AckFrame`] validates every range during decoding so [`AckRanges`]
//! iterates from highest packet number downward infallibly.

mod decode;
mod encode;

pub use decode::{FrameIter, decode_frame, decode_payload};
pub use encode::{ack_encoded_len, encode_ack};

use derive_more::IsVariant;

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  error::{BufferTooSmallDetail, TransportError, TruncatedDetail},
  packet::PacketType,
  varint::{self, VarintError},
};

/// Maximum stream count permitted in `MAX_STREAMS`, `STREAMS_BLOCKED`, and
/// `initial_max_streams_*` transport parameters (`2^60`, RFC 9000 §4.6, §19.11, §19.14).
pub const MAX_STREAMS_LIMIT: u64 = 1u64 << 60;

/// Stream directionality for `MAX_STREAMS` and `STREAMS_BLOCKED` frames.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
pub enum StreamDir {
  /// Bidirectional streams (`0x12` / `0x16`).
  Bidi,
  /// Unidirectional streams (`0x13` / `0x17`).
  Uni,
}

/// Frame codec error, projectable onto RFC 9000 §20.1 [`TransportError`] for
/// received wire violations.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
  /// The packet payload ended before the current frame completed.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The output buffer was too small; nothing was written.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// A variable-length integer field could not be decoded or exceeded `2^62 - 1`.
  #[error(transparent)]
  Varint(#[from] VarintError),
  /// A decrypted packet payload contained zero frames (RFC 9000 §12.4).
  #[error("packet payload contains no frames")]
  EmptyPayload,
  /// A frame type varint used more bytes than its shortest encoding (RFC 9000 §12.4).
  #[error("frame type {0:#x} used a non-minimal varint encoding")]
  NonMinimalFrameType(u64),
  /// An unknown frame type was received (RFC 9000 §12.4).
  #[error("unknown frame type {0:#x}")]
  UnknownFrameType(u64),
  /// A `STREAM` or `CRYPTO` frame's `offset + length` exceeded `2^62 - 1`
  /// (RFC 9000 §19.6 and §19.8).
  #[error("offset plus data length exceeds 2^62 - 1")]
  OffsetOverflow,
  /// A `MAX_STREAMS` or `STREAMS_BLOCKED` value exceeded `2^60`
  /// (RFC 9000 §19.11 and §19.14).
  #[error("stream limit {0} exceeds 2^60")]
  MaxStreamsExceeded(u64),
  /// A `NEW_TOKEN` frame carried a zero-length token (RFC 9000 §19.7).
  #[error("NEW_TOKEN frame carries an empty token")]
  EmptyToken,
  /// A `NEW_CONNECTION_ID` frame carried a connection ID length outside `1..=20`
  /// (RFC 9000 §19.15).
  #[error("NEW_CONNECTION_ID length {0} is outside 1..=20")]
  InvalidConnectionIdLen(usize),
  /// A `NEW_CONNECTION_ID` frame carried `retire_prior_to > sequence_number`
  /// (RFC 9000 §19.15).
  #[error("NEW_CONNECTION_ID retire_prior_to exceeds sequence_number")]
  InvalidRetirePriorTo,
  /// An `ACK` frame's ranges fell below packet number 0, or caller-supplied
  /// ranges were empty, out of order, or overlapping (RFC 9000 §19.3.1).
  #[error("invalid ACK range")]
  InvalidAckRange,
  /// A `PADDING` frame count of 0 cannot be encoded.
  #[error("PADDING frame count must be at least 1")]
  ZeroPadding,
}

impl FrameError {
  /// Projects a received wire framing violation onto its RFC 9000
  /// [`TransportError`] code, or returns `None` for local encode errors.
  #[inline]
  pub const fn to_transport(self) -> Option<TransportError> {
    match self {
      Self::EmptyPayload | Self::NonMinimalFrameType(_) => Some(TransportError::ProtocolViolation),
      Self::Truncated(_)
      | Self::Varint(VarintError::Truncated(_))
      | Self::UnknownFrameType(_)
      | Self::OffsetOverflow
      | Self::MaxStreamsExceeded(_)
      | Self::EmptyToken
      | Self::InvalidConnectionIdLen(_)
      | Self::InvalidRetirePriorTo
      | Self::InvalidAckRange => Some(TransportError::FrameEncodingError),
      Self::Buffer(_)
      | Self::Varint(VarintError::Buffer(_) | VarintError::TooLarge)
      | Self::ZeroPadding => None,
    }
  }
}

/// An inclusive range of acknowledged packet numbers `[smallest, largest]`
/// (RFC 9000 §19.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AckRange {
  smallest: u64,
  largest: u64,
}

impl AckRange {
  pub(crate) const ZERO: Self = Self {
    smallest: 0,
    largest: 0,
  };

  /// Creates an inclusive packet number range `[smallest, largest]`.
  ///
  /// Returns [`FrameError::InvalidAckRange`] if `smallest > largest` or
  /// `largest > varint::MAX`.
  #[inline]
  pub const fn new(smallest: u64, largest: u64) -> Result<Self, FrameError> {
    if smallest > largest || largest > varint::MAX {
      return Err(FrameError::InvalidAckRange);
    }
    Ok(Self { smallest, largest })
  }

  /// Returns the smallest packet number in the range (inclusive).
  #[inline]
  pub const fn smallest(self) -> u64 {
    self.smallest
  }

  /// Returns the largest packet number in the range (inclusive).
  #[inline]
  pub const fn largest(self) -> u64 {
    self.largest
  }
}

/// Cumulative ECN counts carried in `ACK` frames of type `0x03` (RFC 9000 §19.3.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct EcnCounts {
  ect0: u64,
  ect1: u64,
  ecn_ce: u64,
}

impl EcnCounts {
  #[cfg(any(feature = "alloc", feature = "std"))]
  pub(crate) const ZERO: Self = Self {
    ect0: 0,
    ect1: 0,
    ecn_ce: 0,
  };

  /// Creates ECN counts, verifying each count fits within `0..=varint::MAX`.
  #[inline]
  pub const fn new(ect0: u64, ect1: u64, ecn_ce: u64) -> Result<Self, FrameError> {
    if ect0 > varint::MAX || ect1 > varint::MAX || ecn_ce > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self { ect0, ect1, ecn_ce })
  }

  /// Returns the cumulative ECT(0) packet count.
  #[inline]
  pub const fn ect0(self) -> u64 {
    self.ect0
  }

  /// Returns the cumulative ECT(1) packet count.
  #[inline]
  pub const fn ect1(self) -> u64 {
    self.ect1
  }

  /// Returns the cumulative ECN-CE packet count.
  #[inline]
  pub const fn ecn_ce(self) -> u64 {
    self.ecn_ce
  }
}

/// Decoded `ACK` frame (`0x02` or `0x03`, RFC 9000 §19.3).
///
/// All ranges are validated during decoding so [`AckFrame::ranges`] cannot fail.
#[derive(Debug, Copy, Clone)]
pub struct AckFrame<'a> {
  largest_acked: u64,
  ack_delay: u64,
  first_ack_range: u64,
  additional_ranges: usize,
  raw_ranges: &'a [u8],
  ecn: Option<EcnCounts>,
}

impl PartialEq for AckFrame<'_> {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.largest_acked == other.largest_acked
      && self.ack_delay == other.ack_delay
      && self.first_ack_range == other.first_ack_range
      && self.additional_ranges == other.additional_ranges
      && self.ecn == other.ecn
      && (self.raw_ranges == other.raw_ranges || self.ranges().eq(other.ranges()))
  }
}

impl Eq for AckFrame<'_> {}

impl<'a> AckFrame<'a> {
  /// Returns the largest packet number acknowledged by this frame.
  #[inline]
  pub const fn largest_acked(&self) -> u64 {
    self.largest_acked
  }

  /// Returns the raw (unscaled) `ACK Delay` value.
  #[inline]
  pub const fn ack_delay(&self) -> u64 {
    self.ack_delay
  }

  /// Returns the `First ACK Range` field (number of contiguous packets
  /// preceding `largest_acked`).
  #[inline]
  pub const fn first_ack_range(&self) -> u64 {
    self.first_ack_range
  }

  /// Returns the total number of acknowledged ranges (`1 + ack_range_count`).
  #[inline]
  pub const fn range_count(&self) -> usize {
    self.additional_ranges.saturating_add(1)
  }

  /// Returns the optional ECN counts (`Some` for frame type `0x03`).
  #[inline]
  pub const fn ecn(&self) -> Option<EcnCounts> {
    self.ecn
  }

  /// Returns an infallible iterator yielding every acknowledged [`AckRange`]
  /// from highest packet number downward.
  #[inline]
  pub const fn ranges(&self) -> AckRanges<'a> {
    AckRanges {
      state: AckRangesState::First {
        largest_acked: self.largest_acked,
        first_ack_range: self.first_ack_range,
      },
      remaining: self.additional_ranges,
      raw: self.raw_ranges,
    }
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum AckRangesState {
  First {
    largest_acked: u64,
    first_ack_range: u64,
  },
  Next {
    prev_smallest: u64,
  },
  Done,
}

/// Infallible descending iterator over the packet number ranges of an [`AckFrame`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct AckRanges<'a> {
  state: AckRangesState,
  remaining: usize,
  raw: &'a [u8],
}

impl Iterator for AckRanges<'_> {
  type Item = AckRange;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    match self.state {
      AckRangesState::First {
        largest_acked,
        first_ack_range,
      } => {
        let smallest = largest_acked.checked_sub(first_ack_range)?;
        self.state = if self.remaining == 0 {
          AckRangesState::Done
        } else {
          AckRangesState::Next {
            prev_smallest: smallest,
          }
        };
        Some(AckRange {
          smallest,
          largest: largest_acked,
        })
      }
      AckRangesState::Next { prev_smallest } => {
        if self.remaining == 0 {
          self.state = AckRangesState::Done;
          return None;
        }
        let (n_gap, gap) = varint::decode(self.raw).ok()?;
        let after_gap_bytes = self.raw.get(n_gap..)?;
        let (n_len, range_len) = varint::decode(after_gap_bytes).ok()?;
        self.raw = after_gap_bytes.get(n_len..).unwrap_or(&[]);
        self.remaining = self.remaining.saturating_sub(1);

        let largest = prev_smallest.checked_sub(gap)?.checked_sub(2)?;
        let smallest = largest.checked_sub(range_len)?;
        self.state = if self.remaining == 0 {
          AckRangesState::Done
        } else {
          AckRangesState::Next {
            prev_smallest: smallest,
          }
        };
        Some(AckRange { smallest, largest })
      }
      AckRangesState::Done => None,
    }
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let count = match self.state {
      AckRangesState::First { .. } => self.remaining.saturating_add(1),
      AckRangesState::Next { .. } => self.remaining,
      AckRangesState::Done => 0,
    };
    (count, Some(count))
  }
}

impl ExactSizeIterator for AckRanges<'_> {}
impl core::iter::FusedIterator for AckRanges<'_> {}

/// `RESET_STREAM` frame (`0x04`, RFC 9000 §19.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct ResetStreamFrame {
  stream_id: u64,
  error_code: u64,
  final_size: u64,
}

impl ResetStreamFrame {
  /// Creates a `RESET_STREAM` frame, verifying all three varint fields fit in `0..=varint::MAX`.
  #[inline]
  pub const fn new(stream_id: u64, error_code: u64, final_size: u64) -> Result<Self, FrameError> {
    if stream_id > varint::MAX || error_code > varint::MAX || final_size > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      stream_id,
      error_code,
      final_size,
    })
  }

  /// Returns the stream ID.
  #[inline]
  pub const fn stream_id(self) -> u64 {
    self.stream_id
  }

  /// Returns the application protocol error code.
  #[inline]
  pub const fn error_code(self) -> u64 {
    self.error_code
  }

  /// Returns the final size of the stream in bytes.
  #[inline]
  pub const fn final_size(self) -> u64 {
    self.final_size
  }
}

/// `STOP_SENDING` frame (`0x05`, RFC 9000 §19.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct StopSendingFrame {
  stream_id: u64,
  error_code: u64,
}

impl StopSendingFrame {
  /// Creates a `STOP_SENDING` frame, verifying both varint fields fit in `0..=varint::MAX`.
  #[inline]
  pub const fn new(stream_id: u64, error_code: u64) -> Result<Self, FrameError> {
    if stream_id > varint::MAX || error_code > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      stream_id,
      error_code,
    })
  }

  /// Returns the stream ID.
  #[inline]
  pub const fn stream_id(self) -> u64 {
    self.stream_id
  }

  /// Returns the application protocol error code.
  #[inline]
  pub const fn error_code(self) -> u64 {
    self.error_code
  }
}

/// `CRYPTO` frame (`0x06`, RFC 9000 §19.6).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct CryptoFrame<'a> {
  offset: u64,
  data: &'a [u8],
}

impl<'a> CryptoFrame<'a> {
  /// Creates a `CRYPTO` frame, checking that `offset + data.len() <= 2^62 - 1`.
  #[inline]
  pub fn new(offset: u64, data: &'a [u8]) -> Result<Self, FrameError> {
    let len = u64::try_from(data.len()).map_err(|_| FrameError::OffsetOverflow)?;
    let end = offset.checked_add(len).ok_or(FrameError::OffsetOverflow)?;
    if end > varint::MAX {
      return Err(FrameError::OffsetOverflow);
    }
    Ok(Self { offset, data })
  }

  /// Returns the byte offset in the cryptographic handshake stream.
  #[inline]
  pub const fn offset(&self) -> u64 {
    self.offset
  }

  /// Returns the borrowed cryptographic handshake bytes.
  #[inline]
  pub const fn data(&self) -> &'a [u8] {
    self.data
  }

  /// Computes the maximum number of cryptographic data bytes that fit into
  /// `room` remaining packet bytes at `offset` (RFC 9000 §19.6).
  ///
  /// Returns `None` if `offset > varint::MAX` or if `room` cannot hold even a
  /// zero-length `CRYPTO` frame header (`type + offset + length`).
  #[inline]
  pub const fn max_data_len(offset: u64, room: usize) -> Option<usize> {
    if offset > varint::MAX {
      return None;
    }
    let prefix = 1usize.saturating_add(varint::len_of(offset));
    let Some(avail) = room.checked_sub(prefix) else {
      return None;
    };
    let Some(by_room) = max_varint_prefixed_len(avail) else {
      return None;
    };
    let by_offset = varint::MAX.saturating_sub(offset);
    Some(cap_usize_by_u64(by_room, by_offset))
  }
}

/// `NEW_TOKEN` frame (`0x07`, RFC 9000 §19.7).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct NewTokenFrame<'a> {
  token: &'a [u8],
}

impl<'a> NewTokenFrame<'a> {
  /// Creates a `NEW_TOKEN` frame, rejecting an empty token per RFC 9000 §19.7.
  #[inline]
  pub fn new(token: &'a [u8]) -> Result<Self, FrameError> {
    if token.is_empty() {
      return Err(FrameError::EmptyToken);
    }
    let len = u64::try_from(token.len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
    if len > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self { token })
  }

  /// Returns the non-empty borrowed token bytes.
  #[inline]
  pub const fn token(&self) -> &'a [u8] {
    self.token
  }
}

/// `STREAM` frame (`0x08..=0x0f`, RFC 9000 §19.8).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamFrame<'a> {
  stream_id: u64,
  offset: u64,
  fin: bool,
  has_length: bool,
  data: &'a [u8],
}

impl<'a> StreamFrame<'a> {
  /// Creates a `STREAM` frame with an explicit `Length` field (the `LEN` bit
  /// set).
  ///
  /// Checks `stream_id <= 2^62 - 1` and `offset + data.len() <= 2^62 - 1`.
  #[inline]
  pub fn new(stream_id: u64, offset: u64, data: &'a [u8], fin: bool) -> Result<Self, FrameError> {
    Self::build(stream_id, offset, data, fin, true)
  }

  /// Creates a `STREAM` frame without a `Length` field (the `LEN` bit clear),
  /// intended as the final frame of a packet (RFC 9000 §19.8).
  #[inline]
  pub fn without_length(
    stream_id: u64,
    offset: u64,
    data: &'a [u8],
    fin: bool,
  ) -> Result<Self, FrameError> {
    Self::build(stream_id, offset, data, fin, false)
  }

  #[inline]
  fn build(
    stream_id: u64,
    offset: u64,
    data: &'a [u8],
    fin: bool,
    has_length: bool,
  ) -> Result<Self, FrameError> {
    if stream_id > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    let len = u64::try_from(data.len()).map_err(|_| FrameError::OffsetOverflow)?;
    let end = offset.checked_add(len).ok_or(FrameError::OffsetOverflow)?;
    if end > varint::MAX {
      return Err(FrameError::OffsetOverflow);
    }
    Ok(Self {
      stream_id,
      offset,
      fin,
      has_length,
      data,
    })
  }

  /// Sets whether the `Length` field (`LEN` bit `0x02`) is emitted on encoding.
  #[inline]
  #[must_use]
  pub const fn with_length(mut self, has_length: bool) -> Self {
    self.has_length = has_length;
    self
  }

  /// Returns the stream ID.
  #[inline]
  pub const fn stream_id(&self) -> u64 {
    self.stream_id
  }

  /// Returns the byte offset in the stream (`0` when `OFF` bit is 0).
  #[inline]
  pub const fn offset(&self) -> u64 {
    self.offset
  }

  /// Returns `true` if the `FIN` bit (`0x01`) is set.
  #[inline]
  pub const fn fin(&self) -> bool {
    self.fin
  }

  /// Returns `true` if the explicit `Length` field (`LEN` bit `0x02`) is present.
  #[inline]
  pub const fn has_length(&self) -> bool {
    self.has_length
  }

  /// Returns the borrowed stream data slice.
  #[inline]
  pub const fn data(&self) -> &'a [u8] {
    self.data
  }

  /// Computes the maximum number of stream data bytes that fit into `room`
  /// remaining packet bytes for `stream_id` at `offset` (RFC 9000 §19.8).
  ///
  /// When `with_length` is `false`, omits the `Length` varint (end-of-packet
  /// form). When `offset == 0`, omits the `Offset` varint (shortest form).
  /// Returns `None` if `stream_id` or `offset` exceeds `varint::MAX`, or if
  /// `room` cannot hold even the frame header.
  #[inline]
  pub const fn max_data_len(
    stream_id: u64,
    offset: u64,
    with_length: bool,
    room: usize,
  ) -> Option<usize> {
    if stream_id > varint::MAX || offset > varint::MAX {
      return None;
    }
    let offset_len = if offset == 0 {
      0
    } else {
      varint::len_of(offset)
    };
    let prefix = 1usize
      .saturating_add(varint::len_of(stream_id))
      .saturating_add(offset_len);
    let Some(avail) = room.checked_sub(prefix) else {
      return None;
    };
    let by_room = if with_length {
      let Some(n) = max_varint_prefixed_len(avail) else {
        return None;
      };
      n
    } else {
      avail
    };
    let by_offset = varint::MAX.saturating_sub(offset);
    Some(cap_usize_by_u64(by_room, by_offset))
  }
}

/// `MAX_DATA` frame (`0x10`, RFC 9000 §19.9).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct MaxDataFrame {
  max_data: u64,
}

impl MaxDataFrame {
  /// Creates a `MAX_DATA` frame, checking `max_data <= varint::MAX`.
  #[inline]
  pub const fn new(max_data: u64) -> Result<Self, FrameError> {
    if max_data > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self { max_data })
  }

  /// Returns the connection-level maximum data limit in bytes.
  #[inline]
  pub const fn max_data(self) -> u64 {
    self.max_data
  }
}

/// `MAX_STREAM_DATA` frame (`0x11`, RFC 9000 §19.10).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct MaxStreamDataFrame {
  stream_id: u64,
  max_stream_data: u64,
}

impl MaxStreamDataFrame {
  /// Creates a `MAX_STREAM_DATA` frame, checking both varints fit in `0..=varint::MAX`.
  #[inline]
  pub const fn new(stream_id: u64, max_stream_data: u64) -> Result<Self, FrameError> {
    if stream_id > varint::MAX || max_stream_data > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      stream_id,
      max_stream_data,
    })
  }

  /// Returns the stream ID.
  #[inline]
  pub const fn stream_id(self) -> u64 {
    self.stream_id
  }

  /// Returns the per-stream maximum data limit in bytes.
  #[inline]
  pub const fn max_stream_data(self) -> u64 {
    self.max_stream_data
  }
}

/// `MAX_STREAMS` frame (`0x12` bidirectional, `0x13` unidirectional, RFC 9000 §19.11).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct MaxStreamsFrame {
  dir: StreamDir,
  max_streams: u64,
}

impl MaxStreamsFrame {
  /// Creates a `MAX_STREAMS` frame, rejecting `max_streams > 2^60`.
  #[inline]
  pub const fn new(dir: StreamDir, max_streams: u64) -> Result<Self, FrameError> {
    if max_streams > MAX_STREAMS_LIMIT {
      return Err(FrameError::MaxStreamsExceeded(max_streams));
    }
    Ok(Self { dir, max_streams })
  }

  /// Returns whether this limit governs bidirectional or unidirectional streams.
  #[inline]
  pub const fn dir(self) -> StreamDir {
    self.dir
  }

  /// Returns the cumulative stream count limit (`0..=2^60`).
  #[inline]
  pub const fn max_streams(self) -> u64 {
    self.max_streams
  }
}

/// `DATA_BLOCKED` frame (`0x14`, RFC 9000 §19.12).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct DataBlockedFrame {
  max_data: u64,
}

impl DataBlockedFrame {
  /// Creates a `DATA_BLOCKED` frame, checking `max_data <= varint::MAX`.
  #[inline]
  pub const fn new(max_data: u64) -> Result<Self, FrameError> {
    if max_data > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self { max_data })
  }

  /// Returns the connection-level limit at which blocking occurred.
  #[inline]
  pub const fn max_data(self) -> u64 {
    self.max_data
  }
}

/// `STREAM_DATA_BLOCKED` frame (`0x15`, RFC 9000 §19.13).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct StreamDataBlockedFrame {
  stream_id: u64,
  max_stream_data: u64,
}

impl StreamDataBlockedFrame {
  /// Creates a `STREAM_DATA_BLOCKED` frame, checking both varints fit in `0..=varint::MAX`.
  #[inline]
  pub const fn new(stream_id: u64, max_stream_data: u64) -> Result<Self, FrameError> {
    if stream_id > varint::MAX || max_stream_data > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      stream_id,
      max_stream_data,
    })
  }

  /// Returns the blocked stream ID.
  #[inline]
  pub const fn stream_id(self) -> u64 {
    self.stream_id
  }

  /// Returns the stream data limit at which blocking occurred.
  #[inline]
  pub const fn max_stream_data(self) -> u64 {
    self.max_stream_data
  }
}

/// `STREAMS_BLOCKED` frame (`0x16` bidirectional, `0x17` unidirectional, RFC 9000 §19.14).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct StreamsBlockedFrame {
  dir: StreamDir,
  max_streams: u64,
}

impl StreamsBlockedFrame {
  /// Creates a `STREAMS_BLOCKED` frame, rejecting `max_streams > 2^60`.
  #[inline]
  pub const fn new(dir: StreamDir, max_streams: u64) -> Result<Self, FrameError> {
    if max_streams > MAX_STREAMS_LIMIT {
      return Err(FrameError::MaxStreamsExceeded(max_streams));
    }
    Ok(Self { dir, max_streams })
  }

  /// Returns whether blocking occurred on bidirectional or unidirectional streams.
  #[inline]
  pub const fn dir(self) -> StreamDir {
    self.dir
  }

  /// Returns the stream limit at which blocking occurred (`0..=2^60`).
  #[inline]
  pub const fn max_streams(self) -> u64 {
    self.max_streams
  }
}

/// `NEW_CONNECTION_ID` frame (`0x18`, RFC 9000 §19.15).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct NewConnectionIdFrame {
  sequence_number: u64,
  retire_prior_to: u64,
  cid: ConnectionId,
  stateless_reset_token: [u8; 16],
}

impl NewConnectionIdFrame {
  /// Creates a `NEW_CONNECTION_ID` frame, validating `1 <= cid.len() <= 20`,
  /// `retire_prior_to <= sequence_number`, and varint bounds.
  #[inline]
  pub const fn new(
    sequence_number: u64,
    retire_prior_to: u64,
    cid: ConnectionId,
    stateless_reset_token: [u8; 16],
  ) -> Result<Self, FrameError> {
    if sequence_number > varint::MAX || retire_prior_to > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    if retire_prior_to > sequence_number {
      return Err(FrameError::InvalidRetirePriorTo);
    }
    let len = cid.len();
    if len == 0 || len > MAX_CID_LEN {
      return Err(FrameError::InvalidConnectionIdLen(len));
    }
    Ok(Self {
      sequence_number,
      retire_prior_to,
      cid,
      stateless_reset_token,
    })
  }

  /// Returns the sequence number assigned to the issued connection ID.
  #[inline]
  pub const fn sequence_number(self) -> u64 {
    self.sequence_number
  }

  /// Returns the Retire Prior To threshold (`<= sequence_number`).
  #[inline]
  pub const fn retire_prior_to(self) -> u64 {
    self.retire_prior_to
  }

  /// Returns the issued connection ID (`1..=20` octets).
  #[inline]
  pub const fn cid(self) -> ConnectionId {
    self.cid
  }

  /// Returns the 16-byte stateless reset token associated with this connection ID.
  #[inline]
  pub const fn stateless_reset_token(&self) -> &[u8; 16] {
    &self.stateless_reset_token
  }
}

/// `RETIRE_CONNECTION_ID` frame (`0x19`, RFC 9000 §19.16).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct RetireConnectionIdFrame {
  sequence_number: u64,
}

impl RetireConnectionIdFrame {
  /// Creates a `RETIRE_CONNECTION_ID` frame, checking `sequence_number <= varint::MAX`.
  #[inline]
  pub const fn new(sequence_number: u64) -> Result<Self, FrameError> {
    if sequence_number > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self { sequence_number })
  }

  /// Returns the sequence number of the connection ID being retired.
  #[inline]
  pub const fn sequence_number(self) -> u64 {
    self.sequence_number
  }
}

/// `PATH_CHALLENGE` frame (`0x1a`, RFC 9000 §19.17).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PathChallengeFrame {
  data: [u8; 8],
}

impl PathChallengeFrame {
  /// Creates a `PATH_CHALLENGE` frame carrying 8 opaque bytes.
  #[inline]
  pub const fn new(data: [u8; 8]) -> Self {
    Self { data }
  }

  /// Returns the 8-byte challenge payload.
  #[inline]
  pub const fn data(&self) -> &[u8; 8] {
    &self.data
  }
}

/// `PATH_RESPONSE` frame (`0x1b`, RFC 9000 §19.18).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PathResponseFrame {
  data: [u8; 8],
}

impl PathResponseFrame {
  /// Creates a `PATH_RESPONSE` frame echoing 8 opaque bytes.
  #[inline]
  pub const fn new(data: [u8; 8]) -> Self {
    Self { data }
  }

  /// Returns the 8-byte response payload.
  #[inline]
  pub const fn data(&self) -> &[u8; 8] {
    &self.data
  }
}

/// `CONNECTION_CLOSE` frame (`0x1c` transport, `0x1d` application, RFC 9000 §19.19).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ConnectionCloseFrame<'a> {
  is_application: bool,
  error_code: u64,
  frame_type: Option<u64>,
  reason: &'a [u8],
}

impl<'a> ConnectionCloseFrame<'a> {
  /// Creates a transport-layer `CONNECTION_CLOSE` frame (`0x1c`).
  #[inline]
  pub fn transport(error_code: u64, frame_type: u64, reason: &'a [u8]) -> Result<Self, FrameError> {
    if error_code > varint::MAX || frame_type > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    let len = u64::try_from(reason.len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
    if len > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      is_application: false,
      error_code,
      frame_type: Some(frame_type),
      reason,
    })
  }

  /// Creates an application-layer `CONNECTION_CLOSE` frame (`0x1d`).
  #[inline]
  pub fn application(error_code: u64, reason: &'a [u8]) -> Result<Self, FrameError> {
    if error_code > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    let len = u64::try_from(reason.len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
    if len > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      is_application: true,
      error_code,
      frame_type: None,
      reason,
    })
  }

  /// Returns `true` for an application close (`0x1d`) and `false` for a QUIC
  /// transport close (`0x1c`).
  #[inline]
  pub const fn is_application(&self) -> bool {
    self.is_application
  }

  /// Returns the raw 62-bit wire error code.
  #[inline]
  pub const fn error_code(&self) -> u64 {
    self.error_code
  }

  /// Interprets the error code as a known RFC 9000 §20.1 [`TransportError`]
  /// when this is a transport close (`0x1c`).
  #[inline]
  pub const fn transport_error(&self) -> Option<TransportError> {
    if self.is_application {
      None
    } else {
      TransportError::from_code(self.error_code)
    }
  }

  /// Returns the triggering frame type for transport closes (`0x1c`), or `None`
  /// for application closes (`0x1d`).
  #[inline]
  pub const fn frame_type(&self) -> Option<u64> {
    self.frame_type
  }

  /// Returns the raw diagnostic reason phrase octets.
  #[inline]
  pub const fn reason(&self) -> &'a [u8] {
    self.reason
  }

  /// Returns the reason phrase as UTF-8 if valid (RFC 9000 §19.19 recommends
  /// UTF-8 but does not require rejection of non-UTF-8 octets).
  #[inline]
  pub fn reason_str(&self) -> Option<&'a str> {
    core::str::from_utf8(self.reason).ok()
  }
}

/// `DATAGRAM` frame (`0x30` without length, `0x31` with length, RFC 9221 §4).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DatagramFrame<'a> {
  has_length: bool,
  data: &'a [u8],
}

impl<'a> DatagramFrame<'a> {
  /// Creates a `DATAGRAM` frame with an explicit `Length` field (`0x31`).
  #[inline]
  pub fn new(data: &'a [u8]) -> Result<Self, FrameError> {
    let len = u64::try_from(data.len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
    if len > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      has_length: true,
      data,
    })
  }

  /// Creates a `DATAGRAM` frame without a `Length` field (`0x30`), extending
  /// to the end of the packet.
  #[inline]
  pub fn without_length(data: &'a [u8]) -> Result<Self, FrameError> {
    let len = u64::try_from(data.len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
    if len > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    Ok(Self {
      has_length: false,
      data,
    })
  }

  /// Sets whether the explicit `Length` field (`0x31` vs `0x30`) is emitted on encoding.
  #[inline]
  #[must_use]
  pub const fn with_length(mut self, has_length: bool) -> Self {
    self.has_length = has_length;
    self
  }

  /// Returns `true` if this frame uses type `0x31` (explicit `Length` field).
  #[inline]
  pub const fn has_length(&self) -> bool {
    self.has_length
  }

  /// Returns the borrowed datagram payload octets.
  #[inline]
  pub const fn data(&self) -> &'a [u8] {
    self.data
  }
}

/// A borrowing QUIC frame covering all of RFC 9000 §19 and RFC 9221 §4.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum Frame<'a> {
  /// One or more merged `PADDING` frames (`0x00`, RFC 9000 §19.1), carrying the run length.
  Padding(usize),
  /// `PING` frame (`0x01`, RFC 9000 §19.2).
  Ping,
  /// `ACK` frame (`0x02` or `0x03`, RFC 9000 §19.3).
  Ack(AckFrame<'a>),
  /// `RESET_STREAM` frame (`0x04`, RFC 9000 §19.4).
  ResetStream(ResetStreamFrame),
  /// `STOP_SENDING` frame (`0x05`, RFC 9000 §19.5).
  StopSending(StopSendingFrame),
  /// `CRYPTO` frame (`0x06`, RFC 9000 §19.6).
  Crypto(CryptoFrame<'a>),
  /// `NEW_TOKEN` frame (`0x07`, RFC 9000 §19.7).
  NewToken(NewTokenFrame<'a>),
  /// `STREAM` frame (`0x08..=0x0f`, RFC 9000 §19.8).
  Stream(StreamFrame<'a>),
  /// `MAX_DATA` frame (`0x10`, RFC 9000 §19.9).
  MaxData(MaxDataFrame),
  /// `MAX_STREAM_DATA` frame (`0x11`, RFC 9000 §19.10).
  MaxStreamData(MaxStreamDataFrame),
  /// `MAX_STREAMS` frame (`0x12..=0x13`, RFC 9000 §19.11).
  MaxStreams(MaxStreamsFrame),
  /// `DATA_BLOCKED` frame (`0x14`, RFC 9000 §19.12).
  DataBlocked(DataBlockedFrame),
  /// `STREAM_DATA_BLOCKED` frame (`0x15`, RFC 9000 §19.13).
  StreamDataBlocked(StreamDataBlockedFrame),
  /// `STREAMS_BLOCKED` frame (`0x16..=0x17`, RFC 9000 §19.14).
  StreamsBlocked(StreamsBlockedFrame),
  /// `NEW_CONNECTION_ID` frame (`0x18`, RFC 9000 §19.15).
  NewConnectionId(NewConnectionIdFrame),
  /// `RETIRE_CONNECTION_ID` frame (`0x19`, RFC 9000 §19.16).
  RetireConnectionId(RetireConnectionIdFrame),
  /// `PATH_CHALLENGE` frame (`0x1a`, RFC 9000 §19.17).
  PathChallenge(PathChallengeFrame),
  /// `PATH_RESPONSE` frame (`0x1b`, RFC 9000 §19.18).
  PathResponse(PathResponseFrame),
  /// `CONNECTION_CLOSE` frame (`0x1c..=0x1d`, RFC 9000 §19.19).
  ConnectionClose(ConnectionCloseFrame<'a>),
  /// `HANDSHAKE_DONE` frame (`0x1e`, RFC 9000 §19.20).
  HandshakeDone,
  /// `DATAGRAM` frame (`0x30..=0x31`, RFC 9221 §4).
  Datagram(DatagramFrame<'a>),
}

impl Frame<'_> {
  /// Returns whether this frame is permitted in `packet_type` according to
  /// RFC 9000 §12.4 Table 3 and RFC 9221 §5.
  ///
  /// Note: RFC 9000 §12.4 Table 3 lists `RETIRE_CONNECTION_ID` as `__01`, while
  /// §12.5 notes that servers may also reject it in 0-RTT; this method follows
  /// Table 3 directly.
  #[inline]
  pub const fn allowed_in(&self, packet_type: PacketType) -> bool {
    match self {
      Self::Padding(_) | Self::Ping => true,
      Self::Ack(_) | Self::Crypto(_) => matches!(
        packet_type,
        PacketType::Initial | PacketType::Handshake | PacketType::OneRtt
      ),
      Self::ResetStream(_)
      | Self::StopSending(_)
      | Self::Stream(_)
      | Self::MaxData(_)
      | Self::MaxStreamData(_)
      | Self::MaxStreams(_)
      | Self::DataBlocked(_)
      | Self::StreamDataBlocked(_)
      | Self::StreamsBlocked(_)
      | Self::NewConnectionId(_)
      | Self::RetireConnectionId(_)
      | Self::PathChallenge(_)
      | Self::Datagram(_) => matches!(packet_type, PacketType::ZeroRtt | PacketType::OneRtt),
      Self::NewToken(_) | Self::PathResponse(_) | Self::HandshakeDone => {
        matches!(packet_type, PacketType::OneRtt)
      }
      Self::ConnectionClose(close) => {
        if close.is_application() {
          matches!(packet_type, PacketType::ZeroRtt | PacketType::OneRtt)
        } else {
          true
        }
      }
    }
  }

  /// Returns `true` if this frame is ack-eliciting (RFC 9000 §1.2, §12.4 Table 3,
  /// §13.2; RFC 9221 §5.2).
  ///
  /// Every frame except `PADDING`, `ACK`, and `CONNECTION_CLOSE` is ack-eliciting.
  #[inline]
  pub const fn is_ack_eliciting(&self) -> bool {
    !matches!(
      self,
      Self::Padding(_) | Self::Ack(_) | Self::ConnectionClose(_)
    )
  }

  /// Returns `true` if this frame is a probing frame (RFC 9000 §9.1 and §12.4 Table 3).
  ///
  /// Only `PADDING`, `NEW_CONNECTION_ID`, `PATH_CHALLENGE`, and `PATH_RESPONSE`
  /// are probing frames.
  #[inline]
  pub const fn is_probing(&self) -> bool {
    matches!(
      self,
      Self::Padding(_) | Self::NewConnectionId(_) | Self::PathChallenge(_) | Self::PathResponse(_)
    )
  }

  /// Computes the shortest wire encoding length of this frame in bytes.
  pub fn encoded_len(&self) -> Result<usize, FrameError> {
    encode::frame_encoded_len(self)
  }

  /// Encodes this frame in shortest canonical form into `out`, returning bytes
  /// written.
  ///
  /// Writes nothing on error (including [`FrameError::Buffer`]).
  pub fn encode(&self, out: &mut [u8]) -> Result<usize, FrameError> {
    encode::encode_frame(self, out)
  }
}

/// Largest `n` such that `varint::len_of(n) + n <= avail`, accounting for the
/// varint width jumps at `64`, `16_384`, and `1_073_741_824`.
pub(crate) const fn max_varint_prefixed_len(avail: usize) -> Option<usize> {
  if avail == 0 {
    None
  } else if avail <= 64 {
    Some(avail.saturating_sub(1))
  } else if avail == 65 {
    Some(63)
  } else if avail <= 16_385 {
    Some(avail.saturating_sub(2))
  } else if avail <= 16_387 {
    Some(16_383)
  } else if avail <= 1_073_741_827 {
    Some(avail.saturating_sub(4))
  } else if avail <= 1_073_741_831 {
    Some(1_073_741_823)
  } else {
    Some(avail.saturating_sub(8))
  }
}

#[inline]
const fn cap_usize_by_u64(val: usize, cap: u64) -> usize {
  if (val as u64) > cap {
    cap as usize
  } else {
    val
  }
}

#[cfg(test)]
mod tests;
