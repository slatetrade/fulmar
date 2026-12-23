//! RFC 9297 HTTP Datagrams over HTTP/3 and Quarter Stream ID framing.
//!
//! Each HTTP/3 Datagram carried inside a QUIC `DATAGRAM` frame (RFC 9221) has
//! the wire format `[Quarter Stream ID (varint)][HTTP Datagram Payload]`
//! (RFC 9297 §2.1), where `Quarter Stream ID` is `stream_id / 4` for a
//! client-initiated bidirectional request stream.
//!
//! This module is transport-agnostic, `no_std`, zero-allocation, and
//! panic-free.

use core::fmt;

use crate::{
  error::{BufferTooSmallDetail, TruncatedDetail},
  event::StreamId,
  varint::{self, VarintError},
};

/// Maximum valid RFC 9297 §2.1 Quarter Stream ID (`(2^62 - 1) >> 2`), ensuring
/// `quarter_stream_id * 4` remains within QUIC's 62-bit stream ID space.
pub const MAX_QUARTER_STREAM_ID: u64 = varint::MAX >> 2;

/// Errors returned while encoding or decoding an RFC 9297 HTTP Datagram.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DatagramError {
  /// The datagram ended before its leading Quarter Stream ID varint completed.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The destination buffer was too small for the encoded datagram.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// The stream ID is not a valid client-initiated bidirectional QUIC stream ID.
  #[error("stream ID is not a valid client-initiated bidirectional request stream")]
  InvalidStreamId,
  /// The decoded Quarter Stream ID overflows QUIC's 62-bit stream ID space.
  #[error("quarter stream ID exceeds maximum representable QUIC stream ID")]
  InvalidQuarterStreamId,
  /// Encoding or decoding the Quarter Stream ID varint failed.
  #[error(transparent)]
  Varint(#[from] VarintError),
}

/// A decoded RFC 9297 HTTP Datagram borrowing its payload slice.
///
/// `Debug` prints the target stream ID and payload length, never the raw
/// payload bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct HttpDatagram<'a> {
  stream_id: StreamId,
  payload: &'a [u8],
}

impl fmt::Debug for HttpDatagram<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpDatagram")
      .field("stream_id", &self.stream_id)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> HttpDatagram<'a> {
  /// Constructs a decoded HTTP datagram for `stream_id` and `payload`.
  #[inline(always)]
  pub const fn new(stream_id: StreamId, payload: &'a [u8]) -> Self {
    Self { stream_id, payload }
  }

  /// The associated client-initiated bidirectional HTTP/3 request stream ID.
  #[inline(always)]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// The RFC 9297 Quarter Stream ID (`stream_id >> 2`).
  #[inline(always)]
  pub const fn quarter_stream_id(&self) -> u64 {
    self.stream_id.get().wrapping_shr(2)
  }

  /// The HTTP Datagram payload bytes (immediately after the Quarter Stream ID).
  #[inline(always)]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

/// Converts a client-initiated bidirectional HTTP/3 request [`StreamId`] into
/// its RFC 9297 §2.1 Quarter Stream ID (`stream_id >> 2`).
///
/// Rejects any stream ID that is not client-initiated bidirectional
/// (`(id & 0x03) != 0`) or exceeds QUIC's 62-bit varint ceiling.
#[inline]
pub const fn quarter_stream_id(id: StreamId) -> Result<u64, DatagramError> {
  let raw = id.get();
  if (raw & 0x03) != 0 || raw > varint::MAX {
    return Err(DatagramError::InvalidStreamId);
  }
  Ok(raw.wrapping_shr(2))
}

/// Converts an RFC 9297 §2.1 Quarter Stream ID back into its client-initiated
/// bidirectional [`StreamId`] (`quarter_stream_id << 2`).
///
/// Rejects values above [`MAX_QUARTER_STREAM_ID`].
#[inline]
pub const fn stream_id_from_quarter(qsid: u64) -> Result<StreamId, DatagramError> {
  if qsid > MAX_QUARTER_STREAM_ID {
    return Err(DatagramError::InvalidQuarterStreamId);
  }
  Ok(StreamId::new(qsid.wrapping_shl(2)))
}

/// Returns the exact encoded wire byte length of an RFC 9297 HTTP Datagram for
/// `stream_id` carrying `payload_len` bytes.
#[inline]
pub const fn encoded_len(stream_id: StreamId, payload_len: usize) -> Result<usize, DatagramError> {
  let qsid = match quarter_stream_id(stream_id) {
    Ok(v) => v,
    Err(e) => return Err(e),
  };
  match varint::len_of(qsid).checked_add(payload_len) {
    Some(total) => Ok(total),
    None => Err(DatagramError::Varint(VarintError::TooLarge)),
  }
}

/// Decodes an RFC 9297 HTTP Datagram from a single QUIC `DATAGRAM` frame's
/// payload bytes, returning the associated [`StreamId`] and borrowed payload.
///
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_http_datagram(input: &[u8]) -> Result<HttpDatagram<'_>, DatagramError> {
  let (width, qsid) = match varint::decode(input) {
    Ok(pair) => pair,
    Err(VarintError::Truncated(t)) => return Err(DatagramError::Truncated(t)),
    Err(e) => return Err(DatagramError::Varint(e)),
  };
  let stream_id = stream_id_from_quarter(qsid)?;
  let payload = input.get(width..).unwrap_or(&[]);
  Ok(HttpDatagram { stream_id, payload })
}

/// Encodes an RFC 9297 HTTP Datagram (`[Quarter Stream ID][payload]`) into
/// `out`, returning the exact number of bytes written.
///
/// Accepts exact-size buffers (`encoded_len(stream_id, payload.len())`).
#[inline]
pub fn encode_http_datagram(
  stream_id: StreamId,
  payload: &[u8],
  out: &mut [u8],
) -> Result<usize, DatagramError> {
  let qsid = quarter_stream_id(stream_id)?;
  let id_len = varint::len_of(qsid);
  let total = id_len
    .checked_add(payload.len())
    .ok_or(DatagramError::Varint(VarintError::TooLarge))?;
  let out_len = out.len();
  if out_len < total {
    return Err(DatagramError::Buffer(BufferTooSmallDetail::new(
      total, out_len,
    )));
  }
  let n = varint::encode(qsid, out)?;
  let dst = out
    .get_mut(n..total)
    .ok_or_else(|| DatagramError::Buffer(BufferTooSmallDetail::new(total, out_len)))?;
  dst.copy_from_slice(payload);
  Ok(total)
}

#[cfg(test)]
mod tests;
