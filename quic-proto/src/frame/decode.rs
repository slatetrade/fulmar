//! QUIC frame decoder and packet payload iterator.

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  error::TruncatedDetail,
  frame::{
    AckFrame, ConnectionCloseFrame, CryptoFrame, DataBlockedFrame, DatagramFrame, EcnCounts, Frame,
    FrameError, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame, PathResponseFrame, ResetStreamFrame,
    RetireConnectionIdFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    StreamsBlockedFrame,
  },
  varint::{self, VarintError},
};

/// Returns an iterator over the frames of a decrypted QUIC packet payload
/// (RFC 9000 §12.4).
///
/// Rejects an empty payload immediately with [`FrameError::EmptyPayload`]
/// (`PROTOCOL_VIOLATION`). Consecutive `PADDING` bytes (`0x00`) are merged
/// into a single [`Frame::Padding`] item.
#[inline]
pub fn decode_payload(payload: &[u8]) -> Result<FrameIter<'_>, FrameError> {
  if payload.is_empty() {
    return Err(FrameError::EmptyPayload);
  }
  Ok(FrameIter { remaining: payload })
}

/// Borrowing iterator over the frames in a QUIC packet payload.
#[derive(Debug, Copy, Clone)]
pub struct FrameIter<'a> {
  remaining: &'a [u8],
}

impl<'a> FrameIter<'a> {
  /// Returns the unconsumed trailing payload bytes.
  #[inline]
  pub const fn remaining(&self) -> &'a [u8] {
    self.remaining
  }
}

impl<'a> Iterator for FrameIter<'a> {
  type Item = Result<Frame<'a>, FrameError>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining.is_empty() {
      return None;
    }
    match decode_frame(self.remaining) {
      Ok((consumed, frame)) => {
        self.remaining = self.remaining.get(consumed..).unwrap_or(&[]);
        Some(Ok(frame))
      }
      Err(err) => {
        self.remaining = &[];
        Some(Err(err))
      }
    }
  }
}

impl core::iter::FusedIterator for FrameIter<'_> {}

/// Decodes one QUIC frame from the front of `input`, returning `(consumed, frame)`.
///
/// If `input` starts with `0x00`, merges the entire leading run of `0x00`
/// octets into one [`Frame::Padding`] item. Enforces shortest-form encoding on
/// the Frame Type varint (RFC 9000 §12.4) and every frame-local RFC 9000 §19 /
/// RFC 9221 §4 validation rule.
pub fn decode_frame(input: &[u8]) -> Result<(usize, Frame<'_>), FrameError> {
  let &first = input.first().ok_or(TruncatedDetail::new(1))?;
  // Fast path for PADDING (0x00): merge consecutive 0x00 bytes into one frame.
  // A non-minimal encoding of 0x00 (e.g. 0x40 0x00) has first != 0x00 and
  // falls through to the minimal-varint check below.
  if first == 0x00 {
    let mut run = 0usize;
    for &b in input {
      if b != 0x00 {
        break;
      }
      run = run.saturating_add(1);
    }
    return Ok((run, Frame::Padding(run)));
  }

  let (type_width, frame_type) = read_varint(input, 0)?;
  if type_width != varint::len_of(frame_type) {
    return Err(FrameError::NonMinimalFrameType(frame_type));
  }

  match frame_type {
    // PING (0x01)
    0x01 => Ok((type_width, Frame::Ping)),
    // ACK (0x02..=0x03)
    0x02 | 0x03 => decode_ack(input, type_width, frame_type == 0x03),
    // RESET_STREAM (0x04)
    0x04 => {
      let (pos, stream_id) = take_varint(input, type_width)?;
      let (pos, error_code) = take_varint(input, pos)?;
      let (pos, final_size) = take_varint(input, pos)?;
      Ok((
        pos,
        Frame::ResetStream(ResetStreamFrame {
          stream_id,
          error_code,
          final_size,
        }),
      ))
    }
    // STOP_SENDING (0x05)
    0x05 => {
      let (pos, stream_id) = take_varint(input, type_width)?;
      let (pos, error_code) = take_varint(input, pos)?;
      Ok((
        pos,
        Frame::StopSending(StopSendingFrame {
          stream_id,
          error_code,
        }),
      ))
    }
    // CRYPTO (0x06)
    0x06 => {
      let (pos, offset) = take_varint(input, type_width)?;
      let (pos, len_u64) = take_varint(input, pos)?;
      let end_offset = offset
        .checked_add(len_u64)
        .ok_or(FrameError::OffsetOverflow)?;
      if end_offset > varint::MAX {
        return Err(FrameError::OffsetOverflow);
      }
      let (pos, data) = take_varint_bytes(input, pos, len_u64)?;
      Ok((pos, Frame::Crypto(CryptoFrame { offset, data })))
    }
    // NEW_TOKEN (0x07)
    0x07 => {
      let (pos, len_u64) = take_varint(input, type_width)?;
      if len_u64 == 0 {
        return Err(FrameError::EmptyToken);
      }
      let (pos, token) = take_varint_bytes(input, pos, len_u64)?;
      Ok((pos, Frame::NewToken(NewTokenFrame { token })))
    }
    // STREAM (0x08..=0x0f)
    0x08..=0x0f => {
      let has_offset = (frame_type & 0x04) != 0;
      let has_length = (frame_type & 0x02) != 0;
      let fin = (frame_type & 0x01) != 0;
      let (mut pos, stream_id) = take_varint(input, type_width)?;
      let offset = if has_offset {
        let (next, off) = take_varint(input, pos)?;
        pos = next;
        off
      } else {
        0
      };
      let (pos, data) = if has_length {
        let (next, len_u64) = take_varint(input, pos)?;
        let end_offset = offset
          .checked_add(len_u64)
          .ok_or(FrameError::OffsetOverflow)?;
        if end_offset > varint::MAX {
          return Err(FrameError::OffsetOverflow);
        }
        take_varint_bytes(input, next, len_u64)?
      } else {
        let data = input.get(pos..).unwrap_or(&[]);
        let len_u64 = u64::try_from(data.len()).map_err(|_| FrameError::OffsetOverflow)?;
        let end_offset = offset
          .checked_add(len_u64)
          .ok_or(FrameError::OffsetOverflow)?;
        if end_offset > varint::MAX {
          return Err(FrameError::OffsetOverflow);
        }
        (input.len(), data)
      };
      Ok((
        pos,
        Frame::Stream(StreamFrame {
          stream_id,
          offset,
          fin,
          has_length,
          data,
        }),
      ))
    }
    // MAX_DATA (0x10)
    0x10 => {
      let (pos, max_data) = take_varint(input, type_width)?;
      Ok((pos, Frame::MaxData(MaxDataFrame { max_data })))
    }
    // MAX_STREAM_DATA (0x11)
    0x11 => {
      let (pos, stream_id) = take_varint(input, type_width)?;
      let (pos, max_stream_data) = take_varint(input, pos)?;
      Ok((
        pos,
        Frame::MaxStreamData(MaxStreamDataFrame {
          stream_id,
          max_stream_data,
        }),
      ))
    }
    // MAX_STREAMS (0x12..=0x13)
    0x12 | 0x13 => {
      let dir = if frame_type == 0x12 {
        StreamDir::Bidi
      } else {
        StreamDir::Uni
      };
      let (pos, max_streams) = take_varint(input, type_width)?;
      if max_streams > MAX_STREAMS_LIMIT {
        return Err(FrameError::MaxStreamsExceeded(max_streams));
      }
      Ok((pos, Frame::MaxStreams(MaxStreamsFrame { dir, max_streams })))
    }
    // DATA_BLOCKED (0x14)
    0x14 => {
      let (pos, max_data) = take_varint(input, type_width)?;
      Ok((pos, Frame::DataBlocked(DataBlockedFrame { max_data })))
    }
    // STREAM_DATA_BLOCKED (0x15)
    0x15 => {
      let (pos, stream_id) = take_varint(input, type_width)?;
      let (pos, max_stream_data) = take_varint(input, pos)?;
      Ok((
        pos,
        Frame::StreamDataBlocked(StreamDataBlockedFrame {
          stream_id,
          max_stream_data,
        }),
      ))
    }
    // STREAMS_BLOCKED (0x16..=0x17)
    0x16 | 0x17 => {
      let dir = if frame_type == 0x16 {
        StreamDir::Bidi
      } else {
        StreamDir::Uni
      };
      let (pos, max_streams) = take_varint(input, type_width)?;
      if max_streams > MAX_STREAMS_LIMIT {
        return Err(FrameError::MaxStreamsExceeded(max_streams));
      }
      Ok((
        pos,
        Frame::StreamsBlocked(StreamsBlockedFrame { dir, max_streams }),
      ))
    }
    // NEW_CONNECTION_ID (0x18)
    0x18 => {
      let (pos, sequence_number) = take_varint(input, type_width)?;
      let (pos, retire_prior_to) = take_varint(input, pos)?;
      if retire_prior_to > sequence_number {
        return Err(FrameError::InvalidRetirePriorTo);
      }
      let len_byte = *take_byte(input, pos)?;
      let cid_len = usize::from(len_byte);
      if cid_len == 0 || cid_len > MAX_CID_LEN {
        return Err(FrameError::InvalidConnectionIdLen(cid_len));
      }
      let cid_start = pos.saturating_add(1);
      let (pos, cid_bytes) = take_slice(input, cid_start, cid_len)?;
      let cid = ConnectionId::from_slice(cid_bytes)
        .map_err(|_| FrameError::InvalidConnectionIdLen(cid_len))?;
      let (pos, token_bytes) = take_slice(input, pos, 16)?;
      let stateless_reset_token =
        <[u8; 16]>::try_from(token_bytes).map_err(|_| TruncatedDetail::new(1))?;
      Ok((
        pos,
        Frame::NewConnectionId(NewConnectionIdFrame {
          sequence_number,
          retire_prior_to,
          cid,
          stateless_reset_token,
        }),
      ))
    }
    // RETIRE_CONNECTION_ID (0x19)
    0x19 => {
      let (pos, sequence_number) = take_varint(input, type_width)?;
      Ok((
        pos,
        Frame::RetireConnectionId(RetireConnectionIdFrame { sequence_number }),
      ))
    }
    // PATH_CHALLENGE (0x1a)
    0x1a => {
      let (pos, slice) = take_slice(input, type_width, 8)?;
      let data = <[u8; 8]>::try_from(slice).map_err(|_| TruncatedDetail::new(1))?;
      Ok((pos, Frame::PathChallenge(PathChallengeFrame { data })))
    }
    // PATH_RESPONSE (0x1b)
    0x1b => {
      let (pos, slice) = take_slice(input, type_width, 8)?;
      let data = <[u8; 8]>::try_from(slice).map_err(|_| TruncatedDetail::new(1))?;
      Ok((pos, Frame::PathResponse(PathResponseFrame { data })))
    }
    // CONNECTION_CLOSE (0x1c transport, 0x1d application)
    0x1c | 0x1d => {
      let is_application = frame_type == 0x1d;
      let (mut pos, error_code) = take_varint(input, type_width)?;
      let offending_frame_type = if is_application {
        None
      } else {
        let (next, ft) = take_varint(input, pos)?;
        pos = next;
        Some(ft)
      };
      let (pos, reason_len) = take_varint(input, pos)?;
      let (pos, reason) = take_varint_bytes(input, pos, reason_len)?;
      Ok((
        pos,
        Frame::ConnectionClose(ConnectionCloseFrame {
          is_application,
          error_code,
          frame_type: offending_frame_type,
          reason,
        }),
      ))
    }
    // HANDSHAKE_DONE (0x1e)
    0x1e => Ok((type_width, Frame::HandshakeDone)),
    // DATAGRAM (0x30 without length, 0x31 with length; RFC 9221 §4)
    0x30 => {
      let data = input.get(type_width..).unwrap_or(&[]);
      Ok((
        input.len(),
        Frame::Datagram(DatagramFrame {
          has_length: false,
          data,
        }),
      ))
    }
    0x31 => {
      let (pos, len_u64) = take_varint(input, type_width)?;
      let (pos, data) = take_varint_bytes(input, pos, len_u64)?;
      Ok((
        pos,
        Frame::Datagram(DatagramFrame {
          has_length: true,
          data,
        }),
      ))
    }
    _ => Err(FrameError::UnknownFrameType(frame_type)),
  }
}

fn decode_ack(input: &[u8], pos: usize, has_ecn: bool) -> Result<(usize, Frame<'_>), FrameError> {
  let (pos, largest_acked) = take_varint(input, pos)?;
  let (pos, ack_delay) = take_varint(input, pos)?;
  let (pos, ack_range_count_u64) = take_varint(input, pos)?;
  let (mut pos, first_ack_range) = take_varint(input, pos)?;

  let mut prev_smallest = largest_acked
    .checked_sub(first_ack_range)
    .ok_or(FrameError::InvalidAckRange)?;

  // Each additional range encodes at least two 1-byte varints (gap + range length).
  let max_possible = input.len().saturating_sub(pos) >> 1;
  if ack_range_count_u64 > (max_possible as u64) {
    let needed_bytes = ack_range_count_u64
      .saturating_sub(max_possible as u64)
      .saturating_mul(2);
    let needed = usize::try_from(needed_bytes).unwrap_or(usize::MAX);
    return Err(FrameError::Truncated(TruncatedDetail::new(needed.max(1))));
  }
  let additional_ranges =
    usize::try_from(ack_range_count_u64).map_err(|_| TruncatedDetail::new(1))?;

  let ranges_start = pos;
  for _ in 0..additional_ranges {
    let (next, gap) = take_varint(input, pos)?;
    let (next, range_len) = take_varint(input, next)?;
    let largest = prev_smallest
      .checked_sub(gap)
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let smallest = largest
      .checked_sub(range_len)
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = smallest;
    pos = next;
  }
  let raw_ranges = input
    .get(ranges_start..pos)
    .ok_or(TruncatedDetail::new(1))?;

  let ecn = if has_ecn {
    let (next, ect0) = take_varint(input, pos)?;
    let (next, ect1) = take_varint(input, next)?;
    let (next, ecn_ce) = take_varint(input, next)?;
    pos = next;
    Some(EcnCounts { ect0, ect1, ecn_ce })
  } else {
    None
  };

  Ok((
    pos,
    Frame::Ack(AckFrame {
      largest_acked,
      ack_delay,
      first_ack_range,
      additional_ranges,
      raw_ranges,
      ecn,
    }),
  ))
}

#[inline]
fn read_varint(input: &[u8], pos: usize) -> Result<(usize, u64), FrameError> {
  let slice = input.get(pos..).unwrap_or(&[]);
  match varint::decode(slice) {
    Ok(pair) => Ok(pair),
    Err(VarintError::Truncated(t)) => Err(FrameError::Truncated(t)),
    Err(e) => Err(FrameError::Varint(e)),
  }
}

#[inline]
fn take_varint(input: &[u8], pos: usize) -> Result<(usize, u64), FrameError> {
  let (width, val) = read_varint(input, pos)?;
  let next = pos.checked_add(width).ok_or(TruncatedDetail::new(1))?;
  Ok((next, val))
}

#[inline]
fn take_byte(input: &[u8], pos: usize) -> Result<&u8, FrameError> {
  input.get(pos).ok_or_else(|| {
    FrameError::Truncated(TruncatedDetail::new(
      pos.saturating_add(1).saturating_sub(input.len()),
    ))
  })
}

#[inline]
fn take_slice(input: &[u8], start: usize, len: usize) -> Result<(usize, &[u8]), FrameError> {
  let end = start.checked_add(len).ok_or(TruncatedDetail::new(1))?;
  let slice = input
    .get(start..end)
    .ok_or_else(|| FrameError::Truncated(TruncatedDetail::new(end.saturating_sub(input.len()))))?;
  Ok((end, slice))
}

#[inline]
fn take_varint_bytes(
  input: &[u8],
  start: usize,
  len_u64: u64,
) -> Result<(usize, &[u8]), FrameError> {
  let len = usize::try_from(len_u64).map_err(|_| {
    let remaining = input.len().saturating_sub(start) as u64;
    let missing = len_u64.saturating_sub(remaining);
    FrameError::Truncated(TruncatedDetail::new(
      usize::try_from(missing).unwrap_or(usize::MAX).max(1),
    ))
  })?;
  take_slice(input, start, len)
}
