//! QUIC frame encoders (shortest canonical wire form, writing nothing if the
//! output buffer is too small).

use crate::{
  error::BufferTooSmallDetail,
  frame::{AckFrame, AckRange, EcnCounts, Frame, FrameError, StreamDir},
  varint::{self, VarintError},
};

/// Computes the exact shortest wire length of an `ACK` frame constructed from
/// `ack_delay`, descending non-overlapping `ranges`, and optional `ecn` counts.
///
/// Validates `ranges` (non-empty, each `smallest <= largest <= varint::MAX`,
/// strictly descending with at least a 1-packet gap between adjacent ranges).
pub fn ack_encoded_len(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
) -> Result<usize, FrameError> {
  if ack_delay > varint::MAX {
    return Err(FrameError::Varint(VarintError::TooLarge));
  }
  let first = ranges.first().ok_or(FrameError::InvalidAckRange)?;
  if first.smallest() > first.largest() || first.largest() > varint::MAX {
    return Err(FrameError::InvalidAckRange);
  }
  let additional = ranges.len().saturating_sub(1);
  let additional_u64 = u64::try_from(additional).map_err(|_| FrameError::InvalidAckRange)?;
  if additional_u64 > varint::MAX {
    return Err(FrameError::InvalidAckRange);
  }
  let first_range = first.largest().saturating_sub(first.smallest());

  let mut len = 1usize // type 0x02 or 0x03
    .checked_add(varint::len_of(first.largest()))
    .and_then(|v| v.checked_add(varint::len_of(ack_delay)))
    .and_then(|v| v.checked_add(varint::len_of(additional_u64)))
    .and_then(|v| v.checked_add(varint::len_of(first_range)))
    .ok_or(FrameError::InvalidAckRange)?;

  let mut prev_smallest = first.smallest();
  for range in ranges.get(1..).unwrap_or(&[]) {
    if range.smallest() > range.largest() || range.largest() > varint::MAX {
      return Err(FrameError::InvalidAckRange);
    }
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    len = len
      .checked_add(varint::len_of(gap))
      .and_then(|v| v.checked_add(varint::len_of(range_len)))
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = range.smallest();
  }

  if let Some(counts) = ecn {
    if counts.ect0() > varint::MAX || counts.ect1() > varint::MAX || counts.ecn_ce() > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    len = len
      .checked_add(varint::len_of(counts.ect0()))
      .and_then(|v| v.checked_add(varint::len_of(counts.ect1())))
      .and_then(|v| v.checked_add(varint::len_of(counts.ecn_ce())))
      .ok_or(FrameError::InvalidAckRange)?;
  }
  Ok(len)
}

/// Encodes an `ACK` frame (`0x02` or `0x03`, RFC 9000 §19.3) from descending
/// [`AckRange`] values into `out`, returning bytes written.
///
/// Writes nothing on error (including [`FrameError::Buffer`]).
pub fn encode_ack(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  let needed = ack_encoded_len(ack_delay, ranges, ecn)?;
  if out.len() < needed {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )));
  }
  let first = ranges.first().ok_or(FrameError::InvalidAckRange)?;
  let additional_u64 =
    u64::try_from(ranges.len().saturating_sub(1)).map_err(|_| FrameError::InvalidAckRange)?;
  let first_range = first.largest().saturating_sub(first.smallest());

  let mut pos = 0usize;
  pos = write_u8(out, pos, if ecn.is_some() { 0x03 } else { 0x02 })?;
  pos = write_varint(out, pos, first.largest())?;
  pos = write_varint(out, pos, ack_delay)?;
  pos = write_varint(out, pos, additional_u64)?;
  pos = write_varint(out, pos, first_range)?;

  let mut prev_smallest = first.smallest();
  for range in ranges.get(1..).unwrap_or(&[]) {
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    pos = write_varint(out, pos, gap)?;
    pos = write_varint(out, pos, range_len)?;
    prev_smallest = range.smallest();
  }

  if let Some(counts) = ecn {
    pos = write_varint(out, pos, counts.ect0())?;
    pos = write_varint(out, pos, counts.ect1())?;
    pos = write_varint(out, pos, counts.ecn_ce())?;
  }
  Ok(pos)
}

fn ack_frame_encoded_len(ack: &AckFrame<'_>) -> Result<usize, FrameError> {
  let additional_u64 =
    u64::try_from(ack.additional_ranges).map_err(|_| FrameError::InvalidAckRange)?;
  let mut len = 1usize
    .checked_add(varint::len_of(ack.largest_acked))
    .and_then(|v| v.checked_add(varint::len_of(ack.ack_delay)))
    .and_then(|v| v.checked_add(varint::len_of(additional_u64)))
    .and_then(|v| v.checked_add(varint::len_of(ack.first_ack_range)))
    .ok_or(FrameError::InvalidAckRange)?;

  let mut iter = ack.ranges();
  let first = iter.next().ok_or(FrameError::InvalidAckRange)?;
  let mut prev_smallest = first.smallest();
  for range in iter {
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    len = len
      .checked_add(varint::len_of(gap))
      .and_then(|v| v.checked_add(varint::len_of(range_len)))
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = range.smallest();
  }
  if let Some(counts) = ack.ecn {
    len = len
      .checked_add(varint::len_of(counts.ect0()))
      .and_then(|v| v.checked_add(varint::len_of(counts.ect1())))
      .and_then(|v| v.checked_add(varint::len_of(counts.ecn_ce())))
      .ok_or(FrameError::InvalidAckRange)?;
  }
  Ok(len)
}

pub(crate) fn frame_encoded_len(frame: &Frame<'_>) -> Result<usize, FrameError> {
  match frame {
    Frame::Padding(n) => {
      if *n == 0 {
        Err(FrameError::ZeroPadding)
      } else {
        Ok(*n)
      }
    }
    Frame::Ping | Frame::HandshakeDone => Ok(1),
    Frame::Ack(ack) => ack_frame_encoded_len(ack),
    Frame::ResetStream(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.error_code()))
        .saturating_add(varint::len_of(f.final_size())),
    ),
    Frame::StopSending(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.error_code())),
    ),
    Frame::Crypto(f) => {
      let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
      1usize
        .checked_add(varint::len_of(f.offset()))
        .and_then(|v| v.checked_add(varint::len_of(data_len)))
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::OffsetOverflow)
    }
    Frame::NewToken(f) => {
      let tok_len =
        u64::try_from(f.token().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      1usize
        .checked_add(varint::len_of(tok_len))
        .and_then(|v| v.checked_add(f.token().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
    Frame::Stream(f) => {
      let off_len = if f.offset() == 0 {
        0
      } else {
        varint::len_of(f.offset())
      };
      let len_field = if f.has_length() {
        let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
        varint::len_of(data_len)
      } else {
        0
      };
      1usize
        .checked_add(varint::len_of(f.stream_id()))
        .and_then(|v| v.checked_add(off_len))
        .and_then(|v| v.checked_add(len_field))
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::OffsetOverflow)
    }
    Frame::MaxData(f) => Ok(1usize.saturating_add(varint::len_of(f.max_data()))),
    Frame::MaxStreamData(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.max_stream_data())),
    ),
    Frame::MaxStreams(f) => Ok(1usize.saturating_add(varint::len_of(f.max_streams()))),
    Frame::DataBlocked(f) => Ok(1usize.saturating_add(varint::len_of(f.max_data()))),
    Frame::StreamDataBlocked(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.max_stream_data())),
    ),
    Frame::StreamsBlocked(f) => Ok(1usize.saturating_add(varint::len_of(f.max_streams()))),
    Frame::NewConnectionId(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.sequence_number()))
        .saturating_add(varint::len_of(f.retire_prior_to()))
        .saturating_add(1)
        .saturating_add(f.cid().len())
        .saturating_add(16),
    ),
    Frame::RetireConnectionId(f) => Ok(1usize.saturating_add(varint::len_of(f.sequence_number()))),
    Frame::PathChallenge(_) | Frame::PathResponse(_) => Ok(9),
    Frame::ConnectionClose(f) => {
      let ft_len = match f.frame_type() {
        Some(ft) => varint::len_of(ft),
        None => 0,
      };
      let reason_len =
        u64::try_from(f.reason().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      1usize
        .checked_add(varint::len_of(f.error_code()))
        .and_then(|v| v.checked_add(ft_len))
        .and_then(|v| v.checked_add(varint::len_of(reason_len)))
        .and_then(|v| v.checked_add(f.reason().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
    Frame::Datagram(f) => {
      let len_field = if f.has_length() {
        let data_len =
          u64::try_from(f.data().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
        varint::len_of(data_len)
      } else {
        0
      };
      1usize
        .checked_add(len_field)
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
  }
}

pub(crate) fn encode_frame(frame: &Frame<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
  let needed = frame_encoded_len(frame)?;
  if out.len() < needed {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )));
  }

  let mut pos = 0usize;
  match frame {
    Frame::Padding(n) => {
      let have = out.len();
      let dst = out
        .get_mut(..*n)
        .ok_or_else(|| FrameError::Buffer(BufferTooSmallDetail::new(*n, have)))?;
      dst.fill(0);
      Ok(*n)
    }
    Frame::Ping => write_u8(out, 0, 0x01),
    Frame::Ack(ack) => {
      let additional_u64 =
        u64::try_from(ack.additional_ranges).map_err(|_| FrameError::InvalidAckRange)?;
      pos = write_u8(out, pos, if ack.ecn.is_some() { 0x03 } else { 0x02 })?;
      pos = write_varint(out, pos, ack.largest_acked)?;
      pos = write_varint(out, pos, ack.ack_delay)?;
      pos = write_varint(out, pos, additional_u64)?;
      pos = write_varint(out, pos, ack.first_ack_range)?;
      let mut iter = ack.ranges();
      let first = iter.next().ok_or(FrameError::InvalidAckRange)?;
      let mut prev_smallest = first.smallest();
      for range in iter {
        let gap = prev_smallest
          .checked_sub(range.largest())
          .and_then(|v| v.checked_sub(2))
          .ok_or(FrameError::InvalidAckRange)?;
        let range_len = range.largest().saturating_sub(range.smallest());
        pos = write_varint(out, pos, gap)?;
        pos = write_varint(out, pos, range_len)?;
        prev_smallest = range.smallest();
      }
      if let Some(counts) = ack.ecn {
        pos = write_varint(out, pos, counts.ect0())?;
        pos = write_varint(out, pos, counts.ect1())?;
        pos = write_varint(out, pos, counts.ecn_ce())?;
      }
      Ok(pos)
    }
    Frame::ResetStream(f) => {
      pos = write_u8(out, pos, 0x04)?;
      pos = write_varint(out, pos, f.stream_id())?;
      pos = write_varint(out, pos, f.error_code())?;
      write_varint(out, pos, f.final_size())
    }
    Frame::StopSending(f) => {
      pos = write_u8(out, pos, 0x05)?;
      pos = write_varint(out, pos, f.stream_id())?;
      write_varint(out, pos, f.error_code())
    }
    Frame::Crypto(f) => {
      let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
      pos = write_u8(out, pos, 0x06)?;
      pos = write_varint(out, pos, f.offset())?;
      pos = write_varint(out, pos, data_len)?;
      write_slice(out, pos, f.data())
    }
    Frame::NewToken(f) => {
      let tok_len =
        u64::try_from(f.token().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      pos = write_u8(out, pos, 0x07)?;
      pos = write_varint(out, pos, tok_len)?;
      write_slice(out, pos, f.token())
    }
    Frame::Stream(f) => {
      let has_offset = f.offset() != 0;
      let ty = 0x08u8
        | if has_offset { 0x04 } else { 0 }
        | if f.has_length() { 0x02 } else { 0 }
        | if f.fin() { 0x01 } else { 0 };
      pos = write_u8(out, pos, ty)?;
      pos = write_varint(out, pos, f.stream_id())?;
      if has_offset {
        pos = write_varint(out, pos, f.offset())?;
      }
      if f.has_length() {
        let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
        pos = write_varint(out, pos, data_len)?;
      }
      write_slice(out, pos, f.data())
    }
    Frame::MaxData(f) => {
      pos = write_u8(out, pos, 0x10)?;
      write_varint(out, pos, f.max_data())
    }
    Frame::MaxStreamData(f) => {
      pos = write_u8(out, pos, 0x11)?;
      pos = write_varint(out, pos, f.stream_id())?;
      write_varint(out, pos, f.max_stream_data())
    }
    Frame::MaxStreams(f) => {
      let ty = match f.dir() {
        StreamDir::Bidi => 0x12,
        StreamDir::Uni => 0x13,
      };
      pos = write_u8(out, pos, ty)?;
      write_varint(out, pos, f.max_streams())
    }
    Frame::DataBlocked(f) => {
      pos = write_u8(out, pos, 0x14)?;
      write_varint(out, pos, f.max_data())
    }
    Frame::StreamDataBlocked(f) => {
      pos = write_u8(out, pos, 0x15)?;
      pos = write_varint(out, pos, f.stream_id())?;
      write_varint(out, pos, f.max_stream_data())
    }
    Frame::StreamsBlocked(f) => {
      let ty = match f.dir() {
        StreamDir::Bidi => 0x16,
        StreamDir::Uni => 0x17,
      };
      pos = write_u8(out, pos, ty)?;
      write_varint(out, pos, f.max_streams())
    }
    Frame::NewConnectionId(f) => {
      let cid_len = u8::try_from(f.cid().len())
        .map_err(|_| FrameError::InvalidConnectionIdLen(f.cid().len()))?;
      pos = write_u8(out, pos, 0x18)?;
      pos = write_varint(out, pos, f.sequence_number())?;
      pos = write_varint(out, pos, f.retire_prior_to())?;
      pos = write_u8(out, pos, cid_len)?;
      pos = write_slice(out, pos, f.cid().as_bytes())?;
      write_slice(out, pos, f.stateless_reset_token())
    }
    Frame::RetireConnectionId(f) => {
      pos = write_u8(out, pos, 0x19)?;
      write_varint(out, pos, f.sequence_number())
    }
    Frame::PathChallenge(f) => {
      pos = write_u8(out, pos, 0x1a)?;
      write_slice(out, pos, f.data())
    }
    Frame::PathResponse(f) => {
      pos = write_u8(out, pos, 0x1b)?;
      write_slice(out, pos, f.data())
    }
    Frame::ConnectionClose(f) => {
      let ty = if f.is_application() { 0x1d } else { 0x1c };
      let reason_len =
        u64::try_from(f.reason().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      pos = write_u8(out, pos, ty)?;
      pos = write_varint(out, pos, f.error_code())?;
      if let Some(ft) = f.frame_type() {
        pos = write_varint(out, pos, ft)?;
      }
      pos = write_varint(out, pos, reason_len)?;
      write_slice(out, pos, f.reason())
    }
    Frame::HandshakeDone => write_u8(out, 0, 0x1e),
    Frame::Datagram(f) => {
      let ty = if f.has_length() { 0x31 } else { 0x30 };
      pos = write_u8(out, pos, ty)?;
      if f.has_length() {
        let data_len =
          u64::try_from(f.data().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
        pos = write_varint(out, pos, data_len)?;
      }
      write_slice(out, pos, f.data())
    }
  }
}

#[inline]
fn write_u8(out: &mut [u8], pos: usize, byte: u8) -> Result<usize, FrameError> {
  let have = out.len();
  let slot = out
    .get_mut(pos)
    .ok_or_else(|| FrameError::Buffer(BufferTooSmallDetail::new(pos.saturating_add(1), have)))?;
  *slot = byte;
  Ok(pos.saturating_add(1))
}

#[inline]
fn write_slice(out: &mut [u8], pos: usize, src: &[u8]) -> Result<usize, FrameError> {
  let end = pos
    .checked_add(src.len())
    .ok_or(FrameError::OffsetOverflow)?;
  let have = out.len();
  let dst = out
    .get_mut(pos..)
    .and_then(|rest| rest.get_mut(..src.len()))
    .ok_or_else(|| FrameError::Buffer(BufferTooSmallDetail::new(end, have)))?;
  dst.copy_from_slice(src);
  Ok(end)
}

#[inline]
fn write_varint(out: &mut [u8], pos: usize, value: u64) -> Result<usize, FrameError> {
  let have = out.len();
  let dst = out.get_mut(pos..).ok_or_else(|| {
    FrameError::Buffer(BufferTooSmallDetail::new(
      pos.saturating_add(varint::len_of(value)),
      have,
    ))
  })?;
  let n = varint::encode(value, dst)?;
  Ok(pos.saturating_add(n))
}
