//! Zero-copy HTTP/2 frame header and payload decoders (RFC 9113 §4 / §6 and
//! RFC 9218 §7.1).

use crate::{
  FRAME_HEADER_LEN,
  error::{FrameError, H2Error, TruncatedDetail},
  frame::{
    ContinuationFrame, DataFrame, Flags, FrameHeader, FrameType, GoAwayFrame, HeadersFrame,
    PING_PAYLOAD_LEN, PRIORITY_PAYLOAD_LEN, PingFrame, PriorityFrame, PrioritySpec,
    PriorityUpdateFrame, PushPromiseFrame, RST_STREAM_PAYLOAD_LEN, RawFrame, RstStreamFrame,
    SettingsFrame, UnknownFrame, WINDOW_UPDATE_PAYLOAD_LEN, WindowUpdateFrame,
  },
  stream_id::StreamId,
};

/// Decodes a 9-octet HTTP/2 frame header from the front of `input`
/// (RFC 9113 §4.1).
///
/// Returns [`FrameError::Truncated`] with the exact remaining header byte count
/// when `input.len() < 9`. Clears the reserved high bit of the stream
/// identifier per RFC 9113 §4.1.
#[inline]
pub fn decode_header(input: &[u8]) -> Result<FrameHeader, FrameError> {
  let Some((hdr, _)) = input.split_first_chunk::<FRAME_HEADER_LEN>() else {
    return Err(FrameError::Truncated(TruncatedDetail::new(
      FRAME_HEADER_LEN.saturating_sub(input.len()),
    )));
  };
  let [l0, l1, l2, ty, fl, s0, s1, s2, s3] = *hdr;
  let length = u32::from_be_bytes([0, l0, l1, l2]);
  let frame_type = FrameType::from_code(ty);
  let flags = Flags::from_bits(fl);
  let stream_id = StreamId::from_wire(u32::from_be_bytes([s0, s1, s2, s3]));
  Ok(FrameHeader::from_wire(length, frame_type, flags, stream_id))
}

/// Decodes one complete frame (header + payload) from the front of `input`,
/// enforcing `max_frame_size` immediately after parsing the 9-octet header.
///
/// Returns `(bytes_consumed, frame)`. If the declared payload length exceeds
/// `max_frame_size`, returns [`FrameError::PayloadTooLarge`] before waiting for
/// the full payload bytes so oversized frames are rejected without buffering.
#[inline]
pub fn decode_frame(
  input: &[u8],
  max_frame_size: u32,
) -> Result<(usize, RawFrame<'_>), FrameError> {
  let header = decode_header(input)?;
  let payload_len = header.length();
  if payload_len > max_frame_size {
    return Err(FrameError::PayloadTooLarge(payload_len));
  }
  let payload_usize =
    usize::try_from(payload_len).map_err(|_| FrameError::PayloadTooLarge(payload_len))?;
  let total = FRAME_HEADER_LEN
    .checked_add(payload_usize)
    .ok_or(FrameError::PayloadTooLarge(payload_len))?;
  let Some(payload) = input.get(FRAME_HEADER_LEN..total) else {
    return Err(FrameError::Truncated(TruncatedDetail::new(
      total.saturating_sub(input.len()),
    )));
  };
  let frame = decode_payload_exact(header, payload)?;
  Ok((total, frame))
}

/// Decodes and validates a frame payload given its already-decoded
/// [`FrameHeader`].
///
/// `payload.len()` must match `header.length()` (returns
/// [`FrameError::Truncated`] if shorter, [`FrameError::FrameSizeError`] if
/// longer).
#[inline]
pub fn decode_payload(header: FrameHeader, payload: &[u8]) -> Result<RawFrame<'_>, FrameError> {
  let expected =
    usize::try_from(header.length()).map_err(|_| FrameError::PayloadTooLarge(header.length()))?;
  if payload.len() < expected {
    return Err(FrameError::Truncated(TruncatedDetail::new(
      expected.saturating_sub(payload.len()),
    )));
  }
  if payload.len() > expected {
    return Err(FrameError::FrameSizeError);
  }
  if let FrameType::Unknown(code) = header.frame_type()
    && !FrameType::from_code(code).is_unknown()
  {
    return Err(FrameError::ProtocolError);
  }
  decode_payload_exact(header, payload)
}

/// Dispatches a payload whose length already matches `header.length()` and
/// whose `header.frame_type()` is canonical.
#[inline(always)]
fn decode_payload_exact(header: FrameHeader, payload: &[u8]) -> Result<RawFrame<'_>, FrameError> {
  match header.frame_type() {
    FrameType::Data => decode_data(header, payload).map(RawFrame::Data),
    FrameType::Headers => decode_headers(header, payload).map(RawFrame::Headers),
    FrameType::Priority => decode_priority(header, payload).map(RawFrame::Priority),
    FrameType::RstStream => decode_rst_stream(header, payload).map(RawFrame::RstStream),
    FrameType::Settings => decode_settings(header, payload).map(RawFrame::Settings),
    FrameType::PushPromise => decode_push_promise(header, payload).map(RawFrame::PushPromise),
    FrameType::Ping => decode_ping(header, payload).map(RawFrame::Ping),
    FrameType::GoAway => decode_goaway(header, payload).map(RawFrame::GoAway),
    FrameType::WindowUpdate => decode_window_update(header, payload).map(RawFrame::WindowUpdate),
    FrameType::Continuation => decode_continuation(header, payload).map(RawFrame::Continuation),
    FrameType::PriorityUpdate => {
      decode_priority_update(header, payload).map(RawFrame::PriorityUpdate)
    }
    FrameType::Unknown(code) => Ok(RawFrame::Unknown(UnknownFrame::from_decoded(
      code,
      header.flags(),
      header.stream_id(),
      payload,
    ))),
  }
}

#[inline]
fn decode_priority_spec(bytes: &[u8; PRIORITY_PAYLOAD_LEN]) -> PrioritySpec {
  let [d0, d1, d2, d3, weight] = *bytes;
  let exclusive = (d0 & 0x80) != 0;
  let dependency = StreamId::from_wire(u32::from_be_bytes([d0, d1, d2, d3]));
  PrioritySpec::new(exclusive, dependency, weight)
}

#[inline]
fn strip_padding(rest: &[u8], pad_len: Option<u8>) -> Result<&[u8], FrameError> {
  let Some(pad) = pad_len else {
    return Ok(rest);
  };
  let pad_usize = usize::from(pad);
  let Some(unpadded_len) = rest.len().checked_sub(pad_usize) else {
    return Err(FrameError::ProtocolError);
  };
  rest.get(..unpadded_len).ok_or(FrameError::ProtocolError)
}

#[inline]
fn decode_data(header: FrameHeader, payload: &[u8]) -> Result<DataFrame<'_>, FrameError> {
  if header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let end_stream = header.flags().contains(Flags::END_STREAM);
  let (pad_len, rest) = if header.flags().contains(Flags::PADDED) {
    let Some((&pad, r)) = payload.split_first() else {
      return Err(FrameError::FrameSizeError);
    };
    (Some(pad), r)
  } else {
    (None, payload)
  };
  let data = strip_padding(rest, pad_len)?;
  Ok(DataFrame::from_decoded(
    header.stream_id(),
    end_stream,
    pad_len,
    header.length(),
    data,
  ))
}

#[inline]
fn decode_headers(header: FrameHeader, payload: &[u8]) -> Result<HeadersFrame<'_>, FrameError> {
  if header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let flags = header.flags();
  let end_stream = flags.contains(Flags::END_STREAM);
  let end_headers = flags.contains(Flags::END_HEADERS);
  let (pad_len, mut rest) = if flags.contains(Flags::PADDED) {
    let Some((&pad, r)) = payload.split_first() else {
      return Err(FrameError::FrameSizeError);
    };
    (Some(pad), r)
  } else {
    (None, payload)
  };
  let priority = if flags.contains(Flags::PRIORITY) {
    let Some((spec_bytes, r)) = rest.split_first_chunk::<PRIORITY_PAYLOAD_LEN>() else {
      return Err(FrameError::FrameSizeError);
    };
    rest = r;
    Some(decode_priority_spec(spec_bytes))
  } else {
    None
  };
  let fragment = strip_padding(rest, pad_len)?;
  Ok(HeadersFrame::from_decoded(
    header.stream_id(),
    end_stream,
    end_headers,
    pad_len,
    priority,
    fragment,
  ))
}

#[inline]
fn decode_priority(header: FrameHeader, payload: &[u8]) -> Result<PriorityFrame, FrameError> {
  if header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let Some((spec_bytes, rest)) = payload.split_first_chunk::<PRIORITY_PAYLOAD_LEN>() else {
    return Err(FrameError::FrameSizeError);
  };
  if !rest.is_empty() {
    return Err(FrameError::FrameSizeError);
  }
  PriorityFrame::new(header.stream_id(), decode_priority_spec(spec_bytes))
}

#[inline]
fn decode_rst_stream(header: FrameHeader, payload: &[u8]) -> Result<RstStreamFrame, FrameError> {
  if header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let Some((code_bytes, rest)) = payload.split_first_chunk::<RST_STREAM_PAYLOAD_LEN>() else {
    return Err(FrameError::FrameSizeError);
  };
  if !rest.is_empty() {
    return Err(FrameError::FrameSizeError);
  }
  let code = H2Error::from_code(u32::from_be_bytes(*code_bytes));
  RstStreamFrame::new(header.stream_id(), code)
}

#[inline]
fn decode_settings(header: FrameHeader, payload: &[u8]) -> Result<SettingsFrame<'_>, FrameError> {
  if !header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  if header.flags().contains(Flags::ACK) {
    if !payload.is_empty() {
      return Err(FrameError::FrameSizeError);
    }
    return Ok(SettingsFrame::ack());
  }
  SettingsFrame::new(payload)
}

#[inline]
fn decode_push_promise(
  header: FrameHeader,
  payload: &[u8],
) -> Result<PushPromiseFrame<'_>, FrameError> {
  if !header.stream_id().is_client_initiated() {
    return Err(FrameError::ProtocolError);
  }
  let flags = header.flags();
  let end_headers = flags.contains(Flags::END_HEADERS);
  let (pad_len, rest) = if flags.contains(Flags::PADDED) {
    let Some((&pad, r)) = payload.split_first() else {
      return Err(FrameError::FrameSizeError);
    };
    (Some(pad), r)
  } else {
    (None, payload)
  };
  let Some((id_bytes, rest)) = rest.split_first_chunk::<4>() else {
    return Err(FrameError::FrameSizeError);
  };
  let promised = StreamId::from_wire(u32::from_be_bytes(*id_bytes));
  crate::frame::validate_push_promise_ids(header.stream_id(), promised)?;
  let fragment = strip_padding(rest, pad_len)?;
  Ok(PushPromiseFrame::from_decoded(
    header.stream_id(),
    promised,
    end_headers,
    pad_len,
    fragment,
  ))
}

#[inline]
fn decode_ping(header: FrameHeader, payload: &[u8]) -> Result<PingFrame, FrameError> {
  if !header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let Some((opaque, rest)) = payload.split_first_chunk::<PING_PAYLOAD_LEN>() else {
    return Err(FrameError::FrameSizeError);
  };
  if !rest.is_empty() {
    return Err(FrameError::FrameSizeError);
  }
  Ok(PingFrame::new(*opaque, header.flags().contains(Flags::ACK)))
}

#[inline]
fn decode_goaway(header: FrameHeader, payload: &[u8]) -> Result<GoAwayFrame<'_>, FrameError> {
  if !header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let Some((fixed, debug_data)) = payload.split_first_chunk::<8>() else {
    return Err(FrameError::FrameSizeError);
  };
  let [s0, s1, s2, s3, e0, e1, e2, e3] = *fixed;
  let last_stream_id = StreamId::from_wire(u32::from_be_bytes([s0, s1, s2, s3]));
  let error_code = H2Error::from_code(u32::from_be_bytes([e0, e1, e2, e3]));
  GoAwayFrame::new(last_stream_id, error_code, debug_data)
}

#[inline]
fn decode_window_update(
  header: FrameHeader,
  payload: &[u8],
) -> Result<WindowUpdateFrame, FrameError> {
  let Some((inc_bytes, rest)) = payload.split_first_chunk::<WINDOW_UPDATE_PAYLOAD_LEN>() else {
    return Err(FrameError::FrameSizeError);
  };
  if !rest.is_empty() {
    return Err(FrameError::FrameSizeError);
  }
  let increment = StreamId::from_wire(u32::from_be_bytes(*inc_bytes)).get();
  WindowUpdateFrame::new(header.stream_id(), increment)
}

#[inline]
fn decode_continuation(
  header: FrameHeader,
  payload: &[u8],
) -> Result<ContinuationFrame<'_>, FrameError> {
  ContinuationFrame::new(
    header.stream_id(),
    payload,
    header.flags().contains(Flags::END_HEADERS),
  )
}

#[inline]
fn decode_priority_update(
  header: FrameHeader,
  payload: &[u8],
) -> Result<PriorityUpdateFrame<'_>, FrameError> {
  if !header.stream_id().is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let Some((id_bytes, value)) = payload.split_first_chunk::<4>() else {
    return Err(FrameError::FrameSizeError);
  };
  let element_id = StreamId::from_wire(u32::from_be_bytes(*id_bytes));
  if element_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  Ok(PriorityUpdateFrame::from_decoded(element_id, value))
}
