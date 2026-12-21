//! Write-into-slice HTTP/2 frame header and payload encoders (RFC 9113 §4 / §6
//! and RFC 9218 §7.1).

use crate::{
  FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE,
  error::{BufferTooSmallDetail, FrameError, H2Error},
  frame::{
    Flags, FrameHeader, FrameType, GOAWAY_MIN_PAYLOAD_LEN, PING_PAYLOAD_LEN, PRIORITY_PAYLOAD_LEN,
    PRIORITY_UPDATE_MIN_PAYLOAD_LEN, PrioritySpec, RST_STREAM_PAYLOAD_LEN, RawFrame, SETTING_LEN,
    Setting, Settings, WINDOW_UPDATE_PAYLOAD_LEN, is_valid_priority_field_value,
    settings::{validate_settings_sequence, write_setting},
  },
  stream_id::{MAX_STREAM_ID, StreamId},
};

/// Validates outbound known-frame header invariants before serializing a
/// 9-octet frame header (RFC 9113 §4.1 / §4.2 / §6 and RFC 9218 §7.1).
#[inline]
const fn validate_outbound_header(header: FrameHeader) -> Result<u8, FrameError> {
  let len = header.length();
  if len > MAX_MAX_FRAME_SIZE {
    return Err(FrameError::PayloadTooLarge(len));
  }
  let sid = header.stream_id();
  let ft = header.frame_type();
  let flags = header.flags().bits() & ft.defined_flags_mask();
  let masked = Flags::from_bits(flags);

  match ft {
    FrameType::Data => {
      if sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if masked.contains(Flags::PADDED) && len < 1 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Headers => {
      if sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      let pad_field = if masked.contains(Flags::PADDED) {
        1u32
      } else {
        0u32
      };
      let prio_field = if masked.contains(Flags::PRIORITY) {
        5u32
      } else {
        0u32
      };
      if len < pad_field.saturating_add(prio_field) {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Priority => {
      if sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if len != 5 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::RstStream => {
      if sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if len != 4 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Settings => {
      if !sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if masked.contains(Flags::ACK) {
        if len != 0 {
          return Err(FrameError::FrameSizeError);
        }
      } else if !matches!(len.checked_rem(6), Some(0)) {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::PushPromise => {
      if !sid.is_client_initiated() {
        return Err(FrameError::ProtocolError);
      }
      let mandatory = if masked.contains(Flags::PADDED) {
        5u32
      } else {
        4u32
      };
      if len < mandatory {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Ping => {
      if !sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if len != 8 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::GoAway => {
      if !sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if len < 8 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::WindowUpdate => {
      if len != 4 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Continuation => {
      if sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
    }
    FrameType::PriorityUpdate => {
      if !sid.is_zero() {
        return Err(FrameError::ProtocolError);
      }
      if len < 4 {
        return Err(FrameError::FrameSizeError);
      }
    }
    FrameType::Unknown(code) => {
      if !FrameType::from_code(code).is_unknown() {
        return Err(FrameError::ProtocolError);
      }
    }
  }
  Ok(flags)
}

/// Encodes a 9-octet HTTP/2 frame header into `out`, returning
/// [`FRAME_HEADER_LEN`] (`9`).
///
/// Validates known-frame stream associations, fixed/minimum payload lengths,
/// and `SETTINGS` `ACK` constraints before writing, clears the reserved high
/// bit of the stream identifier, and masks off any flag bits undefined for
/// known frame types (RFC 9113 §4.1), while preserving unknown extension
/// frames verbatim. Leaves `out` unmodified on error.
#[inline]
pub fn encode_header(header: FrameHeader, out: &mut [u8]) -> Result<usize, FrameError> {
  let flags = validate_outbound_header(header)?;
  let have = out.len();
  let Some((dst, _)) = out.split_first_chunk_mut::<FRAME_HEADER_LEN>() else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      FRAME_HEADER_LEN,
      have,
    )));
  };
  let [_, l0, l1, l2] = header.length().to_be_bytes();
  let [s0, s1, s2, s3] = header.stream_id().get().to_be_bytes();
  *dst = [
    l0,
    l1,
    l2,
    header.frame_type().code(),
    flags,
    s0,
    s1,
    s2,
    s3,
  ];
  Ok(FRAME_HEADER_LEN)
}

#[inline]
fn encode_priority_spec(spec: PrioritySpec) -> [u8; PRIORITY_PAYLOAD_LEN] {
  let [d0, d1, d2, d3] = spec.dependency().get().to_be_bytes();
  let b0 = if spec.exclusive() { d0 | 0x80 } else { d0 };
  [b0, d1, d2, d3, spec.weight()]
}

#[inline]
fn reserve_frame(out: &mut [u8], payload_len: usize) -> Result<(u32, usize), FrameError> {
  let len_u32 = u32::try_from(payload_len).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
  if len_u32 > MAX_MAX_FRAME_SIZE {
    return Err(FrameError::PayloadTooLarge(len_u32));
  }
  let total = FRAME_HEADER_LEN
    .checked_add(payload_len)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  if out.len() < total {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      total,
      out.len(),
    )));
  }
  Ok((len_u32, total))
}

#[inline]
fn write_bytes(out: &mut [u8], at: usize, src: &[u8]) -> Result<usize, FrameError> {
  let have = out.len();
  let Some(end) = at.checked_add(src.len()) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      usize::MAX,
      have,
    )));
  };
  let Some(rest) = out.get_mut(at..) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(end, have)));
  };
  let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(end, have)));
  };
  dst.copy_from_slice(src);
  Ok(end)
}

/// Encodes an unpadded `DATA` frame (header + payload) into `out`.
#[inline]
pub fn encode_data(
  stream_id: StreamId,
  payload: &[u8],
  end_stream: bool,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if stream_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let (len_u32, total) = reserve_frame(out, payload.len())?;
  let flags = if end_stream {
    Flags::EMPTY.with(Flags::END_STREAM)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(len_u32, FrameType::Data, flags, stream_id)?;
  let at = encode_header(hdr, out)?;
  let _ = write_bytes(out, at, payload)?;
  Ok(total)
}

/// Encodes an unpadded `HEADERS` frame (header + field block fragment) into `out`.
#[inline]
pub fn encode_headers(
  stream_id: StreamId,
  fragment: &[u8],
  end_stream: bool,
  end_headers: bool,
  priority: Option<PrioritySpec>,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if stream_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let prio_len = if priority.is_some() {
    PRIORITY_PAYLOAD_LEN
  } else {
    0
  };
  let payload_len = fragment
    .len()
    .checked_add(prio_len)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let mut flags = Flags::EMPTY;
  if end_stream {
    flags = flags.with(Flags::END_STREAM);
  }
  if end_headers {
    flags = flags.with(Flags::END_HEADERS);
  }
  if priority.is_some() {
    flags = flags.with(Flags::PRIORITY);
  }
  let hdr = FrameHeader::new(len_u32, FrameType::Headers, flags, stream_id)?;
  let mut at = encode_header(hdr, out)?;
  if let Some(spec) = priority {
    let encoded = encode_priority_spec(spec);
    at = write_bytes(out, at, &encoded)?;
  }
  let _ = write_bytes(out, at, fragment)?;
  Ok(total)
}

/// Encodes a `PRIORITY` frame into `out`.
#[inline]
pub fn encode_priority(
  stream_id: StreamId,
  priority: PrioritySpec,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if stream_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let (len_u32, total) = reserve_frame(out, PRIORITY_PAYLOAD_LEN)?;
  let hdr = FrameHeader::new(len_u32, FrameType::Priority, Flags::EMPTY, stream_id)?;
  let at = encode_header(hdr, out)?;
  let encoded = encode_priority_spec(priority);
  let _ = write_bytes(out, at, &encoded)?;
  Ok(total)
}

/// Encodes a `RST_STREAM` frame into `out`.
#[inline]
pub fn encode_rst_stream(
  stream_id: StreamId,
  error_code: H2Error,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if stream_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let (len_u32, total) = reserve_frame(out, RST_STREAM_PAYLOAD_LEN)?;
  let hdr = FrameHeader::new(len_u32, FrameType::RstStream, Flags::EMPTY, stream_id)?;
  let at = encode_header(hdr, out)?;
  let _ = write_bytes(out, at, &error_code.code().to_be_bytes())?;
  Ok(total)
}

/// Encodes an empty `SETTINGS` acknowledgement (`ACK`) frame into `out`.
#[inline]
pub fn encode_settings_ack(out: &mut [u8]) -> Result<usize, FrameError> {
  let hdr = FrameHeader::new(
    0,
    FrameType::Settings,
    Flags::EMPTY.with(Flags::ACK),
    StreamId::ZERO,
  )?;
  encode_header(hdr, out)
}

/// Encodes a `SETTINGS` frame from a validated [`Settings`] struct into `out`,
/// emitting only parameters that differ from the RFC 9113 §6.5.2 defaults.
///
/// Rejects undersized destinations before writing any bytes and reports the
/// complete required length (`9 + settings.encoded_len()`) in
/// [`BufferTooSmallDetail::needed`].
#[inline]
pub fn encode_settings(settings: &Settings, out: &mut [u8]) -> Result<usize, FrameError> {
  let payload_len = settings.encoded_len();
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let hdr = FrameHeader::new(len_u32, FrameType::Settings, Flags::EMPTY, StreamId::ZERO)?;
  let at = encode_header(hdr, out)?;
  let Some(payload_dst) = out.get_mut(at..total) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(
      total,
      out.len(),
    )));
  };
  let written = settings.encode_payload(payload_dst)?;
  Ok(at.saturating_add(written))
}

/// Encodes a `SETTINGS` frame from an explicit slice of raw [`Setting`]
/// parameters into `out`.
///
/// Validates every known parameter via [`Setting::validate`] and enforces
/// RFC 8441 §3 ordering (no `1` to `0` downgrade on
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL`) before writing, preserving unknown
/// identifiers and legal duplicates in wire order. Leaves `out` unmodified on
/// error.
#[inline]
pub fn encode_settings_params(params: &[Setting], out: &mut [u8]) -> Result<usize, FrameError> {
  validate_settings_sequence(params.iter().copied())?;
  let payload_len = params
    .len()
    .checked_mul(SETTING_LEN)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let hdr = FrameHeader::new(len_u32, FrameType::Settings, Flags::EMPTY, StreamId::ZERO)?;
  let mut at = encode_header(hdr, out)?;
  for setting in params {
    at = write_setting(out, at, setting.id(), setting.value())?;
  }
  Ok(total)
}

/// Encodes an unpadded `PUSH_PROMISE` frame into `out`, enforcing RFC 9113
/// §5.1.1 / §6.6 stream-ID parity (odd associated stream, even non-zero
/// promised stream).
#[inline]
pub fn encode_push_promise(
  stream_id: StreamId,
  promised_stream_id: StreamId,
  fragment: &[u8],
  end_headers: bool,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  crate::frame::validate_push_promise_ids(stream_id, promised_stream_id)?;
  let payload_len = fragment
    .len()
    .checked_add(4)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let flags = if end_headers {
    Flags::EMPTY.with(Flags::END_HEADERS)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(len_u32, FrameType::PushPromise, flags, stream_id)?;
  let at = encode_header(hdr, out)?;
  let at = write_bytes(out, at, &promised_stream_id.get().to_be_bytes())?;
  let _ = write_bytes(out, at, fragment)?;
  Ok(total)
}

/// Encodes a `PING` frame into `out`.
#[inline]
pub fn encode_ping(
  opaque_data: &[u8; PING_PAYLOAD_LEN],
  ack: bool,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  let (len_u32, total) = reserve_frame(out, PING_PAYLOAD_LEN)?;
  let flags = if ack {
    Flags::EMPTY.with(Flags::ACK)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(len_u32, FrameType::Ping, flags, StreamId::ZERO)?;
  let at = encode_header(hdr, out)?;
  let _ = write_bytes(out, at, opaque_data)?;
  Ok(total)
}

/// Encodes a `GOAWAY` frame into `out`.
#[inline]
pub fn encode_goaway(
  last_stream_id: StreamId,
  error_code: H2Error,
  debug_data: &[u8],
  out: &mut [u8],
) -> Result<usize, FrameError> {
  let payload_len = debug_data
    .len()
    .checked_add(GOAWAY_MIN_PAYLOAD_LEN)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let hdr = FrameHeader::new(len_u32, FrameType::GoAway, Flags::EMPTY, StreamId::ZERO)?;
  let at = encode_header(hdr, out)?;
  let at = write_bytes(out, at, &last_stream_id.get().to_be_bytes())?;
  let at = write_bytes(out, at, &error_code.code().to_be_bytes())?;
  let _ = write_bytes(out, at, debug_data)?;
  Ok(total)
}

/// Encodes a `WINDOW_UPDATE` frame into `out`, rejecting increments of `0` or
/// values above `2^31 - 1`.
#[inline]
pub fn encode_window_update(
  stream_id: StreamId,
  increment: u32,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if increment == 0 || increment > MAX_STREAM_ID {
    return Err(FrameError::ProtocolError);
  }
  let (len_u32, total) = reserve_frame(out, WINDOW_UPDATE_PAYLOAD_LEN)?;
  let hdr = FrameHeader::new(len_u32, FrameType::WindowUpdate, Flags::EMPTY, stream_id)?;
  let at = encode_header(hdr, out)?;
  let _ = write_bytes(out, at, &increment.to_be_bytes())?;
  Ok(total)
}

/// Encodes a `CONTINUATION` frame into `out`.
#[inline]
pub fn encode_continuation(
  stream_id: StreamId,
  fragment: &[u8],
  end_headers: bool,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if stream_id.is_zero() {
    return Err(FrameError::ProtocolError);
  }
  let (len_u32, total) = reserve_frame(out, fragment.len())?;
  let flags = if end_headers {
    Flags::EMPTY.with(Flags::END_HEADERS)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(len_u32, FrameType::Continuation, flags, stream_id)?;
  let at = encode_header(hdr, out)?;
  let _ = write_bytes(out, at, fragment)?;
  Ok(total)
}

/// Encodes an RFC 9218 §7.1 `PRIORITY_UPDATE` frame (`0x10`) into `out`.
///
/// Rejects `prioritized_element_id == 0` and syntactically invalid RFC 8941
/// §4.2.2 Structured Fields Dictionary values with [`FrameError::ProtocolError`]
/// before writing, leaving `out` unmodified on error.
#[inline]
pub fn encode_priority_update(
  prioritized_element_id: StreamId,
  priority_field_value: &[u8],
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if prioritized_element_id.is_zero() || !is_valid_priority_field_value(priority_field_value) {
    return Err(FrameError::ProtocolError);
  }
  let payload_len = priority_field_value
    .len()
    .checked_add(PRIORITY_UPDATE_MIN_PAYLOAD_LEN)
    .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
  let (len_u32, total) = reserve_frame(out, payload_len)?;
  let hdr = FrameHeader::new(
    len_u32,
    FrameType::PriorityUpdate,
    Flags::EMPTY,
    StreamId::ZERO,
  )?;
  let at = encode_header(hdr, out)?;
  let at = write_bytes(out, at, &prioritized_element_id.get().to_be_bytes())?;
  let _ = write_bytes(out, at, priority_field_value)?;
  Ok(total)
}

/// Encodes any [`RawFrame`] into `out`, returning the total bytes written.
///
/// Padded frames (`Data`, `Headers`, `PushPromise`) are emitted unpadded;
/// `Settings` preserves its raw parameter bytes verbatim.
#[inline]
pub fn encode_frame(frame: &RawFrame<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
  match frame {
    RawFrame::Data(f) => encode_data(f.stream_id(), f.payload(), f.end_stream(), out),
    RawFrame::Headers(f) => encode_headers(
      f.stream_id(),
      f.fragment(),
      f.end_stream(),
      f.end_headers(),
      f.priority(),
      out,
    ),
    RawFrame::Priority(f) => encode_priority(f.stream_id(), f.priority(), out),
    RawFrame::RstStream(f) => encode_rst_stream(f.stream_id(), f.error_code(), out),
    RawFrame::Settings(f) => {
      if f.is_ack() {
        encode_settings_ack(out)
      } else {
        let raw_params = f.raw_params();
        if !raw_params.as_chunks::<SETTING_LEN>().1.is_empty() {
          return Err(FrameError::FrameSizeError);
        }
        validate_settings_sequence(f.params())?;
        let (len_u32, total) = reserve_frame(out, raw_params.len())?;
        let hdr = FrameHeader::new(len_u32, FrameType::Settings, Flags::EMPTY, StreamId::ZERO)?;
        let at = encode_header(hdr, out)?;
        let _ = write_bytes(out, at, raw_params)?;
        Ok(total)
      }
    }
    RawFrame::PushPromise(f) => encode_push_promise(
      f.stream_id(),
      f.promised_stream_id(),
      f.fragment(),
      f.end_headers(),
      out,
    ),
    RawFrame::Ping(f) => encode_ping(f.opaque_data(), f.is_ack(), out),
    RawFrame::GoAway(f) => encode_goaway(f.last_stream_id(), f.error_code(), f.debug_data(), out),
    RawFrame::WindowUpdate(f) => encode_window_update(f.stream_id(), f.increment(), out),
    RawFrame::Continuation(f) => {
      encode_continuation(f.stream_id(), f.fragment(), f.end_headers(), out)
    }
    RawFrame::PriorityUpdate(f) => {
      encode_priority_update(f.prioritized_element_id(), f.priority_field_value(), out)
    }
    RawFrame::Unknown(u) => {
      if !FrameType::from_code(u.frame_type()).is_unknown() {
        return Err(FrameError::ProtocolError);
      }
      let (len_u32, total) = reserve_frame(out, u.payload().len())?;
      let hdr = FrameHeader::new(
        len_u32,
        FrameType::Unknown(u.frame_type()),
        u.flags(),
        u.stream_id(),
      )?;
      let at = encode_header(hdr, out)?;
      let _ = write_bytes(out, at, u.payload())?;
      Ok(total)
    }
  }
}
