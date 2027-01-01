//! HTTP/2 framing layer (RFC 9113 §4 / §6 and RFC 9218 §7.1): 9-octet frame
//! headers, frame flags, all standard HTTP/2 frame payloads, `PRIORITY_UPDATE`
//! (`0x10`), and unknown-frame passthrough.

mod decode;
mod encode;
mod settings;
pub(crate) mod sf;

use core::fmt;

use derive_more::{Display, IsVariant, TryUnwrap};

use crate::{
  MAX_MAX_FRAME_SIZE,
  error::{FrameError, H2Error},
  stream_id::{MAX_STREAM_ID, StreamId},
};

pub use decode::{decode_frame, decode_header, decode_payload};
pub use encode::{
  encode_continuation, encode_data, encode_frame, encode_goaway, encode_header, encode_headers,
  encode_ping, encode_priority, encode_priority_update, encode_push_promise, encode_rst_stream,
  encode_settings, encode_settings_ack, encode_settings_params, encode_window_update,
};
pub use settings::{
  SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_PUSH, SETTING_HEADER_TABLE_SIZE,
  SETTING_INITIAL_WINDOW_SIZE, SETTING_LEN, SETTING_MAX_CONCURRENT_STREAMS, SETTING_MAX_FRAME_SIZE,
  SETTING_MAX_HEADER_LIST_SIZE, SETTING_NO_RFC7540_PRIORITIES, Setting, Settings, SettingsIter,
  SettingsUpdate,
};

/// Wire length in octets of a `PRIORITY` payload (RFC 9113 §6.3).
pub const PRIORITY_PAYLOAD_LEN: usize = 5;
/// Wire length in octets of a `RST_STREAM` payload (RFC 9113 §6.4).
pub const RST_STREAM_PAYLOAD_LEN: usize = 4;
/// Wire length in octets of a `PING` payload (RFC 9113 §6.7).
pub const PING_PAYLOAD_LEN: usize = 8;
/// Minimum wire length in octets of a `GOAWAY` payload (RFC 9113 §6.8).
pub const GOAWAY_MIN_PAYLOAD_LEN: usize = 8;
/// Wire length in octets of a `WINDOW_UPDATE` payload (RFC 9113 §6.9).
pub const WINDOW_UPDATE_PAYLOAD_LEN: usize = 4;
/// Minimum wire length in octets of a `PRIORITY_UPDATE` payload (RFC 9218 §7.1).
pub const PRIORITY_UPDATE_MIN_PAYLOAD_LEN: usize = 4;

/// HTTP/2 frame type code (RFC 9113 §6 and RFC 9218 §7.1).
///
/// Unrecognized 8-bit frame types are preserved losslessly in
/// [`FrameType::Unknown`] so callers can ignore and discard them per
/// RFC 9113 §4.1.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant, TryUnwrap, Display)]
#[try_unwrap(ref, ref_mut)]
#[display("{}", self.as_str())]
#[non_exhaustive]
pub enum FrameType {
  /// `DATA` (`0x00`, RFC 9113 §6.1).
  Data,
  /// `HEADERS` (`0x01`, RFC 9113 §6.2).
  Headers,
  /// `PRIORITY` (`0x02`, deprecated by RFC 9113 §6.3).
  Priority,
  /// `RST_STREAM` (`0x03`, RFC 9113 §6.4).
  RstStream,
  /// `SETTINGS` (`0x04`, RFC 9113 §6.5).
  Settings,
  /// `PUSH_PROMISE` (`0x05`, RFC 9113 §6.6).
  PushPromise,
  /// `PING` (`0x06`, RFC 9113 §6.7).
  Ping,
  /// `GOAWAY` (`0x07`, RFC 9113 §6.8).
  GoAway,
  /// `WINDOW_UPDATE` (`0x08`, RFC 9113 §6.9).
  WindowUpdate,
  /// `CONTINUATION` (`0x09`, RFC 9113 §6.10).
  Continuation,
  /// `PRIORITY_UPDATE` for request streams (`0x10`, RFC 9218 §7.1).
  PriorityUpdate,
  /// An unrecognized or extension frame type code (RFC 9113 §4.1).
  Unknown(u8),
}

impl FrameType {
  /// Decodes an 8-bit wire frame type into [`FrameType`].
  #[inline]
  pub const fn from_code(code: u8) -> Self {
    match code {
      0x00 => Self::Data,
      0x01 => Self::Headers,
      0x02 => Self::Priority,
      0x03 => Self::RstStream,
      0x04 => Self::Settings,
      0x05 => Self::PushPromise,
      0x06 => Self::Ping,
      0x07 => Self::GoAway,
      0x08 => Self::WindowUpdate,
      0x09 => Self::Continuation,
      0x10 => Self::PriorityUpdate,
      other => Self::Unknown(other),
    }
  }

  /// Returns the 8-bit wire frame type code.
  #[inline]
  pub const fn code(self) -> u8 {
    match self {
      Self::Data => 0x00,
      Self::Headers => 0x01,
      Self::Priority => 0x02,
      Self::RstStream => 0x03,
      Self::Settings => 0x04,
      Self::PushPromise => 0x05,
      Self::Ping => 0x06,
      Self::GoAway => 0x07,
      Self::WindowUpdate => 0x08,
      Self::Continuation => 0x09,
      Self::PriorityUpdate => 0x10,
      Self::Unknown(code) => code,
    }
  }

  /// Returns the canonical RFC frame type name, or `"UNKNOWN"` for unknown
  /// extension types.
  #[inline]
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Data => "DATA",
      Self::Headers => "HEADERS",
      Self::Priority => "PRIORITY",
      Self::RstStream => "RST_STREAM",
      Self::Settings => "SETTINGS",
      Self::PushPromise => "PUSH_PROMISE",
      Self::Ping => "PING",
      Self::GoAway => "GOAWAY",
      Self::WindowUpdate => "WINDOW_UPDATE",
      Self::Continuation => "CONTINUATION",
      Self::PriorityUpdate => "PRIORITY_UPDATE",
      Self::Unknown(_) => "UNKNOWN",
    }
  }

  /// Returns the bitmask of flags defined for this frame type (RFC 9113 §4.1 /
  /// §6 and RFC 9218 §7.1). Unknown extension types return `0xff` so their
  /// flags are preserved verbatim.
  #[inline]
  pub const fn defined_flags_mask(self) -> u8 {
    match self {
      Self::Data => Flags::END_STREAM | Flags::PADDED,
      Self::Headers => Flags::END_STREAM | Flags::END_HEADERS | Flags::PADDED | Flags::PRIORITY,
      Self::Priority
      | Self::RstStream
      | Self::GoAway
      | Self::WindowUpdate
      | Self::PriorityUpdate => 0x00,
      Self::Settings | Self::Ping => Flags::ACK,
      Self::PushPromise => Flags::END_HEADERS | Flags::PADDED,
      Self::Continuation => Flags::END_HEADERS,
      Self::Unknown(_) => 0xff,
    }
  }
}

/// 8-bit HTTP/2 frame flags field (RFC 9113 §4.1).
///
/// Flag meanings are frame-type-specific; flags undefined for a given frame
/// type are ignored on decode and left unset on encode (RFC 9113 §4.1).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash)]
pub struct Flags(u8);

impl Flags {
  /// No flags set (`0x00`).
  pub const EMPTY: Self = Self(0x00);
  /// `END_STREAM` (`0x01`): defined on `DATA` and `HEADERS`.
  pub const END_STREAM: u8 = 0x01;
  /// `ACK` (`0x01`): defined on `SETTINGS` and `PING`.
  pub const ACK: u8 = 0x01;
  /// `END_HEADERS` (`0x04`): defined on `HEADERS`, `PUSH_PROMISE`, and `CONTINUATION`.
  pub const END_HEADERS: u8 = 0x04;
  /// `PADDED` (`0x08`): defined on `DATA`, `HEADERS`, and `PUSH_PROMISE`.
  pub const PADDED: u8 = 0x08;
  /// `PRIORITY` (`0x20`): defined on `HEADERS` (deprecated by RFC 9113 §6.2).
  pub const PRIORITY: u8 = 0x20;

  /// Wraps a raw 8-bit flags byte.
  #[inline]
  pub const fn from_bits(bits: u8) -> Self {
    Self(bits)
  }

  /// Returns the raw 8-bit flags byte.
  #[inline]
  pub const fn bits(self) -> u8 {
    self.0
  }

  /// Returns `true` when all bits in `mask` are set.
  #[inline]
  pub const fn contains(self, mask: u8) -> bool {
    (self.0 & mask) == mask
  }

  /// Returns a copy with all bits in `mask` set.
  #[must_use]
  #[inline]
  pub const fn with(self, mask: u8) -> Self {
    Self(self.0 | mask)
  }

  /// Returns a copy with all bits in `mask` cleared.
  #[must_use]
  #[inline]
  pub const fn without(self, mask: u8) -> Self {
    Self(self.0 & !mask)
  }

  /// Returns `true` when no flag bits are set.
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.0 == 0
  }
}

/// Decoded 9-octet HTTP/2 frame header (RFC 9113 §4.1).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct FrameHeader {
  /// Upper 24 bits hold the payload length; low 8 bits hold the canonical
  /// wire frame type code.
  len_and_type: u32,
  flags: Flags,
  stream_id: StreamId,
}

impl fmt::Debug for FrameHeader {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("FrameHeader")
      .field("length", &self.length())
      .field("frame_type", &self.frame_type())
      .field("flags", &self.flags)
      .field("stream_id", &self.stream_id)
      .finish()
  }
}

impl core::hash::Hash for FrameHeader {
  #[inline]
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.length().hash(state);
    self.frame_type().hash(state);
    self.flags.hash(state);
    self.stream_id.hash(state);
  }
}

impl FrameHeader {
  /// Constructs a validated frame header, rejecting `length > MAX_MAX_FRAME_SIZE`
  /// (`16_777_215`) with [`FrameError::PayloadTooLarge`] and non-canonical
  /// [`FrameType::Unknown`] wrappers around known frame type codes with
  /// [`FrameError::ProtocolError`].
  #[inline]
  pub const fn new(
    length: u32,
    frame_type: FrameType,
    flags: Flags,
    stream_id: StreamId,
  ) -> Result<Self, FrameError> {
    if length > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(length));
    }
    if let FrameType::Unknown(code) = frame_type
      && !FrameType::from_code(code).is_unknown()
    {
      return Err(FrameError::ProtocolError);
    }
    Ok(Self {
      len_and_type: length.wrapping_shl(8) | (frame_type.code() as u32),
      flags,
      stream_id,
    })
  }

  /// Constructs a frame header directly from its packed wire length/type word,
  /// flags, and masked stream identifier.
  #[inline]
  pub(crate) const fn from_wire(len_and_type: u32, flags: Flags, stream_id: StreamId) -> Self {
    Self {
      len_and_type,
      flags,
      stream_id,
    }
  }

  /// Returns the packed big-endian length/type word (`(length << 8) | type`).
  #[inline]
  pub(crate) const fn len_and_type(&self) -> u32 {
    self.len_and_type
  }

  /// Returns the canonical 8-bit wire frame type code.
  #[inline]
  pub(crate) const fn frame_type_code(&self) -> u8 {
    self.len_and_type as u8
  }

  /// Returns the 24-bit payload length in octets.
  #[inline]
  pub const fn length(&self) -> u32 {
    self.len_and_type.wrapping_shr(8)
  }

  /// Returns the frame type.
  #[inline]
  pub const fn frame_type(&self) -> FrameType {
    FrameType::from_code(self.frame_type_code())
  }

  /// Returns the raw frame flags.
  #[inline]
  pub const fn flags(&self) -> Flags {
    self.flags
  }

  /// Returns the 31-bit stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }
}

/// Deprecated RFC 7540 priority fields carried in `PRIORITY` frames and
/// `HEADERS` frames with the `PRIORITY` flag (RFC 9113 §5.3.2 / §6.2 / §6.3).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PrioritySpec {
  exclusive: bool,
  dependency: StreamId,
  weight: u8,
}

impl PrioritySpec {
  /// Constructs a deprecated priority specification.
  #[inline]
  pub const fn new(exclusive: bool, dependency: StreamId, weight: u8) -> Self {
    Self {
      exclusive,
      dependency,
      weight,
    }
  }

  /// Returns the exclusive dependency bit (`E`).
  #[inline]
  pub const fn exclusive(&self) -> bool {
    self.exclusive
  }

  /// Returns the 31-bit stream dependency identifier.
  #[inline]
  pub const fn dependency(&self) -> StreamId {
    self.dependency
  }

  /// Returns the raw 8-bit weight field (wire value; RFC 7540 weight is `weight + 1`).
  #[inline]
  pub const fn weight(&self) -> u8 {
    self.weight
  }
}

/// Decoded or outbound `DATA` frame payload (RFC 9113 §6.1).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct DataFrame<'a> {
  stream_id: StreamId,
  end_stream: bool,
  pad_len: Option<u8>,
  flow_controlled_len: u32,
  payload: &'a [u8],
}

impl fmt::Debug for DataFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DataFrame")
      .field("stream_id", &self.stream_id)
      .field("end_stream", &self.end_stream)
      .field("pad_len", &self.pad_len)
      .field("flow_controlled_len", &self.flow_controlled_len)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> DataFrame<'a> {
  /// Constructs an unpadded `DATA` frame, rejecting stream 0 and payloads over
  /// [`MAX_MAX_FRAME_SIZE`].
  #[inline]
  pub fn new(stream_id: StreamId, payload: &'a [u8], end_stream: bool) -> Result<Self, FrameError> {
    if stream_id.is_zero() {
      return Err(FrameError::ProtocolError);
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      stream_id,
      end_stream,
      pad_len: None,
      flow_controlled_len: len,
      payload,
    })
  }

  pub(crate) const fn from_decoded(
    stream_id: StreamId,
    end_stream: bool,
    pad_len: Option<u8>,
    flow_controlled_len: u32,
    payload: &'a [u8],
  ) -> Self {
    Self {
      stream_id,
      end_stream,
      pad_len,
      flow_controlled_len,
      payload,
    }
  }

  /// Returns the non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns whether `END_STREAM` is set.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }

  /// Returns the decoded `Pad Length` if the `PADDED` flag was set.
  #[inline]
  pub const fn pad_len(&self) -> Option<u8> {
    self.pad_len
  }

  /// Returns the full wire payload length counted against HTTP/2 flow-control
  /// windows, including the `Pad Length` and `Padding` fields (RFC 9113 §6.9.1).
  #[inline]
  pub const fn flow_controlled_len(&self) -> u32 {
    self.flow_controlled_len
  }

  /// Returns the unpadded application payload bytes.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

/// Decoded or outbound `HEADERS` frame payload (RFC 9113 §6.2).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct HeadersFrame<'a> {
  stream_id: StreamId,
  end_stream: bool,
  end_headers: bool,
  pad_len: Option<u8>,
  priority: Option<PrioritySpec>,
  fragment: &'a [u8],
}

impl fmt::Debug for HeadersFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HeadersFrame")
      .field("stream_id", &self.stream_id)
      .field("end_stream", &self.end_stream)
      .field("end_headers", &self.end_headers)
      .field("pad_len", &self.pad_len)
      .field("priority", &self.priority)
      .field("fragment_len", &self.fragment.len())
      .finish_non_exhaustive()
  }
}

impl<'a> HeadersFrame<'a> {
  /// Constructs an unpadded `HEADERS` frame without deprecated priority fields.
  #[inline]
  pub fn new(
    stream_id: StreamId,
    fragment: &'a [u8],
    end_stream: bool,
    end_headers: bool,
  ) -> Result<Self, FrameError> {
    if stream_id.is_zero() {
      return Err(FrameError::ProtocolError);
    }
    let len = u32::try_from(fragment.len()).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      stream_id,
      end_stream,
      end_headers,
      pad_len: None,
      priority: None,
      fragment,
    })
  }

  pub(crate) const fn from_decoded(
    stream_id: StreamId,
    end_stream: bool,
    end_headers: bool,
    pad_len: Option<u8>,
    priority: Option<PrioritySpec>,
    fragment: &'a [u8],
  ) -> Self {
    Self {
      stream_id,
      end_stream,
      end_headers,
      pad_len,
      priority,
      fragment,
    }
  }

  /// Returns the non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns whether `END_STREAM` is set.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }

  /// Returns whether `END_HEADERS` is set.
  #[inline]
  pub const fn end_headers(&self) -> bool {
    self.end_headers
  }

  /// Returns the decoded `Pad Length` if the `PADDED` flag was set.
  #[inline]
  pub const fn pad_len(&self) -> Option<u8> {
    self.pad_len
  }

  /// Returns the deprecated priority fields if the `PRIORITY` flag was set.
  #[inline]
  pub const fn priority(&self) -> Option<PrioritySpec> {
    self.priority
  }

  /// Returns the HPACK field block fragment bytes.
  #[inline]
  pub const fn fragment(&self) -> &'a [u8] {
    self.fragment
  }
}

/// Decoded or outbound `PRIORITY` frame payload (deprecated, RFC 9113 §6.3).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct PriorityFrame {
  stream_id: StreamId,
  priority: PrioritySpec,
}

impl PriorityFrame {
  /// Constructs a `PRIORITY` frame, rejecting stream 0.
  #[inline]
  pub const fn new(stream_id: StreamId, priority: PrioritySpec) -> Result<Self, FrameError> {
    if stream_id.is_zero() {
      return Err(FrameError::ProtocolError);
    }
    Ok(Self {
      stream_id,
      priority,
    })
  }

  /// Returns the non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the deprecated priority specification.
  #[inline]
  pub const fn priority(&self) -> PrioritySpec {
    self.priority
  }
}

/// Decoded or outbound `RST_STREAM` frame payload (RFC 9113 §6.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RstStreamFrame {
  stream_id: StreamId,
  error_code: H2Error,
}

impl RstStreamFrame {
  /// Constructs a `RST_STREAM` frame, rejecting stream 0.
  #[inline]
  pub const fn new(stream_id: StreamId, error_code: H2Error) -> Result<Self, FrameError> {
    if stream_id.is_zero() {
      return Err(FrameError::ProtocolError);
    }
    Ok(Self {
      stream_id,
      error_code,
    })
  }

  /// Returns the non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the 32-bit HTTP/2 error code.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }
}

/// Decoded or outbound `SETTINGS` frame view (RFC 9113 §6.5).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct SettingsFrame<'a> {
  ack: bool,
  raw_params: &'a [u8],
}

impl fmt::Debug for SettingsFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SettingsFrame")
      .field("ack", &self.ack)
      .field("param_count", &self.param_count())
      .finish_non_exhaustive()
  }
}

impl<'a> SettingsFrame<'a> {
  /// Constructs an empty `SETTINGS` acknowledgement (`ACK`) frame.
  #[inline]
  pub const fn ack() -> Self {
    Self {
      ack: true,
      raw_params: &[],
    }
  }

  /// Constructs a non-ACK `SETTINGS` frame from raw 6-octet parameter bytes.
  #[inline]
  pub fn new(raw_params: &'a [u8]) -> Result<Self, FrameError> {
    let (_, remainder) = raw_params.as_chunks::<SETTING_LEN>();
    if !remainder.is_empty() {
      return Err(FrameError::FrameSizeError);
    }
    let len = u32::try_from(raw_params.len()).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      ack: false,
      raw_params,
    })
  }

  /// Returns `true` when the `ACK` flag is set.
  #[inline]
  pub const fn is_ack(&self) -> bool {
    self.ack
  }

  /// Returns a zero-allocation iterator over the raw `(id, value)` parameters.
  #[inline]
  pub fn params(&self) -> SettingsIter<'a> {
    SettingsIter::new(self.raw_params)
  }

  /// Returns the number of 6-octet parameters in this frame.
  #[inline]
  pub fn param_count(&self) -> usize {
    self.raw_params.as_chunks::<SETTING_LEN>().0.len()
  }

  /// Returns the raw encoded parameter bytes.
  #[inline]
  pub const fn raw_params(&self) -> &'a [u8] {
    self.raw_params
  }
}

/// Validates `PUSH_PROMISE` stream identifier parity per RFC 9113 §5.1.1 and §6.6:
/// the associated stream must be client-initiated (odd) and the promised stream
/// must be server-initiated (even, non-zero).
#[inline]
pub(crate) const fn validate_push_promise_ids(
  stream_id: StreamId,
  promised_stream_id: StreamId,
) -> Result<(), FrameError> {
  if !stream_id.is_client_initiated() || !promised_stream_id.is_server_initiated() {
    return Err(FrameError::ProtocolError);
  }
  Ok(())
}

/// Decoded or outbound `PUSH_PROMISE` frame payload (RFC 9113 §6.6).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct PushPromiseFrame<'a> {
  stream_id: StreamId,
  promised_stream_id: StreamId,
  end_headers: bool,
  pad_len: Option<u8>,
  fragment: &'a [u8],
}

impl fmt::Debug for PushPromiseFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PushPromiseFrame")
      .field("stream_id", &self.stream_id)
      .field("promised_stream_id", &self.promised_stream_id)
      .field("end_headers", &self.end_headers)
      .field("pad_len", &self.pad_len)
      .field("fragment_len", &self.fragment.len())
      .finish_non_exhaustive()
  }
}

impl<'a> PushPromiseFrame<'a> {
  /// Constructs an unpadded `PUSH_PROMISE` frame, enforcing RFC 9113 §5.1.1 / §6.6
  /// stream-ID parity (odd associated stream, even non-zero promised stream) and
  /// payloads within [`MAX_MAX_FRAME_SIZE`].
  #[inline]
  pub fn new(
    stream_id: StreamId,
    promised_stream_id: StreamId,
    fragment: &'a [u8],
    end_headers: bool,
  ) -> Result<Self, FrameError> {
    validate_push_promise_ids(stream_id, promised_stream_id)?;
    let total = fragment
      .len()
      .checked_add(4)
      .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
    let len = u32::try_from(total).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      stream_id,
      promised_stream_id,
      end_headers,
      pad_len: None,
      fragment,
    })
  }

  pub(crate) const fn from_decoded(
    stream_id: StreamId,
    promised_stream_id: StreamId,
    end_headers: bool,
    pad_len: Option<u8>,
    fragment: &'a [u8],
  ) -> Self {
    Self {
      stream_id,
      promised_stream_id,
      end_headers,
      pad_len,
      fragment,
    }
  }

  /// Returns the associated non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the promised non-zero stream identifier.
  #[inline]
  pub const fn promised_stream_id(&self) -> StreamId {
    self.promised_stream_id
  }

  /// Returns whether `END_HEADERS` is set.
  #[inline]
  pub const fn end_headers(&self) -> bool {
    self.end_headers
  }

  /// Returns the decoded `Pad Length` if the `PADDED` flag was set.
  #[inline]
  pub const fn pad_len(&self) -> Option<u8> {
    self.pad_len
  }

  /// Returns the HPACK field block fragment bytes.
  #[inline]
  pub const fn fragment(&self) -> &'a [u8] {
    self.fragment
  }
}

/// Decoded or outbound `PING` frame payload (RFC 9113 §6.7).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct PingFrame {
  ack: bool,
  opaque_data: [u8; PING_PAYLOAD_LEN],
}

impl fmt::Debug for PingFrame {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PingFrame")
      .field("ack", &self.ack)
      .field("opaque_len", &PING_PAYLOAD_LEN)
      .finish_non_exhaustive()
  }
}

impl PingFrame {
  /// Constructs a `PING` frame carrying 8 octets of opaque data.
  #[inline]
  pub const fn new(opaque_data: [u8; PING_PAYLOAD_LEN], ack: bool) -> Self {
    Self { ack, opaque_data }
  }

  /// Returns `true` when the `ACK` flag is set.
  #[inline]
  pub const fn is_ack(&self) -> bool {
    self.ack
  }

  /// Returns the 8-octet opaque payload.
  #[inline]
  pub const fn opaque_data(&self) -> &[u8; PING_PAYLOAD_LEN] {
    &self.opaque_data
  }
}

/// Decoded or outbound `GOAWAY` frame payload (RFC 9113 §6.8).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct GoAwayFrame<'a> {
  last_stream_id: StreamId,
  error_code: H2Error,
  debug_data: &'a [u8],
}

impl fmt::Debug for GoAwayFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GoAwayFrame")
      .field("last_stream_id", &self.last_stream_id)
      .field("error_code", &self.error_code)
      .field("debug_len", &self.debug_data.len())
      .finish_non_exhaustive()
  }
}

impl<'a> GoAwayFrame<'a> {
  /// Constructs a `GOAWAY` frame, rejecting total payloads above
  /// [`MAX_MAX_FRAME_SIZE`].
  #[inline]
  pub fn new(
    last_stream_id: StreamId,
    error_code: H2Error,
    debug_data: &'a [u8],
  ) -> Result<Self, FrameError> {
    let total = debug_data
      .len()
      .checked_add(GOAWAY_MIN_PAYLOAD_LEN)
      .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
    let len = u32::try_from(total).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      last_stream_id,
      error_code,
      debug_data,
    })
  }

  /// Returns the highest peer-initiated stream identifier that may have been
  /// processed.
  #[inline]
  pub const fn last_stream_id(&self) -> StreamId {
    self.last_stream_id
  }

  /// Returns the HTTP/2 error code explaining why the connection is closing.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }

  /// Returns optional opaque diagnostic data.
  #[inline]
  pub const fn debug_data(&self) -> &'a [u8] {
    self.debug_data
  }
}

/// Decoded or outbound `WINDOW_UPDATE` frame payload (RFC 9113 §6.9).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WindowUpdateFrame {
  stream_id: StreamId,
  increment: u32,
}

impl WindowUpdateFrame {
  /// Constructs a `WINDOW_UPDATE` frame, rejecting increments of `0` or values
  /// above `2^31 - 1` with [`FrameError::ProtocolError`].
  #[inline]
  pub const fn new(stream_id: StreamId, increment: u32) -> Result<Self, FrameError> {
    if increment == 0 || increment > MAX_STREAM_ID {
      return Err(FrameError::ProtocolError);
    }
    Ok(Self {
      stream_id,
      increment,
    })
  }

  /// Returns the target stream identifier (`StreamId::ZERO` for the connection
  /// flow-control window).
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the validated 31-bit non-zero window size increment (`1..=2^31 - 1`).
  #[inline]
  pub const fn increment(&self) -> u32 {
    self.increment
  }
}

/// Decoded or outbound `CONTINUATION` frame payload (RFC 9113 §6.10).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct ContinuationFrame<'a> {
  stream_id: StreamId,
  end_headers: bool,
  fragment: &'a [u8],
}

impl fmt::Debug for ContinuationFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ContinuationFrame")
      .field("stream_id", &self.stream_id)
      .field("end_headers", &self.end_headers)
      .field("fragment_len", &self.fragment.len())
      .finish_non_exhaustive()
  }
}

impl<'a> ContinuationFrame<'a> {
  /// Constructs a `CONTINUATION` frame, rejecting stream 0 and fragments above
  /// [`MAX_MAX_FRAME_SIZE`].
  #[inline]
  pub fn new(
    stream_id: StreamId,
    fragment: &'a [u8],
    end_headers: bool,
  ) -> Result<Self, FrameError> {
    if stream_id.is_zero() {
      return Err(FrameError::ProtocolError);
    }
    let len = u32::try_from(fragment.len()).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      stream_id,
      end_headers,
      fragment,
    })
  }

  /// Returns the non-zero stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns whether `END_HEADERS` is set.
  #[inline]
  pub const fn end_headers(&self) -> bool {
    self.end_headers
  }

  /// Returns the HPACK field block fragment bytes.
  #[inline]
  pub const fn fragment(&self) -> &'a [u8] {
    self.fragment
  }
}

/// Returns `true` when `value` is a syntactically valid RFC 8941 §4.2.2
/// Structured Fields Dictionary for an outbound RFC 9218 §7.1 `PRIORITY_UPDATE`
/// frame (preserving empty dictionaries and valid extension members).
#[inline]
pub(crate) fn is_valid_priority_field_value(value: &[u8]) -> bool {
  sf::is_valid_dictionary(value)
}

/// Decoded or outbound `PRIORITY_UPDATE` frame payload for request streams
/// (`0x10`, RFC 9218 §7.1).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct PriorityUpdateFrame<'a> {
  prioritized_element_id: StreamId,
  priority_field_value: &'a [u8],
}

impl fmt::Debug for PriorityUpdateFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PriorityUpdateFrame")
      .field("prioritized_element_id", &self.prioritized_element_id)
      .field("value_len", &self.priority_field_value.len())
      .finish_non_exhaustive()
  }
}

impl<'a> PriorityUpdateFrame<'a> {
  /// Constructs a `PRIORITY_UPDATE` frame (`0x10`), rejecting
  /// `prioritized_element_id == 0` or syntactically invalid RFC 8941 §4.2.2
  /// Structured Fields Dictionary values with [`FrameError::ProtocolError`].
  #[inline]
  pub fn new(
    prioritized_element_id: StreamId,
    priority_field_value: &'a [u8],
  ) -> Result<Self, FrameError> {
    if prioritized_element_id.is_zero() || !is_valid_priority_field_value(priority_field_value) {
      return Err(FrameError::ProtocolError);
    }
    let total = priority_field_value
      .len()
      .checked_add(PRIORITY_UPDATE_MIN_PAYLOAD_LEN)
      .ok_or(FrameError::PayloadTooLarge(u32::MAX))?;
    let len = u32::try_from(total).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      prioritized_element_id,
      priority_field_value,
    })
  }

  pub(crate) const fn from_decoded(
    prioritized_element_id: StreamId,
    priority_field_value: &'a [u8],
  ) -> Self {
    Self {
      prioritized_element_id,
      priority_field_value,
    }
  }

  /// Returns the non-zero prioritized request stream identifier.
  #[inline]
  pub const fn prioritized_element_id(&self) -> StreamId {
    self.prioritized_element_id
  }

  /// Returns the raw ASCII Priority Field Value bytes (RFC 9218 §4 / §7.1).
  #[inline]
  pub const fn priority_field_value(&self) -> &'a [u8] {
    self.priority_field_value
  }
}

/// An unrecognized extension frame payload preserved for skipping per
/// RFC 9113 §4.1.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct UnknownFrame<'a> {
  frame_type: u8,
  flags: Flags,
  stream_id: StreamId,
  payload: &'a [u8],
}

impl fmt::Debug for UnknownFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnknownFrame")
      .field("frame_type", &self.frame_type)
      .field("flags", &self.flags)
      .field("stream_id", &self.stream_id)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> UnknownFrame<'a> {
  /// Constructs an unknown-frame view, rejecting any code classified as a known
  /// [`FrameType`] with [`FrameError::ProtocolError`] and payloads exceeding
  /// [`MAX_MAX_FRAME_SIZE`] with [`FrameError::PayloadTooLarge`].
  #[inline]
  pub fn new(
    frame_type: u8,
    flags: Flags,
    stream_id: StreamId,
    payload: &'a [u8],
  ) -> Result<Self, FrameError> {
    if !FrameType::from_code(frame_type).is_unknown() {
      return Err(FrameError::ProtocolError);
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::PayloadTooLarge(len));
    }
    Ok(Self {
      frame_type,
      flags,
      stream_id,
      payload,
    })
  }

  pub(crate) const fn from_decoded(
    frame_type: u8,
    flags: Flags,
    stream_id: StreamId,
    payload: &'a [u8],
  ) -> Self {
    Self {
      frame_type,
      flags,
      stream_id,
      payload,
    }
  }

  /// Returns the raw 8-bit frame type code.
  #[inline]
  pub const fn frame_type(&self) -> u8 {
    self.frame_type
  }

  /// Returns the raw frame flags.
  #[inline]
  pub const fn flags(&self) -> Flags {
    self.flags
  }

  /// Returns the 31-bit stream identifier from the header.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the raw payload bytes.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

/// A decoded HTTP/2 frame borrowing its payload directly from the caller's
/// input buffer (zero allocation, zero copy).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum RawFrame<'a> {
  /// `DATA` (`0x00`, RFC 9113 §6.1).
  Data(DataFrame<'a>),
  /// `HEADERS` (`0x01`, RFC 9113 §6.2).
  Headers(HeadersFrame<'a>),
  /// `PRIORITY` (`0x02`, deprecated by RFC 9113 §6.3).
  Priority(PriorityFrame),
  /// `RST_STREAM` (`0x03`, RFC 9113 §6.4).
  RstStream(RstStreamFrame),
  /// `SETTINGS` (`0x04`, RFC 9113 §6.5).
  Settings(SettingsFrame<'a>),
  /// `PUSH_PROMISE` (`0x05`, RFC 9113 §6.6).
  PushPromise(PushPromiseFrame<'a>),
  /// `PING` (`0x06`, RFC 9113 §6.7).
  Ping(PingFrame),
  /// `GOAWAY` (`0x07`, RFC 9113 §6.8).
  GoAway(GoAwayFrame<'a>),
  /// `WINDOW_UPDATE` (`0x08`, RFC 9113 §6.9).
  WindowUpdate(WindowUpdateFrame),
  /// `CONTINUATION` (`0x09`, RFC 9113 §6.10).
  Continuation(ContinuationFrame<'a>),
  /// `PRIORITY_UPDATE` (`0x10`, RFC 9218 §7.1).
  PriorityUpdate(PriorityUpdateFrame<'a>),
  /// An unknown extension frame to ignore and skip (RFC 9113 §4.1).
  Unknown(UnknownFrame<'a>),
}

impl RawFrame<'_> {
  /// Returns the [`FrameType`] of this frame.
  #[inline]
  pub const fn frame_type(&self) -> FrameType {
    match self {
      Self::Data(_) => FrameType::Data,
      Self::Headers(_) => FrameType::Headers,
      Self::Priority(_) => FrameType::Priority,
      Self::RstStream(_) => FrameType::RstStream,
      Self::Settings(_) => FrameType::Settings,
      Self::PushPromise(_) => FrameType::PushPromise,
      Self::Ping(_) => FrameType::Ping,
      Self::GoAway(_) => FrameType::GoAway,
      Self::WindowUpdate(_) => FrameType::WindowUpdate,
      Self::Continuation(_) => FrameType::Continuation,
      Self::PriorityUpdate(_) => FrameType::PriorityUpdate,
      Self::Unknown(u) => FrameType::Unknown(u.frame_type),
    }
  }

  /// Returns the 31-bit stream identifier associated with this frame.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    match self {
      Self::Data(f) => f.stream_id,
      Self::Headers(f) => f.stream_id,
      Self::Priority(f) => f.stream_id,
      Self::RstStream(f) => f.stream_id,
      Self::Settings(_) | Self::Ping(_) | Self::GoAway(_) | Self::PriorityUpdate(_) => {
        StreamId::ZERO
      }
      Self::PushPromise(f) => f.stream_id,
      Self::WindowUpdate(f) => f.stream_id,
      Self::Continuation(f) => f.stream_id,
      Self::Unknown(f) => f.stream_id,
    }
  }
}

#[cfg(test)]
mod tests;
