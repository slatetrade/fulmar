//! HTTP/3 frame layer (RFC 9114 §7.1): `[type][length][payload]`, where type
//! and length are QUIC varints. This module owns the *header* (type+length);
//! payloads are handled by the stream FSM (HEADERS via QPACK, DATA streamed),
//! except the GOAWAY payload, a single varint, whose codec lives here too.

use derive_more::{IsVariant, TryUnwrap, Unwrap};
use http_semantics::priority::Priority;

use crate::{
  error::{H3Error, TruncatedDetail},
  event::{PriorityTarget, PriorityUpdate, StreamId},
  varint::{self, VarintError},
};

/// Wire frame type code for RFC 9114 `CANCEL_PUSH` (`0x03`).
pub const CANCEL_PUSH_FRAME_TYPE: u64 = 0x03;

/// Wire frame type code for RFC 9114 `PUSH_PROMISE` (`0x05`).
pub const PUSH_PROMISE_FRAME_TYPE: u64 = 0x05;

/// Wire frame type code for RFC 9412 `ORIGIN` (`0x0c`).
pub const ORIGIN_FRAME_TYPE: u64 = 0x0c;

/// Wire frame type code for RFC 9114 `MAX_PUSH_ID` (`0x0d`).
pub const MAX_PUSH_ID_FRAME_TYPE: u64 = 0x0d;

/// Wire frame type code for RFC 9218 request-stream `PRIORITY_UPDATE` (`0xf0700`).
pub const PRIORITY_UPDATE_REQUEST_FRAME_TYPE: u64 = 0xf0700;

/// Wire frame type code for RFC 9218 push-stream `PRIORITY_UPDATE` (`0xf0701`).
pub const PRIORITY_UPDATE_PUSH_FRAME_TYPE: u64 = 0xf0701;

/// A core RFC 9114 frame type we emit.
///
/// Extension frame types (such as RFC 9412 [`ORIGIN_FRAME_TYPE`] and RFC 9218
/// [`PRIORITY_UPDATE_REQUEST_FRAME_TYPE`] / [`PRIORITY_UPDATE_PUSH_FRAME_TYPE`])
/// use [`encode_header_raw`] so existing exhaustive matches on `FrameType`
/// remain compatible.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, derive_more::Display)]
#[display("{}", self.as_str())]
pub enum FrameType {
  /// `DATA` (0x00) — tunnel payload.
  Data,
  /// `HEADERS` (0x01) — a QPACK-encoded field section.
  Headers,
  /// `SETTINGS` (0x04) — connection settings (control stream only).
  Settings,
  /// `GOAWAY` (0x07) — the start of a graceful shutdown (control stream only).
  GoAway,
}

impl FrameType {
  /// The wire type code.
  #[inline(always)]
  pub const fn code(self) -> u64 {
    match self {
      Self::Data => 0x00,
      Self::Headers => 0x01,
      Self::Settings => 0x04,
      Self::GoAway => 0x07,
    }
  }

  /// Returns the string name of this frame type (for diagnostics).
  #[inline(always)]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Data => "DATA",
      Self::Headers => "HEADERS",
      Self::Settings => "SETTINGS",
      Self::GoAway => "GOAWAY",
    }
  }
}

/// The classification of a decoded frame header.
///
/// Distinguishes every frame type whose placement RFC 9114 §7.2 constrains, so
/// the request- and control-stream parsers can apply the per-stream policy:
/// known-but-misplaced and HTTP/2-reserved types are
/// [`H3Error::FrameUnexpected`], while
/// [`Unknown`](Self::Unknown) (GREASE / unknown extensions) is ignored.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, derive_more::Display)]
#[display("{}", self.as_str())]
#[non_exhaustive]
pub enum FrameKind {
  /// `DATA` (0x00).
  Data,
  /// `HEADERS` (0x01).
  Headers,
  /// `SETTINGS` (0x04).
  Settings,
  /// `CANCEL_PUSH` (0x03).
  CancelPush,
  /// `PUSH_PROMISE` (0x05).
  PushPromise,
  /// `GOAWAY` (0x07).
  GoAway,
  /// `MAX_PUSH_ID` (0x0d).
  MaxPushId,
  /// `ORIGIN` (0x0c, RFC 9412).
  Origin,
  /// `PRIORITY_UPDATE` for a request stream (0xf0700, RFC 9218).
  PriorityUpdateRequest,
  /// `PRIORITY_UPDATE` for a push stream (0xf0701, RFC 9218).
  PriorityUpdatePush,
  /// An HTTP/2-reserved frame type (0x02, 0x06, 0x08, 0x09) — forbidden on an
  /// HTTP/3 connection (RFC 9114 §7.2.8): always
  /// [`H3Error::FrameUnexpected`].
  Reserved,
  /// Any other type — GREASE or an unknown extension; ignore the payload
  /// (RFC 9114 §9).
  Unknown,
}

impl FrameKind {
  /// A stable, SCREAMING_SNAKE_CASE name for the frame kind (logging /
  /// diagnostics), matching the RFC 9114 frame-type names.
  #[inline(always)]
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Data => "DATA",
      Self::Headers => "HEADERS",
      Self::Settings => "SETTINGS",
      Self::CancelPush => "CANCEL_PUSH",
      Self::PushPromise => "PUSH_PROMISE",
      Self::GoAway => "GOAWAY",
      Self::MaxPushId => "MAX_PUSH_ID",
      Self::Origin => "ORIGIN",
      Self::PriorityUpdateRequest => "PRIORITY_UPDATE_REQUEST",
      Self::PriorityUpdatePush => "PRIORITY_UPDATE_PUSH",
      Self::Reserved => "RESERVED",
      Self::Unknown => "UNKNOWN",
    }
  }
}

/// A decoded frame header: its classification + payload length.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct FrameHeader {
  kind: FrameKind,
  length: u64,
}

impl FrameHeader {
  /// The frame classification.
  #[inline(always)]
  pub const fn kind(&self) -> FrameKind {
    self.kind
  }

  /// The payload length in bytes.
  #[inline(always)]
  pub const fn length(&self) -> u64 {
    self.length
  }
}

/// A frame-layer error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap, thiserror::Error)]
#[non_exhaustive]
#[unwrap(ref, ref_mut)]
#[try_unwrap(ref, ref_mut)]
pub enum FrameError {
  /// The input ended mid-header.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The output buffer was too small / a varint overflowed.
  #[error(transparent)]
  Varint(#[from] VarintError),
  /// A frame field carried a protocol-invalid element identifier (for example,
  /// a request-stream `PRIORITY_UPDATE` whose element ID is not a
  /// client-initiated bidirectional stream ID).
  #[unwrap(ignore)]
  #[try_unwrap(ignore)]
  #[error("invalid frame element identifier")]
  InvalidElementId,
}

/// Encodes a frame header (`type` + `length`) from a raw QUIC varint type code
/// into `out`, returning bytes written.
#[inline]
pub fn encode_header_raw(ty: u64, length: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  let n0 = varint::encode(ty, out)?;
  let out_len = out.len();
  // Unreachable in practice: `varint::encode` above wrote `n0` bytes, so
  // `out.len() >= n0` and this slice is always `Some`. Kept as a panic-free
  // fallback; the reported need is the full header size.
  let rest = out.get_mut(n0..).ok_or_else(|| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      n0.saturating_add(varint::len_of(length)),
      out_len,
    ))
  })?;
  let n1 = varint::encode(length, rest)?;
  // n0 and n1 are each ≤ 8 (max varint wire size); their sum cannot overflow usize.
  Ok(n0.saturating_add(n1))
}

/// Encodes a frame header (`type` + `length`) into `out`, returning bytes written.
#[inline]
pub fn encode_header(ty: FrameType, length: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  encode_header_raw(ty.code(), length, out)
}

/// Decodes a frame header from the front of `input`: (bytes consumed, header).
/// `Truncated` means "buffer more bytes and retry" (the type+length not yet whole).
#[inline]
pub fn decode_header(input: &[u8]) -> Result<(usize, FrameHeader), FrameError> {
  let (n0, ty) = map_varint(varint::decode(input))?;
  let rest = input.get(n0..).unwrap_or(&[]);
  let (n1, length) = map_varint(varint::decode(rest))?;
  let kind = match ty {
    0x00 => FrameKind::Data,
    0x01 => FrameKind::Headers,
    0x03 => FrameKind::CancelPush,
    0x04 => FrameKind::Settings,
    0x05 => FrameKind::PushPromise,
    0x07 => FrameKind::GoAway,
    0x0c => FrameKind::Origin,
    0x0d => FrameKind::MaxPushId,
    0xf0700 => FrameKind::PriorityUpdateRequest,
    0xf0701 => FrameKind::PriorityUpdatePush,
    // HTTP/2 frame types that must never appear on HTTP/3 (RFC 9114 §7.2.8).
    0x02 | 0x06 | 0x08 | 0x09 => FrameKind::Reserved,
    _ => FrameKind::Unknown,
  };
  // n0 and n1 are each ≤ 8 (max varint wire size); their sum cannot overflow usize.
  Ok((n0.saturating_add(n1), FrameHeader { kind, length }))
}

/// The widest a GOAWAY payload can be: one QUIC varint, at most 8 bytes.
pub(crate) const GOAWAY_PAYLOAD_CAP: usize = 8;

/// Decodes a single-varint control frame payload (used by `GOAWAY`,
/// `CANCEL_PUSH`, and `MAX_PUSH_ID`). Empty, truncated, or trailing bytes
/// return [`H3Error::FrameError`] (RFC 9114 §7.1).
#[inline]
pub(crate) fn decode_single_varint_payload(payload: &[u8]) -> Result<u64, H3Error> {
  match varint::decode(payload) {
    Ok((width, id)) if width == payload.len() => Ok(id),
    _ => Err(H3Error::FrameError),
  }
}

/// Encodes a single-varint control frame (`[type][len][varint]`) into `out`.
#[inline]
fn encode_single_varint_frame(ty_code: u64, id: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  let width = varint::len_of(id);
  let length = u64::try_from(width).map_err(|_| VarintError::TooLarge)?;
  let at = encode_header_raw(ty_code, length, out)?;
  let out_len = out.len();
  let rest = out.get_mut(at..).ok_or_else(|| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      at.saturating_add(width),
      out_len,
    ))
  })?;
  let n = varint::encode(id, rest)?;
  Ok(at.saturating_add(n))
}

/// Decodes a GOAWAY frame's payload (RFC 9114 §7.2.6) into the stream ID or push ID
/// it carries.
///
/// The payload is exactly one varint, so its length must equal that varint's encoded
/// width: an empty payload, a truncated varint, or bytes after it are all
/// [`H3Error::FrameError`] (RFC 9114 §7.1). Whether the identifier is valid for the
/// sender's role is the receiver's check, not this one's.
#[inline]
pub(crate) fn decode_goaway(payload: &[u8]) -> Result<u64, H3Error> {
  decode_single_varint_payload(payload)
}

/// Encodes a GOAWAY frame (RFC 9114 §7.2.6) carrying `id` into `out` — the header,
/// then `id` as the payload's one varint — returning the bytes written: at most 10, a
/// 1-byte type and length and an 8-byte varint. An `id` past the varint range is
/// [`VarintError::TooLarge`]; an `out` too short is [`VarintError::Buffer`].
#[inline]
pub(crate) fn encode_goaway(id: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  encode_single_varint_frame(FrameType::GoAway.code(), id, out)
}

/// Decodes a `CANCEL_PUSH` frame's payload (RFC 9114 §7.2.3) into its Push ID.
///
/// Empty, truncated, or trailing-byte payloads return [`H3Error::FrameError`].
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_cancel_push(payload: &[u8]) -> Result<u64, H3Error> {
  decode_single_varint_payload(payload)
}

/// Encodes a `CANCEL_PUSH` frame (`0x03`, RFC 9114 §7.2.3) carrying `push_id`
/// into `out`, returning bytes written.
#[inline]
pub fn encode_cancel_push(push_id: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  encode_single_varint_frame(CANCEL_PUSH_FRAME_TYPE, push_id, out)
}

/// Decodes a `MAX_PUSH_ID` frame's payload (RFC 9114 §7.2.7) into its maximum
/// Push ID.
///
/// Empty, truncated, or trailing-byte payloads return [`H3Error::FrameError`].
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_max_push_id(payload: &[u8]) -> Result<u64, H3Error> {
  decode_single_varint_payload(payload)
}

/// Encodes a `MAX_PUSH_ID` frame (`0x0d`, RFC 9114 §7.2.7) carrying
/// `max_push_id` into `out`, returning bytes written.
#[inline]
pub fn encode_max_push_id(max_push_id: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  encode_single_varint_frame(MAX_PUSH_ID_FRAME_TYPE, max_push_id, out)
}

/// Splits an RFC 9114 §7.2.5 `PUSH_PROMISE` frame payload into its leading
/// Push ID varint and the trailing QPACK-encoded request field section.
///
/// Empty payloads or truncated Push ID varints return [`H3Error::FrameError`].
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn split_push_promise(payload: &[u8]) -> Result<(u64, &[u8]), H3Error> {
  let (width, push_id) = varint::decode(payload).map_err(|_| H3Error::FrameError)?;
  let section = payload.get(width..).unwrap_or(&[]);
  Ok((push_id, section))
}

/// Splits an RFC 9218 `PRIORITY_UPDATE` payload into its leading Prioritized
/// Element ID varint and the trailing Priority Field Value byte slice.
///
/// An empty payload or a truncated element-ID varint returns
/// [`H3Error::FrameError`]. Panic-free leaf primitive link-checked in
/// `tests/no_panic.rs`.
#[inline]
pub(crate) fn split_priority_update(payload: &[u8]) -> Result<(u64, &[u8]), H3Error> {
  let (width, id) = varint::decode(payload).map_err(|_| H3Error::FrameError)?;
  let rest = payload.get(width..).unwrap_or(&[]);
  Ok((id, rest))
}

/// Decodes an RFC 9218 `PRIORITY_UPDATE` frame payload (`0xf0700` when
/// `push == false`, `0xf0701` when `push == true`).
///
/// - Empty or truncated Prioritized Element ID varint returns
///   [`H3Error::FrameError`].
/// - A request-stream update (`push == false`) whose element ID is not a
///   client-initiated bidirectional stream ID returns [`H3Error::IdError`]
///   (RFC 9218 §7.2).
/// - A syntactically invalid Priority Field Value returns `Ok(None)` so the
///   receiver ignores the update without closing the connection (RFC 9218 §7.1).
pub fn decode_priority_update(
  push: bool,
  payload: &[u8],
) -> Result<Option<PriorityUpdate>, H3Error> {
  let (id, field_value) = split_priority_update(payload)?;
  if !push && (id & 0x03) != 0 {
    return Err(H3Error::IdError);
  }
  let Ok(priority) = Priority::parse(field_value) else {
    return Ok(None);
  };
  let update = if push {
    PriorityUpdate::for_push(id, priority)
  } else {
    PriorityUpdate::for_request(StreamId::new(id), priority)
  };
  Ok(Some(update))
}

/// Encodes a complete HTTP/3 RFC 9218 `PRIORITY_UPDATE` frame into `out`,
/// returning the number of bytes written.
///
/// Validates that a [`PriorityTarget::Request`] carries a client-initiated
/// bidirectional QUIC stream ID (`(id & 0x03) == 0`, RFC 9218 §7.2); returns
/// [`FrameError::InvalidElementId`] otherwise.
pub fn encode_priority_update(
  target: PriorityTarget,
  priority: Priority,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  let (ty_code, id) = match target {
    PriorityTarget::Request(sid) => {
      let raw = sid.get();
      if (raw & 0x03) != 0 {
        return Err(FrameError::InvalidElementId);
      }
      (PRIORITY_UPDATE_REQUEST_FRAME_TYPE, raw)
    }
    PriorityTarget::Push(pid) => (PRIORITY_UPDATE_PUSH_FRAME_TYPE, pid),
  };
  if id > varint::MAX {
    return Err(FrameError::Varint(VarintError::TooLarge));
  }
  let id_len = varint::len_of(id);
  let prio_len = priority.encoded_len();
  let payload_len = id_len.saturating_add(prio_len);
  let payload_len64 = u64::try_from(payload_len).map_err(|_| VarintError::TooLarge)?;
  let out_len = out.len();
  let at = encode_header_raw(ty_code, payload_len64, out)?;
  let id_dst = out.get_mut(at..).ok_or_else(|| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      at.saturating_add(payload_len),
      out_len,
    ))
  })?;
  let n_id = varint::encode(id, id_dst)?;
  let prio_at = at.saturating_add(n_id);
  let prio_dst = out.get_mut(prio_at..).ok_or_else(|| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      prio_at.saturating_add(prio_len),
      out_len,
    ))
  })?;
  let n_prio = priority.format_into(prio_dst).map_err(|_| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      prio_at.saturating_add(prio_len),
      out_len,
    ))
  })?;
  Ok(prio_at.saturating_add(n_prio))
}

// Map a varint Truncated through as a frame Truncated (so the FSM sees "need more").
#[inline]
fn map_varint(r: Result<(usize, u64), VarintError>) -> Result<(usize, u64), FrameError> {
  match r {
    Ok(v) => Ok(v),
    Err(VarintError::Truncated(t)) => Err(FrameError::Truncated(t)),
    Err(e) => Err(FrameError::Varint(e)),
  }
}

#[cfg(test)]
mod tests;
