//! HTTP/3 frame layer (RFC 9114 §7.1): `[type][length][payload]`, where type
//! and length are QUIC varints. This module owns the *header* (type+length);
//! payloads are handled by the stream FSM (HEADERS via QPACK, DATA streamed),
//! except the GOAWAY payload, a single varint, whose codec lives here too.

use derive_more::{IsVariant, TryUnwrap, Unwrap};

use crate::{
  error::{H3Error, TruncatedDetail},
  varint::{self, VarintError},
};

// `as_str`/`IsVariant` (rust-type-conventions) are intentionally omitted on
// `FrameType`: its canonical projection is `code()` and no diagnostic consumer
// needs a string slug yet. `FrameKind` carries both (it drives frame-placement
// policy and benefits from a human-readable name).
/// A frame type we emit.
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
}

/// Encodes a frame header (`type` + `length`) into `out`, returning bytes written.
#[inline]
pub fn encode_header(ty: FrameType, length: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  let n0 = varint::encode(ty.code(), out)?;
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
    0x0d => FrameKind::MaxPushId,
    // HTTP/2 frame types that must never appear on HTTP/3 (RFC 9114 §7.2.8).
    0x02 | 0x06 | 0x08 | 0x09 => FrameKind::Reserved,
    _ => FrameKind::Unknown,
  };
  // n0 and n1 are each ≤ 8 (max varint wire size); their sum cannot overflow usize.
  Ok((n0.saturating_add(n1), FrameHeader { kind, length }))
}

/// The widest a GOAWAY payload can be: one QUIC varint, at most 8 bytes.
pub(crate) const GOAWAY_PAYLOAD_CAP: usize = 8;

/// Decodes a GOAWAY frame's payload (RFC 9114 §7.2.6) into the stream ID or push ID
/// it carries.
///
/// The payload is exactly one varint, so its length must equal that varint's encoded
/// width: an empty payload, a truncated varint, or bytes after it are all
/// [`H3Error::FrameError`] (RFC 9114 §7.1). Whether the identifier is valid for the
/// sender's role is the receiver's check, not this one's.
#[inline]
pub(crate) fn decode_goaway(payload: &[u8]) -> Result<u64, H3Error> {
  match varint::decode(payload) {
    Ok((width, id)) if width == payload.len() => Ok(id),
    _ => Err(H3Error::FrameError),
  }
}

/// Encodes a GOAWAY frame (RFC 9114 §7.2.6) carrying `id` into `out` — the header,
/// then `id` as the payload's one varint — returning the bytes written: at most 10, a
/// 1-byte type and length and an 8-byte varint. An `id` past the varint range is
/// [`VarintError::TooLarge`]; an `out` too short is [`VarintError::Buffer`].
#[inline]
pub(crate) fn encode_goaway(id: u64, out: &mut [u8]) -> Result<usize, FrameError> {
  let width = varint::len_of(id);
  let length = u64::try_from(width).map_err(|_| VarintError::TooLarge)?;
  let at = encode_header(FrameType::GoAway, length, out)?;
  let out_len = out.len();
  // `encode_header` wrote `at` bytes into `out`, so this slice is always `Some`; the
  // fallback reports the whole frame's size rather than panicking.
  let rest = out.get_mut(at..).ok_or_else(|| {
    VarintError::Buffer(crate::error::BufferTooSmallDetail::new(
      at.saturating_add(width),
      out_len,
    ))
  })?;
  let n = varint::encode(id, rest)?;
  // `at` and `n` are each at most 16 and 8; their sum cannot overflow usize.
  Ok(at.saturating_add(n))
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
