//! RFC 9412 HTTP/3 `ORIGIN` frame (`0x0c`) payload codec and ASCII origin
//! validation.
//!
//! An HTTP/3 `ORIGIN` frame carries zero or more length-prefixed ASCII origin
//! serializations (`Origin-Len: u16 BE` followed by `ASCII-Origin` bytes) on
//! the server's control stream. This module parses and validates syntax only;
//! authority verification and connection coalescing policy stay with the
//! driver.

use crate::{
  error::{BufferTooSmallDetail, TruncatedDetail},
  frame::{self, FrameError, FrameType},
  varint,
};

/// Maximum `ORIGIN` frame payload length accepted by the connection control
/// stream parser (matches `CTRL_CAP`).
pub const MAX_ORIGIN_PAYLOAD_LEN: usize = 1024;

/// Maximum number of `Origin-Entry` items allowed in a single `ORIGIN` frame.
pub const MAX_ORIGINS_PER_FRAME: usize = 64;

/// Errors returned while encoding or decoding an RFC 9412 `ORIGIN` frame.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum OriginError {
  /// The payload ended mid-entry (truncated 16-bit length or origin bytes).
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The destination buffer was too small for the encoded bytes.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// An origin entry is not a valid ASCII serialization of an HTTP origin.
  #[error("invalid ASCII origin serialization")]
  InvalidOrigin,
  /// The frame exceeded [`MAX_ORIGINS_PER_FRAME`].
  #[error("ORIGIN frame exceeds maximum origin count")]
  TooManyOrigins,
  /// The payload exceeded [`MAX_ORIGIN_PAYLOAD_LEN`].
  #[error("ORIGIN frame payload exceeds maximum byte length")]
  PayloadTooLarge,
  /// Writing the enclosing HTTP/3 frame header failed.
  #[error(transparent)]
  Frame(#[from] FrameError),
}

/// Validates that `origin` is a strict ASCII serialization of an origin
/// (`scheme://host[:port]`, RFC 6454 §6.2 / RFC 9412 §2.1):
///
/// - non-empty visible ASCII bytes (`0x21..=0x7e`, no whitespace or controls);
/// - RFC 3986 scheme (`ALPHA *(ALPHA / DIGIT / '+' / '-' / '.')`) followed by
///   `://`;
/// - non-empty authority with no userinfo (`@`), path (`/`), query (`?`), or
///   fragment (`#`), passing [`http_semantics::grammar::is_valid_authority`];
/// - if a port separator `:` appears after the host, the port must be a valid
///   decimal `u16` (non-empty and at most `65535`).
pub fn is_valid_ascii_origin(origin: &[u8]) -> bool {
  if origin.is_empty() || !origin.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
    return false;
  }
  let Ok(text) = core::str::from_utf8(origin) else {
    return false;
  };
  let Some((scheme, authority)) = text.split_once("://") else {
    return false;
  };
  if !is_valid_scheme(scheme.as_bytes()) {
    return false;
  }
  if authority.is_empty()
    || authority
      .bytes()
      .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#'))
  {
    return false;
  }
  if !http_semantics::grammar::is_valid_authority(authority) {
    return false;
  }
  has_valid_optional_port(authority)
}

/// Validates an RFC 3986 §3.1 scheme (`ALPHA *(ALPHA / DIGIT / '+' / '-' / '.')`).
fn is_valid_scheme(bytes: &[u8]) -> bool {
  let Some((&first, rest)) = bytes.split_first() else {
    return false;
  };
  first.is_ascii_alphabetic()
    && rest
      .iter()
      .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates that any trailing `:port` on `authority` (after an IPv6 bracketed
/// host or reg-name/IPv4 host) is non-empty and fits in `u16`.
fn has_valid_optional_port(authority: &str) -> bool {
  let bytes = authority.as_bytes();
  let port_bytes = if bytes.first() == Some(&b'[') {
    let Some(close) = bytes.iter().position(|&b| b == b']') else {
      return false;
    };
    let after = bytes.get(close.saturating_add(1)..).unwrap_or(&[]);
    if after.is_empty() {
      return true;
    }
    let Some((&b':', port)) = after.split_first() else {
      return false;
    };
    port
  } else if let Some(colon) = bytes.iter().position(|&b| b == b':') {
    bytes.get(colon.saturating_add(1)..).unwrap_or(&[])
  } else {
    return true;
  };
  if port_bytes.is_empty() {
    return false;
  }
  let mut port: u32 = 0;
  for &b in port_bytes {
    if !b.is_ascii_digit() {
      return false;
    }
    let digit = u32::from(b.wrapping_sub(b'0'));
    port = port.saturating_mul(10).saturating_add(digit);
    if port > u32::from(u16::MAX) {
      return false;
    }
  }
  true
}

/// Decodes one raw `[Origin-Len (u16 BE)][bytes]` entry from the front of
/// `input`, returning `(bytes_consumed, entry_bytes)`.
///
/// Validates wire framing only (not ASCII origin semantics); panic-free leaf
/// primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_origin_entry(input: &[u8]) -> Result<(usize, &[u8]), OriginError> {
  let len_bytes = input.get(..2).ok_or_else(|| {
    OriginError::Truncated(TruncatedDetail::new(2usize.saturating_sub(input.len())))
  })?;
  let [hi, lo] = *len_bytes else {
    return Err(OriginError::Truncated(TruncatedDetail::new(1)));
  };
  let entry_len = usize::from(u16::from_be_bytes([hi, lo]));
  let total = 2usize
    .checked_add(entry_len)
    .ok_or(OriginError::Truncated(TruncatedDetail::new(1)))?;
  let entry = input.get(2..total).ok_or_else(|| {
    OriginError::Truncated(TruncatedDetail::new(total.saturating_sub(input.len())))
  })?;
  Ok((total, entry))
}

/// Validates an entire `ORIGIN` frame payload, checking byte length, entry
/// count, framing boundaries, and strict ASCII origin syntax for every entry.
///
/// Returns the number of origin entries in `payload` (`0` for a valid empty
/// `ORIGIN` frame).
pub fn validate_origin_payload(payload: &[u8]) -> Result<usize, OriginError> {
  if payload.len() > MAX_ORIGIN_PAYLOAD_LEN {
    return Err(OriginError::PayloadTooLarge);
  }
  let mut pos = 0usize;
  let mut count = 0usize;
  while pos < payload.len() {
    let rest = payload.get(pos..).unwrap_or(&[]);
    let (consumed, entry) = decode_origin_entry(rest)?;
    count = count.saturating_add(1);
    if count > MAX_ORIGINS_PER_FRAME {
      return Err(OriginError::TooManyOrigins);
    }
    if !is_valid_ascii_origin(entry) {
      return Err(OriginError::InvalidOrigin);
    }
    pos = pos.saturating_add(consumed);
  }
  Ok(count)
}

/// Borrowing iterator over the origin entries of a raw RFC 9412 `ORIGIN` frame
/// payload.
///
/// Construct with [`decode_origin_payload`]. Each item validates framing,
/// [`MAX_ORIGINS_PER_FRAME`], and strict ASCII origin syntax.
#[derive(Debug, Clone)]
pub struct OriginIter<'a> {
  payload: &'a [u8],
  pos: usize,
  count: usize,
  failed: bool,
}

/// Creates an [`OriginIter`] over a raw `ORIGIN` frame payload.
#[inline]
pub const fn decode_origin_payload(payload: &[u8]) -> OriginIter<'_> {
  OriginIter {
    payload,
    pos: 0,
    count: 0,
    failed: false,
  }
}

impl<'a> Iterator for OriginIter<'a> {
  type Item = Result<&'a str, OriginError>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.failed || self.pos >= self.payload.len() {
      return None;
    }
    if self.pos == 0 && self.payload.len() > MAX_ORIGIN_PAYLOAD_LEN {
      self.failed = true;
      return Some(Err(OriginError::PayloadTooLarge));
    }
    let rest = self.payload.get(self.pos..).unwrap_or(&[]);
    let (consumed, entry) = match decode_origin_entry(rest) {
      Ok(pair) => pair,
      Err(err) => {
        self.failed = true;
        return Some(Err(err));
      }
    };
    self.count = self.count.saturating_add(1);
    if self.count > MAX_ORIGINS_PER_FRAME {
      self.failed = true;
      return Some(Err(OriginError::TooManyOrigins));
    }
    if !is_valid_ascii_origin(entry) {
      self.pos = self.pos.saturating_add(consumed);
      return Some(Err(OriginError::InvalidOrigin));
    }
    let Ok(text) = core::str::from_utf8(entry) else {
      self.pos = self.pos.saturating_add(consumed);
      return Some(Err(OriginError::InvalidOrigin));
    };
    self.pos = self.pos.saturating_add(consumed);
    Some(Ok(text))
  }
}

/// Borrowing iterator over already-validated ASCII origins received on a
/// connection's peer control stream (`Connection::peer_origins`).
#[derive(Debug, Clone)]
pub struct PeerOrigins<'a> {
  payload: &'a [u8],
  pos: usize,
}

impl<'a> PeerOrigins<'a> {
  /// Constructs an iterator over a validated `ORIGIN` payload prefix.
  #[inline]
  pub(crate) const fn new(payload: &'a [u8]) -> Self {
    Self { payload, pos: 0 }
  }
}

impl<'a> Iterator for PeerOrigins<'a> {
  type Item = &'a str;

  fn next(&mut self) -> Option<Self::Item> {
    if self.pos >= self.payload.len() {
      return None;
    }
    let rest = self.payload.get(self.pos..)?;
    let (consumed, entry) = decode_origin_entry(rest).ok()?;
    let text = core::str::from_utf8(entry).ok()?;
    self.pos = self.pos.saturating_add(consumed);
    Some(text)
  }
}

/// Encodes `origins` as an RFC 9412 `ORIGIN` frame payload into `out`,
/// returning the number of bytes written.
///
/// Validates every origin with [`is_valid_ascii_origin`] and enforces
/// [`MAX_ORIGINS_PER_FRAME`] and [`MAX_ORIGIN_PAYLOAD_LEN`].
pub fn encode_origin_payload<'a, I>(origins: I, out: &mut [u8]) -> Result<usize, OriginError>
where
  I: IntoIterator<Item = &'a str>,
{
  let mut at = 0usize;
  let mut count = 0usize;
  for origin in origins {
    count = count.saturating_add(1);
    if count > MAX_ORIGINS_PER_FRAME {
      return Err(OriginError::TooManyOrigins);
    }
    let bytes = origin.as_bytes();
    if !is_valid_ascii_origin(bytes) {
      return Err(OriginError::InvalidOrigin);
    }
    let len_u16 = u16::try_from(bytes.len()).map_err(|_| OriginError::PayloadTooLarge)?;
    let entry_total = 2usize
      .checked_add(bytes.len())
      .ok_or(OriginError::PayloadTooLarge)?;
    let end = at
      .checked_add(entry_total)
      .ok_or(OriginError::PayloadTooLarge)?;
    if end > MAX_ORIGIN_PAYLOAD_LEN {
      return Err(OriginError::PayloadTooLarge);
    }
    let out_len = out.len();
    let dst = out
      .get_mut(at..end)
      .ok_or_else(|| OriginError::Buffer(BufferTooSmallDetail::new(end, out_len)))?;
    let (hdr_dst, body_dst) = dst
      .split_at_mut_checked(2)
      .ok_or_else(|| OriginError::Buffer(BufferTooSmallDetail::new(end, out_len)))?;
    hdr_dst.copy_from_slice(&len_u16.to_be_bytes());
    body_dst.copy_from_slice(bytes);
    at = end;
  }
  Ok(at)
}

/// Encodes a complete HTTP/3 `ORIGIN` frame (`[header][payload]`) into `out`,
/// returning the number of bytes written.
///
/// Accepts exact-size output buffers (`2` bytes for an empty frame, `2 + payload_len`
/// for payloads up to `63` bytes, and `3 + payload_len` for payloads from `64` up to
/// [`MAX_ORIGIN_PAYLOAD_LEN`]).
pub fn encode_origin_frame<'a, I>(origins: I, out: &mut [u8]) -> Result<usize, OriginError>
where
  I: IntoIterator<Item = &'a str>,
{
  // Type 0x0c is always 1 byte; length is 1 byte for payloads <= 63 and 2 bytes
  // for payloads 64..=MAX_ORIGIN_PAYLOAD_LEN (1024). Reserve the minimum 2-byte
  // header and shift right by 1 byte when the length requires a 2-byte varint.
  const MIN_HDR: usize = 2;
  let out_len = out.len();
  let payload_len = {
    let workspace = out
      .get_mut(MIN_HDR..)
      .ok_or_else(|| OriginError::Buffer(BufferTooSmallDetail::new(MIN_HDR, out_len)))?;
    encode_origin_payload(origins, workspace)?
  };
  let plen64 = u64::try_from(payload_len).map_err(|_| OriginError::PayloadTooLarge)?;
  let hdr_len = varint::len_of(FrameType::Origin.code()).saturating_add(varint::len_of(plen64));
  let frame_len = hdr_len
    .checked_add(payload_len)
    .ok_or(OriginError::PayloadTooLarge)?;
  if out_len < frame_len {
    return Err(OriginError::Buffer(BufferTooSmallDetail::new(
      frame_len, out_len,
    )));
  }
  if hdr_len > MIN_HDR && payload_len != 0 {
    let src_end = MIN_HDR
      .checked_add(payload_len)
      .ok_or(OriginError::PayloadTooLarge)?;
    if out.get(..src_end).is_none() || out.get(..frame_len).is_none() {
      return Err(OriginError::Buffer(BufferTooSmallDetail::new(
        frame_len, out_len,
      )));
    }
    out.copy_within(MIN_HDR..src_end, hdr_len);
  }
  let written_hdr = frame::encode_header(FrameType::Origin, plen64, out)?;
  if written_hdr != hdr_len {
    return Err(OriginError::PayloadTooLarge);
  }
  Ok(frame_len)
}

#[cfg(test)]
mod tests;
