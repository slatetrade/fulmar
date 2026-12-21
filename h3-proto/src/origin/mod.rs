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
  frame::{self, FrameError, ORIGIN_FRAME_TYPE},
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

/// Validates that `origin` is a strict canonical ASCII serialization of an
/// origin (`scheme://host[:port]`, RFC 6454 §6.2 / RFC 9412 §2.1):
///
/// - non-empty visible ASCII bytes (`0x21..=0x7e`, no whitespace or controls);
/// - RFC 3986 scheme (`ALPHA *(ALPHA / DIGIT / '+' / '-' / '.')`) followed by
///   `://`;
/// - non-empty RFC 3986 `reg-name`, IPv4, or bracketed IPv6 / IPvFuture host
///   with no userinfo (`@`), path (`/`), query (`?`), or fragment (`#`);
/// - optional `:port` with a canonical base-10 `u16` (non-empty, no leading
///   zeros on multi-digit ports) that is not the scheme's default port (`80`
///   for `http`/`ws`, `443` for `https`/`wss`, RFC 6454 §6.2).
#[inline]
pub fn is_valid_ascii_origin(origin: &[u8]) -> bool {
  let mut validator = OriginValidator::new();
  validator.feed(origin);
  validator.finish()
}

/// Matched scheme prefix for RFC 6454 §6.2 default-port rejection.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum SchemeTag {
  Start,
  H,
  Ht,
  Htt,
  Http,
  Https,
  W,
  Ws,
  Wss,
  Other,
}

impl SchemeTag {
  #[inline]
  const fn advance(self, b: u8) -> Self {
    match (self, b) {
      (Self::Start, b'h') => Self::H,
      (Self::Start, b'w') => Self::W,
      (Self::H, b't') => Self::Ht,
      (Self::Ht, b't') => Self::Htt,
      (Self::Htt, b'p') => Self::Http,
      (Self::Http, b's') => Self::Https,
      (Self::W, b's') => Self::Ws,
      (Self::Ws, b's') => Self::Wss,
      _ => Self::Other,
    }
  }

  #[inline]
  const fn default_port(self) -> Option<u16> {
    match self {
      Self::Http | Self::Ws => Some(80),
      Self::Https | Self::Wss => Some(443),
      _ => None,
    }
  }
}

/// Sub-state of the streaming [`OriginValidator`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum OriginValState {
  SchemeFirst,
  SchemeRest,
  Slash1,
  Slash2,
  HostStart,
  RegName,
  RegNamePct1,
  RegNamePct2,
  IpLitStart,
  IpFutVerFirst,
  IpFutVerRest,
  IpFutTailFirst,
  IpFutTailRest,
  Ipv6LeadColon,
  Ipv6AfterDoubleColon,
  Ipv6AfterSingleColon,
  Ipv6Group,
  Ipv6V4Octet,
  AfterBracket,
  PortStart,
  PortRest,
  Invalid,
}

const FLAG_COMPRESSED: u8 = 0x01;
const FLAG_ALL_DEC: u8 = 0x02;
const FLAG_LEADING_ZERO: u8 = 0x04;
const V4_OCTET_SHIFT: u32 = 3;
const V4_OCTET_MASK: u8 = 0b0001_1000;

/// Incremental, zero-allocation byte-by-byte validator for canonical RFC 6454
/// §6.2 ASCII origins. Used both by [`is_valid_ascii_origin`] and by the
/// connection control-stream parser so invalid entries are ignored even when
/// retained origin storage is saturated.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OriginValidator {
  state: OriginValState,
  scheme_tag: SchemeTag,
  flags: u8,
  /// IPv6 group count (0..=8).
  count_a: u8,
  /// Current IPv6 hex-digit count (0..=4) or IPv4 octet digit count (0..=3).
  count_b: u8,
  /// Accumulated decimal value (current IPv4 octet or port number).
  val: u16,
}

const _: () = assert!(
  core::mem::size_of::<OriginValidator>() <= 8,
  "OriginValidator must remain compact (<= 8 bytes)"
);

impl OriginValidator {
  /// Constructs a fresh validator positioned at the first byte of an origin.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      state: OriginValState::SchemeFirst,
      scheme_tag: SchemeTag::Start,
      flags: 0,
      count_a: 0,
      count_b: 0,
      val: 0,
    }
  }

  /// Feeds a slice of bytes into the validator.
  #[inline]
  pub(crate) fn feed(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.push(b);
      if self.state == OriginValState::Invalid {
        return;
      }
    }
  }

  /// Starts a new IPv6 hex group with `b` (caller verified `b.is_ascii_hexdigit()`).
  #[inline]
  fn start_ipv6_group(&mut self, b: u8) {
    self.count_b = 1;
    self.flags &= !(FLAG_ALL_DEC | FLAG_LEADING_ZERO);
    if b.is_ascii_digit() {
      self.flags |= FLAG_ALL_DEC;
      if b == b'0' {
        self.flags |= FLAG_LEADING_ZERO;
      }
      self.val = u16::from(b.wrapping_sub(b'0'));
    } else {
      self.val = 0;
    }
    self.state = OriginValState::Ipv6Group;
  }

  /// Feeds one byte into the incremental validator.
  #[inline]
  pub(crate) fn push(&mut self, b: u8) {
    if self.state == OriginValState::Invalid {
      return;
    }
    if !(0x21..=0x7e).contains(&b) {
      self.state = OriginValState::Invalid;
      return;
    }
    match self.state {
      OriginValState::SchemeFirst => {
        // RFC 6454 §4 / §6.2: canonical ASCII origin scheme is lowercase.
        if b.is_ascii_lowercase() {
          self.scheme_tag = self.scheme_tag.advance(b);
          self.state = OriginValState::SchemeRest;
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::SchemeRest => {
        if b == b':' {
          self.state = OriginValState::Slash1;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.') {
          self.scheme_tag = self.scheme_tag.advance(b);
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Slash1 => {
        self.state = if b == b'/' {
          OriginValState::Slash2
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::Slash2 => {
        self.state = if b == b'/' {
          OriginValState::HostStart
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::HostStart => {
        if b == b'[' {
          self.flags = 0;
          self.count_a = 0;
          self.count_b = 0;
          self.val = 0;
          self.state = OriginValState::IpLitStart;
        } else if b == b'%' {
          self.state = OriginValState::RegNamePct1;
        } else if is_reg_name_byte(b) {
          self.state = OriginValState::RegName;
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::RegName => {
        if b == b':' {
          self.state = OriginValState::PortStart;
        } else if b == b'%' {
          self.state = OriginValState::RegNamePct1;
        } else if !is_reg_name_byte(b) {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::RegNamePct1 => {
        self.state = if b.is_ascii_hexdigit() {
          OriginValState::RegNamePct2
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::RegNamePct2 => {
        self.state = if b.is_ascii_hexdigit() {
          OriginValState::RegName
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::IpLitStart => {
        // RFC 6454 §4 / RFC 5952 §4.3: canonical IPv6 hex and IPvFuture tag are lowercase.
        if b == b'v' {
          self.state = OriginValState::IpFutVerFirst;
        } else if b == b':' {
          self.state = OriginValState::Ipv6LeadColon;
        } else if is_lower_hexdigit(b) {
          self.start_ipv6_group(b);
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::IpFutVerFirst => {
        self.state = if is_lower_hexdigit(b) {
          OriginValState::IpFutVerRest
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::IpFutVerRest => {
        if b == b'.' {
          self.state = OriginValState::IpFutTailFirst;
        } else if !is_lower_hexdigit(b) {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::IpFutTailFirst => {
        self.state = if is_ipfut_tail_byte(b) {
          OriginValState::IpFutTailRest
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::IpFutTailRest => {
        if b == b']' {
          self.state = OriginValState::AfterBracket;
        } else if !is_ipfut_tail_byte(b) {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Ipv6LeadColon => {
        if b == b':' {
          self.flags |= FLAG_COMPRESSED;
          self.state = OriginValState::Ipv6AfterDoubleColon;
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Ipv6AfterDoubleColon => {
        if b == b']' {
          self.state = OriginValState::AfterBracket;
        } else if is_lower_hexdigit(b) {
          self.start_ipv6_group(b);
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Ipv6AfterSingleColon => {
        if b == b':' {
          if (self.flags & FLAG_COMPRESSED) != 0 {
            self.state = OriginValState::Invalid;
          } else {
            self.flags |= FLAG_COMPRESSED;
            self.state = OriginValState::Ipv6AfterDoubleColon;
          }
        } else if is_lower_hexdigit(b) {
          self.start_ipv6_group(b);
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Ipv6Group => {
        if is_lower_hexdigit(b) {
          if self.count_b >= 4 {
            self.state = OriginValState::Invalid;
          } else {
            self.count_b = self.count_b.saturating_add(1);
            if (self.flags & FLAG_ALL_DEC) != 0 && b.is_ascii_digit() {
              self.val = self
                .val
                .saturating_mul(10)
                .saturating_add(u16::from(b.wrapping_sub(b'0')));
            } else {
              self.flags &= !FLAG_ALL_DEC;
            }
          }
        } else if b == b':' {
          self.count_a = self.count_a.saturating_add(1);
          if self.count_a >= 8 {
            self.state = OriginValState::Invalid;
          } else {
            self.state = OriginValState::Ipv6AfterSingleColon;
          }
        } else if b == b']' {
          self.count_a = self.count_a.saturating_add(1);
          let compressed = (self.flags & FLAG_COMPRESSED) != 0;
          if (compressed && self.count_a <= 7) || (!compressed && self.count_a == 8) {
            self.state = OriginValState::AfterBracket;
          } else {
            self.state = OriginValState::Invalid;
          }
        } else if b == b'.' {
          let all_dec = (self.flags & FLAG_ALL_DEC) != 0;
          let leading_zero = (self.flags & FLAG_LEADING_ZERO) != 0;
          if all_dec
            && (1..=3).contains(&self.count_b)
            && self.val <= 255
            && !(leading_zero && self.count_b > 1)
          {
            // Enter IPv4 tail at octet index 1 (second octet; first already validated).
            self.flags = (self.flags & FLAG_COMPRESSED) | 1u8.wrapping_shl(V4_OCTET_SHIFT);
            self.count_b = 0;
            self.val = 0;
            self.state = OriginValState::Ipv6V4Octet;
          } else {
            self.state = OriginValState::Invalid;
          }
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Ipv6V4Octet => {
        if b.is_ascii_digit() {
          let digit = u16::from(b.wrapping_sub(b'0'));
          if self.count_b == 0 {
            if b == b'0' {
              self.flags |= FLAG_LEADING_ZERO;
            } else {
              self.flags &= !FLAG_LEADING_ZERO;
            }
            self.val = digit;
            self.count_b = 1;
          } else if (self.flags & FLAG_LEADING_ZERO) != 0 || self.count_b >= 3 {
            self.state = OriginValState::Invalid;
          } else {
            let next = self.val.saturating_mul(10).saturating_add(digit);
            if next > 255 {
              self.state = OriginValState::Invalid;
            } else {
              self.val = next;
              self.count_b = self.count_b.saturating_add(1);
            }
          }
        } else if b == b'.' {
          let octet = (self.flags & V4_OCTET_MASK).wrapping_shr(V4_OCTET_SHIFT);
          if self.count_b == 0 || octet >= 3 {
            self.state = OriginValState::Invalid;
          } else {
            let next_octet = octet.saturating_add(1);
            self.flags = (self.flags & FLAG_COMPRESSED) | next_octet.wrapping_shl(V4_OCTET_SHIFT);
            self.count_b = 0;
            self.val = 0;
          }
        } else if b == b']' {
          let octet = (self.flags & V4_OCTET_MASK).wrapping_shr(V4_OCTET_SHIFT);
          if self.count_b == 0 || octet != 3 {
            self.state = OriginValState::Invalid;
          } else {
            let groups = self.count_a.saturating_add(2);
            let compressed = (self.flags & FLAG_COMPRESSED) != 0;
            if (compressed && groups <= 7) || (!compressed && groups == 8) {
              self.state = OriginValState::AfterBracket;
            } else {
              self.state = OriginValState::Invalid;
            }
          }
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::AfterBracket => {
        self.state = if b == b':' {
          OriginValState::PortStart
        } else {
          OriginValState::Invalid
        };
      }
      OriginValState::PortStart => {
        if b.is_ascii_digit() {
          self.flags = if b == b'0' { FLAG_LEADING_ZERO } else { 0 };
          self.val = u16::from(b.wrapping_sub(b'0'));
          self.state = OriginValState::PortRest;
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::PortRest => {
        if b.is_ascii_digit() && (self.flags & FLAG_LEADING_ZERO) == 0 {
          let digit = u16::from(b.wrapping_sub(b'0'));
          match self.val.checked_mul(10).and_then(|v| v.checked_add(digit)) {
            Some(next) => self.val = next,
            None => self.state = OriginValState::Invalid,
          }
        } else {
          self.state = OriginValState::Invalid;
        }
      }
      OriginValState::Invalid => {}
    }
  }

  /// Finalizes validation at end-of-entry, enforcing canonical non-default
  /// ports per RFC 6454 §6.2.
  #[inline]
  pub(crate) const fn finish(self) -> bool {
    match self.state {
      OriginValState::RegName | OriginValState::AfterBracket => true,
      OriginValState::PortRest => match (self.scheme_tag.default_port(), self.val) {
        (Some(default_port), port) => port != default_port,
        (None, _) => true,
      },
      _ => false,
    }
  }
}

/// Lowercase ASCII hexadecimal digit (`0-9`, `a-f`).
#[inline]
const fn is_lower_hexdigit(b: u8) -> bool {
  matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Canonical lowercase RFC 3986 §3.2.2 `unreserved / sub-delims` byte permitted
/// in an RFC 6454 §4 / §6.2 ASCII origin host.
#[inline]
const fn is_reg_name_byte(b: u8) -> bool {
  b.is_ascii_lowercase()
    || b.is_ascii_digit()
    || matches!(
      b,
      b'-'
        | b'.'
        | b'_'
        | b'~'
        | b'!'
        | b'$'
        | b'&'
        | b'\''
        | b'('
        | b')'
        | b'*'
        | b'+'
        | b','
        | b';'
        | b'='
    )
}

/// RFC 3986 §3.2.2 `unreserved / sub-delims / ":"` byte permitted in `IPvFuture` tail.
#[inline]
const fn is_ipfut_tail_byte(b: u8) -> bool {
  is_reg_name_byte(b) || b == b':'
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
  let hdr_len = varint::len_of(ORIGIN_FRAME_TYPE).saturating_add(varint::len_of(plen64));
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
  let written_hdr = frame::encode_header_raw(ORIGIN_FRAME_TYPE, plen64, out)?;
  if written_hdr != hdr_len {
    return Err(OriginError::PayloadTooLarge);
  }
  Ok(frame_len)
}

#[cfg(test)]
mod tests;
