//! RFC 9297 §3 HTTP Capsule Protocol codec and incremental Sans-I/O decoder.
//!
//! Capsules travel inside the `DATA` stream of a request/response carrying the
//! `Capsule-Protocol: ?1` header field, with TLV wire format
//! `[Capsule Type (varint)][Capsule Length (varint)][Capsule Value]`.
//!
//! Unknown capsule types are skipped in O(1) memory without buffering per
//! RFC 9297 §3.2, recognized capsule types are reassembled up to a configured
//! bound, and stream FIN mid-capsule is rejected. Works across all feature
//! tiers including bare `no_std` (zero allocation).

use core::{fmt, marker::PhantomData};

use derive_more::IsVariant;
use http_semantics::grammar::is_token_byte;

use crate::{
  error::{BufferTooSmallDetail, TruncatedDetail},
  varint::{self, VarintError},
};

/// RFC 9297 §3.5 `DATAGRAM` capsule type (`0x00`).
pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;

/// Canonical lowercase HTTP/3 header pair enabling the Capsule Protocol
/// (RFC 9297 §3.4).
pub const CAPSULE_PROTOCOL_HEADER: (&str, &str) = ("capsule-protocol", "?1");

/// Default maximum payload byte size buffered for a recognized capsule
/// (`65_536` on 32-bit/64-bit targets, saturating at `usize::MAX` on 16-bit
/// targets).
#[cfg(target_pointer_width = "16")]
pub const DEFAULT_MAX_CAPSULE_PAYLOAD: usize = usize::MAX;

/// Default maximum payload byte size buffered for a recognized capsule
/// (`65_536` on 32-bit/64-bit targets, saturating at `usize::MAX` on 16-bit
/// targets).
#[cfg(not(target_pointer_width = "16"))]
pub const DEFAULT_MAX_CAPSULE_PAYLOAD: usize = 65_536;

/// Maximum capsule header width: two 8-byte QUIC varints (`type` + `length`).
const CAPSULE_HDR_CAP: usize = 16;

/// Errors returned while encoding, decoding, or validating capsules.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CapsuleError {
  /// Input ended mid-header or mid-capsule.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// Output buffer was too small for the encoded capsule.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// A capsule type or length varint was malformed or out of range.
  #[error(transparent)]
  Varint(#[from] VarintError),
  /// A recognized capsule's payload exceeded the decoder's configured buffer cap.
  #[error("capsule payload exceeds configured maximum length")]
  PayloadTooLarge,
  /// A `Capsule-Protocol` header field value was not a valid RFC 8941 Boolean
  /// Item (RFC 9297 §3.4).
  #[error("invalid Capsule-Protocol structured field boolean")]
  InvalidCapsuleProtocol,
}

/// Decoded RFC 9297 §3.2 capsule header (`type` + `length`).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct CapsuleHeader {
  ty: u64,
  length: u64,
}

impl CapsuleHeader {
  /// Constructs a capsule header.
  #[inline(always)]
  pub const fn new(ty: u64, length: u64) -> Self {
    Self { ty, length }
  }

  /// The capsule type identifier.
  #[inline(always)]
  pub const fn ty(&self) -> u64 {
    self.ty
  }

  /// The capsule payload length in bytes.
  #[inline(always)]
  pub const fn length(&self) -> u64 {
    self.length
  }

  /// Returns `true` when this header is an RFC 9297 `DATAGRAM` capsule (`0x00`).
  #[inline(always)]
  pub const fn is_datagram(&self) -> bool {
    self.ty == CAPSULE_TYPE_DATAGRAM
  }
}

/// A decoded RFC 9297 capsule borrowing its payload slice.
///
/// `Debug` prints the capsule type and payload length, never raw payload bytes.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Capsule<'a> {
  ty: u64,
  payload: &'a [u8],
}

impl fmt::Debug for Capsule<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Capsule")
      .field("ty", &self.ty)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> Capsule<'a> {
  /// Constructs a capsule borrowing `payload`.
  #[inline(always)]
  pub const fn new(ty: u64, payload: &'a [u8]) -> Self {
    Self { ty, payload }
  }

  /// The capsule type identifier.
  #[inline(always)]
  pub const fn ty(&self) -> u64 {
    self.ty
  }

  /// The capsule payload bytes.
  #[inline(always)]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Returns `true` when this capsule is an RFC 9297 `DATAGRAM` capsule (`0x00`).
  #[inline(always)]
  pub const fn is_datagram(&self) -> bool {
    self.ty == CAPSULE_TYPE_DATAGRAM
  }
}

/// One item yielded by [`CapsuleItems::next`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
#[non_exhaustive]
pub enum CapsuleItem<'a> {
  /// A complete recognized capsule whose payload fit within the configured
  /// capacity.
  Capsule(Capsule<'a>),
  /// An incoming RFC 9297 §3.5 `DATAGRAM` capsule (`0x00`) whose declared
  /// payload length exceeded the decoder's capacity. Its octets are skipped.
  #[non_exhaustive]
  OversizedDatagram {
    /// Declared payload byte length.
    length: u64,
    /// The variable-length integer in front of the payload, whatever its form:
    /// for `connect-udp` the Context ID, and 0 is a payload of UDP (RFC 9298 §4).
    /// `None` if the payload is shorter than that integer says.
    context: Option<u64>,
  },
}

impl<'a> CapsuleItem<'a> {
  /// Returns the inner [`Capsule`] when this item is [`CapsuleItem::Capsule`].
  #[inline(always)]
  pub const fn as_capsule(&self) -> Option<Capsule<'a>> {
    match *self {
      Self::Capsule(c) => Some(c),
      Self::OversizedDatagram { .. } => None,
    }
  }

  /// Returns the declared byte length when this item is
  /// [`CapsuleItem::OversizedDatagram`].
  #[inline(always)]
  pub const fn oversized_datagram_len(&self) -> Option<u64> {
    match *self {
      Self::Capsule(_) => None,
      Self::OversizedDatagram { length, .. } => Some(length),
    }
  }
}

/// Decodes a capsule header (`[type][length]` varints) from the front of
/// `input`, returning `(bytes_consumed, header)`.
///
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_capsule_header(input: &[u8]) -> Result<(usize, CapsuleHeader), CapsuleError> {
  let (n0, ty) = map_varint(varint::decode(input))?;
  let rest = input.get(n0..).unwrap_or(&[]);
  let (n1, length) = map_varint(varint::decode(rest))?;
  Ok((n0.saturating_add(n1), CapsuleHeader { ty, length }))
}

/// Encodes a capsule header (`[type][length]` varints) into `out`, returning
/// bytes written.
#[inline]
pub fn encode_capsule_header(ty: u64, length: u64, out: &mut [u8]) -> Result<usize, CapsuleError> {
  let n0 = varint::encode(ty, out)?;
  let out_len = out.len();
  let rest = out.get_mut(n0..).ok_or_else(|| {
    CapsuleError::Buffer(BufferTooSmallDetail::new(
      n0.saturating_add(varint::len_of(length)),
      out_len,
    ))
  })?;
  let n1 = varint::encode(length, rest)?;
  Ok(n0.saturating_add(n1))
}

/// Returns the exact encoded wire byte length of a capsule with type `ty` and
/// `payload_len` payload bytes.
#[inline]
pub fn encoded_capsule_len(ty: u64, payload_len: usize) -> Result<usize, CapsuleError> {
  if ty > varint::MAX {
    return Err(CapsuleError::Varint(VarintError::TooLarge));
  }
  let plen64 =
    u64::try_from(payload_len).map_err(|_| CapsuleError::Varint(VarintError::TooLarge))?;
  if plen64 > varint::MAX {
    return Err(CapsuleError::Varint(VarintError::TooLarge));
  }
  varint::len_of(ty)
    .checked_add(varint::len_of(plen64))
    .and_then(|n| n.checked_add(payload_len))
    .ok_or(CapsuleError::Varint(VarintError::TooLarge))
}

/// Encodes a complete RFC 9297 capsule (`[type][length][payload]`) into `out`,
/// returning the exact bytes written. Accepts exact-size buffers.
#[inline]
pub fn encode_capsule(ty: u64, payload: &[u8], out: &mut [u8]) -> Result<usize, CapsuleError> {
  let total = encoded_capsule_len(ty, payload.len())?;
  let out_len = out.len();
  if out_len < total {
    return Err(CapsuleError::Buffer(BufferTooSmallDetail::new(
      total, out_len,
    )));
  }
  let plen64 =
    u64::try_from(payload.len()).map_err(|_| CapsuleError::Varint(VarintError::TooLarge))?;
  let hlen = encode_capsule_header(ty, plen64, out)?;
  let dst = out
    .get_mut(hlen..total)
    .ok_or_else(|| CapsuleError::Buffer(BufferTooSmallDetail::new(total, out_len)))?;
  dst.copy_from_slice(payload);
  Ok(total)
}

/// Encodes an RFC 9297 §3.5 `DATAGRAM` capsule (type `0x00`) carrying
/// `payload` into `out`, returning bytes written.
#[inline]
pub fn encode_datagram_capsule(payload: &[u8], out: &mut [u8]) -> Result<usize, CapsuleError> {
  encode_capsule(CAPSULE_TYPE_DATAGRAM, payload, out)
}

/// Parses a `Capsule-Protocol` header field value as an RFC 8941 Structured
/// Field Boolean Item (RFC 9297 §3.4: `?1` or `?0`, with optional leading and
/// trailing SP and optional RFC 8941 parameters).
///
/// Rejects non-ASCII bytes, leading or trailing HTAB, non-boolean items, and
/// malformed parameters.
pub fn parse_capsule_protocol(value: &[u8]) -> Result<bool, CapsuleError> {
  if !value.is_ascii() {
    return Err(CapsuleError::InvalidCapsuleProtocol);
  }
  let mut p = SfBoolParser {
    bytes: value,
    pos: 0,
  };
  p.skip_sp();
  let flag = p.parse_bool()?;
  p.parse_parameters()?;
  p.skip_sp();
  if p.peek().is_some() {
    return Err(CapsuleError::InvalidCapsuleProtocol);
  }
  Ok(flag)
}

/// Minimal zero-allocation RFC 8941 Boolean Item + parameters parser for
/// `Capsule-Protocol` (RFC 9297 §3.4).
struct SfBoolParser<'a> {
  bytes: &'a [u8],
  pos: usize,
}

impl SfBoolParser<'_> {
  #[inline]
  fn peek(&self) -> Option<u8> {
    self.bytes.get(self.pos).copied()
  }

  #[inline]
  fn bump(&mut self) -> Option<u8> {
    let b = self.bytes.get(self.pos).copied()?;
    self.pos = self.pos.saturating_add(1);
    Some(b)
  }

  fn skip_sp(&mut self) {
    while self.peek() == Some(b' ') {
      self.pos = self.pos.saturating_add(1);
    }
  }

  fn parse_bool(&mut self) -> Result<bool, CapsuleError> {
    if self.bump() != Some(b'?') {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    match self.bump() {
      Some(b'0') => Ok(false),
      Some(b'1') => Ok(true),
      _ => Err(CapsuleError::InvalidCapsuleProtocol),
    }
  }

  fn parse_parameters(&mut self) -> Result<(), CapsuleError> {
    while self.peek() == Some(b';') {
      self.pos = self.pos.saturating_add(1);
      self.skip_sp();
      self.parse_key()?;
      if self.peek() == Some(b'=') {
        self.pos = self.pos.saturating_add(1);
        self.parse_bare_item()?;
      }
    }
    Ok(())
  }

  fn parse_key(&mut self) -> Result<(), CapsuleError> {
    let first = self.bump().ok_or(CapsuleError::InvalidCapsuleProtocol)?;
    if !matches!(first, b'a'..=b'z' | b'*') {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    while let Some(b) = self.peek() {
      if matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*') {
        self.pos = self.pos.saturating_add(1);
      } else {
        break;
      }
    }
    Ok(())
  }

  fn parse_bare_item(&mut self) -> Result<(), CapsuleError> {
    match self.peek() {
      Some(b'-' | b'0'..=b'9') => self.parse_number(),
      Some(b'"') => self.parse_string(),
      Some(b'a'..=b'z' | b'A'..=b'Z' | b'*') => self.parse_token(),
      Some(b':') => self.parse_byte_seq(),
      Some(b'?') => self.parse_bool().map(|_| ()),
      _ => Err(CapsuleError::InvalidCapsuleProtocol),
    }
  }

  fn parse_number(&mut self) -> Result<(), CapsuleError> {
    if self.peek() == Some(b'-') {
      self.pos = self.pos.saturating_add(1);
    }
    let mut int_digits: usize = 0;
    while let Some(b) = self.peek() {
      if !b.is_ascii_digit() {
        break;
      }
      self.pos = self.pos.saturating_add(1);
      int_digits = int_digits.saturating_add(1);
      if int_digits > 15 {
        return Err(CapsuleError::InvalidCapsuleProtocol);
      }
    }
    if int_digits == 0 {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    if self.peek() == Some(b'.') {
      if int_digits > 12 {
        return Err(CapsuleError::InvalidCapsuleProtocol);
      }
      self.pos = self.pos.saturating_add(1);
      let mut frac_digits: usize = 0;
      while let Some(b) = self.peek() {
        if !b.is_ascii_digit() {
          break;
        }
        self.pos = self.pos.saturating_add(1);
        frac_digits = frac_digits.saturating_add(1);
        if frac_digits > 3 {
          return Err(CapsuleError::InvalidCapsuleProtocol);
        }
      }
      if frac_digits == 0 {
        return Err(CapsuleError::InvalidCapsuleProtocol);
      }
    }
    Ok(())
  }

  fn parse_string(&mut self) -> Result<(), CapsuleError> {
    if self.bump() != Some(b'"') {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    loop {
      let b = self.bump().ok_or(CapsuleError::InvalidCapsuleProtocol)?;
      if b == b'\\' {
        let esc = self.bump().ok_or(CapsuleError::InvalidCapsuleProtocol)?;
        if esc != b'"' && esc != b'\\' {
          return Err(CapsuleError::InvalidCapsuleProtocol);
        }
      } else if b == b'"' {
        return Ok(());
      } else if !(0x20..=0x7e).contains(&b) {
        return Err(CapsuleError::InvalidCapsuleProtocol);
      }
    }
  }

  fn parse_token(&mut self) -> Result<(), CapsuleError> {
    let first = self.bump().ok_or(CapsuleError::InvalidCapsuleProtocol)?;
    if !first.is_ascii_alphabetic() && first != b'*' {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    while let Some(b) = self.peek() {
      if is_token_byte(b) || b == b':' || b == b'/' {
        self.pos = self.pos.saturating_add(1);
      } else {
        break;
      }
    }
    Ok(())
  }

  fn parse_byte_seq(&mut self) -> Result<(), CapsuleError> {
    if self.bump() != Some(b':') {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    let mut data_len: usize = 0;
    let mut pad_len: usize = 0;
    loop {
      let b = self.bump().ok_or(CapsuleError::InvalidCapsuleProtocol)?;
      if b == b':' {
        break;
      }
      if b == b'=' {
        pad_len = pad_len.saturating_add(1);
        if pad_len > 2 {
          return Err(CapsuleError::InvalidCapsuleProtocol);
        }
      } else if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
        if pad_len > 0 {
          return Err(CapsuleError::InvalidCapsuleProtocol);
        }
        data_len = data_len.saturating_add(1);
      } else {
        return Err(CapsuleError::InvalidCapsuleProtocol);
      }
    }
    if (data_len & 3) == 1 || (pad_len > 0 && (data_len.saturating_add(pad_len) & 3) != 0) {
      return Err(CapsuleError::InvalidCapsuleProtocol);
    }
    Ok(())
  }
}

/// Selects which capsule types [`CapsuleDecoder`] buffers and delivers vs skips
/// in O(1) memory (RFC 9297 §3.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum CapsuleFilter {
  /// Deliver only RFC 9297 `DATAGRAM` (`0x00`); skip all other capsule types.
  DatagramOnly,
  /// Deliver RFC 9297 `DATAGRAM` (`0x00`) and RFC 9484 CONNECT-IP capsules
  /// (`0x01`, `0x02`, `0x03`); skip all other capsule types.
  ConnectIp,
  /// Deliver all capsule types listed in this slice; skip all others.
  Types(&'static [u64]),
  /// Deliver every capsule type up to the decoder's buffer ceiling.
  All,
}

impl CapsuleFilter {
  /// Returns `true` when `ty` should be delivered rather than skipped.
  #[inline]
  pub fn accepts(&self, ty: u64) -> bool {
    match self {
      Self::DatagramOnly => ty == CAPSULE_TYPE_DATAGRAM,
      Self::ConnectIp => matches!(ty, 0x00..=0x03),
      Self::Types(allowed) => allowed.contains(&ty),
      Self::All => true,
    }
  }
}

/// Returns `true` when `name` is an HTTP field forbidden on Capsule Protocol
/// messages by RFC 9297 §3.2 (`content-length`, `content-type`,
/// `transfer-encoding`).
#[inline]
pub(crate) fn is_forbidden_capsule_header(name: &str) -> bool {
  matches!(
    name,
    "content-length" | "content-type" | "transfer-encoding"
  )
}

/// Returns `true` when `status` is a `2xx` status code eligible to establish a
/// Capsule Protocol stream per RFC 9297 §3.2 (`200..=299` excluding `204`,
/// `205`, and `206`).
#[inline]
pub(crate) fn is_valid_capsule_2xx_status(status: &str) -> bool {
  let bytes = status.as_bytes();
  bytes.len() == 3
    && bytes.first() == Some(&b'2')
    && bytes.iter().all(u8::is_ascii_digit)
    && status != "204"
    && status != "205"
    && status != "206"
}

/// Validates RFC 9114 §4.3.1 authority/`Host` consistency on Extended CONNECT
/// requests: `:authority` must be present and non-empty, `host` must not be
/// duplicated, and when `host` is present it must be non-empty and match
/// `:authority` identically.
#[inline]
pub(crate) fn host_matches_authority(
  authority: Option<&str>,
  host: Option<&str>,
  dup_host: bool,
) -> bool {
  if dup_host {
    return false;
  }
  let Some(auth) = authority else {
    return false;
  };
  if auth.is_empty() {
    return false;
  }
  match host {
    Some(h) => !h.is_empty() && h == auth,
    None => true,
  }
}

/// Validates one regular (non-pseudo) HTTP/3 header field in an Extended
/// CONNECT handshake per RFC 9114 §§4.1.2–4.2 and RFC 9110 §§5.5–5.6.2:
/// - `name` must be a non-empty lowercase HTTP token (`tchar`, no uppercase,
///   spaces, colons, or CTLs);
/// - `value` must contain only `field-vchar` / SP / HTAB (rejecting CR, LF,
///   NUL, DEL, and other CTLs) and must not begin or end with SP / HTAB;
/// - `te` is permitted only in requests (with value `"trailers"`), never in
///   responses.
#[inline]
pub(crate) fn is_valid_connect_field(name: &str, value: &str, is_request: bool) -> bool {
  if name.starts_with(':') {
    return true;
  }
  if name.is_empty()
    || !name
      .bytes()
      .all(|b| is_token_byte(b) && !b.is_ascii_uppercase())
  {
    return false;
  }
  let v = value.as_bytes();
  if http_semantics::grammar::validate_field_value(v).is_err() {
    return false;
  }
  if matches!(v.first(), Some(b' ' | b'\t')) || matches!(v.last(), Some(b' ' | b'\t')) {
    return false;
  }
  if name == "te" && (!is_request || value != "trailers") {
    return false;
  }
  true
}

/// Lazily growing heap buffer for [`CapsuleDecoder::new`] that never panics on
/// huge `max_payload_len` ceilings and grows fallibly via `try_reserve_exact`
/// only when split recognized capsule bytes arrive.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub struct OwnedCapsuleBuf {
  buf: std::vec::Vec<u8>,
  max_len: usize,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl OwnedCapsuleBuf {
  /// Constructs an empty lazy buffer capped at `max_len` bytes without
  /// allocating upfront.
  #[inline]
  pub const fn new(max_len: usize) -> Self {
    Self {
      buf: std::vec::Vec::new(),
      max_len,
    }
  }

  /// Configured maximum payload capacity in bytes.
  #[inline]
  pub const fn max_len(&self) -> usize {
    self.max_len
  }
}

/// Crate-private storage contract for [`CapsuleDecoder`], supporting fixed
/// borrowed slices (`&mut [u8]`), fixed `Vec<u8>`, and lazy fallible
/// `OwnedCapsuleBuf`.
pub(crate) trait CapsuleBuf {
  fn max_cap(&self) -> usize;
  fn ensure_writable(&mut self, len: usize) -> Result<&mut [u8], CapsuleError>;
  fn as_slice(&self) -> &[u8];
}

impl CapsuleBuf for &mut [u8] {
  #[inline]
  fn max_cap(&self) -> usize {
    self.len()
  }

  #[inline]
  fn ensure_writable(&mut self, len: usize) -> Result<&mut [u8], CapsuleError> {
    if len > self.len() {
      return Err(CapsuleError::PayloadTooLarge);
    }
    Ok(self)
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    self
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl CapsuleBuf for std::vec::Vec<u8> {
  #[inline]
  fn max_cap(&self) -> usize {
    self.capacity()
  }

  #[inline]
  fn ensure_writable(&mut self, len: usize) -> Result<&mut [u8], CapsuleError> {
    if len > self.capacity() {
      return Err(CapsuleError::PayloadTooLarge);
    }
    if len > self.len() {
      self.resize(len, 0);
    }
    Ok(self.as_mut_slice())
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    self.as_slice()
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl CapsuleBuf for OwnedCapsuleBuf {
  #[inline]
  fn max_cap(&self) -> usize {
    self.max_len
  }

  #[inline]
  fn ensure_writable(&mut self, len: usize) -> Result<&mut [u8], CapsuleError> {
    if len > self.max_len {
      return Err(CapsuleError::PayloadTooLarge);
    }
    if len > self.buf.len() {
      if len > self.buf.capacity() {
        // Bounded amortized growth capped at `self.max_len` so split payload
        // delivery stays O(n) while a capsule header alone never reserves
        // past arrived payload bytes.
        let doubled = self.buf.capacity().saturating_mul(2).max(64);
        let target = doubled.max(len).min(self.max_len);
        let additional = target.saturating_sub(self.buf.len());
        if self.buf.try_reserve_exact(additional).is_err() {
          let exact = len.saturating_sub(self.buf.len());
          self
            .buf
            .try_reserve_exact(exact)
            .map_err(|_| CapsuleError::PayloadTooLarge)?;
        }
      }
      self.buf.resize(len, 0);
    }
    Ok(self.buf.as_mut_slice())
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    self.buf.as_slice()
  }
}

/// Default backing buffer for [`CapsuleDecoder`].
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub type DefaultCapsuleBuf<'a> = OwnedCapsuleBuf;

/// Default backing buffer for [`CapsuleDecoder`] on the bare `no_std` tier.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
pub type DefaultCapsuleBuf<'a> = &'a mut [u8];

/// Active state of [`CapsuleDecoder`].
#[derive(Debug, Clone, Copy)]
enum CapsuleCur {
  /// Reading a capsule header (bytes accumulated in `hdr_buf[..hdr_len]`).
  Header,
  /// Accumulating a recognized capsule's payload into `payload[..acc]`.
  Payload {
    ty: u64,
    acc: usize,
    remaining: usize,
  },
  /// Discarding an unrecognized capsule's payload in O(1) memory.
  Skip { remaining: u64 },
  /// Reading the variable-length integer in front of an oversized `DATAGRAM`
  /// capsule's payload (bytes accumulated in `hdr_buf[..hdr_len]`).
  Oversized { length: u64 },
}

/// Incremental Sans-I/O RFC 9297 Capsule Protocol decoder over chunked `DATA`
/// bytes.
///
/// Reassembles split capsule headers and recognized payloads across arbitrary
/// chunk boundaries while skipping unknown capsule types in O(1) memory.
pub struct CapsuleDecoder<'a, B = DefaultCapsuleBuf<'a>> {
  buf: B,
  filter: CapsuleFilter,
  hdr_buf: [u8; CAPSULE_HDR_CAP],
  hdr_len: usize,
  cur: CapsuleCur,
  failed: Option<CapsuleError>,
  _lifetime: PhantomData<&'a mut ()>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "std", feature = "alloc", feature = "no-atomic")))
)]
impl CapsuleDecoder<'static, OwnedCapsuleBuf> {
  /// Creates a heap-backed capsule decoder accepting RFC 9297 `DATAGRAM`
  /// capsules (`0x00`) with payloads up to `max_payload_len` bytes, skipping
  /// unknown capsule types in O(1) memory.
  ///
  /// Does not eagerly allocate `max_payload_len` bytes and never panics on
  /// large ceilings: storage grows fallibly as split recognized payload bytes
  /// arrive. Use [`with_filter`](Self::with_filter) to recognize additional
  /// capsule types (such as RFC 9484 `CONNECT-IP` capsules).
  pub const fn new(max_payload_len: usize) -> Self {
    Self::with_filter(CapsuleFilter::DatagramOnly, max_payload_len)
  }

  /// Creates a heap-backed capsule decoder accepting capsules matched by
  /// `filter` with payloads up to `max_payload_len` bytes.
  ///
  /// Does not eagerly allocate `max_payload_len` bytes and never panics on
  /// large ceilings: storage grows fallibly as split recognized payload bytes
  /// arrive.
  pub const fn with_filter(filter: CapsuleFilter, max_payload_len: usize) -> Self {
    Self {
      buf: OwnedCapsuleBuf::new(max_payload_len),
      filter,
      hdr_buf: [0u8; CAPSULE_HDR_CAP],
      hdr_len: 0,
      cur: CapsuleCur::Header,
      failed: None,
      _lifetime: PhantomData,
    }
  }

  /// Allocated heap capacity of the reassembly buffer (test-only helper).
  #[cfg(test)]
  pub(crate) fn allocated_capacity(&self) -> usize {
    self.buf.buf.capacity()
  }
}

impl<'a, B> CapsuleDecoder<'a, B> {
  /// Creates a capsule decoder backed by caller-provided payload storage `buf`
  /// (whose slice length or `Vec::capacity()` bounds recognized `DATAGRAM`
  /// capsule payloads), skipping unknown capsule types in O(1) memory. Works on
  /// all tiers including bare `no_std`. Use
  /// [`with_buffer_and_filter`](Self::with_buffer_and_filter) to recognize
  /// additional capsule types.
  pub fn with_buffer(buf: B) -> Self {
    Self::with_buffer_and_filter(buf, CapsuleFilter::DatagramOnly)
  }

  /// Creates a capsule decoder backed by caller-provided payload storage `buf`
  /// accepting capsules matched by `filter`. Works on all tiers including bare
  /// `no_std`.
  pub fn with_buffer_and_filter(buf: B, filter: CapsuleFilter) -> Self {
    Self {
      buf,
      filter,
      hdr_buf: [0u8; CAPSULE_HDR_CAP],
      hdr_len: 0,
      cur: CapsuleCur::Header,
      failed: None,
      _lifetime: PhantomData,
    }
  }

  /// Returns the configured [`CapsuleFilter`].
  #[inline]
  pub const fn filter(&self) -> CapsuleFilter {
    self.filter
  }

  /// Signals end-of-stream (`FIN`) on the enclosing HTTP/3 `DATA` stream.
  ///
  /// Returns `Ok(())` only if the decoder sits cleanly on a capsule boundary;
  /// returns [`CapsuleError::Truncated`] if a header, recognized payload, or
  /// skipped unknown capsule was incomplete (RFC 9297 §3.2).
  pub fn fin(&self) -> Result<(), CapsuleError> {
    if let Some(err) = self.failed {
      return Err(err);
    }
    match self.cur {
      CapsuleCur::Header if self.hdr_len == 0 => Ok(()),
      CapsuleCur::Header => Err(CapsuleError::Truncated(TruncatedDetail::new(1))),
      CapsuleCur::Payload { remaining, .. } => Err(CapsuleError::Truncated(TruncatedDetail::new(
        remaining.max(1),
      ))),
      CapsuleCur::Skip { remaining } | CapsuleCur::Oversized { length: remaining } => {
        // `hdr_buf` holds the first octets of an oversized capsule, and nothing while one is skipped.
        let held = u64::try_from(self.hdr_len).unwrap_or(u64::MAX);
        let need = usize::try_from(remaining.saturating_sub(held))
          .unwrap_or(usize::MAX)
          .max(1);
        Err(CapsuleError::Truncated(TruncatedDetail::new(need)))
      }
    }
  }

  /// Feeds a chunk of HTTP/3 `DATA` bytes, returning a lending iterator over
  /// the complete recognized capsules and skipped oversized `DATAGRAM` notices
  /// produced from this chunk.
  ///
  /// **Drain to `Ok(None)`:** dropping the returned [`CapsuleItems`] early
  /// drains the remaining unread bytes through the framing state machine (so
  /// partial capsules and framing errors stay synchronized), **discarding any
  /// complete capsules not yet pulled from this chunk**.
  #[allow(private_bounds)]
  pub fn feed<'i>(&'i mut self, input: &'i [u8]) -> CapsuleItems<'i, 'a, B>
  where
    B: CapsuleBuf,
  {
    CapsuleItems {
      drain_on_drop: CapsuleItems::<B>::drain_unread,
      decoder: self,
      input,
      pos: 0,
    }
  }
}

/// Lending iterator returned by [`CapsuleDecoder::feed`].
#[must_use = "dropping CapsuleItems early discards any unread complete capsules in this chunk"]
pub struct CapsuleItems<'i, 'a, B> {
  drain_on_drop: fn(&mut Self),
  decoder: &'i mut CapsuleDecoder<'a, B>,
  input: &'i [u8],
  pos: usize,
}

impl<B> Drop for CapsuleItems<'_, '_, B> {
  fn drop(&mut self) {
    if self.pos < self.input.len() && self.decoder.failed.is_none() {
      (self.drain_on_drop)(self);
    }
  }
}

#[allow(private_bounds)]
impl<B> CapsuleItems<'_, '_, B>
where
  B: CapsuleBuf,
{
  /// Drains any unread bytes from `self.input` on early drop so framing state,
  /// partial-capsule tracking, and terminal errors stay synchronized.
  fn drain_unread(&mut self) {
    while matches!(self.next(), Ok(Some(_))) {}
  }

  /// Advances the decoder and yields the next complete recognized capsule or
  /// skipped oversized `DATAGRAM` notice ([`CapsuleItem`]), `Ok(None)` when
  /// `input` is exhausted, or `Err(CapsuleError)` if a non-`DATAGRAM`
  /// recognized capsule exceeds the configured buffer ceiling.
  // Lending iterator: yielded `CapsuleItem` borrows either `input` or the internal
  // reassembly buffer, so `core::iter::Iterator` cannot be implemented.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Result<Option<CapsuleItem<'_>>, CapsuleError> {
    if let Some(err) = self.decoder.failed {
      return Err(err);
    }
    loop {
      match self.decoder.cur {
        CapsuleCur::Header => {
          let Some(hdr) = self.read_header()? else {
            return Ok(None);
          };
          if !self.decoder.filter.accepts(hdr.ty) {
            if hdr.length > 0 {
              self.decoder.cur = CapsuleCur::Skip {
                remaining: hdr.length,
              };
            }
            continue;
          }
          let cap = self.decoder.buf.max_cap();
          let len = match usize::try_from(hdr.length) {
            Ok(n) if n <= cap => n,
            _ => {
              if hdr.ty == CAPSULE_TYPE_DATAGRAM {
                self.decoder.cur = CapsuleCur::Oversized { length: hdr.length };
                continue;
              }
              self.decoder.failed = Some(CapsuleError::PayloadTooLarge);
              return Err(CapsuleError::PayloadTooLarge);
            }
          };
          if len == 0 {
            return Ok(Some(CapsuleItem::Capsule(Capsule::new(hdr.ty, &[]))));
          }
          // Zero-copy fast path: if the entire payload sits contiguously in the
          // current input chunk, borrow straight from `self.input`.
          let avail = self.input.len().saturating_sub(self.pos);
          if avail >= len {
            let start = self.pos;
            let end = start.saturating_add(len);
            self.pos = end;
            let payload = self.input.get(start..end).unwrap_or(&[]);
            return Ok(Some(CapsuleItem::Capsule(Capsule::new(hdr.ty, payload))));
          }
          // Defer storage growth until payload bytes actually arrive so a
          // capsule header alone never allocates for its declared length.
          self.decoder.cur = CapsuleCur::Payload {
            ty: hdr.ty,
            acc: 0,
            remaining: len,
          };
        }
        CapsuleCur::Payload { ty, acc, remaining } => {
          let avail = self.input.len().saturating_sub(self.pos);
          if avail == 0 {
            return Ok(None);
          }
          let take = remaining.min(avail);
          let src_end = self.pos.saturating_add(take);
          let acc_end = acc.saturating_add(take);
          let src = self.input.get(self.pos..src_end).unwrap_or(&[]);
          let Ok(buf_mut) = self.decoder.buf.ensure_writable(acc_end) else {
            self.decoder.failed = Some(CapsuleError::PayloadTooLarge);
            return Err(CapsuleError::PayloadTooLarge);
          };
          let Some(dst) = buf_mut.get_mut(acc..acc_end) else {
            self.decoder.failed = Some(CapsuleError::PayloadTooLarge);
            return Err(CapsuleError::PayloadTooLarge);
          };
          dst.copy_from_slice(src);
          self.pos = src_end;
          let rem = remaining.saturating_sub(take);
          if rem == 0 {
            self.decoder.cur = CapsuleCur::Header;
            let payload = self.decoder.buf.as_slice().get(..acc_end).unwrap_or(&[]);
            return Ok(Some(CapsuleItem::Capsule(Capsule::new(ty, payload))));
          }
          self.decoder.cur = CapsuleCur::Payload {
            ty,
            acc: acc_end,
            remaining: rem,
          };
          return Ok(None);
        }
        CapsuleCur::Skip { remaining } => {
          let avail = self.input.len().saturating_sub(self.pos);
          if avail == 0 {
            return Ok(None);
          }
          let avail_u64 = u64::try_from(avail).unwrap_or(u64::MAX);
          let take_u64 = remaining.min(avail_u64);
          let take = usize::try_from(take_u64).unwrap_or(avail);
          self.pos = self.pos.saturating_add(take);
          let rem = remaining.saturating_sub(take_u64);
          if rem == 0 {
            self.decoder.cur = CapsuleCur::Header;
          } else {
            self.decoder.cur = CapsuleCur::Skip { remaining: rem };
            return Ok(None);
          }
        }
        CapsuleCur::Oversized { length } => {
          let Some(&octet) = self.input.get(self.pos) else {
            return Ok(None);
          };
          self.pos = self.pos.saturating_add(1);
          if let Some(slot) = self.decoder.hdr_buf.get_mut(self.decoder.hdr_len) {
            *slot = octet;
          }
          self.decoder.hdr_len = self.decoder.hdr_len.saturating_add(1);
          let held = self
            .decoder
            .hdr_buf
            .get(..self.decoder.hdr_len)
            .unwrap_or(&[]);
          let left = length.saturating_sub(u64::try_from(held.len()).unwrap_or(u64::MAX));
          let context = match varint::decode(held) {
            Ok((_, context)) => Some(context),
            Err(VarintError::Truncated(t))
              if u64::try_from(t.needed()).is_ok_and(|needed| needed <= left) =>
            {
              continue;
            }
            Err(_) => None,
          };
          self.decoder.hdr_len = 0;
          self.decoder.cur = if left == 0 {
            CapsuleCur::Header
          } else {
            CapsuleCur::Skip { remaining: left }
          };
          return Ok(Some(CapsuleItem::OversizedDatagram { length, context }));
        }
      }
    }
  }

  /// Incrementally parses a capsule header from `self.input[self.pos..]`,
  /// staging split header bytes in `self.decoder.hdr_buf`.
  fn read_header(&mut self) -> Result<Option<CapsuleHeader>, CapsuleError> {
    if self.decoder.hdr_len == 0 {
      let rest = self.input.get(self.pos..).unwrap_or(&[]);
      if rest.is_empty() {
        return Ok(None);
      }
      match decode_capsule_header(rest) {
        Ok((consumed, hdr)) => {
          self.pos = self.pos.saturating_add(consumed);
          return Ok(Some(hdr));
        }
        Err(CapsuleError::Truncated(_)) => {}
        Err(e) => {
          self.decoder.failed = Some(e);
          return Err(e);
        }
      }
    }

    while self.pos < self.input.len() {
      let Some(&byte) = self.input.get(self.pos) else {
        break;
      };
      let Some(slot) = self.decoder.hdr_buf.get_mut(self.decoder.hdr_len) else {
        let err = CapsuleError::Varint(VarintError::TooLarge);
        self.decoder.failed = Some(err);
        return Err(err);
      };
      *slot = byte;
      self.decoder.hdr_len = self.decoder.hdr_len.saturating_add(1);
      self.pos = self.pos.saturating_add(1);
      let slice = self
        .decoder
        .hdr_buf
        .get(..self.decoder.hdr_len)
        .unwrap_or(&[]);
      match decode_capsule_header(slice) {
        Ok((consumed, hdr)) => {
          debug_assert_eq!(consumed, self.decoder.hdr_len);
          self.decoder.hdr_len = 0;
          return Ok(Some(hdr));
        }
        Err(CapsuleError::Truncated(_)) => {}
        Err(e) => {
          self.decoder.failed = Some(e);
          return Err(e);
        }
      }
    }
    Ok(None)
  }
}

#[inline]
fn map_varint(r: Result<(usize, u64), VarintError>) -> Result<(usize, u64), CapsuleError> {
  match r {
    Ok(v) => Ok(v),
    Err(VarintError::Truncated(t)) => Err(CapsuleError::Truncated(t)),
    Err(e) => Err(CapsuleError::Varint(e)),
  }
}

#[cfg(test)]
mod tests;
