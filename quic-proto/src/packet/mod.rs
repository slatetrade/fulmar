//! Two-step QUIC packet header codec and coalesced datagram iterator
//! (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
//!
//! Because header protection conceals the packet number length, key phase,
//! reserved bits, and packet number bytes (RFC 9001 §5.4), decoding is split
//! into two steps:
//!
//! 1. [`decode_packet`] (or [`decode_datagram`]) parses the unprotected fields
//!    in the clear — header form, version, connection IDs, Initial token,
//!    packet length, and the byte offset where the protected part begins.
//! 2. [`decode_unprotected_long`], [`decode_unprotected_short`], or
//!    [`ProtectedPacket::decode_unprotected`] parses the remaining fields once
//!    the caller has removed header protection.
//!
//! The fixed bit (`0x40`) and reserved bits (`0x0c` in long headers, `0x18` in
//! short headers) are preserved verbatim rather than rejected during parsing;
//! callers validate them only after packet authentication (RFC 9000 §17.2 and
//! §17.3.1, RFC 9001 §9.5).

mod decode;
mod encode;

pub use decode::{
  DatagramIter, decode_datagram, decode_packet, decode_unprotected_long, decode_unprotected_short,
};
pub use encode::{
  InitialHeader, LongHeader, LongHeaderKind, RetryHeader, ShortHeader, VersionNegotiationHeader,
  WrittenHeader,
};

use derive_more::IsVariant;

use crate::{
  cid::{CidTooLong, ConnectionId},
  error::{BufferTooSmallDetail, TruncatedDetail},
  packet_number::PacketNumberLen,
  varint::VarintError,
};

/// QUIC version field value identifying a Version Negotiation packet (RFC 8999 §5.4).
pub const VERSION_NEGOTIATION: u32 = 0x0000_0000;

/// QUIC version 1 identifier (RFC 9000 §15).
pub const VERSION_1: u32 = 0x0000_0001;

/// Length in octets of a Retry Integrity Tag (RFC 9000 §17.2.5, RFC 9001 §5.8).
pub const RETRY_INTEGRITY_TAG_LEN: usize = 16;

/// Byte offset from the start of the Packet Number field to the header
/// protection ciphertext sample (RFC 9001 §5.4.2).
pub const HP_SAMPLE_OFFSET: usize = 4;

/// Length in octets of a header protection ciphertext sample (RFC 9001 §5.4.2).
pub const HP_SAMPLE_LEN: usize = 16;

/// The four QUIC version 1 packet types that carry frames (RFC 9000 §12.4 Table 3).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
pub enum PacketType {
  /// Initial packet (long header type `0x00`, RFC 9000 §17.2.2).
  Initial,
  /// 0-RTT packet (long header type `0x01`, RFC 9000 §17.2.3).
  ZeroRtt,
  /// Handshake packet (long header type `0x02`, RFC 9000 §17.2.4).
  Handshake,
  /// 1-RTT packet (short header, RFC 9000 §17.3.1).
  OneRtt,
}

/// Packet header codec error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, thiserror::Error)]
#[non_exhaustive]
pub enum PacketError {
  /// The input ended before the packet header or declared length completed.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The output buffer was too small; nothing was written.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// A variable-length integer field could not be decoded or exceeded `2^62 - 1`.
  #[error(transparent)]
  Varint(#[from] VarintError),
  /// A connection ID exceeded 20 octets in QUIC version 1, or 255 octets in
  /// Version Negotiation.
  #[error(transparent)]
  CidTooLong(#[from] CidTooLong),
  /// A Retry packet carried a zero-length Retry Token (RFC 9000 §17.2.5.2).
  #[error("retry packet carries an empty retry token")]
  EmptyRetryToken,
  /// A Version Negotiation packet contained zero supported versions or a
  /// truncated 32-bit version entry (RFC 8999 §6).
  #[error("invalid version negotiation supported-version list")]
  InvalidVersionNegotiation,
  /// A long-header Length field was zero or exceeded addressable bounds.
  #[error("invalid packet payload length")]
  InvalidLength,
  /// Step 2 unprotection was called on a packet type that carries no packet
  /// number or header protection (Retry, Version Negotiation, or unknown version).
  #[error("packet type does not carry header protection")]
  NotHeaderProtected,
  /// The first byte's header form bit disagreed with the long/short decode call.
  #[error("header form bit does not match long/short header expectation")]
  InvalidHeaderForm,
}

/// Step-1 decoded QUIC packet (fields visible before header protection removal).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum ProtectedPacket<'a> {
  /// QUIC version 1 Initial packet (RFC 9000 §17.2.2).
  Initial(ProtectedInitial<'a>),
  /// QUIC version 1 0-RTT packet (RFC 9000 §17.2.3).
  ZeroRtt(ProtectedLong<'a>),
  /// QUIC version 1 Handshake packet (RFC 9000 §17.2.4).
  Handshake(ProtectedLong<'a>),
  /// QUIC version 1 Retry packet (RFC 9000 §17.2.5).
  Retry(RetryPacket<'a>),
  /// Version-independent Version Negotiation packet (RFC 8999 §6, RFC 9000 §17.2.1).
  VersionNegotiation(VersionNegotiationPacket<'a>),
  /// QUIC version 1 1-RTT short-header packet (RFC 9000 §17.3.1).
  Short(ProtectedShort<'a>),
  /// Long-header packet carrying a non-zero version other than QUIC version 1
  /// (RFC 8999 §5.1).
  UnknownVersion(UnknownVersionPacket<'a>),
}

impl<'a> ProtectedPacket<'a> {
  /// Returns the complete raw packet slice within the datagram.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    match self {
      Self::Initial(p) => p.raw,
      Self::ZeroRtt(p) | Self::Handshake(p) => p.raw,
      Self::Retry(p) => p.raw,
      Self::VersionNegotiation(p) => p.raw,
      Self::Short(p) => p.raw,
      Self::UnknownVersion(p) => p.raw,
    }
  }

  /// Returns byte 0 of the packet as received (still header-protected for
  /// Initial, 0-RTT, Handshake, and Short packets).
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    match self {
      Self::Initial(p) => p.first_byte,
      Self::ZeroRtt(p) | Self::Handshake(p) => p.first_byte,
      Self::Retry(p) => p.first_byte,
      Self::VersionNegotiation(p) => p.first_byte,
      Self::Short(p) => p.first_byte,
      Self::UnknownVersion(p) => p.first_byte,
    }
  }

  /// Returns the value of the Fixed Bit (`0x40`) in byte 0 without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    (self.first_byte() & 0x40) != 0
  }

  /// Returns the 32-bit version field for long-header packets, or `None` for
  /// short-header packets.
  #[inline]
  pub const fn version(&self) -> Option<u32> {
    match self {
      Self::Initial(p) => Some(p.version),
      Self::ZeroRtt(p) | Self::Handshake(p) => Some(p.version),
      Self::Retry(p) => Some(p.version),
      Self::VersionNegotiation(_) => Some(VERSION_NEGOTIATION),
      Self::Short(_) => None,
      Self::UnknownVersion(p) => Some(p.version),
    }
  }

  /// Returns the byte offset within [`raw`](Self::raw) where the protected
  /// Packet Number field begins, or `None` for packets without header protection.
  #[inline]
  pub const fn protected_offset(&self) -> Option<usize> {
    match self {
      Self::Initial(p) => Some(p.protected_offset),
      Self::ZeroRtt(p) | Self::Handshake(p) => Some(p.protected_offset),
      Self::Short(p) => Some(p.protected_offset),
      Self::Retry(_) | Self::VersionNegotiation(_) | Self::UnknownVersion(_) => None,
    }
  }

  /// Returns the 16-byte header protection ciphertext sample starting 4 bytes
  /// past [`protected_offset`](Self::protected_offset) (RFC 9001 §5.4.2), or
  /// `None` if the packet is not header-protected or too short to sample.
  #[inline]
  pub fn hp_sample(&self) -> Option<&'a [u8; HP_SAMPLE_LEN]> {
    let offset = self.protected_offset()?;
    extract_hp_sample(self.raw(), offset)
  }

  /// Step 2: parses the unprotected header fields from `unprotected_packet`
  /// (the same packet slice after the caller removed header protection on byte
  /// 0 and the packet number bytes).
  #[inline]
  pub fn decode_unprotected<'b>(
    &self,
    unprotected_packet: &'b [u8],
  ) -> Result<UnprotectedHeader<'b>, PacketError> {
    let (&first_byte, offset, is_short) = match self {
      Self::Initial(p) => (
        unprotected_packet.first().ok_or(TruncatedDetail::new(1))?,
        p.protected_offset,
        false,
      ),
      Self::ZeroRtt(p) | Self::Handshake(p) => (
        unprotected_packet.first().ok_or(TruncatedDetail::new(1))?,
        p.protected_offset,
        false,
      ),
      Self::Short(p) => (
        unprotected_packet.first().ok_or(TruncatedDetail::new(1))?,
        p.protected_offset,
        true,
      ),
      Self::Retry(_) | Self::VersionNegotiation(_) | Self::UnknownVersion(_) => {
        return Err(PacketError::NotHeaderProtected);
      }
    };
    let protected_part = unprotected_packet.get(offset..).ok_or_else(|| {
      TruncatedDetail::new(offset.saturating_sub(unprotected_packet.len()).max(1))
    })?;
    if is_short {
      decode_unprotected_short(first_byte, protected_part, offset)
    } else {
      decode_unprotected_long(first_byte, protected_part, offset)
    }
  }
}

/// Step-1 decoded QUIC version 1 Initial packet (RFC 9000 §17.2.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ProtectedInitial<'a> {
  first_byte: u8,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  protected_offset: usize,
  raw: &'a [u8],
}

impl<'a> ProtectedInitial<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the Fixed Bit (`0x40`) without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    (self.first_byte & 0x40) != 0
  }

  /// Returns the QUIC version field (`VERSION_1`).
  #[inline]
  pub const fn version(&self) -> u32 {
    self.version
  }

  /// Returns the Destination Connection ID.
  #[inline]
  pub const fn dcid(&self) -> ConnectionId {
    self.dcid
  }

  /// Returns the Source Connection ID.
  #[inline]
  pub const fn scid(&self) -> ConnectionId {
    self.scid
  }

  /// Returns the borrowed Initial address validation token (empty if absent).
  #[inline]
  pub const fn token(&self) -> &'a [u8] {
    self.token
  }

  /// Returns the byte offset within [`raw`](Self::raw) where the Packet Number
  /// field begins (immediately after the Length varint).
  #[inline]
  pub const fn protected_offset(&self) -> usize {
    self.protected_offset
  }

  /// Returns the declared Length field value (Packet Number + encrypted payload).
  #[inline]
  pub const fn payload_length(&self) -> usize {
    self.raw.len().saturating_sub(self.protected_offset)
  }

  /// Returns the unprotected header prefix (`&raw[..protected_offset]`).
  #[inline]
  pub fn header_prefix(&self) -> &'a [u8] {
    self.raw.get(..self.protected_offset).unwrap_or(&[])
  }

  /// Returns the protected remainder (`&raw[protected_offset..]`).
  #[inline]
  pub fn protected_part(&self) -> &'a [u8] {
    self.raw.get(self.protected_offset..).unwrap_or(&[])
  }

  /// Returns the 16-byte header protection sample, if enough bytes exist.
  #[inline]
  pub fn hp_sample(&self) -> Option<&'a [u8; HP_SAMPLE_LEN]> {
    extract_hp_sample(self.raw, self.protected_offset)
  }

  /// Returns the entire raw packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Step-1 decoded QUIC version 1 0-RTT or Handshake packet (RFC 9000 §17.2.3–§17.2.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ProtectedLong<'a> {
  first_byte: u8,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  protected_offset: usize,
  raw: &'a [u8],
}

impl<'a> ProtectedLong<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the Fixed Bit (`0x40`) without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    (self.first_byte & 0x40) != 0
  }

  /// Returns the QUIC version field (`VERSION_1`).
  #[inline]
  pub const fn version(&self) -> u32 {
    self.version
  }

  /// Returns the Destination Connection ID.
  #[inline]
  pub const fn dcid(&self) -> ConnectionId {
    self.dcid
  }

  /// Returns the Source Connection ID.
  #[inline]
  pub const fn scid(&self) -> ConnectionId {
    self.scid
  }

  /// Returns the byte offset within [`raw`](Self::raw) where the Packet Number
  /// field begins.
  #[inline]
  pub const fn protected_offset(&self) -> usize {
    self.protected_offset
  }

  /// Returns the declared Length field value (Packet Number + encrypted payload).
  #[inline]
  pub const fn payload_length(&self) -> usize {
    self.raw.len().saturating_sub(self.protected_offset)
  }

  /// Returns the unprotected header prefix (`&raw[..protected_offset]`).
  #[inline]
  pub fn header_prefix(&self) -> &'a [u8] {
    self.raw.get(..self.protected_offset).unwrap_or(&[])
  }

  /// Returns the protected remainder (`&raw[protected_offset..]`).
  #[inline]
  pub fn protected_part(&self) -> &'a [u8] {
    self.raw.get(self.protected_offset..).unwrap_or(&[])
  }

  /// Returns the 16-byte header protection sample, if enough bytes exist.
  #[inline]
  pub fn hp_sample(&self) -> Option<&'a [u8; HP_SAMPLE_LEN]> {
    extract_hp_sample(self.raw, self.protected_offset)
  }

  /// Returns the entire raw packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Step-1 decoded QUIC version 1 short-header (1-RTT) packet (RFC 9000 §17.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ProtectedShort<'a> {
  first_byte: u8,
  dcid: ConnectionId,
  protected_offset: usize,
  raw: &'a [u8],
}

impl<'a> ProtectedShort<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the Fixed Bit (`0x40`) without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    (self.first_byte & 0x40) != 0
  }

  /// Returns the latency Spin Bit (`0x20`, transmitted in the clear).
  #[inline]
  pub const fn spin_bit(&self) -> bool {
    (self.first_byte & 0x20) != 0
  }

  /// Returns the Destination Connection ID.
  #[inline]
  pub const fn dcid(&self) -> ConnectionId {
    self.dcid
  }

  /// Returns the byte offset within [`raw`](Self::raw) where the Packet Number
  /// field begins (`1 + dcid.len()`).
  #[inline]
  pub const fn protected_offset(&self) -> usize {
    self.protected_offset
  }

  /// Returns the unprotected header prefix (`&raw[..protected_offset]`).
  #[inline]
  pub fn header_prefix(&self) -> &'a [u8] {
    self.raw.get(..self.protected_offset).unwrap_or(&[])
  }

  /// Returns the protected remainder (`&raw[protected_offset..]`).
  #[inline]
  pub fn protected_part(&self) -> &'a [u8] {
    self.raw.get(self.protected_offset..).unwrap_or(&[])
  }

  /// Returns the 16-byte header protection sample, if enough bytes exist.
  #[inline]
  pub fn hp_sample(&self) -> Option<&'a [u8; HP_SAMPLE_LEN]> {
    extract_hp_sample(self.raw, self.protected_offset)
  }

  /// Returns the entire raw packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Decoded QUIC version 1 Retry packet (RFC 9000 §17.2.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RetryPacket<'a> {
  first_byte: u8,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  integrity_tag: &'a [u8; RETRY_INTEGRITY_TAG_LEN],
  raw: &'a [u8],
}

impl<'a> RetryPacket<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the Fixed Bit (`0x40`) without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    (self.first_byte & 0x40) != 0
  }

  /// Returns the 4-bit Unused field (`first_byte & 0x0f`).
  #[inline]
  pub const fn unused_bits(&self) -> u8 {
    self.first_byte & 0x0f
  }

  /// Returns the QUIC version field (`VERSION_1`).
  #[inline]
  pub const fn version(&self) -> u32 {
    self.version
  }

  /// Returns the Destination Connection ID.
  #[inline]
  pub const fn dcid(&self) -> ConnectionId {
    self.dcid
  }

  /// Returns the Source Connection ID.
  #[inline]
  pub const fn scid(&self) -> ConnectionId {
    self.scid
  }

  /// Returns the non-empty Retry Token.
  #[inline]
  pub const fn token(&self) -> &'a [u8] {
    self.token
  }

  /// Returns the 16-byte Retry Integrity Tag (RFC 9001 §5.8).
  #[inline]
  pub const fn integrity_tag(&self) -> &'a [u8; RETRY_INTEGRITY_TAG_LEN] {
    self.integrity_tag
  }

  /// Returns the packet octets excluding the trailing 16-byte Retry Integrity Tag.
  #[inline]
  pub fn without_tag(&self) -> &'a [u8] {
    let end = self.raw.len().saturating_sub(RETRY_INTEGRITY_TAG_LEN);
    self.raw.get(..end).unwrap_or(&[])
  }

  /// Returns the entire raw Retry packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Decoded Version Negotiation packet (RFC 8999 §6, RFC 9000 §17.2.1).
///
/// Connection IDs are borrowed directly and may be up to 255 octets long.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct VersionNegotiationPacket<'a> {
  first_byte: u8,
  dcid: &'a [u8],
  scid: &'a [u8],
  versions_bytes: &'a [u8],
  raw: &'a [u8],
}

impl<'a> VersionNegotiationPacket<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the 7-bit Unused field (`first_byte & 0x7f`).
  #[inline]
  pub const fn unused_bits(&self) -> u8 {
    self.first_byte & 0x7f
  }

  /// Returns the borrowed Destination Connection ID (`0..=255` octets).
  #[inline]
  pub const fn dcid(&self) -> &'a [u8] {
    self.dcid
  }

  /// Returns the borrowed Source Connection ID (`0..=255` octets).
  #[inline]
  pub const fn scid(&self) -> &'a [u8] {
    self.scid
  }

  /// Returns an infallible iterator over the advertised 32-bit supported versions.
  #[inline]
  pub const fn supported_versions(&self) -> SupportedVersions<'a> {
    SupportedVersions {
      bytes: self.versions_bytes,
    }
  }

  /// Returns the entire raw Version Negotiation packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Iterator over the 32-bit supported version entries in a [`VersionNegotiationPacket`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SupportedVersions<'a> {
  bytes: &'a [u8],
}

impl Iterator for SupportedVersions<'_> {
  type Item = u32;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let head = self.bytes.get(..4)?;
    let arr = <[u8; 4]>::try_from(head).ok()?;
    self.bytes = self.bytes.get(4..).unwrap_or(&[]);
    Some(u32::from_be_bytes(arr))
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let len = self.bytes.len() >> 2;
    (len, Some(len))
  }
}

impl ExactSizeIterator for SupportedVersions<'_> {}
impl core::iter::FusedIterator for SupportedVersions<'_> {}

/// Decoded version-independent long-header packet with a non-zero version
/// other than QUIC version 1 (RFC 8999 §5.1).
///
/// Connection IDs are borrowed directly and may be up to 255 octets long so a
/// server can construct a compliant Version Negotiation response.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UnknownVersionPacket<'a> {
  first_byte: u8,
  version: u32,
  dcid: &'a [u8],
  scid: &'a [u8],
  payload: &'a [u8],
  raw: &'a [u8],
}

impl<'a> UnknownVersionPacket<'a> {
  /// Returns byte 0 as received on the wire.
  #[inline]
  pub const fn first_byte(&self) -> u8 {
    self.first_byte
  }

  /// Returns the 32-bit version field.
  #[inline]
  pub const fn version(&self) -> u32 {
    self.version
  }

  /// Returns the borrowed Destination Connection ID (`0..=255` octets).
  #[inline]
  pub const fn dcid(&self) -> &'a [u8] {
    self.dcid
  }

  /// Returns the borrowed Source Connection ID (`0..=255` octets).
  #[inline]
  pub const fn scid(&self) -> &'a [u8] {
    self.scid
  }

  /// Returns the version-specific data following the Source Connection ID.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Returns the entire raw packet slice.
  #[inline]
  pub const fn raw(&self) -> &'a [u8] {
    self.raw
  }
}

/// Step-2 decoded fields obtained after header protection removal
/// (RFC 9000 §17.2 and §17.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UnprotectedHeader<'a> {
  fixed_bit: bool,
  reserved_bits: u8,
  spin_bit: Option<bool>,
  key_phase: Option<bool>,
  pn_len: PacketNumberLen,
  truncated_pn: u32,
  payload_offset: usize,
  payload: &'a [u8],
}

impl<'a> UnprotectedHeader<'a> {
  /// Returns the Fixed Bit (`0x40`) without validating it.
  #[inline]
  pub const fn fixed_bit(&self) -> bool {
    self.fixed_bit
  }

  /// Returns the 2-bit Reserved Bits field in the least significant two bits
  /// (`0..=3`, where `0` is required after authentication by RFC 9000 §17.2 and §17.3.1).
  #[inline]
  pub const fn reserved_bits(&self) -> u8 {
    self.reserved_bits
  }

  /// Returns the latency Spin Bit (`0x20`) for short headers, or `None` for long headers.
  #[inline]
  pub const fn spin_bit(&self) -> Option<bool> {
    self.spin_bit
  }

  /// Returns the Key Phase bit (`0x04`) for short headers, or `None` for long headers.
  #[inline]
  pub const fn key_phase(&self) -> Option<bool> {
    self.key_phase
  }

  /// Returns the decoded Packet Number width (1 to 4 bytes).
  #[inline]
  pub const fn pn_len(&self) -> PacketNumberLen {
    self.pn_len
  }

  /// Returns the truncated Packet Number as sent on the wire.
  #[inline]
  pub const fn truncated_pn(&self) -> u32 {
    self.truncated_pn
  }

  /// Returns the byte offset within the packet where the payload begins
  /// (`protected_offset + pn_len`).
  #[inline]
  pub const fn payload_offset(&self) -> usize {
    self.payload_offset
  }

  /// Returns the packet payload slice following the Packet Number field.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

#[inline]
fn extract_hp_sample(raw: &[u8], protected_offset: usize) -> Option<&[u8; HP_SAMPLE_LEN]> {
  let start = protected_offset.checked_add(HP_SAMPLE_OFFSET)?;
  let end = start.checked_add(HP_SAMPLE_LEN)?;
  let slice = raw.get(start..end)?;
  <&[u8; HP_SAMPLE_LEN]>::try_from(slice).ok()
}

#[cfg(test)]
mod tests;
