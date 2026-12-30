//! QUIC packet header encoders.
//!
//! Every encoder validates its fields and computes the full required output
//! length before writing a single octet, returning
//! [`PacketError::Buffer`] without modifying `out` when space is insufficient.

use crate::{
  cid::{CidTooLong, ConnectionId},
  error::BufferTooSmallDetail,
  packet::{PacketError, RETRY_INTEGRITY_TAG_LEN, VERSION_1, VERSION_NEGOTIATION},
  packet_number::EncodedPacketNumber,
  varint,
};

/// Result of encoding a header-protected QUIC packet header (Initial, 0-RTT,
/// Handshake, or Short).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WrittenHeader {
  len: usize,
  pn_offset: usize,
}

impl WrittenHeader {
  /// Returns the total number of header bytes written (including the packet number).
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `false` (every QUIC packet header is at least 2 bytes long).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Returns the byte offset within the written header where the Packet Number
  /// field begins.
  #[inline]
  pub const fn pn_offset(&self) -> usize {
    self.pn_offset
  }
}

/// Long-header packet kind for [`LongHeader`] (0-RTT or Handshake).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum LongHeaderKind {
  /// 0-RTT packet (`Long Packet Type = 0x01`, RFC 9000 §17.2.3).
  ZeroRtt,
  /// Handshake packet (`Long Packet Type = 0x02`, RFC 9000 §17.2.4).
  Handshake,
}

impl LongHeaderKind {
  #[inline]
  const fn type_bits(self) -> u8 {
    match self {
      Self::ZeroRtt => 0x10,
      Self::Handshake => 0x20,
    }
  }
}

/// Parameters for encoding an unprotected QUIC version 1 Initial packet header
/// (RFC 9000 §17.2.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InitialHeader<'a> {
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  payload_len: usize,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl<'a> InitialHeader<'a> {
  /// Creates an Initial header specification for QUIC version 1 with
  /// `fixed_bit = true` and `reserved_bits = 0`.
  ///
  /// `payload_len` is the length in bytes of the encrypted payload plus AEAD
  /// tag following the Packet Number field; the wire `Length` field is written
  /// as `pn.byte_len() + payload_len`.
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &'a [u8],
    payload_len: usize,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      version: VERSION_1,
      dcid,
      scid,
      token,
      payload_len,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the Fixed Bit (`0x40`) for diagnostic or round-trip tests.
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Computes the exact header byte length (including the packet number).
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    let tok_len_u64 = u64::try_from(self.token.len()).map_err(|_| PacketError::InvalidLength)?;
    if tok_len_u64 > varint::MAX {
      return Err(PacketError::InvalidLength);
    }
    let wire_len_u64 = self.wire_length()?;
    let prefix = 7usize // first_byte(1) + version(4) + dcid_len(1) + scid_len(1)
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(tok_len_u64)))
      .and_then(|v| v.checked_add(self.token.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len_u64)))
      .ok_or(PacketError::InvalidLength)?;
    prefix
      .checked_add(self.pn.byte_len())
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the Initial header (including the unprotected packet number) into `out`.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let needed = self.encoded_len()?;
    if out.len() < needed {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let wire_len = self.wire_length()?;
    let tok_len = u64::try_from(self.token.len()).map_err(|_| PacketError::InvalidLength)?;
    let first_byte = 0x80u8
      | if self.fixed_bit { 0x40 } else { 0 }
      | ((self.reserved_bits & 0x03) << 2)
      | self.pn.len().wire_bits();

    let mut pos = 0usize;
    pos = write_u8(out, pos, first_byte)?;
    pos = write_slice(out, pos, &self.version.to_be_bytes())?;
    pos = write_cid(out, pos, self.dcid)?;
    pos = write_cid(out, pos, self.scid)?;
    pos = write_varint(out, pos, tok_len)?;
    pos = write_slice(out, pos, self.token)?;
    pos = write_varint(out, pos, wire_len)?;
    let pn_offset = pos;
    let pn_written = self
      .pn
      .encode_bytes(out.get_mut(pos..).unwrap_or(&mut []))?;
    pos = pos.saturating_add(pn_written);
    Ok(WrittenHeader {
      len: pos,
      pn_offset,
    })
  }

  fn wire_length(&self) -> Result<u64, PacketError> {
    let pn_len = u64::try_from(self.pn.byte_len()).map_err(|_| PacketError::InvalidLength)?;
    let pay_len = u64::try_from(self.payload_len).map_err(|_| PacketError::InvalidLength)?;
    let total = pn_len
      .checked_add(pay_len)
      .ok_or(PacketError::InvalidLength)?;
    if total == 0 || total > varint::MAX {
      return Err(PacketError::InvalidLength);
    }
    Ok(total)
  }
}

/// Parameters for encoding an unprotected QUIC version 1 0-RTT or Handshake
/// packet header (RFC 9000 §17.2.3–§17.2.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct LongHeader {
  kind: LongHeaderKind,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  payload_len: usize,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl LongHeader {
  /// Creates a 0-RTT or Handshake header specification for QUIC version 1 with
  /// `fixed_bit = true` and `reserved_bits = 0`.
  ///
  /// `payload_len` is the length in bytes of the encrypted payload plus AEAD
  /// tag following the Packet Number field.
  #[inline]
  pub const fn new(
    kind: LongHeaderKind,
    dcid: ConnectionId,
    scid: ConnectionId,
    payload_len: usize,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      kind,
      version: VERSION_1,
      dcid,
      scid,
      payload_len,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Computes the exact header byte length (including the packet number).
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    let wire_len = self.wire_length()?;
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len)))
      .and_then(|v| v.checked_add(self.pn.byte_len()))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the long header (including the unprotected packet number) into `out`.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let needed = self.encoded_len()?;
    if out.len() < needed {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let wire_len = self.wire_length()?;
    let first_byte = 0x80u8
      | if self.fixed_bit { 0x40 } else { 0 }
      | self.kind.type_bits()
      | ((self.reserved_bits & 0x03) << 2)
      | self.pn.len().wire_bits();

    let mut pos = 0usize;
    pos = write_u8(out, pos, first_byte)?;
    pos = write_slice(out, pos, &self.version.to_be_bytes())?;
    pos = write_cid(out, pos, self.dcid)?;
    pos = write_cid(out, pos, self.scid)?;
    pos = write_varint(out, pos, wire_len)?;
    let pn_offset = pos;
    let pn_written = self
      .pn
      .encode_bytes(out.get_mut(pos..).unwrap_or(&mut []))?;
    pos = pos.saturating_add(pn_written);
    Ok(WrittenHeader {
      len: pos,
      pn_offset,
    })
  }

  fn wire_length(&self) -> Result<u64, PacketError> {
    let pn_len = u64::try_from(self.pn.byte_len()).map_err(|_| PacketError::InvalidLength)?;
    let pay_len = u64::try_from(self.payload_len).map_err(|_| PacketError::InvalidLength)?;
    let total = pn_len
      .checked_add(pay_len)
      .ok_or(PacketError::InvalidLength)?;
    if total == 0 || total > varint::MAX {
      return Err(PacketError::InvalidLength);
    }
    Ok(total)
  }
}

/// Parameters for encoding an unprotected QUIC version 1 short-header (1-RTT)
/// packet header (RFC 9000 §17.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ShortHeader {
  dcid: ConnectionId,
  spin_bit: bool,
  key_phase: bool,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl ShortHeader {
  /// Creates a 1-RTT short header specification with `fixed_bit = true` and
  /// `reserved_bits = 0`.
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    spin_bit: bool,
    key_phase: bool,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      dcid,
      spin_bit,
      key_phase,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Returns the exact header byte length (`1 + dcid.len() + pn.byte_len()`).
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    1usize
      .saturating_add(self.dcid.len())
      .saturating_add(self.pn.byte_len())
  }

  /// Encodes the short header (including the unprotected packet number) into `out`.
  ///
  /// Writes nothing on error.
  #[inline]
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let needed = self.encoded_len();
    if out.len() < needed {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let first_byte = if self.fixed_bit { 0x40u8 } else { 0 }
      | if self.spin_bit { 0x20 } else { 0 }
      | ((self.reserved_bits & 0x03) << 3)
      | if self.key_phase { 0x04 } else { 0 }
      | self.pn.len().wire_bits();

    let mut pos = 0usize;
    pos = write_u8(out, pos, first_byte)?;
    pos = write_slice(out, pos, self.dcid.as_bytes())?;
    let pn_offset = pos;
    let pn_written = self
      .pn
      .encode_bytes(out.get_mut(pos..).unwrap_or(&mut []))?;
    pos = pos.saturating_add(pn_written);
    Ok(WrittenHeader {
      len: pos,
      pn_offset,
    })
  }
}

/// Parameters for encoding a QUIC version 1 Retry packet (RFC 9000 §17.2.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RetryHeader<'a> {
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
  fixed_bit: bool,
  unused_bits: u8,
}

impl<'a> RetryHeader<'a> {
  /// Creates a Retry packet specification for QUIC version 1 with
  /// `fixed_bit = true` and `unused_bits = 0`.
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &'a [u8],
    integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
  ) -> Self {
    Self {
      version: VERSION_1,
      dcid,
      scid,
      token,
      integrity_tag,
      fixed_bit: true,
      unused_bits: 0,
    }
  }

  /// Sets the 4-bit Unused field (`unused & 0x0f`, RFC 9000 §17.2.5).
  #[inline]
  #[must_use]
  pub const fn with_unused_bits(mut self, unused_bits: u8) -> Self {
    self.unused_bits = unused_bits & 0x0f;
    self
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Computes the exact Retry packet byte length.
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    if self.token.is_empty() {
      return Err(PacketError::EmptyRetryToken);
    }
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(self.token.len()))
      .and_then(|v| v.checked_add(RETRY_INTEGRITY_TAG_LEN))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the complete Retry packet into `out`, returning bytes written.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<usize, PacketError> {
    let needed = self.encoded_len()?;
    if out.len() < needed {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let first_byte = 0xb0u8 | if self.fixed_bit { 0x40 } else { 0 } | (self.unused_bits & 0x0f);

    let mut pos = 0usize;
    pos = write_u8(out, pos, first_byte)?;
    pos = write_slice(out, pos, &self.version.to_be_bytes())?;
    pos = write_cid(out, pos, self.dcid)?;
    pos = write_cid(out, pos, self.scid)?;
    pos = write_slice(out, pos, self.token)?;
    pos = write_slice(out, pos, &self.integrity_tag)?;
    Ok(pos)
  }
}

/// Parameters for encoding a Version Negotiation packet (RFC 8999 §6, RFC 9000 §17.2.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct VersionNegotiationHeader<'a> {
  unused_bits: u8,
  dcid: &'a [u8],
  scid: &'a [u8],
  versions: &'a [u32],
}

impl<'a> VersionNegotiationHeader<'a> {
  /// Creates a Version Negotiation packet specification.
  ///
  /// Sets bit `0x40` of the 7-bit Unused field by default per RFC 9000 §17.2.1.
  #[inline]
  pub const fn new(dcid: &'a [u8], scid: &'a [u8], versions: &'a [u32]) -> Self {
    Self {
      unused_bits: 0x40,
      dcid,
      scid,
      versions,
    }
  }

  /// Sets the 7-bit Unused field (`unused & 0x7f`).
  #[inline]
  #[must_use]
  pub const fn with_unused_bits(mut self, unused_bits: u8) -> Self {
    self.unused_bits = unused_bits & 0x7f;
    self
  }

  /// Computes the exact Version Negotiation packet byte length.
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    if self.dcid.len() > 255 {
      return Err(PacketError::CidTooLong(CidTooLong::new(self.dcid.len())));
    }
    if self.scid.len() > 255 {
      return Err(PacketError::CidTooLong(CidTooLong::new(self.scid.len())));
    }
    if self.versions.is_empty() {
      return Err(PacketError::InvalidVersionNegotiation);
    }
    let versions_len = self
      .versions
      .len()
      .checked_mul(4)
      .ok_or(PacketError::InvalidLength)?;
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(versions_len))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the complete Version Negotiation packet into `out`, returning bytes written.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<usize, PacketError> {
    let needed = self.encoded_len()?;
    if out.len() < needed {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let first_byte = 0x80u8 | (self.unused_bits & 0x7f);
    let dcid_len = u8::try_from(self.dcid.len())
      .map_err(|_| PacketError::CidTooLong(CidTooLong::new(self.dcid.len())))?;
    let scid_len = u8::try_from(self.scid.len())
      .map_err(|_| PacketError::CidTooLong(CidTooLong::new(self.scid.len())))?;

    let mut pos = 0usize;
    pos = write_u8(out, pos, first_byte)?;
    pos = write_slice(out, pos, &VERSION_NEGOTIATION.to_be_bytes())?;
    pos = write_u8(out, pos, dcid_len)?;
    pos = write_slice(out, pos, self.dcid)?;
    pos = write_u8(out, pos, scid_len)?;
    pos = write_slice(out, pos, self.scid)?;
    for &ver in self.versions {
      pos = write_slice(out, pos, &ver.to_be_bytes())?;
    }
    Ok(pos)
  }
}

#[inline]
fn write_u8(out: &mut [u8], pos: usize, byte: u8) -> Result<usize, PacketError> {
  let have = out.len();
  let slot = out
    .get_mut(pos)
    .ok_or_else(|| PacketError::Buffer(BufferTooSmallDetail::new(pos.saturating_add(1), have)))?;
  *slot = byte;
  Ok(pos.saturating_add(1))
}

#[inline]
fn write_slice(out: &mut [u8], pos: usize, src: &[u8]) -> Result<usize, PacketError> {
  let end = pos
    .checked_add(src.len())
    .ok_or(PacketError::InvalidLength)?;
  let have = out.len();
  let dst = out
    .get_mut(pos..)
    .and_then(|rest| rest.get_mut(..src.len()))
    .ok_or_else(|| PacketError::Buffer(BufferTooSmallDetail::new(end, have)))?;
  dst.copy_from_slice(src);
  Ok(end)
}

#[inline]
fn write_cid(out: &mut [u8], pos: usize, cid: ConnectionId) -> Result<usize, PacketError> {
  let len_u8 =
    u8::try_from(cid.len()).map_err(|_| PacketError::CidTooLong(CidTooLong::new(cid.len())))?;
  let pos = write_u8(out, pos, len_u8)?;
  write_slice(out, pos, cid.as_bytes())
}

#[inline]
fn write_varint(out: &mut [u8], pos: usize, value: u64) -> Result<usize, PacketError> {
  let have = out.len();
  let dst = out.get_mut(pos..).ok_or_else(|| {
    PacketError::Buffer(BufferTooSmallDetail::new(
      pos.saturating_add(varint::len_of(value)),
      have,
    ))
  })?;
  let n = varint::encode(value, dst)?;
  Ok(pos.saturating_add(n))
}
