//! Two-step QUIC packet header decoder and coalesced datagram iterator.

use crate::{
  cid::{CidTooLong, ConnectionId, MAX_CID_LEN},
  error::TruncatedDetail,
  packet::{
    PacketError, ProtectedInitial, ProtectedLong, ProtectedPacket, ProtectedShort,
    RETRY_INTEGRITY_TAG_LEN, RetryPacket, UnknownVersionPacket, UnprotectedHeader, VERSION_1,
    VERSION_NEGOTIATION, VersionNegotiationPacket,
  },
  packet_number::PacketNumberLen,
  varint::{self, VarintError},
};

/// Step 1: decodes the unprotected header fields of the leading QUIC packet in
/// `input`, returning `(bytes_consumed, packet)`.
///
/// For short-header (1-RTT) packets, `local_cid_len` specifies the length of
/// the receiver's own Destination Connection ID (`0..=20`).
///
/// Long-header Initial, 0-RTT, and Handshake packets consume exactly the number
/// of bytes declared by their header plus `Length` field so subsequent
/// coalesced packets remain in `input[bytes_consumed..]`. Short, Retry,
/// Version Negotiation, and unknown-version packets have no length field and
/// consume all of `input`.
pub fn decode_packet(
  input: &[u8],
  local_cid_len: usize,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  let &first_byte = input.first().ok_or(TruncatedDetail::new(1))?;
  if (first_byte & 0x80) == 0 {
    return decode_short(input, first_byte, local_cid_len);
  }
  decode_long(input, first_byte)
}

/// Returns an iterator over coalesced QUIC packets in a single UDP datagram
/// (RFC 9000 §12.2).
///
/// Each step yields `Ok(packet)` for a well-formed packet header, or `Err(err)`
/// once if a packet is damaged, after which the iterator terminates cleanly
/// with `None`.
#[inline]
pub const fn decode_datagram(datagram: &[u8], local_cid_len: usize) -> DatagramIter<'_> {
  DatagramIter {
    remaining: datagram,
    local_cid_len,
  }
}

/// Borrowing iterator over coalesced QUIC packets in a UDP datagram.
#[derive(Debug, Copy, Clone)]
pub struct DatagramIter<'a> {
  remaining: &'a [u8],
  local_cid_len: usize,
}

impl<'a> DatagramIter<'a> {
  /// Returns the unconsumed trailing bytes of the datagram.
  #[inline]
  pub const fn remaining(&self) -> &'a [u8] {
    self.remaining
  }
}

impl<'a> Iterator for DatagramIter<'a> {
  type Item = Result<ProtectedPacket<'a>, PacketError>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining.is_empty() {
      return None;
    }
    match decode_packet(self.remaining, self.local_cid_len) {
      Ok((consumed, packet)) => {
        self.remaining = self.remaining.get(consumed..).unwrap_or(&[]);
        Some(Ok(packet))
      }
      Err(err) => {
        self.remaining = &[];
        Some(Err(err))
      }
    }
  }
}

impl core::iter::FusedIterator for DatagramIter<'_> {}

/// Step 2 for long headers (Initial, 0-RTT, Handshake): reads reserved bits,
/// packet number length, truncated packet number, and payload slice from the
/// header-unprotected first byte and remainder.
pub fn decode_unprotected_long(
  first_byte: u8,
  protected_part: &[u8],
  protected_offset: usize,
) -> Result<UnprotectedHeader<'_>, PacketError> {
  if (first_byte & 0x80) == 0 {
    return Err(PacketError::InvalidHeaderForm);
  }
  let fixed_bit = (first_byte & 0x40) != 0;
  let reserved_bits = (first_byte >> 2) & 0x03;
  let pn_len = PacketNumberLen::from_wire_bits(first_byte & 0x03);
  let (truncated_pn, payload) = split_pn(protected_part, pn_len)?;
  let payload_offset = protected_offset
    .checked_add(pn_len.as_usize())
    .ok_or(PacketError::InvalidLength)?;
  Ok(UnprotectedHeader {
    fixed_bit,
    reserved_bits,
    spin_bit: None,
    key_phase: None,
    pn_len,
    truncated_pn,
    payload_offset,
    payload,
  })
}

/// Step 2 for short headers (1-RTT): reads spin bit, reserved bits, key phase,
/// packet number length, truncated packet number, and payload slice from the
/// header-unprotected first byte and remainder.
pub fn decode_unprotected_short(
  first_byte: u8,
  protected_part: &[u8],
  protected_offset: usize,
) -> Result<UnprotectedHeader<'_>, PacketError> {
  if (first_byte & 0x80) != 0 {
    return Err(PacketError::InvalidHeaderForm);
  }
  let fixed_bit = (first_byte & 0x40) != 0;
  let spin_bit = (first_byte & 0x20) != 0;
  let reserved_bits = (first_byte >> 3) & 0x03;
  let key_phase = (first_byte & 0x04) != 0;
  let pn_len = PacketNumberLen::from_wire_bits(first_byte & 0x03);
  let (truncated_pn, payload) = split_pn(protected_part, pn_len)?;
  let payload_offset = protected_offset
    .checked_add(pn_len.as_usize())
    .ok_or(PacketError::InvalidLength)?;
  Ok(UnprotectedHeader {
    fixed_bit,
    reserved_bits,
    spin_bit: Some(spin_bit),
    key_phase: Some(key_phase),
    pn_len,
    truncated_pn,
    payload_offset,
    payload,
  })
}

fn decode_short(
  input: &[u8],
  first_byte: u8,
  local_cid_len: usize,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  if local_cid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(local_cid_len)));
  }
  let protected_offset = 1usize
    .checked_add(local_cid_len)
    .ok_or(PacketError::InvalidLength)?;
  let min_len = protected_offset
    .checked_add(1)
    .ok_or(PacketError::InvalidLength)?;
  if input.len() < min_len {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      min_len.saturating_sub(input.len()),
    )));
  }
  let dcid_slice = input
    .get(1..protected_offset)
    .ok_or(TruncatedDetail::new(1))?;
  let dcid = ConnectionId::from_slice(dcid_slice)?;
  Ok((
    input.len(),
    ProtectedPacket::Short(ProtectedShort {
      first_byte,
      dcid,
      protected_offset,
      raw: input,
    }),
  ))
}

fn decode_long(input: &[u8], first_byte: u8) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  // Byte 0 (1) + Version (4) + DCID Len (1) = 6 bytes minimum before DCID.
  let version_bytes = take_slice(input, 1, 4)?;
  let version =
    u32::from_be_bytes(<[u8; 4]>::try_from(version_bytes).map_err(|_| TruncatedDetail::new(1))?);

  let dcid_len = usize::from(*take_byte(input, 5)?);
  if version == VERSION_1 && dcid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(dcid_len)));
  }
  let dcid_start = 6usize;
  let dcid_end = dcid_start
    .checked_add(dcid_len)
    .ok_or(PacketError::InvalidLength)?;
  let dcid_raw = take_slice(input, dcid_start, dcid_len)?;

  let scid_len = usize::from(*take_byte(input, dcid_end)?);
  if version == VERSION_1 && scid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(scid_len)));
  }
  let scid_start = dcid_end.checked_add(1).ok_or(PacketError::InvalidLength)?;
  let scid_end = scid_start
    .checked_add(scid_len)
    .ok_or(PacketError::InvalidLength)?;
  let scid_raw = take_slice(input, scid_start, scid_len)?;

  if version == VERSION_NEGOTIATION {
    let versions_bytes = input.get(scid_end..).unwrap_or(&[]);
    if versions_bytes.is_empty() || (versions_bytes.len() & 3) != 0 {
      return Err(PacketError::InvalidVersionNegotiation);
    }
    return Ok((
      input.len(),
      ProtectedPacket::VersionNegotiation(VersionNegotiationPacket {
        first_byte,
        dcid: dcid_raw,
        scid: scid_raw,
        versions_bytes,
        raw: input,
      }),
    ));
  }

  if version != VERSION_1 {
    let payload = input.get(scid_end..).unwrap_or(&[]);
    return Ok((
      input.len(),
      ProtectedPacket::UnknownVersion(UnknownVersionPacket {
        first_byte,
        version,
        dcid: dcid_raw,
        scid: scid_raw,
        payload,
        raw: input,
      }),
    ));
  }

  // QUIC version 1 enforces 0..=20 bytes for both connection IDs (RFC 9000 §17.2).
  let dcid = ConnectionId::from_slice(dcid_raw)?;
  let scid = ConnectionId::from_slice(scid_raw)?;

  let long_type = (first_byte >> 4) & 0x03;
  match long_type {
    // Initial (0x00)
    0x00 => {
      let after_scid = input.get(scid_end..).unwrap_or(&[]);
      let (tok_len_width, tok_len_u64) = map_varint(varint::decode(after_scid))?;
      let tok_len = usize::try_from(tok_len_u64).map_err(|_| PacketError::InvalidLength)?;
      let tok_start = scid_end
        .checked_add(tok_len_width)
        .ok_or(PacketError::InvalidLength)?;
      let token = take_slice(input, tok_start, tok_len)?;
      let len_pos = tok_start
        .checked_add(tok_len)
        .ok_or(PacketError::InvalidLength)?;
      let (protected_offset, packet_end) = read_length_field(input, len_pos)?;
      let raw = input.get(..packet_end).ok_or(TruncatedDetail::new(1))?;
      Ok((
        packet_end,
        ProtectedPacket::Initial(ProtectedInitial {
          first_byte,
          version,
          dcid,
          scid,
          token,
          protected_offset,
          raw,
        }),
      ))
    }
    // 0-RTT (0x01) and Handshake (0x02)
    0x01 | 0x02 => {
      let (protected_offset, packet_end) = read_length_field(input, scid_end)?;
      let raw = input.get(..packet_end).ok_or(TruncatedDetail::new(1))?;
      let long = ProtectedLong {
        first_byte,
        version,
        dcid,
        scid,
        protected_offset,
        raw,
      };
      if long_type == 0x01 {
        Ok((packet_end, ProtectedPacket::ZeroRtt(long)))
      } else {
        Ok((packet_end, ProtectedPacket::Handshake(long)))
      }
    }
    // Retry (0x03)
    _ => {
      let rest = input.get(scid_end..).unwrap_or(&[]);
      if rest.len() < RETRY_INTEGRITY_TAG_LEN {
        return Err(PacketError::Truncated(TruncatedDetail::new(
          RETRY_INTEGRITY_TAG_LEN.saturating_sub(rest.len()),
        )));
      }
      let token_len = rest.len().saturating_sub(RETRY_INTEGRITY_TAG_LEN);
      if token_len == 0 {
        return Err(PacketError::EmptyRetryToken);
      }
      let token = rest.get(..token_len).ok_or(TruncatedDetail::new(1))?;
      let tag_slice = rest.get(token_len..).ok_or(TruncatedDetail::new(1))?;
      let integrity_tag = <&[u8; RETRY_INTEGRITY_TAG_LEN]>::try_from(tag_slice)
        .map_err(|_| TruncatedDetail::new(1))?;
      Ok((
        input.len(),
        ProtectedPacket::Retry(RetryPacket {
          first_byte,
          version,
          dcid,
          scid,
          token,
          integrity_tag,
          raw: input,
        }),
      ))
    }
  }
}

fn read_length_field(input: &[u8], len_pos: usize) -> Result<(usize, usize), PacketError> {
  let rest = input.get(len_pos..).unwrap_or(&[]);
  let (len_width, payload_len_u64) = map_varint(varint::decode(rest))?;
  if payload_len_u64 == 0 {
    return Err(PacketError::InvalidLength);
  }
  let payload_len = usize::try_from(payload_len_u64).map_err(|_| PacketError::InvalidLength)?;
  let protected_offset = len_pos
    .checked_add(len_width)
    .ok_or(PacketError::InvalidLength)?;
  let packet_end = protected_offset
    .checked_add(payload_len)
    .ok_or(PacketError::InvalidLength)?;
  if packet_end > input.len() {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      packet_end.saturating_sub(input.len()),
    )));
  }
  Ok((protected_offset, packet_end))
}

fn split_pn(protected_part: &[u8], pn_len: PacketNumberLen) -> Result<(u32, &[u8]), PacketError> {
  let width = pn_len.as_usize();
  if protected_part.len() < width {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      width.saturating_sub(protected_part.len()),
    )));
  }
  let truncated_pn = match pn_len {
    PacketNumberLen::One => match protected_part {
      [b0, ..] => u32::from(*b0),
      _ => return Err(PacketError::Truncated(TruncatedDetail::new(1))),
    },
    PacketNumberLen::Two => match protected_part {
      [b0, b1, ..] => u32::from_be_bytes([0, 0, *b0, *b1]),
      _ => return Err(PacketError::Truncated(TruncatedDetail::new(1))),
    },
    PacketNumberLen::Three => match protected_part {
      [b0, b1, b2, ..] => u32::from_be_bytes([0, *b0, *b1, *b2]),
      _ => return Err(PacketError::Truncated(TruncatedDetail::new(1))),
    },
    PacketNumberLen::Four => match protected_part {
      [b0, b1, b2, b3, ..] => u32::from_be_bytes([*b0, *b1, *b2, *b3]),
      _ => return Err(PacketError::Truncated(TruncatedDetail::new(1))),
    },
  };
  let payload = protected_part.get(width..).unwrap_or(&[]);
  Ok((truncated_pn, payload))
}

#[inline]
fn take_byte(input: &[u8], at: usize) -> Result<&u8, PacketError> {
  input.get(at).ok_or_else(|| {
    PacketError::Truncated(TruncatedDetail::new(
      at.saturating_add(1).saturating_sub(input.len()),
    ))
  })
}

#[inline]
fn take_slice(input: &[u8], start: usize, len: usize) -> Result<&[u8], PacketError> {
  let end = start.checked_add(len).ok_or(PacketError::InvalidLength)?;
  input
    .get(start..end)
    .ok_or_else(|| PacketError::Truncated(TruncatedDetail::new(end.saturating_sub(input.len()))))
}

#[inline]
fn map_varint(r: Result<(usize, u64), VarintError>) -> Result<(usize, u64), PacketError> {
  match r {
    Ok(v) => Ok(v),
    Err(VarintError::Truncated(t)) => Err(PacketError::Truncated(t)),
    Err(e) => Err(PacketError::Varint(e)),
  }
}
