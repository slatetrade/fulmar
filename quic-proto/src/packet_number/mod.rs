//! QUIC packet number truncation and recovery (RFC 9000 §17.1, Appendix A.2 and A.3).

use crate::{error::BufferTooSmallDetail, varint};

/// Maximum valid QUIC packet number (`2^62 - 1`, RFC 9000 §12.3).
pub const MAX_PACKET_NUMBER: u64 = varint::MAX;

/// Encoded width of a packet number field on the wire (1 to 4 octets, RFC 9000 §17.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum PacketNumberLen {
  /// 1-byte packet number (`pn_len_bits = 0b00`, 8 bits).
  One = 1,
  /// 2-byte packet number (`pn_len_bits = 0b01`, 16 bits).
  Two = 2,
  /// 3-byte packet number (`pn_len_bits = 0b10`, 24 bits).
  Three = 3,
  /// 4-byte packet number (`pn_len_bits = 0b11`, 32 bits).
  Four = 4,
}

impl PacketNumberLen {
  /// Decodes the 2-bit packet number length field from the least significant
  /// two bits of byte 0 (`bits & 0x03`, RFC 9000 §17.2 and §17.3.1).
  #[inline]
  pub const fn from_wire_bits(bits: u8) -> Self {
    match bits & 0x03 {
      0 => Self::One,
      1 => Self::Two,
      2 => Self::Three,
      _ => Self::Four,
    }
  }

  /// Returns the 2-bit wire representation (`0..=3`, one less than byte width).
  #[inline]
  pub const fn wire_bits(self) -> u8 {
    match self {
      Self::One => 0,
      Self::Two => 1,
      Self::Three => 2,
      Self::Four => 3,
    }
  }

  /// Returns the encoded width in bytes (`1..=4`).
  #[inline]
  pub const fn as_usize(self) -> usize {
    match self {
      Self::One => 1,
      Self::Two => 2,
      Self::Three => 3,
      Self::Four => 4,
    }
  }

  /// Returns the encoded width in bits (`8`, `16`, `24`, or `32`).
  #[inline]
  pub const fn bit_len(self) -> u32 {
    match self {
      Self::One => 8,
      Self::Two => 16,
      Self::Three => 24,
      Self::Four => 32,
    }
  }

  /// Returns the bitmask covering the low bits represented by this width.
  #[inline]
  pub const fn mask(self) -> u32 {
    match self {
      Self::One => 0x0000_00ff,
      Self::Two => 0x0000_ffff,
      Self::Three => 0x00ff_ffff,
      Self::Four => 0xffff_ffff,
    }
  }
}

/// A truncated packet number ready to be serialized into a packet header.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct EncodedPacketNumber {
  len: PacketNumberLen,
  value: u32,
}

impl EncodedPacketNumber {
  /// Constructs an [`EncodedPacketNumber`], masking `value` to the low bits
  /// represented by `len`.
  #[inline]
  pub const fn new(len: PacketNumberLen, value: u32) -> Self {
    Self {
      len,
      value: value & len.mask(),
    }
  }

  /// Returns the encoded width variant.
  #[inline]
  pub const fn len(self) -> PacketNumberLen {
    self.len
  }

  /// Returns the encoded width in bytes (`1..=4`).
  #[inline]
  pub const fn byte_len(self) -> usize {
    self.len.as_usize()
  }

  /// Returns the truncated packet number value in the low bits of a `u32`.
  #[inline]
  pub const fn value(self) -> u32 {
    self.value
  }

  /// Writes the truncated packet number in big-endian byte order into `out`.
  ///
  /// Writes nothing and returns [`BufferTooSmallDetail`] if `out.len() < self.byte_len()`.
  #[inline]
  pub fn encode_bytes(self, out: &mut [u8]) -> Result<usize, BufferTooSmallDetail> {
    let needed = self.byte_len();
    let have = out.len();
    let [b0, b1, b2, b3] = self.value.to_be_bytes();
    match self.len {
      PacketNumberLen::One => match out {
        [d0, ..] => *d0 = b3,
        _ => return Err(BufferTooSmallDetail::new(needed, have)),
      },
      PacketNumberLen::Two => match out {
        [d0, d1, ..] => {
          *d0 = b2;
          *d1 = b3;
        }
        _ => return Err(BufferTooSmallDetail::new(needed, have)),
      },
      PacketNumberLen::Three => match out {
        [d0, d1, d2, ..] => {
          *d0 = b1;
          *d1 = b2;
          *d2 = b3;
        }
        _ => return Err(BufferTooSmallDetail::new(needed, have)),
      },
      PacketNumberLen::Four => match out {
        [d0, d1, d2, d3, ..] => {
          *d0 = b0;
          *d1 = b1;
          *d2 = b2;
          *d3 = b3;
        }
        _ => return Err(BufferTooSmallDetail::new(needed, have)),
      },
    }
    Ok(needed)
  }
}

/// Error returned when encoding a packet number outside `0..=MAX_PACKET_NUMBER`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PacketNumberError {
  /// The packet number exceeds [`MAX_PACKET_NUMBER`] (`2^62 - 1`).
  #[error("packet number {0} exceeds maximum 2^62 - 1")]
  TooLarge(u64),
}

/// Selects the minimum wire width (1 to 4 bytes) and truncated value for
/// `full_pn` given `largest_acked` in the same packet number space
/// (RFC 9000 §17.1 and Appendix A.2).
///
/// The chosen width represents strictly more than twice the span of
/// unacknowledged packet numbers (`2 * num_unacked < 2^nbits`, i.e.,
/// `num_unacked < 2^(nbits - 1)`). When `largest_acked` is `None`,
/// `num_unacked = full_pn + 1`.
///
/// Returns [`PacketNumberError::TooLarge`] if `full_pn > MAX_PACKET_NUMBER`.
#[inline]
pub const fn encode(
  full_pn: u64,
  largest_acked: Option<u64>,
) -> Result<EncodedPacketNumber, PacketNumberError> {
  if full_pn > MAX_PACKET_NUMBER {
    return Err(PacketNumberError::TooLarge(full_pn));
  }
  let num_unacked = match largest_acked {
    None => full_pn.saturating_add(1),
    Some(acked) => {
      if full_pn > acked {
        full_pn.saturating_sub(acked)
      } else {
        1
      }
    }
  };
  let len = if num_unacked < (1u64 << 7) {
    PacketNumberLen::One
  } else if num_unacked < (1u64 << 15) {
    PacketNumberLen::Two
  } else if num_unacked < (1u64 << 23) {
    PacketNumberLen::Three
  } else {
    PacketNumberLen::Four
  };
  Ok(EncodedPacketNumber::new(
    len,
    (full_pn & 0xffff_ffff) as u32,
  ))
}

/// Reconstructs the full 62-bit packet number from a truncated wire value
/// after header protection removal (RFC 9000 §17.1 and Appendix A.3).
///
/// Pass `largest_pn = None` when no packet has yet been successfully
/// authenticated in this packet number space (setting `expected_pn = 0`).
/// Always returns a value in `0..=MAX_PACKET_NUMBER`.
#[inline]
pub const fn decode(largest_pn: Option<u64>, truncated_pn: u32, len: PacketNumberLen) -> u64 {
  let expected_pn = match largest_pn {
    None => 0,
    Some(largest) => {
      let clamped = if largest > MAX_PACKET_NUMBER {
        MAX_PACKET_NUMBER
      } else {
        largest
      };
      clamped.wrapping_add(1)
    }
  };
  let pn_win: u64 = match len {
    PacketNumberLen::One => 1u64 << 8,
    PacketNumberLen::Two => 1u64 << 16,
    PacketNumberLen::Three => 1u64 << 24,
    PacketNumberLen::Four => 1u64 << 32,
  };
  let pn_hwin: u64 = pn_win >> 1;
  let pn_mask: u64 = pn_win.wrapping_sub(1);
  let truncated: u64 = (truncated_pn as u64) & pn_mask;

  let candidate_pn = (expected_pn & !pn_mask) | truncated;
  if candidate_pn.wrapping_add(pn_hwin) <= expected_pn
    && candidate_pn < (1u64 << 62).wrapping_sub(pn_win)
  {
    return candidate_pn.wrapping_add(pn_win);
  }
  if (candidate_pn > expected_pn.wrapping_add(pn_hwin) || candidate_pn > MAX_PACKET_NUMBER)
    && candidate_pn >= pn_win
  {
    return candidate_pn.wrapping_sub(pn_win);
  }
  candidate_pn
}

#[cfg(test)]
mod tests;
