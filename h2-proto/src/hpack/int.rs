//! RFC 7541 §5.1 prefixed integer codec (`1..=8`-bit prefix).
//!
//! Panic-free, bounds-checked, and overflow-safe against both `u64` wrap and
//! overlong continuation chains.

use super::HpackError;
use crate::error::{BufferTooSmallDetail, TruncatedDetail};

/// Returns the encoded wire length in octets of `value` with `prefix_bits`
/// (`1..=8`), or [`HpackError::BadInteger`] if `prefix_bits` is outside
/// `1..=8`.
#[inline]
pub const fn encoded_len(value: u64, prefix_bits: u32) -> Result<usize, HpackError> {
  if prefix_bits == 0 || prefix_bits > 8 {
    return Err(HpackError::BadInteger);
  }
  let max = (1u64.wrapping_shl(prefix_bits)).wrapping_sub(1);
  if value < max {
    return Ok(1);
  }
  let mut rem = value.wrapping_sub(max);
  let mut len = 1usize;
  loop {
    len = len.saturating_add(1);
    if rem < 128 {
      break;
    }
    rem = rem.wrapping_shr(7);
  }
  Ok(len)
}

/// Encodes `value` as an RFC 7541 §5.1 prefixed integer into `out`, OR-ing
/// `flags` into the high bits above the low `prefix_bits` (`1..=8`).
///
/// Rejects invalid `prefix_bits`, overlapping flag bits, or undersized
/// destinations before mutating `out`, reporting the exact required length in
/// [`BufferTooSmallDetail::needed`].
#[inline]
pub fn encode(
  value: u64,
  prefix_bits: u32,
  flags: u8,
  out: &mut [u8],
) -> Result<usize, HpackError> {
  let needed = encoded_len(value, prefix_bits)?;
  let max = (1u64.wrapping_shl(prefix_bits)).wrapping_sub(1);
  let prefix_mask = u8::try_from(max).map_err(|_| HpackError::BadInteger)?;
  if (flags & prefix_mask) != 0 {
    return Err(HpackError::BadInteger);
  }
  if out.len() < needed {
    return Err(HpackError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )));
  }

  if value < max {
    let first = u8::try_from(value).map_err(|_| HpackError::BadInteger)?;
    let slot = out
      .first_mut()
      .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )))?;
    *slot = flags | first;
    return Ok(1);
  }

  let first_slot = out
    .first_mut()
    .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )))?;
  *first_slot = flags | prefix_mask;

  let mut at = 1usize;
  let mut rem = value.wrapping_sub(max);
  while rem >= 128 {
    let byte = u8::try_from((rem & 0x7f) | 0x80).map_err(|_| HpackError::BadInteger)?;
    let slot = out
      .get_mut(at)
      .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )))?;
    *slot = byte;
    at = at.saturating_add(1);
    rem = rem.wrapping_shr(7);
  }
  let last = u8::try_from(rem).map_err(|_| HpackError::BadInteger)?;
  let slot = out
    .get_mut(at)
    .ok_or(HpackError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )))?;
  *slot = last;
  Ok(at.saturating_add(1))
}

/// Decodes an RFC 7541 §5.1 prefixed integer (`prefix_bits` in `1..=8`) from
/// the front of `input`, returning `(bytes_consumed, value)`.
///
/// Ignores the high flag bits above `prefix_bits`. Rejects truncated sequences
/// with [`HpackError::Truncated`] and values overflowing `u64` or exceeding
/// continuation-shift bounds with [`HpackError::BadInteger`].
#[inline]
pub fn decode(input: &[u8], prefix_bits: u32) -> Result<(usize, u64), HpackError> {
  if prefix_bits == 0 || prefix_bits > 8 {
    return Err(HpackError::BadInteger);
  }
  let max = (1u64.wrapping_shl(prefix_bits)).wrapping_sub(1);
  let &first = input
    .first()
    .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
  let prefix = u64::from(first) & max;
  if prefix < max {
    return Ok((1, prefix));
  }

  let mut value = max;
  let mut shift: u32 = 0;
  let mut consumed = 1usize;
  loop {
    let &byte = input
      .get(consumed)
      .ok_or(HpackError::Truncated(TruncatedDetail::new(1)))?;
    consumed = consumed.saturating_add(1);
    let chunk = u64::from(byte & 0x7f);
    let room = u64::MAX
      .checked_sub(value)
      .and_then(|free| free.checked_shr(shift))
      .ok_or(HpackError::BadInteger)?;
    if chunk > room {
      return Err(HpackError::BadInteger);
    }
    let add = chunk.checked_shl(shift).ok_or(HpackError::BadInteger)?;
    value = value.checked_add(add).ok_or(HpackError::BadInteger)?;
    if (byte & 0x80) == 0 {
      break;
    }
    shift = shift.checked_add(7).ok_or(HpackError::BadInteger)?;
    if shift >= 64 {
      return Err(HpackError::BadInteger);
    }
  }
  Ok((consumed, value))
}
