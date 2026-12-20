//! Pure-safe 64-bit SWAR scanners and lookup tables for HTTP/1.1 head and
//! chunked-body parsing.
//!
//! Every primitive works over borrowed slices using `slice::as_chunks::<8>()`
//! and `u64::from_le_bytes`, with zero unsafe code, zero indexing, and zero
//! panicking arithmetic. Little-endian decoding keeps the lowest matching byte
//! lane in the least-significant bits on every target endianness so
//! `trailing_zeros() >> 3` always names the exact first matching byte offset.

use super::status_line::is_reason_byte;

/// Low bit set in every byte lane of a `u64`.
const LO: u64 = 0x0101_0101_0101_0101;

/// High bit set in every byte lane of a `u64`.
const HI: u64 = 0x8080_8080_8080_8080;

/// Lower seven bits set in every byte lane of a `u64`.
const LOW_7: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Splat of SP (`0x20`) across all eight byte lanes of a `u64`.
const SP_SPLAT: u64 = 0x2020_2020_2020_2020;

/// Splat of CR (`0x0D`) across all eight byte lanes of a `u64`.
const CR_SPLAT: u64 = 0x0D0D_0D0D_0D0D_0D0D;

/// Splat of LF (`0x0A`) across all eight byte lanes of a `u64`.
const LF_SPLAT: u64 = 0x0A0A_0A0A_0A0A_0A0A;

/// Builds a 256-entry `[bool; 256]` lookup table from
/// `crate::grammar::is_token_byte` without slice indexing so the table stays
/// derived from the single source of truth under `clippy::indexing_slicing`.
macro_rules! build_tchar_lut {
  ($($hi:expr),* $(,)?) => {[
    $(
      crate::grammar::is_token_byte($hi | 0x0),
      crate::grammar::is_token_byte($hi | 0x1),
      crate::grammar::is_token_byte($hi | 0x2),
      crate::grammar::is_token_byte($hi | 0x3),
      crate::grammar::is_token_byte($hi | 0x4),
      crate::grammar::is_token_byte($hi | 0x5),
      crate::grammar::is_token_byte($hi | 0x6),
      crate::grammar::is_token_byte($hi | 0x7),
      crate::grammar::is_token_byte($hi | 0x8),
      crate::grammar::is_token_byte($hi | 0x9),
      crate::grammar::is_token_byte($hi | 0xA),
      crate::grammar::is_token_byte($hi | 0xB),
      crate::grammar::is_token_byte($hi | 0xC),
      crate::grammar::is_token_byte($hi | 0xD),
      crate::grammar::is_token_byte($hi | 0xE),
      crate::grammar::is_token_byte($hi | 0xF),
    )*
  ]};
}

/// 256-byte lookup table for RFC 9110 §5.6.2 `tchar`.
const TCHAR_LUT: [bool; 256] = build_tchar_lut!(
  0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
);

/// Sets bit 7 of the lowest byte lane in `word` that equals zero and clears
/// bit 7 of every lane strictly below it.
#[inline]
const fn has_zero_byte(word: u64) -> u64 {
  word.wrapping_sub(LO) & !word & HI
}

/// Converts a non-zero SWAR bit-7 lane mask into the 0..=7 byte offset of its
/// lowest matching lane.
#[inline]
fn first_lane(mask: u64) -> usize {
  usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

/// Finds the first occurrence of `needle` in `bytes` using 64-bit SWAR (and
/// portable SIMD on little-endian targets when the `simd` feature is enabled
/// and `bytes.len() >= 16`).
#[inline]
pub(crate) fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
  #[cfg(all(feature = "simd", target_endian = "little"))]
  {
    simd::find_byte(bytes, needle)
  }
  #[cfg(not(all(feature = "simd", target_endian = "little")))]
  {
    find_byte_swar(bytes, needle)
  }
}

/// Pure-safe 64-bit SWAR implementation of [`find_byte`].
#[inline]
fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
  let splat = u64::from(needle).wrapping_mul(LO);
  let (chunks, tail) = bytes.as_chunks::<8>();
  let mut base = 0usize;
  for chunk in chunks {
    let mask = has_zero_byte(u64::from_le_bytes(*chunk) ^ splat);
    if mask != 0 {
      return Some(base.wrapping_add(first_lane(mask)));
    }
    base = base.wrapping_add(8);
  }
  for &b in tail {
    if b == needle {
      return Some(base);
    }
    base = base.wrapping_add(1);
  }
  None
}

/// Finds the first `b'\r'` or `b'\n'` byte in `bytes` using 64-bit SWAR (and
/// portable SIMD on little-endian targets when the `simd` feature is enabled
/// and `bytes.len() >= 16`).
#[inline]
pub(crate) fn find_cr_or_lf(bytes: &[u8]) -> Option<usize> {
  #[cfg(all(feature = "simd", target_endian = "little"))]
  {
    simd::find_cr_or_lf(bytes)
  }
  #[cfg(not(all(feature = "simd", target_endian = "little")))]
  {
    find_cr_or_lf_swar(bytes)
  }
}

/// Pure-safe 64-bit SWAR implementation of [`find_cr_or_lf`].
#[inline]
fn find_cr_or_lf_swar(bytes: &[u8]) -> Option<usize> {
  let (chunks, tail) = bytes.as_chunks::<8>();
  let mut base = 0usize;
  for chunk in chunks {
    let word = u64::from_le_bytes(*chunk);
    let mask = has_zero_byte(word ^ CR_SPLAT) | has_zero_byte(word ^ LF_SPLAT);
    if mask != 0 {
      return Some(base.wrapping_add(first_lane(mask)));
    }
    base = base.wrapping_add(8);
  }
  for &b in tail {
    if b == b'\r' || b == b'\n' {
      return Some(base);
    }
    base = base.wrapping_add(1);
  }
  None
}

/// Validates that every byte in `bytes` is a legal RFC 9110 §5.5 field value
/// byte (or RFC 9112 §4 reason-phrase byte): `0x09 | 0x20..=0x7E | 0x80..=0xFF`.
///
/// Returns the exact offset of the first disallowed byte (`0x00..=0x08`,
/// `0x0A..=0x1F`, or `0x7F`) on failure. Each 8-byte word check is carry- and
/// borrow-free across lanes:
/// - `((low | HI) - 0x20)` clears bit 7 iff `(b & 0x7F) < 0x20` without ever
///   borrowing from a neighbouring lane;
/// - `(low + 0x01)` sets bit 7 iff `(b & 0x7F) == 0x7F` without ever carrying
///   into a neighbouring lane;
/// - masking with `!word & HI` excludes `obs-text` (`0x80..=0xFF`).
///
/// When any lane triggers (either a disallowed byte or the rare HTAB `0x09`),
/// the 8-byte chunk is inspected byte-by-byte so HTAB passes and the exact
/// first disallowed offset is returned.
#[inline]
pub(crate) fn validate_field_value(bytes: &[u8]) -> Result<(), usize> {
  #[cfg(all(feature = "simd", target_endian = "little"))]
  {
    simd::validate_field_value(bytes)
  }
  #[cfg(not(all(feature = "simd", target_endian = "little")))]
  {
    validate_field_value_swar(bytes)
  }
}

/// Pure-safe 64-bit SWAR implementation of [`validate_field_value`].
#[inline]
fn validate_field_value_swar(bytes: &[u8]) -> Result<(), usize> {
  let (chunks, tail) = bytes.as_chunks::<8>();
  let mut base = 0usize;
  for chunk in chunks {
    let word = u64::from_le_bytes(*chunk);
    let low = word & LOW_7;
    let flagged = (!((low | HI).wrapping_sub(SP_SPLAT)) | low.wrapping_add(LO)) & !word & HI;
    if flagged != 0 {
      for (i, &b) in chunk.iter().enumerate() {
        if !is_reason_byte(b) {
          return Err(base.wrapping_add(i));
        }
      }
    }
    base = base.wrapping_add(8);
  }
  for &b in tail {
    if !is_reason_byte(b) {
      return Err(base);
    }
    base = base.wrapping_add(1);
  }
  Ok(())
}

/// Opt-in portable SIMD acceleration backed by `fearless_simd`.
///
/// Gated on little-endian targets (`target_endian = "little"`): `fearless_simd`
/// 1.3's NEON `to_bitmask` packs lane pairs via native-endian `u16`
/// reinterpretation, which swaps mask halves on big-endian AArch64, so
/// big-endian targets stay on the endian-independent `from_le_bytes` SWAR
/// scanners.
///
/// Uses compile-time `Level::baseline()` with zero unsafe code:
/// - slices shorter than 16 bytes fall straight through to 64-bit SWAR;
/// - slices of 16 bytes or more run inline on the target's compile-time SIMD
///   baseline (`SSE2` / `NEON` / `wasm32` `simd128` 16-byte vectors, or
///   `AVX2` / `AVX-512` 32-byte vectors when enabled in the target CPU),
///   finishing any non-multiple tail with one overlapping `last_chunk` check;
/// - targets without a compile-time SIMD baseline (`Level::Fallback`) fold
///   straight through to 64-bit SWAR.
///
/// Staying on `Level::baseline()` avoids `Level::new()`'s `std::sync::LazyLock`
/// on x86, preserving fat-LTO `no-panic` link verification on both `std` and
/// `no_std` builds and avoiding runtime detection or 32-byte stack-realignment
/// overhead on short HTTP heads.
#[cfg(all(feature = "simd", target_endian = "little"))]
mod simd {
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  use fearless_simd::u8x32;
  use fearless_simd::{Level, Simd, SimdBase, SimdFrom, SimdMask, dispatch, u8x16};

  use super::{find_byte_swar, find_cr_or_lf_swar, validate_field_value_swar};

  /// Extracts the lowest set lane index from a non-zero mask as a `usize`.
  #[inline]
  fn first_bit(mask: u64) -> usize {
    usize::try_from(mask.trailing_zeros()).unwrap_or(0)
  }

  /// Scans `bytes` (length `>= 16`) in 16-byte SIMD chunks for `needle`,
  /// finishing any trailing `< 16` bytes with one overlapping `last_chunk`
  /// check.
  #[inline(always)]
  fn find_byte_u8x16<S: Simd>(simd: S, bytes: &[u8], needle: u8) -> Option<usize> {
    let needle_v = u8x16::splat(simd, needle);
    let (chunks, tail) = bytes.as_chunks::<16>();
    let mut base = 0usize;
    for chunk in chunks {
      let mask = u8x16::simd_from(simd, *chunk)
        .simd_eq(needle_v)
        .to_bitmask();
      if mask != 0 {
        return Some(base.wrapping_add(first_bit(mask)));
      }
      base = base.wrapping_add(16);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<16>()
    {
      let mask = u8x16::simd_from(simd, *last).simd_eq(needle_v).to_bitmask();
      if mask != 0 {
        return Some(bytes.len().wrapping_sub(16).wrapping_add(first_bit(mask)));
      }
    }
    None
  }

  /// Scans `bytes` (length `>= 32`) in 32-byte SIMD chunks for `needle`,
  /// finishing any trailing `< 32` bytes with one overlapping `last_chunk`
  /// check.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(always)]
  fn find_byte_u8x32<S: Simd>(simd: S, bytes: &[u8], needle: u8) -> Option<usize> {
    let needle_v = u8x32::splat(simd, needle);
    let (chunks, tail) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for chunk in chunks {
      let mask = u8x32::simd_from(simd, *chunk)
        .simd_eq(needle_v)
        .to_bitmask();
      if mask != 0 {
        return Some(base.wrapping_add(first_bit(mask)));
      }
      base = base.wrapping_add(32);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<32>()
    {
      let mask = u8x32::simd_from(simd, *last).simd_eq(needle_v).to_bitmask();
      if mask != 0 {
        return Some(bytes.len().wrapping_sub(32).wrapping_add(first_bit(mask)));
      }
    }
    None
  }

  /// Out-of-line 32-byte baseline dispatch for [`find_byte`], keeping
  /// 32-byte-aligned vector frames off the `< 32` / 16-byte hot path.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(never)]
  pub(super) fn find_byte_wide(bytes: &[u8], needle: u8) -> Option<usize> {
    dispatch!(Level::baseline(), simd => find_byte_u8x32(simd, bytes, needle))
  }

  /// Finds the first occurrence of `needle` in `bytes` using portable SIMD
  /// with a short-slice guard (`< 16` stays on 64-bit SWAR).
  #[inline]
  pub(super) fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    let baseline = Level::baseline();
    if bytes.len() < 16 || baseline.is_fallback() {
      return find_byte_swar(bytes, needle);
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if baseline.as_avx2().is_some() && bytes.len() >= 32 {
      return find_byte_wide(bytes, needle);
    }
    dispatch!(baseline, simd => find_byte_u8x16(simd, bytes, needle))
  }

  /// Scans `bytes` (length `>= 16`) in 16-byte SIMD chunks for `b'\r'` or
  /// `b'\n'`, finishing any trailing `< 16` bytes with one overlapping
  /// `last_chunk` check.
  #[inline(always)]
  fn find_cr_or_lf_u8x16<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let cr = u8x16::splat(simd, b'\r');
    let lf = u8x16::splat(simd, b'\n');
    let (chunks, tail) = bytes.as_chunks::<16>();
    let mut base = 0usize;
    for chunk in chunks {
      let v = u8x16::simd_from(simd, *chunk);
      let mask = (v.simd_eq(cr) | v.simd_eq(lf)).to_bitmask();
      if mask != 0 {
        return Some(base.wrapping_add(first_bit(mask)));
      }
      base = base.wrapping_add(16);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<16>()
    {
      let v = u8x16::simd_from(simd, *last);
      let mask = (v.simd_eq(cr) | v.simd_eq(lf)).to_bitmask();
      if mask != 0 {
        return Some(bytes.len().wrapping_sub(16).wrapping_add(first_bit(mask)));
      }
    }
    None
  }

  /// Scans `bytes` (length `>= 32`) in 32-byte SIMD chunks for `b'\r'` or
  /// `b'\n'`, finishing any trailing `< 32` bytes with one overlapping
  /// `last_chunk` check.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(always)]
  fn find_cr_or_lf_u8x32<S: Simd>(simd: S, bytes: &[u8]) -> Option<usize> {
    let cr = u8x32::splat(simd, b'\r');
    let lf = u8x32::splat(simd, b'\n');
    let (chunks, tail) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for chunk in chunks {
      let v = u8x32::simd_from(simd, *chunk);
      let mask = (v.simd_eq(cr) | v.simd_eq(lf)).to_bitmask();
      if mask != 0 {
        return Some(base.wrapping_add(first_bit(mask)));
      }
      base = base.wrapping_add(32);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<32>()
    {
      let v = u8x32::simd_from(simd, *last);
      let mask = (v.simd_eq(cr) | v.simd_eq(lf)).to_bitmask();
      if mask != 0 {
        return Some(bytes.len().wrapping_sub(32).wrapping_add(first_bit(mask)));
      }
    }
    None
  }

  /// Out-of-line 32-byte baseline dispatch for [`find_cr_or_lf`], keeping
  /// 32-byte-aligned vector frames off the `< 32` / 16-byte hot path.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(never)]
  pub(super) fn find_cr_or_lf_wide(bytes: &[u8]) -> Option<usize> {
    dispatch!(Level::baseline(), simd => find_cr_or_lf_u8x32(simd, bytes))
  }

  /// Finds the first `b'\r'` or `b'\n'` byte in `bytes` using portable SIMD
  /// with a short-slice guard (`< 16` stays on 64-bit SWAR).
  #[inline]
  pub(super) fn find_cr_or_lf(bytes: &[u8]) -> Option<usize> {
    let baseline = Level::baseline();
    if bytes.len() < 16 || baseline.is_fallback() {
      return find_cr_or_lf_swar(bytes);
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if baseline.as_avx2().is_some() && bytes.len() >= 32 {
      return find_cr_or_lf_wide(bytes);
    }
    dispatch!(baseline, simd => find_cr_or_lf_u8x16(simd, bytes))
  }

  /// Validates `bytes` (length `>= 16`) in 16-byte SIMD chunks for RFC 9110
  /// §5.5 field-value bytes, finishing any trailing `< 16` bytes with one
  /// overlapping `last_chunk` check.
  #[inline(always)]
  fn validate_field_value_u8x16<S: Simd>(simd: S, bytes: &[u8]) -> Result<(), usize> {
    let sp = u8x16::splat(simd, b' ');
    let del = u8x16::splat(simd, 0x7F);
    let tab = u8x16::splat(simd, b'\t');
    let (chunks, tail) = bytes.as_chunks::<16>();
    let mut base = 0usize;
    for chunk in chunks {
      let v = u8x16::simd_from(simd, *chunk);
      let flagged = (v.simd_lt(sp) | v.simd_eq(del)).to_bitmask();
      if flagged != 0 {
        let bad = flagged & !v.simd_eq(tab).to_bitmask();
        if bad != 0 {
          return Err(base.wrapping_add(first_bit(bad)));
        }
      }
      base = base.wrapping_add(16);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<16>()
    {
      let v = u8x16::simd_from(simd, *last);
      let flagged = (v.simd_lt(sp) | v.simd_eq(del)).to_bitmask();
      if flagged != 0 {
        let bad = flagged & !v.simd_eq(tab).to_bitmask();
        if bad != 0 {
          return Err(bytes.len().wrapping_sub(16).wrapping_add(first_bit(bad)));
        }
      }
    }
    Ok(())
  }

  /// Validates `bytes` (length `>= 32`) in 32-byte SIMD chunks for RFC 9110
  /// §5.5 field-value bytes, finishing any trailing `< 32` bytes with one
  /// overlapping `last_chunk` check.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(always)]
  fn validate_field_value_u8x32<S: Simd>(simd: S, bytes: &[u8]) -> Result<(), usize> {
    let sp = u8x32::splat(simd, b' ');
    let del = u8x32::splat(simd, 0x7F);
    let tab = u8x32::splat(simd, b'\t');
    let (chunks, tail) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for chunk in chunks {
      let v = u8x32::simd_from(simd, *chunk);
      let flagged = (v.simd_lt(sp) | v.simd_eq(del)).to_bitmask();
      if flagged != 0 {
        let bad = flagged & !v.simd_eq(tab).to_bitmask();
        if bad != 0 {
          return Err(base.wrapping_add(first_bit(bad)));
        }
      }
      base = base.wrapping_add(32);
    }
    if !tail.is_empty()
      && let Some(last) = bytes.last_chunk::<32>()
    {
      let v = u8x32::simd_from(simd, *last);
      let flagged = (v.simd_lt(sp) | v.simd_eq(del)).to_bitmask();
      if flagged != 0 {
        let bad = flagged & !v.simd_eq(tab).to_bitmask();
        if bad != 0 {
          return Err(bytes.len().wrapping_sub(32).wrapping_add(first_bit(bad)));
        }
      }
    }
    Ok(())
  }

  /// Out-of-line 32-byte baseline dispatch for [`validate_field_value`],
  /// keeping 32-byte-aligned vector frames off the `< 32` / 16-byte hot path.
  #[cfg(any(test, target_arch = "x86", target_arch = "x86_64"))]
  #[inline(never)]
  pub(super) fn validate_field_value_wide(bytes: &[u8]) -> Result<(), usize> {
    dispatch!(Level::baseline(), simd => validate_field_value_u8x32(simd, bytes))
  }

  /// Validates every byte in `bytes` is a legal RFC 9110 §5.5 field-value
  /// byte using portable SIMD with a short-slice guard (`< 16` stays on
  /// 64-bit SWAR).
  #[inline]
  pub(super) fn validate_field_value(bytes: &[u8]) -> Result<(), usize> {
    let baseline = Level::baseline();
    if bytes.len() < 16 || baseline.is_fallback() {
      return validate_field_value_swar(bytes);
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if baseline.as_avx2().is_some() && bytes.len() >= 32 {
      return validate_field_value_wide(bytes);
    }
    dispatch!(baseline, simd => validate_field_value_u8x16(simd, bytes))
  }
}

/// Fast RFC 9110 §5.6.2 `tchar` check via [`TCHAR_LUT`].
#[inline]
pub(crate) fn is_token_byte_fast(b: u8) -> bool {
  TCHAR_LUT.get(usize::from(b)).copied().unwrap_or(false)
}

/// Returns the offset of the first non-`tchar` byte in `bytes`, or `None` if
/// every byte is a valid `tchar`.
#[inline]
pub(crate) fn first_non_token_byte(bytes: &[u8]) -> Option<usize> {
  bytes.iter().position(|&b| !is_token_byte_fast(b))
}

/// Fast RFC 9110 §5.6.2 `token = 1*tchar` check via [`TCHAR_LUT`].
#[inline]
pub(crate) fn is_token_fast(bytes: &[u8]) -> bool {
  !bytes.is_empty() && bytes.iter().all(|&b| is_token_byte_fast(b))
}

/// Offset just past the `token` starting at `at`, or `None` when no `tchar`
/// begins at `at`.
#[inline]
pub(crate) fn token_end_fast(bytes: &[u8], at: usize) -> Option<usize> {
  let rest = bytes.get(at..)?;
  let run = first_non_token_byte(rest).unwrap_or(rest.len());
  if run == 0 {
    None
  } else {
    Some(at.saturating_add(run))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    grammar::{is_token_byte, validate_field_value as grammar_validate_field_value},
    head::{LineEnd, delimit_line},
  };

  #[test]
  fn tchar_lut_matches_grammar_for_all_256_bytes() {
    for b in 0u8..=255 {
      assert_eq!(is_token_byte_fast(b), is_token_byte(b), "byte {b:#04x}");
    }
    assert!(!is_token_fast(b""));
    assert!(is_token_fast(b"Content-Type"));
    assert_eq!(first_non_token_byte(b"Host"), None);
    assert_eq!(first_non_token_byte(b"Bad Name"), Some(3));
    assert_eq!(token_end_fast(b"close, keep-alive", 0), Some(5));
    assert_eq!(token_end_fast(b"close, keep-alive", 5), None);
  }

  #[test]
  fn find_byte_matches_scalar_across_lengths_and_positions() {
    for len in 0..=17 {
      let mut buf = [b'a'; 17];
      let slice = &buf[..len];
      assert_eq!(find_byte(slice, b':'), None, "absent len={len}");
      for pos in 0..len {
        buf[..len].fill(b'a');
        buf[pos] = b':';
        assert_eq!(
          find_byte(&buf[..len], b':'),
          Some(pos),
          "len={len} pos={pos}"
        );
        // Second match later in the buffer must not mask the first match.
        if pos + 1 < len {
          buf[len - 1] = b':';
          assert_eq!(
            find_byte(&buf[..len], b':'),
            Some(pos),
            "multi len={len} pos={pos}"
          );
        }
      }
    }
    // Multi-chunk probe past two 8-byte words.
    let mut wide = [b'x'; 35];
    wide[29] = b' ';
    assert_eq!(find_byte(&wide, b' '), Some(29));
  }

  #[test]
  fn find_cr_or_lf_and_delimit_line_handle_all_alignments_and_edges() {
    for len in 0..=17 {
      let mut buf = [b'x'; 17];
      assert_eq!(find_cr_or_lf(&buf[..len]), None, "none len={len}");
      assert!(matches!(delimit_line(&buf[..len]), LineEnd::Partial));

      for pos in 0..len {
        // Bare LF at pos.
        buf[..len].fill(b'x');
        buf[pos] = b'\n';
        assert_eq!(find_cr_or_lf(&buf[..len]), Some(pos));
        assert!(matches!(delimit_line(&buf[..len]), LineEnd::Bare(at) if at == pos));

        // Bare CR at pos (or trailing Partial when pos == len - 1).
        buf[..len].fill(b'x');
        buf[pos] = b'\r';
        assert_eq!(find_cr_or_lf(&buf[..len]), Some(pos));
        if pos + 1 == len {
          assert!(matches!(delimit_line(&buf[..len]), LineEnd::Partial));
        } else {
          assert!(matches!(delimit_line(&buf[..len]), LineEnd::Bare(at) if at == pos));
        }

        // Valid CRLF at pos..pos+2.
        if pos + 1 < len {
          buf[..len].fill(b'x');
          buf[pos] = b'\r';
          buf[pos + 1] = b'\n';
          assert_eq!(find_cr_or_lf(&buf[..len]), Some(pos));
          assert!(matches!(
            delimit_line(&buf[..len]),
            LineEnd::Crlf { body, end } if body.len() == pos && end == pos + 2
          ));
        }

        // LF immediately before CR: LF must win even within one 8-byte word.
        if pos + 1 < len {
          buf[..len].fill(b'x');
          buf[pos] = b'\n';
          buf[pos + 1] = b'\r';
          assert_eq!(find_cr_or_lf(&buf[..len]), Some(pos));
          assert!(matches!(delimit_line(&buf[..len]), LineEnd::Bare(at) if at == pos));
        }
      }
    }
    // CR at byte 7, LF at byte 8 (straddling 8-byte chunk boundary).
    let straddle = b"0123456\r\nrest";
    assert_eq!(find_cr_or_lf(straddle), Some(7));
    assert!(matches!(
      delimit_line(straddle),
      LineEnd::Crlf {
        body: b"0123456",
        end: 9
      }
    ));
  }

  #[test]
  fn validate_field_value_matches_grammar_on_all_bytes_alignments_and_borrow_traps() {
    // Exhaustive single-byte check across all 256 byte values.
    for b in 0u8..=255 {
      assert_eq!(
        validate_field_value(&[b]),
        grammar_validate_field_value(&[b]),
        "single byte {b:#04x}"
      );
    }

    // All lengths 0..=17 with every byte value placed at every offset.
    for len in 1..=17 {
      let mut buf = [b'A'; 17];
      assert_eq!(validate_field_value(&buf[..len]), Ok(()));
      for pos in 0..len {
        for &probe in &[
          0x00u8, 0x01, 0x08, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x7E, 0x7F, 0x80, 0x81, 0xC3, 0xFE,
          0xFF,
        ] {
          buf[..len].fill(b'A');
          buf[pos] = probe;
          assert_eq!(
            validate_field_value(&buf[..len]),
            grammar_validate_field_value(&buf[..len]),
            "len={len} pos={pos} probe={probe:#04x}"
          );
        }
      }
    }

    // Explicit cross-lane borrow and HTAB / obs-text / DEL adjacency traps.
    let traps: [&[u8]; 12] = [
      b"\t\x08abcdef",
      b"\t\x00abcdef",
      b"\t\x7Fabcdef",
      b"abcdef\t\x08",
      b"\x09\x08\x09\x08\x09\x08\x09\x08",
      b"\x09\x09\x09\x09\x09\x09\x09\x09",
      b"\x80\x81\x82\x83\x84\x85\x86\x87\xFF",
      b"\x80\x00\x80\x80\x80\x80\x80\x80",
      b"\xFF\x7F\xFF\xFF\xFF\xFF\xFF\xFF",
      b"\x7F\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
      b"valid\tmiddle\twith\xC3\xA9\xFFobs-text",
      b"01234567\t89abcdef\x01trailing",
    ];
    for sample in traps {
      assert_eq!(
        validate_field_value(sample),
        grammar_validate_field_value(sample),
        "trap {sample:?}"
      );
    }
  }

  #[test]
  fn wide_simd_boundaries_match_swar_across_16_32_64_96_and_128_byte_edges() {
    let lengths = [
      0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 127, 128,
      129, 140,
    ];
    let probe_positions = [
      0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 97, 111, 112, 127, 128,
    ];
    let mut buf = [b'x'; 140];

    for len in lengths {
      buf[..len].fill(b'x');
      assert_eq!(find_byte(&buf[..len], b':'), None, "absent len={len}");
      assert_eq!(find_cr_or_lf(&buf[..len]), None, "absent crlf len={len}");
      assert_eq!(validate_field_value(&buf[..len]), Ok(()), "valid len={len}");

      let mut positions = [0usize; 24];
      let mut npos = 0usize;
      for &p in &probe_positions {
        if p < len {
          positions[npos] = p;
          npos += 1;
        }
      }
      if len >= 2 {
        positions[npos] = len - 2;
        npos += 1;
      }
      if len >= 1 {
        positions[npos] = len - 1;
        npos += 1;
      }

      for &pos in &positions[..npos] {
        // find_byte parity (single match and with later duplicate).
        buf[..len].fill(b'x');
        buf[pos] = b':';
        assert_eq!(
          find_byte(&buf[..len], b':'),
          find_byte_swar(&buf[..len], b':')
        );
        assert_eq!(find_byte(&buf[..len], b':'), Some(pos));
        if pos + 1 < len {
          buf[len - 1] = b':';
          assert_eq!(find_byte(&buf[..len], b':'), Some(pos));
        }

        // find_cr_or_lf parity: CR, LF, CRLF straddling chunk edges, and LF before CR.
        for pair in [
          (b'\r', None),
          (b'\n', None),
          (b'\r', Some(b'\n')),
          (b'\n', Some(b'\r')),
        ] {
          buf[..len].fill(b'x');
          buf[pos] = pair.0;
          if let Some(next) = pair.1
            && pos + 1 < len
          {
            buf[pos + 1] = next;
          }
          assert_eq!(
            find_cr_or_lf(&buf[..len]),
            find_cr_or_lf_swar(&buf[..len]),
            "crlf len={len} pos={pos} pair={pair:?}"
          );
          assert_eq!(find_cr_or_lf(&buf[..len]), Some(pos));
        }
      }
    }

    // All 256 byte values tested across 16B/32B/64B/96B/128B offsets and HTAB
    // co-located with invalid bytes inside the same 16B and 32B chunks.
    let mut wide = [b'M'; 132];
    for &pos in &[0usize, 15, 16, 31, 32, 63, 64, 95, 96, 111, 127, 131] {
      for b in 0u8..=255 {
        wide.fill(b'M');
        wide[pos] = b;
        assert_eq!(
          validate_field_value(&wide),
          validate_field_value_swar(&wide),
          "wide byte {b:#04x} at {pos}"
        );
      }
    }

    // HTAB in same 16B and 32B chunk with valid obs-text vs with CTL/DEL.
    for len in [24usize, 48, 96, 132] {
      let mut htab_only = [b'a'; 132];
      htab_only[1] = b'\t';
      htab_only[15] = 0x80;
      htab_only[17] = b'\t';
      htab_only[31] = 0xFF;
      if len >= 96 {
        htab_only[64] = b'\t';
        htab_only[95] = 0xC3;
      }
      assert_eq!(validate_field_value(&htab_only[..len]), Ok(()));

      // Invalid byte after HTAB in the same chunk must still report exact offset.
      let mut htab_then_bad = htab_only;
      htab_then_bad[5] = 0x08;
      assert_eq!(validate_field_value(&htab_then_bad[..len]), Err(5));

      let mut htab_then_del = htab_only;
      htab_then_del[20] = 0x7F;
      assert_eq!(validate_field_value(&htab_then_del[..len]), Err(20));

      if len >= 128 {
        let mut late_bad = htab_only;
        late_bad[100] = b'\t';
        late_bad[110] = 0x00;
        assert_eq!(validate_field_value(&late_bad[..len]), Err(110));
      }
    }

    // Request-line delimiter at lanes 14..=15 and HTAB in the 16-byte overlap
    // window before a tail error.
    assert_eq!(
      find_cr_or_lf(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"),
      Some(14)
    );
    let mut overlap_16 = [b'x'; 24];
    overlap_16[10] = b'\t';
    assert_eq!(validate_field_value(&overlap_16), Ok(()));
    overlap_16[22] = 0x7F;
    assert_eq!(validate_field_value(&overlap_16), Err(22));

    // Exercise the 32-byte SIMD kernels (including overlapping `last_chunk::<32>()`
    // tails and HTAB in the overlap window) directly on every little-endian
    // platform even when the host compiles with a 16-byte baseline.
    #[cfg(all(feature = "simd", target_endian = "little"))]
    {
      for len in [32usize, 33, 47, 48, 63, 64, 65, 95, 96, 97, 128, 132] {
        buf[..len].fill(b'x');
        assert_eq!(simd::find_byte_wide(&buf[..len], b':'), None);
        assert_eq!(simd::find_cr_or_lf_wide(&buf[..len]), None);
        assert_eq!(simd::validate_field_value_wide(&buf[..len]), Ok(()));

        for &pos in &[0usize, 15, 16, 31, 32, len - 2, len - 1] {
          if pos >= len {
            continue;
          }
          buf[..len].fill(b'x');
          buf[pos] = b':';
          assert_eq!(simd::find_byte_wide(&buf[..len], b':'), Some(pos));

          buf[..len].fill(b'x');
          buf[pos] = b'\n';
          assert_eq!(simd::find_cr_or_lf_wide(&buf[..len]), Some(pos));

          buf[..len].fill(b'x');
          buf[pos] = 0x08;
          assert_eq!(simd::validate_field_value_wide(&buf[..len]), Err(pos));
        }

        buf[..len].fill(b'x');
        buf[len - 20] = b'\t';
        assert_eq!(simd::validate_field_value_wide(&buf[..len]), Ok(()));
        buf[len - 1] = 0x7F;
        assert_eq!(simd::validate_field_value_wide(&buf[..len]), Err(len - 1));
      }
    }
  }
}
