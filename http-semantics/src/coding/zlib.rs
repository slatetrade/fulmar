//! RFC 1950 zlib framing helpers: 2-byte header validation, pure-safe
//! `no_std` Adler-32 checksum, and incremental 4-byte trailer parser.
//!
//! Handling the 2-byte zlib header and 4-byte big-endian `ADLER32` trailer
//! outside `miniz_oxide` keeps RFC 1950 framing bytes strictly out of the
//! DEFLATE payload byte counter used for `max_expansion_ratio`, and places
//! Adler-32 verification under the crate's panic-free lint wall and fat-LTO
//! `no-panic` proof.

use core::fmt;

use super::decompress::DecompressError;

/// Largest prime smaller than 65536 (RFC 1950 §2.2 / §8.2).
const ADLER_MOD: u32 = 65_521;

/// Maximum input bytes accumulated before modulo reduction without overflowing
/// `u32` (RFC 1950 §9: `65520 + 65520*5552 + 255*5552*5553/2 < 2^32`).
const ADLER_NMAX: usize = 5_552;

/// Length of the RFC 1950 §2.2 big-endian `ADLER32` trailer in bytes.
const ZLIB_TRAILER_LEN: usize = 4;

/// Validates a 2-byte RFC 1950 §2.2/§2.3 zlib header (`CMF`, `FLG`).
///
/// RFC 1950 §2.2 specifies: "CM = 8 denotes the `deflate` compression method
/// with a window size up to 32K." And: "Values of CINFO above 7 are not
/// allowed in this version of the specification." And: "The FCHECK value must
/// be such that CMF and FLG, when viewed as a 16-bit unsigned integer stored in
/// MSB order (CMF*256 + FLG), is a multiple of 31."
///
/// RFC 1950 §2.3 adds: "When the other format does not use the preset
/// dictionary feature, a compliant decompressor must reject any stream in which
/// the FDICT flag is set."
#[inline]
pub(crate) const fn is_valid_zlib_header(cmf: u8, flg: u8) -> bool {
  let cm_ok = (cmf & 0x0F) == 8;
  let cinfo_ok = cmf.wrapping_shr(4) <= 7;
  let fdict_clear = (flg & 0x20) == 0;
  let fcheck_ok = matches!(u16::from_be_bytes([cmf, flg]).checked_rem(31), Some(0));
  cm_ok && cinfo_ok && fdict_clear && fcheck_ok
}

/// Incremental pure-safe RFC 1950 §2.2 Adler-32 checksum accumulator.
///
/// RFC 1950 §2.2 defines: "Adler-32 is composed of two sums accumulated per
/// byte: s1 is the sum of all bytes, s2 is the sum of all s1 values. Both sums
/// are done modulo 65521. s1 is initialized to 1, s2 to zero."
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Adler32 {
  s1: u32,
  s2: u32,
}

impl Adler32 {
  /// Creates a new Adler-32 accumulator initialized to `s1 = 1, s2 = 0`.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self { s1: 1, s2: 0 }
  }

  /// Feeds uncompressed `bytes` into the running Adler-32 checksum.
  #[inline]
  pub(crate) fn update(&mut self, bytes: &[u8]) {
    let mut s1 = self.s1;
    let mut s2 = self.s2;
    let (chunks, remainder) = bytes.as_chunks::<ADLER_NMAX>();
    for chunk in chunks {
      for &byte in chunk {
        s1 = s1.wrapping_add(u32::from(byte));
        s2 = s2.wrapping_add(s1);
      }
      s1 = s1.checked_rem(ADLER_MOD).unwrap_or(0);
      s2 = s2.checked_rem(ADLER_MOD).unwrap_or(0);
    }
    if !remainder.is_empty() {
      for &byte in remainder {
        s1 = s1.wrapping_add(u32::from(byte));
        s2 = s2.wrapping_add(s1);
      }
      s1 = s1.checked_rem(ADLER_MOD).unwrap_or(0);
      s2 = s2.checked_rem(ADLER_MOD).unwrap_or(0);
    }
    self.s1 = s1;
    self.s2 = s2;
  }

  /// Returns the finalized 32-bit Adler-32 checksum (`s2 * 65536 + s1`).
  #[inline]
  pub(crate) const fn finalize(&self) -> u32 {
    self.s2.wrapping_shl(16) | self.s1
  }
}

/// Progress of [`ZlibTrailerParser::feed`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum ZlibTrailerStep {
  /// Fewer than 4 trailer octets collected so far; carries input bytes
  /// consumed.
  NeedsInput(usize),
  /// All 4 trailer octets collected and verified against `ADLER32`; carries
  /// input bytes consumed.
  Complete(usize),
}

/// Incremental RFC 1950 §2.2 4-byte big-endian `ADLER32` trailer parser.
#[derive(Copy, Clone)]
pub(crate) struct ZlibTrailerParser {
  buf: [u8; ZLIB_TRAILER_LEN],
  pos: u8,
}

impl fmt::Debug for ZlibTrailerParser {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ZlibTrailerParser")
      .field("bytes_read", &self.pos)
      .finish_non_exhaustive()
  }
}

impl ZlibTrailerParser {
  /// Creates an empty 4-byte zlib trailer parser.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      buf: [0; ZLIB_TRAILER_LEN],
      pos: 0,
    }
  }

  /// Feeds bytes into the 4-byte big-endian `ADLER32` accumulator and verifies
  /// it against `expected_adler32` once complete.
  pub(crate) fn feed(
    &mut self,
    input: &[u8],
    expected_adler32: u32,
  ) -> Result<ZlibTrailerStep, DecompressError> {
    let need = ZLIB_TRAILER_LEN.saturating_sub(usize::from(self.pos));
    let take = input.len().min(need);
    let start = usize::from(self.pos);
    let end = start.saturating_add(take);
    if let (Some(dst), Some(src)) = (self.buf.get_mut(start..end), input.get(..take)) {
      dst.copy_from_slice(src);
    }
    let taken_u8 = u8::try_from(take).unwrap_or(u8::MAX);
    self.pos = self.pos.saturating_add(taken_u8);

    if usize::from(self.pos) < ZLIB_TRAILER_LEN {
      return Ok(ZlibTrailerStep::NeedsInput(take));
    }

    if u32::from_be_bytes(self.buf) != expected_adler32 {
      return Err(DecompressError::ChecksumMismatch);
    }
    Ok(ZlibTrailerStep::Complete(take))
  }
}
