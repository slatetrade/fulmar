//! 64-bit SWAR / SIMD scanners and lookup tables for HTTP/1.1 head and
//! chunked-body parsing.
//!
//! Low-level pointer-walk SWAR primitives live in `head::unchecked`; this
//! module owns the lookup tables, SIMD tier dispatch (`memspan`), and
//! case-insensitive key-field comparisons.

use super::unchecked;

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

/// Returns `true` iff `b` is a literal RFC 3986 `reg-name` byte
/// (`unreserved / sub-delims`, excluding `%` so percent-encoded hosts fall
/// back to the full validator).
const fn is_reg_name_fast_byte(b: u8) -> bool {
  b.is_ascii_alphanumeric()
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

/// Returns `true` iff `b` is a literal RFC 3986 `query` byte
/// (`pchar / "/" / "?"`, excluding `%` so percent-encoded targets fall back to
/// the full validator).
///
/// Every byte after the leading `/` of an origin-form request-target without
/// `%` is valid iff every byte belongs to this set: bytes before the first `?`
/// are `PATH` (a subset of `QUERY`), and the first `?` transitions to `QUERY`.
pub(super) const fn is_origin_fast_byte(b: u8) -> bool {
  is_reg_name_fast_byte(b) || matches!(b, b':' | b'@' | b'/' | b'?')
}

/// Builds a 256-entry `[bool; 256]` lookup table from a `const fn(u8) -> bool`.
macro_rules! build_byte_lut {
  ($pred:ident, $($hi:expr),* $(,)?) => {[
    $(
      $pred($hi | 0x0),
      $pred($hi | 0x1),
      $pred($hi | 0x2),
      $pred($hi | 0x3),
      $pred($hi | 0x4),
      $pred($hi | 0x5),
      $pred($hi | 0x6),
      $pred($hi | 0x7),
      $pred($hi | 0x8),
      $pred($hi | 0x9),
      $pred($hi | 0xA),
      $pred($hi | 0xB),
      $pred($hi | 0xC),
      $pred($hi | 0xD),
      $pred($hi | 0xE),
      $pred($hi | 0xF),
    )*
  ]};
}

/// 256-byte lookup table for literal RFC 3986 `reg-name` bytes.
const REG_NAME_LUT: [bool; 256] = build_byte_lut!(
  is_reg_name_fast_byte,
  0x00,
  0x10,
  0x20,
  0x30,
  0x40,
  0x50,
  0x60,
  0x70,
  0x80,
  0x90,
  0xA0,
  0xB0,
  0xC0,
  0xD0,
  0xE0,
  0xF0,
);

/// 256-byte lookup table for literal RFC 3986 `origin-form` tail bytes.
pub(super) const ORIGIN_FAST_LUT: [bool; 256] = build_byte_lut!(
  is_origin_fast_byte,
  0x00,
  0x10,
  0x20,
  0x30,
  0x40,
  0x50,
  0x60,
  0x70,
  0x80,
  0x90,
  0xA0,
  0xB0,
  0xC0,
  0xD0,
  0xE0,
  0xF0,
);

/// Fast lookup in [`REG_NAME_LUT`].
#[inline(always)]
fn is_reg_name_lut(b: u8) -> bool {
  REG_NAME_LUT.get(usize::from(b)).copied().unwrap_or(false)
}

/// Returns `true` if `bytes` is a provably valid RFC 9112 §3.2.1 `origin-form`
/// request-target with no `%`-escapes. Returns `false` for invalid targets AND
/// for valid targets containing `%XX` escapes (callers fall back to
/// `is_valid_path_and_query`).
#[inline(always)]
pub(crate) fn is_origin_fast_bytes(bytes: &[u8]) -> bool {
  matches!(
    unchecked::scan_strict_origin_fast(bytes),
    unchecked::StrictOriginScan::Complete(_)
  )
}

/// Returns `true` if `bytes` is a provably valid non-empty RFC 3986 §3.2.2
/// `reg-name [":" *DIGIT]` authority with no `%`-escapes or IP-literals.
/// Returns `false` for empty/invalid inputs AND for IPv6 or `%XX` authorities
/// (callers fall back to `is_valid_authority`).
#[inline]
pub(crate) fn is_simple_host_authority(bytes: &[u8]) -> bool {
  if bytes.is_empty() {
    return false;
  }
  let (quads, rem) = bytes.as_chunks::<4>();
  let mut pos = 0usize;
  for &[a, b, c, d] in quads {
    if !(is_reg_name_lut(a) & is_reg_name_lut(b) & is_reg_name_lut(c) & is_reg_name_lut(d)) {
      let stop = if !is_reg_name_lut(a) {
        pos
      } else if !is_reg_name_lut(b) {
        pos.wrapping_add(1)
      } else if !is_reg_name_lut(c) {
        pos.wrapping_add(2)
      } else {
        pos.wrapping_add(3)
      };
      return stop > 0
        && bytes.get(stop) == Some(&b':')
        && bytes
          .get(stop.wrapping_add(1)..)
          .is_some_and(|port| port.iter().all(u8::is_ascii_digit));
    }
    pos = pos.wrapping_add(4);
  }
  for &b in rem {
    if !is_reg_name_lut(b) {
      return pos > 0
        && b == b':'
        && bytes
          .get(pos.wrapping_add(1)..)
          .is_some_and(|port| port.iter().all(u8::is_ascii_digit));
    }
    pos = pos.wrapping_add(1);
  }
  true
}

/// Skips leading RFC 9110 §5.6.3 OWS (SP/HTAB) and returns `(skipped, rest)`
/// with a leaf-inline fast path for the overwhelmingly common 0- or 1-space
/// prefix, avoiding a second slice bounds check in callers.
///
/// Kept 100% leaf-inline (no `#[inline(never)]` helper call) so hot SIMD head
/// scanning loops retain full register allocation and vector hoisting without
/// caller-saved spills.
#[inline(always)]
pub(crate) fn split_ows_fast(bytes: &[u8]) -> (usize, &[u8]) {
  let Some((&first, after_first)) = bytes.split_first() else {
    return (0, bytes);
  };
  if first != b' ' && first != b'\t' {
    return (0, bytes);
  }
  if first == b' ' {
    match after_first.first() {
      Some(&b) if b != b' ' && b != b'\t' => return (1, after_first),
      None => return (1, after_first),
      _ => {}
    }
  }
  let mut i = 1usize;
  while let Some(&b) = bytes.get(i) {
    if b != b' ' && b != b'\t' {
      break;
    }
    i = i.wrapping_add(1);
  }
  (i, bytes.get(i..).unwrap_or_default())
}

/// Trims leading and trailing RFC 9110 §5.6.3 OWS (SP/HTAB) inline with a fast
/// path for the common 0/1 leading space and 0 trailing spaces.
#[inline(always)]
pub(crate) fn trim_ows_fast(bytes: &[u8]) -> &[u8] {
  let (_, mut trimmed) = split_ows_fast(bytes);
  if matches!(trimmed.last(), Some(b' ' | b'\t')) {
    while let Some((&b, init)) = trimmed.split_last() {
      if b != b' ' && b != b'\t' {
        break;
      }
      trimmed = init;
    }
  }
  trimmed
}

/// Fast ASCII case-insensitive equality against `"te"` (exact 2 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_te(bytes: &[u8]) -> bool {
  bytes.len() == 2
    && bytes
      .first_chunk::<2>()
      .is_some_and(|c| (u16::from_le_bytes(*c) | 0x2020) == u16::from_le_bytes(*b"te"))
}

/// Fast ASCII case-insensitive equality against `"host"` (exact 4 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_host(bytes: &[u8]) -> bool {
  bytes.len() == 4
    && bytes
      .first_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"host"))
}

/// Fast ASCII case-insensitive equality against `"close"` (exact 5 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_close(bytes: &[u8]) -> bool {
  bytes.len() == 5
    && bytes
      .first_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"clos"))
    && bytes.get(4).is_some_and(|&b| (b | 0x20) == b'e')
}

/// Fast ASCII case-insensitive equality against `"expect"` (exact 6 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_expect(bytes: &[u8]) -> bool {
  bytes.len() == 6
    && bytes
      .first_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"expe"))
    && bytes
      .last_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"pect"))
}

/// Fast ASCII case-insensitive equality against `"upgrade"` (exact 7 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_upgrade(bytes: &[u8]) -> bool {
  bytes.len() == 7
    && bytes
      .first_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"upgr"))
    && bytes
      .last_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"rade"))
}

/// Fast ASCII case-insensitive equality against `"connection"` (exact 10 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_connection(bytes: &[u8]) -> bool {
  bytes.len() == 10
    && bytes.first_chunk::<8>().is_some_and(|c| {
      (u64::from_le_bytes(*c) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"connecti")
    })
    && bytes
      .last_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"tion"))
}

/// Fast ASCII case-insensitive equality against `"keep-alive"` (exact 10 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_keep_alive(bytes: &[u8]) -> bool {
  const HEAD_MASK: u64 = u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20]);
  bytes.len() == 10
    && bytes
      .first_chunk::<8>()
      .is_some_and(|c| (u64::from_le_bytes(*c) | HEAD_MASK) == u64::from_le_bytes(*b"keep-ali"))
    && bytes
      .last_chunk::<4>()
      .is_some_and(|c| (u32::from_le_bytes(*c) | 0x2020_2020) == u32::from_le_bytes(*b"live"))
}

/// Fast ASCII case-insensitive equality against `"content-length"` (exact 14 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_content_length(bytes: &[u8]) -> bool {
  const HEAD_MASK: u64 = u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00]);
  const TAIL_MASK: u64 = u64::from_le_bytes([0x20, 0x00, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20]);
  bytes.len() == 14
    && bytes
      .first_chunk::<8>()
      .is_some_and(|c| (u64::from_le_bytes(*c) | HEAD_MASK) == u64::from_le_bytes(*b"content-"))
    && bytes
      .last_chunk::<8>()
      .is_some_and(|c| (u64::from_le_bytes(*c) | TAIL_MASK) == u64::from_le_bytes(*b"t-length"))
}

/// Fast ASCII case-insensitive equality against `"transfer-encoding"` (exact 17 bytes).
#[inline(always)]
pub(crate) fn eq_ascii_transfer_encoding(bytes: &[u8]) -> bool {
  bytes.len() == 17
    && bytes.first_chunk::<8>().is_some_and(|c| {
      (u64::from_le_bytes(*c) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"transfer")
    })
    && bytes.get(8) == Some(&b'-')
    && bytes.last_chunk::<8>().is_some_and(|c| {
      (u64::from_le_bytes(*c) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"encoding")
    })
}

/// Hoisted SIMD dispatch tier (`memspan::Tier` when `feature = "memspan"` is
/// enabled; zero-sized token otherwise).
#[derive(Copy, Clone)]
pub(crate) struct Tier {
  /// Active `memspan` tier captured once outside a hot scan loop.
  #[cfg(feature = "memspan")]
  inner: memspan::Tier,
}

impl Tier {
  /// Captures the active SIMD dispatch tier once outside a hot loop.
  #[inline]
  pub(crate) fn current() -> Self {
    Self {
      #[cfg(feature = "memspan")]
      inner: memspan::Tier::current(),
    }
  }
}

/// Entered SIMD scanner interface for multi-line head loops.
///
/// Under `feature = "memspan"`, [`dispatch`] enters the active SIMD tier once
/// and passes a zero-sized proof token whose methods inline straight into the
/// caller's loop with zero per-line tier branching or cross-feature calls.
/// Without `feature = "memspan"`, [`dispatch`] passes a zero-sized SWAR token.
pub(crate) trait Scan: Copy {
  /// Finds the first occurrence of `needle` in `bytes`.
  fn find_byte(self, bytes: &[u8], needle: u8) -> Option<usize>;

  /// Finds the first `b':'`, `b'\r'`, or `b'\n'` byte in `bytes`.
  fn find_colon_or_eol(self, bytes: &[u8]) -> Option<usize>;

  /// Finds the first `b'\r'` or `b'\n'` byte in `bytes`.
  fn find_cr_or_lf(self, bytes: &[u8]) -> Option<usize>;

  /// Returns the leading run length of RFC 9110 §5.6.2 `tchar` bytes in
  /// `bytes`.
  fn skip_tchar(self, bytes: &[u8]) -> usize;

  /// Returns the leading run length of RFC 9110 §5.5 field-value content bytes
  /// (`HTAB / SP / VCHAR / obs-text`, stopping at `\r`, `\n`, CTL, or DEL).
  fn skip_field_content(self, bytes: &[u8]) -> usize;

  /// Unpeeled continuation of [`skip_field_content`](Self::skip_field_content)
  /// for field values already proven longer than the short-value prefix.
  fn skip_field_content_long(self, bytes: &[u8]) -> usize;

  /// Validates every byte in `bytes` as RFC 9110 §5.5 field-value content.
  fn validate_field_value(self, bytes: &[u8]) -> Result<(), usize>;

  /// Returns the offset of the first non-`tchar` byte in `bytes`.
  fn first_non_token_byte(self, bytes: &[u8]) -> Option<usize>;

  /// Offset just past the `token` starting at `at`, or `None` when none starts
  /// there.
  fn token_end_fast(self, bytes: &[u8], at: usize) -> Option<usize>;

  /// Skips RFC 9110 §5.6.3 `OWS` (SP and HTAB) starting at `at`.
  fn skip_ows(self, bytes: &[u8], at: usize) -> usize;
}

/// A computation run inside one dispatched [`Scan`] region via [`dispatch`].
pub(crate) trait WithScan {
  /// Value produced by [`call`](Self::call).
  type Output;

  /// Runs this computation using `scan`.
  fn call<S: Scan>(self, scan: S) -> Self::Output;
}

/// Pure-safe 64-bit SWAR scanner used when `feature = "memspan"` is off, and
/// directly for short heads (`< 192 B`) via [`dispatch_swar`].
#[derive(Copy, Clone)]
struct SwarScan;

impl Scan for SwarScan {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_byte(self, bytes: &[u8], needle: u8) -> Option<usize> {
    find_byte_swar(bytes, needle)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_colon_or_eol(self, bytes: &[u8]) -> Option<usize> {
    find_colon_or_eol_swar(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_cr_or_lf(self, bytes: &[u8]) -> Option<usize> {
    find_cr_or_lf_swar(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_tchar(self, bytes: &[u8]) -> usize {
    first_non_token_byte_unrolled(bytes).unwrap_or(bytes.len())
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_field_content(self, bytes: &[u8]) -> usize {
    skip_field_content_swar(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_field_content_long(self, bytes: &[u8]) -> usize {
    skip_field_content_swar(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_field_value(self, bytes: &[u8]) -> Result<(), usize> {
    validate_field_value_swar(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn first_non_token_byte(self, bytes: &[u8]) -> Option<usize> {
    first_non_token_byte_unrolled(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn token_end_fast(self, bytes: &[u8], at: usize) -> Option<usize> {
    let rest = bytes.get(at..)?;
    let run = first_non_token_byte(rest).unwrap_or(rest.len());
    if run == 0 {
      None
    } else {
      Some(at.saturating_add(run))
    }
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_ows(self, bytes: &[u8], at: usize) -> usize {
    let Some(rest) = bytes.get(at..) else {
      return at;
    };
    let skipped = rest
      .iter()
      .position(|&b| b != b' ' && b != b'\t')
      .unwrap_or(rest.len());
    at.saturating_add(skipped)
  }
}

/// Adapter exposing a dispatched `memspan` scanner through [`Scan`].
#[cfg(feature = "memspan")]
#[derive(Copy, Clone)]
struct MemspanScan<S>(S);

#[cfg(feature = "memspan")]
impl<S: memspan::Scanner> Scan for MemspanScan<S> {
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_byte(self, bytes: &[u8], needle: u8) -> Option<usize> {
    if self.0.kind() != memspan::TierKind::Avx2 {
      let Some((prefix, tail)) = bytes.split_first_chunk::<FIND_BYTE_PEEL>() else {
        return find_byte_swar(bytes, needle);
      };
      if let Some(pos) = find_byte_swar(prefix, needle) {
        return Some(pos);
      }
      let pos = if tail.len() < MEMSPAN_SCAN_MIN {
        find_byte_swar(tail, needle)?
      } else {
        self.0.skip_until(tail, needle)?
      };
      return Some(FIND_BYTE_PEEL.wrapping_add(pos));
    }
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_byte_swar(bytes, needle);
    }
    self.0.skip_until(bytes, needle)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_colon_or_eol(self, bytes: &[u8]) -> Option<usize> {
    if self.0.kind() != memspan::TierKind::Avx2 {
      let Some((prefix, tail)) = bytes.split_first_chunk::<FIND_BYTE_PEEL>() else {
        return find_colon_or_eol_swar(bytes);
      };
      if let Some(pos) = find_colon_or_eol_swar(prefix) {
        return Some(pos);
      }
      let pos = if tail.len() < MEMSPAN_SCAN_MIN {
        find_colon_or_eol_swar(tail)?
      } else {
        self.0.skip_until(tail, *b":\r\n")?
      };
      return Some(FIND_BYTE_PEEL.wrapping_add(pos));
    }
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_colon_or_eol_swar(bytes);
    }
    self.0.skip_until(bytes, *b":\r\n")
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn find_cr_or_lf(self, bytes: &[u8]) -> Option<usize> {
    if self.0.kind() == memspan::TierKind::Neon {
      let Some((prefix, tail)) = bytes.split_first_chunk::<NEON_FIND_EOL_PEEL>() else {
        return find_cr_or_lf_swar(bytes);
      };
      if let Some(pos) = find_cr_or_lf_swar(prefix) {
        return Some(pos);
      }
      let pos = if tail.len() < MEMSPAN_SCAN_MIN {
        find_cr_or_lf_swar(tail)?
      } else {
        self.0.skip_until(tail, *b"\r\n")?
      };
      return Some(NEON_FIND_EOL_PEEL.wrapping_add(pos));
    }
    if self.0.kind() == memspan::TierKind::Avx512 && bytes.len() < 64 {
      return find_cr_or_lf_swar(bytes);
    }
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_cr_or_lf_swar(bytes);
    }
    self.0.skip_until(bytes, *b"\r\n")
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_tchar(self, bytes: &[u8]) -> usize {
    // Typical HTTP header names are 4–16 bytes, where peeling `TCHAR_LUT_PEEL`
    // bytes through the 4× `TCHAR_LUT` loop avoids vector load/mask setup on
    // every tier (AVX-512, AVX2, NEON, SSE2, scalar) while handing long tokens
    // straight to `memspan::Scanner::skip_tchar`.
    let Some((prefix, tail)) = bytes.split_first_chunk::<TCHAR_LUT_PEEL>() else {
      return first_non_token_byte_unrolled(bytes).unwrap_or(bytes.len());
    };
    if let Some(stop) = first_non_token_byte_unrolled(prefix) {
      return stop;
    }
    let tail_run = if tail.len() < MEMSPAN_SCAN_MIN {
      first_non_token_byte_unrolled(tail).unwrap_or(tail.len())
    } else {
      self.0.skip_tchar(tail)
    };
    TCHAR_LUT_PEEL.wrapping_add(tail_run)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_field_content(self, bytes: &[u8]) -> usize {
    if self.0.kind() == memspan::TierKind::Avx512 {
      // Undelimited strict-head value scans pass the entire remaining head
      // buffer (`>= 64 B`) while most values end at `\r\n` within 64 bytes.
      // Peel 64 bytes in 64-bit SWAR to skip ZMM load/mask setup on typical
      // values, while handing long values (`Authorization`, `Cookie`) straight
      // to 64-byte AVX-512.
      let Some((prefix, tail)) = bytes.split_first_chunk::<AVX512_FIELD_CONTENT_PEEL>() else {
        return skip_field_content_swar(bytes);
      };
      let head_run = skip_field_content_swar(prefix);
      if head_run < AVX512_FIELD_CONTENT_PEEL {
        return head_run;
      }
      let tail_run = if tail.len() < MEMSPAN_SCAN_MIN {
        skip_field_content_swar(tail)
      } else {
        self.0.skip_field_content(tail)
      };
      return AVX512_FIELD_CONTENT_PEEL.wrapping_add(tail_run);
    }
    // Peel 32 bytes in 64-bit SWAR on AVX2, NEON, and baseline tiers so short
    // `< 32 B` header values (`Host`, `Connection`, `Content-Length`, `Date`)
    // finish inline while long values enter SIMD cleanly.
    let Some((prefix, tail)) = bytes.split_first_chunk::<FIELD_CONTENT_PEEL>() else {
      return skip_field_content_swar(bytes);
    };
    let head_run = skip_field_content_swar(prefix);
    if head_run < FIELD_CONTENT_PEEL {
      return head_run;
    }
    let tail_run = if tail.len() < MEMSPAN_SCAN_MIN {
      skip_field_content_swar(tail)
    } else {
      self.0.skip_field_content(tail)
    };
    FIELD_CONTENT_PEEL.wrapping_add(tail_run)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_field_content_long(self, bytes: &[u8]) -> usize {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return skip_field_content_swar(bytes);
    }
    self.0.skip_field_content(bytes)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn validate_field_value(self, bytes: &[u8]) -> Result<(), usize> {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return validate_field_value_swar(bytes);
    }
    let valid = self.0.skip_field_content(bytes);
    if valid == bytes.len() {
      Ok(())
    } else {
      Err(valid)
    }
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn first_non_token_byte(self, bytes: &[u8]) -> Option<usize> {
    let run = self.skip_tchar(bytes);
    (run < bytes.len()).then_some(run)
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn token_end_fast(self, bytes: &[u8], at: usize) -> Option<usize> {
    let rest = bytes.get(at..)?;
    let run = self.skip_tchar(rest);
    if run == 0 {
      None
    } else {
      Some(at.saturating_add(run))
    }
  }

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn skip_ows(self, bytes: &[u8], at: usize) -> usize {
    let Some(rest) = bytes.get(at..) else {
      return at;
    };
    let skipped = match rest {
      [] => 0,
      [b, ..] if *b != b' ' && *b != b'\t' => 0,
      [_] => 1,
      [_, b, ..] if *b != b' ' && *b != b'\t' => 1,
      _ if rest.len() < MEMSPAN_SCAN_MIN => rest
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(rest.len()),
      _ => self.0.skip_while(rest, *b" \t"),
    };
    at.saturating_add(skipped)
  }
}

/// Bridges a [`WithScan`] computation onto `memspan` tier dispatch.
#[cfg(feature = "memspan")]
struct Bridge<F>(F);

#[cfg(feature = "memspan")]
impl<F: WithScan> memspan::WithTier for Bridge<F> {
  type Output = F::Output;

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn call<S: memspan::Scanner>(self, scan: S) -> Self::Output {
    self.0.call(MemspanScan(scan))
  }
}

/// Enters the active SIMD region once and runs `f` with a zero-sized [`Scan`].
#[cfg_attr(not(debug_assertions), inline(always))]
pub(crate) fn dispatch<F: WithScan>(f: F) -> F::Output {
  #[cfg(feature = "memspan")]
  {
    memspan::Tier::current().dispatch(Bridge(f))
  }
  #[cfg(not(feature = "memspan"))]
  {
    f.call(SwarScan)
  }
}

/// Enters `tier`'s SIMD region once and runs `f` with a zero-sized [`Scan`].
#[cfg_attr(not(debug_assertions), inline(always))]
pub(crate) fn dispatch_with<F: WithScan>(tier: Tier, f: F) -> F::Output {
  #[cfg(feature = "memspan")]
  {
    tier.inner.dispatch(Bridge(f))
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    f.call(SwarScan)
  }
}

/// Runs `f` directly on the zero-sized pure 64-bit SWAR scanner with no
/// `memspan` tier wrapper, for very short heads (`< 192 B`) where every line
/// finishes inside a few SWAR words.
#[cfg_attr(not(debug_assertions), inline(always))]
pub(crate) fn dispatch_swar<F: WithScan>(f: F) -> F::Output {
  f.call(SwarScan)
}

/// Runs `f` inside the compile-time baseline SIMD region with zero runtime
/// tier detection or cross-feature transitions, for tiny heads and 1–2 header
/// slices.
#[cfg_attr(not(debug_assertions), inline(always))]
pub(crate) fn dispatch_baseline<F: WithScan>(f: F) -> F::Output {
  #[cfg(feature = "memspan")]
  {
    memspan::Tier::baseline().dispatch(Bridge(f))
  }
  #[cfg(not(feature = "memspan"))]
  {
    f.call(SwarScan)
  }
}

/// Finds the first occurrence of `needle` in `bytes` using 64-bit SWAR.
#[inline(always)]
pub(crate) fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
  unchecked::find_byte_swar_fast(bytes, needle)
}

/// Minimum slice length before byte, CR/LF, token, and field-value scans enter
/// `memspan` SIMD instead of 64-bit SWAR / unrolled LUT.
#[cfg(feature = "memspan")]
const MEMSPAN_SCAN_MIN: usize = 16;

/// Leading bytes peeled through 64-bit SWAR before `Avx512` strict-head value
/// scans enter `memspan::Scanner::skip_field_content`, keeping typical `< 64 B`
/// header values out of 64-byte ZMM load/mask setup while preserving full
/// AVX-512 throughput on long values (`Authorization`, `Cookie`).
#[cfg(feature = "memspan")]
const AVX512_FIELD_CONTENT_PEEL: usize = 64;

/// Leading bytes peeled through 64-bit SWAR before non-AVX-512 strict-head
/// value scans enter `memspan::Scanner::skip_field_content`, keeping short
/// `< 32 B` header values out of SIMD setup while retaining full vector
/// throughput on long values.
#[cfg(feature = "memspan")]
const FIELD_CONTENT_PEEL: usize = 32;

/// Leading bytes peeled through the 4× `TCHAR_LUT` scanner before entering
/// `memspan::Scanner::skip_tchar`.
#[cfg(feature = "memspan")]
const TCHAR_LUT_PEEL: usize = 32;

/// Leading bytes peeled through 64-bit SWAR before entering `skip_until` for
/// single-byte searches (`:` in header lines and `SP` in start lines) on
/// non-AVX2 tiers (NEON, AVX-512, SSE2, scalar).
#[cfg(feature = "memspan")]
const FIND_BYTE_PEEL: usize = 32;

/// Leading bytes peeled through 64-bit SWAR before entering NEON `skip_until`
/// for `\r`/`\n` line delimitation, keeping typical 20–48 B HTTP header lines
/// out of NEON's speculative 64-byte 4×-quad loop while retaining full NEON
/// throughput on long header values.
#[cfg(feature = "memspan")]
const NEON_FIND_EOL_PEEL: usize = 48;

/// Prefix bytes scanned inline at the compile-time baseline tier in standalone
/// [`find_byte`] before handing a longer miss to the wider runtime tier.
#[cfg(feature = "memspan")]
const MEMSPAN_BASELINE_WINDOW: usize = 256;

/// Inline compile-time baseline single-byte search for standalone [`find_byte`].
#[cfg(feature = "memspan")]
struct FindByteBaseline<'a> {
  bytes: &'a [u8],
  needle: u8,
}

#[cfg(feature = "memspan")]
impl memspan::WithTier for FindByteBaseline<'_> {
  type Output = Option<usize>;

  #[inline(always)]
  fn call<S: memspan::Scanner>(self, scan: S) -> Option<usize> {
    scan.skip_until(self.bytes, self.needle)
  }
}

/// Outlined single-byte tail search resolving the runtime dispatch tier lazily
/// when a standalone [`find_byte`] scan misses in its baseline prefix.
#[cfg(feature = "memspan")]
#[cold]
#[inline(never)]
fn find_byte_wide_current(bytes: &[u8], needle: u8) -> Option<usize> {
  memspan::skip_until_with(memspan::Tier::current(), bytes, needle)
}

/// Finds the first occurrence of `needle` in `bytes`.
///
/// Under `feature = "memspan"`, slices of at least `MEMSPAN_SCAN_MIN` bytes
/// scan inline at the compile-time baseline tier up to
/// `MEMSPAN_BASELINE_WINDOW` bytes and resolve the runtime dispatch tier
/// lazily only if a longer slice misses in its prefix. On NEON baselines, the
/// first `NEON_FIND_BYTE_PEEL` bytes are peeled in 64-bit SWAR to avoid
/// NEON-to-GPR latency on short field-name `:` and start-line `SP` searches.
#[inline]
pub(crate) fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
  #[cfg(feature = "memspan")]
  {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_byte_swar(bytes, needle);
    }
    let baseline = memspan::Tier::baseline();
    if baseline.kind() == memspan::TierKind::Neon {
      let Some((prefix, tail)) = bytes.split_first_chunk::<FIND_BYTE_PEEL>() else {
        return find_byte_swar(bytes, needle);
      };
      if let Some(pos) = find_byte_swar(prefix, needle) {
        return Some(pos);
      }
      if tail.len() < MEMSPAN_SCAN_MIN {
        return find_byte_swar(tail, needle).map(|pos| FIND_BYTE_PEEL.wrapping_add(pos));
      }
      return baseline
        .dispatch(FindByteBaseline {
          bytes: tail,
          needle,
        })
        .map(|pos| FIND_BYTE_PEEL.wrapping_add(pos));
    }
    if bytes.len() > MEMSPAN_BASELINE_WINDOW {
      let (head, tail) = bytes
        .split_at_checked(MEMSPAN_BASELINE_WINDOW)
        .unwrap_or((bytes, &[]));
      if let Some(pos) = baseline.dispatch(FindByteBaseline {
        bytes: head,
        needle,
      }) {
        return Some(pos);
      }
      if !tail.is_empty() {
        return find_byte_wide_current(tail, needle).map(|pos| head.len().wrapping_add(pos));
      }
      return None;
    }
    baseline.dispatch(FindByteBaseline { bytes, needle })
  }
  #[cfg(not(feature = "memspan"))]
  {
    find_byte_swar(bytes, needle)
  }
}

/// Finds the first `b':'`, `b'\r'`, or `b'\n'` byte in `bytes` using 64-bit
/// SWAR.
#[inline(always)]
fn find_colon_or_eol_swar(bytes: &[u8]) -> Option<usize> {
  unchecked::find_colon_or_eol_swar_fast(bytes)
}

/// Finds the first `b'\r'` or `b'\n'` byte in `bytes` using 64-bit SWAR.
#[inline(always)]
fn find_cr_or_lf_swar(bytes: &[u8]) -> Option<usize> {
  unchecked::find_cr_or_lf_swar_fast(bytes)
}

/// Returns the leading run length of RFC 9110 §5.5 field-value content bytes
/// using 64-bit SWAR.
#[inline]
fn skip_field_content_swar(bytes: &[u8]) -> usize {
  match validate_field_value_swar(bytes) {
    Ok(()) => bytes.len(),
    Err(pos) => pos,
  }
}

/// Finds the first `b':'`, `b'\r'`, or `b'\n'` byte in `bytes`.
#[inline]
pub(crate) fn find_colon_or_eol(bytes: &[u8]) -> Option<usize> {
  #[cfg(feature = "memspan")]
  {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_colon_or_eol_swar(bytes);
    }
    struct FindColonOrEol<'a>(&'a [u8]);
    impl WithScan for FindColonOrEol<'_> {
      type Output = Option<usize>;

      #[inline(always)]
      fn call<S: Scan>(self, scan: S) -> Option<usize> {
        scan.find_colon_or_eol(self.0)
      }
    }
    dispatch(FindColonOrEol(bytes))
  }
  #[cfg(not(feature = "memspan"))]
  {
    find_colon_or_eol_swar(bytes)
  }
}

/// Finds the first `b'\r'` or `b'\n'` byte in `bytes`, using a hoisted [`Tier`].
#[inline]
pub(crate) fn find_cr_or_lf_with(tier: Tier, bytes: &[u8]) -> Option<usize> {
  #[cfg(feature = "memspan")]
  {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return find_cr_or_lf_swar(bytes);
    }
    struct FindCrOrLf<'a>(&'a [u8]);
    impl WithScan for FindCrOrLf<'_> {
      type Output = Option<usize>;

      #[inline(always)]
      fn call<S: Scan>(self, scan: S) -> Option<usize> {
        scan.find_cr_or_lf(self.0)
      }
    }
    dispatch_with(tier, FindCrOrLf(bytes))
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    find_cr_or_lf_swar(bytes)
  }
}

/// Finds the first `b'\r'` or `b'\n'` byte in `bytes` (test entry point).
#[cfg(test)]
#[inline]
pub(crate) fn find_cr_or_lf(bytes: &[u8]) -> Option<usize> {
  find_cr_or_lf_with(Tier::current(), bytes)
}

/// Validates that every byte in `bytes` is a legal RFC 9110 §5.5 field value
/// byte (or RFC 9112 §4 reason-phrase byte): `0x09 | 0x20..=0x7E | 0x80..=0xFF`,
/// using 64-bit SWAR.
#[inline(always)]
pub(crate) fn validate_field_value_swar(bytes: &[u8]) -> Result<(), usize> {
  unchecked::validate_field_value_swar_fast(bytes)
}

/// Validates RFC 9110 §5.5 field-value bytes using a hoisted [`Tier`].
#[inline]
pub(crate) fn validate_field_value_with(tier: Tier, bytes: &[u8]) -> Result<(), usize> {
  #[cfg(feature = "memspan")]
  {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return validate_field_value_swar(bytes);
    }
    struct ValidateFieldValue<'a>(&'a [u8]);
    impl WithScan for ValidateFieldValue<'_> {
      type Output = Result<(), usize>;

      #[inline(always)]
      fn call<S: Scan>(self, scan: S) -> Result<(), usize> {
        scan.validate_field_value(self.0)
      }
    }
    dispatch_with(tier, ValidateFieldValue(bytes))
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    validate_field_value_swar(bytes)
  }
}

/// Validates RFC 9110 §5.5 field-value (and RFC 9112 §4 reason-phrase) bytes.
#[inline]
pub(crate) fn validate_field_value(bytes: &[u8]) -> Result<(), usize> {
  #[cfg(feature = "memspan")]
  if bytes.len() < MEMSPAN_SCAN_MIN {
    return validate_field_value_swar(bytes);
  }
  validate_field_value_with(Tier::current(), bytes)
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

/// Four-byte unrolled `TCHAR_LUT` scan for field names shorter than
/// `MEMSPAN_SCAN_MIN` or SWAR-only builds, combining four table lookups per
/// branch.
#[inline(always)]
fn first_non_token_byte_unrolled(bytes: &[u8]) -> Option<usize> {
  unchecked::first_non_token_byte_fast(bytes, &TCHAR_LUT)
}

/// Returns the offset of the first non-`tchar` byte in `bytes`, or `None` if
/// every byte is a valid `tchar`, using a hoisted [`Tier`] (test entry point).
#[cfg(test)]
#[inline]
pub(crate) fn first_non_token_byte_with(tier: Tier, bytes: &[u8]) -> Option<usize> {
  #[cfg(feature = "memspan")]
  {
    if bytes.len() < MEMSPAN_SCAN_MIN {
      return first_non_token_byte_unrolled(bytes);
    }
    struct FirstNonToken<'a>(&'a [u8]);
    impl WithScan for FirstNonToken<'_> {
      type Output = Option<usize>;

      #[inline(always)]
      fn call<S: Scan>(self, scan: S) -> Option<usize> {
        scan.first_non_token_byte(self.0)
      }
    }
    dispatch_with(tier, FirstNonToken(bytes))
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    first_non_token_byte(bytes)
  }
}

/// Fast RFC 9110 §5.6.2 `token = 1*tchar` check via [`TCHAR_LUT`].
#[inline]
pub(crate) fn is_token_fast(bytes: &[u8]) -> bool {
  !bytes.is_empty() && first_non_token_byte(bytes).is_none()
}

/// Offset just past the `token` starting at `at`, or `None` when no `tchar`
/// begins at `at`, using a hoisted [`Tier`].
#[inline]
pub(crate) fn token_end_fast_with(tier: Tier, bytes: &[u8], at: usize) -> Option<usize> {
  #[cfg(feature = "memspan")]
  {
    let rest = bytes.get(at..)?;
    if rest.len() < MEMSPAN_SCAN_MIN {
      let run = first_non_token_byte(rest).unwrap_or(rest.len());
      return (run > 0).then(|| at.saturating_add(run));
    }
    struct TokenEnd<'a>(&'a [u8], usize);
    impl WithScan for TokenEnd<'_> {
      type Output = Option<usize>;

      #[inline(always)]
      fn call<S: Scan>(self, scan: S) -> Option<usize> {
        scan.token_end_fast(self.0, self.1)
      }
    }
    dispatch_with(tier, TokenEnd(bytes, at))
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    let rest = bytes.get(at..)?;
    let run = first_non_token_byte(rest).unwrap_or(rest.len());
    if run == 0 {
      None
    } else {
      Some(at.saturating_add(run))
    }
  }
}

/// Offset just past the `token` starting at `at`, or `None` when no `tchar`
/// begins at `at` (test entry point).
#[cfg(test)]
#[inline]
pub(crate) fn token_end_fast(bytes: &[u8], at: usize) -> Option<usize> {
  token_end_fast_with(Tier::current(), bytes, at)
}

/// Skips RFC 9110 §5.6.3 `OWS` / `BWS` (SP and HTAB) starting at `at`, using a
/// hoisted [`Tier`].
#[inline]
pub(crate) fn skip_ows_with(tier: Tier, bytes: &[u8], at: usize) -> usize {
  let Some(rest) = bytes.get(at..) else {
    return at;
  };
  #[cfg(feature = "memspan")]
  {
    match rest {
      [] => at,
      [b, ..] if *b != b' ' && *b != b'\t' => at,
      [_] => at.saturating_add(1),
      [_, b, ..] if *b != b' ' && *b != b'\t' => at.saturating_add(1),
      _ if rest.len() < MEMSPAN_SCAN_MIN => {
        let skipped = rest
          .iter()
          .position(|&b| b != b' ' && b != b'\t')
          .unwrap_or(rest.len());
        at.saturating_add(skipped)
      }
      _ => {
        struct SkipOws<'a>(&'a [u8], usize);
        impl WithScan for SkipOws<'_> {
          type Output = usize;

          #[inline(always)]
          fn call<S: Scan>(self, scan: S) -> usize {
            scan.skip_ows(self.0, self.1)
          }
        }
        dispatch_with(tier, SkipOws(bytes, at))
      }
    }
  }
  #[cfg(not(feature = "memspan"))]
  {
    let _ = tier;
    let skipped = rest
      .iter()
      .position(|&b| b != b' ' && b != b'\t')
      .unwrap_or(rest.len());
    at.saturating_add(skipped)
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
  fn simd_width_scanners_handle_all_boundaries() {
    let tier = Tier::current();
    const LENS: [usize; 19] = [
      0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 128, 191, 192, 193, 200, 255, 256, 257, 384,
    ];

    // `find_byte`, `find_cr_or_lf_with`, and `delimit_line` across SWAR and `memspan` (>= 16 B) boundaries.
    for len in LENS {
      let mut buf = [b'a'; 384];
      assert_eq!(find_byte(&buf[..len], b':'), None);
      assert_eq!(find_cr_or_lf_with(tier, &buf[..len]), None);
      for pos in [
        0usize,
        1,
        7,
        8,
        15,
        16,
        31,
        32,
        63,
        64,
        127,
        128,
        129,
        191,
        192,
        255,
        256,
        len.saturating_sub(2),
        len.saturating_sub(1),
      ] {
        if pos >= len {
          continue;
        }
        buf[pos] = b':';
        assert_eq!(
          find_byte(&buf[..len], b':'),
          Some(pos),
          "find_byte len={len} pos={pos}"
        );
        buf[pos] = b'\n';
        assert_eq!(
          find_cr_or_lf_with(tier, &buf[..len]),
          Some(pos),
          "find_lf len={len} pos={pos}"
        );
        if pos + 1 < len {
          buf[pos] = b'\r';
          buf[pos + 1] = b'\n';
          assert_eq!(
            find_cr_or_lf_with(tier, &buf[..len]),
            Some(pos),
            "find_crlf len={len} pos={pos}"
          );
          assert!(matches!(
            delimit_line(&buf[..len]),
            LineEnd::Crlf { body, end } if body.len() == pos && end == pos + 2
          ));
          buf[pos + 1] = b'a';
        }
        buf[pos] = b'a';
      }
    }

    // `validate_field_value_with` parity against `grammar::validate_field_value` across SWAR and `memspan` (>= 96 B).
    for fill in [b'x', b' ', b'\t', 0x7E, 0x80, 0xFF] {
      let buf = [fill; 384];
      for len in LENS {
        assert_eq!(validate_field_value_with(tier, &buf[..len]), Ok(()));
      }
    }
    for fill in [b'x', b'\t', 0xFF] {
      for len in [
        0usize, 1, 7, 8, 15, 16, 24, 31, 32, 64, 95, 96, 97, 128, 255, 256, 257, 384,
      ] {
        let mut buf = [fill; 384];
        for pos in [
          0usize,
          7,
          8,
          15,
          16,
          32,
          64,
          95,
          96,
          128,
          255,
          256,
          len.saturating_sub(1),
        ] {
          if pos >= len {
            continue;
          }
          for bad in [0x00u8, 0x0A, 0x0D, 0x7F] {
            buf[pos] = bad;
            assert_eq!(
              validate_field_value_with(tier, &buf[..len]),
              grammar_validate_field_value(&buf[..len]),
              "validate fill={fill:#04x} len={len} pos={pos} bad={bad:#04x}"
            );
            buf[pos] = fill;
          }
        }
      }
    }

    // `first_non_token_byte`, `first_non_token_byte_with`, `is_token_fast`, and `token_end_fast_with` across unrolled LUT and `memspan` thresholds.
    let all_tchars =
      b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut long_token = [0u8; 154];
    long_token[..77].copy_from_slice(all_tchars);
    long_token[77..].copy_from_slice(all_tchars);
    assert_eq!(first_non_token_byte(&long_token), None);
    assert_eq!(first_non_token_byte_with(tier, &long_token), None);
    assert!(is_token_fast(&long_token));
    assert_eq!(token_end_fast_with(tier, &long_token, 0), Some(154));
    for len in [0usize, 1, 3, 4, 5, 15, 16, 31, 32, 33, 64, 154] {
      assert_eq!(first_non_token_byte_with(tier, &long_token[..len]), None);
    }
    for cut in [
      0usize, 1, 2, 3, 4, 5, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 153,
    ] {
      let mut buf = long_token;
      buf[cut] = b':';
      assert_eq!(first_non_token_byte(&buf), Some(cut));
      assert_eq!(first_non_token_byte_with(tier, &buf), Some(cut));
      if cut < 31 {
        assert_eq!(first_non_token_byte_with(tier, &buf[..31]), Some(cut));
      }
      assert!(!is_token_fast(&buf));
      assert_eq!(token_end_fast_with(tier, &buf, 0), (cut > 0).then_some(cut));
    }

    // `skip_ows_with` across 0/1/2/16/32/48/64/96-byte SP/HTAB runs.
    for run in [0usize, 1, 2, 3, 15, 16, 17, 31, 32, 33, 48, 63, 64, 96] {
      let mut buf = [b'x'; 104];
      for (i, slot) in buf[..run].iter_mut().enumerate() {
        *slot = if i.is_multiple_of(2) { b' ' } else { b'\t' };
      }
      assert_eq!(skip_ows_with(tier, &buf[..run], 0), run);
      assert_eq!(skip_ows_with(tier, &buf[..run + 4], 0), run);
      if run >= 2 {
        assert_eq!(skip_ows_with(tier, &buf[..run + 4], 2), run);
      }
    }
    assert_eq!(skip_ows_with(tier, b"  ", 5), 5);
  }

  #[test]
  fn fast_ascii_key_matchers_match_eq_ignore_ascii_for_all_256_bytes() {
    use crate::grammar::eq_ignore_ascii;

    type Matcher = (&'static str, fn(&[u8]) -> bool);
    let matchers: [Matcher; 9] = [
      ("te", eq_ascii_te),
      ("host", eq_ascii_host),
      ("close", eq_ascii_close),
      ("expect", eq_ascii_expect),
      ("upgrade", eq_ascii_upgrade),
      ("connection", eq_ascii_connection),
      ("keep-alive", eq_ascii_keep_alive),
      ("content-length", eq_ascii_content_length),
      ("transfer-encoding", eq_ascii_transfer_encoding),
    ];

    for (name, matcher) in matchers {
      let lower = name.as_bytes();
      assert!(matcher(lower), "{name} lowercase");
      assert!(!matcher(b""), "{name} empty");
      assert!(!matcher(&lower[..lower.len() - 1]), "{name} short");

      let mut upper = [0u8; 24];
      for (i, &b) in lower.iter().enumerate() {
        upper[i] = b.to_ascii_uppercase();
      }
      assert!(matcher(&upper[..lower.len()]), "{name} uppercase");

      let mut extra = [b'x'; 24];
      extra[..lower.len()].copy_from_slice(lower);
      assert!(!matcher(&extra[..lower.len() + 1]), "{name} long");

      // Exhaustive single-byte mutation at every byte position across all 256
      // values, catching punctuation/hyphen bit-0x20 traps such as `\r` vs `-`.
      let mut buf = [0u8; 24];
      for pos in 0..lower.len() {
        buf[..lower.len()].copy_from_slice(lower);
        for b in 0u8..=255 {
          buf[pos] = b;
          let slice = &buf[..lower.len()];
          assert_eq!(
            matcher(slice),
            eq_ignore_ascii(slice, name),
            "{name} pos={pos} byte={b:#04x}"
          );
        }
      }
    }
  }

  #[test]
  fn origin_and_host_fast_luts_match_grammar_for_all_256_bytes() {
    use crate::grammar::{is_valid_authority, is_valid_path_and_query};

    assert!(!is_origin_fast_bytes(b""));
    assert!(!is_origin_fast_bytes(b"no-slash"));
    assert!(is_origin_fast_bytes(b"/"));
    assert!(is_origin_fast_bytes(
      b"/v2/projects/4821/members?include=roles,teams&page=3&per_page=50"
    ));
    // Percent-encoded targets defer to the full validator.
    assert!(!is_origin_fast_bytes(b"/a%20b"));
    assert!(is_valid_path_and_query("/a%20b"));

    for b in 0u8..=255 {
      let path_pair = [b'/', b];
      let query_quad = [b'/', b'a', b'?', b];
      let fast_path = is_origin_fast_bytes(&path_pair);
      let fast_query = is_origin_fast_bytes(&query_quad);
      assert_eq!(fast_path, fast_query, "byte {b:#04x}");
      if let Ok(s) = core::str::from_utf8(&path_pair) {
        if fast_path {
          assert!(is_valid_path_and_query(s), "path byte {b:#04x}");
        } else if b != b'%' {
          assert!(!is_valid_path_and_query(s), "missed path byte {b:#04x}");
        }
      } else {
        assert!(!fast_path, "non-utf8 path byte {b:#04x}");
      }
      if let Ok(s) = core::str::from_utf8(&query_quad)
        && fast_query
      {
        assert!(is_valid_path_and_query(s), "query byte {b:#04x}");
      }

      let host_triple = [b'a', b, b'z'];
      let fast_host = is_simple_host_authority(&host_triple);
      if let Ok(s) = core::str::from_utf8(&host_triple) {
        if fast_host {
          assert!(is_valid_authority(s), "host byte {b:#04x}");
        }
      } else {
        assert!(!fast_host, "non-utf8 host byte {b:#04x}");
      }
    }

    // Host + optional port fast cases vs fallback cases.
    for valid_fast in [
      b"www.example.com".as_slice(),
      b"api.example.com:443",
      b"localhost:8080",
      b"example.com:",
      b"127.0.0.1:80",
    ] {
      assert!(is_simple_host_authority(valid_fast), "{valid_fast:?}");
      assert!(is_valid_authority(
        core::str::from_utf8(valid_fast).unwrap()
      ));
    }
    for non_fast in [
      b"".as_slice(),
      b":80",
      b"[::1]:443",
      b"ex%41mple.com",
      b"example.com:80a",
      b"bad host",
      b"a:1:2",
    ] {
      assert!(!is_simple_host_authority(non_fast), "{non_fast:?}");
    }
  }

  #[test]
  fn cursor_scanners_and_fast_ows_match_scalar_reference() {
    assert_eq!(split_ows_fast(b""), (0, b"".as_slice()));
    assert_eq!(split_ows_fast(b"a"), (0, b"a".as_slice()));
    assert_eq!(split_ows_fast(b" a"), (1, b"a".as_slice()));
    assert_eq!(split_ows_fast(b" "), (1, b"".as_slice()));
    assert_eq!(split_ows_fast(b"  a"), (2, b"a".as_slice()));
    assert_eq!(split_ows_fast(b"\ta"), (1, b"a".as_slice()));
    assert_eq!(split_ows_fast(b" \t a"), (3, b"a".as_slice()));
    assert_eq!(trim_ows_fast(b""), b"");
    assert_eq!(trim_ows_fast(b"   "), b"");
    assert_eq!(trim_ows_fast(b" val"), b"val");
    assert_eq!(trim_ows_fast(b" \tval \t"), b"val");

    struct Probe<'a>(&'a [u8]);
    impl WithScan for Probe<'_> {
      type Output = (
        usize,
        usize,
        Result<(), usize>,
        Option<usize>,
        Option<usize>,
      );

      #[inline]
      fn call<S: Scan>(self, scan: S) -> Self::Output {
        (
          scan.skip_tchar(self.0),
          scan.skip_field_content(self.0),
          scan.validate_field_value(self.0),
          scan.find_byte(self.0, b':'),
          scan.find_cr_or_lf(self.0),
        )
      }
    }

    struct ProbeColonOrEol<'a>(&'a [u8]);
    impl WithScan for ProbeColonOrEol<'_> {
      type Output = Option<usize>;

      #[inline]
      fn call<S: Scan>(self, scan: S) -> Self::Output {
        scan.find_colon_or_eol(self.0)
      }
    }

    // Exercise every length and stop offset across 16/32/48/64/128-byte peel
    // and SIMD boundaries on both `dispatch` and `dispatch_baseline`.
    for len in [
      0usize, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 80, 127, 128, 129,
    ] {
      let mut buf = [b'a'; 129];
      let slice = &buf[..len];
      assert_eq!(dispatch(Probe(slice)), (len, len, Ok(()), None, None));
      assert_eq!(
        dispatch_baseline(Probe(slice)),
        (len, len, Ok(()), None, None)
      );
      assert_eq!(dispatch(ProbeColonOrEol(slice)), None);
      assert_eq!(dispatch_baseline(ProbeColonOrEol(slice)), None);
      for pos in [
        0usize,
        1,
        15,
        16,
        31,
        32,
        33,
        47,
        48,
        49,
        63,
        64,
        65,
        127,
        len.saturating_sub(1),
      ] {
        if pos >= len {
          continue;
        }
        for &stop in b":\r\n\x00\x7F" {
          buf[..len].fill(b'a');
          buf[pos] = stop;
          let expected_fc = if stop == b':' { len } else { pos };
          let expected_val = if stop == b':' { Ok(()) } else { Err(pos) };
          let expected_colon = (stop == b':').then_some(pos);
          let expected_colon_or_eol = matches!(stop, b':' | b'\r' | b'\n').then_some(pos);
          let expected_eol = matches!(stop, b'\r' | b'\n').then_some(pos);
          let expected = (pos, expected_fc, expected_val, expected_colon, expected_eol);
          assert_eq!(
            dispatch(Probe(&buf[..len])),
            expected,
            "dispatch len={len} pos={pos} stop={stop:#04x}"
          );
          assert_eq!(
            dispatch_baseline(Probe(&buf[..len])),
            expected,
            "baseline len={len} pos={pos} stop={stop:#04x}"
          );
          assert_eq!(
            dispatch(ProbeColonOrEol(&buf[..len])),
            expected_colon_or_eol,
            "dispatch colon_or_eol len={len} pos={pos} stop={stop:#04x}"
          );
          assert_eq!(
            dispatch_baseline(ProbeColonOrEol(&buf[..len])),
            expected_colon_or_eol,
            "baseline colon_or_eol len={len} pos={pos} stop={stop:#04x}"
          );
        }
      }
    }
  }
}
