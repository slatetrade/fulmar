//! Isolated low-level hot-path primitives for `h1-proto`.
//!
//! This is the sole allowlisted module in `h1-proto`
//! (`xtask/unsafe-allowlist.txt`). Every item exported from this module exposes
//! a safe `pub(crate)` interface whose bounds, initialization, alignment,
//! strict provenance, aliasing, and UTF-8 validity invariants are enforced by
//! private type boundaries or dominating runtime checks inside this file.
#![allow(unsafe_code)]

use core::{iter::FusedIterator, mem::MaybeUninit};

use super::{
  Target,
  request_line::RequestLine,
  scan::{FieldSpan, KeyFields},
  stateless::HeaderField,
  status_line::{StatusLine, is_reason_byte},
  swar::{self, first_non_token_byte},
  version::Version,
};
use crate::error::MalformedDetail;

/// Largest head block representable in compact 16-bit [`HeaderSpan`] offsets.
pub(crate) const MAX_SLOT_HEAD_BYTES: usize = u16::MAX as usize;

/// Low bit set in every byte lane of a `u64`.
const LO: u64 = 0x0101_0101_0101_0101;
/// High bit set in every byte lane of a `u64`.
const HI: u64 = 0x8080_8080_8080_8080;
/// Lower seven bits set in every byte lane of a `u64`.
const LOW_7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
/// Splat of SP (`0x20`) across all eight byte lanes of a `u64`.
const SP_SPLAT: u64 = 0x2020_2020_2020_2020;
/// Splat of `:` (`0x3A`) across all eight byte lanes of a `u64`.
const COLON_SPLAT: u64 = 0x3A3A_3A3A_3A3A_3A3A;
/// Splat of CR (`0x0D`) across all eight byte lanes of a `u64`.
const CR_SPLAT: u64 = 0x0D0D_0D0D_0D0D_0D0D;
/// Splat of LF (`0x0A`) across all eight byte lanes of a `u64`.
const LF_SPLAT: u64 = 0x0A0A_0A0A_0A0A_0A0A;

/// Shared high-nibble mask table for SIMD nibble-LUT classification of
/// `tchar`, `origin-form`, and `reg-name` bytes. Only high nibbles `0x2..=0x7`
/// (`0x20..=0x7F`) can belong to any of the three classes.
const NIBBLE_HI_LUT: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

/// Builds one low-nibble entry for [`build_nibble_lo_lut!`] without slice
/// indexing.
macro_rules! nibble_lo_byte {
  ($pred:path, $lo:expr) => {{
    let mut mask = 0u8;
    if $pred(0x20 | $lo) {
      mask |= 1 << 0;
    }
    if $pred(0x30 | $lo) {
      mask |= 1 << 1;
    }
    if $pred(0x40 | $lo) {
      mask |= 1 << 2;
    }
    if $pred(0x50 | $lo) {
      mask |= 1 << 3;
    }
    if $pred(0x60 | $lo) {
      mask |= 1 << 4;
    }
    if $pred(0x70 | $lo) {
      mask |= 1 << 5;
    }
    mask
  }};
}

/// Builds a 16-byte low-nibble SIMD lookup table from a `const fn(u8) -> bool`
/// whose accepted bytes all lie in `0x20..=0x7F`.
macro_rules! build_nibble_lo_lut {
  ($pred:path) => {
    [
      nibble_lo_byte!($pred, 0x0),
      nibble_lo_byte!($pred, 0x1),
      nibble_lo_byte!($pred, 0x2),
      nibble_lo_byte!($pred, 0x3),
      nibble_lo_byte!($pred, 0x4),
      nibble_lo_byte!($pred, 0x5),
      nibble_lo_byte!($pred, 0x6),
      nibble_lo_byte!($pred, 0x7),
      nibble_lo_byte!($pred, 0x8),
      nibble_lo_byte!($pred, 0x9),
      nibble_lo_byte!($pred, 0xA),
      nibble_lo_byte!($pred, 0xB),
      nibble_lo_byte!($pred, 0xC),
      nibble_lo_byte!($pred, 0xD),
      nibble_lo_byte!($pred, 0xE),
      nibble_lo_byte!($pred, 0xF),
    ]
  };
}

/// 16-byte SIMD low-nibble LUT for RFC 9110 §5.6.2 `tchar`.
const TCHAR_LO_LUT: [u8; 16] = build_nibble_lo_lut!(crate::grammar::is_token_byte);

/// 16-byte SIMD low-nibble LUT for literal RFC 3986 `origin-form` tail bytes.
const ORIGIN_LO_LUT: [u8; 16] = build_nibble_lo_lut!(swar::is_origin_fast_byte);

/// 16-byte SIMD low-nibble LUT for literal RFC 3986 `reg-name` bytes.
const REG_NAME_LO_LUT: [u8; 16] = build_nibble_lo_lut!(swar::is_reg_name_fast_byte);

/// Indexes a 16-byte LUT in `const` evaluation without triggering
/// `clippy::indexing_slicing`.
const fn lut16_at(lut: &[u8; 16], idx: u8) -> u8 {
  let &[
    a0,
    a1,
    a2,
    a3,
    a4,
    a5,
    a6,
    a7,
    a8,
    a9,
    a10,
    a11,
    a12,
    a13,
    a14,
    a15,
  ] = lut;
  match idx {
    0 => a0,
    1 => a1,
    2 => a2,
    3 => a3,
    4 => a4,
    5 => a5,
    6 => a6,
    7 => a7,
    8 => a8,
    9 => a9,
    10 => a10,
    11 => a11,
    12 => a12,
    13 => a13,
    14 => a14,
    15 => a15,
    _ => 0,
  }
}

// Compile-time proofs for invariants relied upon by unchecked UTF-8 conversion,
// SIMD nibble-LUT classification, SP-skip resumption, 1-compare strict trailing
// OWS trimming, and single-pass partial detection.
const _: () = {
  let mut b = 0usize;
  while b < 256 {
    let byte = b as u8;
    let hi = lut16_at(&NIBBLE_HI_LUT, byte >> 4);
    let lo = byte & 0x0F;
    let tchar_simd = (lut16_at(&TCHAR_LO_LUT, lo) & hi) != 0;
    let origin_simd = (lut16_at(&ORIGIN_LO_LUT, lo) & hi) != 0;
    let reg_simd = (lut16_at(&REG_NAME_LO_LUT, lo) & hi) != 0;
    assert!(tchar_simd == crate::grammar::is_token_byte(byte));
    assert!(origin_simd == swar::is_origin_fast_byte(byte));
    assert!(reg_simd == swar::is_reg_name_fast_byte(byte));
    if b >= 0x80 {
      assert!(!swar::is_origin_fast_byte(byte));
      assert!(!swar::is_reg_name_fast_byte(byte));
      assert!(!crate::grammar::is_token_byte(byte));
    }
    if is_reason_byte(byte) {
      assert!((byte <= b' ') == (byte == b' ' || byte == b'\t'));
    }
    let ascii_fc = (byte.wrapping_add(1) as i8) > 0x20i8;
    assert!(ascii_fc == (byte >= 0x20 && byte <= 0x7E));
    if !ascii_fc {
      assert!((byte < 0x80 && byte != b'\t') == !is_reason_byte(byte));
    }
    b = b.wrapping_add(1);
  }
  assert!(!swar::is_origin_fast_byte(b' '));
  assert!(!swar::is_reg_name_fast_byte(b':'));
  assert!(!crate::grammar::is_token_byte(b':'));
  assert!(!crate::grammar::is_token_byte(b'\r'));
  assert!(!crate::grammar::is_token_byte(b'\n'));
  assert!(!is_reason_byte(b'\r'));
  assert!(!is_reason_byte(b'\n'));
  assert!(is_reason_byte(b' '));
  assert!(is_reason_byte(b'\t'));
};

/// Maximum strict field-value prefix scanned in the depth-1 short-line hot loop
/// before exiting to a cold windowed continuation (2 KiB, covering real-world
/// `Authorization` and `Cookie` headers on the fast path while bounding
/// worst-case trailing-OWS duplicate inspection to a fixed O(1) constant
/// regardless of `MAX_HEAD_BYTES`).
const STRICT_SHORT_VALUE_CAP: usize = 2048;

/// Window size for continuation scans after [`STRICT_SHORT_VALUE_CAP`].
const STRICT_LONG_WINDOW: usize = 256;

/// Classification of why [`BoundedCursor::step_strict_short_line`] or
/// [`BoundedCursor::step_strict_windowed_line`] stopped without producing a
/// valid strict field line, allowing cold error handlers to report exact
/// RFC 9112 §5 diagnostics without rescanning already-validated bytes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum StrictStopKind {
  /// Incomplete valid prefix (exhausted in `tchar+`, after `:`, in OWS, in
  /// valid field-content, or ending at a lone trailing `b'\r'`).
  Partial,
  /// Field value exceeded [`STRICT_SHORT_VALUE_CAP`] valid bytes; caller exits
  /// the short-line hot loop into a cold tail handler and calls
  /// [`BoundedCursor::finish_strict_long_value`] without rescanning the name,
  /// leading OWS, or initial value prefix.
  LongValue {
    /// Line start offset (`== cursor.pos()`).
    line_start: u16,
    /// Validated `1*tchar` field name length.
    name_len: u16,
    /// Absolute offset of the first non-OWS value byte.
    value_at: u16,
  },
  /// Confirmed bare `b'\r'` (followed by non-LF) or bare `b'\n'` at `pos()`.
  BareCrLf,
  /// Disallowed control byte (CTL or DEL, never CR or LF) inside a field value
  /// at `pos()`, after a valid `1*tchar` field name and `:`.
  ValueControl,
  /// First non-`tchar` byte in the field name at `pos()`, which either begins
  /// the line (`at_line_start == true`) or immediately follows `1*tchar`
  /// (`at_line_start == false`).
  NameInvalid { at_line_start: bool },
}

const _: () = assert!(core::mem::size_of::<StrictStopKind>() == 8);

/// Sets bit 7 of the lowest byte lane in `word` that equals zero and clears
/// bit 7 of every lane strictly below it.
#[inline(always)]
const fn has_zero_byte(word: u64) -> u64 {
  word.wrapping_sub(LO) & !word & HI
}

// ── Section 1: HeaderSpan, SpanStorage, BoundSpans, HeadSpanWriter ────────────

/// Compact 8-byte span of one parsed header field within a bounded head block
/// (at most `u16::MAX` bytes).
///
/// Fields are private to this module so only [`HeadSpanWriter`],
/// [`RelaxedSpanWriter`], and the fused SIMD head parsers in this module can
/// mint spans against a matching bounded head slice.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct HeaderSpan {
  name_start: u16,
  name_len: u16,
  value_start: u16,
  value_len: u16,
}

impl HeaderSpan {
  #[inline(always)]
  const fn from_bounded(
    name_start: usize,
    name_len: usize,
    value_start: usize,
    value_len: usize,
  ) -> Self {
    Self {
      name_start: name_start as u16,
      name_len: name_len as u16,
      value_start: value_start as u16,
      value_len: value_len as u16,
    }
  }
}

const _: () = assert!(core::mem::size_of::<HeaderSpan>() == 8);
const _: () = assert!(!core::mem::needs_drop::<HeaderSpan>());

/// Fixed-capacity stack storage for up to `N` initialized [`HeaderSpan`]s.
///
/// Invariant: `self.len <= N` and `self.spans[..self.len]` are initialized
/// `HeaderSpan` values. Elements in `self.len..N` may be uninitialized and are
/// never read.
pub(crate) struct SpanStorage<const N: usize> {
  spans: [MaybeUninit<HeaderSpan>; N],
  len: usize,
}

impl<const N: usize> SpanStorage<N> {
  /// Creates empty storage without zero-initializing the `N`-slot array.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      spans: [const { MaybeUninit::uninit() }; N],
      len: 0,
    }
  }

  /// Number of initialized spans currently committed.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.len
  }

  /// Resets the committed count to zero in O(1).
  #[inline]
  pub(crate) const fn clear(&mut self) {
    self.len = 0;
  }

  /// Borrows the committed prefix `0..self.len` as an initialized slice.
  #[inline]
  fn as_slice(&self) -> &[HeaderSpan] {
    // SAFETY: By `SpanStorage` invariant, `self.len <= N` and
    // `self.spans[..self.len]` are initialized `HeaderSpan` values.
    // `MaybeUninit<HeaderSpan>` is `#[repr(transparent)]`, so
    // `self.spans.as_ptr().cast::<HeaderSpan>()` is non-null, aligned to
    // `align_of::<HeaderSpan>()`, and valid for `self.len` shared reads over
    // `&self` (including when `self.len == 0` or `N == 0`).
    unsafe { core::slice::from_raw_parts(self.spans.as_ptr().cast::<HeaderSpan>(), self.len) }
  }

  /// Returns an empty [`BoundSpans`] borrowing `self` for `'s` (used by the
  /// 2-byte empty-trailer fast path after `clear`).
  #[inline]
  pub(crate) fn empty_bound<'a, 's>(&'s self, head: &'a [u8]) -> BoundSpans<'a, 's> {
    let _ = self;
    BoundSpans { head, spans: &[] }
  }
}

impl<const N: usize> Clone for SpanStorage<N> {
  #[inline]
  fn clone(&self) -> Self {
    let mut out = Self::new();
    let len = self.len;
    // SAFETY: By `SpanStorage` invariant, `len <= N` and `self.spans[..len]`
    // are initialized. `self.spans` and `out.spans` are distinct stack/owned
    // arrays of `N` `MaybeUninit<HeaderSpan>` elements, so both pointers are
    // non-null, aligned, non-overlapping, and valid for `len` elements
    // (including when `len == 0` or `N == 0`). Uninitialized tail elements
    // `len..N` are never read.
    unsafe {
      core::ptr::copy_nonoverlapping(self.spans.as_ptr(), out.spans.as_mut_ptr(), len);
    }
    out.len = len;
    out
  }
}

/// Resolves a field name slice from `head` without bounds checks.
///
/// # Safety
///
/// `usize::from(span.name_start) + usize::from(span.name_len) <= head.len()`.
#[inline(always)]
unsafe fn resolve_name_unchecked(head: &[u8], span: HeaderSpan) -> &[u8] {
  let start = usize::from(span.name_start);
  let end = start.wrapping_add(usize::from(span.name_len));
  // SAFETY: Caller guarantees `start + name_len <= head.len()` without overflow.
  unsafe { head.get_unchecked(start..end) }
}

/// Resolves a field value slice from `head` without bounds checks.
///
/// # Safety
///
/// `usize::from(span.value_start) + usize::from(span.value_len) <= head.len()`.
#[inline(always)]
unsafe fn resolve_value_unchecked(head: &[u8], span: HeaderSpan) -> &[u8] {
  let start = usize::from(span.value_start);
  let end = start.wrapping_add(usize::from(span.value_len));
  // SAFETY: Caller guarantees `start + value_len <= head.len()` without overflow.
  unsafe { head.get_unchecked(start..end) }
}

/// Resolves both name and value slices of `span` within `head`.
///
/// # Safety
///
/// Both `name` and `value` ranges of `span` must lie within `head`.
#[inline(always)]
unsafe fn resolve_field_unchecked(head: &[u8], span: HeaderSpan) -> HeaderField<'_> {
  // SAFETY: Caller guarantees both `name` and `value` ranges lie within `head`.
  unsafe {
    HeaderField::from_parts(
      resolve_name_unchecked(head, span),
      resolve_value_unchecked(head, span),
    )
  }
}

/// A head byte slice paired with [`HeaderSpan`]s proven to lie within `head`.
///
/// Invariant: For every `span` in `self.spans`, both
/// `usize::from(span.name_start) + usize::from(span.name_len)` and
/// `usize::from(span.value_start) + usize::from(span.value_len)` are
/// `<= self.head.len()` (without overflow).
#[derive(Copy, Clone)]
pub(crate) struct BoundSpans<'a, 's> {
  head: &'a [u8],
  spans: &'s [HeaderSpan],
}

impl<'a, 's> BoundSpans<'a, 's> {
  /// Number of header fields stored.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.spans.len()
  }

  /// Returns `true` when no spans are stored.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.spans.is_empty()
  }

  /// Resolves the `index`-th header field in O(1), or `None` if out of range.
  #[inline]
  pub(crate) fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    let span = *self.spans.get(index)?;
    // SAFETY: `span` came from `self.spans`, whose invariant guarantees both
    // name and value byte ranges lie within `self.head`.
    Some(unsafe { resolve_field_unchecked(self.head, span) })
  }

  /// O(1) iterator over every bound header field.
  #[inline]
  pub(crate) fn iter(&self) -> BoundSpansIter<'a, 's> {
    BoundSpansIter {
      head: self.head,
      spans: self.spans.iter(),
    }
  }

  /// Case-insensitive value iterator over every bound field matching `needle`.
  #[inline]
  pub(crate) fn matching<'n>(&self, needle: &'n [u8]) -> BoundSpansMatching<'a, 's, 'n> {
    BoundSpansMatching {
      head: self.head,
      spans: self.spans.iter(),
      needle,
    }
  }
}

/// Slice-indexed iterator over [`BoundSpans`] without per-field bounds checks.
#[derive(Clone)]
pub(crate) struct BoundSpansIter<'a, 's> {
  head: &'a [u8],
  spans: core::slice::Iter<'s, HeaderSpan>,
}

impl BoundSpansIter<'_, '_> {
  /// Length of the underlying head block (for redacted `Debug`).
  #[inline]
  pub(crate) const fn head_len(&self) -> usize {
    self.head.len()
  }

  /// Remaining span count (for redacted `Debug`).
  #[inline]
  pub(crate) fn remaining(&self) -> usize {
    self.spans.len()
  }
}

impl<'a> Iterator for BoundSpansIter<'a, '_> {
  type Item = HeaderField<'a>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let span = *self.spans.next()?;
    // SAFETY: Every `HeaderSpan` in `self.spans` obeys the `BoundSpans`
    // invariant against `self.head`.
    Some(unsafe { resolve_field_unchecked(self.head, span) })
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let len = self.spans.len();
    (len, Some(len))
  }
}

impl DoubleEndedIterator for BoundSpansIter<'_, '_> {
  #[inline]
  fn next_back(&mut self) -> Option<Self::Item> {
    let span = *self.spans.next_back()?;
    // SAFETY: Every `HeaderSpan` in `self.spans` obeys the `BoundSpans`
    // invariant against `self.head`.
    Some(unsafe { resolve_field_unchecked(self.head, span) })
  }
}

impl ExactSizeIterator for BoundSpansIter<'_, '_> {}
impl FusedIterator for BoundSpansIter<'_, '_> {}

/// Case-insensitive matching iterator over [`BoundSpans`].
#[derive(Clone)]
pub(crate) struct BoundSpansMatching<'a, 's, 'n> {
  head: &'a [u8],
  spans: core::slice::Iter<'s, HeaderSpan>,
  needle: &'n [u8],
}

impl<'a> Iterator for BoundSpansMatching<'a, '_, '_> {
  type Item = &'a [u8];

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let needle_len = self.needle.len();
    for &span in self.spans.by_ref() {
      if usize::from(span.name_len) != needle_len {
        continue;
      }
      // SAFETY: `span` obeys the `BoundSpans` invariant against `self.head`.
      let name = unsafe { resolve_name_unchecked(self.head, span) };
      if name.eq_ignore_ascii_case(self.needle) {
        // SAFETY: `span` obeys the `BoundSpans` invariant against `self.head`.
        return Some(unsafe { resolve_value_unchecked(self.head, span) });
      }
    }
    None
  }
}

impl FusedIterator for BoundSpansMatching<'_, '_, '_> {}

// ── Section 2: BoundedCursor, HeadSpanWriter, FinishedHead ────────────────────

/// Outcome of checking whether the cursor's current `b'\r'` closes the head
/// with `b"\r\n"`.
pub(crate) enum CursorEmptyLine<'a> {
  /// Empty line `b"\r\n"` completed the head block.
  Done {
    /// Complete head block up to and including the terminating `b"\r\n"`.
    block: &'a [u8],
    /// Offset just past the terminating `b"\r\n"` (`== block.len()`).
    end: usize,
  },
  /// Lone trailing `b'\r'` at the very end of the bounded slice.
  Partial,
  /// Bare `b'\r'` followed by a non-LF byte.
  BareCr,
}

/// One validated strict field line returned by
/// [`BoundedCursor::step_strict_short_line`] or
/// [`HeadSpanWriter::step_strict_short_line`].
pub(crate) struct StrictField<'a> {
  /// Field name bytes (`1*tchar`).
  pub(crate) name: &'a [u8],
  /// OWS-trimmed field value bytes.
  pub(crate) value: &'a [u8],
  /// Byte offset of `value` from the start of the bounded block.
  pub(crate) value_at: usize,
}

/// Forward byte cursor over a bounded head slice maintaining
/// `0 <= self.pos <= self.bounded.len() <= u16::MAX`.
#[derive(Copy, Clone)]
pub(crate) struct BoundedCursor<'a> {
  bounded: &'a [u8],
  pos: usize,
  stop_kind: StrictStopKind,
}

impl<'a> BoundedCursor<'a> {
  /// Creates a cursor clamped to `min(limit, u16::MAX)` starting at `start_pos`.
  #[inline(always)]
  pub(crate) fn new(input: &'a [u8], limit: usize, start_pos: usize) -> Self {
    let end = input.len().min(limit).min(MAX_SLOT_HEAD_BYTES);
    // SAFETY: `end <= input.len()`.
    let bounded = unsafe { input.get_unchecked(..end) };
    let pos = start_pos.min(end);
    Self {
      bounded,
      pos,
      stop_kind: StrictStopKind::Partial,
    }
  }

  /// The full clamped head buffer.
  #[inline(always)]
  pub(crate) const fn bounded(&self) -> &'a [u8] {
    self.bounded
  }

  /// Current forward byte offset within `self.bounded`.
  #[inline(always)]
  pub(crate) const fn pos(&self) -> usize {
    self.pos
  }

  /// Classification recorded by the most recent `None` return from strict
  /// line stepping.
  #[inline(always)]
  pub(crate) const fn stop_kind(&self) -> StrictStopKind {
    self.stop_kind
  }

  /// Returns `true` when the last `None` return was an incomplete valid prefix
  /// requiring no cold error classification.
  #[inline(always)]
  pub(crate) const fn is_partial_stop(&self) -> bool {
    matches!(self.stop_kind, StrictStopKind::Partial)
  }

  /// Returns `true` when the last `None` return hit a value longer than
  /// [`STRICT_SHORT_VALUE_CAP`] bytes and expects
  /// [`finish_strict_long_value`](Self::finish_strict_long_value).
  #[inline(always)]
  pub(crate) const fn is_long_value_stop(&self) -> bool {
    matches!(self.stop_kind, StrictStopKind::LongValue { .. })
  }

  /// Next byte at `self.pos`, or `None` at the end of `self.bounded`.
  #[inline(always)]
  pub(crate) fn peek(&self) -> Option<u8> {
    if self.pos < self.bounded.len() {
      // SAFETY: `self.pos < self.bounded.len()`.
      Some(unsafe { *self.bounded.get_unchecked(self.pos) })
    } else {
      None
    }
  }

  /// Checks whether a `b'\r'` at `self.pos` is followed by `b'\n'`.
  #[inline(always)]
  pub(crate) fn check_empty_line_end(&self) -> CursorEmptyLine<'a> {
    let rem = self.bounded.len().wrapping_sub(self.pos);
    if rem >= 2 {
      // SAFETY: `rem >= 2` implies `self.pos + 1 < self.bounded.len()`.
      let next = unsafe { *self.bounded.get_unchecked(self.pos.wrapping_add(1)) };
      if next == b'\n' {
        let end = self.pos.wrapping_add(2);
        // SAFETY: `rem >= 2` implies `end <= self.bounded.len()`.
        let block = unsafe { self.bounded.get_unchecked(..end) };
        return CursorEmptyLine::Done { block, end };
      }
      return CursorEmptyLine::BareCr;
    }
    CursorEmptyLine::Partial
  }

  /// Advances past one short (`<= 2048 B` value) strict RFC 9112 §5 field line
  /// (`tchar+ ":" OWS field-content* OWS "\r\n"`) inside the caller's entered
  /// SIMD region with zero nested loops or non-exit calls.
  ///
  /// When a value exceeds [`STRICT_SHORT_VALUE_CAP`] valid bytes, records the
  /// already-validated name/value coordinates, sets
  /// `self.stop_kind = StrictStopKind::LongValue`, and returns `None` so the
  /// caller exits the hot loop into a cold tail handler that calls
  /// [`finish_strict_long_value`](Self::finish_strict_long_value) without
  /// rescanning any byte.
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(crate) fn step_strict_short_line<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    let line_start = self.pos;
    // SAFETY: `line_start <= self.bounded.len()` by cursor invariant.
    let rest = unsafe { self.bounded.get_unchecked(line_start..) };
    let rest_len = rest.len();
    let name_len = scan.skip_tchar(rest);
    if name_len == 0 {
      if rest_len == 0 {
        self.pos = self.bounded.len();
        self.stop_kind = StrictStopKind::Partial;
        return None;
      }
      // SAFETY: `rest_len > 0`.
      let first = unsafe { *rest.get_unchecked(0) };
      self.pos = line_start;
      self.stop_kind = if first == b'\n' {
        StrictStopKind::BareCrLf
      } else if first == b'\r' {
        if rest_len == 1 {
          self.pos = self.bounded.len();
          StrictStopKind::Partial
        } else {
          // SAFETY: `rest_len >= 2`.
          if unsafe { *rest.get_unchecked(1) } == b'\n' {
            StrictStopKind::NameInvalid {
              at_line_start: true,
            }
          } else {
            StrictStopKind::BareCrLf
          }
        }
      } else {
        StrictStopKind::NameInvalid {
          at_line_start: true,
        }
      };
      return None;
    }
    if name_len >= rest_len {
      // Every byte in `rest` is a `tchar` (never CR or LF).
      self.pos = self.bounded.len();
      self.stop_kind = StrictStopKind::Partial;
      return None;
    }
    // SAFETY: `name_len < rest_len == rest.len()`.
    let delim = unsafe { *rest.get_unchecked(name_len) };
    if delim != b':' {
      let abs_delim = line_start.wrapping_add(name_len);
      if delim == b'\r' {
        let lf_idx = name_len.wrapping_add(1);
        if lf_idx >= rest_len {
          self.pos = self.bounded.len();
          self.stop_kind = StrictStopKind::Partial;
        } else {
          // SAFETY: `lf_idx < rest_len`.
          let next = unsafe { *rest.get_unchecked(lf_idx) };
          self.pos = abs_delim;
          self.stop_kind = if next == b'\n' {
            StrictStopKind::NameInvalid {
              at_line_start: false,
            }
          } else {
            StrictStopKind::BareCrLf
          };
        }
      } else if delim == b'\n' {
        self.pos = abs_delim;
        self.stop_kind = StrictStopKind::BareCrLf;
      } else {
        self.pos = abs_delim;
        self.stop_kind = StrictStopKind::NameInvalid {
          at_line_start: false,
        };
      }
      return None;
    }

    // SAFETY: `name_len < rest_len`.
    let name = unsafe { rest.get_unchecked(..name_len) };
    let after_colon_off = name_len.wrapping_add(1);
    // SAFETY: `name_len < rest_len`, so `after_colon_off <= rest_len`.
    let after_colon = unsafe { rest.get_unchecked(after_colon_off..) };
    let (lead_ows, val_rest) = split_leading_ows_fast(after_colon);
    let value_at = line_start
      .wrapping_add(after_colon_off)
      .wrapping_add(lead_ows);
    let val_rest_len = val_rest.len();
    let probe_len = val_rest_len.min(STRICT_SHORT_VALUE_CAP);
    // SAFETY: `probe_len <= val_rest_len == val_rest.len()`.
    let val_probe = unsafe { val_rest.get_unchecked(..probe_len) };
    let val_raw_len = scan.skip_field_content(val_probe);
    if val_raw_len >= probe_len {
      if probe_len == val_rest_len {
        self.pos = self.bounded.len();
        self.stop_kind = StrictStopKind::Partial;
      } else {
        // `self.bounded.len() <= u16::MAX` guarantees all three coordinates fit
        // losslessly in `u16`.
        self.stop_kind = StrictStopKind::LongValue {
          line_start: line_start as u16,
          name_len: name_len as u16,
          value_at: value_at as u16,
        };
      }
      return None;
    }
    // SAFETY: `val_raw_len < probe_len <= val_rest_len`.
    let b0 = unsafe { *val_rest.get_unchecked(val_raw_len) };
    if val_raw_len >= val_rest_len.saturating_sub(1) {
      if b0 == b'\r' {
        self.pos = self.bounded.len();
        self.stop_kind = StrictStopKind::Partial;
      } else {
        self.pos = value_at.wrapping_add(val_raw_len);
        self.stop_kind = if b0 == b'\n' {
          StrictStopKind::BareCrLf
        } else {
          StrictStopKind::ValueControl
        };
      }
      return None;
    }
    // SAFETY: `val_raw_len < val_rest_len - 1`, so `val_raw_len + 1 < val_rest_len`.
    let b1 = unsafe { *val_rest.get_unchecked(val_raw_len.wrapping_add(1)) };
    if b0 != b'\r' || b1 != b'\n' {
      self.pos = value_at.wrapping_add(val_raw_len);
      self.stop_kind = if b0 == b'\r' || b0 == b'\n' {
        StrictStopKind::BareCrLf
      } else {
        StrictStopKind::ValueControl
      };
      return None;
    }
    let val_len = if val_raw_len > 0 {
      // SAFETY: `0 < val_raw_len < val_rest_len`.
      let last = unsafe { *val_rest.get_unchecked(val_raw_len.wrapping_sub(1)) };
      if last == b' ' || last == b'\t' {
        trim_trailing_ows_slow(val_rest, 0, val_raw_len.wrapping_sub(1))
      } else {
        val_raw_len
      }
    } else {
      0
    };
    // SAFETY: Both loop exits guarantee `val_len <= val_raw_len < val_rest_len`
    // (the OWS-skip exit checks `off <= skipped < val_rest_len` and trims
    // `<= off - 1 < skipped`; the chunk-stop exit trims `<= stop < val_rest_len`).
    let value = unsafe { val_rest.get_unchecked(..val_len) };
    // `value_at + val_raw_len + 2 <= self.bounded.len()` because `val_rest`
    // begins at `value_at` and `val_raw_len + 2 <= val_rest_len`.
    self.pos = value_at.wrapping_add(val_raw_len).wrapping_add(2);
    Some(StrictField {
      name,
      value,
      value_at,
    })
  }

  /// Finishes a strict field line whose value exceeded
  /// [`STRICT_SHORT_VALUE_CAP`] valid bytes (`self.is_long_value_stop()`),
  /// consuming the continuation state, verifying `self.pos == line_start`, and
  /// resuming at `value_at + STRICT_SHORT_VALUE_CAP` inside a cold tail handler
  /// so no name, leading OWS, or initial value prefix is rescanned.
  #[inline]
  pub(crate) fn finish_strict_long_value<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    let StrictStopKind::LongValue {
      line_start,
      name_len,
      value_at,
    } = self.stop_kind
    else {
      return None;
    };
    self.stop_kind = StrictStopKind::Partial;
    let line_start = usize::from(line_start);
    let name_len = usize::from(name_len);
    let value_at = usize::from(value_at);
    let name_end = line_start.wrapping_add(name_len);
    if self.pos != line_start
      || name_len == 0
      || name_end >= value_at
      || value_at.saturating_add(STRICT_SHORT_VALUE_CAP) >= self.bounded.len()
    {
      return None;
    }
    // SAFETY: The guard above proves `line_start < name_end < value_at` and
    // `value_at + STRICT_SHORT_VALUE_CAP < self.bounded.len()`.
    let name = unsafe { self.bounded.get_unchecked(line_start..name_end) };
    // SAFETY: `value_at < self.bounded.len()`.
    let val_rest = unsafe { self.bounded.get_unchecked(value_at..) };
    let val_rest_len = val_rest.len();

    let mut off = STRICT_SHORT_VALUE_CAP;
    let mut trim_floor = 0usize;
    let (val_raw_len, val_len) = loop {
      // Invariant at loop entry:
      // - `trim_floor < off < val_rest_len`,
      // - `val_rest[..off]` is validated field-content, and
      // - either `trim_floor == 0` (where `val_rest[0]` is non-OWS and
      //   `off == STRICT_SHORT_VALUE_CAP`) or `val_rest[trim_floor - 1]` is
      //   non-OWS and `off - trim_floor <= STRICT_LONG_WINDOW`, bounding
      //   backward trailing-OWS trimming to O(1) independent of `MAX_HEAD_BYTES`.
      // SAFETY: `0 < off < val_rest_len`, so `off - 1 < val_rest_len`.
      let prev = unsafe { *val_rest.get_unchecked(off.wrapping_sub(1)) };
      if prev == b' ' || prev == b'\t' {
        let skipped = scan.skip_ows(val_rest, off);
        if skipped < off || skipped >= val_rest_len {
          self.pos = self.bounded.len();
          self.stop_kind = StrictStopKind::Partial;
          return None;
        }
        // SAFETY: `skipped < val_rest_len`.
        let b = unsafe { *val_rest.get_unchecked(skipped) };
        if b == b'\r' {
          let lf_idx = skipped.wrapping_add(1);
          if lf_idx >= val_rest_len {
            self.pos = self.bounded.len();
            self.stop_kind = StrictStopKind::Partial;
            return None;
          }
          // SAFETY: `lf_idx < val_rest_len`.
          if unsafe { *val_rest.get_unchecked(lf_idx) } == b'\n' {
            let trimmed = trim_trailing_ows_slow(val_rest, trim_floor, off.wrapping_sub(1));
            break (skipped, trimmed);
          }
          self.pos = value_at.wrapping_add(skipped);
          self.stop_kind = StrictStopKind::BareCrLf;
          return None;
        }
        if !is_reason_byte(b) {
          self.pos = value_at.wrapping_add(skipped);
          self.stop_kind = if b == b'\n' {
            StrictStopKind::BareCrLf
          } else {
            StrictStopKind::ValueControl
          };
          return None;
        }
        off = skipped.wrapping_add(1);
        if off >= val_rest_len {
          self.pos = self.bounded.len();
          self.stop_kind = StrictStopKind::Partial;
          return None;
        }
      }
      trim_floor = off;
      let chunk_end = val_rest_len.min(off.wrapping_add(STRICT_LONG_WINDOW));
      // SAFETY: `off < chunk_end <= val_rest_len`.
      let chunk = unsafe { val_rest.get_unchecked(off..chunk_end) };
      let run = scan.skip_field_content_long(chunk);
      if run < chunk.len() {
        let stop = off.wrapping_add(run);
        // SAFETY: `stop < chunk_end <= val_rest_len`.
        let b0 = unsafe { *val_rest.get_unchecked(stop) };
        let lf_idx = stop.wrapping_add(1);
        if lf_idx >= val_rest_len {
          if b0 == b'\r' {
            self.pos = self.bounded.len();
            self.stop_kind = StrictStopKind::Partial;
          } else {
            self.pos = value_at.wrapping_add(stop);
            self.stop_kind = if b0 == b'\n' {
              StrictStopKind::BareCrLf
            } else {
              StrictStopKind::ValueControl
            };
          }
          return None;
        }
        // SAFETY: `lf_idx < val_rest_len`.
        let b1 = unsafe { *val_rest.get_unchecked(lf_idx) };
        if b0 != b'\r' || b1 != b'\n' {
          self.pos = value_at.wrapping_add(stop);
          self.stop_kind = if b0 == b'\r' || b0 == b'\n' {
            StrictStopKind::BareCrLf
          } else {
            StrictStopKind::ValueControl
          };
          return None;
        }
        let trimmed = if stop > trim_floor {
          // SAFETY: `trim_floor < stop < val_rest_len`.
          let last = unsafe { *val_rest.get_unchecked(stop.wrapping_sub(1)) };
          if last == b' ' || last == b'\t' {
            trim_trailing_ows_slow(val_rest, trim_floor, stop.wrapping_sub(1))
          } else {
            stop
          }
        } else {
          stop
        };
        break (stop, trimmed);
      }
      if chunk_end >= val_rest_len {
        self.pos = self.bounded.len();
        self.stop_kind = StrictStopKind::Partial;
        return None;
      }
      off = chunk_end;
    };
    // SAFETY: Both loop exits guarantee `val_len <= val_raw_len < val_rest_len`
    // (the OWS-skip exit checks `off <= skipped < val_rest_len` and trims
    // `<= off - 1 < skipped`; the chunk-stop exit trims `<= stop < val_rest_len`).
    let value = unsafe { val_rest.get_unchecked(..val_len) };
    self.pos = value_at.wrapping_add(val_raw_len).wrapping_add(2);
    self.stop_kind = StrictStopKind::Partial;
    Some(StrictField {
      name,
      value,
      value_at,
    })
  }

  /// Advances past one strict field line of any length (short or windowed
  /// long). Used inside cold long-head tail handlers after exiting the
  /// short-line hot loop.
  #[inline]
  pub(crate) fn step_strict_windowed_line<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    match self.step_strict_short_line(scan) {
      Some(field) => Some(field),
      None if self.is_long_value_stop() => self.finish_strict_long_value(scan),
      None => None,
    }
  }
}

/// Failure cases for [`HeadSpanWriter::finish_if_empty_line`] and
/// [`RelaxedSpanWriter::finish_if_empty_line`].
pub(crate) enum EmptyLineOutcome {
  /// Lone trailing `b'\r'` at the end of the bounded buffer.
  Partial,
  /// Bare `b'\r'` at this offset followed by a non-LF byte.
  BareCr(usize),
}

/// Outcome of one relaxed header line step in
/// [`RelaxedSpanWriter::step_relaxed_short_line`] or
/// [`RelaxedSpanWriter::step_relaxed_resolved`].
pub(crate) enum RelaxedStep {
  /// Valid relaxed header line recorded into storage; cursor advanced past CRLF.
  Ok,
  /// Input ended mid-line or with a lone trailing CR.
  Partial,
  /// Bare CR or bare LF at this absolute offset in the head block.
  Bare(usize),
  /// Header count reached `cap`; `next_pos` is just past this line's CRLF.
  Overflow { next_pos: usize },
  /// Line had no `:` delimiter; `line_end_at` is the line's `\r` offset.
  NoColon { line_end_at: usize, next_pos: usize },
  /// Line opened with `:`; `line_start` is the line's first byte.
  EmptyName { line_start: usize, next_pos: usize },
  /// SP or HTAB immediately preceded `:`; `ws_at` is that whitespace's offset.
  WhitespaceBeforeColon { ws_at: usize, next_pos: usize },
}

/// Unified bounded strict head cursor and transactional span writer.
///
/// Invariants:
/// - `self.cursor.bounded.len() <= MAX_SLOT_HEAD_BYTES` (`u16::MAX`).
/// - `self.cursor.pos <= self.cursor.bounded.len()`.
/// - `self.cap <= N` and `self.written <= self.cap`.
/// - `self.storage.len == 0` until [`FinishedHead::commit`] runs.
/// - `self.storage.spans[..self.written]` are initialized [`HeaderSpan`]s whose
///   `name` and `value` ranges lie strictly within `0..self.cursor.pos`.
pub(crate) struct HeadSpanWriter<'a, 's, const N: usize> {
  cursor: BoundedCursor<'a>,
  storage: &'s mut SpanStorage<N>,
  cap: usize,
  written: usize,
}

impl<'a, 's, const N: usize> HeadSpanWriter<'a, 's, N> {
  /// Begins a transactional strict scan over `region` clamped to
  /// `min(max_head_bytes, MAX_SLOT_HEAD_BYTES)`, positioned at `start_pos`.
  #[inline(always)]
  pub(crate) fn new(
    storage: &'s mut SpanStorage<N>,
    region: &'a [u8],
    max_head_bytes: usize,
    start_pos: usize,
    max_headers: usize,
  ) -> Self {
    storage.clear();
    let limit = max_head_bytes.min(MAX_SLOT_HEAD_BYTES);
    let cursor = BoundedCursor::new(region, limit, start_pos);
    let cap = max_headers.min(N);
    Self {
      cursor,
      storage,
      cap,
      written: 0,
    }
  }

  /// The clamped head buffer (`len <= u16::MAX`).
  #[inline(always)]
  pub(crate) const fn bounded(&self) -> &'a [u8] {
    self.cursor.bounded()
  }

  /// Current cursor byte offset.
  #[inline(always)]
  pub(crate) const fn pos(&self) -> usize {
    self.cursor.pos()
  }

  /// Number of header spans written so far (not yet committed to `storage.len`).
  #[inline(always)]
  pub(crate) const fn written(&self) -> usize {
    self.written
  }

  /// Classification recorded by the most recent `None` return from strict
  /// line stepping.
  #[inline(always)]
  pub(crate) const fn stop_kind(&self) -> StrictStopKind {
    self.cursor.stop_kind()
  }

  /// Returns `true` when the last `None` return was an incomplete valid prefix.
  #[inline(always)]
  pub(crate) const fn is_partial_stop(&self) -> bool {
    self.cursor.is_partial_stop()
  }

  /// Returns `true` when the last `None` return hit a value longer than
  /// [`STRICT_SHORT_VALUE_CAP`] bytes.
  #[inline(always)]
  pub(crate) const fn is_long_value_stop(&self) -> bool {
    self.cursor.is_long_value_stop()
  }

  /// Returns `true` when `written >= cap`.
  #[inline(always)]
  pub(crate) const fn is_full(&self) -> bool {
    self.written >= self.cap
  }

  /// Next byte at `self.pos()`, or `None` at end of bounded buffer.
  #[inline(always)]
  pub(crate) fn peek(&self) -> Option<u8> {
    self.cursor.peek()
  }

  /// Finishes the head when `self.peek() == Some(b'\r')`, producing a
  /// [`FinishedHead`] whose `storage.len` remains `0` until `commit`.
  #[inline(always)]
  pub(crate) fn finish_if_empty_line(self) -> Result<FinishedHead<'a, 's, N>, EmptyLineOutcome> {
    match self.cursor.check_empty_line_end() {
      CursorEmptyLine::Done { block, .. } => Ok(FinishedHead {
        block,
        storage: self.storage,
        written: self.written,
      }),
      CursorEmptyLine::Partial => Err(EmptyLineOutcome::Partial),
      CursorEmptyLine::BareCr => Err(EmptyLineOutcome::BareCr(self.cursor.pos())),
    }
  }

  /// Scans one short (`<= 2048 B` value) strict field line inside the caller's
  /// entered SIMD region and appends its span into `self.storage` without
  /// bounds checks when `self.written < self.cap`.
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(crate) fn step_strict_short_line<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    if self.written >= self.cap {
      self.cursor.stop_kind = StrictStopKind::NameInvalid {
        at_line_start: true,
      };
      return None;
    }
    let line_start = self.cursor.pos();
    let field = self.cursor.step_strict_short_line(scan)?;
    let span = HeaderSpan::from_bounded(
      line_start,
      field.name.len(),
      field.value_at,
      field.value.len(),
    );
    // SAFETY: `self.written < self.cap <= N`, so `self.written` is strictly
    // in bounds of `self.storage.spans: [MaybeUninit<HeaderSpan>; N]`. Both
    // `name` and `value` lie inside `line_start..self.cursor.pos() <= u16::MAX`.
    unsafe {
      self
        .storage
        .spans
        .get_unchecked_mut(self.written)
        .write(span);
    }
    self.written = self.written.wrapping_add(1);
    Some(field)
  }

  /// Finishes a strict field line whose value exceeded
  /// [`STRICT_SHORT_VALUE_CAP`] bytes (`self.is_long_value_stop()`) and
  /// appends its span into `self.storage`.
  #[inline]
  pub(crate) fn finish_strict_long_value<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    if self.written >= self.cap {
      self.cursor.stop_kind = StrictStopKind::NameInvalid {
        at_line_start: true,
      };
      return None;
    }
    let line_start = self.cursor.pos();
    let field = self.cursor.finish_strict_long_value(scan)?;
    let span = HeaderSpan::from_bounded(
      line_start,
      field.name.len(),
      field.value_at,
      field.value.len(),
    );
    // SAFETY: `self.written < self.cap <= N`, so `self.written` is strictly
    // in bounds of `self.storage.spans: [MaybeUninit<HeaderSpan>; N]`.
    // `finish_strict_long_value` verifies `self.cursor.pos() == line_start`
    // before advancing and guarantees both `name` and `value` lie within
    // `line_start..self.cursor.pos() <= u16::MAX`.
    unsafe {
      self
        .storage
        .spans
        .get_unchecked_mut(self.written)
        .write(span);
    }
    self.written = self.written.wrapping_add(1);
    Some(field)
  }

  /// Scans one strict field line of any length inside a cold long-head tail
  /// handler and appends its span into `self.storage`.
  #[inline]
  pub(crate) fn step_strict_windowed_line<S: swar::Scan>(
    &mut self,
    scan: S,
  ) -> Option<StrictField<'a>> {
    match self.step_strict_short_line(scan) {
      Some(field) => Some(field),
      None if self.is_long_value_stop() => self.finish_strict_long_value(scan),
      None => None,
    }
  }
}

/// Strict-state-free bounded cursor and transactional span writer for relaxed
/// head parsing.
///
/// Invariants:
/// - `self.bounded.len() <= MAX_SLOT_HEAD_BYTES` (`u16::MAX`).
/// - `self.pos <= self.bounded.len()`.
/// - `self.cap <= N` and `self.written <= self.cap`.
/// - `self.storage.len == 0` until [`FinishedHead::commit`] runs.
/// - `self.storage.spans[..self.written]` are initialized [`HeaderSpan`]s whose
///   `name` and `value` ranges lie strictly within `0..self.pos`.
pub(crate) struct RelaxedSpanWriter<'a, 's, const N: usize> {
  bounded: &'a [u8],
  pos: usize,
  storage: &'s mut SpanStorage<N>,
  cap: usize,
  written: usize,
}

impl<'a, 's, const N: usize> RelaxedSpanWriter<'a, 's, N> {
  /// Begins a transactional relaxed scan over `region` clamped to
  /// `min(max_head_bytes, MAX_SLOT_HEAD_BYTES)`, positioned at `start_pos`.
  #[inline(always)]
  pub(crate) fn new(
    storage: &'s mut SpanStorage<N>,
    region: &'a [u8],
    max_head_bytes: usize,
    start_pos: usize,
    max_headers: usize,
  ) -> Self {
    storage.clear();
    let end = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
    // SAFETY: `end <= region.len()`.
    let bounded = unsafe { region.get_unchecked(..end) };
    let pos = start_pos.min(end);
    let cap = max_headers.min(N);
    Self {
      bounded,
      pos,
      storage,
      cap,
      written: 0,
    }
  }

  /// The clamped head buffer (`len <= u16::MAX`).
  #[inline(always)]
  pub(crate) const fn bounded(&self) -> &'a [u8] {
    self.bounded
  }

  /// Current cursor byte offset.
  #[inline(always)]
  pub(crate) const fn pos(&self) -> usize {
    self.pos
  }

  /// Number of header spans written so far (not yet committed to `storage.len`).
  #[inline(always)]
  pub(crate) const fn written(&self) -> usize {
    self.written
  }

  /// Returns `true` when `written >= cap`.
  #[inline(always)]
  pub(crate) const fn is_full(&self) -> bool {
    self.written >= self.cap
  }

  /// Unscanned suffix `self.bounded[self.pos..]`.
  #[inline(always)]
  pub(crate) fn remaining(&self) -> &'a [u8] {
    // SAFETY: `self.pos <= self.bounded.len()` by writer invariant.
    unsafe { self.bounded.get_unchecked(self.pos..) }
  }

  /// Unscanned suffix capped at `max_len` bytes.
  #[inline(always)]
  pub(crate) fn remaining_capped(&self, max_len: usize) -> &'a [u8] {
    let rem = self.bounded.len().wrapping_sub(self.pos);
    let end = self.pos.wrapping_add(rem.min(max_len));
    // SAFETY: `self.pos <= end <= self.bounded.len()`.
    unsafe { self.bounded.get_unchecked(self.pos..end) }
  }

  /// Next byte at `self.pos()`, or `None` at end of bounded buffer.
  #[inline(always)]
  pub(crate) fn peek(&self) -> Option<u8> {
    if self.pos < self.bounded.len() {
      // SAFETY: `self.pos < self.bounded.len()`.
      Some(unsafe { *self.bounded.get_unchecked(self.pos) })
    } else {
      None
    }
  }

  /// Finishes the head when `self.peek() == Some(b'\r')`, producing a
  /// [`FinishedHead`] whose `storage.len` remains `0` until `commit`.
  #[inline(always)]
  pub(crate) fn finish_if_empty_line(self) -> Result<FinishedHead<'a, 's, N>, EmptyLineOutcome> {
    let rem = self.bounded.len().wrapping_sub(self.pos);
    if rem >= 2 {
      // SAFETY: `rem >= 2` implies `self.pos + 1 < self.bounded.len()`.
      if unsafe { *self.bounded.get_unchecked(self.pos.wrapping_add(1)) } == b'\n' {
        let end = self.pos.wrapping_add(2);
        // SAFETY: `rem >= 2` implies `end <= self.bounded.len()`.
        let block = unsafe { self.bounded.get_unchecked(..end) };
        return Ok(FinishedHead {
          block,
          storage: self.storage,
          written: self.written,
        });
      }
      return Err(EmptyLineOutcome::BareCr(self.pos));
    }
    Err(EmptyLineOutcome::Partial)
  }

  /// Processes one bounded-length relaxed header line given the candidate
  /// CR/LF offset `cr` within `self.remaining()`, finding `:` via `find_colon`,
  /// trimming OWS leaf-inline, recording the span, and advancing the cursor.
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(crate) fn step_relaxed_short_line<F>(&mut self, cr: usize, find_colon: F) -> RelaxedStep
  where
    F: FnOnce(&'a [u8]) -> Option<usize>,
  {
    let bounded = self.bounded;
    let line_start = self.pos;
    let rem = bounded.len().wrapping_sub(line_start);
    if cr >= rem.saturating_sub(1) {
      if cr < rem {
        let abs_cr = line_start.wrapping_add(cr);
        // SAFETY: `cr < rem` implies `abs_cr < bounded.len()`.
        if unsafe { *bounded.get_unchecked(abs_cr) } == b'\r' {
          return RelaxedStep::Partial;
        }
        return RelaxedStep::Bare(abs_cr);
      }
      return RelaxedStep::Partial;
    }
    let abs_cr = line_start.wrapping_add(cr);
    // SAFETY: `cr < rem - 1` implies `abs_cr + 1 < bounded.len()`.
    let (b0, b1) = unsafe {
      (
        *bounded.get_unchecked(abs_cr),
        *bounded.get_unchecked(abs_cr.wrapping_add(1)),
      )
    };
    if b0 != b'\r' || b1 != b'\n' {
      return RelaxedStep::Bare(abs_cr);
    }
    let next_pos = abs_cr.wrapping_add(2);
    if self.written >= self.cap {
      return RelaxedStep::Overflow { next_pos };
    }
    // SAFETY: `line_start <= abs_cr < bounded.len()`.
    let body = unsafe { bounded.get_unchecked(line_start..abs_cr) };
    let Some(colon) = find_colon(body) else {
      return RelaxedStep::NoColon {
        line_end_at: abs_cr,
        next_pos,
      };
    };
    if colon >= cr {
      return RelaxedStep::NoColon {
        line_end_at: abs_cr,
        next_pos,
      };
    }
    if colon == 0 {
      return RelaxedStep::EmptyName {
        line_start,
        next_pos,
      };
    }
    // SAFETY: `0 < colon < cr == body.len()`, so `colon - 1 < body.len()`.
    let last_name = unsafe { *body.get_unchecked(colon.wrapping_sub(1)) };
    if last_name == b' ' || last_name == b'\t' {
      return RelaxedStep::WhitespaceBeforeColon {
        ws_at: line_start.wrapping_add(colon).wrapping_sub(1),
        next_pos,
      };
    }
    let raw_off = colon.wrapping_add(1);
    // SAFETY: `colon < body.len()`, so `raw_off <= body.len()`.
    let raw = unsafe { body.get_unchecked(raw_off..) };
    let (lead, val_len) = trim_ows_range(raw);
    let value_at = line_start.wrapping_add(raw_off).wrapping_add(lead);
    let span = HeaderSpan::from_bounded(line_start, colon, value_at, val_len);
    // SAFETY: `self.written < self.cap <= N`, so `self.written` is strictly in
    // bounds of `self.storage.spans`. All four coordinates lie inside
    // `line_start..abs_cr < next_pos <= bounded.len() <= u16::MAX`.
    unsafe {
      self
        .storage
        .spans
        .get_unchecked_mut(self.written)
        .write(span);
    }
    self.written = self.written.wrapping_add(1);
    self.pos = next_pos;
    RelaxedStep::Ok
  }

  /// Processes one relaxed header line whose CR/LF offset `cr`, optional `:`
  /// offset `colon`, and OWS-trimmed value range `(val_start_rel, val_len)`
  /// were already resolved in a single pass by the caller's long-line scanner.
  /// Independently validates and clamps all offsets inside this module so no
  /// span can exceed `line_start..abs_cr <= bounded.len()`.
  #[inline]
  pub(crate) fn step_relaxed_resolved(
    &mut self,
    cr: usize,
    colon: Option<usize>,
    val_start_rel: usize,
    val_len: usize,
  ) -> RelaxedStep {
    let bounded = self.bounded;
    let line_start = self.pos;
    let rem = bounded.len().wrapping_sub(line_start);
    if cr >= rem.saturating_sub(1) {
      if cr < rem {
        let abs_cr = line_start.wrapping_add(cr);
        // SAFETY: `cr < rem` implies `abs_cr < bounded.len()`.
        if unsafe { *bounded.get_unchecked(abs_cr) } == b'\r' {
          return RelaxedStep::Partial;
        }
        return RelaxedStep::Bare(abs_cr);
      }
      return RelaxedStep::Partial;
    }
    let abs_cr = line_start.wrapping_add(cr);
    // SAFETY: `cr < rem - 1` implies `abs_cr + 1 < bounded.len()`.
    let (b0, b1) = unsafe {
      (
        *bounded.get_unchecked(abs_cr),
        *bounded.get_unchecked(abs_cr.wrapping_add(1)),
      )
    };
    if b0 != b'\r' || b1 != b'\n' {
      return RelaxedStep::Bare(abs_cr);
    }
    let next_pos = abs_cr.wrapping_add(2);
    if self.written >= self.cap {
      return RelaxedStep::Overflow { next_pos };
    }
    let Some(colon) = colon else {
      return RelaxedStep::NoColon {
        line_end_at: abs_cr,
        next_pos,
      };
    };
    if colon >= cr {
      return RelaxedStep::NoColon {
        line_end_at: abs_cr,
        next_pos,
      };
    }
    // SAFETY: `line_start <= abs_cr < bounded.len()`.
    let body = unsafe { bounded.get_unchecked(line_start..abs_cr) };
    if colon == 0 {
      return RelaxedStep::EmptyName {
        line_start,
        next_pos,
      };
    }
    // SAFETY: `0 < colon < cr == body.len()`, so `colon - 1 < body.len()`.
    let last_name = unsafe { *body.get_unchecked(colon.wrapping_sub(1)) };
    if last_name == b' ' || last_name == b'\t' {
      return RelaxedStep::WhitespaceBeforeColon {
        ws_at: line_start.wrapping_add(colon).wrapping_sub(1),
        next_pos,
      };
    }
    let raw_off = colon.wrapping_add(1);
    let clamped_start = val_start_rel.max(raw_off).min(cr);
    let clamped_len = val_len.min(cr.wrapping_sub(clamped_start));
    let value_at = line_start.wrapping_add(clamped_start);
    let span = HeaderSpan::from_bounded(line_start, colon, value_at, clamped_len);
    // SAFETY: `self.written < self.cap <= N`, so `self.written` is strictly in
    // bounds of `self.storage.spans`. Clamping guarantees all four coordinates
    // lie inside `line_start..abs_cr < next_pos <= bounded.len() <= u16::MAX`.
    unsafe {
      self
        .storage
        .spans
        .get_unchecked_mut(self.written)
        .write(span);
    }
    self.written = self.written.wrapping_add(1);
    self.pos = next_pos;
    RelaxedStep::Ok
  }
}

/// Completed head block with `written` initialized spans not yet committed to
/// `storage.len`.
///
/// Dropping a `FinishedHead` without calling [`commit`](Self::commit) leaves
/// `storage.len == 0` (transactional rollback on semantic validation errors).
pub(crate) struct FinishedHead<'a, 's, const N: usize> {
  block: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  written: usize,
}

impl<'a, 's, const N: usize> FinishedHead<'a, 's, N> {
  /// The complete head block (including terminating CRLFCRLF).
  #[inline(always)]
  pub(crate) const fn block(&self) -> &'a [u8] {
    self.block
  }

  /// Temporary view over the initialized spans before committing `storage.len`
  /// (used by strict semantic validation so errors still leave `slots` empty).
  #[inline(always)]
  pub(crate) fn as_bound_spans(&self) -> BoundSpans<'a, '_> {
    // SAFETY: By `HeadSpanWriter` / `RelaxedSpanWriter` invariant,
    // `self.written <= N`, `self.storage.spans[..self.written]` are
    // initialized, and every span lies within `self.block`.
    let spans = unsafe {
      core::slice::from_raw_parts(
        self.storage.spans.as_ptr().cast::<HeaderSpan>(),
        self.written,
      )
    };
    BoundSpans {
      head: self.block,
      spans,
    }
  }

  /// Commits `self.written` into `self.storage.len` and returns the bound spans
  /// borrowing `storage` for `'s`.
  #[inline(always)]
  pub(crate) fn commit(self) -> BoundSpans<'a, 's> {
    self.storage.len = self.written;
    let storage: &'s SpanStorage<N> = self.storage;
    BoundSpans {
      head: self.block,
      spans: storage.as_slice(),
    }
  }
}

// ── Section 3: Fast OWS Trimming ──────────────────────────────────────────────

/// Splits leading RFC 9110 §5.6.3 OWS (SP/HTAB) from `bytes`, keeping the
/// 0/1-space hot path branch-minimal and outlining rare multi-OWS runs so
/// strict SIMD head loops keep `KeyFields` and vector state in registers.
#[inline(always)]
fn split_leading_ows_fast(bytes: &[u8]) -> (usize, &[u8]) {
  let len = bytes.len();
  if len == 0 {
    return (0, bytes);
  }
  // SAFETY: `len > 0`, so index `0` is in bounds.
  let b0 = unsafe { *bytes.get_unchecked(0) };
  if b0 != b' ' && b0 != b'\t' {
    return (0, bytes);
  }
  if b0 == b' ' {
    if len == 1 {
      // SAFETY: `len == 1`, so `1..` is empty and in bounds.
      return (1, unsafe { bytes.get_unchecked(1..) });
    }
    // SAFETY: `len >= 2`, so index `1` is in bounds.
    let b1 = unsafe { *bytes.get_unchecked(1) };
    if b1 != b' ' && b1 != b'\t' {
      // SAFETY: `len >= 2`, so `1..` is in bounds.
      return (1, unsafe { bytes.get_unchecked(1..) });
    }
    let lead = skip_ows_from_slow(bytes, 2);
    // SAFETY: `skip_ows_from_slow` returns `lead <= bytes.len()`.
    return (lead, unsafe { bytes.get_unchecked(lead..) });
  }
  let lead = skip_ows_from_slow(bytes, 1);
  // SAFETY: `skip_ows_from_slow` returns `lead <= bytes.len()`.
  (lead, unsafe { bytes.get_unchecked(lead..) })
}

#[cold]
#[inline(never)]
fn skip_ows_from_slow(raw: &[u8], i: usize) -> usize {
  skip_ows_from_inline(raw, i)
}

#[cold]
#[inline(never)]
fn trim_trailing_ows_slow(raw: &[u8], start: usize, end: usize) -> usize {
  trim_trailing_ows_inline(raw, start, end)
}

/// Returns `(lead_ows, trimmed_len)` for `raw` (`lead_ows + trimmed_len <= raw.len()`).
///
/// Kept 100% leaf-inline (no `#[inline(never)]` call) for relaxed head scanning
/// and `HeadView` field splitting so callers avoid call-clobber spills.
#[inline(always)]
fn trim_ows_range(raw: &[u8]) -> (usize, usize) {
  let len = raw.len();
  if len == 0 {
    return (0, 0);
  }
  // SAFETY: `len > 0`, so index `0` is in bounds.
  let b0 = unsafe { *raw.get_unchecked(0) };
  let start = if b0 == b' ' {
    if len > 1 {
      // SAFETY: `len > 1`, so index `1` is in bounds.
      let b1 = unsafe { *raw.get_unchecked(1) };
      if b1 == b' ' || b1 == b'\t' {
        skip_ows_from_inline(raw, 2)
      } else {
        1
      }
    } else {
      return (1, 0);
    }
  } else if b0 == b'\t' {
    skip_ows_from_inline(raw, 1)
  } else {
    0
  };
  if start >= len {
    return (start, 0);
  }
  // SAFETY: `start < len`, so `len - 1 < raw.len()`.
  let last = unsafe { *raw.get_unchecked(len.wrapping_sub(1)) };
  let end = if last == b' ' || last == b'\t' {
    trim_trailing_ows_inline(raw, start, len.wrapping_sub(1))
  } else {
    len
  };
  (start, end.wrapping_sub(start))
}

#[inline(always)]
fn skip_ows_from_inline(raw: &[u8], mut i: usize) -> usize {
  let len = raw.len();
  while i < len {
    // SAFETY: loop guard guarantees `i < raw.len()`.
    let b = unsafe { *raw.get_unchecked(i) };
    if b != b' ' && b != b'\t' {
      break;
    }
    i = i.wrapping_add(1);
  }
  i
}

#[inline(always)]
fn trim_trailing_ows_inline(raw: &[u8], start: usize, mut end: usize) -> usize {
  while end > start {
    let idx = end.wrapping_sub(1);
    // SAFETY: `start < end <= raw.len()`, so `idx < raw.len()`.
    let b = unsafe { *raw.get_unchecked(idx) };
    if b != b' ' && b != b'\t' {
      break;
    }
    end = idx;
  }
  end
}

// ── Section 4: ASCII-Verified &str Helpers (Zero Redundant UTF-8 Scans) ───────

/// Matches `body == b"GET / HTTP/1.1"`, returning input-borrowed `("GET", "/")`.
#[inline(always)]
pub(crate) fn match_get_root_h11_body(body: &[u8]) -> Option<(&str, &str)> {
  if body == b"GET / HTTP/1.1" {
    // SAFETY: Equality with `b"GET / HTTP/1.1"` proves `body.len() == 14`,
    // `body[0..3] == *b"GET"` (ASCII), and `body[4..5] == *b"/"` (ASCII).
    unsafe {
      let method = core::str::from_utf8_unchecked(body.get_unchecked(..3));
      let slash = core::str::from_utf8_unchecked(body.get_unchecked(4..5));
      Some((method, slash))
    }
  } else {
    None
  }
}

/// Matches `body == b"HTTP/1.1 200 OK"`, returning the input-borrowed `b"OK"`.
#[inline(always)]
pub(crate) fn match_http11_200_ok_body(body: &[u8]) -> Option<&[u8]> {
  if body == b"HTTP/1.1 200 OK" {
    // SAFETY: Equality with `b"HTTP/1.1 200 OK"` proves `body.len() == 15`.
    Some(unsafe { body.get_unchecked(13..15) })
  } else {
    None
  }
}

/// Matches `after_method == b"/ HTTP/1.1"` or `b"/ HTTP/1.0"`, returning the
/// input-borrowed `"/"` slice and parsed [`Version`].
#[inline(always)]
pub(crate) fn match_root_h11_or_h10(after_method: &[u8]) -> Option<(&str, Version)> {
  if after_method == b"/ HTTP/1.1" {
    // SAFETY: Equality proves `after_method.len() == 10` and byte 0 is `b'/'` (ASCII).
    let slash = unsafe { core::str::from_utf8_unchecked(after_method.get_unchecked(..1)) };
    return Some((slash, Version::Http11));
  }
  if after_method == b"/ HTTP/1.0" {
    // SAFETY: Equality proves `after_method.len() == 10` and byte 0 is `b'/'` (ASCII).
    let slash = unsafe { core::str::from_utf8_unchecked(after_method.get_unchecked(..1)) };
    return Some((slash, Version::Http10));
  }
  None
}

/// Matches an ASCII method literal followed by SP and borrows the method slice
/// directly from `body` without UTF-8 re-checking.
#[inline(always)]
fn strip_ascii_method_sp<'a, const N: usize>(
  body: &'a [u8],
  prefix: &[u8; N],
) -> Option<(&'a str, &'a [u8])> {
  let rest = body.strip_prefix(prefix)?;
  // SAFETY: Called only by `strip_common_method` with non-empty pure-ASCII
  // literal prefixes ending in `b' '` (`N >= 2`). `strip_prefix` proved
  // `body.len() >= N` and `body[..N - 1] == prefix[..N - 1]`, which is ASCII.
  let method = unsafe { core::str::from_utf8_unchecked(body.get_unchecked(..N.wrapping_sub(1))) };
  Some((method, rest))
}

/// Fast literal split for the five most common HTTP request methods followed by
/// a single SP (`GET `, `POST `, `HEAD `, `PUT `, `DELETE `), borrowing the
/// method slice directly from `body`.
#[inline(always)]
pub(crate) fn strip_common_method(body: &[u8]) -> Option<(&str, &[u8])> {
  if let Some(pair) = strip_ascii_method_sp(body, b"GET ") {
    return Some(pair);
  }
  if let Some(pair) = strip_ascii_method_sp(body, b"POST ") {
    return Some(pair);
  }
  if let Some(pair) = strip_ascii_method_sp(body, b"HEAD ") {
    return Some(pair);
  }
  if let Some(pair) = strip_ascii_method_sp(body, b"PUT ") {
    return Some(pair);
  }
  if let Some(pair) = strip_ascii_method_sp(body, b"DELETE ") {
    return Some(pair);
  }
  None
}

/// Matches the eight standard HTTP request methods and returns `bytes` as
/// `&str` without re-validating UTF-8.
#[inline(always)]
pub(crate) fn match_known_method(bytes: &[u8]) -> Option<&str> {
  if matches!(
    bytes,
    b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT"
  ) {
    // SAFETY: Every matched literal is pure ASCII, hence valid UTF-8.
    Some(unsafe { core::str::from_utf8_unchecked(bytes) })
  } else {
    None
  }
}

/// Validates a non-empty `token` (`1*tchar`) and returns it as `&str` without
/// re-scanning UTF-8. Returns `Err(offset)` for the first non-`tchar` byte.
#[inline]
pub(crate) fn parse_token_str(bytes: &[u8]) -> Result<&str, usize> {
  if let Some(at) = first_non_token_byte(bytes) {
    return Err(at);
  }
  // SAFETY: The compile-time `const` assertion above proves every byte accepted
  // by `is_token_byte` (and therefore `first_non_token_byte`) is ASCII `< 0x80`,
  // so `bytes` is valid UTF-8.
  Ok(unsafe { core::str::from_utf8_unchecked(bytes) })
}

/// Token proving `self.bytes[..self.stop]` is a valid non-empty ASCII
/// `origin-form` prefix (`b'/'` followed by `ORIGIN_FAST_LUT` bytes, never
/// containing `b' '`).
#[derive(Copy, Clone)]
pub(crate) struct StrictOriginPrefix<'a> {
  bytes: &'a [u8],
  stop: usize,
}

impl<'a> StrictOriginPrefix<'a> {
  /// Byte offset where the fast ASCII origin scan stopped (`1 <= stop < bytes.len()`).
  #[inline(always)]
  pub(crate) const fn stop(&self) -> usize {
    self.stop
  }

  /// Borrows the already-validated ASCII `origin-form` prefix
  /// `self.bytes[..self.stop]` as `&str` without re-validating UTF-8.
  #[inline(always)]
  pub(crate) fn as_str(&self) -> &'a str {
    // SAFETY: `StrictOriginPrefix` is only minted by `scan_strict_origin_fast`
    // after proving `1 <= self.stop <= self.bytes.len()`, `self.bytes[0] == b'/'`,
    // and every byte in `self.bytes[1..self.stop]` passes `ORIGIN_FAST_LUT`
    // (pure ASCII `< 0x80`, compile-time proved).
    unsafe { core::str::from_utf8_unchecked(self.bytes.get_unchecked(..self.stop)) }
  }

  /// Validates only `self.bytes[self.stop..end]` as UTF-8 (reporting any UTF-8
  /// error at its exact offset within `self.bytes`) and returns
  /// `(full_target_str, suffix_str)` without re-scanning
  /// `self.bytes[..self.stop]`.
  #[inline]
  pub(crate) fn finish_utf8_up_to(&self, end: usize) -> Result<(&'a str, &'a str), usize> {
    let clamped_end = end.max(self.stop).min(self.bytes.len());
    // SAFETY: `self.stop <= clamped_end <= self.bytes.len()`.
    let suffix_bytes = unsafe { self.bytes.get_unchecked(self.stop..clamped_end) };
    let suffix =
      core::str::from_utf8(suffix_bytes).map_err(|e| self.stop.wrapping_add(e.valid_up_to()))?;
    // SAFETY: `self.bytes[..self.stop]` is proven pure ASCII (hence valid UTF-8
    // ending on a char boundary) and `self.bytes[self.stop..clamped_end]` just
    // passed `core::str::from_utf8`, so their concatenation
    // `self.bytes[..clamped_end]` is valid UTF-8.
    let full = unsafe { core::str::from_utf8_unchecked(self.bytes.get_unchecked(..clamped_end)) };
    Ok((full, suffix))
  }
}

/// Outcome of scanning a strict request-target for a fast ASCII `origin-form`
/// prefix without percent-escapes.
pub(crate) enum StrictOriginScan<'a> {
  /// Entire slice is a valid ASCII `origin-form` target.
  Complete(&'a str),
  /// Slice is empty or does not begin with `b'/'`.
  NotOrigin,
  /// Leading prefix `..prefix.stop()` (`>= 1`) is valid ASCII `origin-form`
  /// with no SP; caller continues from `prefix.stop()` without rescanning.
  Prefix(StrictOriginPrefix<'a>),
}

/// Validates a fast ASCII RFC 9112 §3.2.1 `origin-form` target (no `%`-escapes)
/// using SIMD nibble-LUT classification for `>= 16 B` tails and a 4-byte
/// unrolled pointer walk over `ORIGIN_FAST_LUT` for shorter tails, preserving
/// any validated prefix in [`StrictOriginPrefix`] when stopping at `%`, SP, or
/// an invalid byte so callers never revalidate the proven prefix.
#[inline(always)]
pub(crate) fn scan_strict_origin_fast(bytes: &[u8]) -> StrictOriginScan<'_> {
  let len = bytes.len();
  if len == 0 {
    return StrictOriginScan::NotOrigin;
  }
  let start = bytes.as_ptr();
  // SAFETY: `len > 0`, so `*start` lies within `bytes`.
  if unsafe { *start } != b'/' {
    return StrictOriginScan::NotOrigin;
  }
  let tail_len = len.wrapping_sub(1);
  // SAFETY: `len >= 1`, so `start + 1` and `start + len` lie within `bytes`
  // (one-past-the-end inclusive).
  let tail_start = unsafe { start.add(1) };
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  let stop_ptr = if tail_len >= 16 {
    // SAFETY: `tail_start..end` is a readable byte range of length `tail_len`.
    unsafe { scan_origin_fast_simd(tail_start, end) }
  } else {
    // SAFETY: `tail_start..end` is a readable byte range inside `bytes`.
    unsafe { scan_lut_scalar_ptr(tail_start, end, &swar::ORIGIN_FAST_LUT) }
  };
  if stop_ptr < end {
    // SAFETY: `start < stop_ptr < end`, both derived from `bytes`.
    let stop = unsafe { stop_ptr.offset_from_unsigned(start) };
    return StrictOriginScan::Prefix(StrictOriginPrefix { bytes, stop });
  }
  // SAFETY: Byte `0` is `b'/'` (ASCII), and every byte in `bytes[1..len]`
  // passed `ORIGIN_LO_LUT`/`ORIGIN_FAST_LUT`, whose compile-time `const` proof
  // guarantees every accepted byte is ASCII `< 0x80`, so `bytes` is valid UTF-8.
  StrictOriginScan::Complete(unsafe { core::str::from_utf8_unchecked(bytes) })
}

/// Validates a non-empty RFC 3986 §3.2.2 `reg-name [":" *DIGIT]` authority
/// without `%`-escapes or IP-literals using SIMD nibble-LUT classification for
/// `>= 16 B` inputs and a 4-byte unrolled `REG_NAME_LUT` walk for shorter ones.
#[inline(always)]
pub(crate) fn is_simple_host_authority_fast(bytes: &[u8]) -> bool {
  let len = bytes.len();
  if len == 0 {
    return false;
  }
  let start = bytes.as_ptr();
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 16 {
    // SAFETY: `start..end` is a readable byte range of length `len >= 16`.
    unsafe { validate_simple_host_simd(start, len, end) }
  } else {
    // SAFETY: `start..end` is a readable byte range of length `len`.
    unsafe { validate_simple_host_scalar(start, len) }
  }
}

/// Outcome of scanning a relaxed `target_bytes` slice immediately preceding
/// `b" HTTP/1.1"` in a request-line.
pub(crate) enum RelaxedOriginH11<'a> {
  /// Proven valid UTF-8 origin-form target (`/` followed by non-SP UTF-8 bytes)
  /// immediately followed by `b" HTTP/1.1"`.
  Origin(&'a str),
  /// Target prefix before any embedded SP failed UTF-8 validation at this exact
  /// byte offset (matching `core::str::from_utf8`'s `valid_up_to()`).
  InvalidUtf8(usize),
  /// Embedded SP inside `target_bytes` at `sp < target_bytes.len()`, with
  /// `target` validated as UTF-8 origin-form (`target_bytes[..sp]`).
  EmbeddedSp { target: &'a str, sp: usize },
  /// `target_bytes` is empty or does not start with `b'/'`.
  NotOrigin,
}

/// Single-pass 64-bit SWAR scanner for relaxed origin-form targets: verifies
/// `bytes` begins with `b'/'`, contains no `b' '`, and is pure ASCII (`< 0x80`).
///
/// Returns `Ok(str)` on pure-ASCII match without a second UTF-8 scan, or
/// `Err(stop)` with the exact first byte offset that is either `>= 0x80` or
/// `b' '` (`0` when `bytes` is empty or does not begin with `b'/'`). Every byte
/// in `bytes[..stop]` is guaranteed pure ASCII (`< 0x80`) and `!= b' '`.
#[inline(always)]
fn relaxed_origin_ascii_str_or_stop(bytes: &[u8]) -> Result<&str, usize> {
  let len = bytes.len();
  if len == 0 {
    return Err(0);
  }
  let start = bytes.as_ptr();
  // SAFETY: `len > 0`, so `start` is readable.
  if unsafe { *start } != b'/' {
    return Err(0);
  }
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `bytes`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `bytes`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let bad = (word & HI) | has_zero_byte(word ^ SP_SPLAT);
      if bad != 0 {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        return Err(off.wrapping_add((bad.trailing_zeros() >> 3) as usize));
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      // Every byte in `end_8..ptr` was already inspected and was neither
      // non-ASCII nor `b' '`, so the lowest flagged lane here is exact.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      let bad = (word & HI) | has_zero_byte(word ^ SP_SPLAT);
      if bad != 0 {
        return Err(
          len
            .wrapping_sub(8)
            .wrapping_add((bad.trailing_zeros() >> 3) as usize),
        );
      }
    }
  } else {
    while ptr < end {
      // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
      let b = unsafe { *ptr };
      if (b & 0x80) != 0 || b == b' ' {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        return Err(unsafe { ptr.offset_from_unsigned(start) });
      }
      // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
      ptr = unsafe { ptr.add(1) };
    }
  }
  // SAFETY: Every byte in `bytes[0..len]` was checked to have bit 7 clear
  // (`< 0x80`, pure ASCII), so `bytes` is valid UTF-8.
  Ok(unsafe { core::str::from_utf8_unchecked(bytes) })
}

/// Single-pass relaxed origin-form target validator for slices immediately
/// preceding `b" HTTP/1.1"`: resumes SP search and UTF-8 validation from the
/// exact stop offset of the ASCII SWAR prefix so neither search nor UTF-8
/// validation ever rescans the proven ASCII prefix.
#[inline(always)]
pub(crate) fn scan_relaxed_origin_h11(target_bytes: &[u8]) -> RelaxedOriginH11<'_> {
  match relaxed_origin_ascii_str_or_stop(target_bytes) {
    Ok(path_and_query) => RelaxedOriginH11::Origin(path_and_query),
    Err(0) => RelaxedOriginH11::NotOrigin,
    Err(stop) => {
      // `stop >= 1` and `stop < target_bytes.len()`, `target_bytes[0] == b'/'`,
      // and every byte in `target_bytes[..stop]` is `< 0x80` and `!= b' '`.
      // SAFETY: `stop < target_bytes.len()`.
      let tail = unsafe { target_bytes.get_unchecked(stop..) };
      match swar::find_byte(tail, b' ') {
        None => match core::str::from_utf8(tail) {
          Ok(_) => {
            // SAFETY: `target_bytes[..stop]` is proven pure ASCII (`< 0x80`,
            // complete 1-byte UTF-8 scalars) and `tail == target_bytes[stop..]`
            // passed `core::str::from_utf8`, so `target_bytes` is valid UTF-8.
            RelaxedOriginH11::Origin(unsafe { core::str::from_utf8_unchecked(target_bytes) })
          }
          Err(err) => RelaxedOriginH11::InvalidUtf8(stop.wrapping_add(err.valid_up_to())),
        },
        Some(sp_rel) => {
          // SAFETY: `find_byte` returns `sp_rel < tail.len()`.
          let tail_before_sp = unsafe { tail.get_unchecked(..sp_rel) };
          match core::str::from_utf8(tail_before_sp) {
            Ok(_) => {
              let sp = stop.wrapping_add(sp_rel);
              // SAFETY: `sp < target_bytes.len()`, `target_bytes[..stop]` is
              // proven pure ASCII, and `target_bytes[stop..sp]` passed
              // `core::str::from_utf8`, so `target_bytes[..sp]` is valid UTF-8.
              let target =
                unsafe { core::str::from_utf8_unchecked(target_bytes.get_unchecked(..sp)) };
              RelaxedOriginH11::EmbeddedSp { target, sp }
            }
            Err(err) => RelaxedOriginH11::InvalidUtf8(stop.wrapping_add(err.valid_up_to())),
          }
        }
      }
    }
  }
}

// ── Section 5: Overlapping-Tail Pointer-Walk SWAR Scanners ────────────────────

/// Finds the first occurrence of `needle` in `bytes` using 64-bit SWAR with an
/// overlapping 8-byte tail load for `len >= 8`.
#[inline(always)]
pub(crate) fn find_byte_swar_fast(bytes: &[u8], needle: u8) -> Option<usize> {
  let len = bytes.len();
  let start = bytes.as_ptr();
  let splat = u64::from(needle).wrapping_mul(LO);
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `bytes`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `bytes`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ splat);
      if mask != 0 {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        return Some(off.wrapping_add((mask.trailing_zeros() >> 3) as usize));
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      // Every byte in `end_8..ptr` was already inspected and did not match.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ splat);
      if mask != 0 {
        return Some(
          len
            .wrapping_sub(8)
            .wrapping_add((mask.trailing_zeros() >> 3) as usize),
        );
      }
    }
    return None;
  }
  while ptr < end {
    // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
    if unsafe { *ptr } == needle {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Some(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  None
}

/// Finds the first `b':'`, `b'\r'`, or `b'\n'` byte in `bytes` using 64-bit
/// SWAR with an overlapping 8-byte tail load for `len >= 8`.
#[inline(always)]
pub(crate) fn find_colon_or_eol_swar_fast(bytes: &[u8]) -> Option<usize> {
  let len = bytes.len();
  let start = bytes.as_ptr();
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `bytes`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `bytes`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ COLON_SPLAT)
        | has_zero_byte(word ^ CR_SPLAT)
        | has_zero_byte(word ^ LF_SPLAT);
      if mask != 0 {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        return Some(off.wrapping_add((mask.trailing_zeros() >> 3) as usize));
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      // Every byte in `end_8..ptr` was already inspected and was none of `:`, CR, LF.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ COLON_SPLAT)
        | has_zero_byte(word ^ CR_SPLAT)
        | has_zero_byte(word ^ LF_SPLAT);
      if mask != 0 {
        return Some(
          len
            .wrapping_sub(8)
            .wrapping_add((mask.trailing_zeros() >> 3) as usize),
        );
      }
    }
    return None;
  }
  while ptr < end {
    // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
    let b = unsafe { *ptr };
    if b == b':' || b == b'\r' || b == b'\n' {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Some(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  None
}

/// Finds the first `b'\r'` or `b'\n'` byte in `bytes` using 64-bit SWAR with an
/// overlapping 8-byte tail load for `len >= 8`.
#[inline(always)]
pub(crate) fn find_cr_or_lf_swar_fast(bytes: &[u8]) -> Option<usize> {
  let len = bytes.len();
  let start = bytes.as_ptr();
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `bytes`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `bytes`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ CR_SPLAT) | has_zero_byte(word ^ LF_SPLAT);
      if mask != 0 {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        return Some(off.wrapping_add((mask.trailing_zeros() >> 3) as usize));
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      // Every byte in `end_8..ptr` was already inspected and was neither CR nor LF.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ CR_SPLAT) | has_zero_byte(word ^ LF_SPLAT);
      if mask != 0 {
        return Some(
          len
            .wrapping_sub(8)
            .wrapping_add((mask.trailing_zeros() >> 3) as usize),
        );
      }
    }
    return None;
  }
  while ptr < end {
    // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
    let b = unsafe { *ptr };
    if b == b'\r' || b == b'\n' {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Some(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  None
}

/// Inspects only the flagged lanes of an 8-byte SWAR field-value word,
/// returning `Some(lane)` for the first non-HTAB flagged lane.
///
/// # Safety
///
/// `ptr` must be valid for 8 byte reads, and `flagged` must only have bit 7 set
/// in lanes `0..8` whose byte is in `0x00..=0x1F | {0x7F}`.
#[inline(always)]
unsafe fn first_disallowed_flagged_lane(ptr: *const u8, mut flagged: u64) -> Option<usize> {
  while flagged != 0 {
    let lane = (flagged.trailing_zeros() >> 3) as usize;
    // SAFETY: `flagged` only sets bit 7 of lanes `0..=7`, so `lane < 8`, and
    // caller guarantees `ptr` is valid for 8 byte reads.
    if unsafe { *ptr.add(lane) } != b'\t' {
      return Some(lane);
    }
    flagged &= flagged.wrapping_sub(1);
  }
  None
}

/// Validates RFC 9110 §5.5 field-value bytes (`0x09 | 0x20..=0x7E | 0x80..=0xFF`)
/// using 64-bit SWAR with an overlapping 8-byte tail and direct `trailing_zeros`
/// inspection of flagged lanes.
#[inline(always)]
pub(crate) fn validate_field_value_swar_fast(bytes: &[u8]) -> Result<(), usize> {
  let len = bytes.len();
  let start = bytes.as_ptr();
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `bytes`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `bytes`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let low = word & LOW_7;
      let flagged = (!((low | HI).wrapping_sub(SP_SPLAT)) | low.wrapping_add(LO)) & !word & HI;
      if flagged != 0
        && let Some(lane) = {
          // SAFETY: `ptr <= end_8` gives 8 readable bytes; `flagged` only marks
          // lanes `< 0x20` or `== 0x7F`, of which only `b'\t'` is legal.
          unsafe { first_disallowed_flagged_lane(ptr, flagged) }
        }
      {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        return Err(off.wrapping_add(lane));
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      // No disallowed byte exists in `end_8..ptr` (any `b'\t'` there is skipped
      // by `first_disallowed_flagged_lane`), so the first disallowed lane here
      // is the exact first disallowed byte in `bytes`.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      let low = word & LOW_7;
      let flagged = (!((low | HI).wrapping_sub(SP_SPLAT)) | low.wrapping_add(LO)) & !word & HI;
      if flagged != 0
        && let Some(lane) = {
          // SAFETY: `end_8` gives 8 readable bytes; `flagged` marks `< 0x20` / `0x7F`.
          unsafe { first_disallowed_flagged_lane(end_8, flagged) }
        }
      {
        return Err(len.wrapping_sub(8).wrapping_add(lane));
      }
    }
    return Ok(());
  }
  while ptr < end {
    // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
    if !is_reason_byte(unsafe { *ptr }) {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Err(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  Ok(())
}

/// Four-byte unrolled pointer-walk lookup over a 256-entry `tchar` LUT.
#[inline(always)]
pub(crate) fn first_non_token_byte_fast(bytes: &[u8], lut: &[bool; 256]) -> Option<usize> {
  let len = bytes.len();
  let start = bytes.as_ptr();
  let mut ptr = start;
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  if len >= 4 {
    // SAFETY: `len >= 4`, so `end_4 = start + len - 4` is in bounds of `bytes`.
    let end_4 = unsafe { start.add(len.wrapping_sub(4)) };
    while ptr <= end_4 {
      // SAFETY: `ptr <= end_4`, so 4 bytes from `ptr` lie within `bytes`, and
      // every `u8` index `0..=255` lies within `lut: &[bool; 256]`.
      let (a, b, c, d) = unsafe {
        (
          *lut.get_unchecked(usize::from(*ptr)),
          *lut.get_unchecked(usize::from(*ptr.add(1))),
          *lut.get_unchecked(usize::from(*ptr.add(2))),
          *lut.get_unchecked(usize::from(*ptr.add(3))),
        )
      };
      if !(a & b & c & d) {
        // SAFETY: `ptr >= start` and both derive from `bytes`.
        let off = unsafe { ptr.offset_from_unsigned(start) };
        if !a {
          return Some(off);
        }
        if !b {
          return Some(off.wrapping_add(1));
        }
        if !c {
          return Some(off.wrapping_add(2));
        }
        return Some(off.wrapping_add(3));
      }
      // SAFETY: `ptr <= end - 4`, so `ptr + 4 <= end`.
      ptr = unsafe { ptr.add(4) };
    }
  }
  while ptr < end {
    // SAFETY: `ptr < end` gives a valid byte in `bytes`, and `u8` indexes `lut`.
    if !unsafe { *lut.get_unchecked(usize::from(*ptr)) } {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Some(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  None
}

// ── Section 6: Fused HeadView Field-Line Splitters ────────────────────────────

/// Finds the first `b':'` in `rest` while proving every preceding byte is pure
/// ASCII (`< 0x80`), returning `(name_str, after_colon, colon_offset)`.
#[inline(always)]
fn find_colon_ascii(rest: &[u8]) -> Option<(&str, &[u8], usize)> {
  let len = rest.len();
  let start = rest.as_ptr();
  let mut ptr = start;
  // SAFETY: `len == rest.len()`, so `end` is one-past-the-end of `rest`.
  let end = unsafe { start.add(len) };
  if len >= 8 {
    // SAFETY: `len >= 8`, so `end_8 = start + len - 8` is in bounds of `rest`.
    let end_8 = unsafe { start.add(len.wrapping_sub(8)) };
    while ptr <= end_8 {
      // SAFETY: `ptr <= end_8`, so 8 bytes from `ptr` lie within `rest`.
      let word = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
      let mask = has_zero_byte(word ^ COLON_SPLAT);
      if mask != 0 {
        let tz = mask.trailing_zeros();
        let lane = (tz >> 3) as usize;
        let prefix_mask = 1u64.wrapping_shl(tz & !7u32).wrapping_sub(1);
        if (word & HI & prefix_mask) != 0 {
          return None;
        }
        // SAFETY: `ptr >= start` and both derive from `rest`.
        let colon = unsafe { ptr.offset_from_unsigned(start) }.wrapping_add(lane);
        // SAFETY: `colon < len`, and every byte in `rest[..colon]` has bit 7
        // clear (ASCII => valid UTF-8).
        unsafe {
          let name = core::str::from_utf8_unchecked(rest.get_unchecked(..colon));
          let after = rest.get_unchecked(colon.wrapping_add(1)..);
          return Some((name, after, colon));
        }
      }
      if (word & HI) != 0 {
        return None;
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
  }
  while ptr < end {
    // SAFETY: `ptr < end`, so `*ptr` lies within `rest`.
    let b = unsafe { *ptr };
    if b == b':' {
      // SAFETY: `ptr >= start` and both derive from `rest`.
      let colon = unsafe { ptr.offset_from_unsigned(start) };
      // SAFETY: `colon < len`, and every byte in `rest[..colon]` has bit 7
      // clear (ASCII => valid UTF-8).
      unsafe {
        let name = core::str::from_utf8_unchecked(rest.get_unchecked(..colon));
        let after = rest.get_unchecked(colon.wrapping_add(1)..);
        return Some((name, after, colon));
      }
    }
    if (b & 0x80) != 0 {
      return None;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  None
}

/// Splits one validated field line starting at `at` in `head`, validating ASCII
/// on the field name in the same SWAR pass that locates `:` and returning
/// `(name, trimmed_value, next_at)`.
#[inline]
pub(crate) fn split_validated_field_line_ascii(
  head: &[u8],
  at: usize,
) -> Option<(&str, &[u8], usize)> {
  if at >= head.len() {
    return None;
  }
  // SAFETY: `at < head.len()`.
  if unsafe { *head.get_unchecked(at) } == b'\r' {
    return None;
  }
  // SAFETY: `at < head.len()`.
  let rest = unsafe { head.get_unchecked(at..) };
  let (name, after_colon, colon) = find_colon_ascii(rest)?;
  let cr = swar::find_byte(after_colon, b'\r')?;
  if cr >= after_colon.len().saturating_sub(1) {
    return None;
  }
  // SAFETY: `cr < after_colon.len() - 1`, so `cr` and `cr + 1` are in bounds.
  let (b0, b1) = unsafe {
    (
      *after_colon.get_unchecked(cr),
      *after_colon.get_unchecked(cr.wrapping_add(1)),
    )
  };
  if b0 != b'\r' || b1 != b'\n' {
    return None;
  }
  // SAFETY: `cr < after_colon.len()`.
  let raw_value = unsafe { after_colon.get_unchecked(..cr) };
  let (lead, val_len) = trim_ows_range(raw_value);
  // SAFETY: `lead + val_len <= raw_value.len()`.
  let value = unsafe { raw_value.get_unchecked(lead..lead.wrapping_add(val_len)) };
  let next_at = at
    .wrapping_add(colon)
    .wrapping_add(1)
    .wrapping_add(cr)
    .wrapping_add(2);
  Some((name, value, next_at))
}

/// Splits one validated field line starting at `at` in `head` without UTF-8 or
/// OWS trimming (used by `HeadView::header_all` to skip work on non-matching
/// headers).
#[inline]
pub(crate) fn split_validated_field_line_bytes(
  head: &[u8],
  at: usize,
) -> Option<(&[u8], &[u8], usize)> {
  if at >= head.len() {
    return None;
  }
  // SAFETY: `at < head.len()`.
  if unsafe { *head.get_unchecked(at) } == b'\r' {
    return None;
  }
  // SAFETY: `at < head.len()`.
  let rest = unsafe { head.get_unchecked(at..) };
  let colon = find_byte_swar_fast(rest, b':')?;
  // SAFETY: `find_byte_swar_fast` returns `colon < rest.len()`.
  let (name_bytes, after_colon) = unsafe {
    (
      rest.get_unchecked(..colon),
      rest.get_unchecked(colon.wrapping_add(1)..),
    )
  };
  let cr = swar::find_byte(after_colon, b'\r')?;
  if cr >= after_colon.len().saturating_sub(1) {
    return None;
  }
  // SAFETY: `cr < after_colon.len() - 1`, so `cr` and `cr + 1` are in bounds.
  let (b0, b1) = unsafe {
    (
      *after_colon.get_unchecked(cr),
      *after_colon.get_unchecked(cr.wrapping_add(1)),
    )
  };
  if b0 != b'\r' || b1 != b'\n' {
    return None;
  }
  // SAFETY: `cr < after_colon.len()`.
  let raw_value = unsafe { after_colon.get_unchecked(..cr) };
  let next_at = at
    .wrapping_add(colon)
    .wrapping_add(1)
    .wrapping_add(cr)
    .wrapping_add(2);
  Some((name_bytes, raw_value, next_at))
}

// ── Section 7: Chunked Hot-Path Primitives ────────────────────────────────────

/// Pure-register ALU decode of one ASCII hex digit (`0..=15`) or `0xFF`.
#[inline(always)]
const fn decode_hex_nibble_alu(b: u8) -> u8 {
  let d = b.wrapping_sub(b'0');
  if d <= 9 {
    d
  } else {
    let a = (b | 0x20).wrapping_sub(b'a');
    if a <= 5 { a.wrapping_add(10) } else { 0xFF }
  }
}

/// Fast path for plain `1..=16 HEXDIG CRLF` chunk-size lines using pure-ALU
/// hex decoding (eliminating dependent L1 LUT loads per digit) and a single
/// dominating length bound.
#[inline(always)]
pub(crate) fn parse_plain_chunk_size_fast(input: &[u8]) -> Option<(u64, &[u8], usize)> {
  const MAX_HEX_DIGITS: usize = 16;
  let len = input.len();
  if len < 3 {
    return None;
  }
  let ptr = input.as_ptr();
  // SAFETY: `len >= 3`, so byte 0 lies within `input`.
  let n0 = decode_hex_nibble_alu(unsafe { *ptr });
  if n0 > 15 {
    return None;
  }
  let mut size = u64::from(n0);
  // Scan bytes `1..len.min(16)`. A 16-digit line closes with `\r\n` at bytes
  // `16..18` after the loop; any 17th digit or extension falls back to
  // `parse_size_line_slow`.
  let scan_end = len.min(MAX_HEX_DIGITS);
  let mut i = 1usize;
  while i < scan_end {
    // SAFETY: `i < scan_end <= len == input.len()`.
    let byte = unsafe { *ptr.add(i) };
    let n = decode_hex_nibble_alu(byte);
    if n <= 15 {
      size = (size << 4) | u64::from(n);
      i = i.wrapping_add(1);
      continue;
    }
    if byte == b'\r' {
      let lf_idx = i.wrapping_add(1);
      if lf_idx < len && {
        // SAFETY: `lf_idx < len == input.len()`.
        unsafe { *ptr.add(lf_idx) == b'\n' }
      } {
        let consumed = i.wrapping_add(2);
        // SAFETY: `lf_idx < len` implies `consumed = lf_idx + 1 <= len`.
        let after = unsafe { input.get_unchecked(consumed..) };
        return Some((size, after, consumed));
      }
      return None;
    }
    return None;
  }
  if scan_end == MAX_HEX_DIGITS && len >= MAX_HEX_DIGITS.wrapping_add(2) {
    // SAFETY: `len >= 18`, so bytes `16..18` lie within `input`.
    let crlf = u16::from_le(unsafe { ptr.add(MAX_HEX_DIGITS).cast::<u16>().read_unaligned() });
    if crlf == u16::from_le_bytes(*b"\r\n") {
      let consumed = MAX_HEX_DIGITS.wrapping_add(2);
      // SAFETY: `consumed == 18 <= len == input.len()`.
      let after = unsafe { input.get_unchecked(consumed..) };
      return Some((size, after, consumed));
    }
  }
  None
}

/// Outcome of splitting `chunk-data` and checking its trailing CRLF in
/// [`split_chunk_data_crlf`].
pub(crate) enum ChunkDataSplit<'a> {
  /// Complete `chunk-data` immediately followed by `\r\n`.
  Complete(&'a [u8]),
  /// Need more bytes (including a lone trailing `\r` right after `chunk-data`).
  Partial,
  /// Byte immediately after `chunk-data` is not `\r`.
  BadCr,
  /// Byte immediately after `chunk-data` is `\r`, next byte is not `\n`.
  BadLf,
}

/// Bounds-checked-once split of `size` octets of `chunk-data` plus its trailing
/// CRLF from `after_size`.
#[inline(always)]
pub(crate) fn split_chunk_data_crlf(after_size: &[u8], size: usize) -> ChunkDataSplit<'_> {
  let len = after_size.len();
  if len >= 2 && size <= len.wrapping_sub(2) {
    // SAFETY: `len >= 2` and `size <= len - 2`, so `..size`, `size`, and
    // `size + 1` all lie within `after_size`.
    let (b0, b1) = unsafe {
      (
        *after_size.get_unchecked(size),
        *after_size.get_unchecked(size.wrapping_add(1)),
      )
    };
    if b0 == b'\r' && b1 == b'\n' {
      // SAFETY: `size <= len - 2 < len`.
      return ChunkDataSplit::Complete(unsafe { after_size.get_unchecked(..size) });
    }
    if b0 == b'\r' {
      return ChunkDataSplit::BadLf;
    }
    return ChunkDataSplit::BadCr;
  }
  if size < len {
    // Exactly one byte follows `chunk-data` (`size == len - 1`).
    // SAFETY: `size < len == after_size.len()`.
    if unsafe { *after_size.get_unchecked(size) } == b'\r' {
      ChunkDataSplit::Partial
    } else {
      ChunkDataSplit::BadCr
    }
  } else {
    ChunkDataSplit::Partial
  }
}

// ── Section 8: Outbound Header Slice Fast Writer & SIMD Validator ───────────────

/// Little-endian 2-byte constant for `": "`.
const COLON_SP_U16_LE: u16 = u16::from_le_bytes(*b": ");

/// Little-endian 2-byte constant for `"\r\n"`.
const CRLF_U16_LE: u16 = u16::from_le_bytes(*b"\r\n");

/// Inline non-overlapping byte copy optimized for short HTTP field names and
/// values (`0..=64` bytes), using overlapping fixed-width transfers to avoid
/// per-field `memcpy` PLT calls while staying link-provably panic-free.
///
/// # Safety
///
/// `src` must be valid for `len` byte reads, `dst` must be valid for `len`
/// byte writes, and `src..src+len` must not overlap `dst..dst+len`.
#[inline(always)]
unsafe fn copy_small_unchecked(dst: *mut u8, src: *const u8, len: usize) {
  if len <= 32 {
    if len >= 16 {
      let tail = len.wrapping_sub(16);
      // SAFETY: `16 <= len <= 32`, `src` and `dst` are disjoint and valid for
      // `len` bytes, so both `0..16` and `tail..len` are valid non-overlapping
      // transfers between `src` and `dst`.
      unsafe {
        core::ptr::copy_nonoverlapping(src, dst, 16);
        core::ptr::copy_nonoverlapping(src.add(tail), dst.add(tail), 16);
      }
    } else if len >= 8 {
      let tail = len.wrapping_sub(8);
      // SAFETY: `8 <= len < 16`, disjoint valid `src` and `dst`.
      unsafe {
        core::ptr::copy_nonoverlapping(src, dst, 8);
        core::ptr::copy_nonoverlapping(src.add(tail), dst.add(tail), 8);
      }
    } else if len >= 4 {
      let tail = len.wrapping_sub(4);
      // SAFETY: `4 <= len < 8`, disjoint valid `src` and `dst`.
      unsafe {
        core::ptr::copy_nonoverlapping(src, dst, 4);
        core::ptr::copy_nonoverlapping(src.add(tail), dst.add(tail), 4);
      }
    } else if len >= 2 {
      let tail = len.wrapping_sub(2);
      // SAFETY: `2 <= len < 4`, disjoint valid `src` and `dst`.
      unsafe {
        core::ptr::copy_nonoverlapping(src, dst, 2);
        core::ptr::copy_nonoverlapping(src.add(tail), dst.add(tail), 2);
      }
    } else if len == 1 {
      // SAFETY: `len == 1`, `src` readable and `dst` writable for 1 byte.
      unsafe {
        *dst = *src;
      }
    }
  } else if len <= 64 {
    let tail = len.wrapping_sub(32);
    // SAFETY: `32 < len <= 64`, disjoint valid `src` and `dst`.
    unsafe {
      core::ptr::copy_nonoverlapping(src, dst, 32);
      core::ptr::copy_nonoverlapping(src.add(tail), dst.add(tail), 32);
    }
  } else {
    // SAFETY: Caller guarantees disjoint `src` and `dst` valid for `len` bytes.
    unsafe {
      core::ptr::copy_nonoverlapping(src, dst, len);
    }
  }
}

/// Trait implemented by the two immutable outbound header slice pair shapes
/// (`(&str, &[u8])` and `(&str, &str)`) for monomorphized writing and SIMD
/// validation.
trait OutboundPair<'a> {
  fn name_str(&self) -> &'a str;
  fn name_bytes(&self) -> &'a [u8];
  fn value_bytes(&self) -> &'a [u8];
}

impl<'a> OutboundPair<'a> for (&'a str, &'a [u8]) {
  #[inline(always)]
  fn name_str(&self) -> &'a str {
    self.0
  }

  #[inline(always)]
  fn name_bytes(&self) -> &'a [u8] {
    self.0.as_bytes()
  }

  #[inline(always)]
  fn value_bytes(&self) -> &'a [u8] {
    self.1
  }
}

impl<'a> OutboundPair<'a> for (&'a str, &'a str) {
  #[inline(always)]
  fn name_str(&self) -> &'a str {
    self.0
  }

  #[inline(always)]
  fn name_bytes(&self) -> &'a [u8] {
    self.0.as_bytes()
  }

  #[inline(always)]
  fn value_bytes(&self) -> &'a [u8] {
    self.1.as_bytes()
  }
}

/// Writes every `(name, value)` pair as `name ": " value "\r\n"` into `dst`
/// with one dominating length check per line, returning the bytes written or
/// `None` if `dst` is too short.
#[inline(always)]
fn write_header_slice_impl<'a, P: OutboundPair<'a>>(pairs: &[P], dst: &mut [u8]) -> Option<usize> {
  let base = dst.as_mut_ptr();
  let mut p = base;
  // SAFETY: `dst.len()` is the exact byte length of `dst`.
  let end = unsafe { base.add(dst.len()) };
  for pair in pairs {
    let name = pair.name_bytes();
    let value = pair.value_bytes();
    let nl = name.len();
    let vl = value.len();
    let line_len = nl.checked_add(vl)?.checked_add(4)?;
    // SAFETY: `base <= p <= end`, all derived from `dst`.
    let rem = unsafe { end.offset_from_unsigned(p) };
    if line_len > rem {
      return None;
    }
    // SAFETY: `line_len = nl + 2 + vl + 2 <= rem`, so `p..p+line_len` lies
    // within `dst` (unique `&mut [u8]`, hence disjoint from `name` and `value`).
    unsafe {
      copy_small_unchecked(p, name.as_ptr(), nl);
      p.add(nl)
        .cast::<u16>()
        .write_unaligned(COLON_SP_U16_LE.to_le());
      let val_dst = p.add(nl.wrapping_add(2));
      copy_small_unchecked(val_dst, value.as_ptr(), vl);
      val_dst
        .add(vl)
        .cast::<u16>()
        .write_unaligned(CRLF_U16_LE.to_le());
      p = p.add(line_len);
    }
  }
  // SAFETY: `base <= p <= end`, both derived from `dst`.
  Some(unsafe { p.offset_from_unsigned(base) })
}

/// Writes pre-validated byte-valued outbound header pairs into `dst`, returning
/// the total bytes written or `None` if `dst` cannot hold all field lines.
#[inline]
pub(crate) fn write_header_slice_bytes(pairs: &[(&str, &[u8])], dst: &mut [u8]) -> Option<usize> {
  write_header_slice_impl(pairs, dst)
}

/// Writes pre-validated string-valued outbound header pairs into `dst`,
/// returning the total bytes written or `None` if `dst` cannot hold all field
/// lines.
#[inline]
pub(crate) fn write_header_slice_str(pairs: &[(&str, &str)], dst: &mut [u8]) -> Option<usize> {
  write_header_slice_impl(pairs, dst)
}

/// Validates every `(name, value)` pair in a byte-valued header slice inside
/// one entered SIMD region while invoking `visit` on every pair in order,
/// returning `(first_fault, total_wire_fields_len)`.
#[inline]
pub(crate) fn validate_outbound_slice_bytes<'a>(
  pairs: &[(&'a str, &'a [u8])],
  visit: impl FnMut(&'a str, &'a [u8]),
) -> (Option<MalformedDetail>, usize) {
  validate_outbound_slice_dispatch(pairs, visit)
}

/// Validates every `(name, value)` pair in a string-valued header slice inside
/// one entered SIMD region while invoking `visit` on every pair in order,
/// returning `(first_fault, total_wire_fields_len)`.
#[inline]
pub(crate) fn validate_outbound_slice_str<'a>(
  pairs: &[(&'a str, &'a str)],
  visit: impl FnMut(&'a str, &'a [u8]),
) -> (Option<MalformedDetail>, usize) {
  validate_outbound_slice_dispatch(pairs, visit)
}

// ── Section 9: Fused SIMD Stateless Head Parsers ──────────────────────────────

/// Case-fold mask for the first 8 bytes of `"content-length"` (`"content-"`,
/// leaving byte 7 `'-'` unmasked).
const CL_HEAD_MASK: u64 = u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00]);

/// Case-fold mask for the last 8 bytes of `"content-length"` (`"t-length"`,
/// leaving byte 1 `'-'` unmasked).
const CL_TAIL_MASK: u64 = u64::from_le_bytes([0x20, 0x00, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20]);

/// Case-fold mask for 8 ASCII alphabetic bytes (`"transfer"`, `"encoding"`).
const ALPHA8_CASE_MASK: u64 = 0x2020_2020_2020_2020;

// Packed 1-register return tags for fused strict SIMD kernels.
const TAG_STRICT_FALLBACK: u64 = 0;
const TAG_STRICT_DONE: u64 = 1;
const TAG_STRICT_NEEDS_VALIDATE: u64 = 2;
const TAG_STRICT_PARTIAL: u64 = 3;
const TAG_STRICT_BARE_CRLF: u64 = 4;
const TAG_STRICT_OVERFLOW: u64 = 5;
const TAG_STRICT_VALUE_CONTROL: u64 = 6;
const TAG_STRICT_NAME_INVALID_START: u64 = 7;
const TAG_STRICT_NAME_INVALID_MID: u64 = 8;

/// Single-register packed return value from fused strict SIMD kernels.
///
/// Layout:
/// - bits `0..8`: tag (`TAG_STRICT_*`)
/// - bits `8..12`: `method_len` (`0`, `3`, `4`, `6`)
/// - bit `12`: `is_http10` (for `DONE`/`NEEDS_VALIDATE`) or `first_header`
///   (for `VALUE_CONTROL`/`NAME_INVALID_*`)
/// - bits `16..32`: `head_end` or `stop_at` (`u16`)
/// - bits `32..48`: `written` span count (`u16`)
/// - bits `48..64`: `target_len` (`u16`, requests only)
#[derive(Copy, Clone)]
struct RawStrictOut(u64);

impl RawStrictOut {
  #[inline(always)]
  const fn fallback() -> Self {
    Self(TAG_STRICT_FALLBACK)
  }

  #[inline(always)]
  const fn partial() -> Self {
    Self(TAG_STRICT_PARTIAL)
  }

  #[inline(always)]
  const fn done(
    head_end: usize,
    written: usize,
    method_len: usize,
    target_len: usize,
    is_http10: bool,
  ) -> Self {
    Self(
      TAG_STRICT_DONE
        | ((method_len as u64) << 8)
        | ((is_http10 as u64) << 12)
        | ((head_end as u64) << 16)
        | ((written as u64) << 32)
        | ((target_len as u64) << 48),
    )
  }

  #[inline(always)]
  const fn needs_validate(
    head_end: usize,
    written: usize,
    method_len: usize,
    target_len: usize,
    is_http10: bool,
  ) -> Self {
    Self(
      TAG_STRICT_NEEDS_VALIDATE
        | ((method_len as u64) << 8)
        | ((is_http10 as u64) << 12)
        | ((head_end as u64) << 16)
        | ((written as u64) << 32)
        | ((target_len as u64) << 48),
    )
  }

  #[inline(always)]
  const fn bare_crlf(at: usize) -> Self {
    Self(TAG_STRICT_BARE_CRLF | ((at as u64) << 16))
  }

  #[inline(always)]
  const fn overflow(at: usize) -> Self {
    Self(TAG_STRICT_OVERFLOW | ((at as u64) << 16))
  }

  #[inline(always)]
  const fn strict_err(tag: u64, stop_at: usize, first_header: bool) -> Self {
    Self(tag | ((first_header as u64) << 12) | ((stop_at as u64) << 16))
  }

  #[inline(always)]
  const fn tag(self) -> u64 {
    self.0 & 0xFF
  }

  #[inline(always)]
  const fn method_len(self) -> usize {
    ((self.0 >> 8) & 0xF) as usize
  }

  #[inline(always)]
  const fn flag(self) -> bool {
    ((self.0 >> 12) & 1) != 0
  }

  #[inline(always)]
  const fn pos(self) -> usize {
    ((self.0 >> 16) & 0xFFFF) as usize
  }

  #[inline(always)]
  const fn written(self) -> usize {
    ((self.0 >> 32) & 0xFFFF) as usize
  }

  #[inline(always)]
  const fn target_len(self) -> usize {
    ((self.0 >> 48) & 0xFFFF) as usize
  }
}

/// Minimal key-field spans written only on the cold `TAG_STRICT_NEEDS_VALIDATE`
/// exit path (never touched on the fast path).
#[derive(Copy, Clone, Default)]
struct SlimKeys {
  host_info: u64,
  cl_info: u64,
  te_info: u64,
}

impl SlimKeys {
  #[cold]
  #[inline(never)]
  fn into_key_fields(self) -> KeyFields {
    let mut key = KeyFields::default();
    let host_cnt = (self.host_info >> 32) as u8;
    if host_cnt > 0 {
      key.host = Some(FieldSpan::from_bounded(
        (self.host_info & 0xFFFF) as usize,
        ((self.host_info >> 16) & 0xFFFF) as usize,
      ));
      key.host_count = host_cnt;
    }
    let cl_cnt = (self.cl_info >> 32) as u8;
    if cl_cnt > 0 {
      key.content_length = Some(FieldSpan::from_bounded(
        (self.cl_info & 0xFFFF) as usize,
        ((self.cl_info >> 16) & 0xFFFF) as usize,
      ));
      key.content_length_count = cl_cnt;
    }
    let te_cnt = (self.te_info >> 32) as u8;
    if te_cnt > 0 {
      key.transfer_encoding = Some(FieldSpan::from_bounded(
        (self.te_info & 0xFFFF) as usize,
        ((self.te_info >> 16) & 0xFFFF) as usize,
      ));
      key.transfer_encoding_count = te_cnt;
    }
    key
  }
}

// Packed 1-register return tags for fused relaxed SIMD kernels.
const TAG_RELAXED_FALLBACK: u64 = 0;
const TAG_RELAXED_DONE: u64 = 1;
const TAG_RELAXED_PARTIAL: u64 = 2;
const TAG_RELAXED_BARE_CRLF: u64 = 3;
const TAG_RELAXED_OBS_FOLD: u64 = 4;
const TAG_RELAXED_OVERFLOW: u64 = 5;
const TAG_RELAXED_NO_COLON: u64 = 6;
const TAG_RELAXED_EMPTY_NAME: u64 = 7;
const TAG_RELAXED_WS_BEFORE_COLON: u64 = 8;

/// Single-register packed return value from fused relaxed SIMD kernels.
#[derive(Copy, Clone)]
struct RawRelaxedOut(u64);

impl RawRelaxedOut {
  #[inline(always)]
  const fn fallback() -> Self {
    Self(TAG_RELAXED_FALLBACK)
  }

  #[inline(always)]
  const fn partial() -> Self {
    Self(TAG_RELAXED_PARTIAL)
  }

  #[inline(always)]
  const fn done(
    head_end: usize,
    written: usize,
    method_len: usize,
    target_len: usize,
    is_http10: bool,
  ) -> Self {
    Self(
      TAG_RELAXED_DONE
        | ((method_len as u64) << 8)
        | ((is_http10 as u64) << 12)
        | ((head_end as u64) << 16)
        | ((written as u64) << 32)
        | ((target_len as u64) << 48),
    )
  }

  #[inline(always)]
  const fn bare_crlf(at: usize) -> Self {
    Self(TAG_RELAXED_BARE_CRLF | ((at as u64) << 16))
  }

  #[inline(always)]
  const fn obs_fold(at: usize, first: bool, overflow: bool) -> Self {
    Self(
      TAG_RELAXED_OBS_FOLD
        | ((first as u64) << 12)
        | ((overflow as u64) << 13)
        | ((at as u64) << 16),
    )
  }

  #[inline(always)]
  const fn overflow(next_pos: usize) -> Self {
    Self(TAG_RELAXED_OVERFLOW | ((next_pos as u64) << 16))
  }

  #[inline(always)]
  const fn line_err(tag: u64, err_at: usize, next_pos: usize) -> Self {
    Self(tag | ((err_at as u64) << 16) | ((next_pos as u64) << 32))
  }

  #[inline(always)]
  const fn tag(self) -> u64 {
    self.0 & 0xFF
  }

  #[inline(always)]
  const fn method_len(self) -> usize {
    ((self.0 >> 8) & 0xF) as usize
  }

  #[inline(always)]
  const fn flag0(self) -> bool {
    ((self.0 >> 12) & 1) != 0
  }

  #[inline(always)]
  const fn flag1(self) -> bool {
    ((self.0 >> 13) & 1) != 0
  }

  #[inline(always)]
  const fn pos0(self) -> usize {
    ((self.0 >> 16) & 0xFFFF) as usize
  }

  #[inline(always)]
  const fn pos1(self) -> usize {
    ((self.0 >> 32) & 0xFFFF) as usize
  }

  #[inline(always)]
  const fn target_len(self) -> usize {
    ((self.0 >> 48) & 0xFFFF) as usize
  }
}

/// Outcome of the fused SIMD strict stateless request-head parser.
///
/// On `Fallback`, ownership of `storage` is returned so callers can run the
/// general strict path without borrow-checker conflicts.
pub(crate) enum FusedStrictRequest<'a, 's, const N: usize> {
  /// Complete, syntactically and semantically validated request head committed
  /// into `storage`.
  Done {
    consumed: usize,
    request_line: RequestLine<'a>,
    fields: BoundSpans<'a, 's>,
  },
  /// Complete, syntactically validated head needing cold semantic validation
  /// (e.g. missing/repeated/IPv6 `Host`, `Transfer-Encoding`, or non-plain
  /// `Content-Length`). `storage.len` remains `0` until `finished.commit()`.
  NeedsValidate {
    finished: FinishedHead<'a, 's, N>,
    start_line_end: usize,
    request_line: RequestLine<'a>,
    key: KeyFields,
  },
  /// Incomplete valid head prefix within the bounded buffer.
  Partial,
  /// Confirmed bare CR or bare LF at this offset within `region`.
  BareCrLf(usize),
  /// Header count reached `cap` at this line-start offset.
  Overflow { at: usize },
  /// Strict field-line syntax error at `stop_at` needing cold classification.
  StrictErr {
    stop_at: usize,
    stop_kind: StrictStopKind,
    first: bool,
  },
  /// Non-fast start line (e.g. `OPTIONS`, `CONNECT`, `%XX` target, invalid or
  /// partial start line); caller falls back to `scan_head_strict`.
  Fallback(&'s mut SpanStorage<N>),
}

/// Outcome of the fused SIMD strict stateless response-head parser.
pub(crate) enum FusedStrictResponse<'a, 's, const N: usize> {
  /// Complete, syntactically and semantically validated `HTTP/1.1 200 OK`
  /// response head committed into `storage`.
  Done {
    consumed: usize,
    status_line: StatusLine<'a>,
    fields: BoundSpans<'a, 's>,
  },
  /// Complete, syntactically validated `HTTP/1.1 200 OK` head needing cold
  /// semantic validation (e.g. `Content-Length` + `Transfer-Encoding` conflict
  /// or repeated/non-plain `Content-Length`).
  NeedsValidate {
    finished: FinishedHead<'a, 's, N>,
    status_line: StatusLine<'a>,
    key: KeyFields,
  },
  /// Incomplete valid head prefix within the bounded buffer.
  Partial,
  /// Confirmed bare CR or bare LF at this offset within `input`.
  BareCrLf(usize),
  /// Header count reached `cap` at this line-start offset.
  Overflow { at: usize },
  /// Strict field-line syntax error at `stop_at` needing cold classification.
  StrictErr {
    stop_at: usize,
    stop_kind: StrictStopKind,
    first: bool,
  },
  /// Non-`HTTP/1.1 200 OK` status line or `ResponseContext::Connect`; caller
  /// falls back to `scan_head_strict`.
  Fallback(&'s mut SpanStorage<N>),
}

/// Outcome of the fused SIMD relaxed stateless request-head parser.
pub(crate) enum FusedRelaxedRequest<'a, 's, const N: usize> {
  /// Complete relaxed request head committed into `storage`.
  Done {
    consumed: usize,
    request_line: RequestLine<'a>,
    fields: BoundSpans<'a, 's>,
  },
  /// Incomplete valid head prefix within the bounded buffer.
  Partial,
  /// Confirmed bare CR or bare LF at this offset within `region`.
  BareCrLf(usize),
  /// Leading SP or HTAB at line start (`at`) needing cold line delimitation
  /// for exact bare-CRLF / overflow / obs-fold precedence.
  ObsFold {
    at: usize,
    first: bool,
    overflow: bool,
  },
  /// Header count reached `cap`; `next_pos` is just past this line's CRLF.
  Overflow { next_pos: usize },
  /// Line had no `:` delimiter; `line_end_at` is the line's `\r` offset.
  NoColon { line_end_at: usize, next_pos: usize },
  /// Line opened with `:`; `line_start` is the line's first byte.
  EmptyName { line_start: usize, next_pos: usize },
  /// SP or HTAB immediately preceded `:`; `ws_at` is that whitespace's offset.
  WhitespaceBeforeColon { ws_at: usize, next_pos: usize },
  /// Non-fast start line; caller falls back to `scan_head_relaxed`.
  Fallback(&'s mut SpanStorage<N>),
}

/// Outcome of the fused SIMD relaxed stateless response-head parser.
pub(crate) enum FusedRelaxedResponse<'a, 's, const N: usize> {
  /// Complete relaxed `HTTP/1.1 200 OK` response head committed into `storage`.
  Done {
    consumed: usize,
    status_line: StatusLine<'a>,
    fields: BoundSpans<'a, 's>,
  },
  /// Incomplete valid head prefix within the bounded buffer.
  Partial,
  /// Confirmed bare CR or bare LF at this offset within `input`.
  BareCrLf(usize),
  /// Leading SP or HTAB at line start (`at`).
  ObsFold {
    at: usize,
    first: bool,
    overflow: bool,
  },
  /// Header count reached `cap`; `next_pos` is just past this line's CRLF.
  Overflow { next_pos: usize },
  /// Line had no `:` delimiter; `line_end_at` is the line's `\r` offset.
  NoColon { line_end_at: usize, next_pos: usize },
  /// Line opened with `:`; `line_start` is the line's first byte.
  EmptyName { line_start: usize, next_pos: usize },
  /// SP or HTAB immediately preceded `:`; `ws_at` is that whitespace's offset.
  WhitespaceBeforeColon { ws_at: usize, next_pos: usize },
  /// Non-`HTTP/1.1 200 OK` status line; caller falls back to `scan_head_relaxed`.
  Fallback(&'s mut SpanStorage<N>),
}

// ── Shared inline pointer helpers for all 5 SIMD/SWAR backends ────────────────

/// Matches `b"GET / HTTP/1.1\r\n"` at `start` (`len >= 16`).
///
/// # Safety
///
/// `start` must be valid for `len` byte reads.
#[inline(always)]
unsafe fn match_get_root_h11_ptr(start: *const u8, len: usize) -> bool {
  if len < 16 {
    return false;
  }
  // SAFETY: `len >= 16`, so bytes `0..16` are readable.
  unsafe {
    u64::from_le(start.cast::<u64>().read_unaligned()) == u64::from_le_bytes(*b"GET / HT")
      && u64::from_le(start.add(8).cast::<u64>().read_unaligned())
        == u64::from_le_bytes(*b"TP/1.1\r\n")
  }
}

/// Matches one of the 5 common request methods followed by SP (`GET `, `POST `,
/// `HEAD `, `PUT `, `DELETE `) at `start`, returning `Some((method_len, target_start))`.
///
/// # Safety
///
/// `start` must be valid for `len >= 16` byte reads.
#[inline(always)]
unsafe fn match_common_method_ptr(start: *const u8) -> Option<(usize, usize)> {
  // SAFETY: Caller guarantees `len >= 16`, so bytes `0..7` are readable.
  let w0 = u32::from_le(unsafe { start.cast::<u32>().read_unaligned() });
  if w0 == u32::from_le_bytes(*b"GET ") {
    return Some((3, 4));
  }
  if w0 == u32::from_le_bytes(*b"POST") && {
    // SAFETY: Byte 4 is within the guaranteed `>= 16` readable bytes.
    unsafe { *start.add(4) == b' ' }
  } {
    return Some((4, 5));
  }
  if w0 == u32::from_le_bytes(*b"HEAD") && {
    // SAFETY: Byte 4 is within the guaranteed `>= 16` readable bytes.
    unsafe { *start.add(4) == b' ' }
  } {
    return Some((4, 5));
  }
  if w0 == u32::from_le_bytes(*b"PUT ") {
    return Some((3, 4));
  }
  if w0 == u32::from_le_bytes(*b"DELE") && {
    // SAFETY: Bytes `4..7` are within the guaranteed `>= 16` readable bytes.
    unsafe { *start.add(4) == b'T' && *start.add(5) == b'E' && *start.add(6) == b' ' }
  } {
    return Some((6, 7));
  }
  None
}

/// Matches `b" HTTP/1.1\r\n"` (`Some(false)`) or `b" HTTP/1.0\r\n"` (`Some(true)`)
/// at `ptr`.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[inline(always)]
unsafe fn match_http1x_crlf_ptr(ptr: *const u8, end: *const u8) -> Option<bool> {
  // SAFETY: `ptr <= end` in the same allocation.
  if unsafe { end.offset_from_unsigned(ptr) } < 11 {
    return None;
  }
  // SAFETY: `end - ptr >= 11`, so bytes `0..11` are readable.
  let lo = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
  if lo != u64::from_le_bytes(*b" HTTP/1.") {
    return None;
  }
  // SAFETY: `end - ptr >= 11`, so bytes `7..11` are readable.
  let hi = u32::from_le(unsafe { ptr.add(7).cast::<u32>().read_unaligned() });
  if hi == u32::from_le_bytes(*b".1\r\n") {
    Some(false)
  } else if hi == u32::from_le_bytes(*b".0\r\n") {
    Some(true)
  } else {
    None
  }
}

/// Matches `b"HTTP/1.1 200 OK\r\n"` at `start`.
///
/// # Safety
///
/// `start` must be valid for `len` byte reads.
#[inline(always)]
unsafe fn match_http11_200_ok_start_ptr(start: *const u8, len: usize) -> bool {
  if len < 17 {
    return false;
  }
  // SAFETY: `len >= 17`, so bytes `0..17` are readable.
  unsafe {
    u64::from_le(start.cast::<u64>().read_unaligned()) == u64::from_le_bytes(*b"HTTP/1.1")
      && u64::from_le(start.add(8).cast::<u64>().read_unaligned())
        == u64::from_le_bytes(*b" 200 OK\r")
      && *start.add(16) == b'\n'
  }
}

/// Cold continuation loop for [`skip_ows_ptr`] when more than one leading OWS
/// byte (`b' '` / `b'\t'`) is present.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[cold]
#[inline(never)]
unsafe fn skip_ows_cold_ptr(mut ptr: *const u8, end: *const u8) -> *const u8 {
  while ptr < end {
    // SAFETY: `ptr < end`.
    let bn = unsafe { *ptr };
    if bn != b' ' && bn != b'\t' {
      break;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  ptr
}

/// Skips leading RFC 9110 §5.6.3 OWS (`b' '` / `b'\t'`) from `ptr..end` with a
/// minimal 0/1-space inline fast path and a `#[cold]` multi-OWS continuation.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[inline(always)]
unsafe fn skip_ows_ptr(mut ptr: *const u8, end: *const u8) -> *const u8 {
  if ptr < end {
    // SAFETY: `ptr < end`.
    let b = unsafe { *ptr };
    if b == b' ' {
      // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
      ptr = unsafe { ptr.add(1) };
      if ptr < end {
        // SAFETY: `ptr < end`.
        let b2 = unsafe { *ptr };
        if b2 == b' ' || b2 == b'\t' {
          // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
          return unsafe { skip_ows_cold_ptr(ptr.add(1), end) };
        }
      }
    } else if b == b'\t' {
      // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
      return unsafe { skip_ows_cold_ptr(ptr.add(1), end) };
    }
  }
  ptr
}

/// Cold continuation loop for [`trim_trailing_ows_strict_ptr`].
///
/// # Safety
///
/// `val_ptr <= val_end`, `val_ptr..val_end` must be readable, and every byte
/// in `val_ptr..val_end` must satisfy `is_reason_byte`.
#[cold]
#[inline(never)]
unsafe fn trim_trailing_ows_strict_cold_ptr(
  val_ptr: *const u8,
  mut val_end: *const u8,
) -> *const u8 {
  while val_end > val_ptr {
    // SAFETY: `val_end > val_ptr`.
    if unsafe { *val_end.sub(1) } > b' ' {
      break;
    }
    // SAFETY: `val_end > val_ptr`.
    val_end = unsafe { val_end.sub(1) };
  }
  val_end
}

/// Trims trailing OWS from a strict validated `field-content` slice
/// `val_ptr..val_end` using the compile-time proved `b <= b' '` equivalence.
///
/// # Safety
///
/// `val_ptr <= val_end`, `val_ptr..val_end` must be readable, and every byte
/// in `val_ptr..val_end` must satisfy `is_reason_byte`.
#[inline(always)]
unsafe fn trim_trailing_ows_strict_ptr(val_ptr: *const u8, val_end: *const u8) -> *const u8 {
  if val_end > val_ptr {
    // SAFETY: `val_end > val_ptr`, so `val_end - 1` lies in `val_ptr..val_end`.
    if unsafe { *val_end.sub(1) } <= b' ' {
      // SAFETY: `val_end > val_ptr`.
      return unsafe { trim_trailing_ows_strict_cold_ptr(val_ptr, val_end.sub(1)) };
    }
  }
  val_end
}

/// Cold continuation loop for [`trim_trailing_ows_relaxed_ptr`].
///
/// # Safety
///
/// `val_ptr <= val_end` and `val_ptr..val_end` must be readable.
#[cold]
#[inline(never)]
unsafe fn trim_trailing_ows_relaxed_cold_ptr(
  val_ptr: *const u8,
  mut val_end: *const u8,
) -> *const u8 {
  while val_end > val_ptr {
    // SAFETY: `val_end > val_ptr`.
    let b = unsafe { *val_end.sub(1) };
    if b != b' ' && b != b'\t' {
      break;
    }
    // SAFETY: `val_end > val_ptr`.
    val_end = unsafe { val_end.sub(1) };
  }
  val_end
}

/// Trims trailing OWS (`b' '` / `b'\t'` only — never other CTLs) from a relaxed
/// field value `val_ptr..val_end`.
///
/// # Safety
///
/// `val_ptr <= val_end` and `val_ptr..val_end` must be readable.
#[inline(always)]
unsafe fn trim_trailing_ows_relaxed_ptr(val_ptr: *const u8, val_end: *const u8) -> *const u8 {
  if val_end > val_ptr {
    // SAFETY: `val_end > val_ptr`.
    let last = unsafe { *val_end.sub(1) };
    if last == b' ' || last == b'\t' {
      // SAFETY: `val_end > val_ptr`.
      return unsafe { trim_trailing_ows_relaxed_cold_ptr(val_ptr, val_end.sub(1)) };
    }
  }
  val_end
}

/// Returns `true` iff `ptr..ptr+len` consists of `1..=19` ASCII decimal digits
/// (guaranteed `< 10^19 < u64::MAX`, single element, valid `Content-Length`).
///
/// # Safety
///
/// `ptr` must be valid for `len` byte reads.
#[inline(always)]
unsafe fn is_plain_u64_digits_ptr(ptr: *const u8, len: usize) -> bool {
  if len == 0 || len > 19 {
    return false;
  }
  let mut i = 0usize;
  while i < len {
    // SAFETY: `i < len`, and caller guarantees `ptr..ptr+len` is readable.
    if unsafe { *ptr.add(i) }.wrapping_sub(b'0') > 9 {
      return false;
    }
    i = i.wrapping_add(1);
  }
  true
}

/// Returns `true` iff every byte in `ptr..ptr+len` is an ASCII decimal digit
/// (including the empty slice, matching RFC 3986 `port = *DIGIT`).
///
/// # Safety
///
/// `ptr` must be valid for `len` byte reads.
#[inline(always)]
unsafe fn all_ascii_digits_ptr(ptr: *const u8, len: usize) -> bool {
  let mut i = 0usize;
  while i < len {
    // SAFETY: `i < len`, and caller guarantees `ptr..ptr+len` is readable.
    if unsafe { *ptr.add(i) }.wrapping_sub(b'0') > 9 {
      return false;
    }
    i = i.wrapping_add(1);
  }
  true
}

/// Folds only `Host` (4), `Content-Length` (14), and `Transfer-Encoding` (17)
/// into packed register slots (`start | (len << 16) | (count << 32)`).
///
/// # Safety
///
/// `name_ptr` must be valid for `name_len` byte reads.
#[inline(always)]
unsafe fn record_slim_req_key_ptr(
  name_ptr: *const u8,
  name_len: usize,
  val_start: usize,
  val_len: usize,
  host_info: &mut u64,
  cl_info: &mut u64,
  te_info: &mut u64,
) {
  if matches!(name_len, 4 | 14 | 17) {
    if name_len == 4 {
      // SAFETY: `name_len == 4`, so 4 bytes at `name_ptr` are readable.
      let w = u32::from_le(unsafe { name_ptr.cast::<u32>().read_unaligned() });
      if (w | 0x2020_2020) == u32::from_le_bytes(*b"host") {
        let cnt = (*host_info >> 32) as u8;
        if cnt == 0 {
          *host_info = (val_start as u64) | ((val_len as u64) << 16) | (1u64 << 32);
        } else {
          *host_info = (*host_info & 0xFFFF_FFFF) | (u64::from(cnt.saturating_add(1)) << 32);
        }
      }
    } else if name_len == 14 {
      // SAFETY: `name_len == 14`, so bytes `0..14` at `name_ptr` are readable.
      let (w0, w1) = unsafe {
        (
          u64::from_le(name_ptr.cast::<u64>().read_unaligned()),
          u64::from_le(name_ptr.add(6).cast::<u64>().read_unaligned()),
        )
      };
      if (w0 | CL_HEAD_MASK) == u64::from_le_bytes(*b"content-")
        && (w1 | CL_TAIL_MASK) == u64::from_le_bytes(*b"t-length")
      {
        let cnt = (*cl_info >> 32) as u8;
        if cnt == 0 {
          *cl_info = (val_start as u64) | ((val_len as u64) << 16) | (1u64 << 32);
        } else {
          *cl_info = (*cl_info & 0xFFFF_FFFF) | (u64::from(cnt.saturating_add(1)) << 32);
        }
      }
    } else {
      // `name_len == 17`.
      // SAFETY: `name_len == 17`, so bytes `0..17` at `name_ptr` are readable.
      let (w0, mid, w1) = unsafe {
        (
          u64::from_le(name_ptr.cast::<u64>().read_unaligned()),
          *name_ptr.add(8),
          u64::from_le(name_ptr.add(9).cast::<u64>().read_unaligned()),
        )
      };
      if (w0 | ALPHA8_CASE_MASK) == u64::from_le_bytes(*b"transfer")
        && mid == b'-'
        && (w1 | ALPHA8_CASE_MASK) == u64::from_le_bytes(*b"encoding")
      {
        let cnt = (*te_info >> 32) as u8;
        if cnt == 0 {
          *te_info = (val_start as u64) | ((val_len as u64) << 16) | (1u64 << 32);
        } else {
          *te_info = (*te_info & 0xFFFF_FFFF) | (u64::from(cnt.saturating_add(1)) << 32);
        }
      }
    }
  }
}

/// Folds only `Content-Length` (14) and `Transfer-Encoding` (17) for responses
/// outside `ResponseContext::Connect`.
///
/// # Safety
///
/// `name_ptr` must be valid for `name_len` byte reads.
#[inline(always)]
unsafe fn record_slim_resp_key_ptr(
  name_ptr: *const u8,
  name_len: usize,
  val_start: usize,
  val_len: usize,
  cl_info: &mut u64,
  te_info: &mut u64,
) {
  if matches!(name_len, 14 | 17) {
    if name_len == 14 {
      // SAFETY: `name_len == 14`, so bytes `0..14` at `name_ptr` are readable.
      let (w0, w1) = unsafe {
        (
          u64::from_le(name_ptr.cast::<u64>().read_unaligned()),
          u64::from_le(name_ptr.add(6).cast::<u64>().read_unaligned()),
        )
      };
      if (w0 | CL_HEAD_MASK) == u64::from_le_bytes(*b"content-")
        && (w1 | CL_TAIL_MASK) == u64::from_le_bytes(*b"t-length")
      {
        let cnt = (*cl_info >> 32) as u8;
        if cnt == 0 {
          *cl_info = (val_start as u64) | ((val_len as u64) << 16) | (1u64 << 32);
        } else {
          *cl_info = (*cl_info & 0xFFFF_FFFF) | (u64::from(cnt.saturating_add(1)) << 32);
        }
      }
    } else {
      // `name_len == 17`.
      // SAFETY: `name_len == 17`, so bytes `0..17` at `name_ptr` are readable.
      let (w0, mid, w1) = unsafe {
        (
          u64::from_le(name_ptr.cast::<u64>().read_unaligned()),
          *name_ptr.add(8),
          u64::from_le(name_ptr.add(9).cast::<u64>().read_unaligned()),
        )
      };
      if (w0 | ALPHA8_CASE_MASK) == u64::from_le_bytes(*b"transfer")
        && mid == b'-'
        && (w1 | ALPHA8_CASE_MASK) == u64::from_le_bytes(*b"encoding")
      {
        let cnt = (*te_info >> 32) as u8;
        if cnt == 0 {
          *te_info = (val_start as u64) | ((val_len as u64) << 16) | (1u64 << 32);
        } else {
          *te_info = (*te_info & 0xFFFF_FFFF) | (u64::from(cnt.saturating_add(1)) << 32);
        }
      }
    }
  }
}

/// Validates the non-`tchar` delimiter `delim_ptr` found at the end of a strict
/// field name starting at `p`.
///
/// # Safety
///
/// `start <= p <= delim_ptr < end`, all within the same readable buffer.
#[inline(always)]
unsafe fn check_strict_name_delim_ptr(
  start: *const u8,
  p: *const u8,
  delim_ptr: *const u8,
  end: *const u8,
  written: usize,
) -> Result<(), RawStrictOut> {
  if delim_ptr == p {
    // SAFETY: `start <= p`.
    let at = unsafe { p.offset_from_unsigned(start) };
    return Err(RawStrictOut::strict_err(
      TAG_STRICT_NAME_INVALID_START,
      at,
      written == 0,
    ));
  }
  // SAFETY: `delim_ptr < end`.
  let delim = unsafe { *delim_ptr };
  if delim == b':' {
    return Ok(());
  }
  // SAFETY: `start <= delim_ptr`.
  let at = unsafe { delim_ptr.offset_from_unsigned(start) };
  if delim == b'\r' {
    // SAFETY: `delim_ptr < end`, so `delim_ptr + 1 <= end`.
    let next_ptr = unsafe { delim_ptr.add(1) };
    if next_ptr >= end {
      return Err(RawStrictOut::partial());
    }
    // SAFETY: `next_ptr < end`.
    if unsafe { *next_ptr } == b'\n' {
      Err(RawStrictOut::strict_err(
        TAG_STRICT_NAME_INVALID_MID,
        at,
        written == 0,
      ))
    } else {
      Err(RawStrictOut::bare_crlf(at))
    }
  } else if delim == b'\n' {
    Err(RawStrictOut::bare_crlf(at))
  } else {
    Err(RawStrictOut::strict_err(
      TAG_STRICT_NAME_INVALID_MID,
      at,
      written == 0,
    ))
  }
}

/// Verifies `hit` closes a strict field line with `b"\r\n"`, returning the
/// pointer immediately past `\r\n` or the exact strict stop outcome.
///
/// # Safety
///
/// `start <= hit < end`, all within the same readable buffer.
#[inline(always)]
unsafe fn check_strict_line_end_ptr(
  start: *const u8,
  hit: *const u8,
  end: *const u8,
  written: usize,
) -> Result<*const u8, RawStrictOut> {
  // SAFETY: `hit < end`, so `end - hit >= 1`.
  if unsafe { end.offset_from_unsigned(hit) } >= 2 {
    // SAFETY: `end - hit >= 2`, so 2 bytes at `hit` are readable.
    let pair = u16::from_le(unsafe { hit.cast::<u16>().read_unaligned() });
    if pair == CRLF_U16_LE {
      // SAFETY: `end - hit >= 2`, so `hit + 2 <= end`.
      return Ok(unsafe { hit.add(2) });
    }
    // SAFETY: `start <= hit`.
    let at = unsafe { hit.offset_from_unsigned(start) };
    // SAFETY: `hit < end`.
    let b0 = unsafe { *hit };
    if b0 == b'\r' || b0 == b'\n' {
      return Err(RawStrictOut::bare_crlf(at));
    }
    return Err(RawStrictOut::strict_err(
      TAG_STRICT_VALUE_CONTROL,
      at,
      written == 0,
    ));
  }
  // `hit + 1 == end`: single byte left.
  // SAFETY: `hit < end`.
  let b0 = unsafe { *hit };
  if b0 == b'\r' {
    Err(RawStrictOut::partial())
  } else if b0 == b'\n' {
    // SAFETY: `start <= hit`.
    Err(RawStrictOut::bare_crlf(unsafe {
      hit.offset_from_unsigned(start)
    }))
  } else {
    // SAFETY: `start <= hit`.
    Err(RawStrictOut::strict_err(
      TAG_STRICT_VALUE_CONTROL,
      unsafe { hit.offset_from_unsigned(start) },
      written == 0,
    ))
  }
}

/// Verifies `eol_ptr` closes a relaxed field line with `b"\r\n"`, returning
/// `next_p = eol_ptr + 2` directly or `Partial` / `BareCrLf`.
///
/// # Safety
///
/// `start <= eol_ptr < end`, all within the same readable buffer.
#[inline(always)]
unsafe fn check_relaxed_line_end_ptr(
  start: *const u8,
  eol_ptr: *const u8,
  end: *const u8,
) -> Result<*const u8, RawRelaxedOut> {
  // SAFETY: `eol_ptr < end`.
  if unsafe { end.offset_from_unsigned(eol_ptr) } >= 2 {
    // SAFETY: `end - eol_ptr >= 2`, so 2 bytes at `eol_ptr` are readable.
    if u16::from_le(unsafe { eol_ptr.cast::<u16>().read_unaligned() }) == CRLF_U16_LE {
      // SAFETY: `end - eol_ptr >= 2`, so `eol_ptr + 2 <= end`.
      return Ok(unsafe { eol_ptr.add(2) });
    }
    // SAFETY: `start <= eol_ptr`.
    return Err(RawRelaxedOut::bare_crlf(unsafe {
      eol_ptr.offset_from_unsigned(start)
    }));
  }
  // `eol_ptr + 1 == end`.
  // SAFETY: `eol_ptr < end`.
  if unsafe { *eol_ptr } == b'\r' {
    Err(RawRelaxedOut::partial())
  } else {
    // SAFETY: `start <= eol_ptr`.
    Err(RawRelaxedOut::bare_crlf(unsafe {
      eol_ptr.offset_from_unsigned(start)
    }))
  }
}

/// Four-byte unrolled pointer walk over a 256-entry `bool` LUT returning the
/// first pointer in `ptr..end` where `!lut[*p]`, or `end` if all bytes match.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[inline(always)]
unsafe fn scan_lut_scalar_ptr(mut ptr: *const u8, end: *const u8, lut: &[bool; 256]) -> *const u8 {
  // SAFETY: `ptr <= end`.
  let rem = unsafe { end.offset_from_unsigned(ptr) };
  if rem >= 4 {
    // SAFETY: `rem >= 4`, so `end - 4 >= ptr`.
    let end_4 = unsafe { end.sub(4) };
    while ptr <= end_4 {
      // SAFETY: `ptr <= end - 4`, so 4 bytes at `ptr` are readable and every
      // `u8` indexes `lut: &[bool; 256]`.
      let (a, b, c, d) = unsafe {
        (
          *lut.get_unchecked(usize::from(*ptr)),
          *lut.get_unchecked(usize::from(*ptr.add(1))),
          *lut.get_unchecked(usize::from(*ptr.add(2))),
          *lut.get_unchecked(usize::from(*ptr.add(3))),
        )
      };
      if !(a & b & c & d) {
        if !a {
          return ptr;
        }
        if !b {
          // SAFETY: `ptr + 1 <= end`.
          return unsafe { ptr.add(1) };
        }
        if !c {
          // SAFETY: `ptr + 2 <= end`.
          return unsafe { ptr.add(2) };
        }
        // SAFETY: `ptr + 3 <= end`.
        return unsafe { ptr.add(3) };
      }
      // SAFETY: `ptr <= end - 4`, so `ptr + 4 <= end`.
      ptr = unsafe { ptr.add(4) };
    }
  }
  while ptr < end {
    // SAFETY: `ptr < end` and every `u8` indexes `lut`.
    if !unsafe { *lut.get_unchecked(usize::from(*ptr)) } {
      return ptr;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  end
}

/// Scalar byte scan returning the first pointer in `ptr..end` failing
/// `is_reason_byte` (`field-content`), or `end` if all bytes are valid.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[cfg(all(
  not(miri),
  any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
      target_arch = "aarch64",
      target_feature = "neon",
      target_endian = "little"
    )
  )
))]
#[inline(always)]
unsafe fn scan_fc_scalar_ptr(mut ptr: *const u8, end: *const u8) -> *const u8 {
  while ptr < end {
    // SAFETY: `ptr < end`.
    if !is_reason_byte(unsafe { *ptr }) {
      return ptr;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  end
}

/// Scalar byte scan returning the first pointer in `ptr..end` equal to `b':'`,
/// `b'\r'`, or `b'\n'`, or `end` if none occurs.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[cfg(all(
  not(miri),
  any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
      target_arch = "aarch64",
      target_feature = "neon",
      target_endian = "little"
    )
  )
))]
#[inline(always)]
unsafe fn scan_colon_or_eol_scalar_ptr(mut ptr: *const u8, end: *const u8) -> *const u8 {
  while ptr < end {
    // SAFETY: `ptr < end`.
    let b = unsafe { *ptr };
    if b == b':' || b == b'\r' || b == b'\n' {
      return ptr;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  end
}

/// Scalar byte scan returning the first pointer in `ptr..end` equal to `b'\r'`
/// or `b'\n'`, or `end` if none occurs.
///
/// # Safety
///
/// `ptr <= end` and `ptr..end` must be a valid readable byte range.
#[cfg(all(
  not(miri),
  any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
      target_arch = "aarch64",
      target_feature = "neon",
      target_endian = "little"
    )
  )
))]
#[inline(always)]
unsafe fn scan_eol_scalar_ptr(mut ptr: *const u8, end: *const u8) -> *const u8 {
  while ptr < end {
    // SAFETY: `ptr < end`.
    let b = unsafe { *ptr };
    if b == b'\r' || b == b'\n' {
      return ptr;
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  end
}

/// Validates a non-empty `reg-name [":" *DIGIT]` authority using 4× unrolled
/// `REG_NAME_LUT` lookups.
///
/// # Safety
///
/// `ptr` must be valid for `len` byte reads.
#[inline(always)]
unsafe fn validate_simple_host_scalar(ptr: *const u8, len: usize) -> bool {
  if len == 0 {
    return false;
  }
  // SAFETY: `ptr..ptr+len` is readable.
  let end = unsafe { ptr.add(len) };
  // SAFETY: `ptr..end` is readable.
  let stop_ptr = unsafe { scan_lut_scalar_ptr(ptr, end, &swar::REG_NAME_LUT) };
  if stop_ptr == end {
    return true;
  }
  // SAFETY: `ptr <= stop_ptr < end`.
  let stop = unsafe { stop_ptr.offset_from_unsigned(ptr) };
  // SAFETY: `stop_ptr < end`, so `*stop_ptr` is readable.
  let is_colon = unsafe { *stop_ptr } == b':';
  // SAFETY: `stop_ptr + 1..end` has length `len - stop - 1` within `ptr..end`.
  stop > 0
    && is_colon
    && unsafe { all_ascii_digits_ptr(stop_ptr.add(1), len.wrapping_sub(stop).wrapping_sub(1)) }
}

/// Compact request-line metadata passed into [`finish_strict_req_validation`].
#[derive(Copy, Clone)]
struct ReqLineMeta {
  method_len: usize,
  target_len: usize,
  is_http10: bool,
}

/// Finishes inline semantic validation for a strict request head whose `Host`
/// value has already been evaluated (`host_ok`), writing `SlimKeys` only on the
/// cold `NeedsValidate` exit.
///
/// # Safety
///
/// `start` must be valid for all recorded `cl_info` byte ranges, and
/// `cold_keys_out` must be valid for a single write on `NeedsValidate`.
#[inline(always)]
unsafe fn finish_strict_req_validation(
  start: *const u8,
  head_end: usize,
  written: usize,
  meta: ReqLineMeta,
  keys: SlimKeys,
  host_ok: bool,
  cold_keys_out: *mut SlimKeys,
) -> RawStrictOut {
  let cl_cnt = (keys.cl_info >> 32) as u8;
  let te_cnt = (keys.te_info >> 32) as u8;
  let framing_ok = if te_cnt == 0 {
    if cl_cnt == 0 {
      true
    } else if cl_cnt == 1 {
      let cl_start = (keys.cl_info & 0xFFFF) as usize;
      let cl_len = ((keys.cl_info >> 16) & 0xFFFF) as usize;
      // SAFETY: Recorded `cl` span lies within `start..start+head_end`.
      unsafe { is_plain_u64_digits_ptr(start.add(cl_start), cl_len) }
    } else {
      false
    }
  } else {
    false
  };
  if host_ok && framing_ok {
    return RawStrictOut::done(
      head_end,
      written,
      meta.method_len,
      meta.target_len,
      meta.is_http10,
    );
  }
  // SAFETY: Caller guarantees `cold_keys_out` is valid for one write.
  unsafe {
    cold_keys_out.write(keys);
  }
  RawStrictOut::needs_validate(
    head_end,
    written,
    meta.method_len,
    meta.target_len,
    meta.is_http10,
  )
}

/// Finishes inline semantic validation for a strict `HTTP/1.1 200 OK` response
/// head outside `ResponseContext::Connect`.
///
/// # Safety
///
/// `start` must be valid for all recorded `cl_info` byte ranges, and
/// `cold_keys_out` must be valid for a single write on `NeedsValidate`.
#[inline(always)]
unsafe fn finish_strict_resp_validation(
  start: *const u8,
  head_end: usize,
  written: usize,
  req_method_head: bool,
  cl_info: u64,
  te_info: u64,
  cold_keys_out: *mut SlimKeys,
) -> RawStrictOut {
  if req_method_head {
    return RawStrictOut::done(head_end, written, 0, 0, false);
  }
  let cl_cnt = (cl_info >> 32) as u8;
  let te_cnt = (te_info >> 32) as u8;
  let ok = if cl_cnt == 0 {
    true
  } else if cl_cnt == 1 && te_cnt == 0 {
    let cl_start = (cl_info & 0xFFFF) as usize;
    let cl_len = ((cl_info >> 16) & 0xFFFF) as usize;
    // SAFETY: Recorded `cl` span lies within `start..start+head_end`.
    unsafe { is_plain_u64_digits_ptr(start.add(cl_start), cl_len) }
  } else {
    false
  };
  if ok {
    return RawStrictOut::done(head_end, written, 0, 0, false);
  }
  // SAFETY: Caller guarantees `cold_keys_out` is valid for one write.
  unsafe {
    cold_keys_out.write(SlimKeys {
      host_info: 0,
      cl_info,
      te_info,
    });
  }
  RawStrictOut::needs_validate(head_end, written, 0, 0, false)
}

// ── x86_64 SIMD Backends (AVX-512BW+VL, AVX2+BMI1+BMI2, SSE2) ─────────────────

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
mod simd_x86 {
  use core::{
    arch::x86_64::{
      __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_loadu_si128,
      _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    },
    mem::MaybeUninit,
  };
  #[cfg(feature = "std")]
  use core::{
    arch::x86_64::{
      __m256i, __m512i, _mm_cmpeq_epi8_mask, _mm_cmple_epi8_mask, _mm_cmplt_epu8_mask,
      _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16, _mm_testn_epi8_mask, _mm256_add_epi8,
      _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_cmpeq_epi8,
      _mm256_cmpeq_epi8_mask, _mm256_cmpgt_epi8, _mm256_cmple_epi8_mask, _mm256_cmplt_epu8_mask,
      _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
      _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_testn_epi8_mask,
      _mm512_and_si512, _mm512_broadcast_i32x4, _mm512_castsi512_si128, _mm512_castsi512_si256,
      _mm512_cmpeq_epi8_mask, _mm512_cmple_epi8_mask, _mm512_cmplt_epu8_mask, _mm512_loadu_si512,
      _mm512_set1_epi8, _mm512_shuffle_epi8, _mm512_srli_epi16, _mm512_testn_epi8_mask,
    },
    sync::atomic::{AtomicU8, Ordering},
  };

  use super::{
    HeaderSpan, MalformedDetail, OutboundPair, RawRelaxedOut, RawStrictOut, ReqLineMeta, SlimKeys,
    TAG_RELAXED_EMPTY_NAME, TAG_RELAXED_NO_COLON, TAG_RELAXED_WS_BEFORE_COLON,
    TAG_STRICT_NAME_INVALID_START, check_relaxed_line_end_ptr, check_strict_line_end_ptr,
    check_strict_name_delim_ptr, finish_strict_req_validation, finish_strict_resp_validation,
    match_common_method_ptr, match_get_root_h11_ptr, match_http1x_crlf_ptr,
    match_http11_200_ok_start_ptr, record_slim_req_key_ptr, record_slim_resp_key_ptr,
    scan_colon_or_eol_scalar_ptr, scan_eol_scalar_ptr, scan_fc_scalar_ptr, scan_lut_scalar_ptr,
    skip_ows_ptr, swar, trim_trailing_ows_relaxed_ptr, trim_trailing_ows_strict_ptr,
    validate_field_value_swar_fast, validate_simple_host_scalar,
  };
  #[cfg(feature = "std")]
  use super::{NIBBLE_HI_LUT, ORIGIN_LO_LUT, REG_NAME_LO_LUT, TCHAR_LO_LUT, all_ascii_digits_ptr};

  #[cfg(feature = "std")]
  const TIER_UNINIT: u8 = 0;
  #[cfg(feature = "std")]
  pub(super) const TIER_SSE2: u8 = 1;
  #[cfg(feature = "std")]
  pub(super) const TIER_AVX2: u8 = 2;
  #[cfg(feature = "std")]
  pub(super) const TIER_AVX512: u8 = 3;

  #[cfg(feature = "std")]
  static X86_TIER: AtomicU8 = AtomicU8::new(TIER_UNINIT);

  #[cfg(feature = "std")]
  #[cold]
  #[inline(never)]
  fn detect_x86_tier() -> u8 {
    let tier = if std::arch::is_x86_feature_detected!("avx512bw")
      && std::arch::is_x86_feature_detected!("avx512vl")
      && std::arch::is_x86_feature_detected!("bmi1")
      && std::arch::is_x86_feature_detected!("bmi2")
    {
      TIER_AVX512
    } else if std::arch::is_x86_feature_detected!("avx2")
      && std::arch::is_x86_feature_detected!("bmi1")
      && std::arch::is_x86_feature_detected!("bmi2")
    {
      TIER_AVX2
    } else {
      TIER_SSE2
    };
    X86_TIER.store(tier, Ordering::Relaxed);
    tier
  }

  #[cfg(feature = "std")]
  #[inline(always)]
  pub(super) fn x86_tier() -> u8 {
    let t = X86_TIER.load(Ordering::Relaxed);
    if t != TIER_UNINIT {
      t
    } else {
      detect_x86_tier()
    }
  }

  // ── Shared 16-byte SSE2 helpers (always compiled on x86_64) ─────────────────

  /// Returns a 16-bit mask with bit `i == 1` iff byte `i` of `v` is NOT in
  /// printable ASCII `0x20..=0x7E` (i.e. CTL, DEL, or `obs-text >= 0x80`).
  #[target_feature(enable = "sse2")]
  #[inline]
  fn fc_cand_16_sse2(v: __m128i, one128: __m128i, sp128: __m128i) -> u32 {
    let ok = _mm_cmpgt_epi8(_mm_add_epi8(v, one128), sp128);
    (!(_mm_movemask_epi8(ok) as u32)) & 0xFFFF
  }

  /// Resolves a non-zero `fc_cand_16_sse2` mask starting at `base` (16 readable
  /// bytes loaded into `v`), skipping legal `b'\t'` and `obs-text` (`>= 0x80`)
  /// bytes in O(1) SIMD ops.
  ///
  /// # Safety
  ///
  /// `base` must be valid for 16 byte reads and `v` must hold those 16 bytes.
  #[target_feature(enable = "sse2")]
  #[inline]
  unsafe fn resolve_fc_cand_16_sse2(
    base: *const u8,
    v: __m128i,
    mut cand: u32,
  ) -> Option<*const u8> {
    let lane = cand.trailing_zeros() as usize;
    // SAFETY: `cand != 0` with upper 16 bits zero implies `lane < 16`, and
    // `base` is readable for 16 bytes.
    let hit = unsafe { base.add(lane) };
    // SAFETY: `hit` lies within `base..base+16`.
    let b = unsafe { *hit };
    if b < 0x80 && b != b'\t' {
      return Some(hit);
    }
    if b >= 0x80 {
      cand &= !(_mm_movemask_epi8(v) as u32);
    } else {
      cand &= cand.wrapping_sub(1);
    }
    while cand != 0 {
      let l = cand.trailing_zeros() as usize;
      // SAFETY: `l < 16` and `base` is readable for 16 bytes.
      let h = unsafe { base.add(l) };
      // SAFETY: `h` lies within `base..base+16`.
      let hb = unsafe { *h };
      if hb < 0x80 && hb != b'\t' {
        return Some(h);
      }
      if hb >= 0x80 {
        cand &= !(_mm_movemask_epi8(v) as u32);
      } else {
        cand &= cand.wrapping_sub(1);
      }
    }
    None
  }

  /// Scans `cur..end` for the first non-`field-content` byte using adaptive
  /// 16B peel -> 4×16B (64B) unrolled SSE2 -> 16B -> scalar tail.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "sse2")]
  #[inline]
  unsafe fn scan_fc_sse2_ptr(
    mut cur: *const u8,
    end: *const u8,
    one128: __m128i,
    sp128: __m128i,
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let cand = fc_cand_16_sse2(v, one128, sp128);
      if cand != 0 {
        // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
        if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur, v, cand) } {
          return hit;
        }
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    } else {
      // SAFETY: `cur <= end`.
      return unsafe { scan_fc_scalar_ptr(cur, end) };
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let end_64 = unsafe { end.sub(64) };
      while cur <= end_64 {
        // SAFETY: `cur <= end - 64`, so 64 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            _mm_loadu_si128(cur.cast()),
            _mm_loadu_si128(cur.add(16).cast()),
            _mm_loadu_si128(cur.add(32).cast()),
            _mm_loadu_si128(cur.add(48).cast()),
          )
        };
        let ok0 = _mm_cmpgt_epi8(_mm_add_epi8(v0, one128), sp128);
        let ok1 = _mm_cmpgt_epi8(_mm_add_epi8(v1, one128), sp128);
        let ok2 = _mm_cmpgt_epi8(_mm_add_epi8(v2, one128), sp128);
        let ok3 = _mm_cmpgt_epi8(_mm_add_epi8(v3, one128), sp128);
        let all_ok = _mm_and_si128(_mm_and_si128(ok0, ok1), _mm_and_si128(ok2, ok3));
        if _mm_movemask_epi8(all_ok) != 0xFFFF {
          let c0 = (!(_mm_movemask_epi8(ok0) as u32)) & 0xFFFF;
          if c0 != 0 {
            // SAFETY: `cur` is readable for 16 bytes loaded in `v0`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur, v0, c0) } {
              return hit;
            }
          }
          let c1 = (!(_mm_movemask_epi8(ok1) as u32)) & 0xFFFF;
          if c1 != 0 {
            // SAFETY: `cur + 16` is readable for 16 bytes loaded in `v1`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur.add(16), v1, c1) } {
              return hit;
            }
          }
          let c2 = (!(_mm_movemask_epi8(ok2) as u32)) & 0xFFFF;
          if c2 != 0 {
            // SAFETY: `cur + 32` is readable for 16 bytes loaded in `v2`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur.add(32), v2, c2) } {
              return hit;
            }
          }
          let c3 = (!(_mm_movemask_epi8(ok3) as u32)) & 0xFFFF;
          if c3 != 0 {
            // SAFETY: `cur + 48` is readable for 16 bytes loaded in `v3`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur.add(48), v3, c3) } {
              return hit;
            }
          }
        }
        // SAFETY: `cur + 64 <= end`.
        cur = unsafe { cur.add(64) };
      }
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`, so `end - 16 >= cur`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`, so 16 bytes at `cur` are readable.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let cand = fc_cand_16_sse2(v, one128, sp128);
        if cand != 0 {
          // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
          if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur, v, cand) } {
            return hit;
          }
        }
        // SAFETY: `cur <= end - 16`, so `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_fc_scalar_ptr(cur, end) }
  }

  /// Scans `cur..end` for the first `b'\r'` or `b'\n'` using adaptive 16B
  /// peel -> 4×16B (64B) unrolled SSE2 -> 16B -> scalar tail.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "sse2")]
  #[inline]
  unsafe fn scan_eol_sse2_ptr(
    mut cur: *const u8,
    end: *const u8,
    cr: __m128i,
    lf: __m128i,
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let m = _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(v, cr), _mm_cmpeq_epi8(v, lf))) as u32;
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    } else {
      // SAFETY: `cur <= end`.
      return unsafe { scan_eol_scalar_ptr(cur, end) };
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let end_64 = unsafe { end.sub(64) };
      while cur <= end_64 {
        // SAFETY: `cur <= end - 64`, so 64 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            _mm_loadu_si128(cur.cast()),
            _mm_loadu_si128(cur.add(16).cast()),
            _mm_loadu_si128(cur.add(32).cast()),
            _mm_loadu_si128(cur.add(48).cast()),
          )
        };
        let e0 = _mm_or_si128(_mm_cmpeq_epi8(v0, cr), _mm_cmpeq_epi8(v0, lf));
        let e1 = _mm_or_si128(_mm_cmpeq_epi8(v1, cr), _mm_cmpeq_epi8(v1, lf));
        let e2 = _mm_or_si128(_mm_cmpeq_epi8(v2, cr), _mm_cmpeq_epi8(v2, lf));
        let e3 = _mm_or_si128(_mm_cmpeq_epi8(v3, cr), _mm_cmpeq_epi8(v3, lf));
        let any = _mm_or_si128(_mm_or_si128(e0, e1), _mm_or_si128(e2, e3));
        if _mm_movemask_epi8(any) != 0 {
          let m0 = _mm_movemask_epi8(e0) as u32;
          if m0 != 0 {
            // SAFETY: `m0.trailing_zeros() < 16`.
            return unsafe { cur.add(m0.trailing_zeros() as usize) };
          }
          let m1 = _mm_movemask_epi8(e1) as u32;
          if m1 != 0 {
            // SAFETY: `16 + m1.trailing_zeros() < 32 <= end - cur`.
            return unsafe { cur.add(16usize.wrapping_add(m1.trailing_zeros() as usize)) };
          }
          let m2 = _mm_movemask_epi8(e2) as u32;
          if m2 != 0 {
            // SAFETY: `32 + m2.trailing_zeros() < 48 <= end - cur`.
            return unsafe { cur.add(32usize.wrapping_add(m2.trailing_zeros() as usize)) };
          }
          let m3 = _mm_movemask_epi8(e3) as u32;
          // SAFETY: `any != 0` and `m0 == m1 == m2 == 0` guarantees `m3 != 0`,
          // so `48 + m3.trailing_zeros() < 64 <= end - cur`.
          return unsafe { cur.add(48usize.wrapping_add(m3.trailing_zeros() as usize)) };
        }
        // SAFETY: `cur + 64 <= end`.
        cur = unsafe { cur.add(64) };
      }
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`, so 16 bytes at `cur` are readable.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let m =
          _mm_movemask_epi8(_mm_or_si128(_mm_cmpeq_epi8(v, cr), _mm_cmpeq_epi8(v, lf))) as u32;
        if m != 0 {
          // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
          return unsafe { cur.add(m.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_eol_scalar_ptr(cur, end) }
  }

  /// Scans relaxed ASCII origin-form target (`0x21..=0x7F`) using 16B SSE2.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "sse2")]
  #[inline]
  unsafe fn scan_relaxed_origin_sse2_ptr(mut cur: *const u8, end: *const u8) -> *const u8 {
    let sp = _mm_set1_epi8(0x20);
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`, so 16 bytes at `cur` are readable.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let bad = (!(_mm_movemask_epi8(_mm_cmpgt_epi8(v, sp)) as u32)) & 0xFFFF;
        if bad != 0 {
          // SAFETY: `bad.trailing_zeros() < 16` and `cur + 16 <= end`.
          return unsafe { cur.add(bad.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    while cur < end {
      // SAFETY: `cur < end`.
      let b = unsafe { *cur };
      if (b as i8) <= 0x20 {
        return cur;
      }
      // SAFETY: `cur + 1 <= end`.
      cur = unsafe { cur.add(1) };
    }
    end
  }

  /// Fused SSE2 strict head parser (`x86_64` baseline / `no_std`).
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
  /// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
  /// valid for one write.
  #[target_feature(enable = "sse2")]
  pub(super) unsafe fn parse_strict_sse2<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
    req_method_head: bool,
    cold_keys_out: *mut SlimKeys,
  ) -> RawStrictOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawStrictOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawStrictOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawStrictOut::fallback();
        }
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe { scan_lut_scalar_ptr(tptr.add(1), end, &swar::ORIGIN_FAST_LUT) };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let one128 = _mm_set1_epi8(1);
    let sp128 = _mm_set1_epi8(0x20);
    let mut written = 0usize;
    let mut host_info = 0u64;
    let mut cl_info = 0u64;
    let mut te_info = 0u64;

    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b'\r' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              if IS_RESPONSE {
                // SAFETY: Recorded spans lie within `start..start+head_end`.
                return unsafe {
                  finish_strict_resp_validation(
                    start,
                    head_end,
                    written,
                    req_method_head,
                    cl_info,
                    te_info,
                    cold_keys_out,
                  )
                };
              }
              let host_cnt = (host_info >> 32) as u8;
              let host_ok = if host_cnt == 1 {
                let hs = (host_info & 0xFFFF) as usize;
                let hl = ((host_info >> 16) & 0xFFFF) as usize;
                // SAFETY: Recorded host span lies within `start..start+head_end`.
                hl == 0 || unsafe { validate_simple_host_scalar(start.add(hs), hl) }
              } else {
                host_cnt == 0 && is_http10
              };
              // SAFETY: Recorded spans lie within `start..start+head_end`.
              return unsafe {
                finish_strict_req_validation(
                  start,
                  head_end,
                  written,
                  ReqLineMeta {
                    method_len,
                    target_len,
                    is_http10,
                  },
                  SlimKeys {
                    host_info,
                    cl_info,
                    te_info,
                  },
                  host_ok,
                  cold_keys_out,
                )
              };
            }
            // SAFETY: `start <= p`.
            return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawStrictOut::bare_crlf(at);
        }
        if written >= cap {
          return RawStrictOut::overflow(at);
        }
        return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
      }
      if written >= cap {
        // SAFETY: `start <= p`.
        return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
      }
      // SAFETY: `p < end`.
      let delim_ptr = unsafe { scan_lut_scalar_ptr(p, end, &swar::TCHAR_LUT) };
      if delim_ptr >= end {
        return RawStrictOut::partial();
      }
      // SAFETY: `start <= p <= delim_ptr < end`.
      if let Err(out) = unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) } {
        return out;
      }
      // SAFETY: `p < delim_ptr < end`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      // SAFETY: `delim_ptr + 1 <= end`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
      if val_ptr >= end {
        return RawStrictOut::partial();
      }
      // SAFETY: `val_ptr < end`.
      let hit = unsafe { scan_fc_sse2_ptr(val_ptr, end, one128, sp128) };
      if hit >= end {
        return RawStrictOut::partial();
      }
      // SAFETY: `start <= hit < end`.
      let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
      let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      if IS_RESPONSE {
        // SAFETY: `p..p+name_len` is readable.
        unsafe {
          record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info)
        };
      } else {
        // SAFETY: `p..p+name_len` is readable.
        unsafe {
          record_slim_req_key_ptr(
            p,
            name_len,
            val_start,
            val_len,
            &mut host_info,
            &mut cl_info,
            &mut te_info,
          );
        }
      }
      p = next_p;
    }
    RawStrictOut::partial()
  }

  /// Fused SSE2 relaxed head parser (`x86_64` baseline / `no_std`).
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
  /// `spans_ptr` must be valid for `cap` writes.
  #[target_feature(enable = "sse2")]
  pub(super) unsafe fn parse_relaxed_sse2<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
  ) -> RawRelaxedOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawRelaxedOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe { scan_relaxed_origin_sse2_ptr(tptr.add(1), end) };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let colon_v = _mm_set1_epi8(b':' as i8);
    let cr_v = _mm_set1_epi8(b'\r' as i8);
    let lf_v = _mm_set1_epi8(b'\n' as i8);
    let mut written = 0usize;

    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
            }
            // SAFETY: `start <= p`.
            return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawRelaxedOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // Single-pass SIMD scan for `:` and `\r`/`\n` simultaneously.
      let mut cur = p;
      let (has_colon, delim_ptr, eol_ptr) = loop {
        // SAFETY: `cur <= end`.
        if unsafe { end.offset_from_unsigned(cur) } >= 16 {
          // SAFETY: `end - cur >= 16`.
          let v = unsafe { _mm_loadu_si128(cur.cast()) };
          let cm = _mm_movemask_epi8(_mm_cmpeq_epi8(v, colon_v)) as u32;
          let em = _mm_movemask_epi8(_mm_or_si128(
            _mm_cmpeq_epi8(v, cr_v),
            _mm_cmpeq_epi8(v, lf_v),
          )) as u32;
          if (cm | em) != 0 {
            if cm != 0 && (em == 0 || cm.trailing_zeros() < em.trailing_zeros()) {
              // SAFETY: `cm.trailing_zeros() < 16` and `cur + 16 <= end`.
              let dptr = unsafe { cur.add(cm.trailing_zeros() as usize) };
              let eptr = if em != 0 {
                // SAFETY: `em.trailing_zeros() < 16` and `cur + 16 <= end`.
                unsafe { cur.add(em.trailing_zeros() as usize) }
              } else {
                // SAFETY: `cur + 16 <= end`.
                unsafe { scan_eol_sse2_ptr(cur.add(16), end, cr_v, lf_v) }
              };
              break (true, dptr, eptr);
            }
            // SAFETY: `em.trailing_zeros() < 16` and `cur + 16 <= end`.
            break (false, end, unsafe { cur.add(em.trailing_zeros() as usize) });
          }
          // SAFETY: `cur + 16 <= end`.
          cur = unsafe { cur.add(16) };
        } else {
          // SAFETY: `cur <= end`.
          let hit = unsafe { scan_colon_or_eol_scalar_ptr(cur, end) };
          if hit >= end {
            return RawRelaxedOut::partial();
          }
          // SAFETY: `hit < end`.
          if unsafe { *hit } == b':' {
            // SAFETY: `hit + 1 <= end`.
            break (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) });
          }
          break (false, end, hit);
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p <= delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      if name_len == 0 {
        // SAFETY: `start <= p < next_p`.
        let ls = unsafe { p.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
      }
      // SAFETY: `name_len > 0` implies `delim_ptr > p`, so `delim_ptr - 1 >= p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }
    RawRelaxedOut::partial()
  }

  /// Validates an outbound header slice using SSE2 (`x86_64` baseline / `no_std`)
  /// while invoking `visit` on every pair in the same loop.
  ///
  /// # Safety
  ///
  /// Caller must ensure `sse2` is supported on this CPU.
  #[target_feature(enable = "sse2")]
  #[inline]
  pub(super) unsafe fn validate_outbound_sse2<'a, P: OutboundPair<'a>>(
    pairs: &[P],
    mut visit: impl FnMut(&'a str, &'a [u8]),
  ) -> (Option<MalformedDetail>, usize) {
    let one128 = _mm_set1_epi8(1);
    let sp128 = _mm_set1_epi8(0x20);
    let mut fault: Option<MalformedDetail> = None;
    let mut fields_len = 0usize;
    for pair in pairs {
      let name_str = pair.name_str();
      let name = pair.name_bytes();
      let value = pair.value_bytes();
      visit(name_str, value);
      fields_len = fields_len
        .saturating_add(name.len())
        .saturating_add(value.len());
      if fault.is_none() {
        if name.is_empty() {
          fault = Some(MalformedDetail::new(0, "empty field name"));
        } else {
          let ns = name.as_ptr();
          // SAFETY: `ns..ns+name.len()` is readable.
          let ne = unsafe { ns.add(name.len()) };
          // SAFETY: `ns..ne` is readable.
          let bad_name = unsafe { scan_lut_scalar_ptr(ns, ne, &swar::TCHAR_LUT) };
          if bad_name < ne {
            // SAFETY: `ns <= bad_name < ne`.
            let at = unsafe { bad_name.offset_from_unsigned(ns) };
            fault = Some(MalformedDetail::new(at, "field name is not a token"));
          } else if value.len() >= 16 {
            let vs = value.as_ptr();
            // SAFETY: `vs..vs+value.len()` is readable.
            let ve = unsafe { vs.add(value.len()) };
            // SAFETY: `vs..ve` is readable.
            let bad_val = unsafe { scan_fc_sse2_ptr(vs, ve, one128, sp128) };
            if bad_val < ve {
              // SAFETY: `vs <= bad_val < ve`.
              let at = unsafe { bad_val.offset_from_unsigned(vs) };
              fault = Some(MalformedDetail::new(at, "control byte in the field value"));
            }
          } else if let Err(at) = validate_field_value_swar_fast(value) {
            fault = Some(MalformedDetail::new(at, "control byte in the field value"));
          }
        }
      }
    }
    fields_len = fields_len.saturating_add(pairs.len().saturating_mul(4));
    (fault, fields_len)
  }

  // ── AVX2 + BMI1 + BMI2 Backend (`feature = "std"`) ──────────────────────────

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  fn nibble_bad_32_avx2(
    v: __m256i,
    lo256: __m256i,
    hi256: __m256i,
    mask0f256: __m256i,
    zero256: __m256i,
  ) -> u32 {
    let lo = _mm256_shuffle_epi8(lo256, v);
    let hi_idx = _mm256_and_si256(_mm256_srli_epi16::<4>(v), mask0f256);
    let hi = _mm256_shuffle_epi8(hi256, hi_idx);
    let zero = _mm256_cmpeq_epi8(_mm256_and_si256(lo, hi), zero256);
    _mm256_movemask_epi8(zero) as u32
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  fn nibble_bad_16_avx2(
    v: __m128i,
    lo128: __m128i,
    hi128: __m128i,
    mask0f128: __m128i,
    zero128: __m128i,
  ) -> u32 {
    let lo = _mm_shuffle_epi8(lo128, v);
    let hi_idx = _mm_and_si128(_mm_srli_epi16::<4>(v), mask0f128);
    let hi = _mm_shuffle_epi8(hi128, hi_idx);
    let zero = _mm_cmpeq_epi8(_mm_and_si128(lo, hi), zero128);
    _mm_movemask_epi8(zero) as u32
  }

  /// Returns a 32-bit mask with bit `i == 1` iff byte `i` of `v` is NOT in
  /// printable ASCII `0x20..=0x7E` (i.e. CTL, DEL, or `obs-text >= 0x80`).
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  fn fc_cand_32_avx2(v: __m256i, one256: __m256i, sp256: __m256i) -> u32 {
    let ok = _mm256_cmpgt_epi8(_mm256_add_epi8(v, one256), sp256);
    !(_mm256_movemask_epi8(ok) as u32)
  }

  /// Resolves a non-zero `fc_cand_32_avx2` mask starting at `base` (32 readable
  /// bytes loaded into `v`), skipping legal `b'\t'` and `obs-text` (`>= 0x80`)
  /// bytes in O(1) SIMD ops.
  ///
  /// # Safety
  ///
  /// `base` must be valid for 32 byte reads and `v` must hold those 32 bytes.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  unsafe fn resolve_fc_cand_32_avx2(
    base: *const u8,
    v: __m256i,
    mut cand: u32,
  ) -> Option<*const u8> {
    let lane = cand.trailing_zeros() as usize;
    // SAFETY: `cand != 0` implies `lane < 32`, and `base` is readable for 32 bytes.
    let hit = unsafe { base.add(lane) };
    // SAFETY: `hit` lies within `base..base+32`.
    let b = unsafe { *hit };
    if b < 0x80 && b != b'\t' {
      return Some(hit);
    }
    if b >= 0x80 {
      cand &= !(_mm256_movemask_epi8(v) as u32);
    } else {
      cand &= cand.wrapping_sub(1);
    }
    while cand != 0 {
      let l = cand.trailing_zeros() as usize;
      // SAFETY: `l < 32` and `base` is readable for 32 bytes.
      let h = unsafe { base.add(l) };
      // SAFETY: `h` lies within `base..base+32`.
      let hb = unsafe { *h };
      if hb < 0x80 && hb != b'\t' {
        return Some(h);
      }
      if hb >= 0x80 {
        cand &= !(_mm256_movemask_epi8(v) as u32);
      } else {
        cand &= cand.wrapping_sub(1);
      }
    }
    None
  }

  #[cfg(feature = "std")]
  #[derive(Copy, Clone)]
  struct Avx2NibbleRegs {
    lo256: __m256i,
    lo128: __m128i,
    hi256: __m256i,
    hi128: __m128i,
    mask0f256: __m256i,
    mask0f128: __m128i,
    zero256: __m256i,
    zero128: __m128i,
  }

  #[cfg(feature = "std")]
  #[derive(Copy, Clone)]
  struct Avx2FcRegs {
    one256: __m256i,
    one128: __m128i,
    sp256: __m256i,
    sp128: __m128i,
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_nibble_avx2_ptr(
    mut cur: *const u8,
    end: *const u8,
    regs: Avx2NibbleRegs,
    scalar_lut: &[bool; 256],
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let end_32 = unsafe { end.sub(32) };
      while cur <= end_32 {
        // SAFETY: `cur <= end - 32`, so 32 bytes at `cur` are readable.
        let v = unsafe { _mm256_loadu_si256(cur.cast()) };
        let bad = nibble_bad_32_avx2(v, regs.lo256, regs.hi256, regs.mask0f256, regs.zero256);
        if bad != 0 {
          // SAFETY: `bad.trailing_zeros() < 32` and `cur + 32 <= end`.
          return unsafe { cur.add(bad.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 32 <= end`.
        cur = unsafe { cur.add(32) };
      }
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`, so 16 bytes at `cur` are readable.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let bad = nibble_bad_16_avx2(v, regs.lo128, regs.hi128, regs.mask0f128, regs.zero128);
      if bad != 0 {
        // SAFETY: `bad.trailing_zeros() < 16` and `cur + 16 <= end`.
        return unsafe { cur.add(bad.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_lut_scalar_ptr(cur, end, scalar_lut) }
  }

  /// Adaptive AVX2 `field-content` scanner: single 32B peel (instant exit for
  /// 33..64B headers), then 4×32B (128B) unrolled bulk loop, then 32B / 16B /
  /// scalar tails.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_fc_avx2_ptr(mut cur: *const u8, end: *const u8, regs: Avx2FcRegs) -> *const u8 {
    // Step 1: Single 32B probe avoids speculative 128B loads on short values.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let v = unsafe { _mm256_loadu_si256(cur.cast()) };
      let cand = fc_cand_32_avx2(v, regs.one256, regs.sp256);
      if cand != 0 {
        // SAFETY: `cur` is readable for 32 bytes loaded in `v`.
        if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur, v, cand) } {
          return hit;
        }
      }
      // SAFETY: `cur + 32 <= end`.
      cur = unsafe { cur.add(32) };
    } else {
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 16 {
        // SAFETY: `end - cur >= 16`.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let cand = fc_cand_16_sse2(v, regs.one128, regs.sp128);
        if cand != 0 {
          // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
          if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur, v, cand) } {
            return hit;
          }
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
      // SAFETY: `cur <= end`.
      return unsafe { scan_fc_scalar_ptr(cur, end) };
    }

    // Step 2: 4×32B (128-byte) unrolled bulk loop with one movemask per 128B.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 128 {
      // SAFETY: `end - cur >= 128`.
      let end_128 = unsafe { end.sub(128) };
      while cur <= end_128 {
        // SAFETY: `cur <= end - 128`, so 128 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            _mm256_loadu_si256(cur.cast()),
            _mm256_loadu_si256(cur.add(32).cast()),
            _mm256_loadu_si256(cur.add(64).cast()),
            _mm256_loadu_si256(cur.add(96).cast()),
          )
        };
        let ok0 = _mm256_cmpgt_epi8(_mm256_add_epi8(v0, regs.one256), regs.sp256);
        let ok1 = _mm256_cmpgt_epi8(_mm256_add_epi8(v1, regs.one256), regs.sp256);
        let ok2 = _mm256_cmpgt_epi8(_mm256_add_epi8(v2, regs.one256), regs.sp256);
        let ok3 = _mm256_cmpgt_epi8(_mm256_add_epi8(v3, regs.one256), regs.sp256);
        let all_ok = _mm256_and_si256(_mm256_and_si256(ok0, ok1), _mm256_and_si256(ok2, ok3));
        if _mm256_movemask_epi8(all_ok) as u32 != !0u32 {
          let c0 = !(_mm256_movemask_epi8(ok0) as u32);
          if c0 != 0 {
            // SAFETY: `cur` is readable for 32 bytes loaded in `v0`.
            if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur, v0, c0) } {
              return hit;
            }
          }
          let c1 = !(_mm256_movemask_epi8(ok1) as u32);
          if c1 != 0 {
            // SAFETY: `cur + 32` is readable for 32 bytes loaded in `v1`.
            if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur.add(32), v1, c1) } {
              return hit;
            }
          }
          let c2 = !(_mm256_movemask_epi8(ok2) as u32);
          if c2 != 0 {
            // SAFETY: `cur + 64` is readable for 32 bytes loaded in `v2`.
            if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur.add(64), v2, c2) } {
              return hit;
            }
          }
          let c3 = !(_mm256_movemask_epi8(ok3) as u32);
          if c3 != 0 {
            // SAFETY: `cur + 96` is readable for 32 bytes loaded in `v3`.
            if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur.add(96), v3, c3) } {
              return hit;
            }
          }
        }
        // SAFETY: `cur + 128 <= end`.
        cur = unsafe { cur.add(128) };
      }
    }

    // Step 3: Remaining 32B / 16B / scalar tails.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let end_32 = unsafe { end.sub(32) };
      while cur <= end_32 {
        // SAFETY: `cur <= end - 32`, so 32 bytes at `cur` are readable.
        let v = unsafe { _mm256_loadu_si256(cur.cast()) };
        let cand = fc_cand_32_avx2(v, regs.one256, regs.sp256);
        if cand != 0 {
          // SAFETY: `cur` is readable for 32 bytes loaded in `v`.
          if let Some(hit) = unsafe { resolve_fc_cand_32_avx2(cur, v, cand) } {
            return hit;
          }
        }
        // SAFETY: `cur + 32 <= end`.
        cur = unsafe { cur.add(32) };
      }
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`, so 16 bytes at `cur` are readable.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let cand = fc_cand_16_sse2(v, regs.one128, regs.sp128);
      if cand != 0 {
        // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
        if let Some(hit) = unsafe { resolve_fc_cand_16_sse2(cur, v, cand) } {
          return hit;
        }
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_fc_scalar_ptr(cur, end) }
  }

  /// Adaptive AVX2 EOL (`\r` / `\n`) scanner: single 32B peel, then 4×32B
  /// (128B) unrolled bulk loop, then 32B / 16B / scalar tails.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_eol_avx2_ptr(
    mut cur: *const u8,
    end: *const u8,
    cr256: __m256i,
    cr128: __m128i,
    lf256: __m256i,
    lf128: __m128i,
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let v = unsafe { _mm256_loadu_si256(cur.cast()) };
      let m = _mm256_movemask_epi8(_mm256_or_si256(
        _mm256_cmpeq_epi8(v, cr256),
        _mm256_cmpeq_epi8(v, lf256),
      )) as u32;
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 32` and `cur + 32 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 32 <= end`.
      cur = unsafe { cur.add(32) };
    } else {
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 16 {
        // SAFETY: `end - cur >= 16`.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let m = _mm_movemask_epi8(_mm_or_si128(
          _mm_cmpeq_epi8(v, cr128),
          _mm_cmpeq_epi8(v, lf128),
        )) as u32;
        if m != 0 {
          // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
          return unsafe { cur.add(m.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
      // SAFETY: `cur <= end`.
      return unsafe { scan_eol_scalar_ptr(cur, end) };
    }

    // 4×32B (128-byte) unrolled bulk loop.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 128 {
      // SAFETY: `end - cur >= 128`.
      let end_128 = unsafe { end.sub(128) };
      while cur <= end_128 {
        // SAFETY: `cur <= end - 128`, so 128 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            _mm256_loadu_si256(cur.cast()),
            _mm256_loadu_si256(cur.add(32).cast()),
            _mm256_loadu_si256(cur.add(64).cast()),
            _mm256_loadu_si256(cur.add(96).cast()),
          )
        };
        let e0 = _mm256_or_si256(_mm256_cmpeq_epi8(v0, cr256), _mm256_cmpeq_epi8(v0, lf256));
        let e1 = _mm256_or_si256(_mm256_cmpeq_epi8(v1, cr256), _mm256_cmpeq_epi8(v1, lf256));
        let e2 = _mm256_or_si256(_mm256_cmpeq_epi8(v2, cr256), _mm256_cmpeq_epi8(v2, lf256));
        let e3 = _mm256_or_si256(_mm256_cmpeq_epi8(v3, cr256), _mm256_cmpeq_epi8(v3, lf256));
        let any = _mm256_or_si256(_mm256_or_si256(e0, e1), _mm256_or_si256(e2, e3));
        if _mm256_movemask_epi8(any) != 0 {
          let m0 = _mm256_movemask_epi8(e0) as u32;
          if m0 != 0 {
            // SAFETY: `m0.trailing_zeros() < 32`.
            return unsafe { cur.add(m0.trailing_zeros() as usize) };
          }
          let m1 = _mm256_movemask_epi8(e1) as u32;
          if m1 != 0 {
            // SAFETY: `32 + m1.trailing_zeros() < 64 <= end - cur`.
            return unsafe { cur.add(32usize.wrapping_add(m1.trailing_zeros() as usize)) };
          }
          let m2 = _mm256_movemask_epi8(e2) as u32;
          if m2 != 0 {
            // SAFETY: `64 + m2.trailing_zeros() < 96 <= end - cur`.
            return unsafe { cur.add(64usize.wrapping_add(m2.trailing_zeros() as usize)) };
          }
          let m3 = _mm256_movemask_epi8(e3) as u32;
          // SAFETY: `any != 0` and `m0 == m1 == m2 == 0` guarantees `m3 != 0`,
          // so `96 + m3.trailing_zeros() < 128 <= end - cur`.
          return unsafe { cur.add(96usize.wrapping_add(m3.trailing_zeros() as usize)) };
        }
        // SAFETY: `cur + 128 <= end`.
        cur = unsafe { cur.add(128) };
      }
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let end_32 = unsafe { end.sub(32) };
      while cur <= end_32 {
        // SAFETY: `cur <= end - 32`, so 32 bytes at `cur` are readable.
        let v = unsafe { _mm256_loadu_si256(cur.cast()) };
        let m = _mm256_movemask_epi8(_mm256_or_si256(
          _mm256_cmpeq_epi8(v, cr256),
          _mm256_cmpeq_epi8(v, lf256),
        )) as u32;
        if m != 0 {
          // SAFETY: `m.trailing_zeros() < 32` and `cur + 32 <= end`.
          return unsafe { cur.add(m.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 32 <= end`.
        cur = unsafe { cur.add(32) };
      }
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let m = _mm_movemask_epi8(_mm_or_si128(
        _mm_cmpeq_epi8(v, cr128),
        _mm_cmpeq_epi8(v, lf128),
      )) as u32;
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_eol_scalar_ptr(cur, end) }
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  #[inline]
  unsafe fn validate_host_in_buf_avx2(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
    hi128: __m128i,
    mask0f128: __m128i,
    zero128: __m128i,
  ) -> bool {
    if host_len == 0 {
      return false;
    }
    // SAFETY: `host_ptr <= buf_end`.
    if unsafe { buf_end.offset_from_unsigned(host_ptr) } < 16 {
      // SAFETY: `host_ptr..host_ptr+host_len` lies within `buf_end`.
      return unsafe { validate_simple_host_scalar(host_ptr, host_len) };
    }
    // SAFETY: `REG_NAME_LO_LUT` is a 16-byte static array.
    let reg128 = unsafe { _mm_loadu_si128(REG_NAME_LO_LUT.as_ptr().cast()) };
    // SAFETY: `buf_end - host_ptr >= 16`, so 16 bytes at `host_ptr` are readable.
    let v0 = unsafe { _mm_loadu_si128(host_ptr.cast()) };
    let mut bad0 = nibble_bad_16_avx2(v0, reg128, hi128, mask0f128, zero128);
    if host_len <= 16 {
      if host_len < 16 {
        bad0 &= 1u32.wrapping_shl(host_len as u32).wrapping_sub(1);
      }
      if bad0 == 0 {
        return true;
      }
      let stop = bad0.trailing_zeros() as usize;
      // SAFETY: `stop < host_len`, so `host_ptr.add(stop)` is readable.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 <= host_len`, so `host_ptr.add(stop + 1)` has `host_len - stop - 1` bytes.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    if bad0 != 0 {
      let stop = bad0.trailing_zeros() as usize;
      // SAFETY: `stop < 16 < host_len`, so `host_ptr.add(stop)` is readable.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 < host_len`, so `host_ptr.add(stop + 1)` has `host_len - stop - 1` bytes.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    // `host_len > 16` and first 16 bytes passed.
    // SAFETY: `host_ptr..host_ptr+host_len` is readable.
    let host_end = unsafe { host_ptr.add(host_len) };
    // SAFETY: `host_len > 16`, so `host_ptr + 16 < host_end`.
    let mut cur = unsafe { host_ptr.add(16) };
    // SAFETY: `host_len > 16`, so `host_end - 16 > host_ptr`.
    let end_16 = unsafe { host_end.sub(16) };
    while cur <= end_16 {
      // SAFETY: `cur <= host_end - 16`, so 16 bytes at `cur` are readable.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let bad = nibble_bad_16_avx2(v, reg128, hi128, mask0f128, zero128);
      if bad != 0 {
        // SAFETY: `host_ptr <= cur` and `cur + bad.trailing_zeros() < host_end`.
        let stop =
          unsafe { cur.offset_from_unsigned(host_ptr) }.wrapping_add(bad.trailing_zeros() as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
      // SAFETY: `cur + 16 <= host_end`.
      cur = unsafe { cur.add(16) };
    }
    if cur < host_end {
      // Overlapping final 16B load at `host_end - 16`: bytes in `end_16..cur`
      // were already verified valid `reg-name`, so the lowest bad lane is exact.
      // SAFETY: `host_len > 16`, so `end_16..host_end` is 16 readable bytes.
      let v = unsafe { _mm_loadu_si128(end_16.cast()) };
      let bad = nibble_bad_16_avx2(v, reg128, hi128, mask0f128, zero128);
      if bad != 0 {
        let stop = host_len
          .wrapping_sub(16)
          .wrapping_add(bad.trailing_zeros() as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
    }
    true
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  pub(super) unsafe fn scan_origin_avx2(cur: *const u8, end: *const u8) -> *const u8 {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi128, orig128) = unsafe {
      (
        _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()),
        _mm_loadu_si128(ORIGIN_LO_LUT.as_ptr().cast()),
      )
    };
    let hi256 = _mm256_broadcastsi128_si256(hi128);
    let orig256 = _mm256_broadcastsi128_si256(orig128);
    let mask0f256 = _mm256_set1_epi8(0x0F);
    let mask0f128 = _mm256_castsi256_si128(mask0f256);
    let zero256 = _mm256_setzero_si256();
    let zero128 = _mm256_castsi256_si128(zero256);
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe {
      scan_nibble_avx2_ptr(
        cur,
        end,
        Avx2NibbleRegs {
          lo256: orig256,
          lo128: orig128,
          hi256,
          hi128,
          mask0f256,
          mask0f128,
          zero256,
          zero128,
        },
        &swar::ORIGIN_FAST_LUT,
      )
    }
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  pub(super) unsafe fn validate_host_avx2(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
  ) -> bool {
    // SAFETY: `NIBBLE_HI_LUT` is a 16-byte static array.
    let hi128 = unsafe { _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()) };
    let mask0f128 = _mm_set1_epi8(0x0F);
    let zero128 = _mm_setzero_si128();
    // SAFETY: Caller guarantees `host_ptr..host_ptr+host_len` lies in `buf_end`.
    unsafe { validate_host_in_buf_avx2(host_ptr, host_len, buf_end, hi128, mask0f128, zero128) }
  }

  /// Fused AVX2+BMI1+BMI2 strict head parser: single-load 32B/16B fused `tchar`
  /// + `field-content` line step, inline start-line and key-field validation.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
  /// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
  /// valid for one write.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  pub(super) unsafe fn parse_strict_avx2<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
    req_method_head: bool,
    cold_keys_out: *mut SlimKeys,
  ) -> RawStrictOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    // SAFETY: `NIBBLE_HI_LUT` and `TCHAR_LO_LUT` are 16-byte static arrays.
    let hi128 = unsafe { _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()) };
    let hi256 = _mm256_broadcastsi128_si256(hi128);
    let mask0f256 = _mm256_set1_epi8(0x0F);
    let mask0f128 = _mm256_castsi256_si128(mask0f256);
    let zero256 = _mm256_setzero_si256();
    let zero128 = _mm256_castsi256_si128(zero256);

    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawStrictOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawStrictOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawStrictOut::fallback();
        }
        // SAFETY: `ORIGIN_LO_LUT` is a 16-byte static array.
        let orig128 = unsafe { _mm_loadu_si128(ORIGIN_LO_LUT.as_ptr().cast()) };
        let orig256 = _mm256_broadcastsi128_si256(orig128);
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe {
          scan_nibble_avx2_ptr(
            tptr.add(1),
            end,
            Avx2NibbleRegs {
              lo256: orig256,
              lo128: orig128,
              hi256,
              hi128,
              mask0f256,
              mask0f128,
              zero256,
              zero128,
            },
            &swar::ORIGIN_FAST_LUT,
          )
        };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    // SAFETY: `TCHAR_LO_LUT` is a 16-byte static array.
    let tchar128 = unsafe { _mm_loadu_si128(TCHAR_LO_LUT.as_ptr().cast()) };
    let tchar256 = _mm256_broadcastsi128_si256(tchar128);
    let one256 = _mm256_set1_epi8(1);
    let one128 = _mm256_castsi256_si128(one256);
    let sp256 = _mm256_set1_epi8(0x20);
    let sp128 = _mm256_castsi256_si128(sp256);
    let fc_regs = Avx2FcRegs {
      one256,
      one128,
      sp256,
      sp128,
    };

    let mut written = 0usize;
    let mut host_info = 0u64;
    let mut cl_info = 0u64;
    let mut te_info = 0u64;

    let head_end = 'done: {
      // Main 32-byte single-load fused `tchar+` + `field-content` loop.
      // SAFETY: `p <= end`.
      while unsafe { end.offset_from_unsigned(p) } >= 32 {
        // SAFETY: `end - p >= 32`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `end - p >= 32 >= 2`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            }
            // SAFETY: `start <= p`.
            return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }

        // SAFETY: `end - p >= 32`, so 32 bytes at `p` are readable.
        let v = unsafe { _mm256_loadu_si256(p.cast()) };
        let bad = nibble_bad_32_avx2(v, tchar256, hi256, mask0f256, zero256);
        let (name_len, val_ptr, hit) = if bad != 0 {
          let nl = bad.trailing_zeros() as usize;
          // SAFETY: `nl < 32 <= end - p`.
          let delim_ptr = unsafe { p.add(nl) };
          // SAFETY: `delim_ptr < end`.
          if nl == 0 || unsafe { *delim_ptr } != b':' {
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
          }
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          // SAFETY: `p <= delim_ptr < vp`.
          let val_rel = unsafe { vp.offset_from_unsigned(p) };
          let h = if val_rel < 32 {
            let cand = fc_cand_32_avx2(v, one256, sp256) & (!0u32).wrapping_shl(val_rel as u32);
            if cand != 0 {
              // SAFETY: `p` is readable for 32 bytes loaded in `v`.
              if let Some(found) = unsafe { resolve_fc_cand_32_avx2(p, v, cand) } {
                found
              } else {
                // SAFETY: `p + 32 <= end`.
                unsafe { scan_fc_avx2_ptr(p.add(32), end, fc_regs) }
              }
            } else {
              // SAFETY: `p + 32 <= end`.
              unsafe { scan_fc_avx2_ptr(p.add(32), end, fc_regs) }
            }
          } else {
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            unsafe { scan_fc_avx2_ptr(vp, end, fc_regs) }
          };
          (nl, vp, h)
        } else {
          // Cold path: header name >= 32 bytes.
          // SAFETY: `p + 32 <= end`.
          let delim_ptr = unsafe {
            scan_nibble_avx2_ptr(
              p.add(32),
              end,
              Avx2NibbleRegs {
                lo256: tchar256,
                lo128: tchar128,
                hi256,
                hi128,
                mask0f256,
                mask0f128,
                zero256,
                zero128,
              },
              &swar::TCHAR_LUT,
            )
          };
          if delim_ptr >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p <= delim_ptr < end`.
          if let Err(out) =
            unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
          {
            return out;
          }
          // SAFETY: `p < delim_ptr < end`.
          let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          if vp >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `vp < end`.
          let h = unsafe { scan_fc_avx2_ptr(vp, end, fc_regs) };
          (nl, vp, h)
        };

        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info)
          };
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }

      // Tail loop (`end - p < 32`): 16B single-load + scalar tail.
      while p < end {
        // SAFETY: `p < end`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `p < end`.
            if unsafe { end.offset_from_unsigned(p) } >= 2 {
              // SAFETY: `p + 1 < end`.
              if unsafe { *p.add(1) } == b'\n' {
                // SAFETY: `start <= p` and `p + 2 <= end`.
                break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              }
              // SAFETY: `start <= p`.
              return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
            }
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }

        // SAFETY: `p <= end`.
        let (name_len, val_ptr, hit) = if unsafe { end.offset_from_unsigned(p) } >= 16 {
          // SAFETY: `end - p >= 16`.
          let v = unsafe { _mm_loadu_si128(p.cast()) };
          let bad = nibble_bad_16_avx2(v, tchar128, hi128, mask0f128, zero128);
          if bad != 0 {
            let nl = bad.trailing_zeros() as usize;
            // SAFETY: `nl < 16 <= end - p`.
            let delim_ptr = unsafe { p.add(nl) };
            // SAFETY: `delim_ptr < end`.
            if nl == 0 || unsafe { *delim_ptr } != b':' {
              // SAFETY: `start <= p <= delim_ptr < end`.
              if let Err(out) =
                unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
              {
                return out;
              }
            }
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            // SAFETY: `p <= delim_ptr < vp`.
            let val_rel = unsafe { vp.offset_from_unsigned(p) };
            let h = if val_rel < 16 {
              let cand =
                fc_cand_16_sse2(v, one128, sp128) & ((!0u32).wrapping_shl(val_rel as u32) & 0xFFFF);
              if cand != 0 {
                // SAFETY: `p` is readable for 16 bytes loaded in `v`.
                if let Some(found) = unsafe { resolve_fc_cand_16_sse2(p, v, cand) } {
                  found
                } else {
                  // SAFETY: `p + 16 <= end`.
                  unsafe { scan_fc_scalar_ptr(p.add(16), end) }
                }
              } else {
                // SAFETY: `p + 16 <= end`.
                unsafe { scan_fc_scalar_ptr(p.add(16), end) }
              }
            } else {
              if vp >= end {
                return RawStrictOut::partial();
              }
              // SAFETY: `vp < end`.
              unsafe { scan_fc_scalar_ptr(vp, end) }
            };
            (nl, vp, h)
          } else {
            // SAFETY: `p + 16 <= end`.
            let delim_ptr = unsafe { scan_lut_scalar_ptr(p.add(16), end, &swar::TCHAR_LUT) };
            if delim_ptr >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
            // SAFETY: `p < delim_ptr < end`.
            let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            let h = unsafe { scan_fc_scalar_ptr(vp, end) };
            (nl, vp, h)
          }
        } else {
          // SAFETY: `p < end`.
          let delim_ptr = unsafe { scan_lut_scalar_ptr(p, end, &swar::TCHAR_LUT) };
          if delim_ptr >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p <= delim_ptr < end`.
          if let Err(out) =
            unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
          {
            return out;
          }
          // SAFETY: `p < delim_ptr < end`.
          let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          if vp >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `vp < end`.
          let h = unsafe { scan_fc_scalar_ptr(vp, end) };
          (nl, vp, h)
        };

        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info)
          };
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }
      return RawStrictOut::partial();
    };

    if IS_RESPONSE {
      // SAFETY: Recorded spans lie within `start..start+head_end`.
      return unsafe {
        finish_strict_resp_validation(
          start,
          head_end,
          written,
          req_method_head,
          cl_info,
          te_info,
          cold_keys_out,
        )
      };
    }
    let host_cnt = (host_info >> 32) as u8;
    let host_ok = if host_cnt == 1 {
      let hs = (host_info & 0xFFFF) as usize;
      let hl = ((host_info >> 16) & 0xFFFF) as usize;
      // SAFETY: Recorded host span lies within `start..start+head_end <= end`.
      hl == 0
        || unsafe { validate_host_in_buf_avx2(start.add(hs), hl, end, hi128, mask0f128, zero128) }
    } else {
      host_cnt == 0 && is_http10
    };
    // SAFETY: Recorded spans lie within `start..start+head_end`.
    unsafe {
      finish_strict_req_validation(
        start,
        head_end,
        written,
        ReqLineMeta {
          method_len,
          target_len,
          is_http10,
        },
        SlimKeys {
          host_info,
          cl_info,
          te_info,
        },
        host_ok,
        cold_keys_out,
      )
    }
  }

  /// Fused AVX2+BMI1+BMI2 relaxed head parser: single-load 32B/16B `:` + `\r\n`
  /// delimitation, 128B unrolled EOL continuation, and 2-op signed
  /// `cmpgt_epi8(v, 0x20)` origin-target scan.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
  /// `spans_ptr` must be valid for `cap` writes.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  pub(super) unsafe fn parse_relaxed_avx2<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
  ) -> RawRelaxedOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawRelaxedOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawRelaxedOut::fallback();
        }
        // Scan relaxed origin target (`0x21..=0x7F`) with 32B AVX2 -> 16B -> scalar.
        let sp256 = _mm256_set1_epi8(0x20);
        // SAFETY: `tptr + 1 <= end`.
        let mut tcur = unsafe { tptr.add(1) };
        let mut stop = end;
        // SAFETY: `tcur <= end`.
        if unsafe { end.offset_from_unsigned(tcur) } >= 32 {
          // SAFETY: `end - tcur >= 32`.
          let end_32 = unsafe { end.sub(32) };
          while tcur <= end_32 {
            // SAFETY: `tcur <= end - 32`.
            let v = unsafe { _mm256_loadu_si256(tcur.cast()) };
            let bad = !(_mm256_movemask_epi8(_mm256_cmpgt_epi8(v, sp256)) as u32);
            if bad != 0 {
              // SAFETY: `bad.trailing_zeros() < 32` and `tcur + 32 <= end`.
              stop = unsafe { tcur.add(bad.trailing_zeros() as usize) };
              break;
            }
            // SAFETY: `tcur + 32 <= end`.
            tcur = unsafe { tcur.add(32) };
          }
        }
        if stop >= end {
          // SAFETY: `tcur <= end`.
          stop = unsafe { scan_relaxed_origin_sse2_ptr(tcur, end) };
        }
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let colon256 = _mm256_set1_epi8(b':' as i8);
    let colon128 = _mm256_castsi256_si128(colon256);
    let cr256 = _mm256_set1_epi8(b'\r' as i8);
    let cr128 = _mm256_castsi256_si128(cr256);
    let lf256 = _mm256_set1_epi8(b'\n' as i8);
    let lf128 = _mm256_castsi256_si128(lf256);
    let mut written = 0usize;

    // Main 32-byte single-load relaxed loop.
    // SAFETY: `p <= end`.
    while unsafe { end.offset_from_unsigned(p) } >= 32 {
      // SAFETY: `end - p >= 32`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `end - p >= 32 >= 2`.
          if unsafe { *p.add(1) } == b'\n' {
            // SAFETY: `start <= p` and `p + 2 <= end`.
            let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
          }
          // SAFETY: `start <= p`.
          return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `end - p >= 32`.
      let v = unsafe { _mm256_loadu_si256(p.cast()) };
      let cm = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, colon256)) as u32;
      let em = _mm256_movemask_epi8(_mm256_or_si256(
        _mm256_cmpeq_epi8(v, cr256),
        _mm256_cmpeq_epi8(v, lf256),
      )) as u32;

      // Fast path: `:` lies in the first 32B before any `\r`/`\n` (BMI1 `blsmsk`).
      if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
        let name_len = cm.trailing_zeros() as usize;
        // SAFETY: `name_len < 32 <= end - p`.
        let delim_ptr = unsafe { p.add(name_len) };
        let eol_ptr = if em != 0 {
          // SAFETY: `em.trailing_zeros() < 32 <= end - p`.
          unsafe { p.add(em.trailing_zeros() as usize) }
        } else {
          // SAFETY: `p + 32 <= end`.
          let e = unsafe { scan_eol_avx2_ptr(p.add(32), end, cr256, cr128, lf256, lf128) };
          if e >= end {
            return RawRelaxedOut::partial();
          }
          e
        };
        // SAFETY: `start <= eol_ptr < end`.
        let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        if written >= cap {
          // SAFETY: `start <= next_p`.
          return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
        }
        if name_len == 0 {
          // SAFETY: `start <= p < next_p`.
          let ls = unsafe { p.offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
        }
        // SAFETY: `name_len > 0` implies `delim_ptr > p`.
        let prev = unsafe { *delim_ptr.sub(1) };
        if prev == b' ' || prev == b'\t' {
          // SAFETY: `start <= delim_ptr - 1 < next_p`.
          let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
        }
        // SAFETY: `delim_ptr + 1 <= eol_ptr`.
        let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
        // SAFETY: `val_ptr <= eol_ptr`.
        let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        p = next_p;
        continue;
      }

      // Cold path: either EOL before `:` (no-colon line error) or header name >= 32 bytes.
      let (has_colon, delim_ptr, eol_ptr) = if em != 0 {
        // SAFETY: `em.trailing_zeros() < 32 <= end - p`.
        (false, end, unsafe { p.add(em.trailing_zeros() as usize) })
      } else {
        // SAFETY: `p + 32 <= end`.
        let mut cur = unsafe { p.add(32) };
        loop {
          // SAFETY: `cur <= end`.
          let rem = unsafe { end.offset_from_unsigned(cur) };
          if rem >= 32 {
            // SAFETY: `rem >= 32`.
            let vc = unsafe { _mm256_loadu_si256(cur.cast()) };
            let cm2 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(vc, colon256)) as u32;
            let em2 = _mm256_movemask_epi8(_mm256_or_si256(
              _mm256_cmpeq_epi8(vc, cr256),
              _mm256_cmpeq_epi8(vc, lf256),
            )) as u32;
            if (cm2 | em2) != 0 {
              if cm2 != 0 && (em2 & (cm2 ^ cm2.wrapping_sub(1))) == 0 {
                // SAFETY: `cm2.trailing_zeros() < 32 <= rem`.
                let dptr = unsafe { cur.add(cm2.trailing_zeros() as usize) };
                let eptr = if em2 != 0 {
                  // SAFETY: `em2.trailing_zeros() < 32 <= rem`.
                  unsafe { cur.add(em2.trailing_zeros() as usize) }
                } else {
                  // SAFETY: `cur + 32 <= end`.
                  unsafe { scan_eol_avx2_ptr(cur.add(32), end, cr256, cr128, lf256, lf128) }
                };
                break (true, dptr, eptr);
              }
              // SAFETY: `em2.trailing_zeros() < 32 <= rem`.
              break (false, end, unsafe {
                cur.add(em2.trailing_zeros() as usize)
              });
            }
            // SAFETY: `cur + 32 <= end`.
            cur = unsafe { cur.add(32) };
          } else {
            // SAFETY: `cur <= end`.
            let hit = unsafe { scan_colon_or_eol_scalar_ptr(cur, end) };
            if hit >= end {
              return RawRelaxedOut::partial();
            }
            // SAFETY: `hit < end`.
            if unsafe { *hit } == b':' {
              // SAFETY: `hit + 1 <= end`.
              break (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) });
            }
            break (false, end, hit);
          }
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p < delim_ptr < eol_ptr` (cold path ran after `>= 32` non-colon bytes).
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      // SAFETY: `name_len >= 32 > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }

    // Tail loop (`end - p < 32`): 16B single-load + scalar tail.
    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
            }
            // SAFETY: `start <= p`.
            return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawRelaxedOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `p <= end`.
      let (has_colon, delim_ptr, eol_ptr) = if unsafe { end.offset_from_unsigned(p) } >= 16 {
        // SAFETY: `end - p >= 16`.
        let v = unsafe { _mm_loadu_si128(p.cast()) };
        let cm = _mm_movemask_epi8(_mm_cmpeq_epi8(v, colon128)) as u32;
        let em = _mm_movemask_epi8(_mm_or_si128(
          _mm_cmpeq_epi8(v, cr128),
          _mm_cmpeq_epi8(v, lf128),
        )) as u32;
        if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
          // SAFETY: `cm.trailing_zeros() < 16 <= end - p`.
          let dptr = unsafe { p.add(cm.trailing_zeros() as usize) };
          let eptr = if em != 0 {
            // SAFETY: `em.trailing_zeros() < 16 <= end - p`.
            unsafe { p.add(em.trailing_zeros() as usize) }
          } else {
            // SAFETY: `p + 16 <= end`.
            unsafe { scan_eol_scalar_ptr(p.add(16), end) }
          };
          (true, dptr, eptr)
        } else if em != 0 {
          // SAFETY: `em.trailing_zeros() < 16 <= end - p`.
          (false, end, unsafe { p.add(em.trailing_zeros() as usize) })
        } else {
          // SAFETY: `p + 16 <= end`.
          let hit = unsafe { scan_colon_or_eol_scalar_ptr(p.add(16), end) };
          if hit >= end {
            return RawRelaxedOut::partial();
          }
          // SAFETY: `hit < end`.
          if unsafe { *hit } == b':' {
            // SAFETY: `hit + 1 <= end`.
            (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
          } else {
            (false, end, hit)
          }
        }
      } else {
        // SAFETY: `p < end`.
        let hit = unsafe { scan_colon_or_eol_scalar_ptr(p, end) };
        if hit >= end {
          return RawRelaxedOut::partial();
        }
        // SAFETY: `hit < end`.
        if unsafe { *hit } == b':' {
          // SAFETY: `hit + 1 <= end`.
          (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
        } else {
          (false, end, hit)
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p <= delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      if name_len == 0 {
        // SAFETY: `start <= p < next_p`.
        let ls = unsafe { p.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
      }
      // SAFETY: `name_len > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }
    RawRelaxedOut::partial()
  }

  /// Validates an outbound header slice in one entered AVX2+BMI1+BMI2 region
  /// while invoking `visit` on every pair in the same loop.
  ///
  /// # Safety
  ///
  /// Caller must ensure `avx2,bmi1,bmi2` are supported on this CPU.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx2,bmi1,bmi2")]
  pub(super) unsafe fn validate_outbound_avx2<'a, P: OutboundPair<'a>>(
    pairs: &[P],
    mut visit: impl FnMut(&'a str, &'a [u8]),
  ) -> (Option<MalformedDetail>, usize) {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi128, tchar128) = unsafe {
      (
        _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()),
        _mm_loadu_si128(TCHAR_LO_LUT.as_ptr().cast()),
      )
    };
    let hi256 = _mm256_broadcastsi128_si256(hi128);
    let tchar256 = _mm256_broadcastsi128_si256(tchar128);
    let mask0f256 = _mm256_set1_epi8(0x0F);
    let mask0f128 = _mm256_castsi256_si128(mask0f256);
    let one256 = _mm256_set1_epi8(1);
    let one128 = _mm256_castsi256_si128(one256);
    let sp256 = _mm256_set1_epi8(0x20);
    let sp128 = _mm256_castsi256_si128(sp256);
    let zero256 = _mm256_setzero_si256();
    let zero128 = _mm256_castsi256_si128(zero256);
    let fc_regs = Avx2FcRegs {
      one256,
      one128,
      sp256,
      sp128,
    };

    let mut fault: Option<MalformedDetail> = None;
    let mut fields_len = 0usize;
    for pair in pairs {
      let name_str = pair.name_str();
      let name = pair.name_bytes();
      let value = pair.value_bytes();
      visit(name_str, value);
      fields_len = fields_len
        .saturating_add(name.len())
        .saturating_add(value.len());
      if fault.is_none() {
        if name.is_empty() {
          fault = Some(MalformedDetail::new(0, "empty field name"));
        } else {
          let ns = name.as_ptr();
          // SAFETY: `ns..ns+name.len()` is readable.
          let ne = unsafe { ns.add(name.len()) };
          let bad_name = if name.len() >= 16 {
            // SAFETY: `ns..ne` is readable.
            unsafe {
              scan_nibble_avx2_ptr(
                ns,
                ne,
                Avx2NibbleRegs {
                  lo256: tchar256,
                  lo128: tchar128,
                  hi256,
                  hi128,
                  mask0f256,
                  mask0f128,
                  zero256,
                  zero128,
                },
                &swar::TCHAR_LUT,
              )
            }
          } else {
            // SAFETY: `ns..ne` is readable.
            unsafe { scan_lut_scalar_ptr(ns, ne, &swar::TCHAR_LUT) }
          };
          if bad_name < ne {
            // SAFETY: `ns <= bad_name < ne`.
            let at = unsafe { bad_name.offset_from_unsigned(ns) };
            fault = Some(MalformedDetail::new(at, "field name is not a token"));
          } else if value.len() >= 16 {
            let vs = value.as_ptr();
            // SAFETY: `vs..vs+value.len()` is readable.
            let ve = unsafe { vs.add(value.len()) };
            // SAFETY: `vs..ve` is readable.
            let bad_val = unsafe { scan_fc_avx2_ptr(vs, ve, fc_regs) };
            if bad_val < ve {
              // SAFETY: `vs <= bad_val < ve`.
              let at = unsafe { bad_val.offset_from_unsigned(vs) };
              fault = Some(MalformedDetail::new(at, "control byte in the field value"));
            }
          } else if let Err(at) = validate_field_value_swar_fast(value) {
            fault = Some(MalformedDetail::new(at, "control byte in the field value"));
          }
        }
      }
    }
    fields_len = fields_len.saturating_add(pairs.len().saturating_mul(4));
    (fault, fields_len)
  }

  // ── AVX-512BW + AVX-512VL + BMI1 + BMI2 Backend (`feature = "std"`) ─────────

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn nibble_bad_64_avx512(v: __m512i, lo512: __m512i, hi512: __m512i, mask0f512: __m512i) -> u64 {
    let lo = _mm512_shuffle_epi8(lo512, v);
    let hi_idx = _mm512_and_si512(_mm512_srli_epi16::<4>(v), mask0f512);
    let hi = _mm512_shuffle_epi8(hi512, hi_idx);
    _mm512_testn_epi8_mask(lo, hi)
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn nibble_bad_32_avx512(v: __m256i, lo256: __m256i, hi256: __m256i, mask0f256: __m256i) -> u32 {
    let lo = _mm256_shuffle_epi8(lo256, v);
    let hi_idx = _mm256_and_si256(_mm256_srli_epi16::<4>(v), mask0f256);
    let hi = _mm256_shuffle_epi8(hi256, hi_idx);
    _mm256_testn_epi8_mask(lo, hi)
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn nibble_bad_16_avx512(v: __m128i, lo128: __m128i, hi128: __m128i, mask0f128: __m128i) -> u16 {
    let lo = _mm_shuffle_epi8(lo128, v);
    let hi_idx = _mm_and_si128(_mm_srli_epi16::<4>(v), mask0f128);
    let hi = _mm_shuffle_epi8(hi128, hi_idx);
    _mm_testn_epi8_mask(lo, hi)
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn fc_cand_64_avx512(v: __m512i, sp512: __m512i, del512: __m512i) -> u64 {
    _mm512_cmplt_epu8_mask(v, sp512) | _mm512_cmpeq_epi8_mask(v, del512)
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn fc_cand_32_avx512(v: __m256i, sp256: __m256i, del256: __m256i) -> u32 {
    _mm256_cmplt_epu8_mask(v, sp256) | _mm256_cmpeq_epi8_mask(v, del256)
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  fn fc_cand_16_avx512(v: __m128i, sp128: __m128i, del128: __m128i) -> u16 {
    _mm_cmplt_epu8_mask(v, sp128) | _mm_cmpeq_epi8_mask(v, del128)
  }

  #[cfg(feature = "std")]
  #[derive(Copy, Clone)]
  struct Avx512NibbleRegs {
    lo512: __m512i,
    lo256: __m256i,
    lo128: __m128i,
    hi512: __m512i,
    hi256: __m256i,
    hi128: __m128i,
    mask0f512: __m512i,
    mask0f256: __m256i,
    mask0f128: __m128i,
  }

  #[cfg(feature = "std")]
  #[derive(Copy, Clone)]
  struct Avx512FcRegs {
    sp512: __m512i,
    sp256: __m256i,
    sp128: __m128i,
    del512: __m512i,
    del256: __m256i,
    del128: __m128i,
  }

  #[cfg(feature = "std")]
  #[derive(Copy, Clone)]
  struct Avx512EolRegs {
    cr512: __m512i,
    cr256: __m256i,
    cr128: __m128i,
    lf512: __m512i,
    lf256: __m256i,
    lf128: __m128i,
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_nibble_avx512_ptr(
    mut cur: *const u8,
    end: *const u8,
    regs: Avx512NibbleRegs,
    scalar_lut: &[bool; 256],
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let end_64 = unsafe { end.sub(64) };
      while cur <= end_64 {
        // SAFETY: `cur <= end - 64`, so 64 bytes at `cur` are readable.
        let v = unsafe { _mm512_loadu_si512(cur.cast()) };
        let bad = nibble_bad_64_avx512(v, regs.lo512, regs.hi512, regs.mask0f512);
        if bad != 0 {
          // SAFETY: `bad.trailing_zeros() < 64` and `cur + 64 <= end`.
          return unsafe { cur.add(bad.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 64 <= end`.
        cur = unsafe { cur.add(64) };
      }
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let v = unsafe { _mm256_loadu_si256(cur.cast()) };
      let bad = nibble_bad_32_avx512(v, regs.lo256, regs.hi256, regs.mask0f256);
      if bad != 0 {
        // SAFETY: `bad.trailing_zeros() < 32` and `cur + 32 <= end`.
        return unsafe { cur.add(bad.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 32 <= end`.
      cur = unsafe { cur.add(32) };
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let bad = nibble_bad_16_avx512(v, regs.lo128, regs.hi128, regs.mask0f128);
      if bad != 0 {
        // SAFETY: `bad.trailing_zeros() < 16` and `cur + 16 <= end`.
        return unsafe { cur.add(bad.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_lut_scalar_ptr(cur, end, scalar_lut) }
  }

  /// Adaptive AVX-512BW+VL `field-content` scanner: single 64B peel, then
  /// 2×64B (128B) unrolled bulk loop, then 64B / 32B / 16B / scalar tails.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_fc_avx512_ptr(
    mut cur: *const u8,
    end: *const u8,
    regs: Avx512FcRegs,
  ) -> *const u8 {
    // Step 1: Single 64B probe avoids speculative 128B loads on short values.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let v = unsafe { _mm512_loadu_si512(cur.cast()) };
      let mut cand = fc_cand_64_avx512(v, regs.sp512, regs.del512);
      while cand != 0 {
        let lane = cand.trailing_zeros() as usize;
        // SAFETY: `lane < 64` and `cur + 64 <= end`.
        let hit = unsafe { cur.add(lane) };
        // SAFETY: `hit` lies within `cur..cur+64 <= end`.
        if unsafe { *hit } != b'\t' {
          return hit;
        }
        cand &= cand.wrapping_sub(1);
      }
      // SAFETY: `cur + 64 <= end`.
      cur = unsafe { cur.add(64) };
    } else {
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 32 {
        // SAFETY: `end - cur >= 32`.
        let v = unsafe { _mm256_loadu_si256(cur.cast()) };
        let mut cand = fc_cand_32_avx512(v, regs.sp256, regs.del256);
        while cand != 0 {
          let lane = cand.trailing_zeros() as usize;
          // SAFETY: `lane < 32` and `cur + 32 <= end`.
          let hit = unsafe { cur.add(lane) };
          // SAFETY: `hit` lies within `cur..cur+32 <= end`.
          if unsafe { *hit } != b'\t' {
            return hit;
          }
          cand &= cand.wrapping_sub(1);
        }
        // SAFETY: `cur + 32 <= end`.
        cur = unsafe { cur.add(32) };
      }
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 16 {
        // SAFETY: `end - cur >= 16`.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let mut cand = fc_cand_16_avx512(v, regs.sp128, regs.del128);
        while cand != 0 {
          let lane = cand.trailing_zeros() as usize;
          // SAFETY: `lane < 16` and `cur + 16 <= end`.
          let hit = unsafe { cur.add(lane) };
          // SAFETY: `hit` lies within `cur..cur+16 <= end`.
          if unsafe { *hit } != b'\t' {
            return hit;
          }
          cand &= cand.wrapping_sub(1);
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
      // SAFETY: `cur <= end`.
      return unsafe { scan_fc_scalar_ptr(cur, end) };
    }

    // Step 2: 2×64B (128-byte) unrolled bulk loop.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 128 {
      // SAFETY: `end - cur >= 128`.
      let end_128 = unsafe { end.sub(128) };
      while cur <= end_128 {
        // SAFETY: `cur <= end - 128`, so 128 bytes at `cur` are readable.
        let (v0, v1) = unsafe {
          (
            _mm512_loadu_si512(cur.cast()),
            _mm512_loadu_si512(cur.add(64).cast()),
          )
        };
        let mut c0 = fc_cand_64_avx512(v0, regs.sp512, regs.del512);
        let mut c1 = fc_cand_64_avx512(v1, regs.sp512, regs.del512);
        if (c0 | c1) != 0 {
          while c0 != 0 {
            let lane = c0.trailing_zeros() as usize;
            // SAFETY: `lane < 64` and `cur + 64 <= end`.
            let hit = unsafe { cur.add(lane) };
            // SAFETY: `hit` lies within `cur..cur+64 <= end`.
            if unsafe { *hit } != b'\t' {
              return hit;
            }
            c0 &= c0.wrapping_sub(1);
          }
          while c1 != 0 {
            let lane = c1.trailing_zeros() as usize;
            // SAFETY: `64 + lane < 128 <= end - cur`.
            let hit = unsafe { cur.add(64usize.wrapping_add(lane)) };
            // SAFETY: `hit` lies within `cur+64..cur+128 <= end`.
            if unsafe { *hit } != b'\t' {
              return hit;
            }
            c1 &= c1.wrapping_sub(1);
          }
        }
        // SAFETY: `cur + 128 <= end`.
        cur = unsafe { cur.add(128) };
      }
    }

    // Step 3: Remaining 64B / 32B / 16B / scalar tails.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let v = unsafe { _mm512_loadu_si512(cur.cast()) };
      let mut cand = fc_cand_64_avx512(v, regs.sp512, regs.del512);
      while cand != 0 {
        let lane = cand.trailing_zeros() as usize;
        // SAFETY: `lane < 64` and `cur + 64 <= end`.
        let hit = unsafe { cur.add(lane) };
        // SAFETY: `hit` lies within `cur..cur+64 <= end`.
        if unsafe { *hit } != b'\t' {
          return hit;
        }
        cand &= cand.wrapping_sub(1);
      }
      // SAFETY: `cur + 64 <= end`.
      cur = unsafe { cur.add(64) };
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let v = unsafe { _mm256_loadu_si256(cur.cast()) };
      let mut cand = fc_cand_32_avx512(v, regs.sp256, regs.del256);
      while cand != 0 {
        let lane = cand.trailing_zeros() as usize;
        // SAFETY: `lane < 32` and `cur + 32 <= end`.
        let hit = unsafe { cur.add(lane) };
        // SAFETY: `hit` lies within `cur..cur+32 <= end`.
        if unsafe { *hit } != b'\t' {
          return hit;
        }
        cand &= cand.wrapping_sub(1);
      }
      // SAFETY: `cur + 32 <= end`.
      cur = unsafe { cur.add(32) };
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let mut cand = fc_cand_16_avx512(v, regs.sp128, regs.del128);
      while cand != 0 {
        let lane = cand.trailing_zeros() as usize;
        // SAFETY: `lane < 16` and `cur + 16 <= end`.
        let hit = unsafe { cur.add(lane) };
        // SAFETY: `hit` lies within `cur..cur+16 <= end`.
        if unsafe { *hit } != b'\t' {
          return hit;
        }
        cand &= cand.wrapping_sub(1);
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_fc_scalar_ptr(cur, end) }
  }

  /// Adaptive AVX-512BW+VL EOL (`\r` / `\n`) scanner: single 64B peel, then
  /// 2×64B (128B) unrolled bulk loop, then 64B / 32B / 16B / scalar tails.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  unsafe fn scan_eol_avx512_ptr(
    mut cur: *const u8,
    end: *const u8,
    regs: Avx512EolRegs,
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let v = unsafe { _mm512_loadu_si512(cur.cast()) };
      let m = _mm512_cmpeq_epi8_mask(v, regs.cr512) | _mm512_cmpeq_epi8_mask(v, regs.lf512);
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 64` and `cur + 64 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 64 <= end`.
      cur = unsafe { cur.add(64) };
    } else {
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 32 {
        // SAFETY: `end - cur >= 32`.
        let v = unsafe { _mm256_loadu_si256(cur.cast()) };
        let m = _mm256_cmpeq_epi8_mask(v, regs.cr256) | _mm256_cmpeq_epi8_mask(v, regs.lf256);
        if m != 0 {
          // SAFETY: `m.trailing_zeros() < 32` and `cur + 32 <= end`.
          return unsafe { cur.add(m.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 32 <= end`.
        cur = unsafe { cur.add(32) };
      }
      // SAFETY: `cur <= end`.
      if unsafe { end.offset_from_unsigned(cur) } >= 16 {
        // SAFETY: `end - cur >= 16`.
        let v = unsafe { _mm_loadu_si128(cur.cast()) };
        let m = _mm_cmpeq_epi8_mask(v, regs.cr128) | _mm_cmpeq_epi8_mask(v, regs.lf128);
        if m != 0 {
          // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
          return unsafe { cur.add(m.trailing_zeros() as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
      // SAFETY: `cur <= end`.
      return unsafe { scan_eol_scalar_ptr(cur, end) };
    }

    // 2×64B (128-byte) unrolled bulk loop.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 128 {
      // SAFETY: `end - cur >= 128`.
      let end_128 = unsafe { end.sub(128) };
      while cur <= end_128 {
        // SAFETY: `cur <= end - 128`, so 128 bytes at `cur` are readable.
        let (v0, v1) = unsafe {
          (
            _mm512_loadu_si512(cur.cast()),
            _mm512_loadu_si512(cur.add(64).cast()),
          )
        };
        let m0 = _mm512_cmpeq_epi8_mask(v0, regs.cr512) | _mm512_cmpeq_epi8_mask(v0, regs.lf512);
        let m1 = _mm512_cmpeq_epi8_mask(v1, regs.cr512) | _mm512_cmpeq_epi8_mask(v1, regs.lf512);
        if (m0 | m1) != 0 {
          if m0 != 0 {
            // SAFETY: `m0.trailing_zeros() < 64 <= end - cur`.
            return unsafe { cur.add(m0.trailing_zeros() as usize) };
          }
          // SAFETY: `m1 != 0`, so `64 + m1.trailing_zeros() < 128 <= end - cur`.
          return unsafe { cur.add(64usize.wrapping_add(m1.trailing_zeros() as usize)) };
        }
        // SAFETY: `cur + 128 <= end`.
        cur = unsafe { cur.add(128) };
      }
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let v = unsafe { _mm512_loadu_si512(cur.cast()) };
      let m = _mm512_cmpeq_epi8_mask(v, regs.cr512) | _mm512_cmpeq_epi8_mask(v, regs.lf512);
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 64` and `cur + 64 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 64 <= end`.
      cur = unsafe { cur.add(64) };
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 32 {
      // SAFETY: `end - cur >= 32`.
      let v = unsafe { _mm256_loadu_si256(cur.cast()) };
      let m = _mm256_cmpeq_epi8_mask(v, regs.cr256) | _mm256_cmpeq_epi8_mask(v, regs.lf256);
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 32` and `cur + 32 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 32 <= end`.
      cur = unsafe { cur.add(32) };
    }
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let m = _mm_cmpeq_epi8_mask(v, regs.cr128) | _mm_cmpeq_epi8_mask(v, regs.lf128);
      if m != 0 {
        // SAFETY: `m.trailing_zeros() < 16` and `cur + 16 <= end`.
        return unsafe { cur.add(m.trailing_zeros() as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_eol_scalar_ptr(cur, end) }
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  #[inline]
  unsafe fn validate_host_in_buf_avx512(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
    hi128: __m128i,
    mask0f128: __m128i,
  ) -> bool {
    if host_len == 0 {
      return false;
    }
    // SAFETY: `host_ptr <= buf_end`.
    if unsafe { buf_end.offset_from_unsigned(host_ptr) } < 16 {
      // SAFETY: `host_ptr..host_ptr+host_len` lies within `buf_end`.
      return unsafe { validate_simple_host_scalar(host_ptr, host_len) };
    }
    // SAFETY: `REG_NAME_LO_LUT` is a 16-byte static array.
    let reg128 = unsafe { _mm_loadu_si128(REG_NAME_LO_LUT.as_ptr().cast()) };
    // SAFETY: `buf_end - host_ptr >= 16`.
    let v0 = unsafe { _mm_loadu_si128(host_ptr.cast()) };
    let mut bad0 = u32::from(nibble_bad_16_avx512(v0, reg128, hi128, mask0f128));
    if host_len <= 16 {
      if host_len < 16 {
        bad0 &= 1u32.wrapping_shl(host_len as u32).wrapping_sub(1);
      }
      if bad0 == 0 {
        return true;
      }
      let stop = bad0.trailing_zeros() as usize;
      // SAFETY: `stop < host_len`, so `host_ptr.add(stop)` is readable.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 <= host_len`.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    if bad0 != 0 {
      let stop = bad0.trailing_zeros() as usize;
      // SAFETY: `stop < 16 < host_len`, so `host_ptr.add(stop)` is readable.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 < host_len`.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    // SAFETY: `host_ptr..host_ptr+host_len` is readable.
    let host_end = unsafe { host_ptr.add(host_len) };
    // SAFETY: `host_len > 16`, so `host_ptr + 16 < host_end`.
    let mut cur = unsafe { host_ptr.add(16) };
    // SAFETY: `host_len > 16`, so `host_end - 16 > host_ptr`.
    let end_16 = unsafe { host_end.sub(16) };
    while cur <= end_16 {
      // SAFETY: `cur <= host_end - 16`.
      let v = unsafe { _mm_loadu_si128(cur.cast()) };
      let bad = nibble_bad_16_avx512(v, reg128, hi128, mask0f128);
      if bad != 0 {
        // SAFETY: `host_ptr <= cur` and `stop < host_len`.
        let stop =
          unsafe { cur.offset_from_unsigned(host_ptr) }.wrapping_add(bad.trailing_zeros() as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
      // SAFETY: `cur + 16 <= host_end`.
      cur = unsafe { cur.add(16) };
    }
    if cur < host_end {
      // SAFETY: `host_len > 16`, so `end_16..host_end` is 16 readable bytes.
      let v = unsafe { _mm_loadu_si128(end_16.cast()) };
      let bad = nibble_bad_16_avx512(v, reg128, hi128, mask0f128);
      if bad != 0 {
        let stop = host_len
          .wrapping_sub(16)
          .wrapping_add(bad.trailing_zeros() as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
    }
    true
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  pub(super) unsafe fn scan_origin_avx512(cur: *const u8, end: *const u8) -> *const u8 {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi128, orig128) = unsafe {
      (
        _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()),
        _mm_loadu_si128(ORIGIN_LO_LUT.as_ptr().cast()),
      )
    };
    let hi512 = _mm512_broadcast_i32x4(hi128);
    let hi256 = _mm512_castsi512_si256(hi512);
    let orig512 = _mm512_broadcast_i32x4(orig128);
    let orig256 = _mm512_castsi512_si256(orig512);
    let mask0f512 = _mm512_set1_epi8(0x0F);
    let mask0f256 = _mm512_castsi512_si256(mask0f512);
    let mask0f128 = _mm512_castsi512_si128(mask0f512);
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe {
      scan_nibble_avx512_ptr(
        cur,
        end,
        Avx512NibbleRegs {
          lo512: orig512,
          lo256: orig256,
          lo128: orig128,
          hi512,
          hi256,
          hi128,
          mask0f512,
          mask0f256,
          mask0f128,
        },
        &swar::ORIGIN_FAST_LUT,
      )
    }
  }

  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  pub(super) unsafe fn validate_host_avx512(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
  ) -> bool {
    // SAFETY: `NIBBLE_HI_LUT` is a 16-byte static array.
    let hi128 = unsafe { _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()) };
    let mask0f128 = _mm_set1_epi8(0x0F);
    // SAFETY: Caller guarantees `host_ptr..host_ptr+host_len` lies in `buf_end`.
    unsafe { validate_host_in_buf_avx512(host_ptr, host_len, buf_end, hi128, mask0f128) }
  }

  /// Fused AVX-512BW+VL+BMI1+BMI2 strict head parser: single-load 64B/32B/16B
  /// fused `tchar` + `field-content` line step, inline start-line and key-field
  /// validation.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
  /// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
  /// valid for one write.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  pub(super) unsafe fn parse_strict_avx512<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
    req_method_head: bool,
    cold_keys_out: *mut SlimKeys,
  ) -> RawStrictOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    // SAFETY: `NIBBLE_HI_LUT` is a 16-byte static array.
    let hi128 = unsafe { _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()) };
    let hi512 = _mm512_broadcast_i32x4(hi128);
    let hi256 = _mm512_castsi512_si256(hi512);
    let mask0f512 = _mm512_set1_epi8(0x0F);
    let mask0f256 = _mm512_castsi512_si256(mask0f512);
    let mask0f128 = _mm512_castsi512_si128(mask0f512);

    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawStrictOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawStrictOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawStrictOut::fallback();
        }
        // SAFETY: `ORIGIN_LO_LUT` is a 16-byte static array.
        let orig128 = unsafe { _mm_loadu_si128(ORIGIN_LO_LUT.as_ptr().cast()) };
        let orig512 = _mm512_broadcast_i32x4(orig128);
        let orig256 = _mm512_castsi512_si256(orig512);
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe {
          scan_nibble_avx512_ptr(
            tptr.add(1),
            end,
            Avx512NibbleRegs {
              lo512: orig512,
              lo256: orig256,
              lo128: orig128,
              hi512,
              hi256,
              hi128,
              mask0f512,
              mask0f256,
              mask0f128,
            },
            &swar::ORIGIN_FAST_LUT,
          )
        };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    // SAFETY: `TCHAR_LO_LUT` is a 16-byte static array.
    let tchar128 = unsafe { _mm_loadu_si128(TCHAR_LO_LUT.as_ptr().cast()) };
    let tchar512 = _mm512_broadcast_i32x4(tchar128);
    let tchar256 = _mm512_castsi512_si256(tchar512);
    let sp512 = _mm512_set1_epi8(0x20);
    let sp256 = _mm512_castsi512_si256(sp512);
    let sp128 = _mm512_castsi512_si128(sp512);
    let del512 = _mm512_set1_epi8(0x7F);
    let del256 = _mm512_castsi512_si256(del512);
    let del128 = _mm512_castsi512_si128(del512);
    let fc_regs = Avx512FcRegs {
      sp512,
      sp256,
      sp128,
      del512,
      del256,
      del128,
    };

    let mut written = 0usize;
    let mut host_info = 0u64;
    let mut cl_info = 0u64;
    let mut te_info = 0u64;

    let head_end = 'done: {
      // Main 64-byte single-load fused `tchar+` + `field-content` loop.
      // SAFETY: `p <= end`.
      while unsafe { end.offset_from_unsigned(p) } >= 64 {
        // SAFETY: `end - p >= 64`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `end - p >= 64 >= 2`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            }
            // SAFETY: `start <= p`.
            return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }

        // SAFETY: `end - p >= 64`, so 64 bytes at `p` are readable.
        let v = unsafe { _mm512_loadu_si512(p.cast()) };
        let bad = nibble_bad_64_avx512(v, tchar512, hi512, mask0f512);
        let (name_len, val_ptr, hit) = if bad != 0 {
          let nl = bad.trailing_zeros() as usize;
          // SAFETY: `nl < 64 <= end - p`.
          let delim_ptr = unsafe { p.add(nl) };
          // SAFETY: `delim_ptr < end`.
          if nl == 0 || unsafe { *delim_ptr } != b':' {
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
          }
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          // SAFETY: `p <= delim_ptr < vp`.
          let val_rel = unsafe { vp.offset_from_unsigned(p) };
          let h = if val_rel < 64 {
            let mut cand =
              fc_cand_64_avx512(v, sp512, del512) & (!0u64).wrapping_shl(val_rel as u32);
            let mut found = end;
            while cand != 0 {
              let lane = cand.trailing_zeros() as usize;
              // SAFETY: `lane < 64 <= end - p`.
              let cand_ptr = unsafe { p.add(lane) };
              // SAFETY: `cand_ptr < end`.
              if unsafe { *cand_ptr } != b'\t' {
                found = cand_ptr;
                break;
              }
              cand &= cand.wrapping_sub(1);
            }
            if found < end {
              found
            } else {
              // SAFETY: `p + 64 <= end`.
              unsafe { scan_fc_avx512_ptr(p.add(64), end, fc_regs) }
            }
          } else {
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            unsafe { scan_fc_avx512_ptr(vp, end, fc_regs) }
          };
          (nl, vp, h)
        } else {
          // Cold path: header name >= 64 bytes.
          // SAFETY: `p + 64 <= end`.
          let delim_ptr = unsafe {
            scan_nibble_avx512_ptr(
              p.add(64),
              end,
              Avx512NibbleRegs {
                lo512: tchar512,
                lo256: tchar256,
                lo128: tchar128,
                hi512,
                hi256,
                hi128,
                mask0f512,
                mask0f256,
                mask0f128,
              },
              &swar::TCHAR_LUT,
            )
          };
          if delim_ptr >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p <= delim_ptr < end`.
          if let Err(out) =
            unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
          {
            return out;
          }
          // SAFETY: `p < delim_ptr < end`.
          let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          if vp >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `vp < end`.
          let h = unsafe { scan_fc_avx512_ptr(vp, end, fc_regs) };
          (nl, vp, h)
        };

        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info)
          };
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }

      // Tail loop (`end - p < 64`): 32B / 16B AVX-512VL single-load + scalar.
      while p < end {
        // SAFETY: `p < end`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `p < end`.
            if unsafe { end.offset_from_unsigned(p) } >= 2 {
              // SAFETY: `p + 1 < end`.
              if unsafe { *p.add(1) } == b'\n' {
                // SAFETY: `start <= p` and `p + 2 <= end`.
                break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              }
              // SAFETY: `start <= p`.
              return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
            }
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }

        // SAFETY: `p <= end`.
        let rem = unsafe { end.offset_from_unsigned(p) };
        let (name_len, val_ptr, hit) = if rem >= 32 {
          // SAFETY: `rem >= 32`.
          let v = unsafe { _mm256_loadu_si256(p.cast()) };
          let bad = nibble_bad_32_avx512(v, tchar256, hi256, mask0f256);
          if bad != 0 {
            let nl = bad.trailing_zeros() as usize;
            // SAFETY: `nl < 32 <= rem`.
            let delim_ptr = unsafe { p.add(nl) };
            // SAFETY: `delim_ptr < end`.
            if nl == 0 || unsafe { *delim_ptr } != b':' {
              // SAFETY: `start <= p <= delim_ptr < end`.
              if let Err(out) =
                unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
              {
                return out;
              }
            }
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            // SAFETY: `p <= delim_ptr < vp`.
            let val_rel = unsafe { vp.offset_from_unsigned(p) };
            let h = if val_rel < 32 {
              let mut cand =
                fc_cand_32_avx512(v, sp256, del256) & (!0u32).wrapping_shl(val_rel as u32);
              let mut found = end;
              while cand != 0 {
                let lane = cand.trailing_zeros() as usize;
                // SAFETY: `lane < 32 <= rem`.
                let cand_ptr = unsafe { p.add(lane) };
                // SAFETY: `cand_ptr < end`.
                if unsafe { *cand_ptr } != b'\t' {
                  found = cand_ptr;
                  break;
                }
                cand &= cand.wrapping_sub(1);
              }
              if found < end {
                found
              } else {
                // SAFETY: `p + 32 <= end`.
                unsafe { scan_fc_avx512_ptr(p.add(32), end, fc_regs) }
              }
            } else {
              if vp >= end {
                return RawStrictOut::partial();
              }
              // SAFETY: `vp < end`.
              unsafe { scan_fc_avx512_ptr(vp, end, fc_regs) }
            };
            (nl, vp, h)
          } else {
            // SAFETY: `p + 32 <= end`.
            let delim_ptr = unsafe {
              scan_nibble_avx512_ptr(
                p.add(32),
                end,
                Avx512NibbleRegs {
                  lo512: tchar512,
                  lo256: tchar256,
                  lo128: tchar128,
                  hi512,
                  hi256,
                  hi128,
                  mask0f512,
                  mask0f256,
                  mask0f128,
                },
                &swar::TCHAR_LUT,
              )
            };
            if delim_ptr >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
            // SAFETY: `p < delim_ptr < end`.
            let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            let h = unsafe { scan_fc_avx512_ptr(vp, end, fc_regs) };
            (nl, vp, h)
          }
        } else if rem >= 16 {
          // SAFETY: `rem >= 16`.
          let v = unsafe { _mm_loadu_si128(p.cast()) };
          let bad = nibble_bad_16_avx512(v, tchar128, hi128, mask0f128);
          if bad != 0 {
            let nl = bad.trailing_zeros() as usize;
            // SAFETY: `nl < 16 <= rem`.
            let delim_ptr = unsafe { p.add(nl) };
            // SAFETY: `delim_ptr < end`.
            if nl == 0 || unsafe { *delim_ptr } != b':' {
              // SAFETY: `start <= p <= delim_ptr < end`.
              if let Err(out) =
                unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
              {
                return out;
              }
            }
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            // SAFETY: `p <= delim_ptr < vp`.
            let val_rel = unsafe { vp.offset_from_unsigned(p) };
            let h = if val_rel < 16 {
              let mut cand =
                fc_cand_16_avx512(v, sp128, del128) & (!0u16).wrapping_shl(val_rel as u32);
              let mut found = end;
              while cand != 0 {
                let lane = cand.trailing_zeros() as usize;
                // SAFETY: `lane < 16 <= rem`.
                let cand_ptr = unsafe { p.add(lane) };
                // SAFETY: `cand_ptr < end`.
                if unsafe { *cand_ptr } != b'\t' {
                  found = cand_ptr;
                  break;
                }
                cand &= cand.wrapping_sub(1);
              }
              if found < end {
                found
              } else {
                // SAFETY: `p + 16 <= end`.
                unsafe { scan_fc_scalar_ptr(p.add(16), end) }
              }
            } else {
              if vp >= end {
                return RawStrictOut::partial();
              }
              // SAFETY: `vp < end`.
              unsafe { scan_fc_scalar_ptr(vp, end) }
            };
            (nl, vp, h)
          } else {
            // SAFETY: `p + 16 <= end`.
            let delim_ptr = unsafe { scan_lut_scalar_ptr(p.add(16), end, &swar::TCHAR_LUT) };
            if delim_ptr >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
            // SAFETY: `p < delim_ptr < end`.
            let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
            // SAFETY: `delim_ptr + 1 <= end`.
            let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            let h = unsafe { scan_fc_scalar_ptr(vp, end) };
            (nl, vp, h)
          }
        } else {
          // SAFETY: `p < end`.
          let delim_ptr = unsafe { scan_lut_scalar_ptr(p, end, &swar::TCHAR_LUT) };
          if delim_ptr >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p <= delim_ptr < end`.
          if let Err(out) =
            unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
          {
            return out;
          }
          // SAFETY: `p < delim_ptr < end`.
          let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          if vp >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `vp < end`.
          let h = unsafe { scan_fc_scalar_ptr(vp, end) };
          (nl, vp, h)
        };

        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info)
          };
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }
      return RawStrictOut::partial();
    };

    if IS_RESPONSE {
      // SAFETY: Recorded spans lie within `start..start+head_end`.
      return unsafe {
        finish_strict_resp_validation(
          start,
          head_end,
          written,
          req_method_head,
          cl_info,
          te_info,
          cold_keys_out,
        )
      };
    }
    let host_cnt = (host_info >> 32) as u8;
    let host_ok = if host_cnt == 1 {
      let hs = (host_info & 0xFFFF) as usize;
      let hl = ((host_info >> 16) & 0xFFFF) as usize;
      // SAFETY: Recorded host span lies within `start..start+head_end <= end`.
      hl == 0 || unsafe { validate_host_in_buf_avx512(start.add(hs), hl, end, hi128, mask0f128) }
    } else {
      host_cnt == 0 && is_http10
    };
    // SAFETY: Recorded spans lie within `start..start+head_end`.
    unsafe {
      finish_strict_req_validation(
        start,
        head_end,
        written,
        ReqLineMeta {
          method_len,
          target_len,
          is_http10,
        },
        SlimKeys {
          host_info,
          cl_info,
          te_info,
        },
        host_ok,
        cold_keys_out,
      )
    }
  }

  /// Fused AVX-512BW+VL+BMI1+BMI2 relaxed head parser: single-load 64B/32B/16B
  /// `:` + `\r\n` delimitation and 1-op signed `cmple_epi8_mask(v, 0x20)`.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
  /// `spans_ptr` must be valid for `cap` writes.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  pub(super) unsafe fn parse_relaxed_avx512<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
  ) -> RawRelaxedOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawRelaxedOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawRelaxedOut::fallback();
        }
        let sp512 = _mm512_set1_epi8(0x20);
        let sp256 = _mm512_castsi512_si256(sp512);
        let sp128 = _mm512_castsi512_si128(sp512);
        // SAFETY: `tptr + 1 <= end`.
        let mut tcur = unsafe { tptr.add(1) };
        let mut stop = end;
        // SAFETY: `tcur <= end`.
        if unsafe { end.offset_from_unsigned(tcur) } >= 64 {
          // SAFETY: `end - tcur >= 64`.
          let end_64 = unsafe { end.sub(64) };
          while tcur <= end_64 {
            // SAFETY: `tcur <= end - 64`.
            let v = unsafe { _mm512_loadu_si512(tcur.cast()) };
            let bad = _mm512_cmple_epi8_mask(v, sp512);
            if bad != 0 {
              // SAFETY: `bad.trailing_zeros() < 64` and `tcur + 64 <= end`.
              stop = unsafe { tcur.add(bad.trailing_zeros() as usize) };
              break;
            }
            // SAFETY: `tcur + 64 <= end`.
            tcur = unsafe { tcur.add(64) };
          }
        }
        if stop >= end {
          // SAFETY: `tcur <= end`.
          if unsafe { end.offset_from_unsigned(tcur) } >= 32 {
            // SAFETY: `end - tcur >= 32`.
            let v = unsafe { _mm256_loadu_si256(tcur.cast()) };
            let bad = _mm256_cmple_epi8_mask(v, sp256);
            if bad != 0 {
              // SAFETY: `bad.trailing_zeros() < 32` and `tcur + 32 <= end`.
              stop = unsafe { tcur.add(bad.trailing_zeros() as usize) };
            } else {
              // SAFETY: `tcur + 32 <= end`.
              tcur = unsafe { tcur.add(32) };
            }
          }
        }
        if stop >= end {
          // SAFETY: `tcur <= end`.
          if unsafe { end.offset_from_unsigned(tcur) } >= 16 {
            // SAFETY: `end - tcur >= 16`.
            let v = unsafe { _mm_loadu_si128(tcur.cast()) };
            let bad = _mm_cmple_epi8_mask(v, sp128);
            if bad != 0 {
              // SAFETY: `bad.trailing_zeros() < 16` and `tcur + 16 <= end`.
              stop = unsafe { tcur.add(bad.trailing_zeros() as usize) };
            } else {
              // SAFETY: `tcur + 16 <= end`.
              tcur = unsafe { tcur.add(16) };
            }
          }
        }
        if stop >= end {
          while tcur < end {
            // SAFETY: `tcur < end`.
            if (unsafe { *tcur } as i8) <= 0x20 {
              stop = tcur;
              break;
            }
            // SAFETY: `tcur + 1 <= end`.
            tcur = unsafe { tcur.add(1) };
          }
        }
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `match_http1x_crlf_ptr` proved `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let colon512 = _mm512_set1_epi8(b':' as i8);
    let colon256 = _mm512_castsi512_si256(colon512);
    let colon128 = _mm512_castsi512_si128(colon512);
    let cr512 = _mm512_set1_epi8(b'\r' as i8);
    let cr256 = _mm512_castsi512_si256(cr512);
    let cr128 = _mm512_castsi512_si128(cr512);
    let lf512 = _mm512_set1_epi8(b'\n' as i8);
    let lf256 = _mm512_castsi512_si256(lf512);
    let lf128 = _mm512_castsi512_si128(lf512);
    let eol_regs = Avx512EolRegs {
      cr512,
      cr256,
      cr128,
      lf512,
      lf256,
      lf128,
    };
    let mut written = 0usize;

    // Main 64-byte single-load relaxed loop.
    // SAFETY: `p <= end`.
    while unsafe { end.offset_from_unsigned(p) } >= 64 {
      // SAFETY: `end - p >= 64`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `end - p >= 64 >= 2`.
          if unsafe { *p.add(1) } == b'\n' {
            // SAFETY: `start <= p` and `p + 2 <= end`.
            let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
          }
          // SAFETY: `start <= p`.
          return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `end - p >= 64`.
      let v = unsafe { _mm512_loadu_si512(p.cast()) };
      let cm = _mm512_cmpeq_epi8_mask(v, colon512);
      let em = _mm512_cmpeq_epi8_mask(v, cr512) | _mm512_cmpeq_epi8_mask(v, lf512);

      // Fast path: `:` lies in the first 64B before any `\r`/`\n` (BMI1 `blsmsk`).
      if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
        let name_len = cm.trailing_zeros() as usize;
        // SAFETY: `name_len < 64 <= end - p`.
        let delim_ptr = unsafe { p.add(name_len) };
        let eol_ptr = if em != 0 {
          // SAFETY: `em.trailing_zeros() < 64 <= end - p`.
          unsafe { p.add(em.trailing_zeros() as usize) }
        } else {
          // SAFETY: `p + 64 <= end`.
          let e = unsafe { scan_eol_avx512_ptr(p.add(64), end, eol_regs) };
          if e >= end {
            return RawRelaxedOut::partial();
          }
          e
        };
        // SAFETY: `start <= eol_ptr < end`.
        let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        if written >= cap {
          // SAFETY: `start <= next_p`.
          return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
        }
        if name_len == 0 {
          // SAFETY: `start <= p < next_p`.
          let ls = unsafe { p.offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
        }
        // SAFETY: `name_len > 0` implies `delim_ptr > p`.
        let prev = unsafe { *delim_ptr.sub(1) };
        if prev == b' ' || prev == b'\t' {
          // SAFETY: `start <= delim_ptr - 1 < next_p`.
          let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
        }
        // SAFETY: `delim_ptr + 1 <= eol_ptr`.
        let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
        // SAFETY: `val_ptr <= eol_ptr`.
        let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        p = next_p;
        continue;
      }

      // Cold path: EOL before `:` or header name >= 64 bytes.
      let (has_colon, delim_ptr, eol_ptr) = if em != 0 {
        // SAFETY: `em.trailing_zeros() < 64 <= end - p`.
        (false, end, unsafe { p.add(em.trailing_zeros() as usize) })
      } else {
        // SAFETY: `p + 64 <= end`.
        let mut cur = unsafe { p.add(64) };
        loop {
          // SAFETY: `cur <= end`.
          let rem = unsafe { end.offset_from_unsigned(cur) };
          if rem >= 64 {
            // SAFETY: `rem >= 64`.
            let vc = unsafe { _mm512_loadu_si512(cur.cast()) };
            let cm2 = _mm512_cmpeq_epi8_mask(vc, colon512);
            let em2 = _mm512_cmpeq_epi8_mask(vc, cr512) | _mm512_cmpeq_epi8_mask(vc, lf512);
            if (cm2 | em2) != 0 {
              if cm2 != 0 && (em2 & (cm2 ^ cm2.wrapping_sub(1))) == 0 {
                // SAFETY: `cm2.trailing_zeros() < 64 <= rem`.
                let dptr = unsafe { cur.add(cm2.trailing_zeros() as usize) };
                let eptr = if em2 != 0 {
                  // SAFETY: `em2.trailing_zeros() < 64 <= rem`.
                  unsafe { cur.add(em2.trailing_zeros() as usize) }
                } else {
                  // SAFETY: `cur + 64 <= end`.
                  unsafe { scan_eol_avx512_ptr(cur.add(64), end, eol_regs) }
                };
                break (true, dptr, eptr);
              }
              // SAFETY: `em2.trailing_zeros() < 64 <= rem`.
              break (false, end, unsafe {
                cur.add(em2.trailing_zeros() as usize)
              });
            }
            // SAFETY: `cur + 64 <= end`.
            cur = unsafe { cur.add(64) };
          } else {
            // SAFETY: `cur <= end`.
            let hit = unsafe { scan_colon_or_eol_scalar_ptr(cur, end) };
            if hit >= end {
              return RawRelaxedOut::partial();
            }
            // SAFETY: `hit < end`.
            if unsafe { *hit } == b':' {
              // SAFETY: `hit + 1 <= end`.
              break (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) });
            }
            break (false, end, hit);
          }
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p < delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      // SAFETY: `name_len >= 64 > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }

    // Tail loop (`end - p < 64`): 32B / 16B AVX-512VL single-load + scalar.
    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
            }
            // SAFETY: `start <= p`.
            return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawRelaxedOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `p <= end`.
      let rem = unsafe { end.offset_from_unsigned(p) };
      let (has_colon, delim_ptr, eol_ptr) = if rem >= 32 {
        // SAFETY: `rem >= 32`.
        let v = unsafe { _mm256_loadu_si256(p.cast()) };
        let cm = _mm256_cmpeq_epi8_mask(v, colon256);
        let em = _mm256_cmpeq_epi8_mask(v, cr256) | _mm256_cmpeq_epi8_mask(v, lf256);
        if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
          // SAFETY: `cm.trailing_zeros() < 32 <= rem`.
          let dptr = unsafe { p.add(cm.trailing_zeros() as usize) };
          let eptr = if em != 0 {
            // SAFETY: `em.trailing_zeros() < 32 <= rem`.
            unsafe { p.add(em.trailing_zeros() as usize) }
          } else {
            // SAFETY: `p + 32 <= end`.
            unsafe { scan_eol_avx512_ptr(p.add(32), end, eol_regs) }
          };
          (true, dptr, eptr)
        } else if em != 0 {
          // SAFETY: `em.trailing_zeros() < 32 <= rem`.
          (false, end, unsafe { p.add(em.trailing_zeros() as usize) })
        } else {
          // SAFETY: `p + 32 <= end`.
          let hit = unsafe { scan_colon_or_eol_scalar_ptr(p.add(32), end) };
          if hit >= end {
            return RawRelaxedOut::partial();
          }
          // SAFETY: `hit < end`.
          if unsafe { *hit } == b':' {
            // SAFETY: `hit + 1 <= end`.
            (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
          } else {
            (false, end, hit)
          }
        }
      } else if rem >= 16 {
        // SAFETY: `rem >= 16`.
        let v = unsafe { _mm_loadu_si128(p.cast()) };
        let cm = _mm_cmpeq_epi8_mask(v, colon128);
        let em = _mm_cmpeq_epi8_mask(v, cr128) | _mm_cmpeq_epi8_mask(v, lf128);
        if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
          // SAFETY: `cm.trailing_zeros() < 16 <= rem`.
          let dptr = unsafe { p.add(cm.trailing_zeros() as usize) };
          let eptr = if em != 0 {
            // SAFETY: `em.trailing_zeros() < 16 <= rem`.
            unsafe { p.add(em.trailing_zeros() as usize) }
          } else {
            // SAFETY: `p + 16 <= end`.
            unsafe { scan_eol_scalar_ptr(p.add(16), end) }
          };
          (true, dptr, eptr)
        } else if em != 0 {
          // SAFETY: `em.trailing_zeros() < 16 <= rem`.
          (false, end, unsafe { p.add(em.trailing_zeros() as usize) })
        } else {
          // SAFETY: `p + 16 <= end`.
          let hit = unsafe { scan_colon_or_eol_scalar_ptr(p.add(16), end) };
          if hit >= end {
            return RawRelaxedOut::partial();
          }
          // SAFETY: `hit < end`.
          if unsafe { *hit } == b':' {
            // SAFETY: `hit + 1 <= end`.
            (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
          } else {
            (false, end, hit)
          }
        }
      } else {
        // SAFETY: `p < end`.
        let hit = unsafe { scan_colon_or_eol_scalar_ptr(p, end) };
        if hit >= end {
          return RawRelaxedOut::partial();
        }
        // SAFETY: `hit < end`.
        if unsafe { *hit } == b':' {
          // SAFETY: `hit + 1 <= end`.
          (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
        } else {
          (false, end, hit)
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p <= delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      if name_len == 0 {
        // SAFETY: `start <= p < next_p`.
        let ls = unsafe { p.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
      }
      // SAFETY: `name_len > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }
    RawRelaxedOut::partial()
  }

  /// Validates an outbound header slice in one entered AVX-512BW+VL region
  /// while invoking `visit` on every pair in the same loop.
  ///
  /// # Safety
  ///
  /// Caller must ensure `avx512bw,avx512vl,bmi1,bmi2` are supported on this CPU.
  #[cfg(feature = "std")]
  #[target_feature(enable = "avx512bw,avx512vl,bmi1,bmi2")]
  pub(super) unsafe fn validate_outbound_avx512<'a, P: OutboundPair<'a>>(
    pairs: &[P],
    mut visit: impl FnMut(&'a str, &'a [u8]),
  ) -> (Option<MalformedDetail>, usize) {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi128, tchar128) = unsafe {
      (
        _mm_loadu_si128(NIBBLE_HI_LUT.as_ptr().cast()),
        _mm_loadu_si128(TCHAR_LO_LUT.as_ptr().cast()),
      )
    };
    let hi512 = _mm512_broadcast_i32x4(hi128);
    let hi256 = _mm512_castsi512_si256(hi512);
    let tchar512 = _mm512_broadcast_i32x4(tchar128);
    let tchar256 = _mm512_castsi512_si256(tchar512);
    let mask0f512 = _mm512_set1_epi8(0x0F);
    let mask0f256 = _mm512_castsi512_si256(mask0f512);
    let mask0f128 = _mm512_castsi512_si128(mask0f512);
    let sp512 = _mm512_set1_epi8(0x20);
    let sp256 = _mm512_castsi512_si256(sp512);
    let sp128 = _mm512_castsi512_si128(sp512);
    let del512 = _mm512_set1_epi8(0x7F);
    let del256 = _mm512_castsi512_si256(del512);
    let del128 = _mm512_castsi512_si128(del512);
    let fc_regs = Avx512FcRegs {
      sp512,
      sp256,
      sp128,
      del512,
      del256,
      del128,
    };

    let mut fault: Option<MalformedDetail> = None;
    let mut fields_len = 0usize;
    for pair in pairs {
      let name_str = pair.name_str();
      let name = pair.name_bytes();
      let value = pair.value_bytes();
      visit(name_str, value);
      fields_len = fields_len
        .saturating_add(name.len())
        .saturating_add(value.len());
      if fault.is_none() {
        if name.is_empty() {
          fault = Some(MalformedDetail::new(0, "empty field name"));
        } else {
          let ns = name.as_ptr();
          // SAFETY: `ns..ns+name.len()` is readable.
          let ne = unsafe { ns.add(name.len()) };
          let bad_name = if name.len() >= 16 {
            // SAFETY: `ns..ne` is readable.
            unsafe {
              scan_nibble_avx512_ptr(
                ns,
                ne,
                Avx512NibbleRegs {
                  lo512: tchar512,
                  lo256: tchar256,
                  lo128: tchar128,
                  hi512,
                  hi256,
                  hi128,
                  mask0f512,
                  mask0f256,
                  mask0f128,
                },
                &swar::TCHAR_LUT,
              )
            }
          } else {
            // SAFETY: `ns..ne` is readable.
            unsafe { scan_lut_scalar_ptr(ns, ne, &swar::TCHAR_LUT) }
          };
          if bad_name < ne {
            // SAFETY: `ns <= bad_name < ne`.
            let at = unsafe { bad_name.offset_from_unsigned(ns) };
            fault = Some(MalformedDetail::new(at, "field name is not a token"));
          } else if value.len() >= 16 {
            let vs = value.as_ptr();
            // SAFETY: `vs..vs+value.len()` is readable.
            let ve = unsafe { vs.add(value.len()) };
            // SAFETY: `vs..ve` is readable.
            let bad_val = unsafe { scan_fc_avx512_ptr(vs, ve, fc_regs) };
            if bad_val < ve {
              // SAFETY: `vs <= bad_val < ve`.
              let at = unsafe { bad_val.offset_from_unsigned(vs) };
              fault = Some(MalformedDetail::new(at, "control byte in the field value"));
            }
          } else if let Err(at) = validate_field_value_swar_fast(value) {
            fault = Some(MalformedDetail::new(at, "control byte in the field value"));
          }
        }
      }
    }
    fields_len = fields_len.saturating_add(pairs.len().saturating_mul(4));
    (fault, fields_len)
  }
}

// ── AArch64 NEON Backend (compile-time enabled, 0 ns dispatch) ────────────────

#[cfg(all(
  target_arch = "aarch64",
  target_feature = "neon",
  target_endian = "little",
  not(miri)
))]
mod simd_neon {
  use core::{
    arch::aarch64::{
      int8x16_t, uint8x16_t, vaddq_u8, vandq_u8, vceqq_u8, vcgtq_s8, vcleq_s8, vcltzq_s8,
      vdupq_n_s8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8,
      vreinterpret_u64_u8, vreinterpretq_s8_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
      vtstq_u8,
    },
    mem::MaybeUninit,
  };

  use super::{
    HeaderSpan, MalformedDetail, NIBBLE_HI_LUT, ORIGIN_LO_LUT, OutboundPair, REG_NAME_LO_LUT,
    RawRelaxedOut, RawStrictOut, ReqLineMeta, SlimKeys, TAG_RELAXED_EMPTY_NAME,
    TAG_RELAXED_NO_COLON, TAG_RELAXED_WS_BEFORE_COLON, TAG_STRICT_NAME_INVALID_START, TCHAR_LO_LUT,
    all_ascii_digits_ptr, check_relaxed_line_end_ptr, check_strict_line_end_ptr,
    check_strict_name_delim_ptr, finish_strict_req_validation, finish_strict_resp_validation,
    match_common_method_ptr, match_get_root_h11_ptr, match_http1x_crlf_ptr,
    match_http11_200_ok_start_ptr, record_slim_req_key_ptr, record_slim_resp_key_ptr,
    scan_colon_or_eol_scalar_ptr, scan_eol_scalar_ptr, scan_fc_scalar_ptr, scan_lut_scalar_ptr,
    skip_ows_ptr, swar, trim_trailing_ows_relaxed_ptr, trim_trailing_ows_strict_ptr,
    validate_field_value_swar_fast, validate_simple_host_scalar,
  };

  /// Packs a 16-lane `0x00`/`0xFF` NEON mask into 4 bits per byte (`u64`) on
  /// little-endian AArch64: lane `i` occupies nibble `4*i..4*i+4`.
  #[target_feature(enable = "neon")]
  #[inline]
  fn neon_movemask_4bit(v: uint8x16_t) -> u64 {
    let narrowed = vshrn_n_u16::<4>(vreinterpretq_u16_u8(v));
    vget_lane_u64::<0>(vreinterpret_u64_u8(narrowed))
  }

  /// Returns a 4-bit-per-lane mask with nibble `i == 0xF` iff byte `i` of `v`
  /// is NOT in the character class described by `(lo_lut, hi_lut)`.
  #[target_feature(enable = "neon")]
  #[inline]
  fn nibble_bad_16_neon(
    v: uint8x16_t,
    lo_lut: uint8x16_t,
    hi_lut: uint8x16_t,
    mask_0f: uint8x16_t,
  ) -> u64 {
    let lo = vqtbl1q_u8(lo_lut, vandq_u8(v, mask_0f));
    let hi = vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(v));
    let ok = vtstq_u8(lo, hi);
    !neon_movemask_4bit(ok)
  }

  /// Returns a `0xFF`/`0x00` vector marking printable ASCII bytes `0x20..=0x7E`
  /// (`((b + 1) as i8) > 0x20`) in two NEON ops.
  #[target_feature(enable = "neon")]
  #[inline]
  fn fc_ok_vec_16_neon(v: uint8x16_t, one_u8: uint8x16_t, sp_s8: int8x16_t) -> uint8x16_t {
    vcgtq_s8(vreinterpretq_s8_u8(vaddq_u8(v, one_u8)), sp_s8)
  }

  /// Resolves a non-zero 4-bit-per-lane `field-content` candidate mask starting
  /// at `base` (16 readable bytes loaded into `v`), skipping legal `b'\t'` and
  /// `obs-text` (`>= 0x80`) bytes in O(1) NEON ops.
  ///
  /// # Safety
  ///
  /// `base` must be valid for 16 byte reads and `v` must hold those 16 bytes.
  #[target_feature(enable = "neon")]
  #[inline]
  unsafe fn resolve_fc_cand_16_neon(
    base: *const u8,
    v: uint8x16_t,
    mut cand: u64,
  ) -> Option<*const u8> {
    let lane = (cand.trailing_zeros() >> 2) as usize;
    // SAFETY: `cand != 0` implies `lane < 16`, and `base` is readable for 16 bytes.
    let hit = unsafe { base.add(lane) };
    // SAFETY: `hit` lies within `base..base+16`.
    let b = unsafe { *hit };
    if b < 0x80 && b != b'\t' {
      return Some(hit);
    }
    if b >= 0x80 {
      let hi_mask = neon_movemask_4bit(vcltzq_s8(vreinterpretq_s8_u8(v)));
      cand &= !hi_mask;
    } else {
      cand &= !0xFu64.wrapping_shl((lane << 2) as u32);
    }
    while cand != 0 {
      let l = (cand.trailing_zeros() >> 2) as usize;
      // SAFETY: `l < 16` and `base` is readable for 16 bytes.
      let h = unsafe { base.add(l) };
      // SAFETY: `h` lies within `base..base+16`.
      let hb = unsafe { *h };
      if hb < 0x80 && hb != b'\t' {
        return Some(h);
      }
      if hb >= 0x80 {
        let hi_mask = neon_movemask_4bit(vcltzq_s8(vreinterpretq_s8_u8(v)));
        cand &= !hi_mask;
      } else {
        cand &= !0xFu64.wrapping_shl((l << 2) as u32);
      }
    }
    None
  }

  /// Scans `cur..end` for the first byte failing the nibble-LUT class using 16B
  /// NEON vectors and a 4× scalar tail.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "neon")]
  #[inline]
  unsafe fn scan_nibble_neon_ptr(
    mut cur: *const u8,
    end: *const u8,
    lo_lut: uint8x16_t,
    hi_lut: uint8x16_t,
    mask_0f: uint8x16_t,
    scalar_lut: &[bool; 256],
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`, so 16 bytes at `cur` are readable.
        let v = unsafe { vld1q_u8(cur) };
        let bad = nibble_bad_16_neon(v, lo_lut, hi_lut, mask_0f);
        if bad != 0 {
          // SAFETY: `(bad.trailing_zeros() >> 2) < 16` and `cur + 16 <= end`.
          return unsafe { cur.add((bad.trailing_zeros() >> 2) as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_lut_scalar_ptr(cur, end, scalar_lut) }
  }

  /// Adaptive NEON `field-content` scanner: probes ONE 16B vector first (zero
  /// speculative 64B load waste on short values), then switches to a 4×16B
  /// (64-byte) 2-op `vaddq_u8 + vcgtq_s8` + `vminvq_u8` bulk loop for long
  /// values, finishing with 16B and scalar tails.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "neon")]
  #[inline]
  unsafe fn scan_fc_neon_ptr(
    mut cur: *const u8,
    end: *const u8,
    one_u8: uint8x16_t,
    sp_s8: int8x16_t,
  ) -> *const u8 {
    // Step 1: Single 16B probe covers typical short header values without
    // paying for 4×16B loads.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { vld1q_u8(cur) };
      let cand = !neon_movemask_4bit(fc_ok_vec_16_neon(v, one_u8, sp_s8));
      if cand != 0 {
        // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
        if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur, v, cand) } {
          return hit;
        }
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    } else {
      // SAFETY: `cur <= end`.
      return unsafe { scan_fc_scalar_ptr(cur, end) };
    }

    // Step 2: 64-byte (4×16B) bulk loop with 2 ops/vector and one `vminvq_u8`.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let end_64 = unsafe { end.sub(64) };
      while cur <= end_64 {
        // SAFETY: `cur <= end - 64`, so 64 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            vld1q_u8(cur),
            vld1q_u8(cur.add(16)),
            vld1q_u8(cur.add(32)),
            vld1q_u8(cur.add(48)),
          )
        };
        let ok0 = fc_ok_vec_16_neon(v0, one_u8, sp_s8);
        let ok1 = fc_ok_vec_16_neon(v1, one_u8, sp_s8);
        let ok2 = fc_ok_vec_16_neon(v2, one_u8, sp_s8);
        let ok3 = fc_ok_vec_16_neon(v3, one_u8, sp_s8);
        let all_ok = vandq_u8(vandq_u8(ok0, ok1), vandq_u8(ok2, ok3));
        if vminvq_u8(all_ok) != 0xFF {
          let m0 = !neon_movemask_4bit(ok0);
          if m0 != 0 {
            // SAFETY: `cur` is readable for 16 bytes loaded in `v0`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur, v0, m0) } {
              return hit;
            }
          }
          let m1 = !neon_movemask_4bit(ok1);
          if m1 != 0 {
            // SAFETY: `cur + 16` is readable for 16 bytes loaded in `v1`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur.add(16), v1, m1) } {
              return hit;
            }
          }
          let m2 = !neon_movemask_4bit(ok2);
          if m2 != 0 {
            // SAFETY: `cur + 32` is readable for 16 bytes loaded in `v2`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur.add(32), v2, m2) } {
              return hit;
            }
          }
          let m3 = !neon_movemask_4bit(ok3);
          if m3 != 0 {
            // SAFETY: `cur + 48` is readable for 16 bytes loaded in `v3`.
            if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur.add(48), v3, m3) } {
              return hit;
            }
          }
        }
        // SAFETY: `cur + 64 <= end`.
        cur = unsafe { cur.add(64) };
      }
    }

    // Step 3: Remaining 16B chunks + scalar tail.
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`.
        let v = unsafe { vld1q_u8(cur) };
        let cand = !neon_movemask_4bit(fc_ok_vec_16_neon(v, one_u8, sp_s8));
        if cand != 0 {
          // SAFETY: `cur` is readable for 16 bytes loaded in `v`.
          if let Some(hit) = unsafe { resolve_fc_cand_16_neon(cur, v, cand) } {
            return hit;
          }
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_fc_scalar_ptr(cur, end) }
  }

  /// Adaptive NEON EOL (`\r` / `\n`) scanner: 16B first probe, then 4×16B
  /// (64-byte) `vmaxvq_u8` bulk loop, then 16B + scalar tail.
  ///
  /// # Safety
  ///
  /// `cur <= end` and `cur..end` must be a valid readable byte range.
  #[target_feature(enable = "neon")]
  #[inline]
  unsafe fn scan_eol_neon_ptr(
    mut cur: *const u8,
    end: *const u8,
    cr_v: uint8x16_t,
    lf_v: uint8x16_t,
  ) -> *const u8 {
    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let v = unsafe { vld1q_u8(cur) };
      let m = neon_movemask_4bit(vorrq_u8(vceqq_u8(v, cr_v), vceqq_u8(v, lf_v)));
      if m != 0 {
        // SAFETY: `(m.trailing_zeros() >> 2) < 16` and `cur + 16 <= end`.
        return unsafe { cur.add((m.trailing_zeros() >> 2) as usize) };
      }
      // SAFETY: `cur + 16 <= end`.
      cur = unsafe { cur.add(16) };
    } else {
      // SAFETY: `cur <= end`.
      return unsafe { scan_eol_scalar_ptr(cur, end) };
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 64 {
      // SAFETY: `end - cur >= 64`.
      let end_64 = unsafe { end.sub(64) };
      while cur <= end_64 {
        // SAFETY: `cur <= end - 64`, so 64 bytes at `cur` are readable.
        let (v0, v1, v2, v3) = unsafe {
          (
            vld1q_u8(cur),
            vld1q_u8(cur.add(16)),
            vld1q_u8(cur.add(32)),
            vld1q_u8(cur.add(48)),
          )
        };
        let e0 = vorrq_u8(vceqq_u8(v0, cr_v), vceqq_u8(v0, lf_v));
        let e1 = vorrq_u8(vceqq_u8(v1, cr_v), vceqq_u8(v1, lf_v));
        let e2 = vorrq_u8(vceqq_u8(v2, cr_v), vceqq_u8(v2, lf_v));
        let e3 = vorrq_u8(vceqq_u8(v3, cr_v), vceqq_u8(v3, lf_v));
        let any = vorrq_u8(vorrq_u8(e0, e1), vorrq_u8(e2, e3));
        if vmaxvq_u8(any) != 0 {
          let m0 = neon_movemask_4bit(e0);
          if m0 != 0 {
            // SAFETY: `(m0.trailing_zeros() >> 2) < 16`.
            return unsafe { cur.add((m0.trailing_zeros() >> 2) as usize) };
          }
          let m1 = neon_movemask_4bit(e1);
          if m1 != 0 {
            // SAFETY: `16 + (m1.trailing_zeros() >> 2) < 32 <= end - cur`.
            return unsafe { cur.add(16usize.wrapping_add((m1.trailing_zeros() >> 2) as usize)) };
          }
          let m2 = neon_movemask_4bit(e2);
          if m2 != 0 {
            // SAFETY: `32 + (m2.trailing_zeros() >> 2) < 48 <= end - cur`.
            return unsafe { cur.add(32usize.wrapping_add((m2.trailing_zeros() >> 2) as usize)) };
          }
          let m3 = neon_movemask_4bit(e3);
          // SAFETY: `any != 0` and `e0 == e1 == e2 == 0` guarantees `m3 != 0`,
          // so `48 + (m3.trailing_zeros() >> 2) < 64 <= end - cur`.
          return unsafe { cur.add(48usize.wrapping_add((m3.trailing_zeros() >> 2) as usize)) };
        }
        // SAFETY: `cur + 64 <= end`.
        cur = unsafe { cur.add(64) };
      }
    }

    // SAFETY: `cur <= end`.
    if unsafe { end.offset_from_unsigned(cur) } >= 16 {
      // SAFETY: `end - cur >= 16`.
      let end_16 = unsafe { end.sub(16) };
      while cur <= end_16 {
        // SAFETY: `cur <= end - 16`.
        let v = unsafe { vld1q_u8(cur) };
        let m = neon_movemask_4bit(vorrq_u8(vceqq_u8(v, cr_v), vceqq_u8(v, lf_v)));
        if m != 0 {
          // SAFETY: `(m.trailing_zeros() >> 2) < 16` and `cur + 16 <= end`.
          return unsafe { cur.add((m.trailing_zeros() >> 2) as usize) };
        }
        // SAFETY: `cur + 16 <= end`.
        cur = unsafe { cur.add(16) };
      }
    }
    // SAFETY: `cur <= end`.
    unsafe { scan_eol_scalar_ptr(cur, end) }
  }

  /// Validates a non-empty `reg-name [":" *DIGIT]` host inside `buf_end` using
  /// 16B NEON nibble-LUT classification.
  ///
  /// # Safety
  ///
  /// `host_ptr..host_ptr+host_len` must lie within `host_ptr..buf_end`.
  #[target_feature(enable = "neon")]
  #[inline]
  unsafe fn validate_host_in_buf_neon(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
    hi_lut: uint8x16_t,
    mask_0f: uint8x16_t,
  ) -> bool {
    if host_len == 0 {
      return false;
    }
    // SAFETY: `host_ptr <= buf_end`.
    if unsafe { buf_end.offset_from_unsigned(host_ptr) } < 16 {
      // SAFETY: `host_ptr..host_ptr+host_len` lies within `buf_end`.
      return unsafe { validate_simple_host_scalar(host_ptr, host_len) };
    }
    // SAFETY: `REG_NAME_LO_LUT` is a 16-byte static array.
    let reg_lo = unsafe { vld1q_u8(REG_NAME_LO_LUT.as_ptr()) };
    // SAFETY: `buf_end - host_ptr >= 16`.
    let v0 = unsafe { vld1q_u8(host_ptr) };
    let mut bad0 = nibble_bad_16_neon(v0, reg_lo, hi_lut, mask_0f);
    if host_len <= 16 {
      if host_len < 16 {
        bad0 &= !(!0u64).wrapping_shl((host_len << 2) as u32);
      }
      if bad0 == 0 {
        return true;
      }
      let stop = (bad0.trailing_zeros() >> 2) as usize;
      // SAFETY: `stop < host_len`, so `host_ptr.add(stop)` is readable.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 <= host_len`, so `host_ptr.add(stop + 1)` has `host_len - stop - 1` bytes.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    if bad0 != 0 {
      let stop = (bad0.trailing_zeros() >> 2) as usize;
      // SAFETY: `stop < 16 < host_len`.
      let is_colon = unsafe { *host_ptr.add(stop) } == b':';
      // SAFETY: `stop + 1 < host_len`.
      return stop > 0
        && is_colon
        && unsafe {
          all_ascii_digits_ptr(
            host_ptr.add(stop.wrapping_add(1)),
            host_len.wrapping_sub(stop).wrapping_sub(1),
          )
        };
    }
    // SAFETY: `host_len > 16`, so `host_ptr + 16 < host_end` and `host_end - 16 > host_ptr`.
    let host_end = unsafe { host_ptr.add(host_len) };
    // SAFETY: `host_len > 16`.
    let mut cur = unsafe { host_ptr.add(16) };
    // SAFETY: `host_len > 16`.
    let end_16 = unsafe { host_end.sub(16) };
    while cur <= end_16 {
      // SAFETY: `cur <= host_end - 16`.
      let v = unsafe { vld1q_u8(cur) };
      let bad = nibble_bad_16_neon(v, reg_lo, hi_lut, mask_0f);
      if bad != 0 {
        // SAFETY: `host_ptr <= cur` and `stop < host_len`.
        let stop = unsafe { cur.offset_from_unsigned(host_ptr) }
          .wrapping_add((bad.trailing_zeros() >> 2) as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
      // SAFETY: `cur + 16 <= host_end`.
      cur = unsafe { cur.add(16) };
    }
    if cur < host_end {
      // SAFETY: `host_len > 16`, so `end_16..host_end` is 16 readable bytes.
      let v = unsafe { vld1q_u8(end_16) };
      let bad = nibble_bad_16_neon(v, reg_lo, hi_lut, mask_0f);
      if bad != 0 {
        let stop = host_len
          .wrapping_sub(16)
          .wrapping_add((bad.trailing_zeros() >> 2) as usize);
        // SAFETY: `stop < host_len`.
        let is_colon = unsafe { *host_ptr.add(stop) } == b':';
        // SAFETY: `stop + 1 <= host_len`.
        return is_colon
          && unsafe {
            all_ascii_digits_ptr(
              host_ptr.add(stop.wrapping_add(1)),
              host_len.wrapping_sub(stop).wrapping_sub(1),
            )
          };
      }
    }
    true
  }

  #[target_feature(enable = "neon")]
  pub(super) unsafe fn scan_origin_neon(cur: *const u8, end: *const u8) -> *const u8 {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi_lut, orig_lo) = unsafe {
      (
        vld1q_u8(NIBBLE_HI_LUT.as_ptr()),
        vld1q_u8(ORIGIN_LO_LUT.as_ptr()),
      )
    };
    let mask_0f = vdupq_n_u8(0x0F);
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe { scan_nibble_neon_ptr(cur, end, orig_lo, hi_lut, mask_0f, &swar::ORIGIN_FAST_LUT) }
  }

  #[target_feature(enable = "neon")]
  pub(super) unsafe fn validate_host_neon(
    host_ptr: *const u8,
    host_len: usize,
    buf_end: *const u8,
  ) -> bool {
    // SAFETY: `NIBBLE_HI_LUT` is a 16-byte static array.
    let hi_lut = unsafe { vld1q_u8(NIBBLE_HI_LUT.as_ptr()) };
    let mask_0f = vdupq_n_u8(0x0F);
    // SAFETY: Caller guarantees `host_ptr..host_ptr+host_len` lies in `buf_end`.
    unsafe { validate_host_in_buf_neon(host_ptr, host_len, buf_end, hi_lut, mask_0f) }
  }

  /// Fused AArch64 NEON strict head parser: single-load 16B fused `tchar` +
  /// `field-content` step, adaptive 16B -> 64B bulk value scanning, inline
  /// start-line and key-field validation.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
  /// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
  /// valid for one write.
  #[target_feature(enable = "neon")]
  pub(super) unsafe fn parse_strict_neon<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
    req_method_head: bool,
    cold_keys_out: *mut SlimKeys,
  ) -> RawStrictOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    // SAFETY: `NIBBLE_HI_LUT` is a 16-byte static array.
    let hi_lut = unsafe { vld1q_u8(NIBBLE_HI_LUT.as_ptr()) };
    let mask_0f = vdupq_n_u8(0x0F);

    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawStrictOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawStrictOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawStrictOut::fallback();
        }
        // SAFETY: `ORIGIN_LO_LUT` is a 16-byte static array.
        let orig_lo = unsafe { vld1q_u8(ORIGIN_LO_LUT.as_ptr()) };
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe {
          scan_nibble_neon_ptr(
            tptr.add(1),
            end,
            orig_lo,
            hi_lut,
            mask_0f,
            &swar::ORIGIN_FAST_LUT,
          )
        };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    // SAFETY: `TCHAR_LO_LUT` is a 16-byte static array.
    let tchar_lo = unsafe { vld1q_u8(TCHAR_LO_LUT.as_ptr()) };
    let one_u8 = vdupq_n_u8(1);
    let sp_s8 = vdupq_n_s8(0x20);

    let mut written = 0usize;
    let mut host_info = 0u64;
    let mut cl_info = 0u64;
    let mut te_info = 0u64;

    let head_end = 'done: {
      // Main 16-byte single-load fused `tchar+` + `field-content` loop.
      // SAFETY: `p <= end`.
      while unsafe { end.offset_from_unsigned(p) } >= 16 {
        // SAFETY: `end - p >= 16`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `end - p >= 16 >= 2`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            }
            // SAFETY: `start <= p`.
            return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }

        // SAFETY: `end - p >= 16`, so 16 bytes at `p` are readable.
        let v = unsafe { vld1q_u8(p) };
        let bad = nibble_bad_16_neon(v, tchar_lo, hi_lut, mask_0f);
        let (name_len, val_ptr, hit) = if bad != 0 {
          let nl = (bad.trailing_zeros() >> 2) as usize;
          // SAFETY: `nl < 16 <= end - p`.
          let delim_ptr = unsafe { p.add(nl) };
          // SAFETY: `delim_ptr < end`.
          if nl == 0 || unsafe { *delim_ptr } != b':' {
            // SAFETY: `start <= p <= delim_ptr < end`.
            if let Err(out) =
              unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
            {
              return out;
            }
          }
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          // SAFETY: `p <= delim_ptr < vp`.
          let val_rel = unsafe { vp.offset_from_unsigned(p) };
          let h = if val_rel < 16 {
            let cand = !neon_movemask_4bit(fc_ok_vec_16_neon(v, one_u8, sp_s8))
              & (!0u64).wrapping_shl((val_rel << 2) as u32);
            if cand != 0 {
              // SAFETY: `p` is readable for 16 bytes loaded in `v`.
              if let Some(found) = unsafe { resolve_fc_cand_16_neon(p, v, cand) } {
                found
              } else {
                // SAFETY: `p + 16 <= end`.
                unsafe { scan_fc_neon_ptr(p.add(16), end, one_u8, sp_s8) }
              }
            } else {
              // SAFETY: `p + 16 <= end`.
              unsafe { scan_fc_neon_ptr(p.add(16), end, one_u8, sp_s8) }
            }
          } else {
            if vp >= end {
              return RawStrictOut::partial();
            }
            // SAFETY: `vp < end`.
            unsafe { scan_fc_neon_ptr(vp, end, one_u8, sp_s8) }
          };
          (nl, vp, h)
        } else {
          // Cold path: header name >= 16 bytes.
          // SAFETY: `p + 16 <= end`.
          let delim_ptr = unsafe {
            scan_nibble_neon_ptr(p.add(16), end, tchar_lo, hi_lut, mask_0f, &swar::TCHAR_LUT)
          };
          if delim_ptr >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p <= delim_ptr < end`.
          if let Err(out) =
            unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
          {
            return out;
          }
          // SAFETY: `p < delim_ptr < end`.
          let nl = unsafe { delim_ptr.offset_from_unsigned(p) };
          // SAFETY: `delim_ptr + 1 <= end`.
          let vp = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
          if vp >= end {
            return RawStrictOut::partial();
          }
          // SAFETY: `vp < end`.
          let h = unsafe { scan_fc_neon_ptr(vp, end, one_u8, sp_s8) };
          (nl, vp, h)
        };

        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: All offsets lie within `start..end` (`<= u16::MAX`).
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info);
          }
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }

      // Scalar tail (`end - p < 16`).
      while p < end {
        // SAFETY: `p < end`.
        let first = unsafe { *p };
        if first <= b'\r' {
          if first == b'\r' {
            // SAFETY: `p < end`.
            if unsafe { end.offset_from_unsigned(p) } >= 2 {
              // SAFETY: `p + 1 < end`.
              if unsafe { *p.add(1) } == b'\n' {
                // SAFETY: `start <= p` and `p + 2 <= end`.
                break 'done unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              }
              // SAFETY: `start <= p`.
              return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
            }
            return RawStrictOut::partial();
          }
          // SAFETY: `start <= p`.
          let at = unsafe { p.offset_from_unsigned(start) };
          if first == b'\n' {
            return RawStrictOut::bare_crlf(at);
          }
          if written >= cap {
            return RawStrictOut::overflow(at);
          }
          return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
        }
        if written >= cap {
          // SAFETY: `start <= p`.
          return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
        }
        // SAFETY: `p < end`.
        let delim_ptr = unsafe { scan_lut_scalar_ptr(p, end, &swar::TCHAR_LUT) };
        if delim_ptr >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= p <= delim_ptr < end`.
        if let Err(out) = unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) }
        {
          return out;
        }
        // SAFETY: `p < delim_ptr < end`.
        let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
        // SAFETY: `delim_ptr + 1 <= end`.
        let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
        if val_ptr >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `val_ptr < end`.
        let hit = unsafe { scan_fc_scalar_ptr(val_ptr, end) };
        if hit >= end {
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= hit < end`.
        let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
        let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        if IS_RESPONSE {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info);
          }
        } else {
          // SAFETY: `p..p+name_len` is readable.
          unsafe {
            record_slim_req_key_ptr(
              p,
              name_len,
              val_start,
              val_len,
              &mut host_info,
              &mut cl_info,
              &mut te_info,
            );
          }
        }
        p = next_p;
      }
      return RawStrictOut::partial();
    };

    if IS_RESPONSE {
      // SAFETY: Recorded spans lie within `start..start+head_end`.
      return unsafe {
        finish_strict_resp_validation(
          start,
          head_end,
          written,
          req_method_head,
          cl_info,
          te_info,
          cold_keys_out,
        )
      };
    }
    let host_cnt = (host_info >> 32) as u8;
    let host_ok = if host_cnt == 1 {
      let hs = (host_info & 0xFFFF) as usize;
      let hl = ((host_info >> 16) & 0xFFFF) as usize;
      // SAFETY: Recorded host span lies within `start..start+head_end <= end`.
      hl == 0 || unsafe { validate_host_in_buf_neon(start.add(hs), hl, end, hi_lut, mask_0f) }
    } else {
      host_cnt == 0 && is_http10
    };
    // SAFETY: Recorded spans lie within `start..start+head_end`.
    unsafe {
      finish_strict_req_validation(
        start,
        head_end,
        written,
        ReqLineMeta {
          method_len,
          target_len,
          is_http10,
        },
        SlimKeys {
          host_info,
          cl_info,
          te_info,
        },
        host_ok,
        cold_keys_out,
      )
    }
  }

  /// Fused AArch64 NEON relaxed head parser: single-load 16B `:` + `\r\n`,
  /// adaptive 16B -> 64B bulk EOL scan, and 1-op `vcleq_s8(v, 0x20)` target scan.
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
  /// `spans_ptr` must be valid for `cap` writes.
  #[target_feature(enable = "neon")]
  pub(super) unsafe fn parse_relaxed_neon<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
  ) -> RawRelaxedOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawRelaxedOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawRelaxedOut::fallback();
        }
        let sp_s8: int8x16_t = vdupq_n_s8(0x20);
        // SAFETY: `tptr + 1 <= end`.
        let mut tcur = unsafe { tptr.add(1) };
        let mut stop = end;
        // SAFETY: `tcur <= end`.
        if unsafe { end.offset_from_unsigned(tcur) } >= 16 {
          // SAFETY: `end - tcur >= 16`.
          let end_16 = unsafe { end.sub(16) };
          while tcur <= end_16 {
            // SAFETY: `tcur <= end - 16`.
            let v = unsafe { vld1q_u8(tcur) };
            let bad = neon_movemask_4bit(vcleq_s8(vreinterpretq_s8_u8(v), sp_s8));
            if bad != 0 {
              // SAFETY: `(bad.trailing_zeros() >> 2) < 16` and `tcur + 16 <= end`.
              stop = unsafe { tcur.add((bad.trailing_zeros() >> 2) as usize) };
              break;
            }
            // SAFETY: `tcur + 16 <= end`.
            tcur = unsafe { tcur.add(16) };
          }
        }
        if stop >= end {
          while tcur < end {
            // SAFETY: `tcur < end`.
            if (unsafe { *tcur } as i8) <= 0x20 {
              stop = tcur;
              break;
            }
            // SAFETY: `tcur + 1 <= end`.
            tcur = unsafe { tcur.add(1) };
          }
        }
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let colon_v = vdupq_n_u8(b':');
    let cr_v = vdupq_n_u8(b'\r');
    let lf_v = vdupq_n_u8(b'\n');
    let mut written = 0usize;

    // Main 16-byte single-load relaxed loop (no extra `vmaxvq_u8` domain crossing).
    // SAFETY: `p <= end`.
    while unsafe { end.offset_from_unsigned(p) } >= 16 {
      // SAFETY: `end - p >= 16`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `end - p >= 16 >= 2`.
          if unsafe { *p.add(1) } == b'\n' {
            // SAFETY: `start <= p` and `p + 2 <= end`.
            let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
            return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
          }
          // SAFETY: `start <= p`.
          return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `end - p >= 16`.
      let v = unsafe { vld1q_u8(p) };
      let cm = neon_movemask_4bit(vceqq_u8(v, colon_v));
      let em = neon_movemask_4bit(vorrq_u8(vceqq_u8(v, cr_v), vceqq_u8(v, lf_v)));

      if cm != 0 && (em & (cm ^ cm.wrapping_sub(1))) == 0 {
        let name_len = (cm.trailing_zeros() >> 2) as usize;
        // SAFETY: `name_len < 16 <= end - p`.
        let delim_ptr = unsafe { p.add(name_len) };
        let eol_ptr = if em != 0 {
          // SAFETY: `(em.trailing_zeros() >> 2) < 16 <= end - p`.
          unsafe { p.add((em.trailing_zeros() >> 2) as usize) }
        } else {
          // SAFETY: `p + 16 <= end`.
          let e = unsafe { scan_eol_neon_ptr(p.add(16), end, cr_v, lf_v) };
          if e >= end {
            return RawRelaxedOut::partial();
          }
          e
        };
        // SAFETY: `start <= eol_ptr < end`.
        let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
          Ok(np) => np,
          Err(out) => return out,
        };
        if written >= cap {
          // SAFETY: `start <= next_p`.
          return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
        }
        if name_len == 0 {
          // SAFETY: `start <= p < next_p`.
          let ls = unsafe { p.offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
        }
        // SAFETY: `name_len > 0` implies `delim_ptr > p`.
        let prev = unsafe { *delim_ptr.sub(1) };
        if prev == b' ' || prev == b'\t' {
          // SAFETY: `start <= delim_ptr - 1 < next_p`.
          let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
          let next_pos = unsafe { next_p.offset_from_unsigned(start) };
          return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
        }
        // SAFETY: `delim_ptr + 1 <= eol_ptr`.
        let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
        // SAFETY: `val_ptr <= eol_ptr`.
        let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
        // SAFETY: `start <= p`.
        let name_start = unsafe { p.offset_from_unsigned(start) };
        // SAFETY: `start <= val_ptr`.
        let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
        // SAFETY: `val_ptr <= val_end`.
        let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
        // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
        unsafe {
          spans_ptr
            .add(written)
            .write(MaybeUninit::new(HeaderSpan::from_bounded(
              name_start, name_len, val_start, val_len,
            )));
        }
        written = written.wrapping_add(1);
        p = next_p;
        continue;
      }

      // Cold path: EOL before `:` or header name >= 16 bytes.
      let (has_colon, delim_ptr, eol_ptr) = if em != 0 {
        // SAFETY: `(em.trailing_zeros() >> 2) < 16 <= end - p`.
        (false, end, unsafe {
          p.add((em.trailing_zeros() >> 2) as usize)
        })
      } else {
        // SAFETY: `p + 16 <= end`.
        let mut cur = unsafe { p.add(16) };
        loop {
          // SAFETY: `cur <= end`.
          if unsafe { end.offset_from_unsigned(cur) } >= 16 {
            // SAFETY: `end - cur >= 16`.
            let vc = unsafe { vld1q_u8(cur) };
            let cm2 = neon_movemask_4bit(vceqq_u8(vc, colon_v));
            let em2 = neon_movemask_4bit(vorrq_u8(vceqq_u8(vc, cr_v), vceqq_u8(vc, lf_v)));
            if (cm2 | em2) != 0 {
              if cm2 != 0 && (em2 & (cm2 ^ cm2.wrapping_sub(1))) == 0 {
                // SAFETY: `(cm2.trailing_zeros() >> 2) < 16 <= end - cur`.
                let dptr = unsafe { cur.add((cm2.trailing_zeros() >> 2) as usize) };
                let eptr = if em2 != 0 {
                  // SAFETY: `(em2.trailing_zeros() >> 2) < 16 <= end - cur`.
                  unsafe { cur.add((em2.trailing_zeros() >> 2) as usize) }
                } else {
                  // SAFETY: `cur + 16 <= end`.
                  unsafe { scan_eol_neon_ptr(cur.add(16), end, cr_v, lf_v) }
                };
                break (true, dptr, eptr);
              }
              // SAFETY: `(em2.trailing_zeros() >> 2) < 16 <= end - cur`.
              break (false, end, unsafe {
                cur.add((em2.trailing_zeros() >> 2) as usize)
              });
            }
            // SAFETY: `cur + 16 <= end`.
            cur = unsafe { cur.add(16) };
          } else {
            // SAFETY: `cur <= end`.
            let hit = unsafe { scan_colon_or_eol_scalar_ptr(cur, end) };
            if hit >= end {
              return RawRelaxedOut::partial();
            }
            // SAFETY: `hit < end`.
            if unsafe { *hit } == b':' {
              // SAFETY: `hit + 1 <= end`.
              break (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) });
            }
            break (false, end, hit);
          }
        }
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p < delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      // SAFETY: `name_len >= 16 > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }

    // Scalar tail (`end - p < 16`).
    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
            }
            // SAFETY: `start <= p`.
            return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawRelaxedOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `p < end`.
      let hit = unsafe { scan_colon_or_eol_scalar_ptr(p, end) };
      if hit >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `hit < end`.
      let (has_colon, delim_ptr, eol_ptr) = if unsafe { *hit } == b':' {
        // SAFETY: `hit + 1 <= end`.
        (true, hit, unsafe { scan_eol_scalar_ptr(hit.add(1), end) })
      } else {
        (false, end, hit)
      };

      if eol_ptr >= end {
        return RawRelaxedOut::partial();
      }
      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p <= delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      if name_len == 0 {
        // SAFETY: `start <= p < next_p`.
        let ls = unsafe { p.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
      }
      // SAFETY: `name_len > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }
    RawRelaxedOut::partial()
  }

  /// Validates an outbound header slice in one NEON pass while invoking `visit`
  /// on every pair in the same loop.
  ///
  /// # Safety
  ///
  /// Caller must ensure `neon` is supported on this CPU.
  #[target_feature(enable = "neon")]
  #[inline]
  pub(super) unsafe fn validate_outbound_neon<'a, P: OutboundPair<'a>>(
    pairs: &[P],
    mut visit: impl FnMut(&'a str, &'a [u8]),
  ) -> (Option<MalformedDetail>, usize) {
    // SAFETY: Both LUTs are 16-byte static arrays.
    let (hi_lut, tchar_lo) = unsafe {
      (
        vld1q_u8(NIBBLE_HI_LUT.as_ptr()),
        vld1q_u8(TCHAR_LO_LUT.as_ptr()),
      )
    };
    let mask_0f = vdupq_n_u8(0x0F);
    let one_u8 = vdupq_n_u8(1);
    let sp_s8 = vdupq_n_s8(0x20);

    let mut fault: Option<MalformedDetail> = None;
    let mut fields_len = 0usize;
    for pair in pairs {
      let name_str = pair.name_str();
      let name = pair.name_bytes();
      let value = pair.value_bytes();
      visit(name_str, value);
      fields_len = fields_len
        .saturating_add(name.len())
        .saturating_add(value.len());
      if fault.is_none() {
        if name.is_empty() {
          fault = Some(MalformedDetail::new(0, "empty field name"));
        } else {
          let ns = name.as_ptr();
          // SAFETY: `ns..ns+name.len()` is readable.
          let ne = unsafe { ns.add(name.len()) };
          let bad_name = if name.len() >= 16 {
            // SAFETY: `ns..ne` is readable.
            unsafe { scan_nibble_neon_ptr(ns, ne, tchar_lo, hi_lut, mask_0f, &swar::TCHAR_LUT) }
          } else {
            // SAFETY: `ns..ne` is readable.
            unsafe { scan_lut_scalar_ptr(ns, ne, &swar::TCHAR_LUT) }
          };
          if bad_name < ne {
            // SAFETY: `ns <= bad_name < ne`.
            let at = unsafe { bad_name.offset_from_unsigned(ns) };
            fault = Some(MalformedDetail::new(at, "field name is not a token"));
          } else if value.len() >= 16 {
            let vs = value.as_ptr();
            // SAFETY: `vs..vs+value.len()` is readable.
            let ve = unsafe { vs.add(value.len()) };
            // SAFETY: `vs..ve` is readable.
            let bad_val = unsafe { scan_fc_neon_ptr(vs, ve, one_u8, sp_s8) };
            if bad_val < ve {
              // SAFETY: `vs <= bad_val < ve`.
              let at = unsafe { bad_val.offset_from_unsigned(vs) };
              fault = Some(MalformedDetail::new(at, "control byte in the field value"));
            }
          } else if let Err(at) = validate_field_value_swar_fast(value) {
            fault = Some(MalformedDetail::new(at, "control byte in the field value"));
          }
        }
      }
    }
    fields_len = fields_len.saturating_add(pairs.len().saturating_mul(4));
    (fault, fields_len)
  }
}

// ── Portable SWAR Fallback (Miri, thumbv7em, thumbv6m, wasm32, big-endian) ────

#[cfg(any(
  test,
  miri,
  not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
      target_arch = "aarch64",
      target_feature = "neon",
      target_endian = "little"
    )
  ))
))]
mod simd_swar {
  use core::mem::MaybeUninit;

  use super::{
    HeaderSpan, MalformedDetail, OutboundPair, RawRelaxedOut, RawStrictOut, ReqLineMeta, SlimKeys,
    TAG_RELAXED_EMPTY_NAME, TAG_RELAXED_NO_COLON, TAG_RELAXED_WS_BEFORE_COLON,
    TAG_STRICT_NAME_INVALID_START, check_relaxed_line_end_ptr, check_strict_line_end_ptr,
    check_strict_name_delim_ptr, find_colon_or_eol_swar_fast, find_cr_or_lf_swar_fast,
    finish_strict_req_validation, finish_strict_resp_validation, match_common_method_ptr,
    match_get_root_h11_ptr, match_http1x_crlf_ptr, match_http11_200_ok_start_ptr,
    record_slim_req_key_ptr, record_slim_resp_key_ptr, scan_lut_scalar_ptr, skip_ows_ptr, swar,
    trim_trailing_ows_relaxed_ptr, trim_trailing_ows_strict_ptr, validate_field_value_swar_fast,
    validate_simple_host_scalar,
  };

  /// Portable SWAR fused strict head parser (Miri / embedded / wasm32).
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
  /// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
  /// valid for one write.
  pub(super) unsafe fn parse_strict_swar<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
    req_method_head: bool,
    cold_keys_out: *mut SlimKeys,
  ) -> RawStrictOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawStrictOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawStrictOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawStrictOut::fallback();
        }
        // SAFETY: `tptr + 1 <= end`.
        let stop = unsafe { scan_lut_scalar_ptr(tptr.add(1), end, &swar::ORIGIN_FAST_LUT) };
        // SAFETY: `stop <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(stop, end) }) else {
          return RawStrictOut::fallback();
        };
        // SAFETY: `tptr < stop`.
        let tlen = unsafe { stop.offset_from_unsigned(tptr) };
        // SAFETY: `stop + 11 <= end`.
        (unsafe { stop.add(11) }, mlen, tlen, http10)
      }
    };

    let mut written = 0usize;
    let mut host_info = 0u64;
    let mut cl_info = 0u64;
    let mut te_info = 0u64;

    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b'\r' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              if IS_RESPONSE {
                // SAFETY: Recorded spans lie within `start..start+head_end`.
                return unsafe {
                  finish_strict_resp_validation(
                    start,
                    head_end,
                    written,
                    req_method_head,
                    cl_info,
                    te_info,
                    cold_keys_out,
                  )
                };
              }
              let host_cnt = (host_info >> 32) as u8;
              let host_ok = if host_cnt == 1 {
                let hs = (host_info & 0xFFFF) as usize;
                let hl = ((host_info >> 16) & 0xFFFF) as usize;
                // SAFETY: Recorded host span lies within `start..start+head_end`.
                hl == 0 || unsafe { validate_simple_host_scalar(start.add(hs), hl) }
              } else {
                host_cnt == 0 && is_http10
              };
              // SAFETY: Recorded spans lie within `start..start+head_end`.
              return unsafe {
                finish_strict_req_validation(
                  start,
                  head_end,
                  written,
                  ReqLineMeta {
                    method_len,
                    target_len,
                    is_http10,
                  },
                  SlimKeys {
                    host_info,
                    cl_info,
                    te_info,
                  },
                  host_ok,
                  cold_keys_out,
                )
              };
            }
            // SAFETY: `start <= p`.
            return RawStrictOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawStrictOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawStrictOut::bare_crlf(at);
        }
        if written >= cap {
          return RawStrictOut::overflow(at);
        }
        return RawStrictOut::strict_err(TAG_STRICT_NAME_INVALID_START, at, written == 0);
      }
      if written >= cap {
        // SAFETY: `start <= p`.
        return RawStrictOut::overflow(unsafe { p.offset_from_unsigned(start) });
      }
      // SAFETY: `p < end`.
      let delim_ptr = unsafe { scan_lut_scalar_ptr(p, end, &swar::TCHAR_LUT) };
      if delim_ptr >= end {
        return RawStrictOut::partial();
      }
      // SAFETY: `start <= p <= delim_ptr < end`.
      if let Err(out) = unsafe { check_strict_name_delim_ptr(start, p, delim_ptr, end, written) } {
        return out;
      }
      // SAFETY: `p < delim_ptr < end`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      // SAFETY: `delim_ptr + 1 <= end`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), end) };
      if val_ptr >= end {
        return RawStrictOut::partial();
      }
      // SAFETY: `val_ptr < end`, so `val_ptr..end` is a valid byte slice.
      let val_slice =
        unsafe { core::slice::from_raw_parts(val_ptr, end.offset_from_unsigned(val_ptr)) };
      let Err(hit_rel) = validate_field_value_swar_fast(val_slice) else {
        return RawStrictOut::partial();
      };
      // SAFETY: `hit_rel < val_slice.len()`.
      let hit = unsafe { val_ptr.add(hit_rel) };
      // SAFETY: `start <= hit < end`.
      let next_p = match unsafe { check_strict_line_end_ptr(start, hit, end, written) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      // SAFETY: `val_ptr <= hit`, every byte in `val_ptr..hit` passed `field-content`.
      let val_end = unsafe { trim_trailing_ows_strict_ptr(val_ptr, hit) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      if IS_RESPONSE {
        // SAFETY: `p..p+name_len` is readable.
        unsafe {
          record_slim_resp_key_ptr(p, name_len, val_start, val_len, &mut cl_info, &mut te_info);
        }
      } else {
        // SAFETY: `p..p+name_len` is readable.
        unsafe {
          record_slim_req_key_ptr(
            p,
            name_len,
            val_start,
            val_len,
            &mut host_info,
            &mut cl_info,
            &mut te_info,
          );
        }
      }
      p = next_p;
    }
    RawStrictOut::partial()
  }

  /// Portable SWAR fused relaxed head parser (Miri / embedded / wasm32).
  ///
  /// # Safety
  ///
  /// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
  /// `spans_ptr` must be valid for `cap` writes.
  pub(super) unsafe fn parse_relaxed_swar<const IS_RESPONSE: bool>(
    start: *const u8,
    len: usize,
    spans_ptr: *mut MaybeUninit<HeaderSpan>,
    cap: usize,
  ) -> RawRelaxedOut {
    // SAFETY: `start` is valid for `len` bytes.
    let end = unsafe { start.add(len) };
    let (mut p, method_len, target_len, is_http10) = if IS_RESPONSE {
      // SAFETY: `start..end` has length `len`.
      if !unsafe { match_http11_200_ok_start_ptr(start, len) } {
        return RawRelaxedOut::fallback();
      }
      // SAFETY: `len >= 17`.
      (unsafe { start.add(17) }, 0usize, 0usize, false)
    } else {
      // SAFETY: `start..end` has length `len`.
      if unsafe { match_get_root_h11_ptr(start, len) } {
        // SAFETY: `len >= 16`.
        (unsafe { start.add(16) }, 3usize, 1usize, false)
      } else {
        if len < 16 {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `len >= 16`.
        let Some((mlen, tstart)) = (unsafe { match_common_method_ptr(start) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tstart <= 7 < 16 <= len`.
        let tptr = unsafe { start.add(tstart) };
        // SAFETY: `tptr < end`.
        if unsafe { *tptr } != b'/' {
          return RawRelaxedOut::fallback();
        }
        // SAFETY: `tptr + 1 <= end`.
        let mut tcur = unsafe { tptr.add(1) };
        while tcur < end {
          // SAFETY: `tcur < end`.
          if (unsafe { *tcur } as i8) <= 0x20 {
            break;
          }
          // SAFETY: `tcur + 1 <= end`.
          tcur = unsafe { tcur.add(1) };
        }
        // SAFETY: `tcur <= end`.
        let Some(http10) = (unsafe { match_http1x_crlf_ptr(tcur, end) }) else {
          return RawRelaxedOut::fallback();
        };
        // SAFETY: `tptr < tcur`.
        let tlen = unsafe { tcur.offset_from_unsigned(tptr) };
        // SAFETY: `tcur + 11 <= end`.
        (unsafe { tcur.add(11) }, mlen, tlen, http10)
      }
    };

    let mut written = 0usize;
    while p < end {
      // SAFETY: `p < end`.
      let first = unsafe { *p };
      if first <= b' ' {
        if first == b'\r' {
          // SAFETY: `p < end`.
          if unsafe { end.offset_from_unsigned(p) } >= 2 {
            // SAFETY: `p + 1 < end`.
            if unsafe { *p.add(1) } == b'\n' {
              // SAFETY: `start <= p` and `p + 2 <= end`.
              let head_end = unsafe { p.offset_from_unsigned(start) }.wrapping_add(2);
              return RawRelaxedOut::done(head_end, written, method_len, target_len, is_http10);
            }
            // SAFETY: `start <= p`.
            return RawRelaxedOut::bare_crlf(unsafe { p.offset_from_unsigned(start) });
          }
          return RawRelaxedOut::partial();
        }
        // SAFETY: `start <= p`.
        let at = unsafe { p.offset_from_unsigned(start) };
        if first == b'\n' {
          return RawRelaxedOut::bare_crlf(at);
        }
        if first == b' ' || first == b'\t' {
          return RawRelaxedOut::obs_fold(at, written == 0, written >= cap);
        }
      }

      // SAFETY: `p < end`, so `p..end` is a valid byte slice.
      let rem_slice = unsafe { core::slice::from_raw_parts(p, end.offset_from_unsigned(p)) };
      let Some(hit_rel) = find_colon_or_eol_swar_fast(rem_slice) else {
        return RawRelaxedOut::partial();
      };
      // SAFETY: `hit_rel < rem_slice.len()`.
      let hit = unsafe { p.add(hit_rel) };
      // SAFETY: `hit < end`.
      let (has_colon, delim_ptr, eol_ptr) = if unsafe { *hit } == b':' {
        // SAFETY: `hit + 1 <= end`, so `after_colon` is a valid byte slice.
        let after_colon =
          unsafe { core::slice::from_raw_parts(hit.add(1), end.offset_from_unsigned(hit.add(1))) };
        let Some(eol_rel) = find_cr_or_lf_swar_fast(after_colon) else {
          return RawRelaxedOut::partial();
        };
        // SAFETY: `hit + 1 + eol_rel < end`.
        (true, hit, unsafe { hit.add(1usize.wrapping_add(eol_rel)) })
      } else {
        (false, end, hit)
      };

      // SAFETY: `start <= eol_ptr < end`.
      let next_p = match unsafe { check_relaxed_line_end_ptr(start, eol_ptr, end) } {
        Ok(np) => np,
        Err(out) => return out,
      };
      if written >= cap {
        // SAFETY: `start <= next_p`.
        return RawRelaxedOut::overflow(unsafe { next_p.offset_from_unsigned(start) });
      }
      if !has_colon {
        // SAFETY: `start <= eol_ptr < next_p`.
        let eol_at = unsafe { eol_ptr.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_NO_COLON, eol_at, next_pos);
      }
      // SAFETY: `p <= delim_ptr < eol_ptr`.
      let name_len = unsafe { delim_ptr.offset_from_unsigned(p) };
      if name_len == 0 {
        // SAFETY: `start <= p < next_p`.
        let ls = unsafe { p.offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_EMPTY_NAME, ls, next_pos);
      }
      // SAFETY: `name_len > 0` implies `delim_ptr > p`.
      let prev = unsafe { *delim_ptr.sub(1) };
      if prev == b' ' || prev == b'\t' {
        // SAFETY: `start <= delim_ptr - 1 < next_p`.
        let ws_at = unsafe { delim_ptr.sub(1).offset_from_unsigned(start) };
        let next_pos = unsafe { next_p.offset_from_unsigned(start) };
        return RawRelaxedOut::line_err(TAG_RELAXED_WS_BEFORE_COLON, ws_at, next_pos);
      }
      // SAFETY: `delim_ptr + 1 <= eol_ptr`.
      let val_ptr = unsafe { skip_ows_ptr(delim_ptr.add(1), eol_ptr) };
      // SAFETY: `val_ptr <= eol_ptr`.
      let val_end = unsafe { trim_trailing_ows_relaxed_ptr(val_ptr, eol_ptr) };
      // SAFETY: `start <= p`.
      let name_start = unsafe { p.offset_from_unsigned(start) };
      // SAFETY: `start <= val_ptr`.
      let val_start = unsafe { val_ptr.offset_from_unsigned(start) };
      // SAFETY: `val_ptr <= val_end`.
      let val_len = unsafe { val_end.offset_from_unsigned(val_ptr) };
      // SAFETY: `written < cap`, so `spans_ptr.add(written)` is writable.
      unsafe {
        spans_ptr
          .add(written)
          .write(MaybeUninit::new(HeaderSpan::from_bounded(
            name_start, name_len, val_start, val_len,
          )));
      }
      written = written.wrapping_add(1);
      p = next_p;
    }
    RawRelaxedOut::partial()
  }

  /// Portable SWAR outbound header slice validator (Miri / embedded / wasm32)
  /// while invoking `visit` on every pair in the same loop.
  pub(super) fn validate_outbound_swar<'a, P: OutboundPair<'a>>(
    pairs: &[P],
    mut visit: impl FnMut(&'a str, &'a [u8]),
  ) -> (Option<MalformedDetail>, usize) {
    let mut fault: Option<MalformedDetail> = None;
    let mut fields_len = 0usize;
    for pair in pairs {
      let name_str = pair.name_str();
      let name = pair.name_bytes();
      let value = pair.value_bytes();
      visit(name_str, value);
      fields_len = fields_len
        .saturating_add(name.len())
        .saturating_add(value.len());
      if fault.is_none() {
        if name.is_empty() {
          fault = Some(MalformedDetail::new(0, "empty field name"));
        } else {
          let ns = name.as_ptr();
          // SAFETY: `ns..ns+name.len()` is readable.
          let ne = unsafe { ns.add(name.len()) };
          // SAFETY: `ns..ne` is readable.
          let bad_name = unsafe { scan_lut_scalar_ptr(ns, ne, &swar::TCHAR_LUT) };
          if bad_name < ne {
            // SAFETY: `ns <= bad_name < ne`.
            let at = unsafe { bad_name.offset_from_unsigned(ns) };
            fault = Some(MalformedDetail::new(at, "field name is not a token"));
          } else if let Err(at) = validate_field_value_swar_fast(value) {
            fault = Some(MalformedDetail::new(at, "control byte in the field value"));
          }
        }
      }
    }
    fields_len = fields_len.saturating_add(pairs.len().saturating_mul(4));
    (fault, fields_len)
  }
}

// ── Top-level SIMD Dispatchers & Safe `pub(crate)` Wrappers ───────────────────

/// Dispatches `origin-form` tail scan (`>= 16 B`) to the active SIMD tier.
///
/// # Safety
///
/// `cur <= end` and `cur..end` must be a valid readable byte range.
#[inline(always)]
unsafe fn scan_origin_fast_simd(cur: *const u8, end: *const u8) -> *const u8 {
  #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
  {
    #[cfg(feature = "std")]
    {
      match simd_x86::x86_tier() {
        simd_x86::TIER_AVX512 => {
          // SAFETY: `x86_tier()` proved `avx512bw,avx512vl,bmi1,bmi2` and caller
          // guarantees `cur..end` is readable.
          return unsafe { simd_x86::scan_origin_avx512(cur, end) };
        }
        simd_x86::TIER_AVX2 => {
          // SAFETY: `x86_tier()` proved `avx2,bmi1,bmi2` and caller guarantees
          // `cur..end` is readable.
          return unsafe { simd_x86::scan_origin_avx2(cur, end) };
        }
        _ => {}
      }
    }
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe { scan_lut_scalar_ptr(cur, end, &swar::ORIGIN_FAST_LUT) }
  }
  #[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(miri)
  ))]
  {
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe { simd_neon::scan_origin_neon(cur, end) }
  }
  #[cfg(any(
    miri,
    not(any(
      all(target_arch = "x86_64", target_feature = "sse2"),
      all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
      )
    ))
  ))]
  {
    // SAFETY: Caller guarantees `cur..end` is readable.
    unsafe { scan_lut_scalar_ptr(cur, end, &swar::ORIGIN_FAST_LUT) }
  }
}

/// Dispatches `reg-name [":" *DIGIT]` validation (`>= 16 B`) to the active SIMD tier.
///
/// # Safety
///
/// `ptr..ptr+len` must lie within readable range `ptr..end`.
#[inline(always)]
unsafe fn validate_simple_host_simd(ptr: *const u8, len: usize, end: *const u8) -> bool {
  #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
  {
    #[cfg(feature = "std")]
    {
      match simd_x86::x86_tier() {
        simd_x86::TIER_AVX512 => {
          // SAFETY: `x86_tier()` proved `avx512bw,avx512vl,bmi1,bmi2` and caller
          // guarantees `ptr..ptr+len` lies in `ptr..end`.
          return unsafe { simd_x86::validate_host_avx512(ptr, len, end) };
        }
        simd_x86::TIER_AVX2 => {
          // SAFETY: `x86_tier()` proved `avx2,bmi1,bmi2` and caller guarantees
          // `ptr..ptr+len` lies in `ptr..end`.
          return unsafe { simd_x86::validate_host_avx2(ptr, len, end) };
        }
        _ => {}
      }
    }
    let _ = end;
    // SAFETY: Caller guarantees `ptr..ptr+len` is readable.
    unsafe { validate_simple_host_scalar(ptr, len) }
  }
  #[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(miri)
  ))]
  {
    // SAFETY: Caller guarantees `ptr..ptr+len` lies in `ptr..end`.
    unsafe { simd_neon::validate_host_neon(ptr, len, end) }
  }
  #[cfg(any(
    miri,
    not(any(
      all(target_arch = "x86_64", target_feature = "sse2"),
      all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
      )
    ))
  ))]
  {
    let _ = end;
    // SAFETY: Caller guarantees `ptr..ptr+len` is readable.
    unsafe { validate_simple_host_scalar(ptr, len) }
  }
}

/// Dispatches outbound header slice validation to the active SIMD tier while
/// invoking `visit` on every pair in the same loop.
#[inline(always)]
fn validate_outbound_slice_dispatch<'a, P: OutboundPair<'a>>(
  pairs: &[P],
  visit: impl FnMut(&'a str, &'a [u8]),
) -> (Option<MalformedDetail>, usize) {
  #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
  {
    #[cfg(feature = "std")]
    {
      match simd_x86::x86_tier() {
        simd_x86::TIER_AVX512 => {
          // SAFETY: `x86_tier()` proved `avx512bw,avx512vl,bmi1,bmi2`.
          return unsafe { simd_x86::validate_outbound_avx512(pairs, visit) };
        }
        simd_x86::TIER_AVX2 => {
          // SAFETY: `x86_tier()` proved `avx2,bmi1,bmi2`.
          return unsafe { simd_x86::validate_outbound_avx2(pairs, visit) };
        }
        _ => {}
      }
    }
    // SAFETY: `target_feature = "sse2"` is guaranteed by the enclosing `cfg`.
    unsafe { simd_x86::validate_outbound_sse2(pairs, visit) }
  }
  #[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(miri)
  ))]
  {
    // SAFETY: `target_feature = "neon"` is guaranteed by the enclosing `cfg`.
    unsafe { simd_neon::validate_outbound_neon(pairs, visit) }
  }
  #[cfg(any(
    miri,
    not(any(
      all(target_arch = "x86_64", target_feature = "sse2"),
      all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
      )
    ))
  ))]
  {
    simd_swar::validate_outbound_swar(pairs, visit)
  }
}

/// Dispatches fused strict head parsing to the active SIMD/SWAR kernel.
///
/// # Safety
///
/// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads,
/// `spans_ptr` must be valid for `cap` writes, and `cold_keys_out` must be
/// valid for one write.
#[inline(always)]
unsafe fn dispatch_strict_kernel<const IS_RESPONSE: bool>(
  start: *const u8,
  len: usize,
  spans_ptr: *mut MaybeUninit<HeaderSpan>,
  cap: usize,
  req_method_head: bool,
  cold_keys_out: *mut SlimKeys,
) -> RawStrictOut {
  #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
  {
    #[cfg(feature = "std")]
    {
      match simd_x86::x86_tier() {
        simd_x86::TIER_AVX512 => {
          // SAFETY: `x86_tier()` proved `avx512bw,avx512vl,bmi1,bmi2`; caller
          // guarantees pointer validity.
          return unsafe {
            simd_x86::parse_strict_avx512::<IS_RESPONSE>(
              start,
              len,
              spans_ptr,
              cap,
              req_method_head,
              cold_keys_out,
            )
          };
        }
        simd_x86::TIER_AVX2 => {
          // SAFETY: `x86_tier()` proved `avx2,bmi1,bmi2`; caller guarantees
          // pointer validity.
          return unsafe {
            simd_x86::parse_strict_avx2::<IS_RESPONSE>(
              start,
              len,
              spans_ptr,
              cap,
              req_method_head,
              cold_keys_out,
            )
          };
        }
        _ => {}
      }
    }
    // SAFETY: Caller guarantees pointer validity.
    unsafe {
      simd_x86::parse_strict_sse2::<IS_RESPONSE>(
        start,
        len,
        spans_ptr,
        cap,
        req_method_head,
        cold_keys_out,
      )
    }
  }
  #[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(miri)
  ))]
  {
    // SAFETY: Caller guarantees pointer validity.
    unsafe {
      simd_neon::parse_strict_neon::<IS_RESPONSE>(
        start,
        len,
        spans_ptr,
        cap,
        req_method_head,
        cold_keys_out,
      )
    }
  }
  #[cfg(any(
    miri,
    not(any(
      all(target_arch = "x86_64", target_feature = "sse2"),
      all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
      )
    ))
  ))]
  {
    // SAFETY: Caller guarantees pointer validity.
    unsafe {
      simd_swar::parse_strict_swar::<IS_RESPONSE>(
        start,
        len,
        spans_ptr,
        cap,
        req_method_head,
        cold_keys_out,
      )
    }
  }
}

/// Dispatches fused relaxed head parsing to the active SIMD/SWAR kernel.
///
/// # Safety
///
/// `start` must be valid for `len <= MAX_SLOT_HEAD_BYTES` byte reads and
/// `spans_ptr` must be valid for `cap` writes.
#[inline(always)]
unsafe fn dispatch_relaxed_kernel<const IS_RESPONSE: bool>(
  start: *const u8,
  len: usize,
  spans_ptr: *mut MaybeUninit<HeaderSpan>,
  cap: usize,
) -> RawRelaxedOut {
  #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
  {
    #[cfg(feature = "std")]
    {
      match simd_x86::x86_tier() {
        simd_x86::TIER_AVX512 => {
          // SAFETY: `x86_tier()` proved `avx512bw,avx512vl,bmi1,bmi2`; caller
          // guarantees pointer validity.
          return unsafe {
            simd_x86::parse_relaxed_avx512::<IS_RESPONSE>(start, len, spans_ptr, cap)
          };
        }
        simd_x86::TIER_AVX2 => {
          // SAFETY: `x86_tier()` proved `avx2,bmi1,bmi2`; caller guarantees
          // pointer validity.
          return unsafe {
            simd_x86::parse_relaxed_avx2::<IS_RESPONSE>(start, len, spans_ptr, cap)
          };
        }
        _ => {}
      }
    }
    // SAFETY: Caller guarantees pointer validity.
    unsafe { simd_x86::parse_relaxed_sse2::<IS_RESPONSE>(start, len, spans_ptr, cap) }
  }
  #[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(miri)
  ))]
  {
    // SAFETY: Caller guarantees pointer validity.
    unsafe { simd_neon::parse_relaxed_neon::<IS_RESPONSE>(start, len, spans_ptr, cap) }
  }
  #[cfg(any(
    miri,
    not(any(
      all(target_arch = "x86_64", target_feature = "sse2"),
      all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
      )
    ))
  ))]
  {
    // SAFETY: Caller guarantees pointer validity.
    unsafe { simd_swar::parse_relaxed_swar::<IS_RESPONSE>(start, len, spans_ptr, cap) }
  }
}

/// Reconstructs a validated ASCII `RequestLine` from offsets proved by a fused
/// SIMD kernel.
///
/// # Safety
///
/// `block[..method_len]` and `block[method_len + 1..method_len + 1 + target_len]`
/// must be in bounds and pure ASCII (`< 0x80`).
#[inline(always)]
unsafe fn request_line_from_fused(
  block: &[u8],
  method_len: usize,
  target_len: usize,
  is_http10: bool,
) -> RequestLine<'_> {
  let target_start = method_len.wrapping_add(1);
  let target_end = target_start.wrapping_add(target_len);
  // SAFETY: Caller guarantees both slices are in bounds of `block` and pure ASCII.
  let method = unsafe { core::str::from_utf8_unchecked(block.get_unchecked(..method_len)) };
  // SAFETY: Caller guarantees `target_start..target_end` is in bounds and pure ASCII.
  let path_and_query =
    unsafe { core::str::from_utf8_unchecked(block.get_unchecked(target_start..target_end)) };
  RequestLine {
    method,
    target: Target::Origin { path_and_query },
    version: if is_http10 {
      Version::Http10
    } else {
      Version::Http11
    },
  }
}

/// Fused single-pass SIMD strict request-head parser into `storage`.
///
/// Transactional: leaves `storage.len == 0` on every non-`Done` outcome and
/// commits `storage.len = written` only after inline syntax + semantic
/// validation succeeds.
#[inline]
pub(crate) fn parse_stateless_strict_request_fused<'a, 's, const N: usize>(
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> FusedStrictRequest<'a, 's, N> {
  storage.clear();
  let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
  let cap = max_headers.min(N).min(MAX_SLOT_HEAD_BYTES);
  let mut cold_keys = MaybeUninit::<SlimKeys>::uninit();

  // SAFETY: `region.as_ptr()` is valid for `limit <= region.len()` bytes,
  // `storage.spans.as_mut_ptr()` is valid for `cap <= N` writes, and
  // `&mut cold_keys` is valid for one write.
  let raw = unsafe {
    dispatch_strict_kernel::<false>(
      region.as_ptr(),
      limit,
      storage.spans.as_mut_ptr(),
      cap,
      false,
      cold_keys.as_mut_ptr(),
    )
  };

  match raw.tag() {
    TAG_STRICT_DONE => {
      let head_end = raw.pos();
      let written = raw.written();
      let method_len = raw.method_len();
      let target_len = raw.target_len();
      let is_http10 = raw.flag();
      // SAFETY: The kernel proved `head_end <= limit <= region.len()`,
      // `written <= cap <= N`, every span in `0..written` lies within
      // `0..head_end`, and both method and target slices are pure ASCII.
      let block = unsafe { region.get_unchecked(..head_end) };
      // SAFETY: Kernel proved method and target slices are in bounds and ASCII.
      let request_line =
        unsafe { request_line_from_fused(block, method_len, target_len, is_http10) };
      storage.len = written;
      let fields = BoundSpans {
        head: block,
        spans: storage.as_slice(),
      };
      FusedStrictRequest::Done {
        consumed: head_end,
        request_line,
        fields,
      }
    }
    TAG_STRICT_NEEDS_VALIDATE => {
      let head_end = raw.pos();
      let written = raw.written();
      let method_len = raw.method_len();
      let target_len = raw.target_len();
      let is_http10 = raw.flag();
      let start_line_end = method_len.wrapping_add(target_len).wrapping_add(12);
      // SAFETY: Kernel proved `head_end <= limit <= region.len()`.
      let block = unsafe { region.get_unchecked(..head_end) };
      // SAFETY: Kernel proved method and target slices are in bounds and ASCII.
      let request_line =
        unsafe { request_line_from_fused(block, method_len, target_len, is_http10) };
      // SAFETY: Kernel always writes `cold_keys` before returning `TAG_STRICT_NEEDS_VALIDATE`.
      let key = unsafe { cold_keys.assume_init() }.into_key_fields();
      FusedStrictRequest::NeedsValidate {
        finished: FinishedHead {
          block,
          storage,
          written,
        },
        start_line_end,
        request_line,
        key,
      }
    }
    TAG_STRICT_PARTIAL => FusedStrictRequest::Partial,
    TAG_STRICT_BARE_CRLF => FusedStrictRequest::BareCrLf(raw.pos()),
    TAG_STRICT_OVERFLOW => FusedStrictRequest::Overflow { at: raw.pos() },
    TAG_STRICT_VALUE_CONTROL => FusedStrictRequest::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::ValueControl,
      first: raw.flag(),
    },
    TAG_STRICT_NAME_INVALID_START => FusedStrictRequest::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::NameInvalid {
        at_line_start: true,
      },
      first: raw.flag(),
    },
    TAG_STRICT_NAME_INVALID_MID => FusedStrictRequest::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::NameInvalid {
        at_line_start: false,
      },
      first: raw.flag(),
    },
    _ => FusedStrictRequest::Fallback(storage),
  }
}

/// Fused single-pass SIMD strict `HTTP/1.1 200 OK` response-head parser into
/// `storage` (for `ResponseContext::Ordinary` and `ResponseContext::Head`).
#[inline]
pub(crate) fn parse_stateless_strict_response_fused<'a, 's, const N: usize>(
  input: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
  req_method_head: bool,
) -> FusedStrictResponse<'a, 's, N> {
  storage.clear();
  let limit = input.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
  let cap = max_headers.min(N).min(MAX_SLOT_HEAD_BYTES);
  let mut cold_keys = MaybeUninit::<SlimKeys>::uninit();

  // SAFETY: `input.as_ptr()` is valid for `limit <= input.len()` bytes,
  // `storage.spans.as_mut_ptr()` is valid for `cap <= N` writes, and
  // `&mut cold_keys` is valid for one write.
  let raw = unsafe {
    dispatch_strict_kernel::<true>(
      input.as_ptr(),
      limit,
      storage.spans.as_mut_ptr(),
      cap,
      req_method_head,
      cold_keys.as_mut_ptr(),
    )
  };

  match raw.tag() {
    TAG_STRICT_DONE => {
      let head_end = raw.pos();
      let written = raw.written();
      // SAFETY: Kernel matched `HTTP/1.1 200 OK\r\n` (`head_end >= 19 <= limit <= input.len()`).
      let block = unsafe { input.get_unchecked(..head_end) };
      // SAFETY: Bytes `13..15` are `b"OK"`, within `0..17 <= head_end`.
      let reason = unsafe { block.get_unchecked(13..15) };
      let status_line = StatusLine {
        version: Version::Http11,
        code: 200,
        reason,
      };
      storage.len = written;
      let fields = BoundSpans {
        head: block,
        spans: storage.as_slice(),
      };
      FusedStrictResponse::Done {
        consumed: head_end,
        status_line,
        fields,
      }
    }
    TAG_STRICT_NEEDS_VALIDATE => {
      let head_end = raw.pos();
      let written = raw.written();
      // SAFETY: Kernel matched `HTTP/1.1 200 OK\r\n` (`head_end <= limit <= input.len()`).
      let block = unsafe { input.get_unchecked(..head_end) };
      // SAFETY: Bytes `13..15` are `b"OK"`.
      let reason = unsafe { block.get_unchecked(13..15) };
      let status_line = StatusLine {
        version: Version::Http11,
        code: 200,
        reason,
      };
      // SAFETY: Kernel always writes `cold_keys` before returning `TAG_STRICT_NEEDS_VALIDATE`.
      let key = unsafe { cold_keys.assume_init() }.into_key_fields();
      FusedStrictResponse::NeedsValidate {
        finished: FinishedHead {
          block,
          storage,
          written,
        },
        status_line,
        key,
      }
    }
    TAG_STRICT_PARTIAL => FusedStrictResponse::Partial,
    TAG_STRICT_BARE_CRLF => FusedStrictResponse::BareCrLf(raw.pos()),
    TAG_STRICT_OVERFLOW => FusedStrictResponse::Overflow { at: raw.pos() },
    TAG_STRICT_VALUE_CONTROL => FusedStrictResponse::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::ValueControl,
      first: raw.flag(),
    },
    TAG_STRICT_NAME_INVALID_START => FusedStrictResponse::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::NameInvalid {
        at_line_start: true,
      },
      first: raw.flag(),
    },
    TAG_STRICT_NAME_INVALID_MID => FusedStrictResponse::StrictErr {
      stop_at: raw.pos(),
      stop_kind: StrictStopKind::NameInvalid {
        at_line_start: false,
      },
      first: raw.flag(),
    },
    _ => FusedStrictResponse::Fallback(storage),
  }
}

/// Fused single-pass SIMD relaxed request-head parser into `storage`.
#[inline]
pub(crate) fn parse_stateless_relaxed_request_fused<'a, 's, const N: usize>(
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> FusedRelaxedRequest<'a, 's, N> {
  storage.clear();
  let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
  let cap = max_headers.min(N).min(MAX_SLOT_HEAD_BYTES);

  // SAFETY: `region.as_ptr()` is valid for `limit <= region.len()` bytes and
  // `storage.spans.as_mut_ptr()` is valid for `cap <= N` writes.
  let raw = unsafe {
    dispatch_relaxed_kernel::<false>(region.as_ptr(), limit, storage.spans.as_mut_ptr(), cap)
  };

  match raw.tag() {
    TAG_RELAXED_DONE => {
      let head_end = raw.pos0();
      let written = raw.pos1();
      let method_len = raw.method_len();
      let target_len = raw.target_len();
      let is_http10 = raw.flag0();
      // SAFETY: Kernel proved `head_end <= limit <= region.len()`, `written <= cap <= N`,
      // every span in `0..written` lies within `0..head_end`, and method + target are ASCII.
      let block = unsafe { region.get_unchecked(..head_end) };
      // SAFETY: Kernel proved method and target slices are in bounds and ASCII.
      let request_line =
        unsafe { request_line_from_fused(block, method_len, target_len, is_http10) };
      storage.len = written;
      let fields = BoundSpans {
        head: block,
        spans: storage.as_slice(),
      };
      FusedRelaxedRequest::Done {
        consumed: head_end,
        request_line,
        fields,
      }
    }
    TAG_RELAXED_PARTIAL => FusedRelaxedRequest::Partial,
    TAG_RELAXED_BARE_CRLF => FusedRelaxedRequest::BareCrLf(raw.pos0()),
    TAG_RELAXED_OBS_FOLD => FusedRelaxedRequest::ObsFold {
      at: raw.pos0(),
      first: raw.flag0(),
      overflow: raw.flag1(),
    },
    TAG_RELAXED_OVERFLOW => FusedRelaxedRequest::Overflow {
      next_pos: raw.pos0(),
    },
    TAG_RELAXED_NO_COLON => FusedRelaxedRequest::NoColon {
      line_end_at: raw.pos0(),
      next_pos: raw.pos1(),
    },
    TAG_RELAXED_EMPTY_NAME => FusedRelaxedRequest::EmptyName {
      line_start: raw.pos0(),
      next_pos: raw.pos1(),
    },
    TAG_RELAXED_WS_BEFORE_COLON => FusedRelaxedRequest::WhitespaceBeforeColon {
      ws_at: raw.pos0(),
      next_pos: raw.pos1(),
    },
    _ => FusedRelaxedRequest::Fallback(storage),
  }
}

/// Fused single-pass SIMD relaxed `HTTP/1.1 200 OK` response-head parser into
/// `storage`.
#[inline]
pub(crate) fn parse_stateless_relaxed_response_fused<'a, 's, const N: usize>(
  input: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> FusedRelaxedResponse<'a, 's, N> {
  storage.clear();
  let limit = input.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
  let cap = max_headers.min(N).min(MAX_SLOT_HEAD_BYTES);

  // SAFETY: `input.as_ptr()` is valid for `limit <= input.len()` bytes and
  // `storage.spans.as_mut_ptr()` is valid for `cap <= N` writes.
  let raw = unsafe {
    dispatch_relaxed_kernel::<true>(input.as_ptr(), limit, storage.spans.as_mut_ptr(), cap)
  };

  match raw.tag() {
    TAG_RELAXED_DONE => {
      let head_end = raw.pos0();
      let written = raw.pos1();
      // SAFETY: Kernel matched `HTTP/1.1 200 OK\r\n` (`head_end <= limit <= input.len()`).
      let block = unsafe { input.get_unchecked(..head_end) };
      // SAFETY: Bytes `13..15` are `b"OK"`.
      let reason = unsafe { block.get_unchecked(13..15) };
      let status_line = StatusLine {
        version: Version::Http11,
        code: 200,
        reason,
      };
      storage.len = written;
      let fields = BoundSpans {
        head: block,
        spans: storage.as_slice(),
      };
      FusedRelaxedResponse::Done {
        consumed: head_end,
        status_line,
        fields,
      }
    }
    TAG_RELAXED_PARTIAL => FusedRelaxedResponse::Partial,
    TAG_RELAXED_BARE_CRLF => FusedRelaxedResponse::BareCrLf(raw.pos0()),
    TAG_RELAXED_OBS_FOLD => FusedRelaxedResponse::ObsFold {
      at: raw.pos0(),
      first: raw.flag0(),
      overflow: raw.flag1(),
    },
    TAG_RELAXED_OVERFLOW => FusedRelaxedResponse::Overflow {
      next_pos: raw.pos0(),
    },
    TAG_RELAXED_NO_COLON => FusedRelaxedResponse::NoColon {
      line_end_at: raw.pos0(),
      next_pos: raw.pos1(),
    },
    TAG_RELAXED_EMPTY_NAME => FusedRelaxedResponse::EmptyName {
      line_start: raw.pos0(),
      next_pos: raw.pos1(),
    },
    TAG_RELAXED_WS_BEFORE_COLON => FusedRelaxedResponse::WhitespaceBeforeColon {
      ws_at: raw.pos0(),
      next_pos: raw.pos1(),
    },
    _ => FusedRelaxedResponse::Fallback(storage),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn span_storage_new_clone_and_zero_cap_never_read_uninit() {
    let mut storage = SpanStorage::<8>::new();
    assert_eq!(storage.len(), 0);
    assert!(storage.as_slice().is_empty());
    let empty_clone = storage.clone();
    assert_eq!(empty_clone.len(), 0);

    // Populate 2 of 8 slots via RelaxedSpanWriter, clone, and verify only the
    // initialized prefix is observable (exercised under MSan, Valgrind, and Miri).
    let head = b"GET / HTTP/1.1\r\nHost: a.example\r\nX-Tag: \tone \r\n\r\n";
    let mut writer = RelaxedSpanWriter::new(&mut storage, head, head.len(), 16, 8);
    assert!(!writer.is_full());
    assert_eq!(writer.peek(), Some(b'H'));
    assert_eq!(writer.remaining_capped(4), b"Host");
    assert_eq!(writer.remaining_capped(1024), &head[16..]);
    assert!(matches!(
      writer.step_relaxed_short_line(15, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    assert!(matches!(
      writer.step_relaxed_short_line(12, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    assert_eq!(writer.written(), 2);
    let Ok(finished) = writer.finish_if_empty_line() else {
      panic!("expected empty line");
    };
    assert_eq!(finished.block(), head);
    let bound = finished.commit();
    assert_eq!(bound.len(), 2);
    assert_eq!(bound.get(0).unwrap().name_bytes(), b"Host");
    assert_eq!(bound.get(0).unwrap().value(), b"a.example");
    assert_eq!(bound.get(1).unwrap().name_bytes(), b"X-Tag");
    assert_eq!(bound.get(1).unwrap().value(), b"one");
    assert_eq!(bound.get(2), None);

    let cloned = storage.clone();
    assert_eq!(cloned.len(), 2);
    assert_eq!(cloned.as_slice(), storage.as_slice());

    // Zero-capacity storage is sound across new, clone, clear, and write attempt.
    let mut zero = SpanStorage::<0>::new();
    let zero_clone = zero.clone();
    assert_eq!(zero_clone.len(), 0);
    {
      let mut zw = RelaxedSpanWriter::new(&mut zero, head, head.len(), 16, 8);
      assert!(zw.is_full());
      assert!(matches!(
        zw.step_relaxed_short_line(15, |b| find_byte_swar_fast(b, b':')),
        RelaxedStep::Overflow { next_pos: 33 }
      ));
    }
    assert_eq!(zero.len(), 0);
  }

  #[test]
  fn unfinished_head_rolls_back_storage_transactionally() {
    let mut storage = SpanStorage::<4>::new();
    let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    {
      let mut writer = RelaxedSpanWriter::new(&mut storage, head, head.len(), 16, 4);
      assert!(matches!(
        writer.step_relaxed_short_line(7, |b| find_byte_swar_fast(b, b':')),
        RelaxedStep::Ok
      ));
      let Ok(finished) = writer.finish_if_empty_line() else {
        panic!("expected empty line");
      };
      assert_eq!(finished.as_bound_spans().len(), 1);
      // Leaving scope without `commit` leaves `storage.len() == 0`.
    }
    assert_eq!(storage.len(), 0);
  }

  #[test]
  fn step_strict_line_distinguishes_partial_from_invalid_in_one_pass() {
    fn run_step(buf: &[u8]) -> (bool, usize, StrictStopKind) {
      struct Step<'a>(&'a [u8]);
      impl swar::WithScan for Step<'_> {
        type Output = (bool, usize, StrictStopKind);

        fn call<S: swar::Scan>(self, scan: S) -> Self::Output {
          let mut cur = BoundedCursor::new(self.0, self.0.len(), 0);
          let ok = cur.step_strict_windowed_line(scan).is_some();
          (ok, cur.pos(), cur.stop_kind())
        }
      }
      swar::dispatch(Step(buf))
    }

    // Valid incomplete lines must record `StrictStopKind::Partial` and advance
    // cursor to end without re-scanning.
    for partial in [
      b"Host".as_slice(),
      b"Host\r",
      b"Host:",
      b"Host:   ",
      b"Host: example.com",
      b"Host: example.com\r",
    ] {
      let (ok, pos, kind) = run_step(partial);
      assert!(!ok, "expected None for {partial:?}");
      assert_eq!(pos, partial.len(), "expected pos==len for {partial:?}");
      assert_eq!(kind, StrictStopKind::Partial, "{partial:?}");
    }

    // Syntax violations, bare CR/LF, and value CTL/DEL report their exact stop
    // offset and classification without rewinding to line start.
    for (invalid, expected_pos, expected_kind) in [
      (
        b": empty\r\n".as_slice(),
        0,
        StrictStopKind::NameInvalid {
          at_line_start: true,
        },
      ),
      (
        b" Host: a\r\n",
        0,
        StrictStopKind::NameInvalid {
          at_line_start: true,
        },
      ),
      (
        b"Host : a\r\n",
        4,
        StrictStopKind::NameInvalid {
          at_line_start: false,
        },
      ),
      (b"Host: a\n", 7, StrictStopKind::BareCrLf),
      (b"Host: a\rX", 7, StrictStopKind::BareCrLf),
      (b"Host: a\x00b\r\n", 7, StrictStopKind::ValueControl),
      (
        b"Host\r\n",
        4,
        StrictStopKind::NameInvalid {
          at_line_start: false,
        },
      ),
      (b"Host\n", 4, StrictStopKind::BareCrLf),
      (b"Host\rX", 4, StrictStopKind::BareCrLf),
    ] {
      let (ok, pos, kind) = run_step(invalid);
      assert!(!ok, "expected None for {invalid:?}");
      assert_eq!(pos, expected_pos, "{invalid:?}");
      assert_eq!(kind, expected_kind, "{invalid:?}");
    }

    // Long strict value (> 256 B) with 4,096 spaces followed by DEL / bare LF /
    // bare CR preserves the exact offending offset and category in one pass
    // (fixed stack array so this test runs on bare no_std tiers as well).
    const BAD_AT: usize = 4 + 4096;
    let mut long_buf = [b' '; BAD_AT + 3];
    long_buf[..4].copy_from_slice(b"X: a");
    long_buf[BAD_AT] = 0x7F;
    long_buf[BAD_AT + 1] = b'\r';
    long_buf[BAD_AT + 2] = b'\n';
    assert_eq!(
      run_step(&long_buf),
      (false, BAD_AT, StrictStopKind::ValueControl)
    );

    long_buf[BAD_AT] = b'\n';
    assert_eq!(
      run_step(&long_buf),
      (false, BAD_AT, StrictStopKind::BareCrLf)
    );

    long_buf[BAD_AT] = b'\r';
    long_buf[BAD_AT + 1] = b'X';
    assert_eq!(
      run_step(&long_buf),
      (false, BAD_AT, StrictStopKind::BareCrLf)
    );

    // Long valid value across 2048/2049/4096 boundary trims trailing OWS accurately.
    let mut pad_buf = [b' '; 4 + 4096 + 2];
    pad_buf[..4].copy_from_slice(b"X: a");
    for pad in [255usize, 2046, 2047, 2048, 2049, 4096] {
      let total = 4 + pad + 2;
      pad_buf[4..4 + pad].fill(b' ');
      pad_buf[4 + pad] = b'\r';
      pad_buf[4 + pad + 1] = b'\n';
      struct Check<'a>(&'a [u8]);
      impl swar::WithScan for Check<'_> {
        type Output = (usize, usize);

        fn call<S: swar::Scan>(self, scan: S) -> Self::Output {
          let mut cur = BoundedCursor::new(self.0, self.0.len(), 0);
          let f = cur.step_strict_windowed_line(scan).expect("valid field");
          (f.value.len(), cur.pos())
        }
      }
      assert_eq!(
        swar::dispatch(Check(&pad_buf[..total])),
        (1, total),
        "pad={pad}"
      );
    }

    // `finish_strict_long_value` is consume-once and rejects bogus `Scan`
    // implementations (e.g. `skip_ows` returning `< off`) without panicking,
    // rewinding `pos`, or forming out-of-bounds spans.
    #[derive(Copy, Clone)]
    struct BogusScan;
    impl swar::Scan for BogusScan {
      fn find_byte(self, _bytes: &[u8], _needle: u8) -> Option<usize> {
        Some(usize::MAX)
      }
      fn find_colon_or_eol(self, _bytes: &[u8]) -> Option<usize> {
        Some(usize::MAX)
      }
      fn find_cr_or_lf(self, _bytes: &[u8]) -> Option<usize> {
        Some(usize::MAX)
      }
      fn skip_tchar(self, bytes: &[u8]) -> usize {
        first_non_token_byte(bytes).unwrap_or(bytes.len())
      }
      fn skip_field_content(self, bytes: &[u8]) -> usize {
        bytes.len()
      }
      fn skip_field_content_long(self, bytes: &[u8]) -> usize {
        bytes.len()
      }
      fn validate_field_value(self, _bytes: &[u8]) -> Result<(), usize> {
        Ok(())
      }
      fn first_non_token_byte(self, bytes: &[u8]) -> Option<usize> {
        first_non_token_byte(bytes)
      }
      fn token_end_fast(self, _bytes: &[u8], _at: usize) -> Option<usize> {
        None
      }
      fn skip_ows(self, _bytes: &[u8], _at: usize) -> usize {
        // Deliberately violates `skip_ows >= at`.
        0
      }
    }

    let mut bogus_long = [b' '; 4 + 2100 + 2];
    bogus_long[..4].copy_from_slice(b"X: a");
    bogus_long[4 + 2100..].copy_from_slice(b"\r\n");
    let mut storage = SpanStorage::<4>::new();
    let mut w = HeadSpanWriter::new(&mut storage, &bogus_long, bogus_long.len(), 0, 4);
    assert!(w.step_strict_short_line(BogusScan).is_none());
    assert!(w.is_long_value_stop());
    assert!(w.finish_strict_long_value(BogusScan).is_none());
    assert!(w.is_partial_stop());
    assert_eq!(w.pos(), bogus_long.len());
    assert_eq!(w.written(), 0);
    // Replay after consumption must also return None.
    assert!(w.finish_strict_long_value(BogusScan).is_none());

    // Bogus `cr == usize::MAX` safely returns Partial, and bogus `find_colon`
    // returning `Some(usize::MAX)` safely returns NoColon.
    let mut rw = RelaxedSpanWriter::new(&mut storage, b"Host: a\r\n", 9, 0, 4);
    assert!(matches!(
      rw.step_relaxed_short_line(usize::MAX, |_| Some(0)),
      RelaxedStep::Partial
    ));
    assert!(matches!(
      rw.step_relaxed_short_line(7, |_| Some(usize::MAX)),
      RelaxedStep::NoColon {
        line_end_at: 7,
        next_pos: 9
      }
    ));
  }

  #[test]
  fn step_relaxed_line_preserves_precedence_in_single_pass() {
    fn step_short(buf: &[u8], cap: usize) -> RelaxedStep {
      let mut storage = SpanStorage::<4>::new();
      let mut w = RelaxedSpanWriter::new(&mut storage, buf, buf.len(), 0, cap);
      let Some(cr) = find_cr_or_lf_swar_fast(buf) else {
        return RelaxedStep::Partial;
      };
      w.step_relaxed_short_line(cr, |b| find_byte_swar_fast(b, b':'))
    }
    fn step_resolved(buf: &[u8], cap: usize) -> RelaxedStep {
      let mut storage = SpanStorage::<4>::new();
      let mut w = RelaxedSpanWriter::new(&mut storage, buf, buf.len(), 0, cap);
      let Some(cr) = find_cr_or_lf_swar_fast(buf) else {
        return RelaxedStep::Partial;
      };
      let colon = find_byte_swar_fast(&buf[..cr], b':');
      let (val_start, val_len) = match colon {
        Some(c) => {
          let (lead, len) = trim_ows_range(&buf[c + 1..cr]);
          (c + 1 + lead, len)
        }
        None => (0, 0),
      };
      w.step_relaxed_resolved(cr, colon, val_start, val_len)
    }

    // Partial cases before and after `:`.
    for partial in [
      b"Host".as_slice(),
      b"Host\r",
      b"Host:",
      b"Host: value",
      b"Host: value\r",
    ] {
      assert!(
        matches!(step_short(partial, 4), RelaxedStep::Partial),
        "{partial:?}"
      );
      assert!(
        matches!(step_resolved(partial, 4), RelaxedStep::Partial),
        "{partial:?}"
      );
    }

    // Bare CR/LF outranks NoColon, EmptyName, WhitespaceBeforeColon, and Overflow.
    assert!(matches!(step_short(b"NoColon\n", 0), RelaxedStep::Bare(7)));
    assert!(matches!(
      step_resolved(b"NoColon\n", 0),
      RelaxedStep::Bare(7)
    ));
    assert!(matches!(step_short(b"NoColon\rX", 0), RelaxedStep::Bare(7)));
    assert!(matches!(step_short(b": val\n", 0), RelaxedStep::Bare(5)));
    assert!(matches!(
      step_short(b"Host : val\rX", 0),
      RelaxedStep::Bare(10)
    ));

    // Overflow outranks NoColon, EmptyName, and WhitespaceBeforeColon.
    assert!(matches!(
      step_short(b"NoColon\r\n", 0),
      RelaxedStep::Overflow { next_pos: 9 }
    ));
    assert!(matches!(
      step_resolved(b"NoColon\r\n", 0),
      RelaxedStep::Overflow { next_pos: 9 }
    ));
    assert!(matches!(
      step_short(b": val\r\n", 0),
      RelaxedStep::Overflow { next_pos: 7 }
    ));
    assert!(matches!(
      step_short(b"Host : val\r\n", 0),
      RelaxedStep::Overflow { next_pos: 12 }
    ));

    // Exact syntax error offsets when capacity remains.
    assert!(matches!(
      step_short(b"NoColon\r\n", 4),
      RelaxedStep::NoColon {
        line_end_at: 7,
        next_pos: 9
      }
    ));
    assert!(matches!(
      step_resolved(b"NoColon\r\n", 4),
      RelaxedStep::NoColon {
        line_end_at: 7,
        next_pos: 9
      }
    ));
    assert!(matches!(
      step_short(b": val\r\n", 4),
      RelaxedStep::EmptyName {
        line_start: 0,
        next_pos: 7
      }
    ));
    assert!(matches!(
      step_short(b"Host : val\r\n", 4),
      RelaxedStep::WhitespaceBeforeColon {
        ws_at: 4,
        next_pos: 12
      }
    ));
    assert!(matches!(
      step_resolved(b"Host\t: val\r\n", 4),
      RelaxedStep::WhitespaceBeforeColon {
        ws_at: 4,
        next_pos: 12
      }
    ));
  }

  #[test]
  fn overlapping_tail_swar_matches_scalar_across_lengths_0_to_40() {
    for len in 0..=40 {
      let mut buf = [b'a'; 40];
      assert_eq!(find_byte_swar_fast(&buf[..len], b':'), None);
      assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), None);
      assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), None);
      assert_eq!(validate_field_value_swar_fast(&buf[..len]), Ok(()));

      for pos in 0..len {
        buf[..len].fill(b'a');
        buf[pos] = b':';
        assert_eq!(find_byte_swar_fast(&buf[..len], b':'), Some(pos));
        assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), Some(pos));
        if pos + 1 < len {
          buf[pos + 1] = b'\r';
          assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), Some(pos));
        }

        buf[..len].fill(b'a');
        buf[pos] = b'\r';
        assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), Some(pos));
        assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), Some(pos));
        if pos + 1 < len {
          buf[pos + 1] = b':';
          assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), Some(pos));
        }

        buf[..len].fill(b'a');
        buf[pos] = b'\n';
        assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), Some(pos));
        assert_eq!(find_colon_or_eol_swar_fast(&buf[..len]), Some(pos));

        // HTAB passes while CTL/DEL fails at exact offset, including when HTAB
        // sits in the overlapping tail prefix ahead of a later CTL.
        buf[..len].fill(b'a');
        if pos > 0 {
          buf[pos - 1] = b'\t';
        }
        buf[pos] = 0x00;
        assert_eq!(validate_field_value_swar_fast(&buf[..len]), Err(pos));

        buf[pos] = 0x7F;
        assert_eq!(validate_field_value_swar_fast(&buf[..len]), Err(pos));

        buf[pos] = b'\t';
        assert_eq!(validate_field_value_swar_fast(&buf[..len]), Ok(()));
      }
    }
  }

  #[test]
  fn ascii_str_and_relaxed_origin_helpers_cover_edges() {
    assert_eq!(
      match_get_root_h11_body(b"GET / HTTP/1.1"),
      Some(("GET", "/"))
    );
    assert_eq!(
      match_http11_200_ok_body(b"HTTP/1.1 200 OK"),
      Some(b"OK".as_slice())
    );
    assert_eq!(
      match_root_h11_or_h10(b"/ HTTP/1.1"),
      Some(("/", Version::Http11))
    );
    assert_eq!(
      match_root_h11_or_h10(b"/ HTTP/1.0"),
      Some(("/", Version::Http10))
    );
    assert_eq!(match_root_h11_or_h10(b"/ HTTP/1.2"), None);

    // `scan_strict_origin_fast` reports exact stop offsets and preserves valid
    // ASCII origin prefixes for escapes, spaces, non-ASCII, and non-origin forms.
    assert!(matches!(
      scan_strict_origin_fast(b""),
      StrictOriginScan::NotOrigin
    ));
    assert!(matches!(
      scan_strict_origin_fast(b"*"),
      StrictOriginScan::NotOrigin
    ));
    assert!(matches!(
      scan_strict_origin_fast(b"/"),
      StrictOriginScan::Complete("/")
    ));
    assert!(matches!(
      scan_strict_origin_fast(b"/api/v1/users?q=1"),
      StrictOriginScan::Complete("/api/v1/users?q=1")
    ));
    match scan_strict_origin_fast(b"/abcdef%20") {
      StrictOriginScan::Prefix(p) => {
        assert_eq!(p.stop(), 7);
        assert_eq!(p.as_str(), "/abcdef");
        assert_eq!(p.finish_utf8_up_to(10), Ok(("/abcdef%20", "%20")));
      }
      _ => panic!("expected Prefix"),
    }
    match scan_strict_origin_fast(b"/good /bad") {
      StrictOriginScan::Prefix(p) => {
        assert_eq!(p.stop(), 5);
        assert_eq!(p.as_str(), "/good");
      }
      _ => panic!("expected Prefix"),
    }
    match scan_strict_origin_fast(b"/a\xFF") {
      StrictOriginScan::Prefix(p) => {
        assert_eq!(p.stop(), 2);
        assert_eq!(p.finish_utf8_up_to(3), Err(2));
      }
      _ => panic!("expected Prefix"),
    }

    for (raw, expected) in [
      (b"GET /a".as_slice(), Some(("GET", b"/a".as_slice()))),
      (b"POST /b", Some(("POST", b"/b".as_slice()))),
      (b"HEAD /", Some(("HEAD", b"/".as_slice()))),
      (b"PUT /c", Some(("PUT", b"/c".as_slice()))),
      (b"DELETE /d", Some(("DELETE", b"/d".as_slice()))),
      (b"OPTIONS *", None),
    ] {
      assert_eq!(strip_common_method(raw), expected);
    }

    // Relaxed origin scanner across ASCII, UTF-8, invalid UTF-8, and embedded SP.
    assert!(matches!(
      scan_relaxed_origin_h11(b""),
      RelaxedOriginH11::NotOrigin
    ));
    assert!(matches!(
      scan_relaxed_origin_h11(b"no-slash"),
      RelaxedOriginH11::NotOrigin
    ));
    assert!(matches!(
      scan_relaxed_origin_h11(b" /lead-sp"),
      RelaxedOriginH11::NotOrigin
    ));
    for len in 1..=24 {
      let mut buf = [b'x'; 24];
      buf[0] = b'/';
      assert!(matches!(
        scan_relaxed_origin_h11(&buf[..len]),
        RelaxedOriginH11::Origin(s) if s.as_bytes() == &buf[..len]
      ));
      for pos in 1..len {
        buf[..len].fill(b'x');
        buf[0] = b'/';
        buf[pos] = b' ';
        assert!(matches!(
          scan_relaxed_origin_h11(&buf[..len]),
          RelaxedOriginH11::EmbeddedSp { target, sp }
            if sp == pos && target.as_bytes() == &buf[..pos]
        ));
        buf[pos] = 0x80;
        assert!(matches!(
          scan_relaxed_origin_h11(&buf[..len]),
          RelaxedOriginH11::InvalidUtf8(off) if off == pos
        ));
      }
    }
    // Multi-byte UTF-8 after ASCII prefix, embedded SP after UTF-8, and
    // invalid UTF-8 before embedded SP.
    assert!(matches!(
      scan_relaxed_origin_h11(b"/caf\xC3\xA9/menu"),
      RelaxedOriginH11::Origin("/caf\u{00E9}/menu")
    ));
    assert!(matches!(
      scan_relaxed_origin_h11(b"/0123456789abcdef\xC3\xA9"),
      RelaxedOriginH11::Origin("/0123456789abcdef\u{00E9}")
    ));
    assert!(matches!(
      scan_relaxed_origin_h11(b"/0123456789\xC3\xA9 /tail"),
      RelaxedOriginH11::EmbeddedSp {
        target: "/0123456789\u{00E9}",
        sp: 13
      }
    ));
    assert!(matches!(
      scan_relaxed_origin_h11(b"/0123456789\xC3 /tail"),
      RelaxedOriginH11::InvalidUtf8(11)
    ));
  }

  #[test]
  fn find_colon_ascii_rejects_non_ascii_before_colon_and_accepts_after() {
    for len in 1..=20 {
      let mut buf = [b'a'; 25];
      buf[len] = b':';
      buf[len + 1] = b' ';
      buf[len + 2] = 0xFF; // non-ASCII in value after colon is fine
      buf[len + 3] = b'\r';
      buf[len + 4] = b'\n';
      let line = &buf[..len + 5];
      let (name, value, next_at) = split_validated_field_line_ascii(line, 0).unwrap();
      assert_eq!(name.len(), len);
      assert_eq!(value, &[0xFF]);
      assert_eq!(next_at, line.len());

      // Any non-ASCII byte before `:` must return None.
      for bad_pos in 0..len {
        let mut bad = buf;
        bad[bad_pos] = 0x80;
        assert!(split_validated_field_line_ascii(&bad[..len + 5], 0).is_none());
      }
    }
  }

  #[test]
  fn parse_plain_chunk_size_fast_covers_1_to_17_digits_and_edges() {
    assert_eq!(parse_plain_chunk_size_fast(b""), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0\r"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0\n"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0\rX"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0;ext=1\r\n"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"g\r\n"), None);

    assert_eq!(
      parse_plain_chunk_size_fast(b"0\r\nrest"),
      Some((0, b"rest".as_slice(), 3))
    );
    assert_eq!(
      parse_plain_chunk_size_fast(b"1aF\r\n"),
      Some((0x1AF, b"".as_slice(), 5))
    );
    assert_eq!(
      parse_plain_chunk_size_fast(b"0123456789abcdef\r\nx"),
      Some((0x0123_4567_89ab_cdef, b"x".as_slice(), 18))
    );
    assert_eq!(
      parse_plain_chunk_size_fast(b"FFFFFFFFFFFFFFFF\r\n"),
      Some((u64::MAX, b"".as_slice(), 18))
    );
    // 16 digits with lone CR or bad LF or 17th hex digit must fall back to None.
    assert_eq!(parse_plain_chunk_size_fast(b"0123456789abcdef\r"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"0123456789abcdef\rX"), None);
    assert_eq!(parse_plain_chunk_size_fast(b"00123456789abcdef\r\n"), None);
  }

  #[test]
  fn simd_origin_and_host_match_scalar_across_lengths_0_to_80() {
    for len in 0..=80 {
      let mut origin = [b'a'; 81];
      origin[0] = b'/';
      assert!(matches!(
        scan_strict_origin_fast(&origin[..len + 1]),
        StrictOriginScan::Complete(s) if s.len() == len + 1
      ));
      if len > 0 {
        for pos in [1usize, 15, 16, 17, 31, 32, 33, 63, 64, 65, len] {
          if pos > len {
            continue;
          }
          origin[pos] = b'%';
          assert!(matches!(
            scan_strict_origin_fast(&origin[..len + 1]),
            StrictOriginScan::Prefix(p) if p.stop() == pos
          ));
          origin[pos] = b'a';
        }
      }

      let mut host = [b'h'; 80];
      assert_eq!(is_simple_host_authority_fast(&host[..len]), len > 0);
      if len >= 2 {
        for pos in [1usize, 14, 15, 16, 17, 31, 32, 33, 63, 64, len - 1] {
          if pos >= len {
            continue;
          }
          host[pos] = b':';
          host[pos + 1..len].fill(b'8');
          assert!(
            is_simple_host_authority_fast(&host[..len]),
            "host port len={len} pos={pos}"
          );
          if pos + 1 < len {
            host[len - 1] = b'x';
            assert!(
              !is_simple_host_authority_fast(&host[..len]),
              "bad port len={len} pos={pos}"
            );
          }
          host[pos..len].fill(b'h');
        }
      }
    }
  }

  #[test]
  fn outbound_slice_write_and_validate_cover_all_simd_boundaries() {
    let mut name_buf = [b'x'; 80];
    let mut val_buf = [b'v'; 140];
    for nl in [1usize, 4, 15, 16, 17, 31, 32, 33, 64, 72] {
      for vl in [
        0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 130, 170,
      ] {
        let long_val = [b'v'; 180];
        let name = core::str::from_utf8(&name_buf[..nl]).unwrap();
        let val = &long_val[..vl];
        let pairs = [(name, val)];
        let mut visited = 0usize;
        let (fault, wire_len) = validate_outbound_slice_bytes(&pairs, |n, v| {
          assert_eq!(n, name);
          assert_eq!(v, val);
          visited += 1;
        });
        assert_eq!(visited, 1);
        assert!(fault.is_none(), "nl={nl} vl={vl}");
        assert_eq!(wire_len, nl + vl + 4);
        assert_eq!(
          simd_swar::validate_outbound_swar(&pairs, |_, _| {}),
          (None, nl + vl + 4)
        );

        let mut out = [0u8; 320];
        let written = write_header_slice_bytes(&pairs, &mut out[..wire_len]).unwrap();
        assert_eq!(written, wire_len);
        assert_eq!(&out[..nl], name.as_bytes());
        assert_eq!(&out[nl..nl + 2], b": ");
        assert_eq!(&out[nl + 2..nl + 2 + vl], val);
        assert_eq!(&out[nl + 2 + vl..wire_len], b"\r\n");
        assert!(write_header_slice_bytes(&pairs, &mut out[..wire_len - 1]).is_none());
      }
    }

    // HTAB and obs-text (`>= 0x80`) pass; DEL / NUL fails at exact offset; bad name fails at exact offset.
    val_buf[17] = b'\t';
    val_buf[35] = 0x80;
    val_buf[70] = b'\t';
    val_buf[110] = 0xFF;
    let ok_pairs = [("X-Long-Header-Name-Over-16", val_buf.as_slice())];
    assert!(
      validate_outbound_slice_bytes(&ok_pairs, |_, _| {})
        .0
        .is_none()
    );

    for bad_pos in [0usize, 7, 15, 16, 31, 32, 63, 64, 80, 139] {
      let mut bad_val = val_buf;
      bad_val[bad_pos] = 0x7F;
      let pairs = [("X-Test", bad_val.as_slice())];
      let (fault, _) = validate_outbound_slice_bytes(&pairs, |_, _| {});
      assert_eq!(fault.unwrap().offset(), bad_pos, "bad_val pos={bad_pos}");
    }
    for bad_pos in [0usize, 1, 15, 16, 31, 32, 63, 64, 79] {
      name_buf.fill(b'a');
      name_buf[bad_pos] = b' ';
      let bad_name = core::str::from_utf8(&name_buf).unwrap();
      let pairs = [(bad_name, "ok")];
      let (fault, _) = validate_outbound_slice_str(&pairs, |_, _| {});
      assert_eq!(fault.unwrap().offset(), bad_pos, "bad_name pos={bad_pos}");
    }
  }

  #[test]
  fn fused_simd_strict_and_relaxed_match_swar_across_width_boundaries() {
    // Exercise name lengths and value lengths straddling 16 / 32 / 64 / 128 bytes,
    // embedded HTABs, obs-text (`>= 0x80`), trailing OWS, and Host / Content-Length.
    let mut head = [0u8; 512];
    for name_len in [1usize, 4, 14, 15, 16, 17, 31, 32, 33, 64] {
      for val_len in [0usize, 1, 15, 16, 31, 32, 63, 64, 90, 170] {
        let mut pos = 0usize;
        let start_line = b"GET /v2/projects/4821/members?page=3 HTTP/1.1\r\n";
        head[pos..pos + start_line.len()].copy_from_slice(start_line);
        pos += start_line.len();
        let host_line = b"Host: www.example.com:443\r\n";
        head[pos..pos + host_line.len()].copy_from_slice(host_line);
        pos += host_line.len();
        head[pos..pos + name_len].fill(b'A');
        pos += name_len;
        head[pos..pos + 2].copy_from_slice(b": ");
        pos += 2;
        head[pos..pos + val_len].fill(b'v');
        if val_len > 10 {
          head[pos + 5] = b'\t';
          head[pos + 8] = 0xE9;
        }
        if val_len > 140 {
          head[pos + 135] = 0xFF;
        }
        pos += val_len;
        head[pos..pos + 4].copy_from_slice(b" \t\r\n");
        pos += 4;
        head[pos..pos + 2].copy_from_slice(b"\r\n");
        pos += 2;

        let buf = &head[..pos];
        let mut s_simd = SpanStorage::<8>::new();
        let mut s_swar = SpanStorage::<8>::new();
        let mut cold_swar = MaybeUninit::<SlimKeys>::uninit();

        match parse_stateless_strict_request_fused(buf, &mut s_simd, MAX_SLOT_HEAD_BYTES, 8) {
          FusedStrictRequest::Done {
            consumed,
            request_line,
            fields,
          } => {
            assert_eq!(consumed, pos);
            assert_eq!(request_line.method, "GET");
            assert_eq!(fields.len(), 2);
            assert_eq!(fields.get(0).unwrap().value(), b"www.example.com:443");
            assert_eq!(fields.get(1).unwrap().name_bytes().len(), name_len);
            assert_eq!(fields.get(1).unwrap().value().len(), val_len);
          }
          _ => panic!("expected strict Done for name_len={name_len} val_len={val_len}"),
        }

        // SAFETY: `buf` is valid for `pos` bytes and `s_swar.spans` has capacity 8.
        let swar_raw = unsafe {
          simd_swar::parse_strict_swar::<false>(
            buf.as_ptr(),
            pos,
            s_swar.spans.as_mut_ptr(),
            8,
            false,
            cold_swar.as_mut_ptr(),
          )
        };
        assert_eq!(swar_raw.tag(), TAG_STRICT_DONE);
        assert_eq!(swar_raw.pos(), pos);
        assert_eq!(swar_raw.written(), 2);

        let mut r_simd = SpanStorage::<8>::new();
        match parse_stateless_relaxed_request_fused(buf, &mut r_simd, MAX_SLOT_HEAD_BYTES, 8) {
          FusedRelaxedRequest::Done {
            consumed, fields, ..
          } => {
            assert_eq!(consumed, pos);
            assert_eq!(fields.len(), 2);
            assert_eq!(fields.get(1).unwrap().value().len(), val_len);
          }
          _ => panic!("expected relaxed Done for name_len={name_len} val_len={val_len}"),
        }

        let mut r_swar = SpanStorage::<8>::new();
        // SAFETY: `buf` is valid for `pos` bytes and `r_swar.spans` has capacity 8.
        let r_swar_raw = unsafe {
          simd_swar::parse_relaxed_swar::<false>(buf.as_ptr(), pos, r_swar.spans.as_mut_ptr(), 8)
        };
        assert_eq!(r_swar_raw.tag(), TAG_RELAXED_DONE);
        assert_eq!(r_swar_raw.pos0(), pos);
        assert_eq!(r_swar_raw.pos1(), 2);
      }
    }

    // Strict response `HTTP/1.1 200 OK` fast path & `NeedsValidate` on CL+TE conflict.
    let resp_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
    let mut s = SpanStorage::<8>::new();
    match parse_stateless_strict_response_fused(resp_ok, &mut s, MAX_SLOT_HEAD_BYTES, 8, false) {
      FusedStrictResponse::Done {
        consumed,
        status_line,
        fields,
      } => {
        assert_eq!(consumed, resp_ok.len());
        assert_eq!(status_line.code, 200);
        assert_eq!(status_line.reason, b"OK");
        assert_eq!(fields.len(), 2);
      }
      _ => panic!("expected response Done"),
    }

    let resp_conflict =
      b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(matches!(
      parse_stateless_strict_response_fused(resp_conflict, &mut s, MAX_SLOT_HEAD_BYTES, 8, false),
      FusedStrictResponse::NeedsValidate { .. }
    ));
    // Under ResponseContext::Head (`req_method_head == true`), HTTP/1.1 200 OK
    // ignores framing fields directly on the fast path.
    assert!(matches!(
      parse_stateless_strict_response_fused(resp_conflict, &mut s, MAX_SLOT_HEAD_BYTES, 8, true),
      FusedStrictResponse::Done { .. }
    ));

    // Relaxed mode preserves CTLs at the end of values while trimming only SP/HTAB.
    let rel_ctl = b"GET / HTTP/1.1\r\n\x01Name: val\x01 \t\r\n\r\n";
    match parse_stateless_relaxed_request_fused(rel_ctl, &mut s, MAX_SLOT_HEAD_BYTES, 8) {
      FusedRelaxedRequest::Done { fields, .. } => {
        assert_eq!(fields.get(0).unwrap().name_bytes(), b"\x01Name");
        assert_eq!(fields.get(0).unwrap().value(), b"val\x01");
      }
      _ => panic!("expected relaxed CTL Done"),
    }
  }
}
