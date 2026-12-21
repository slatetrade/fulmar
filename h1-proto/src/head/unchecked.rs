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
  stateless::HeaderField,
  status_line::is_reason_byte,
  swar::{self, first_non_token_byte},
  version::Version,
};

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

// Compile-time proofs for invariants relied upon by unchecked UTF-8 conversion,
// SP-skip resumption, and single-pass partial detection.
const _: () = {
  let mut b = 0x80usize;
  while b < 256 {
    assert!(!swar::is_origin_fast_byte(b as u8));
    assert!(!crate::grammar::is_token_byte(b as u8));
    b = b.wrapping_add(1);
  }
  assert!(!swar::is_origin_fast_byte(b' '));
  assert!(!crate::grammar::is_token_byte(b'\r'));
  assert!(!crate::grammar::is_token_byte(b'\n'));
  assert!(!is_reason_byte(b'\r'));
  assert!(!is_reason_byte(b'\n'));
};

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
/// Fields are private to this module so only [`HeadSpanWriter`] can mint spans
/// against a matching bounded head slice.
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

/// One validated strict field line returned by [`BoundedCursor::step_strict_line`]
/// or [`HeadSpanWriter::step_strict_line`].
pub(crate) struct StrictField<'a> {
  /// Field name bytes (`1*tchar`).
  pub(crate) name: &'a [u8],
  /// OWS-trimmed field value bytes.
  pub(crate) value: &'a [u8],
  /// Byte offset of `value` from the start of the bounded block.
  pub(crate) value_at: usize,
}

/// Outcome of stepping one strict RFC 9112 §5 header line.
pub(crate) enum StrictLineStep<'a> {
  /// Complete valid strict field line (`name ":" OWS value OWS "\r\n"`);
  /// cursor has advanced past the terminating CRLF.
  Field(StrictField<'a>),
  /// Remaining bytes form a valid prefix of a strict field line (exhausted in
  /// `tchar+`, after `:`, in OWS, in valid field-content, or ending at a lone
  /// trailing CR) with zero bare CR/LF; `delimit_line` would return `Partial`.
  Partial,
  /// Syntax violation, bare CR/LF, or full span storage; cursor is unchanged
  /// so cold diagnostics classify the exact error and byte offset.
  Invalid,
}

/// Forward byte cursor over a bounded head slice maintaining
/// `0 <= self.pos <= self.bounded.len()`.
#[derive(Copy, Clone)]
pub(crate) struct BoundedCursor<'a> {
  bounded: &'a [u8],
  pos: usize,
}

impl<'a> BoundedCursor<'a> {
  /// Creates a cursor clamped to `limit` starting at `start_pos`.
  #[inline(always)]
  pub(crate) fn new(input: &'a [u8], limit: usize, start_pos: usize) -> Self {
    let end = input.len().min(limit);
    // SAFETY: `end <= input.len()`.
    let bounded = unsafe { input.get_unchecked(..end) };
    let pos = start_pos.min(end);
    Self { bounded, pos }
  }

  /// Creates a cursor over an already-clamped slice starting at `start_pos`.
  #[inline(always)]
  fn from_bounded(bounded: &'a [u8], start_pos: usize) -> Self {
    let pos = start_pos.min(bounded.len());
    Self { bounded, pos }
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

  /// Unscanned suffix `self.bounded[self.pos..]`.
  #[inline(always)]
  pub(crate) fn remaining(&self) -> &'a [u8] {
    // SAFETY: `self.pos <= self.bounded.len()` by cursor invariant.
    unsafe { self.bounded.get_unchecked(self.pos..) }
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

  /// Advances past one strict RFC 9112 §5 field line (`tchar+ ":" OWS
  /// field-content* OWS "\r\n"`).
  ///
  /// Returns [`StrictLineStep::Partial`] directly without re-scanning when a
  /// valid name or value exhausts `self.bounded` or ends at a lone trailing
  /// `b'\r'`. Returns [`StrictLineStep::Invalid`] without modifying `self.pos`
  /// on syntax errors or bare CR/LF so cold diagnostics report exact offsets.
  #[inline(always)]
  pub(crate) fn step_strict_line<FName, FVal>(
    &mut self,
    skip_name: FName,
    skip_val: FVal,
  ) -> StrictLineStep<'a>
  where
    FName: FnOnce(&'a [u8]) -> usize,
    FVal: FnOnce(&'a [u8]) -> usize,
  {
    let line_start = self.pos;
    // SAFETY: `line_start <= self.bounded.len()` by invariant.
    let rest = unsafe { self.bounded.get_unchecked(line_start..) };
    let rest_len = rest.len();
    let name_len = skip_name(rest);
    if name_len == 0 {
      return StrictLineStep::Invalid;
    }
    if name_len >= rest_len {
      // Every byte in `rest` is a `tchar` (never CR or LF).
      return StrictLineStep::Partial;
    }
    // SAFETY: `name_len < rest_len == rest.len()`.
    let delim = unsafe { *rest.get_unchecked(name_len) };
    if delim != b':' {
      if delim == b'\r' && name_len.wrapping_add(1) == rest_len {
        return StrictLineStep::Partial;
      }
      return StrictLineStep::Invalid;
    }
    // SAFETY: `name_len < rest_len`.
    let name = unsafe { rest.get_unchecked(..name_len) };
    let after_colon_off = name_len.wrapping_add(1);
    // SAFETY: `name_len < rest_len`, so `after_colon_off <= rest_len`.
    let after_colon = unsafe { rest.get_unchecked(after_colon_off..) };
    let (lead_ows, val_rest) = split_leading_ows_fast(after_colon);
    let val_raw_len = skip_val(val_rest);
    let val_rest_len = val_rest.len();
    if val_raw_len >= val_rest_len.saturating_sub(1) {
      if val_raw_len >= val_rest_len {
        // Every byte in `val_rest` is valid field-content (never CR or LF).
        return StrictLineStep::Partial;
      }
      // `val_raw_len + 1 == val_rest_len`: check for an undecided lone CR.
      // SAFETY: `val_raw_len < val_rest_len`.
      if unsafe { *val_rest.get_unchecked(val_raw_len) } == b'\r' {
        return StrictLineStep::Partial;
      }
      return StrictLineStep::Invalid;
    }
    // SAFETY: `val_raw_len < val_rest_len - 1` implies `val_raw_len + 1 < val_rest_len`.
    let (cr, lf) = unsafe {
      (
        *val_rest.get_unchecked(val_raw_len),
        *val_rest.get_unchecked(val_raw_len.wrapping_add(1)),
      )
    };
    if cr != b'\r' || lf != b'\n' {
      return StrictLineStep::Invalid;
    }
    let val_len = if val_raw_len > 0 {
      // SAFETY: `val_raw_len > 0` and `val_raw_len < val_rest_len`, so
      // `val_raw_len - 1 < val_rest_len`.
      let last = unsafe { *val_rest.get_unchecked(val_raw_len.wrapping_sub(1)) };
      if last == b' ' || last == b'\t' {
        trim_trailing_ows_inline(val_rest, 0, val_raw_len.wrapping_sub(1))
      } else {
        val_raw_len
      }
    } else {
      0
    };
    // SAFETY: `val_len <= val_raw_len < val_rest_len`.
    let value = unsafe { val_rest.get_unchecked(..val_len) };
    let value_at = line_start
      .wrapping_add(after_colon_off)
      .wrapping_add(lead_ows);
    // `value_at + val_raw_len + 2 <= self.bounded.len()` because
    // `val_rest` begins at `value_at` and `val_raw_len + 2 <= val_rest_len`.
    self.pos = value_at.wrapping_add(val_raw_len).wrapping_add(2);
    StrictLineStep::Field(StrictField {
      name,
      value,
      value_at,
    })
  }
}

/// Which literal start-line fast path to test when opening a head scan.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum StartLineFast {
  /// Request head: test `b"GET / HTTP/1.1\r\n"`.
  RequestGetRootH11,
  /// Response head: test `b"HTTP/1.1 200 OK\r\n"`.
  Response200Ok,
}

/// Proven literal start-line prefix recorded by [`HeadSpanWriter`] so
/// [`FinishedHead`] can borrow `"GET"`/`"/"` or `b"OK"` without re-scanning.
#[derive(Copy, Clone)]
enum FastStart {
  None,
  GetRootH11,
  Http11_200Ok,
}

/// Failure cases for [`HeadSpanWriter::finish_if_empty_line`].
pub(crate) enum EmptyLineOutcome {
  /// Lone trailing `b'\r'` at the end of the bounded buffer.
  Partial,
  /// Bare `b'\r'` at this offset followed by a non-LF byte.
  BareCr(usize),
}

/// Outcome of one relaxed header line step in [`HeadSpanWriter::step_relaxed_line`].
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

/// Unified bounded head cursor and transactional span writer.
///
/// Invariants:
/// - `self.cursor.bounded.len() <= MAX_SLOT_HEAD_BYTES` (`u16::MAX`).
/// - `self.start_line_end <= self.cursor.pos <= self.cursor.bounded.len()`.
/// - `self.cap <= N` and `self.written <= self.cap`.
/// - `self.storage.len == 0` until [`FinishedHead::commit`] runs.
/// - `self.storage.spans[..self.written]` are initialized [`HeaderSpan`]s whose
///   `name` and `value` ranges lie strictly within `0..self.cursor.pos`.
pub(crate) struct HeadSpanWriter<'a, 's, const N: usize> {
  cursor: BoundedCursor<'a>,
  start_line_end: usize,
  fast_start: FastStart,
  storage: &'s mut SpanStorage<N>,
  cap: usize,
  written: usize,
}

impl<'a, 's, const N: usize> HeadSpanWriter<'a, 's, N> {
  /// Begins a transactional scan over `region` clamped to
  /// `min(max_head_bytes, MAX_SLOT_HEAD_BYTES)`, positioned at `start_line_end`.
  #[inline(always)]
  pub(crate) fn new(
    storage: &'s mut SpanStorage<N>,
    region: &'a [u8],
    max_head_bytes: usize,
    start_line_end: usize,
    max_headers: usize,
  ) -> Self {
    storage.clear();
    let limit = max_head_bytes.min(MAX_SLOT_HEAD_BYTES);
    let cursor = BoundedCursor::new(region, limit, start_line_end);
    let start_line_end = cursor.pos();
    let cap = max_headers.min(N);
    Self {
      cursor,
      start_line_end,
      fast_start: FastStart::None,
      storage,
      cap,
      written: 0,
    }
  }

  /// Begins a transactional head scan, matching the common literal start-line
  /// once (recording a proven [`FastStart`] tag) or falling back to
  /// `delimit_start(bounded)` to find the end of the start-line.
  #[inline(always)]
  pub(crate) fn begin_with_start_line<F, E>(
    storage: &'s mut SpanStorage<N>,
    region: &'a [u8],
    max_head_bytes: usize,
    max_headers: usize,
    fast: StartLineFast,
    delimit_start: F,
  ) -> Result<Self, E>
  where
    F: FnOnce(&'a [u8]) -> Result<usize, E>,
  {
    storage.clear();
    let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
    // SAFETY: `limit <= region.len()`.
    let bounded = unsafe { region.get_unchecked(..limit) };
    let (start_line_end, fast_start) = match fast {
      StartLineFast::RequestGetRootH11 if bounded.starts_with(b"GET / HTTP/1.1\r\n") => {
        (16, FastStart::GetRootH11)
      }
      StartLineFast::Response200Ok if bounded.starts_with(b"HTTP/1.1 200 OK\r\n") => {
        (17, FastStart::Http11_200Ok)
      }
      _ => (delimit_start(bounded)?, FastStart::None),
    };
    let cursor = BoundedCursor::from_bounded(bounded, start_line_end);
    let start_line_end = cursor.pos();
    let cap = max_headers.min(N);
    Ok(Self {
      cursor,
      start_line_end,
      fast_start,
      storage,
      cap,
      written: 0,
    })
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

  /// Returns `true` when `written >= cap`.
  #[inline(always)]
  pub(crate) const fn is_full(&self) -> bool {
    self.written >= self.cap
  }

  /// Unscanned suffix starting at `self.pos()`.
  #[inline(always)]
  pub(crate) fn remaining(&self) -> &'a [u8] {
    self.cursor.remaining()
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
        start_line_end: self.start_line_end,
        fast_start: self.fast_start,
        storage: self.storage,
        written: self.written,
      }),
      CursorEmptyLine::Partial => Err(EmptyLineOutcome::Partial),
      CursorEmptyLine::BareCr => Err(EmptyLineOutcome::BareCr(self.cursor.pos())),
    }
  }

  /// Scans one strict field line and appends its span into `self.storage`
  /// without bounds checks when `self.written < self.cap`.
  #[inline(always)]
  pub(crate) fn step_strict_line<FName, FVal>(
    &mut self,
    skip_name: FName,
    skip_val: FVal,
  ) -> StrictLineStep<'a>
  where
    FName: FnOnce(&'a [u8]) -> usize,
    FVal: FnOnce(&'a [u8]) -> usize,
  {
    if self.written >= self.cap {
      return StrictLineStep::Invalid;
    }
    let line_start = self.cursor.pos();
    match self.cursor.step_strict_line(skip_name, skip_val) {
      StrictLineStep::Field(field) => {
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
        StrictLineStep::Field(field)
      }
      StrictLineStep::Partial => StrictLineStep::Partial,
      StrictLineStep::Invalid => StrictLineStep::Invalid,
    }
  }

  /// Processes one relaxed header line given the candidate CR/LF offset `cr`
  /// within `self.remaining()`, checks CRLF termination, enforces `cap`, splits
  /// on `:`, trims OWS, records the span, and advances the cursor.
  #[inline(always)]
  pub(crate) fn step_relaxed_line<F>(&mut self, cr: usize, find_colon: F) -> RelaxedStep
  where
    F: FnOnce(&'a [u8]) -> Option<usize>,
  {
    let bounded = self.cursor.bounded;
    let line_start = self.cursor.pos;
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
    self.cursor.pos = next_pos;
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
  start_line_end: usize,
  fast_start: FastStart,
  storage: &'s mut SpanStorage<N>,
  written: usize,
}

impl<'a, 's, const N: usize> FinishedHead<'a, 's, N> {
  /// The complete head block (including terminating CRLFCRLF).
  #[inline(always)]
  pub(crate) const fn block(&self) -> &'a [u8] {
    self.block
  }

  /// Offset just past the start-line's CRLF (`0` for trailer sections).
  #[inline(always)]
  pub(crate) const fn start_line_end(&self) -> usize {
    self.start_line_end
  }

  /// Borrows `("GET", "/")` directly from `self.block` when
  /// [`HeadSpanWriter::begin_with_start_line`] already matched
  /// `b"GET / HTTP/1.1\r\n"`, without re-checking those 16 bytes.
  #[inline(always)]
  pub(crate) fn fast_get_root_h11(&self) -> Option<(&'a str, &'a str)> {
    if matches!(self.fast_start, FastStart::GetRootH11) {
      // SAFETY: `FastStart::GetRootH11` is minted only after
      // `bounded.starts_with(b"GET / HTTP/1.1\r\n")` with `cursor.pos = 16`,
      // and `self.block` extends at least to `cursor.pos + 2 >= 18`, so
      // `self.block[..3] == *b"GET"` (ASCII) and `self.block[4..5] == *b"/"` (ASCII).
      unsafe {
        let method = core::str::from_utf8_unchecked(self.block.get_unchecked(..3));
        let slash = core::str::from_utf8_unchecked(self.block.get_unchecked(4..5));
        Some((method, slash))
      }
    } else {
      None
    }
  }

  /// Borrows `b"OK"` directly from `self.block` when
  /// [`HeadSpanWriter::begin_with_start_line`] already matched
  /// `b"HTTP/1.1 200 OK\r\n"`, without re-checking those 17 bytes.
  #[inline(always)]
  pub(crate) fn fast_http11_200_ok_reason(&self) -> Option<&'a [u8]> {
    if matches!(self.fast_start, FastStart::Http11_200Ok) {
      // SAFETY: `FastStart::Http11_200Ok` is minted only after
      // `bounded.starts_with(b"HTTP/1.1 200 OK\r\n")` with `cursor.pos = 17`,
      // and `self.block` extends at least to `cursor.pos + 2 >= 19`.
      Some(unsafe { self.block.get_unchecked(13..15) })
    } else {
      None
    }
  }

  /// Start-line content without its trailing CRLF.
  #[inline(always)]
  pub(crate) fn start_line_body(&self) -> &'a [u8] {
    if self.start_line_end >= 2 {
      // SAFETY: By `HeadSpanWriter` invariant, `start_line_end <= block.len()`,
      // so `start_line_end - 2 <= block.len()`.
      unsafe {
        self
          .block
          .get_unchecked(..self.start_line_end.wrapping_sub(2))
      }
    } else {
      &[]
    }
  }

  /// Temporary view over the initialized spans before committing `storage.len`
  /// (used by strict semantic validation so errors still leave `slots` empty).
  #[inline(always)]
  pub(crate) fn as_bound_spans(&self) -> BoundSpans<'a, '_> {
    // SAFETY: By `HeadSpanWriter` invariant, `self.written <= N`,
    // `self.storage.spans[..self.written]` are initialized, and every span lies
    // within `self.block`.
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

// ── Section 3: Leaf-Inline OWS Trimming ───────────────────────────────────────

/// Splits leading RFC 9110 §5.6.3 OWS (SP/HTAB) from `bytes`, keeping the
/// 0/1-space fast path and multi-OWS loop 100% leaf-inline with zero bounds
/// checks so hot SIMD head loops retain full register allocation.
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
    let lead = skip_ows_from_inline(bytes, 2);
    // SAFETY: `skip_ows_from_inline` returns `lead <= bytes.len()`.
    return (lead, unsafe { bytes.get_unchecked(lead..) });
  }
  let lead = skip_ows_from_inline(bytes, 1);
  // SAFETY: `skip_ows_from_inline` returns `lead <= bytes.len()`.
  (lead, unsafe { bytes.get_unchecked(lead..) })
}

/// Returns `(lead_ows, trimmed_len)` for `raw` (`lead_ows + trimmed_len <= raw.len()`).
///
/// Kept 100% leaf-inline (no `#[inline(never)]` call) so hot SIMD head loops
/// keep loop cursors and vector constants in registers without stack spills.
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

/// Validates a fast ASCII RFC 9112 §3.2.1 `origin-form` target (no `%`-escapes)
/// using a 4-byte unrolled pointer walk over `ORIGIN_FAST_LUT`.
///
/// Returns `Ok(str)` on success without a second UTF-8 scan, or `Err(stop)`
/// with the exact byte offset where validation stopped (`0` when empty or not
/// starting with `b'/'`). Every byte in `bytes[..stop]` is guaranteed to be
/// either the leading `b'/'` or an `is_origin_fast_byte` (never `b' '`).
#[inline(always)]
pub(crate) fn strict_origin_fast_str_or_stop(bytes: &[u8]) -> Result<&str, usize> {
  let len = bytes.len();
  if len == 0 {
    return Err(0);
  }
  let start = bytes.as_ptr();
  // SAFETY: `len > 0`, so `*start` lies within `bytes`.
  if unsafe { *start } != b'/' {
    return Err(0);
  }
  let lut = &swar::ORIGIN_FAST_LUT;
  // SAFETY: `len >= 1`, so `start + 1` lies within `bytes` (one-past-the-end inclusive).
  let mut ptr = unsafe { start.add(1) };
  // SAFETY: `len == bytes.len()`, so `end` is one-past-the-end of `bytes`.
  let end = unsafe { start.add(len) };
  let tail_len = len.wrapping_sub(1);
  if tail_len >= 4 {
    // SAFETY: `tail_len >= 4` implies `len >= 5`, so `end_4 = start + len - 4`
    // is in bounds and 4 bytes from any `ptr <= end_4` lie within `bytes`.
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
          return Err(off);
        }
        if !b {
          return Err(off.wrapping_add(1));
        }
        if !c {
          return Err(off.wrapping_add(2));
        }
        return Err(off.wrapping_add(3));
      }
      // SAFETY: `ptr <= end - 4`, so `ptr + 4 <= end`.
      ptr = unsafe { ptr.add(4) };
    }
  }
  while ptr < end {
    // SAFETY: `ptr < end` gives a valid byte in `bytes`, and `u8` indexes `lut`.
    if !unsafe { *lut.get_unchecked(usize::from(*ptr)) } {
      // SAFETY: `ptr >= start` and both derive from `bytes`.
      return Err(unsafe { ptr.offset_from_unsigned(start) });
    }
    // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
    ptr = unsafe { ptr.add(1) };
  }
  // SAFETY: Byte `0` is `b'/'` (ASCII), and every byte in `bytes[1..len]`
  // passed `ORIGIN_FAST_LUT`, whose compile-time `const` proof guarantees
  // every accepted byte is ASCII `< 0x80`, so `bytes` is valid UTF-8.
  Ok(unsafe { core::str::from_utf8_unchecked(bytes) })
}

/// Validates a fast ASCII RFC 9112 §3.2.1 `origin-form` target (no `%`-escapes)
/// and returns it as `&str` without re-scanning UTF-8.
#[inline(always)]
pub(crate) fn strict_origin_fast_str(bytes: &[u8]) -> Option<&str> {
  strict_origin_fast_str_or_stop(bytes).ok()
}

/// Single-pass 64-bit SWAR fast path for relaxed origin-form targets: verifies
/// `bytes` begins with `b'/'`, contains no `b' '`, and is pure ASCII (`< 0x80`),
/// returning `&str` without a second UTF-8 pass.
///
/// Non-ASCII UTF-8 targets return `None` so the caller falls through to the
/// general UTF-8 target path.
#[inline(always)]
pub(crate) fn relaxed_origin_ascii_str(bytes: &[u8]) -> Option<&str> {
  let len = bytes.len();
  if len == 0 {
    return None;
  }
  let start = bytes.as_ptr();
  // SAFETY: `len > 0`, so `start` is readable.
  if unsafe { *start } != b'/' {
    return None;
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
      if ((word & HI) | has_zero_byte(word ^ SP_SPLAT)) != 0 {
        return None;
      }
      // SAFETY: `ptr <= end - 8`, so `ptr + 8 <= end`.
      ptr = unsafe { ptr.add(8) };
    }
    if ptr < end {
      // SAFETY: `end_8 = end - 8`, so 8 bytes from `end_8` lie within `bytes`.
      let word = u64::from_le(unsafe { end_8.cast::<u64>().read_unaligned() });
      if ((word & HI) | has_zero_byte(word ^ SP_SPLAT)) != 0 {
        return None;
      }
    }
  } else {
    while ptr < end {
      // SAFETY: `ptr < end`, so `*ptr` lies within `bytes`.
      let b = unsafe { *ptr };
      if (b & 0x80) != 0 || b == b' ' {
        return None;
      }
      // SAFETY: `ptr < end`, so `ptr + 1 <= end`.
      ptr = unsafe { ptr.add(1) };
    }
  }
  // SAFETY: Every byte in `bytes[0..len]` was checked to have bit 7 clear
  // (`< 0x80`, pure ASCII), so `bytes` is valid UTF-8.
  Some(unsafe { core::str::from_utf8_unchecked(bytes) })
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

/// Fast path for plain `1..=16 HEXDIG CRLF` chunk-size lines using a single
/// dominating length bound and unchecked LUT reads.
#[inline(always)]
pub(crate) fn parse_plain_chunk_size_fast<'a>(
  input: &'a [u8],
  hex_lut: &[u8; 256],
) -> Option<(u64, &'a [u8], usize)> {
  const MAX_HEX_DIGITS: usize = 16;
  let len = input.len();
  if len < 3 {
    return None;
  }
  // SAFETY: `len >= 3`, so index `0` is in bounds and `u8` indexes `hex_lut`.
  let n0 = unsafe { *hex_lut.get_unchecked(usize::from(*input.get_unchecked(0))) };
  if n0 > 15 {
    return None;
  }
  let mut size = u64::from(n0);
  // Stop at index 16 (the 17th byte): either `b'\r'` closes a 16-digit size or
  // a 17th hex digit / extension falls back to `parse_size_line_slow`.
  let scan_end = len.min(MAX_HEX_DIGITS.wrapping_add(1));
  let mut i = 1usize;
  while i < scan_end {
    // SAFETY: `i < scan_end <= len == input.len()`.
    let byte = unsafe { *input.get_unchecked(i) };
    // SAFETY: `usize::from(byte) < 256 == hex_lut.len()`.
    let nibble = unsafe { *hex_lut.get_unchecked(usize::from(byte)) };
    if nibble <= 15 {
      if i == MAX_HEX_DIGITS {
        return None;
      }
      size = (size << 4) | u64::from(nibble);
      i = i.wrapping_add(1);
    } else if byte == b'\r' {
      let lf_idx = i.wrapping_add(1);
      if lf_idx < len && {
        // SAFETY: `lf_idx < len == input.len()`.
        unsafe { *input.get_unchecked(lf_idx) == b'\n' }
      } {
        let consumed = i.wrapping_add(2);
        // SAFETY: `lf_idx < len` implies `consumed = lf_idx + 1 <= len`.
        let after = unsafe { input.get_unchecked(consumed..) };
        return Some((size, after, consumed));
      }
      return None;
    } else {
      return None;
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

    // Populate 2 of 8 slots via HeadSpanWriter, clone, and verify only the
    // initialized prefix is observable (exercised under MSan, Valgrind, and Miri).
    let head = b"GET / HTTP/1.1\r\nHost: a.example\r\nX-Tag: \tone \r\n\r\n";
    let mut writer = HeadSpanWriter::new(&mut storage, head, head.len(), 16, 8);
    assert!(!writer.is_full());
    assert_eq!(writer.peek(), Some(b'H'));
    assert!(matches!(
      writer.step_relaxed_line(15, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    assert!(matches!(
      writer.step_relaxed_line(13, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    assert_eq!(writer.written(), 2);
    let Ok(finished) = writer.finish_if_empty_line() else {
      panic!("expected empty line");
    };
    assert_eq!(finished.start_line_body(), b"GET / HTTP/1.1");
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
    let mut zw = HeadSpanWriter::new(&mut zero, head, head.len(), 16, 8);
    assert!(zw.is_full());
    assert!(matches!(
      zw.step_relaxed_line(15, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Overflow { next_pos: 33 }
    ));
    drop(zw);
    assert_eq!(zero.len(), 0);
  }

  #[test]
  fn unfinished_head_rolls_back_storage_transactionally() {
    let mut storage = SpanStorage::<4>::new();
    let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut writer = HeadSpanWriter::new(&mut storage, head, head.len(), 16, 4);
    assert!(matches!(
      writer.step_relaxed_line(7, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    let Ok(finished) = writer.finish_if_empty_line() else {
      panic!("expected empty line");
    };
    assert_eq!(finished.as_bound_spans().len(), 1);
    // Dropping without `commit` leaves `storage.len() == 0`.
    drop(finished);
    assert_eq!(storage.len(), 0);
  }

  #[test]
  fn step_strict_line_distinguishes_partial_from_invalid_in_one_pass() {
    let skip_tchar = |b: &[u8]| first_non_token_byte(b).unwrap_or(b.len());
    let skip_val = |b: &[u8]| match validate_field_value_swar_fast(b) {
      Ok(()) => b.len(),
      Err(pos) => pos,
    };

    // Valid incomplete lines must report `Partial` without re-scanning.
    for partial in [
      b"Host".as_slice(),
      b"Host\r",
      b"Host:",
      b"Host:   ",
      b"Host: example.com",
      b"Host: example.com\r",
    ] {
      let mut cur = BoundedCursor::new(partial, partial.len(), 0);
      assert!(
        matches!(
          cur.step_strict_line(skip_tchar, skip_val),
          StrictLineStep::Partial
        ),
        "expected Partial for {partial:?}"
      );
      assert_eq!(cur.pos(), 0);
    }

    // Bare LF, syntax violations, and CTL bytes must report `Invalid`.
    for invalid in [
      b": empty\r\n".as_slice(),
      b" Host: a\r\n",
      b"Host : a\r\n",
      b"Host: a\n",
      b"Host: a\rX",
      b"Host: a\x00b\r\n",
      b"Host\r\n",
    ] {
      let mut cur = BoundedCursor::new(invalid, invalid.len(), 0);
      assert!(
        matches!(
          cur.step_strict_line(skip_tchar, skip_val),
          StrictLineStep::Invalid
        ),
        "expected Invalid for {invalid:?}"
      );
      assert_eq!(cur.pos(), 0);
    }
  }

  #[test]
  fn fast_start_borrows_literals_without_rescanning() {
    let mut storage = SpanStorage::<4>::new();
    let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut writer = HeadSpanWriter::begin_with_start_line(
      &mut storage,
      req,
      req.len(),
      4,
      StartLineFast::RequestGetRootH11,
      |_| Err(()),
    )
    .expect("fast GET / HTTP/1.1");
    assert_eq!(writer.pos(), 16);
    assert!(matches!(
      writer.step_relaxed_line(7, |b| find_byte_swar_fast(b, b':')),
      RelaxedStep::Ok
    ));
    let Ok(finished) = writer.finish_if_empty_line() else {
      panic!("expected empty line");
    };
    assert_eq!(finished.fast_get_root_h11(), Some(("GET", "/")));
    assert_eq!(finished.fast_http11_200_ok_reason(), None);

    let resp = b"HTTP/1.1 200 OK\r\n\r\n";
    let writer = HeadSpanWriter::begin_with_start_line(
      &mut storage,
      resp,
      resp.len(),
      4,
      StartLineFast::Response200Ok,
      |_| Err(()),
    )
    .expect("fast HTTP/1.1 200 OK");
    assert_eq!(writer.pos(), 17);
    let Ok(finished) = writer.finish_if_empty_line() else {
      panic!("expected empty line");
    };
    assert_eq!(finished.fast_http11_200_ok_reason(), Some(b"OK".as_slice()));
    assert_eq!(finished.fast_get_root_h11(), None);
  }

  #[test]
  fn overlapping_tail_swar_matches_scalar_across_lengths_0_to_40() {
    for len in 0..=40 {
      let mut buf = [b'a'; 40];
      assert_eq!(find_byte_swar_fast(&buf[..len], b':'), None);
      assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), None);
      assert_eq!(validate_field_value_swar_fast(&buf[..len]), Ok(()));

      for pos in 0..len {
        buf[..len].fill(b'a');
        buf[pos] = b':';
        assert_eq!(find_byte_swar_fast(&buf[..len], b':'), Some(pos));

        buf[..len].fill(b'a');
        buf[pos] = b'\r';
        assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), Some(pos));

        buf[..len].fill(b'a');
        buf[pos] = b'\n';
        assert_eq!(find_cr_or_lf_swar_fast(&buf[..len]), Some(pos));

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

    // `strict_origin_fast_str_or_stop` reports exact stop offsets for escapes,
    // spaces, non-ASCII, and non-origin forms across chunked + tail lengths.
    assert_eq!(strict_origin_fast_str_or_stop(b""), Err(0));
    assert_eq!(strict_origin_fast_str_or_stop(b"*"), Err(0));
    assert_eq!(strict_origin_fast_str_or_stop(b"/"), Ok("/"));
    assert_eq!(
      strict_origin_fast_str_or_stop(b"/api/v1/users?q=1"),
      Ok("/api/v1/users?q=1")
    );
    assert_eq!(strict_origin_fast_str_or_stop(b"/abcdef%20"), Err(7));
    assert_eq!(strict_origin_fast_str_or_stop(b"/good /bad"), Err(5));
    assert_eq!(strict_origin_fast_str_or_stop(b"/a\xFF"), Err(2));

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

    // Relaxed origin ASCII fast path across lengths 0..=24 (tail + overlapping tail).
    assert_eq!(relaxed_origin_ascii_str(b""), None);
    assert_eq!(relaxed_origin_ascii_str(b"no-slash"), None);
    for len in 1..=24 {
      let mut buf = [b'x'; 24];
      buf[0] = b'/';
      assert_eq!(
        relaxed_origin_ascii_str(&buf[..len]),
        Some(core::str::from_utf8(&buf[..len]).unwrap())
      );
      for pos in 1..len {
        buf[..len].fill(b'x');
        buf[0] = b'/';
        buf[pos] = b' ';
        assert_eq!(relaxed_origin_ascii_str(&buf[..len]), None);
        buf[pos] = 0x80;
        assert_eq!(relaxed_origin_ascii_str(&buf[..len]), None);
      }
    }
  }

  #[test]
  fn find_colon_ascii_rejects_non_ascii_before_colon_and_accepts_after() {
    for len in 1..=20 {
      let mut buf = [b'a'; 24];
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
}
