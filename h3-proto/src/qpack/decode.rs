//! QPACK field-section decoder (RFC 9204 §4.5), static-table-only. Rejects all
//! dynamic-table references (Indexed / Literal-name-ref with T=0, post-base
//! representations, and any non-zero Required Insert Count or Base). Raw string
//! literals borrow the input; Huffman literals are decoded into a scratch
//! buffer, so a yielded [`Pair`] is valid only until the next [`FieldLines::next`]
//! call (the scratch is reused per call).

use core::num::NonZeroUsize;

use super::{
  FIELD_LINE_OVERHEAD, QpackError, SectionLimits, huffman, int::decode_int, static_table,
};
use crate::error::TruncatedDetail;

/// Scratch storage for Huffman-decoded names/values: a caller-supplied slice
/// (no-alloc) or an internally-owned buffer.
enum Scratch<'a> {
  Borrowed(&'a mut [u8]),
  #[cfg(any(feature = "std", feature = "alloc"))]
  Owned(std::vec::Vec<u8>),
}

impl Scratch<'_> {
  #[inline]
  fn buf(&mut self) -> &mut [u8] {
    match self {
      Self::Borrowed(b) => b,
      #[cfg(any(feature = "std", feature = "alloc"))]
      Self::Owned(v) => v.as_mut_slice(),
    }
  }
}

/// Maximum number of decoded field lines stored inline per [`SectionCache`].
/// Sections with more lines fall back transparently to streaming QPACK decode.
pub(crate) const SECTION_CACHE_CAP: usize = 64;

const TAG_SHIFT: u32 = 30;
const START_SHIFT: u32 = 15;
const SPAN_MASK: u32 = 0x7fff;
const MAX_SPAN: usize = 0x7fff;
const TAG_STATIC_NAME: u32 = 0;
const TAG_STATIC_VALUE: u32 = 1;
const TAG_RAW: u32 = 2;
const TAG_SCRATCH: u32 = 3;

/// Compact descriptor for one validated field name or value in a cached section.
///
/// Packed into 4 bytes: bits `31..30` hold the source tag (`0` static name,
/// `1` static value, `2` raw input span, `3` Huffman-decoded scratch span);
/// static variants store the static-table index in bits `7..0`, and span
/// variants store `(start: 15 bits, len: 15 bits)` for offsets and lengths
/// up to `32_767`.
#[derive(Clone, Copy)]
struct CachedStr(u32);

impl CachedStr {
  const EMPTY: Self = Self(0);

  const fn static_name(index: u8) -> Self {
    Self(index as u32)
  }

  const fn static_value(index: u8) -> Self {
    Self(TAG_STATIC_VALUE.wrapping_shl(TAG_SHIFT) | (index as u32))
  }

  fn raw(start: usize, len: usize) -> Option<Self> {
    Self::pack_span(TAG_RAW, start, len)
  }

  fn scratch(start: usize, len: usize) -> Option<Self> {
    Self::pack_span(TAG_SCRATCH, start, len)
  }

  fn pack_span(tag: u32, start: usize, len: usize) -> Option<Self> {
    if start > MAX_SPAN || len > MAX_SPAN {
      return None;
    }
    let start_u32 = u32::try_from(start).ok()?;
    let len_u32 = u32::try_from(len).ok()?;
    Some(Self(
      tag.wrapping_shl(TAG_SHIFT) | start_u32.wrapping_shl(START_SHIFT) | len_u32,
    ))
  }

  fn span(self) -> (usize, usize) {
    let start = u16::try_from(self.0.wrapping_shr(START_SHIFT) & SPAN_MASK).unwrap_or(u16::MAX);
    let len = u16::try_from(self.0 & SPAN_MASK).unwrap_or(u16::MAX);
    (usize::from(start), usize::from(len))
  }

  fn resolve_name<'a>(self, input: &'a [u8], scratch: &'a [u8]) -> Result<&'a str, QpackError> {
    match self.0.wrapping_shr(TAG_SHIFT) {
      TAG_STATIC_NAME => {
        let [idx, ..] = self.0.to_le_bytes();
        static_table::entry(usize::from(idx))
          .map(|(name, _)| name)
          .ok_or(QpackError::BadStaticIndex)
      }
      TAG_STATIC_VALUE => {
        let [idx, ..] = self.0.to_le_bytes();
        static_table::entry(usize::from(idx))
          .map(|(_, value)| value)
          .ok_or(QpackError::BadStaticIndex)
      }
      TAG_RAW => {
        let (start, len) = self.span();
        let bytes = checked_span(input, start, len)?;
        core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)
      }
      _ => {
        let (start, len) = self.span();
        let bytes = checked_span(scratch, start, len)?;
        core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)
      }
    }
  }

  fn resolve_value<'a>(self, input: &'a [u8], scratch: &'a [u8]) -> Result<&'a [u8], QpackError> {
    match self.0.wrapping_shr(TAG_SHIFT) {
      TAG_STATIC_NAME => {
        let [idx, ..] = self.0.to_le_bytes();
        static_table::entry(usize::from(idx))
          .map(|(name, _)| name.as_bytes())
          .ok_or(QpackError::BadStaticIndex)
      }
      TAG_STATIC_VALUE => {
        let [idx, ..] = self.0.to_le_bytes();
        static_table::entry(usize::from(idx))
          .map(|(_, value)| value.as_bytes())
          .ok_or(QpackError::BadStaticIndex)
      }
      TAG_RAW => {
        let (start, len) = self.span();
        checked_span(input, start, len)
      }
      _ => {
        let (start, len) = self.span();
        checked_span(scratch, start, len)
      }
    }
  }
}

/// One validated `(name, value, never_index)` line stored in a [`SectionCache`].
#[derive(Clone, Copy)]
pub(crate) struct CachedLine {
  name: CachedStr,
  value: CachedStr,
  never_index: bool,
}

impl CachedLine {
  const EMPTY: Self = Self {
    name: CachedStr::EMPTY,
    value: CachedStr::EMPTY,
    never_index: false,
  };
}

/// Validated descriptor payload stored inside [`SectionCache`] once mandatory
/// first-section decoding begins.
struct CachedSection {
  lines: [CachedLine; SECTION_CACHE_CAP],
  len: usize,
  acc_end: NonZeroUsize,
}

impl CachedSection {
  #[inline]
  const fn empty(acc_end: NonZeroUsize) -> Self {
    Self {
      lines: [CachedLine::EMPTY; SECTION_CACHE_CAP],
      len: 0,
      acc_end,
    }
  }
}

/// Stack-resident single-section cache of decoded QPACK field lines.
///
/// Lives on `stream::Items` (not on `Stream` or `Connection`) so persistent state
/// machines keep their compact inline footprint and cached scratch spans never
/// outlive the transient `scratch` slice of a single `handle` / `handle_stream` call.
///
/// The empty state uses a payload-free `Option::None` (niche-packed on
/// `CachedSection::acc_end`), so `Stream::handle` writes only the discriminant on
/// DATA-only, post-`headers_seen`, and fragmented HEADERS reads without
/// initializing the descriptor array.
pub(crate) struct SectionCache {
  inner: Option<CachedSection>,
}

impl SectionCache {
  /// An empty cache holding no field section.
  #[inline]
  pub(crate) fn empty() -> Self {
    Self { inner: None }
  }

  /// Drops any cached state; called before another section or its Huffman strings take the
  /// place of the cached one.
  #[inline]
  pub(crate) fn clear(&mut self) {
    self.inner = None;
  }

  /// Whether this cache currently holds no section payload (`Option::None`).
  #[cfg(test)]
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.inner.is_none()
  }

  /// Whether cached lines are ready for the section of `acc_end` octets.
  #[inline]
  pub(crate) fn has_lines_for(&self, acc_end: usize) -> bool {
    self
      .inner
      .as_ref()
      .is_some_and(|section| section.acc_end.get() == acc_end)
  }

  /// Returns the cached line slice when this cache holds validated lines for the section
  /// of `acc_end` octets.
  #[inline]
  pub(crate) fn lines_for(&self, acc_end: usize) -> Option<&[CachedLine]> {
    match &self.inner {
      Some(section) if section.acc_end.get() == acc_end => section.lines.get(..section.len),
      _ => None,
    }
  }
}

/// Error returned by [`decode_and_cache`], separating wire QPACK decoding
/// violations from local decoder limits (`Buffer`) and non-UTF-8 field names
/// (`InvalidString`).
#[derive(Debug)]
pub(crate) enum DecodeSectionError {
  /// A wire QPACK decoding violation (`QPACK_DECOMPRESSION_FAILED`).
  Protocol(QpackError),
  /// A local decoder limit (single-line scratch overflow or decoded section
  /// line/byte cap) with no wire error anywhere in the section.
  LocalLimit,
  /// A field name contained non-UTF-8 octets (malformed HTTP field name) with
  /// no wire QPACK error anywhere in the section.
  InvalidFieldName,
}

/// Where a decoded name or value comes from in streaming mode: a static-table
/// `&'static str`, a raw (un-Huffman-coded) span of the input, or a Huffman-coded
/// span to be decoded into the scratch.
enum Src {
  Static(&'static str),
  Raw { start: usize, len: usize },
  Huff { start: usize, len: usize },
}

/// Compact source descriptor for [`decode_and_cache`]: stores static-table entries
/// by `u8` index so `(CachedSrc, CachedSrc)` stays compact while preserving static
/// indices for [`CachedStr`].
#[derive(Clone, Copy)]
enum CachedSrc {
  StaticName(u8),
  StaticValue(u8),
  Raw { start: usize, len: usize },
  Huff { start: usize, len: usize },
}

impl CachedSrc {
  fn into_src(self) -> Result<Src, QpackError> {
    match self {
      Self::StaticName(idx) => static_table::entry(usize::from(idx))
        .map(|(name, _)| Src::Static(name))
        .ok_or(QpackError::BadStaticIndex),
      Self::StaticValue(idx) => static_table::entry(usize::from(idx))
        .map(|(_, value)| Src::Static(value))
        .ok_or(QpackError::BadStaticIndex),
      Self::Raw { start, len } => Ok(Src::Raw { start, len }),
      Self::Huff { start, len } => Ok(Src::Huff { start, len }),
    }
  }
}

/// A decoded `(name, value)` pair carrying the RFC 9204 §7.1.3 never-indexed
/// (`N`) flag.
///
/// Field names are validated UTF-8 (`&str`); field values are raw byte slices
/// (`&[u8]`) so RFC 9110 §5.5 `obs-text` (`0x80..=0xFF`) is preserved without
/// UTF-8 rejection.
///
/// Valid only until the next [`FieldLines::next`] call: Huffman-decoded names
/// and values are materialized into a scratch buffer that the next call reuses.
pub struct Pair<'b> {
  name: &'b str,
  value: &'b [u8],
  never_index: bool,
}

impl<'b> Pair<'b> {
  /// The field name.
  #[inline]
  pub const fn name(&self) -> &'b str {
    self.name
  }

  /// The raw field value bytes (may carry RFC 9110 §5.5 `obs-text`).
  #[inline]
  pub const fn value(&self) -> &'b [u8] {
    self.value
  }

  /// Returns the field value as UTF-8 if it contains only valid UTF-8 octets.
  #[inline]
  pub fn value_str(&self) -> Option<&'b str> {
    core::str::from_utf8(self.value).ok()
  }

  /// Returns `true` when this field line was encoded with the QPACK
  /// never-indexed literal representation (RFC 9204 §7.1.3).
  /// Intermediaries MUST preserve this flag when re-encoding.
  #[inline]
  pub const fn never_index(&self) -> bool {
    self.never_index
  }
}

enum FieldLinesInner<'a> {
  Stream {
    input: &'a [u8],
    pos: usize,
    scratch: Scratch<'a>,
    failed: Option<QpackError>,
  },
  Cached {
    input: &'a [u8],
    scratch: &'a [u8],
    lines: &'a [CachedLine],
    index: usize,
  },
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  Dynamic {
    lines: &'a [super::OwnedHeaderField],
    index: usize,
  },
}

/// A lending iterator over the field lines of a QPACK field section.
///
/// Construct with [`decode_field_section_into`] (no-alloc, caller scratch) or
/// `decode_field_section` (owned scratch). Call [`FieldLines::next`] until it
/// returns `Ok(None)`.
///
/// Once a wire QPACK error is returned, every subsequent [`FieldLines::next`]
/// call returns that same error. Local limits ([`QpackError::Buffer`] and
/// [`QpackError::InvalidString`]) remain resumable so callers can continue
/// scanning for later wire errors.
///
/// The owned-scratch constructor is named in plain code rather than linked: it
/// exists only under `alloc`/`std`, and an intra-doc link to a gated item is a
/// rustdoc error in every build without it. This type is not gated.
pub struct FieldLines<'a> {
  inner: FieldLinesInner<'a>,
}

/// Internal value locator inside streaming `input` (raw/static or Huffman).
#[derive(Clone, Copy)]
enum StreamValue<'a> {
  Bytes(&'a [u8]),
  Huffman(&'a [u8]),
}

impl FieldLines<'_> {
  /// Returns the current cursor position (`pos` for streaming, `index` for
  /// cached or dynamic sections) before a validation pass starts.
  #[inline]
  pub(crate) const fn cursor(&self) -> usize {
    match &self.inner {
      FieldLinesInner::Stream { pos, .. } => *pos,
      FieldLinesInner::Cached { index, .. } => *index,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      FieldLinesInner::Dynamic { index, .. } => *index,
    }
  }

  /// Compares the decoded octets of the two already-validated field lines at
  /// 0-based offsets `a_off` and `b_off` from `start_cursor` for exact
  /// equality.
  ///
  /// For cached and dynamic sections, compares the borrowed slices directly.
  /// For streaming sections, re-walks from `start_cursor` to recover both
  /// value locators and compares raw/static slices directly or Huffman-coded
  /// values via the nibble DFA (reusing the now-idle scratch buffer only when
  /// both lines were Huffman-coded).
  #[cold]
  #[inline(never)]
  pub(crate) fn values_equal_at(
    &mut self,
    start_cursor: usize,
    a_off: usize,
    b_off: usize,
  ) -> bool {
    match &mut self.inner {
      FieldLinesInner::Cached {
        input,
        scratch,
        lines,
        ..
      } => {
        let Some(a_idx) = start_cursor.checked_add(a_off) else {
          return false;
        };
        let Some(b_idx) = start_cursor.checked_add(b_off) else {
          return false;
        };
        let Some(a) = lines
          .get(a_idx)
          .and_then(|line| cold_resolve_cached_value(line.value, input, scratch))
        else {
          return false;
        };
        let Some(b) = lines
          .get(b_idx)
          .and_then(|line| cold_resolve_cached_value(line.value, input, scratch))
        else {
          return false;
        };
        a == b
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      FieldLinesInner::Dynamic { lines, .. } => {
        let Some(a_idx) = start_cursor.checked_add(a_off) else {
          return false;
        };
        let Some(b_idx) = start_cursor.checked_add(b_off) else {
          return false;
        };
        let (Some(a), Some(b)) = (lines.get(a_idx), lines.get(b_idx)) else {
          return false;
        };
        a.value.as_slice() == b.value.as_slice()
      }
      FieldLinesInner::Stream { input, scratch, .. } => {
        let (Some(a), Some(b)) = stream_values_at(input, start_cursor, a_off, b_off) else {
          return false;
        };
        match (a, b) {
          (StreamValue::Bytes(x), StreamValue::Bytes(y)) => x == y,
          (StreamValue::Bytes(x), StreamValue::Huffman(enc))
          | (StreamValue::Huffman(enc), StreamValue::Bytes(x)) => huffman::decoded_eq(enc, x),
          (StreamValue::Huffman(enc_a), StreamValue::Huffman(enc_b)) => {
            let buf = scratch.buf();
            let Ok(len) = huffman::decode(enc_a, buf) else {
              return false;
            };
            let Some(decoded_a) = buf.get(..len) else {
              return false;
            };
            huffman::decoded_eq(enc_b, decoded_a)
          }
        }
      }
    }
  }
}

/// Cold twin of [`CachedStr::resolve_value`] so `values_equal_at` adds no
/// extra caller to the hot `next_cached` helpers.
#[cold]
#[inline(never)]
fn cold_resolve_cached_value<'a>(
  str_ref: CachedStr,
  input: &'a [u8],
  scratch: &'a [u8],
) -> Option<&'a [u8]> {
  let tag = str_ref.0.wrapping_shr(TAG_SHIFT);
  match tag {
    TAG_STATIC_NAME => {
      let [idx, ..] = str_ref.0.to_le_bytes();
      static_table::entry(usize::from(idx)).map(|(name, _)| name.as_bytes())
    }
    TAG_STATIC_VALUE => {
      let [idx, ..] = str_ref.0.to_le_bytes();
      static_table::entry(usize::from(idx)).map(|(_, value)| value.as_bytes())
    }
    _ => {
      let start = usize::from(
        u16::try_from(str_ref.0.wrapping_shr(START_SHIFT) & SPAN_MASK).unwrap_or(u16::MAX),
      );
      let len = usize::from(u16::try_from(str_ref.0 & SPAN_MASK).unwrap_or(u16::MAX));
      let end = start.checked_add(len)?;
      let buf = if tag == TAG_RAW { input } else { scratch };
      buf.get(start..end)
    }
  }
}

/// Cold string reader for [`cold_parse_line_value`], keeping hot `parse_line`
/// single-caller for `next_stream`.
#[cold]
#[inline(never)]
fn cold_read_str<'a>(
  input: &'a [u8],
  pos: &mut usize,
  prefix_bits: u32,
  huff_mask: u8,
) -> Option<StreamValue<'a>> {
  let &b = input.get(*pos)?;
  let huff = (b & huff_mask) != 0;
  let (consumed, len) = decode_int(input.get(*pos..)?, prefix_bits).ok()?;
  *pos = pos.saturating_add(consumed);
  let len = usize::try_from(len).ok()?;
  let start = *pos;
  let end = start.checked_add(len)?;
  let slice = input.get(start..end)?;
  *pos = end;
  Some(if huff {
    StreamValue::Huffman(slice)
  } else {
    StreamValue::Bytes(slice)
  })
}

/// Cold single-line value extractor for streaming [`FieldLines::values_equal_at`].
#[cold]
#[inline(never)]
fn cold_parse_line_value<'a>(input: &'a [u8], pos: &mut usize) -> Option<StreamValue<'a>> {
  let &b = input.get(*pos)?;
  if b & 0x80 != 0 {
    if b & 0x40 == 0 {
      return None;
    }
    let (consumed, index) = decode_int(input.get(*pos..)?, 6).ok()?;
    *pos = pos.saturating_add(consumed);
    let idx = usize::try_from(index).ok()?;
    let (_, value) = static_table::entry(idx)?;
    Some(StreamValue::Bytes(value.as_bytes()))
  } else if b & 0x40 != 0 {
    if b & 0x10 == 0 {
      return None;
    }
    let (consumed, _) = decode_int(input.get(*pos..)?, 4).ok()?;
    *pos = pos.saturating_add(consumed);
    cold_read_str(input, pos, 7, 0x80)
  } else if b & 0x20 != 0 {
    let _ = cold_read_str(input, pos, 3, 0x08)?;
    cold_read_str(input, pos, 7, 0x80)
  } else {
    None
  }
}

/// Re-walks already-decoded streaming field lines from `pos` to recover the
/// immutable value locators at 0-based indices `a_off` and `b_off`.
#[cold]
#[inline(never)]
fn stream_values_at(
  input: &[u8],
  mut pos: usize,
  a_off: usize,
  b_off: usize,
) -> (Option<StreamValue<'_>>, Option<StreamValue<'_>>) {
  let last = a_off.max(b_off);
  let mut a = None;
  let mut b = None;
  for idx in 0..=last {
    let Some(val) = cold_parse_line_value(input, &mut pos) else {
      return (None, None);
    };
    if idx == a_off {
      a = Some(val);
      if b_off == a_off {
        b = a;
      }
    } else if idx == b_off {
      b = Some(val);
    }
  }
  (a, b)
}

impl FieldLines<'_> {
  /// Decodes the next field line, or `Ok(None)` at the end of the section.
  ///
  /// The returned [`Pair`] borrows either the input (raw / static) or the
  /// internal scratch (Huffman) and is invalidated by the next call.
  // This is a lending iterator: each `Pair` borrows `self` (the per-call scratch
  // is reused), so the borrow `next` returns outlives no `self`-distinct
  // `Item` and `std::iter::Iterator` cannot be implemented.
  #[inline]
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Result<Option<Pair<'_>>, QpackError> {
    match &mut self.inner {
      FieldLinesInner::Stream {
        input,
        pos,
        scratch,
        failed,
      } => next_stream(input, pos, scratch.buf(), failed),
      FieldLinesInner::Cached {
        input,
        scratch,
        lines,
        index,
      } => next_cached(input, scratch, lines, index),
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      FieldLinesInner::Dynamic { lines, index } => next_dynamic(lines, index),
    }
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn next_dynamic<'a>(
  lines: &'a [super::OwnedHeaderField],
  index: &mut usize,
) -> Result<Option<Pair<'a>>, QpackError> {
  let Some(field) = lines.get(*index) else {
    return Ok(None);
  };
  *index = index.saturating_add(1);
  Ok(Some(Pair {
    name: field.name.as_str(),
    value: field.value.as_slice(),
    never_index: field.never_index,
  }))
}

fn next_stream<'a>(
  input: &'a [u8],
  pos: &mut usize,
  buf: &'a mut [u8],
  failed: &mut Option<QpackError>,
) -> Result<Option<Pair<'a>>, QpackError> {
  if let Some(err) = *failed {
    return Err(err);
  }
  if *pos >= input.len() {
    return Ok(None);
  }
  let (name_src, value_src, never_index) = match parse_line(input, pos) {
    Ok(parts) => parts,
    Err(err) => {
      *failed = Some(err);
      return Err(err);
    }
  };
  let (name, value) = match materialize(input, buf, name_src, value_src) {
    Ok(pair) => pair,
    Err(err) => {
      if !matches!(err, QpackError::Buffer(_) | QpackError::InvalidString) {
        *failed = Some(err);
      }
      return Err(err);
    }
  };
  Ok(Some(Pair {
    name,
    value,
    never_index,
  }))
}

fn next_cached<'a>(
  input: &'a [u8],
  scratch: &'a [u8],
  lines: &[CachedLine],
  index: &mut usize,
) -> Result<Option<Pair<'a>>, QpackError> {
  let Some(&line) = lines.get(*index) else {
    return Ok(None);
  };
  *index = index.saturating_add(1);
  let name = line.name.resolve_name(input, scratch)?;
  let value = line.value.resolve_value(input, scratch)?;
  Ok(Some(Pair {
    name,
    value,
    never_index: line.never_index,
  }))
}

/// Parses ONE field line starting at `*pos`, advancing `*pos` past it and
/// returning index-based descriptors for the name, value, and RFC 9204 §7.1.3
/// never-indexed (`N`) flag. This phase only reads `input` and writes `*pos`
/// (it materializes no borrows).
fn parse_line(input: &[u8], pos: &mut usize) -> Result<(Src, Src, bool), QpackError> {
  let &b = input
    .get(*pos)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  if b & 0x80 != 0 {
    // Indexed Field Line: 1 T index(6+).
    if b & 0x40 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, index) = decode_int(rest, 6)?;
    *pos = pos.saturating_add(consumed);
    let (name, value) = static_pair(index)?;
    Ok((Src::Static(name), Src::Static(value), false))
  } else if b & 0x40 != 0 {
    // Literal With Name Reference: 0 1 N T nameidx(4+) ; value.
    if b & 0x10 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let never_index = (b & 0x20) != 0;
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, nameidx) = decode_int(rest, 4)?;
    *pos = pos.saturating_add(consumed);
    let (name, _) = static_pair(nameidx)?;
    let value = parse_value(input, pos)?;
    Ok((Src::Static(name), value, never_index))
  } else if b & 0x20 != 0 {
    // Literal With Literal Name: 0 0 1 N H namelen(3+) ; name ; value.
    let never_index = (b & 0x10) != 0;
    let huff_name = (b & 0x08) != 0;
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    // The 3-bit prefix masks b & 0x07; the H bit (0x08) is above the prefix and
    // is not part of the integer.
    let (consumed, namelen) = decode_int(rest, 3)?;
    *pos = pos.saturating_add(consumed);
    let name = read_string(input, pos, namelen, huff_name)?;
    let value = parse_value(input, pos)?;
    Ok((name, value, never_index))
  } else {
    // 0001xxxx Indexed Post-Base or 0000xxxx Literal Post-Base Name Ref: both
    // are dynamic-table representations.
    Err(QpackError::DynamicReference)
  }
}

/// Parses a value string: H is bit 7, the length uses a 7-bit prefix.
fn parse_value(input: &[u8], pos: &mut usize) -> Result<Src, QpackError> {
  let &b = input
    .get(*pos)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let huff = (b & 0x80) != 0;
  let rest = input
    .get(*pos..)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let (consumed, len) = decode_int(rest, 7)?;
  *pos = pos.saturating_add(consumed);
  read_string(input, pos, len, huff)
}

/// Bounds-checks the `[start, start + len)` span of `input`, returning the bytes
/// or [`QpackError::Truncated`] if it runs off the end (or `start + len`
/// overflows).
fn checked_span(input: &[u8], start: usize, len: usize) -> Result<&[u8], QpackError> {
  let end = start
    .checked_add(len)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  input
    .get(start..end)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))
}

/// Records a string span of `len` bytes at `*pos`, advancing `*pos` past it.
/// Bounds-checks the span (truncated input → [`QpackError::Truncated`]).
fn read_string(input: &[u8], pos: &mut usize, len: u64, huff: bool) -> Result<Src, QpackError> {
  let len = usize::try_from(len).map_err(|_| QpackError::BadInteger)?;
  let start = *pos;
  checked_span(input, start, len)?;
  *pos = start.saturating_add(len);
  if huff {
    Ok(Src::Huff { start, len })
  } else {
    Ok(Src::Raw { start, len })
  }
}

/// Looks up a static-table entry, rejecting out-of-range indices.
fn static_pair(index: u64) -> Result<(&'static str, &'static str), QpackError> {
  let index = usize::try_from(index).map_err(|_| QpackError::BadStaticIndex)?;
  static_table::entry(index).ok_or(QpackError::BadStaticIndex)
}

/// Validates a static-table index for caching, returning its `u8` index.
fn static_index(index: u64) -> Result<u8, QpackError> {
  let idx = usize::try_from(index).map_err(|_| QpackError::BadStaticIndex)?;
  let _ = static_table::entry(idx).ok_or(QpackError::BadStaticIndex)?;
  u8::try_from(idx).map_err(|_| QpackError::BadStaticIndex)
}

/// Parses ONE field line starting at `*pos` into compact [`CachedSrc`]
/// descriptors plus the RFC 9204 §7.1.3 never-indexed (`N`) flag.
fn parse_line_cached(
  input: &[u8],
  pos: &mut usize,
) -> Result<(CachedSrc, CachedSrc, bool), QpackError> {
  let &b = input
    .get(*pos)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  if b & 0x80 != 0 {
    if b & 0x40 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, index) = decode_int(rest, 6)?;
    *pos = pos.saturating_add(consumed);
    let idx = static_index(index)?;
    Ok((
      CachedSrc::StaticName(idx),
      CachedSrc::StaticValue(idx),
      false,
    ))
  } else if b & 0x40 != 0 {
    if b & 0x10 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let never_index = (b & 0x20) != 0;
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, nameidx) = decode_int(rest, 4)?;
    *pos = pos.saturating_add(consumed);
    let idx = static_index(nameidx)?;
    let value = parse_value_cached(input, pos)?;
    Ok((CachedSrc::StaticName(idx), value, never_index))
  } else if b & 0x20 != 0 {
    let never_index = (b & 0x10) != 0;
    let huff_name = (b & 0x08) != 0;
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, namelen) = decode_int(rest, 3)?;
    *pos = pos.saturating_add(consumed);
    let name = read_string_cached(input, pos, namelen, huff_name)?;
    let value = parse_value_cached(input, pos)?;
    Ok((name, value, never_index))
  } else {
    Err(QpackError::DynamicReference)
  }
}

fn parse_value_cached(input: &[u8], pos: &mut usize) -> Result<CachedSrc, QpackError> {
  let &b = input
    .get(*pos)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let huff = (b & 0x80) != 0;
  let rest = input
    .get(*pos..)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let (consumed, len) = decode_int(rest, 7)?;
  *pos = pos.saturating_add(consumed);
  read_string_cached(input, pos, len, huff)
}

fn read_string_cached(
  input: &[u8],
  pos: &mut usize,
  len: u64,
  huff: bool,
) -> Result<CachedSrc, QpackError> {
  let len = usize::try_from(len).map_err(|_| QpackError::BadInteger)?;
  let start = *pos;
  checked_span(input, start, len)?;
  *pos = start.saturating_add(len);
  if huff {
    Ok(CachedSrc::Huff { start, len })
  } else {
    Ok(CachedSrc::Raw { start, len })
  }
}

/// Materializes the name (`&str`) and raw value bytes (`&[u8]`) from their
/// descriptors, Huffman-decoding into `buf` as needed. The two Huffman regions
/// are placed disjointly so both can be borrowed at once.
fn materialize<'a>(
  input: &'a [u8],
  buf: &'a mut [u8],
  name_src: Src,
  value_src: Src,
) -> Result<(&'a str, &'a [u8]), QpackError> {
  match (name_src, value_src) {
    (Src::Huff { start: ns, len: nl }, Src::Huff { start: vs, len: vl }) => {
      // Decode name into the front of the scratch, value into the region after
      // it, then split into two disjoint immutable slices. If name decoding
      // exhausts `buf`, still wire-validate `value_bytes` (zero-byte output) so a
      // Huffman wire error in the value is never masked by `QpackError::Buffer`.
      let name_bytes = huff_span(input, ns, nl)?;
      let value_bytes = huff_span(input, vs, vl)?;
      let name_written = huffman::decode(name_bytes, buf)
        .map_err(|err| validate_value_on_name_overflow(value_bytes, err))?;
      let (name_region, rest) = buf
        .split_at_mut_checked(name_written)
        .ok_or(QpackError::BadInteger)?;
      let value_written = huffman::decode(value_bytes, rest)?;
      let value_region = rest.get(..value_written).ok_or(QpackError::BadInteger)?;
      let name = str_from_huff(name_region)?;
      Ok((name, value_region))
    }
    (Src::Huff { start, len }, value_src) => {
      let name_bytes = huff_span(input, start, len)?;
      let written = huffman::decode(name_bytes, buf)?;
      let name_region = buf.get(..written).ok_or(QpackError::BadInteger)?;
      let name = str_from_huff(name_region)?;
      let value = non_huff_bytes(input, value_src)?;
      Ok((name, value))
    }
    (name_src, Src::Huff { start, len }) => {
      let value_bytes = huff_span(input, start, len)?;
      let written = huffman::decode(value_bytes, buf)?;
      let value_region = buf.get(..written).ok_or(QpackError::BadInteger)?;
      let name = non_huff_str(input, name_src)?;
      Ok((name, value_region))
    }
    (name_src, value_src) => {
      let name = non_huff_str(input, name_src)?;
      let value = non_huff_bytes(input, value_src)?;
      Ok((name, value))
    }
  }
}

/// The Huffman-coded bytes of a `Huff` span (bounds-checked).
fn huff_span(input: &[u8], start: usize, len: usize) -> Result<&[u8], QpackError> {
  checked_span(input, start, len)
}

/// Resolves a `Static` or `Raw` descriptor to a `&str` borrowing the input.
fn non_huff_str(input: &[u8], src: Src) -> Result<&str, QpackError> {
  match src {
    Src::Static(s) => Ok(s),
    Src::Raw { start, len } => {
      let bytes = checked_span(input, start, len)?;
      core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)
    }
    // Huffman is materialized by the caller against the scratch.
    Src::Huff { .. } => Err(QpackError::InvalidString),
  }
}

/// Resolves a `Static` or `Raw` value descriptor to raw bytes borrowing the
/// input (no UTF-8 check, preserving RFC 9110 §5.5 `obs-text`).
fn non_huff_bytes(input: &[u8], src: Src) -> Result<&[u8], QpackError> {
  match src {
    Src::Static(s) => Ok(s.as_bytes()),
    Src::Raw { start, len } => checked_span(input, start, len),
    Src::Huff { .. } => Err(QpackError::BadInteger),
  }
}

/// Validates a non-Huffman field-name descriptor as UTF-8 and builds
/// `(Option<CachedStr>, decoded_len)`.
fn cached_non_huff_name(
  input: &[u8],
  src: CachedSrc,
) -> Result<(Option<CachedStr>, usize), QpackError> {
  match src {
    CachedSrc::StaticName(index) => {
      let len = static_table::entry(usize::from(index))
        .map(|(n, _)| n.len())
        .ok_or(QpackError::BadStaticIndex)?;
      Ok((Some(CachedStr::static_name(index)), len))
    }
    CachedSrc::StaticValue(index) => {
      let len = static_table::entry(usize::from(index))
        .map(|(_, v)| v.len())
        .ok_or(QpackError::BadStaticIndex)?;
      Ok((Some(CachedStr::static_value(index)), len))
    }
    CachedSrc::Raw { start, len } => {
      let bytes = checked_span(input, start, len)?;
      let _ = core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)?;
      Ok((CachedStr::raw(start, len), len))
    }
    CachedSrc::Huff { .. } => Err(QpackError::InvalidString),
  }
}

/// Builds `(Option<CachedStr>, decoded_len)` for a non-Huffman field-value
/// descriptor without UTF-8 rejection (preserving RFC 9110 §5.5 `obs-text`).
fn cached_non_huff_value(
  input: &[u8],
  src: CachedSrc,
) -> Result<(Option<CachedStr>, usize), QpackError> {
  match src {
    CachedSrc::StaticName(index) => {
      let len = static_table::entry(usize::from(index))
        .map(|(n, _)| n.len())
        .ok_or(QpackError::BadStaticIndex)?;
      Ok((Some(CachedStr::static_name(index)), len))
    }
    CachedSrc::StaticValue(index) => {
      let len = static_table::entry(usize::from(index))
        .map(|(_, v)| v.len())
        .ok_or(QpackError::BadStaticIndex)?;
      Ok((Some(CachedStr::static_value(index)), len))
    }
    CachedSrc::Raw { start, len } => {
      let _ = checked_span(input, start, len)?;
      Ok((CachedStr::raw(start, len), len))
    }
    CachedSrc::Huff { .. } => Err(QpackError::BadInteger),
  }
}

/// Materializes one field line append-only into `scratch[scratch_used..]`
/// without overwriting earlier cached lines, returning
/// `(Option<CachedLine>, new_used, decoded_line_bytes)`.
///
/// Preserves [`materialize`]'s wire-over-local error precedence: Huffman wire
/// decoding always runs before name UTF-8 validation, and a name-side `Buffer`
/// error still wire-validates a Huffman value. Field values are raw bytes.
fn materialize_cached(
  input: &[u8],
  scratch: &mut [u8],
  scratch_used: usize,
  name_src: CachedSrc,
  value_src: CachedSrc,
  never_index: bool,
) -> Result<(Option<CachedLine>, usize, usize), QpackError> {
  match (name_src, value_src) {
    (CachedSrc::Huff { start: ns, len: nl }, CachedSrc::Huff { start: vs, len: vl }) => {
      let name_bytes = huff_span(input, ns, nl)?;
      let value_bytes = huff_span(input, vs, vl)?;
      let tail = scratch
        .get_mut(scratch_used..)
        .ok_or(QpackError::BadInteger)?;
      let name_written = huffman::decode(name_bytes, tail)
        .map_err(|err| validate_value_on_name_overflow(value_bytes, err))?;
      let (name_region, rest) = tail
        .split_at_mut_checked(name_written)
        .ok_or(QpackError::BadInteger)?;
      let value_written = huffman::decode(value_bytes, rest)?;
      let _ = rest.get(..value_written).ok_or(QpackError::BadInteger)?;
      let _ = str_from_huff(name_region)?;
      let value_start = scratch_used
        .checked_add(name_written)
        .ok_or(QpackError::BadInteger)?;
      let new_used = value_start
        .checked_add(value_written)
        .ok_or(QpackError::BadInteger)?;
      let line = match (
        CachedStr::scratch(scratch_used, name_written),
        CachedStr::scratch(value_start, value_written),
      ) {
        (Some(name), Some(value)) => Some(CachedLine {
          name,
          value,
          never_index,
        }),
        _ => None,
      };
      let cost = name_written
        .saturating_add(value_written)
        .saturating_add(FIELD_LINE_OVERHEAD);
      Ok((line, new_used, cost))
    }
    (CachedSrc::Huff { start, len }, value_src) => {
      let name_bytes = huff_span(input, start, len)?;
      let tail = scratch
        .get_mut(scratch_used..)
        .ok_or(QpackError::BadInteger)?;
      let written = huffman::decode(name_bytes, tail)?;
      let name_region = tail.get(..written).ok_or(QpackError::BadInteger)?;
      let _ = str_from_huff(name_region)?;
      let (value_cached, val_len) = cached_non_huff_value(input, value_src)?;
      let new_used = scratch_used
        .checked_add(written)
        .ok_or(QpackError::BadInteger)?;
      let line = match (CachedStr::scratch(scratch_used, written), value_cached) {
        (Some(name), Some(value)) => Some(CachedLine {
          name,
          value,
          never_index,
        }),
        _ => None,
      };
      let cost = written
        .saturating_add(val_len)
        .saturating_add(FIELD_LINE_OVERHEAD);
      Ok((line, new_used, cost))
    }
    (name_src, CachedSrc::Huff { start, len }) => {
      let value_bytes = huff_span(input, start, len)?;
      let tail = scratch
        .get_mut(scratch_used..)
        .ok_or(QpackError::BadInteger)?;
      let written = huffman::decode(value_bytes, tail)?;
      let _ = tail.get(..written).ok_or(QpackError::BadInteger)?;
      let (name_cached, name_len) = cached_non_huff_name(input, name_src)?;
      let new_used = scratch_used
        .checked_add(written)
        .ok_or(QpackError::BadInteger)?;
      let line = match (name_cached, CachedStr::scratch(scratch_used, written)) {
        (Some(name), Some(value)) => Some(CachedLine {
          name,
          value,
          never_index,
        }),
        _ => None,
      };
      let cost = name_len
        .saturating_add(written)
        .saturating_add(FIELD_LINE_OVERHEAD);
      Ok((line, new_used, cost))
    }
    (name_src, value_src) => {
      let (name_cached, name_len) = cached_non_huff_name(input, name_src)?;
      let (value_cached, val_len) = cached_non_huff_value(input, value_src)?;
      let line = match (name_cached, value_cached) {
        (Some(name), Some(value)) => Some(CachedLine {
          name,
          value,
          never_index,
        }),
        _ => None,
      };
      let cost = name_len
        .saturating_add(val_len)
        .saturating_add(FIELD_LINE_OVERHEAD);
      Ok((line, scratch_used, cost))
    }
  }
}

/// Safe upper bound on the decoded length of `encoded_len` RFC 7541 Huffman bytes
/// without integer division.
///
/// The shortest RFC 7541 Appendix B code is 5 bits, so `encoded_len` bytes decode
/// to at most `floor(8 * encoded_len / 5)` bytes (`1.6 * encoded_len`). For every
/// `n >= 1`, `n + (n >> 1) + (n >> 3) + 1 >= floor(8 * n / 5)`, while `n == 0`
/// decodes to 0 bytes. Pre-checking this against remaining `scratch` before
/// speculative append ensures `huffman::decode` cannot hit `QpackError::Buffer`
/// during caching, eliminating speculative tail overflows and redundant
/// `validate_overflow` rescans.
#[inline]
const fn max_huffman_decoded_len(encoded_len: usize) -> usize {
  if encoded_len == 0 {
    return 0;
  }
  encoded_len
    .saturating_add(encoded_len.wrapping_shr(1))
    .saturating_add(encoded_len.wrapping_shr(3))
    .saturating_add(1)
}

#[inline]
const fn huffman_upper_bound(name_src: CachedSrc, value_src: CachedSrc) -> usize {
  let name_bound = match name_src {
    CachedSrc::Huff { len, .. } => max_huffman_decoded_len(len),
    _ => 0,
  };
  let value_bound = match value_src {
    CachedSrc::Huff { len, .. } => max_huffman_decoded_len(len),
    _ => 0,
  };
  name_bound.saturating_add(value_bound)
}

/// Decodes and validates a complete QPACK field section in a single pass,
/// recording each field line into `cache` and appending Huffman-decoded strings
/// disjointly into `scratch`.
///
/// Used for mandatory eager validation of the first HEADERS section. The
/// descriptor array is initialized only here (after the QPACK prefix check
/// passes), keeping `Stream::handle` and `Items::advance` free of cache
/// initialization on DATA-only, post-`headers_seen`, and fragmented HEADERS
/// paths. Before decoding a Huffman line into `scratch[scratch_used..]`, checks
/// [`huffman_upper_bound`] against the remaining tail so cumulative exhaustion
/// transitions directly to streaming validation against the full `scratch` with
/// zero speculative tail overflow or redundant `validate_overflow` rescan. Wire
/// QPACK errors always supersede local limits, those of `limits` too, across the entire
/// section.
#[inline(never)]
pub(crate) fn decode_and_cache(
  input: &[u8],
  scratch: &mut [u8],
  cache: &mut SectionCache,
  limits: SectionLimits,
) -> Result<(), DecodeSectionError> {
  cache.clear();
  let pos = read_prefix(input).map_err(DecodeSectionError::Protocol)?;
  let Some(acc_end) = NonZeroUsize::new(input.len()) else {
    return Err(DecodeSectionError::Protocol(QpackError::Truncated(
      TruncatedDetail::new(1),
    )));
  };
  let slot = cache.inner.insert(CachedSection::empty(acc_end));
  match decode_into_slot(input, pos, scratch, slot, limits) {
    Ok(true) => Ok(()),
    Ok(false) => {
      cache.clear();
      Ok(())
    }
    Err(err) => {
      cache.clear();
      Err(err)
    }
  }
}

/// Inner loop of [`decode_and_cache`], writing validated descriptors directly
/// into `slot.lines`. Returns `Ok(true)` when every line fit in `slot`,
/// `Ok(false)` when validation succeeded via streaming fallback, or `Err` on
/// wire/local error.
fn decode_into_slot(
  input: &[u8],
  mut pos: usize,
  scratch: &mut [u8],
  slot: &mut CachedSection,
  limits: SectionLimits,
) -> Result<bool, DecodeSectionError> {
  let mut scratch_used: usize = 0;
  let mut line_count: usize = 0;
  let mut total_lines: usize = 0;
  let mut decoded_bytes: usize = 0;
  let mut caching = true;
  let mut stream_err: Option<DecodeSectionError> = None;

  while pos < input.len() {
    let (name_src, value_src, never_index) =
      parse_line_cached(input, &mut pos).map_err(DecodeSectionError::Protocol)?;
    total_lines = total_lines.saturating_add(1);
    if total_lines > limits.lines {
      stream_err.get_or_insert(DecodeSectionError::LocalLimit);
      caching = false;
    }
    if caching {
      let remaining = scratch.len().saturating_sub(scratch_used);
      if line_count < SECTION_CACHE_CAP && huffman_upper_bound(name_src, value_src) <= remaining {
        match materialize_cached(
          input,
          scratch,
          scratch_used,
          name_src,
          value_src,
          never_index,
        ) {
          Ok((cached_line, new_used, cost)) => {
            decoded_bytes = decoded_bytes.saturating_add(cost);
            if decoded_bytes > limits.bytes {
              stream_err.get_or_insert(DecodeSectionError::LocalLimit);
              caching = false;
              continue;
            }
            if let Some(cached_line) = cached_line
              && let Some(entry) = slot.lines.get_mut(line_count)
            {
              *entry = cached_line;
              line_count = line_count.saturating_add(1);
              scratch_used = new_used;
              continue;
            }
            caching = false;
            continue;
          }
          Err(QpackError::Buffer(_)) if scratch_used > 0 => {
            caching = false;
          }
          Err(QpackError::Buffer(_)) => {
            caching = false;
            stream_err.get_or_insert(DecodeSectionError::LocalLimit);
            continue;
          }
          Err(QpackError::InvalidString) => {
            caching = false;
            stream_err.get_or_insert(DecodeSectionError::InvalidFieldName);
            continue;
          }
          Err(wire) => return Err(DecodeSectionError::Protocol(wire)),
        }
      } else {
        caching = false;
      }
    }

    let name_stream = name_src.into_src().map_err(DecodeSectionError::Protocol)?;
    let value_stream = value_src.into_src().map_err(DecodeSectionError::Protocol)?;
    match materialize(input, scratch, name_stream, value_stream) {
      Ok((n, v)) => {
        let cost = n
          .len()
          .saturating_add(v.len())
          .saturating_add(FIELD_LINE_OVERHEAD);
        decoded_bytes = decoded_bytes.saturating_add(cost);
        if decoded_bytes > limits.bytes {
          stream_err.get_or_insert(DecodeSectionError::LocalLimit);
        }
      }
      Err(QpackError::Buffer(_)) => {
        stream_err.get_or_insert(DecodeSectionError::LocalLimit);
      }
      Err(QpackError::InvalidString) => {
        stream_err.get_or_insert(DecodeSectionError::InvalidFieldName);
      }
      Err(wire) => return Err(DecodeSectionError::Protocol(wire)),
    }
  }

  if let Some(err) = stream_err {
    return Err(err);
  }
  slot.len = line_count;
  Ok(caching)
}

/// Constructs a [`FieldLines`] lending iterator backed by previously validated
/// [`SectionCache`] entries, skipping QPACK parsing and Huffman decoding.
pub(crate) fn field_lines_from_cache<'a>(
  input: &'a [u8],
  scratch: &'a [u8],
  lines: &'a [CachedLine],
) -> FieldLines<'a> {
  FieldLines {
    inner: FieldLinesInner::Cached {
      input,
      scratch,
      lines,
      index: 0,
    },
  }
}

/// Constructs a [`FieldLines`] lending iterator over a slice of dynamically
/// decoded field lines.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn field_lines_from_dynamic<'a>(lines: &'a [super::OwnedHeaderField]) -> FieldLines<'a> {
  FieldLines {
    inner: FieldLinesInner::Dynamic { lines, index: 0 },
  }
}

/// Validates Huffman-decoded bytes as UTF-8.
fn str_from_huff(bytes: &[u8]) -> Result<&str, QpackError> {
  core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)
}

/// Decodes the field-section prefix (RFC 9204 §4.5.1), returning the offset of
/// the first field line. Required Insert Count must be 0 (this decoder is
/// static-table-only). A nonnegative Base is accepted: RFC 9204 permits any Base
/// when the field section does not reference the dynamic table, and later line
/// parsing still rejects every dynamic representation.
fn read_prefix(input: &[u8]) -> Result<usize, QpackError> {
  let (ric_consumed, ric) = decode_int(input, 8)?;
  if ric != 0 {
    return Err(QpackError::DynamicReference);
  }
  let rest = input
    .get(ric_consumed..)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  // Top bit of the Delta Base byte is the Sign; the low 7 bits are the Delta
  // Base. With RIC=0 a Sign of 1 means a negative Base, which is malformed (and
  // not representable in this static-only tier), so reject it before decoding.
  let &sign_byte = rest
    .first()
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  if sign_byte & 0x80 != 0 {
    return Err(QpackError::DynamicReference);
  }
  let (base_consumed, _base) = decode_int(rest, 7)?;
  Ok(ric_consumed.saturating_add(base_consumed))
}

/// Decodes a field section using a caller-supplied Huffman scratch buffer
/// (no-alloc).
///
/// The scratch must fit any single field line's decoded name+value. Raw string
/// literals borrow `input` directly; only Huffman literals use the scratch.
/// Errors if the 2-byte prefix is malformed or references the dynamic table.
#[inline]
pub fn decode_field_section_into<'a>(
  input: &'a [u8],
  scratch: &'a mut [u8],
) -> Result<FieldLines<'a>, QpackError> {
  let pos = read_prefix(input)?;
  Ok(FieldLines {
    inner: FieldLinesInner::Stream {
      input,
      pos,
      scratch: Scratch::Borrowed(scratch),
      failed: None,
    },
  })
}

/// Decodes a field section, Huffman-decoding into an internally-owned buffer.
///
/// Errors if the 2-byte prefix is malformed or references the dynamic table.
#[cfg(any(feature = "std", feature = "alloc"))]
pub fn decode_field_section(input: &[u8]) -> Result<FieldLines<'_>, QpackError> {
  let pos = read_prefix(input)?;
  let cap = input.len().saturating_mul(2).saturating_add(16);
  Ok(FieldLines {
    inner: FieldLinesInner::Stream {
      input,
      pos,
      scratch: Scratch::Owned(std::vec![0u8; cap]),
      failed: None,
    },
  })
}

/// Wire-validates a Huffman-coded value when decoding the field name already
/// exhausted the caller's scratch buffer, keeping `materialize`'s normal hot path
/// free of the error-precedence check.
#[cold]
#[inline(never)]
fn validate_value_on_name_overflow(value_bytes: &[u8], err: QpackError) -> QpackError {
  if matches!(err, QpackError::Buffer(_)) {
    match huffman::decode(value_bytes, &mut []) {
      Ok(_) | Err(QpackError::Buffer(_)) => err,
      Err(wire) => wire,
    }
  } else {
    err
  }
}
