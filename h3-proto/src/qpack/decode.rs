//! QPACK field-section decoder (RFC 9204 §4.5), static-table-only. Rejects all
//! dynamic-table references (Indexed / Literal-name-ref with T=0, post-base
//! representations, and any non-zero Required Insert Count or Base). Raw string
//! literals borrow the input; Huffman literals are decoded into a scratch
//! buffer, so a yielded [`Pair`] is valid only until the next [`FieldLines::next`]
//! call (the scratch is reused per call).

use super::{QpackError, huffman, int::decode_int, static_table};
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

  fn resolve<'a>(self, input: &'a [u8], scratch: &'a [u8]) -> Result<&'a str, QpackError> {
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
}

/// One validated `(name, value)` line stored in a [`SectionCache`].
#[derive(Clone, Copy)]
pub(crate) struct CachedLine {
  name: CachedStr,
  value: CachedStr,
}

impl CachedLine {
  const EMPTY: Self = Self {
    name: CachedStr::EMPTY,
    value: CachedStr::EMPTY,
  };
}

#[derive(Clone, Copy)]
enum CacheState {
  /// No field section is currently prepared (or it was cleared before new bytes
  /// overwrote `hdr_acc`).
  Empty,
  /// `hdr_acc[..acc_end]` decoded cleanly and all `len` lines live in `lines[..len]`,
  /// with any Huffman-decoded strings written append-only into `scratch`.
  Cached { len: usize, acc_end: usize },
  /// `hdr_acc[..acc_end]` was already validated, but could not be cached (more than
  /// `SECTION_CACHE_CAP` lines, a span exceeding `32_767`, or cumulative Huffman
  /// output exceeding `scratch`); callers stream directly without re-running
  /// [`decode_and_cache`].
  Uncacheable { acc_end: usize },
}

/// Stack-resident single-section cache of decoded QPACK field lines.
///
/// Lives on `stream::Items` (not on `Stream` or `Connection`) so persistent state
/// machines keep their compact inline footprint and cached scratch spans never
/// outlive the transient `scratch` slice of a single `handle` / `handle_stream` call.
pub(crate) struct SectionCache {
  lines: [CachedLine; SECTION_CACHE_CAP],
  state: CacheState,
}

impl SectionCache {
  /// An empty cache holding no prepared field section.
  pub(crate) const fn empty() -> Self {
    Self {
      lines: [CachedLine::EMPTY; SECTION_CACHE_CAP],
      state: CacheState::Empty,
    }
  }

  /// Drops any cached state; called before new HEADERS bytes overwrite `hdr_acc`
  /// or `scratch`.
  #[inline]
  pub(crate) fn clear(&mut self) {
    self.state = CacheState::Empty;
  }

  /// Whether `acc_end` was already prepared (cached or confirmed uncacheable), so
  /// a caller does not re-run [`decode_and_cache`].
  #[inline]
  pub(crate) const fn is_prepared(&self, acc_end: usize) -> bool {
    match self.state {
      CacheState::Cached { acc_end: n, .. } | CacheState::Uncacheable { acc_end: n } => {
        n == acc_end
      }
      CacheState::Empty => false,
    }
  }

  /// Whether cached lines are ready for `hdr_acc[..acc_end]`.
  #[inline]
  pub(crate) const fn has_lines_for(&self, acc_end: usize) -> bool {
    matches!(self.state, CacheState::Cached { acc_end: n, .. } if n == acc_end)
  }

  /// Returns the cached line slice when this cache holds validated lines for
  /// `hdr_acc[..acc_end]`.
  #[inline]
  pub(crate) fn lines_for(&self, acc_end: usize) -> Option<&[CachedLine]> {
    match self.state {
      CacheState::Cached { len, acc_end: n } if n == acc_end => self.lines.get(..len),
      _ => None,
    }
  }
}

/// Error returned by [`decode_and_cache`], separating wire QPACK decoding
/// violations from local decoder limits (`Buffer` / `InvalidString`).
pub(crate) enum DecodeSectionError {
  /// A wire QPACK decoding violation (`QPACK_DECOMPRESSION_FAILED`).
  Protocol(QpackError),
  /// A local decoder limit (single-line scratch overflow or non-UTF-8 string)
  /// with no wire error anywhere in the section.
  LocalLimit,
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

/// A decoded `(name, value)` pair.
///
/// Valid only until the next [`FieldLines::next`] call: Huffman-decoded names
/// and values are materialized into a scratch buffer that the next call reuses.
pub struct Pair<'b> {
  name: &'b str,
  value: &'b str,
}

impl Pair<'_> {
  /// The field name.
  #[inline]
  pub const fn name(&self) -> &str {
    self.name
  }

  /// The field value.
  #[inline]
  pub const fn value(&self) -> &str {
    self.value
  }
}

enum FieldLinesInner<'a> {
  Stream {
    input: &'a [u8],
    pos: usize,
    scratch: Scratch<'a>,
  },
  Cached {
    input: &'a [u8],
    scratch: &'a [u8],
    lines: &'a [CachedLine],
    index: usize,
  },
}

/// A lending iterator over the field lines of a QPACK field section.
///
/// Construct with [`decode_field_section_into`] (no-alloc, caller scratch) or
/// `decode_field_section` (owned scratch). Call [`FieldLines::next`] until it
/// returns `Ok(None)`.
///
/// The owned-scratch constructor is named in plain code rather than linked: it
/// exists only under `alloc`/`std`, and an intra-doc link to a gated item is a
/// rustdoc error in every build without it. This type is not gated.
pub struct FieldLines<'a> {
  inner: FieldLinesInner<'a>,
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
      } => next_stream(input, pos, scratch.buf()),
      FieldLinesInner::Cached {
        input,
        scratch,
        lines,
        index,
      } => next_cached(input, scratch, lines, index),
    }
  }
}

fn next_stream<'a>(
  input: &'a [u8],
  pos: &mut usize,
  buf: &'a mut [u8],
) -> Result<Option<Pair<'a>>, QpackError> {
  if *pos >= input.len() {
    return Ok(None);
  }
  let (name_src, value_src) = parse_line(input, pos)?;
  let (name, value) = materialize(input, buf, name_src, value_src)?;
  Ok(Some(Pair { name, value }))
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
  let name = line.name.resolve(input, scratch)?;
  let value = line.value.resolve(input, scratch)?;
  Ok(Some(Pair { name, value }))
}

/// Parses ONE field line starting at `*pos`, advancing `*pos` past it and
/// returning index-based descriptors for the name and value. This phase only
/// reads `input` and writes `*pos` (it materializes no borrows).
fn parse_line(input: &[u8], pos: &mut usize) -> Result<(Src, Src), QpackError> {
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
    Ok((Src::Static(name), Src::Static(value)))
  } else if b & 0x40 != 0 {
    // Literal With Name Reference: 0 1 N T nameidx(4+) ; value.
    if b & 0x10 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, nameidx) = decode_int(rest, 4)?;
    *pos = pos.saturating_add(consumed);
    let (name, _) = static_pair(nameidx)?;
    let value = parse_value(input, pos)?;
    Ok((Src::Static(name), value))
  } else if b & 0x20 != 0 {
    // Literal With Literal Name: 0 0 1 N H namelen(3+) ; name ; value.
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
    Ok((name, value))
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

/// Parses ONE field line starting at `*pos` into compact [`CachedSrc`] descriptors.
fn parse_line_cached(input: &[u8], pos: &mut usize) -> Result<(CachedSrc, CachedSrc), QpackError> {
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
    Ok((CachedSrc::StaticName(idx), CachedSrc::StaticValue(idx)))
  } else if b & 0x40 != 0 {
    if b & 0x10 == 0 {
      return Err(QpackError::DynamicReference);
    }
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, nameidx) = decode_int(rest, 4)?;
    *pos = pos.saturating_add(consumed);
    let idx = static_index(nameidx)?;
    let value = parse_value_cached(input, pos)?;
    Ok((CachedSrc::StaticName(idx), value))
  } else if b & 0x20 != 0 {
    let huff_name = (b & 0x08) != 0;
    let rest = input
      .get(*pos..)
      .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
    let (consumed, namelen) = decode_int(rest, 3)?;
    *pos = pos.saturating_add(consumed);
    let name = read_string_cached(input, pos, namelen, huff_name)?;
    let value = parse_value_cached(input, pos)?;
    Ok((name, value))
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

/// Materializes the name and value from their descriptors, Huffman-decoding into
/// `buf` as needed. The two Huffman regions are placed disjointly so both can be
/// borrowed at once.
fn materialize<'a>(
  input: &'a [u8],
  buf: &'a mut [u8],
  name_src: Src,
  value_src: Src,
) -> Result<(&'a str, &'a str), QpackError> {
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
      let value = str_from_huff(value_region)?;
      Ok((name, value))
    }
    (Src::Huff { start, len }, value_src) => {
      let name_bytes = huff_span(input, start, len)?;
      let written = huffman::decode(name_bytes, buf)?;
      let name_region = buf.get(..written).ok_or(QpackError::BadInteger)?;
      let name = str_from_huff(name_region)?;
      let value = non_huff_str(input, value_src)?;
      Ok((name, value))
    }
    (name_src, Src::Huff { start, len }) => {
      let value_bytes = huff_span(input, start, len)?;
      let written = huffman::decode(value_bytes, buf)?;
      let value_region = buf.get(..written).ok_or(QpackError::BadInteger)?;
      let value = str_from_huff(value_region)?;
      let name = non_huff_str(input, name_src)?;
      Ok((name, value))
    }
    (name_src, value_src) => {
      let name = non_huff_str(input, name_src)?;
      let value = non_huff_str(input, value_src)?;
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

/// Validates a non-Huffman descriptor and builds its [`CachedStr`]. Returns
/// `Ok(None)` when a valid raw span exceeds `MAX_SPAN`.
fn cached_non_huff(input: &[u8], src: CachedSrc) -> Result<Option<CachedStr>, QpackError> {
  match src {
    CachedSrc::StaticName(index) => Ok(Some(CachedStr::static_name(index))),
    CachedSrc::StaticValue(index) => Ok(Some(CachedStr::static_value(index))),
    CachedSrc::Raw { start, len } => {
      let bytes = checked_span(input, start, len)?;
      let _ = core::str::from_utf8(bytes).map_err(|_| QpackError::InvalidString)?;
      Ok(CachedStr::raw(start, len))
    }
    CachedSrc::Huff { .. } => Err(QpackError::InvalidString),
  }
}

/// Materializes one field line append-only into `scratch[scratch_used..]`
/// without overwriting earlier cached lines, returning `(Some(line), new_used)`
/// when the line fits in [`CachedStr`]'s span limits or `(None, new_used)` when
/// the line is valid but an offset/length exceeds `MAX_SPAN`.
///
/// Preserves [`materialize`]'s wire-over-local error precedence: Huffman wire
/// decoding always runs before UTF-8 validation, and a name-side `Buffer` error
/// still wire-validates a Huffman value.
fn materialize_cached(
  input: &[u8],
  scratch: &mut [u8],
  scratch_used: usize,
  name_src: CachedSrc,
  value_src: CachedSrc,
) -> Result<(Option<CachedLine>, usize), QpackError> {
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
      let value_region = rest.get(..value_written).ok_or(QpackError::BadInteger)?;
      let _ = str_from_huff(name_region)?;
      let _ = str_from_huff(value_region)?;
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
        (Some(name), Some(value)) => Some(CachedLine { name, value }),
        _ => None,
      };
      Ok((line, new_used))
    }
    (CachedSrc::Huff { start, len }, value_src) => {
      let name_bytes = huff_span(input, start, len)?;
      let tail = scratch
        .get_mut(scratch_used..)
        .ok_or(QpackError::BadInteger)?;
      let written = huffman::decode(name_bytes, tail)?;
      let name_region = tail.get(..written).ok_or(QpackError::BadInteger)?;
      let _ = str_from_huff(name_region)?;
      let value_cached = cached_non_huff(input, value_src)?;
      let new_used = scratch_used
        .checked_add(written)
        .ok_or(QpackError::BadInteger)?;
      let line = match (CachedStr::scratch(scratch_used, written), value_cached) {
        (Some(name), Some(value)) => Some(CachedLine { name, value }),
        _ => None,
      };
      Ok((line, new_used))
    }
    (name_src, CachedSrc::Huff { start, len }) => {
      let value_bytes = huff_span(input, start, len)?;
      let tail = scratch
        .get_mut(scratch_used..)
        .ok_or(QpackError::BadInteger)?;
      let written = huffman::decode(value_bytes, tail)?;
      let value_region = tail.get(..written).ok_or(QpackError::BadInteger)?;
      let _ = str_from_huff(value_region)?;
      let name_cached = cached_non_huff(input, name_src)?;
      let new_used = scratch_used
        .checked_add(written)
        .ok_or(QpackError::BadInteger)?;
      let line = match (name_cached, CachedStr::scratch(scratch_used, written)) {
        (Some(name), Some(value)) => Some(CachedLine { name, value }),
        _ => None,
      };
      Ok((line, new_used))
    }
    (name_src, value_src) => {
      let name_cached = cached_non_huff(input, name_src)?;
      let value_cached = cached_non_huff(input, value_src)?;
      let line = match (name_cached, value_cached) {
        (Some(name), Some(value)) => Some(CachedLine { name, value }),
        _ => None,
      };
      Ok((line, scratch_used))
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
/// Used for mandatory eager validation of the first HEADERS section. Before
/// decoding a Huffman line into `scratch[scratch_used..]`, checks
/// [`huffman_upper_bound`] against the remaining tail so cumulative exhaustion
/// transitions directly to streaming validation against the full `scratch` with
/// zero speculative tail overflow or redundant `validate_overflow` rescan. Wire
/// QPACK errors always supersede local limits across the entire section.
pub(crate) fn decode_and_cache(
  input: &[u8],
  scratch: &mut [u8],
  cache: &mut SectionCache,
) -> Result<(), DecodeSectionError> {
  cache.clear();
  let mut pos = read_prefix(input).map_err(DecodeSectionError::Protocol)?;
  let mut scratch_used: usize = 0;
  let mut line_count: usize = 0;
  let mut caching = true;
  let mut local_err = false;

  while pos < input.len() {
    let (name_src, value_src) =
      parse_line_cached(input, &mut pos).map_err(DecodeSectionError::Protocol)?;
    if caching {
      let remaining = scratch.len().saturating_sub(scratch_used);
      if line_count < SECTION_CACHE_CAP && huffman_upper_bound(name_src, value_src) <= remaining {
        match materialize_cached(input, scratch, scratch_used, name_src, value_src) {
          Ok((cached_line, new_used)) => {
            if let Some(cached_line) = cached_line
              && let Some(slot) = cache.lines.get_mut(line_count)
            {
              *slot = cached_line;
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
          Err(QpackError::Buffer(_) | QpackError::InvalidString) => {
            caching = false;
            local_err = true;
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
      Ok(_) => {}
      Err(QpackError::Buffer(_) | QpackError::InvalidString) => {
        local_err = true;
      }
      Err(wire) => return Err(DecodeSectionError::Protocol(wire)),
    }
  }

  if local_err {
    return Err(DecodeSectionError::LocalLimit);
  }
  cache.state = if caching {
    CacheState::Cached {
      len: line_count,
      acc_end: input.len(),
    }
  } else {
    CacheState::Uncacheable {
      acc_end: input.len(),
    }
  };
  Ok(())
}

#[inline]
const fn cached_span_fits(src: CachedSrc) -> bool {
  match src {
    CachedSrc::Raw { start, len } => start <= MAX_SPAN && len <= MAX_SPAN,
    _ => true,
  }
}

/// Huffman-free pre-scan used by [`try_populate_cache`] whenever a section could
/// exceed [`SECTION_CACHE_CAP`], `MAX_SPAN`, or `scratch` capacity. Sums
/// [`huffman_upper_bound`] and checks line count and raw span bounds without
/// running the Huffman DFA, returning `Ok(false)` as soon as any cache limit
/// cannot hold so uncacheable later sections incur zero Huffman transitions.
fn section_fits_cache(
  input: &[u8],
  start_pos: usize,
  scratch_cap: usize,
) -> Result<bool, QpackError> {
  let mut pos = start_pos;
  let mut lines: usize = 0;
  let mut huff_total: usize = 0;
  while pos < input.len() {
    if lines >= SECTION_CACHE_CAP {
      return Ok(false);
    }
    let (name_src, value_src) = parse_line_cached(input, &mut pos)?;
    if !cached_span_fits(name_src) || !cached_span_fits(value_src) {
      return Ok(false);
    }
    huff_total = huff_total.saturating_add(huffman_upper_bound(name_src, value_src));
    if huff_total > scratch_cap {
      return Ok(false);
    }
    lines = lines.saturating_add(1);
  }
  Ok(true)
}

/// Opportunistically decodes and caches a non-first QPACK field section (e.g.
/// post-interim response or trailers) in a single pass.
///
/// Whenever the encoded body could exceed [`SECTION_CACHE_CAP`] lines, `MAX_SPAN`,
/// or `scratch` capacity, runs the Huffman-free [`section_fits_cache`] pre-check
/// so an uncacheable later section bails out with zero Huffman DFA transitions and
/// lets the caller's existing streaming validator handle it once. Bails out
/// immediately on any local `Buffer`/`InvalidString` limit, marking `cache`
/// uncacheable. Wire QPACK errors encountered before bailout are returned
/// immediately (`QPACK_DECOMPRESSION_FAILED`).
pub(crate) fn try_populate_cache(
  input: &[u8],
  scratch: &mut [u8],
  cache: &mut SectionCache,
) -> Result<(), QpackError> {
  cache.clear();
  let mut pos = read_prefix(input)?;
  let body_len = input.len().saturating_sub(pos);
  let scratch_cap = scratch.len().min(MAX_SPAN);
  if (body_len > SECTION_CACHE_CAP
    || input.len() > MAX_SPAN
    || max_huffman_decoded_len(body_len) > scratch_cap)
    && !section_fits_cache(input, pos, scratch_cap)?
  {
    cache.state = CacheState::Uncacheable {
      acc_end: input.len(),
    };
    return Ok(());
  }
  let mut scratch_used: usize = 0;
  let mut line_count: usize = 0;

  while pos < input.len() {
    if line_count >= SECTION_CACHE_CAP {
      cache.state = CacheState::Uncacheable {
        acc_end: input.len(),
      };
      return Ok(());
    }
    let (name_src, value_src) = parse_line_cached(input, &mut pos)?;
    let remaining = scratch.len().saturating_sub(scratch_used);
    if huffman_upper_bound(name_src, value_src) > remaining {
      cache.state = CacheState::Uncacheable {
        acc_end: input.len(),
      };
      return Ok(());
    }
    match materialize_cached(input, scratch, scratch_used, name_src, value_src) {
      Ok((Some(cached_line), new_used)) => {
        if let Some(slot) = cache.lines.get_mut(line_count) {
          *slot = cached_line;
          line_count = line_count.saturating_add(1);
          scratch_used = new_used;
        } else {
          cache.state = CacheState::Uncacheable {
            acc_end: input.len(),
          };
          return Ok(());
        }
      }
      Ok((None, _)) | Err(QpackError::Buffer(_) | QpackError::InvalidString) => {
        cache.state = CacheState::Uncacheable {
          acc_end: input.len(),
        };
        return Ok(());
      }
      Err(wire) => return Err(wire),
    }
  }

  cache.state = CacheState::Cached {
    len: line_count,
    acc_end: input.len(),
  };
  Ok(())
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
