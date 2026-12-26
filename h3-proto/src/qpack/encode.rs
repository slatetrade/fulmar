//! QPACK field-section encoder (RFC 9204 §4.5), static-table-only. Values and
//! literal names are emitted raw (Huffman flag H=0); Huffman emission is a
//! future optimization. Output is a 2-byte prefix (RIC=0, Delta Base=0) then
//! one field line per header.

use super::{
  QpackError,
  int::encode_int,
  static_table::{find_name, find_name_value},
};
use crate::{Error, error::BufferTooSmallDetail, headers::Headers};

/// What the framing of one field line can take besides its name and its value: two
/// integers of up to 10 octets, and what stands in front of them.
const LINE_OVERHEAD: usize = 24;

/// Where a field section is written.
trait SectionBuf {
  /// The octets from the front of the section on, `len` of them behind the first `at` if
  /// there can be so many.
  fn room(&mut self, at: usize, len: usize) -> &mut [u8];
}

/// A buffer that is as large as it is.
struct Fixed<'a>(&'a mut [u8]);

impl SectionBuf for Fixed<'_> {
  #[inline]
  fn room(&mut self, _: usize, _: usize) -> &mut [u8] {
    self.0
  }
}

/// A section behind the first `front` octets of a `Vec` that grows with it.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
struct Growing<'a> {
  out: &'a mut std::vec::Vec<u8>,
  front: usize,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl SectionBuf for Growing<'_> {
  #[inline]
  fn room(&mut self, at: usize, len: usize) -> &mut [u8] {
    /// What the first call makes room for: nearly every head fits.
    const FIRST: usize = 512;
    let end = self.front.saturating_add(at.saturating_add(len));
    if self.out.len() < end {
      let end = end.max(self.front.saturating_add(FIRST));
      self.out.resize(end, 0);
    }
    self.out.get_mut(self.front..).unwrap_or_default()
  }
}

/// Why [`encode_field_section_from`] stopped before encoding the whole section.
///
/// The two "too large" outcomes are kept distinct from a genuine coding fault so
/// the connection can refuse oversized outbound HEADERS *locally* (mapping both
/// [`TooLarge`](Self::TooLarge) and [`BufferExhausted`](Self::BufferExhausted) to
/// [`Error::FieldSectionTooLarge`]) while still surfacing a real encoder bug as a
/// protocol error.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
  /// The running decoded field-section size (Σ `name.len() + value.len() + 32`,
  /// RFC 9114 §4.2.2) exceeded the caller-supplied `max_decoded` limit — the
  /// peer's advertised `MAX_FIELD_SECTION_SIZE`. Detected *inside* the single
  /// encode pass, before (and independent of) any output-buffer exhaustion.
  #[error("field section too large")]
  TooLarge,
  /// The output workspace ran out of room (a [`QpackError::Buffer`]). For
  /// outbound HEADERS this means the section is too large for us to send; the
  /// connection maps it to [`Error::FieldSectionTooLarge`], a local refusal.
  #[error("buffer exhausted")]
  BufferExhausted,
  /// A genuine QPACK encoding fault (e.g. a length that overflows `u64`) — not a
  /// size-limit or buffer condition. Surfaced as a protocol error.
  #[error(transparent)]
  Qpack(#[from] QpackError),
  /// The [`Headers`] supplier's `for_each` returned an error, propagated verbatim.
  #[error(transparent)]
  Supplier(#[from] Error),
}

/// Writes a byte string: its length as a prefixed integer carrying `flags`
/// (Huffman flag H=0), then the raw bytes. Returns the index just past the
/// string.
fn encode_bytes(
  out: &mut [u8],
  at: usize,
  bytes: &[u8],
  prefix_bits: u32,
  flags: u8,
) -> Result<usize, QpackError> {
  let len = u64::try_from(bytes.len()).map_err(|_| QpackError::BadInteger)?;
  let body_at = encode_int(out, at, len, prefix_bits, flags)?;
  let have = out.len();
  let end = body_at
    .checked_add(bytes.len())
    .ok_or_else(|| QpackError::Buffer(BufferTooSmallDetail::new(body_at, have)))?;
  let dst = out
    .get_mut(body_at..end)
    .ok_or_else(|| QpackError::Buffer(BufferTooSmallDetail::new(end, have)))?;
  dst.copy_from_slice(bytes);
  Ok(end)
}

/// Encodes one `(name, value)` field line into `out` starting at index `at`,
/// returning the index just past the line.
///
/// When `never_index` is `true` or `name` is one of the built-in sensitive
/// header names (`authorization`, `proxy-authorization`, `cookie`,
/// `set-cookie`), always writes a literal representation with the RFC 9204
/// §7.1.3 never-indexed bit set. Otherwise selects the most compact
/// static-table representation. Names/values are emitted raw (no Huffman),
/// preserving RFC 9110 §5.5 `obs-text` bytes in `value`.
pub(crate) fn encode_line(
  out: &mut [u8],
  at: usize,
  name: &str,
  value: &[u8],
  never_index: bool,
) -> Result<usize, QpackError> {
  let no_index = never_index || super::is_sensitive_header(name);
  if !no_index
    && let Ok(val_str) = core::str::from_utf8(value)
    && let Some(idx) = find_name_value(name, val_str)
  {
    // Indexed Field Line, static: 1 T=1 index(6+).
    let idx = u64::try_from(idx).map_err(|_| QpackError::BadInteger)?;
    encode_int(out, at, idx, 6, 0b1100_0000)
  } else if let Some(idx) = find_name(name) {
    // Literal With Name Reference, static: 0 1 N T=1 index(4+) ; value.
    let idx = u64::try_from(idx).map_err(|_| QpackError::BadInteger)?;
    let flags = if no_index { 0b0111_0000 } else { 0b0101_0000 };
    let at = encode_int(out, at, idx, 4, flags)?;
    encode_bytes(out, at, value, 7, 0x00)
  } else {
    // Literal With Literal Name: 0 0 1 N H=0 namelen(3+) ; name ; value.
    let flags = if no_index { 0b0011_0000 } else { 0b0010_0000 };
    let at = encode_bytes(out, at, name.as_bytes(), 3, flags)?;
    encode_bytes(out, at, value, 7, 0x00)
  }
}

/// Writes the 2-byte field-section prefix (RIC=0, Delta Base=0) at the front of
/// `out`, returning the offset of the first field line.
pub(crate) fn encode_prefix(out: &mut [u8]) -> Result<usize, QpackError> {
  // Required Insert Count = 0, Delta Base = 0 (sign 0).
  let at = encode_int(out, 0, 0, 8, 0x00)?; // RIC=0 → single 0x00 byte
  encode_int(out, at, 0, 7, 0x00) // Delta Base=0, sign 0 → 0x00
}

/// Encodes `headers` into a QPACK field section in `out`, returning bytes
/// written.
///
/// Every line uses the static table only (no dynamic references). Built-in
/// sensitive names (`authorization`, `proxy-authorization`, `cookie`,
/// `set-cookie`) are written as never-indexed literals. Names/values
/// are emitted raw (no Huffman). Errors with [`QpackError::Buffer`] if `out` is
/// too small.
pub fn encode_field_section<'a>(
  headers: impl Iterator<Item = (&'a str, &'a str)>,
  out: &mut [u8],
) -> Result<usize, QpackError> {
  let mut at = encode_prefix(out)?;
  for (name, value) in headers {
    at = encode_line(out, at, name, value.as_bytes(), false)?;
  }
  Ok(at)
}

/// Encodes a field section by driving a [`Headers`]
/// supplier in push style (its borrowed `&str` cannot be collected), in a SINGLE
/// traversal that BOTH encodes the wire bytes into `out` AND accumulates — and
/// bounds — the decoded field-section size. Returns `(encoded_len, decoded_size)`:
/// the number of bytes written to `out`, and the RFC 9114 §4.2.2 decoded size (the
/// sum over every visited field of `name.len() + value.len() + 32`, saturating).
///
/// `max_decoded`, when `Some(limit)`, is the peer's advertised
/// `MAX_FIELD_SECTION_SIZE`: the moment the running decoded size exceeds it the
/// pass stops with [`EncodeError::TooLarge`]. That check is applied *before*
/// encoding each line, so it is independent of — and takes precedence over — any
/// output-buffer exhaustion ([`EncodeError::BufferExhausted`]); a genuine encoder
/// fault is [`EncodeError::Qpack`], and a supplier error is
/// [`EncodeError::Supplier`].
///
/// The two outputs come from the *same* `for_each` pass on purpose: the public
/// [`Headers`] trait does not guarantee replayable or
/// deterministic output, so a one-shot / interior-mutable supplier could yield a
/// different field section on a second traversal. Measuring and encoding together
/// guarantees the size the caller validates is the size of the bytes it sends.
///
/// `Headers` is taken by `&(impl Headers + ?Sized)` so the unsized
/// `[(&str, &str)]` blanket impl can be passed directly as `&slice[..]`.
pub fn encode_field_section_from<H: Headers + ?Sized>(
  headers: &H,
  out: &mut [u8],
  max_decoded: Option<usize>,
) -> Result<(usize, usize), EncodeError> {
  encode_section(headers, &mut Fixed(out), max_decoded)
}

/// [`encode_field_section_from`] for a section that goes behind the first `front` octets of
/// `out`, which grows as the section does. What lies behind the section is of no use, and
/// after an error so is all behind `front`. Returns the length of the section.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn encode_field_section_behind<H: Headers + ?Sized>(
  headers: &H,
  out: &mut std::vec::Vec<u8>,
  front: usize,
  max_decoded: usize,
) -> Result<usize, EncodeError> {
  encode_section(headers, &mut Growing { out, front }, Some(max_decoded)).map(|(len, _)| len)
}

fn encode_section<H: Headers + ?Sized>(
  headers: &H,
  out: &mut impl SectionBuf,
  max_decoded: Option<usize>,
) -> Result<(usize, usize), EncodeError> {
  let at = encode_prefix(out.room(0, LINE_OVERHEAD)).map_err(map_encode_err)?;
  let mut cursor = at;
  let mut decoded_size: usize = 0;
  let mut enc_err: Option<EncodeError> = None;
  headers
    .for_each(&mut |field| {
      if enc_err.is_some() {
        return;
      }
      let n = field.name();
      let v = field.value();
      // RFC 9114 §4.2.2 per-field decoded size: name + value + 32 overhead,
      // saturating so a pathological supplier cannot overflow the running total.
      decoded_size = decoded_size
        .saturating_add(n.len())
        .saturating_add(v.len())
        .saturating_add(32);
      // Enforce the peer's limit FIRST — before encoding this line — so the
      // too-large signal is independent of (and prior to) any buffer exhaustion.
      if let Some(limit) = max_decoded
        && decoded_size > limit
      {
        enc_err = Some(EncodeError::TooLarge);
        return;
      }
      let len = n
        .len()
        .saturating_add(v.len())
        .saturating_add(LINE_OVERHEAD);
      match encode_line(out.room(cursor, len), cursor, n, v, field.never_index()) {
        Ok(next) => cursor = next,
        Err(e) => enc_err = Some(map_encode_err(e)),
      }
    })
    .map_err(EncodeError::Supplier)?;
  if let Some(e) = enc_err {
    return Err(e);
  }
  Ok((cursor, decoded_size))
}

/// Splits a [`QpackError`] from the encoder into the size-class-aware
/// [`EncodeError`]: an output-buffer-too-small error becomes
/// [`EncodeError::BufferExhausted`] (the section is too large for the workspace),
/// every other QPACK error a genuine [`EncodeError::Qpack`] fault.
fn map_encode_err(e: QpackError) -> EncodeError {
  match e {
    QpackError::Buffer(_) => EncodeError::BufferExhausted,
    other => EncodeError::Qpack(other),
  }
}
