//! Stateless, zero-copy HTTP/1.1 chunked transfer-coding parsers
//! (RFC 9112 §7.1 and §7.1.2).
//!
//! Symmetric with [`parse_request_head_into`](crate::parse_request_head_into)
//! and [`HeaderSlots`], these entry points decode chunk-size lines, complete
//! chunk elements, and trailer sections directly from a borrowed byte slice
//! with zero heap allocation and no connection state machine:
//!
//! - [`parse_chunk_size`] parses a single `chunk-size [ chunk-ext ] CRLF` line
//!   for streaming callers that process arbitrarily large or multi-slice
//!   chunks incrementally;
//! - [`parse_chunk`] parses one complete chunk element (`chunk` or
//!   `last-chunk`) from the front of a buffer without copying `chunk-data`;
//! - [`parse_chunk_trailers_into`] parses the closing RFC 9112 §7.1.2 trailer
//!   section into a caller-owned reusable [`HeaderSlots`] buffer with the same
//!   transactional clear contract as stateless head parsing.

use super::chunked::{
  BARE_CR_OR_LF, CHUNK_DATA_CRLF, parse_plain_size_line_fast, parse_size_line_slow,
};
use crate::{
  error::H1Error,
  head::{
    HeaderField, HeaderSlots, LineEnd, MAX_HEAD_BYTES, MAX_HEADERS, ParsedHeaders, delimit_line,
    malformed,
    stateless::{HeaderSpan, matching_span_values},
    swar::{self, Scan, WithScan},
    validate_field_line,
  },
};

const _: () = assert!(MAX_HEAD_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_HEAD_BYTES >= 2);

/// Parsed RFC 9112 §7.1 chunk-size line (`chunk-size [ chunk-ext ] CRLF`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ParsedChunkSize {
  size: u64,
  consumed: usize,
}

impl ParsedChunkSize {
  /// Announced `chunk-data` length in octets (`0` for the terminating
  /// `last-chunk`).
  #[inline]
  #[must_use]
  pub const fn size(&self) -> u64 {
    self.size
  }

  /// Total bytes consumed from the input slice, including any validated
  /// `chunk-ext` and the terminating CRLF.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// Returns `true` when this line is the terminating `last-chunk`
  /// (`size == 0`), after which the RFC 9112 §7.1.2 trailer section begins.
  #[inline]
  #[must_use]
  pub const fn is_last(&self) -> bool {
    self.size == 0
  }
}

/// One decoded non-empty chunk element from [`parse_chunk`].
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct ChunkSlice<'a> {
  data: &'a [u8],
  consumed: usize,
}

impl<'a> ChunkSlice<'a> {
  /// Borrowed `chunk-data` octets, pointing directly into the input slice
  /// without copying.
  #[inline]
  #[must_use]
  pub const fn data(&self) -> &'a [u8] {
    self.data
  }

  /// Total bytes consumed from the input slice, including the chunk-size line,
  /// `chunk-data`, and trailing CRLF.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }
}

impl core::fmt::Debug for ChunkSlice<'_> {
  /// Prints only the payload length and total consumed byte count; never raw
  /// chunk payload bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ChunkSlice")
      .field("data_len", &self.data.len())
      .field("consumed", &self.consumed)
      .finish_non_exhaustive()
  }
}

/// The terminating zero-length `last-chunk` element from [`parse_chunk`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct LastChunk {
  consumed: usize,
}

impl LastChunk {
  /// Total bytes consumed from the input slice for the `last-chunk` line
  /// (`1*("0") [ chunk-ext ] CRLF`). The RFC 9112 §7.1.2 trailer section
  /// begins immediately after this offset.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }
}

/// One complete chunk element decoded from the front of an input slice by
/// [`parse_chunk`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ParsedChunk<'a> {
  /// A non-empty `chunk` carrying borrowed `chunk-data`.
  Data(ChunkSlice<'a>),
  /// The terminating `last-chunk` (`chunk-size == 0`), after which the
  /// RFC 9112 §7.1.2 trailer section begins.
  Last(LastChunk),
}

impl ParsedChunk<'_> {
  /// Total bytes consumed from the input slice for this chunk element.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    match self {
      Self::Data(slice) => slice.consumed(),
      Self::Last(last) => last.consumed(),
    }
  }
}

/// Result of parsing an RFC 9112 §7.1.2 chunked trailer section with
/// [`parse_chunk_trailers_into`].
///
/// Borrows the wire input for `'a` and the populated span slice inside
/// [`HeaderSlots`] for `'s`. Field indexing and iteration run in O(1) per
/// field without re-scanning the input buffer.
#[derive(Copy, Clone)]
pub struct ParsedChunkTrailers<'a, 's> {
  block: &'a [u8],
  consumed: usize,
  spans: &'s [HeaderSpan],
}

impl<'a, 's> ParsedChunkTrailers<'a, 's> {
  /// Total bytes consumed from the input slice, including the terminating
  /// empty CRLF line.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// Number of trailer fields parsed into the slot buffer.
  #[inline]
  #[must_use]
  pub const fn header_count(&self) -> usize {
    self.spans.len()
  }

  /// Returns `true` when the trailer section contained no field lines
  /// (i.e. terminated immediately with CRLF).
  #[inline]
  #[must_use]
  pub const fn is_empty(&self) -> bool {
    self.spans.is_empty()
  }

  /// Returns the `index`-th trailer field in arrival order in O(1), or `None`
  /// if `index >= self.header_count()`.
  #[inline]
  #[must_use]
  pub fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    self
      .spans
      .get(index)
      .and_then(|span| span.field(self.block))
  }

  /// O(1) slice-indexed iterator over all parsed trailer fields in arrival
  /// order.
  #[inline]
  #[must_use]
  pub fn headers(&self) -> ParsedHeaders<'a, 's> {
    ParsedHeaders::new(self.block, self.spans)
  }

  /// Returns the first trailer value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1).
  #[inline]
  #[must_use]
  pub fn header(&self, name: &str) -> Option<&'a [u8]> {
    self.header_all(name).next()
  }

  /// Yields every trailer value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1), in arrival order.
  #[inline]
  pub fn header_all<'n>(
    &self,
    name: &'n str,
  ) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a, 's, 'n> {
    matching_span_values(self.block, self.spans, name)
  }
}

impl core::fmt::Debug for ParsedChunkTrailers<'_, '_> {
  /// Prints the consumed byte count and trailer field count; never raw
  /// trailer bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedChunkTrailers")
      .field("consumed", &self.consumed)
      .field("header_count", &self.spans.len())
      .finish_non_exhaustive()
  }
}

/// Parses a single RFC 9112 §7.1 `chunk-size [ chunk-ext ] CRLF` line from the
/// front of `input`.
///
/// Enforces the exact same syntax, length caps, extension validation, `u64`
/// overflow checks, strict CRLF-only termination, and split-CRLF partial
/// handling as [`Connection`](crate::Connection).
///
/// Returns:
/// - `Ok(Some(parsed))` when a complete valid chunk-size line is present.
///   When `parsed.is_last()` is `true`, the RFC 9112 §7.1.2 trailer section
///   begins at `input[parsed.consumed()..]`; otherwise `parsed.size()` octets
///   of `chunk-data` followed by CRLF begin there.
/// - `Ok(None)` when more input is needed (including when `input` ends with a
///   lone CR whose LF has not yet arrived).
/// - `Err(err)` when the line violates RFC 9112 §7.1 / §7.1.1 syntax, carries
///   a bare CR or LF, overflows `u64`, or exceeds the line or extension length
///   cap.
///
/// # Errors
///
/// Returns [`H1Error::Malformed`] on bare CR/LF, non-hex or overflowing chunk
/// sizes, malformed chunk extensions, or chunk-size/extension length cap
/// violations.
#[inline]
pub fn parse_chunk_size(input: &[u8]) -> Result<Option<ParsedChunkSize>, H1Error> {
  if let Some((size, consumed)) = parse_plain_size_line_fast(input) {
    return Ok(Some(ParsedChunkSize { size, consumed }));
  }
  Ok(parse_size_line_slow(input)?.map(|(size, consumed)| ParsedChunkSize { size, consumed }))
}

/// Parses one complete RFC 9112 §7.1 chunk element (`chunk` or `last-chunk`)
/// from the front of `input` with zero state and zero copy.
///
/// Returns:
/// - `Ok(Some(ParsedChunk::Data(slice)))` when a non-empty chunk's size line,
///   full `chunk-data`, and trailing CRLF are all present in `input`.
/// - `Ok(Some(ParsedChunk::Last(last)))` when the terminating zero-length
///   `last-chunk` line (`1*("0") [ chunk-ext ] CRLF`) is present in `input`.
///   The RFC 9112 §7.1.2 trailer section starts at `input[last.consumed()..]`
///   and should be parsed with [`parse_chunk_trailers_into`].
/// - `Ok(None)` when the full chunk element (including its trailing CRLF) is
///   not yet contained in `input` — including when `chunk-size` exceeds
///   `usize::MAX` (or `usize::MAX - size_line_len`) so no single slice can
///   hold the entire chunk. Streaming callers handling multi-slice or
///   arbitrarily large chunks should use [`parse_chunk_size`] instead.
/// - `Err(err)` when the chunk-size line is malformed, bare CR/LF appears, or
///   the bytes immediately following `chunk-data` cannot form CRLF (reported
///   as soon as the offending byte is present, without waiting for further
///   input).
///
/// # Errors
///
/// Returns [`H1Error::Malformed`] on chunk-size line violations, bare CR/LF,
/// or a missing/invalid CRLF immediately after `chunk-data`.
#[inline]
pub fn parse_chunk(input: &[u8]) -> Result<Option<ParsedChunk<'_>>, H1Error> {
  let (size, size_end) = match parse_plain_size_line_fast(input) {
    Some(pair) => pair,
    None => match parse_size_line_slow(input)? {
      Some(pair) => pair,
      None => return Ok(None),
    },
  };
  if size == 0 {
    return Ok(Some(ParsedChunk::Last(LastChunk { consumed: size_end })));
  }
  let Ok(size_usize) = usize::try_from(size) else {
    return Ok(None);
  };
  let Some(data_end) = size_end.checked_add(size_usize) else {
    return Ok(None);
  };
  let Some(after_data) = input.get(data_end..) else {
    return Ok(None);
  };
  match after_data {
    [b'\r', b'\n', ..] => {
      let Some(data) = input.get(size_end..data_end) else {
        return Ok(None);
      };
      let Some(consumed) = data_end.checked_add(2) else {
        return Ok(None);
      };
      Ok(Some(ParsedChunk::Data(ChunkSlice { data, consumed })))
    }
    [] | [b'\r'] => Ok(None),
    [b'\r', ..] => Err(malformed(data_end.saturating_add(1), CHUNK_DATA_CRLF)),
    _ => Err(malformed(data_end, CHUNK_DATA_CRLF)),
  }
}

/// Parses an RFC 9112 §7.1.2 chunked trailer section (up to and including its
/// terminating empty CRLF line) from `input` into the reusable `slots` buffer
/// in one forward pass.
///
/// Transactional: `slots` is cleared on entry and remains empty on every
/// `Ok(None)` or `Err(_)` outcome. Enforces [`MAX_HEAD_BYTES`], an effective
/// trailer field cap of `MAX_HEADERS.min(N)`, strict CRLF-only line
/// termination, RFC 9112 §5 field-line syntax (including rejecting obs-fold on
/// the first and subsequent trailer lines), and split-CRLF partial safety.
///
/// Returns:
/// - `Ok(Some(trailers))` when the terminating empty CRLF line has arrived.
///   `trailers.consumed()` is the exact byte offset where the chunked body
///   ends and any next message begins.
/// - `Ok(None)` when the trailer section is incomplete (including a trailing
///   lone CR). `slots` is cleared (`slots.is_empty()`).
/// - `Err(err)` when any line or cap rule is violated. `slots` is cleared
///   (`slots.is_empty()`).
///
/// # Errors
///
/// Returns [`H1Error::HeadTooLarge`] when [`MAX_HEAD_BYTES`] is reached
/// without terminating, [`H1Error::TooManyHeaders`] when the trailer field
/// count exceeds `MAX_HEADERS.min(N)`, and [`H1Error::Malformed`] on bare
/// CR/LF or invalid field-line syntax.
#[inline]
pub fn parse_chunk_trailers_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
) -> Result<Option<ParsedChunkTrailers<'a, 's>>, H1Error> {
  // Transactional reset: every early `Ok(None)` or `Err(_)` leaves `slots`
  // empty; `slots` length is committed only once the terminating CRLF arrives.
  slots.clear();
  match input {
    // 2-byte fast path for the common empty trailer section (`0\r\n\r\n`).
    [b'\r', b'\n', ..] => Ok(Some(ParsedChunkTrailers {
      block: input.get(..2).unwrap_or_default(),
      consumed: 2,
      spans: slots.as_slice(),
    })),
    [] | [b'\r'] => Ok(None),
    [b'\r', ..] | [b'\n', ..] => Err(malformed(0, BARE_CR_OR_LF)),
    _ => parse_chunk_trailers_slow(input, slots),
  }
}

/// Non-empty trailer-section path backing [`parse_chunk_trailers_into`].
#[inline(never)]
fn parse_chunk_trailers_slow<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
) -> Result<Option<ParsedChunkTrailers<'a, 's>>, H1Error> {
  let Some((block, count)) = scan_chunk_trailers(input, slots)? else {
    return Ok(None);
  };
  let spans = slots.commit(count);
  Ok(Some(ParsedChunkTrailers {
    block,
    consumed: block.len(),
    spans,
  }))
}

/// Cold classifier for a trailer line past `max_headers`: delimits the line
/// first so bare CR/LF, `HeadTooLarge`, and incomplete lines keep exact
/// precedence over `TooManyHeaders`.
#[cold]
#[inline(never)]
fn classify_trailer_overflow<T>(
  bounded: &[u8],
  input_len: usize,
  at: usize,
  max_headers: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { .. } => Err(H1Error::TooManyHeaders(max_headers)),
    LineEnd::Partial => {
      if input_len >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      }
    }
    LineEnd::Bare(offset) => Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
  }
}

/// Cold classifier for a trailer line that left the single-pass cursor fast
/// path: delimits the line first so bare CR/LF, `HeadTooLarge`, and incomplete
/// lines take precedence, then runs the shared RFC 9112 §5 field validator for
/// exact diagnostics and byte-offset parity.
#[cold]
#[inline(never)]
fn classify_invalid_trailer_line<T>(
  bounded: &[u8],
  input_len: usize,
  at: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { body, .. } => {
      // `first = false`: a trailer section has no start-line, so leading
      // whitespace on any line is RFC 9112 §5.2 obs-fold.
      let field = validate_field_line(body, at, false, swar::Tier::current())?;
      if core::str::from_utf8(field.name).is_err() {
        return Err(malformed(at, "trailer field name is not a token"));
      }
      Err(malformed(at, BARE_CR_OR_LF))
    }
    LineEnd::Partial => {
      if input_len >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      }
    }
    LineEnd::Bare(offset) => Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
  }
}

/// Single-pass strict trailer-section scan inside one entered SIMD/SWAR region.
///
/// Validates every trailer field line (`skip_tchar` + `skip_field_content`)
/// and records compact 8-byte spans into `slots` without committing `slots`'s
/// active length.
fn scan_chunk_trailers<'a, const N: usize>(
  input: &'a [u8],
  slots: &mut HeaderSlots<N>,
) -> Result<Option<(&'a [u8], usize)>, H1Error> {
  struct ScanTrailers<'a, 's, const N: usize> {
    input: &'a [u8],
    slots: &'s mut HeaderSlots<N>,
  }

  impl<'a, const N: usize> WithScan for ScanTrailers<'a, '_, N> {
    type Output = Result<Option<(&'a [u8], usize)>, H1Error>;

    #[inline(always)]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let input = self.input;
      let slots = self.slots;
      let max_headers = MAX_HEADERS.min(N);
      let limit = input.len().min(MAX_HEAD_BYTES);
      let bounded = input.get(..limit).unwrap_or(input);
      let slot_buf = slots.spans_mut().get_mut(..max_headers).unwrap_or_default();
      let mut at = 0usize;
      let mut count = 0usize;

      while let Some(rest) = bounded.get(at..) {
        let Some(&first) = rest.first() else {
          break;
        };
        if first == b'\r' {
          if rest.get(1) == Some(&b'\n') {
            let end_of_trailers = at.wrapping_add(2);
            let Some(block) = input.get(..end_of_trailers) else {
              return Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES));
            };
            return Ok(Some((block, count)));
          }
          if rest.len() == 1 {
            break;
          }
          return Err(malformed(at, BARE_CR_OR_LF));
        }
        if first == b'\n' {
          return Err(malformed(at, BARE_CR_OR_LF));
        }
        if count >= max_headers {
          return classify_trailer_overflow(bounded, input.len(), at, max_headers);
        }

        let name_len = scan.skip_tchar(rest);
        if name_len == 0 || rest.get(name_len) != Some(&b':') {
          return classify_invalid_trailer_line(bounded, input.len(), at);
        }

        let after_colon = rest.get(name_len.wrapping_add(1)..).unwrap_or_default();
        let lead_ows = swar::skip_ows_fast(after_colon);
        let val_offset = name_len.wrapping_add(1).wrapping_add(lead_ows);
        let val_rest = rest.get(val_offset..).unwrap_or_default();
        let val_raw_len = scan.skip_field_content(val_rest);
        let after_val = val_rest.get(val_raw_len..).unwrap_or_default();
        if !matches!(after_val, [b'\r', b'\n', ..]) {
          return classify_invalid_trailer_line(bounded, input.len(), at);
        }

        let mut val_len = val_raw_len;
        if val_len > 0 && matches!(val_rest.get(val_len.wrapping_sub(1)), Some(b' ' | b'\t')) {
          while val_len > 0 && matches!(val_rest.get(val_len.wrapping_sub(1)), Some(b' ' | b'\t')) {
            val_len = val_len.wrapping_sub(1);
          }
        }

        let value_at = at.wrapping_add(val_offset);
        if let Some(slot) = slot_buf.get_mut(count) {
          *slot = HeaderSpan::from_bounded(at, name_len, value_at, val_len);
        }
        count = count.wrapping_add(1);
        at = value_at.wrapping_add(val_raw_len).wrapping_add(2);
      }

      if input.len() >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      }
    }
  }

  let task = ScanTrailers { input, slots };
  if input.len().min(MAX_HEAD_BYTES) < 64 {
    swar::dispatch_baseline(task)
  } else {
    swar::dispatch(task)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::debug_probe::{Rendered, assert_withholds_all};

  #[test]
  fn parse_chunk_size_fast_and_slow_paths() {
    let plain = parse_chunk_size(b"1a\r\nrest").unwrap().unwrap();
    assert_eq!(plain.size(), 0x1a);
    assert_eq!(plain.consumed(), 4);
    assert!(!plain.is_last());

    let last = parse_chunk_size(b"0\r\n\r\n").unwrap().unwrap();
    assert_eq!(last.size(), 0);
    assert_eq!(last.consumed(), 3);
    assert!(last.is_last());

    let ext = parse_chunk_size(b"5;a=\"x;y\"\r\n").unwrap().unwrap();
    assert_eq!(ext.size(), 5);
    assert_eq!(ext.consumed(), 11);
    assert!(!ext.is_last());

    let max = parse_chunk_size(b"ffffffffffffffff\r\n").unwrap().unwrap();
    assert_eq!(max.size(), u64::MAX);
    assert_eq!(max.consumed(), 18);

    let padded = parse_chunk_size(b"000000000000000001\r\n")
      .unwrap()
      .unwrap();
    assert_eq!(padded.size(), 1);
    assert_eq!(padded.consumed(), 20);

    assert_eq!(parse_chunk_size(b"").unwrap(), None);
    assert_eq!(parse_chunk_size(b"5\r").unwrap(), None);
    assert!(parse_chunk_size(b"5\n").is_err());
    assert!(parse_chunk_size(b"10000000000000000\r\n").is_err());
  }

  #[test]
  fn parse_chunk_handles_data_last_partial_and_early_crlf_errors() {
    let data = parse_chunk(b"5\r\nhello\r\n0\r\n\r\n").unwrap().unwrap();
    match data {
      ParsedChunk::Data(slice) => {
        assert_eq!(slice.data(), b"hello");
        assert_eq!(slice.consumed(), 10);
      }
      ParsedChunk::Last(_) => panic!("expected Data"),
    }
    assert_eq!(data.consumed(), 10);

    let last = parse_chunk(b"0\r\n\r\n").unwrap().unwrap();
    match last {
      ParsedChunk::Last(l) => assert_eq!(l.consumed(), 3),
      ParsedChunk::Data(_) => panic!("expected Last"),
    }
    assert_eq!(last.consumed(), 3);

    // Partial chunk data and split trailing CRLF return Ok(None).
    assert_eq!(parse_chunk(b"5\r\nhel").unwrap(), None);
    assert_eq!(parse_chunk(b"5\r\nhello").unwrap(), None);
    assert_eq!(parse_chunk(b"5\r\nhello\r").unwrap(), None);
    // Size that cannot fit in any single buffer returns Ok(None).
    assert_eq!(parse_chunk(b"ffffffffffffffff\r\nabc").unwrap(), None);

    // Bad trailing byte immediately fails with exact offset relative to input.
    let err0 = parse_chunk(b"5\r\nhelloX").unwrap_err();
    assert!(matches!(err0, H1Error::Malformed(d) if d.at() == 8));
    let err1 = parse_chunk(b"5\r\nhello\rX").unwrap_err();
    assert!(matches!(err1, H1Error::Malformed(d) if d.at() == 9));
  }

  #[test]
  fn parse_chunk_trailers_empty_multi_and_transactional() {
    let mut slots = HeaderSlots::<8>::new();

    let empty = parse_chunk_trailers_into(b"\r\nNEXT", &mut slots)
      .unwrap()
      .unwrap();
    assert_eq!(empty.consumed(), 2);
    assert_eq!(empty.header_count(), 0);
    assert!(empty.is_empty());
    assert_eq!(empty.get(0), None);
    assert_eq!(empty.header("x-sum"), None);
    assert!(slots.is_empty());

    let raw = b"X-Sum: sha256=ok\r\nX-Tag: \tone \r\nx-tag: two\r\n\r\nNEXT";
    {
      let trailers = parse_chunk_trailers_into(raw, &mut slots).unwrap().unwrap();
      assert_eq!(trailers.consumed(), raw.len() - 4);
      assert_eq!(trailers.header_count(), 3);
      assert!(!trailers.is_empty());
      assert_eq!(trailers.get(0).unwrap().name(), Some("X-Sum"));
      assert_eq!(trailers.get(0).unwrap().value(), b"sha256=ok");
      assert_eq!(trailers.header("X-TAG"), Some(b"one".as_slice()));
      let mut vals = trailers.header_all("x-tag");
      assert_eq!(vals.next(), Some(b"one".as_slice()));
      assert_eq!(vals.next(), Some(b"two".as_slice()));
      assert_eq!(vals.next(), None);
    }
    assert_eq!(slots.len(), 3);

    // Partial and malformed parses clear `slots` transactionally.
    assert!(
      parse_chunk_trailers_into(b"X-Part: 1\r\n", &mut slots)
        .unwrap()
        .is_none()
    );
    assert!(slots.is_empty());

    let _ = parse_chunk_trailers_into(raw, &mut slots).unwrap().unwrap();
    assert_eq!(slots.len(), 3);
    assert!(parse_chunk_trailers_into(b" X-Fold: bad\r\n\r\n", &mut slots).is_err());
    assert!(slots.is_empty());
  }

  #[test]
  fn debug_implementations_redact_chunk_and_trailer_bytes() {
    const CHUNK: &[u8] = b"d\r\nSECRET-BODY!!\r\n";
    let parsed = parse_chunk(CHUNK).unwrap().unwrap();
    assert_withholds_all(&parsed, CHUNK, &["SECRET-BODY!!"]);
    if let ParsedChunk::Data(slice) = parsed {
      assert_withholds_all(&slice, CHUNK, &["SECRET-BODY!!"]);
      assert_eq!(
        Rendered::debug(&slice).as_str(),
        "ChunkSlice { data_len: 13, consumed: 18, .. }"
      );
    } else {
      panic!("expected Data");
    }

    const TRAILERS: &[u8] = b"X-Auth: TRAILER-SECRET\r\n\r\n";
    let mut slots = HeaderSlots::<4>::new();
    let trailers = parse_chunk_trailers_into(TRAILERS, &mut slots)
      .unwrap()
      .unwrap();
    assert_withholds_all(&trailers, TRAILERS, &["TRAILER-SECRET"]);
    assert_withholds_all(&trailers.headers(), TRAILERS, &["TRAILER-SECRET"]);
    assert_eq!(
      Rendered::debug(&trailers).as_str(),
      "ParsedChunkTrailers { consumed: 26, header_count: 1, .. }"
    );
  }
}
