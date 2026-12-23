//! Stateless, zero-copy HTTP/1.1 chunked transfer-coding parsers
//! (RFC 9112 §7.1 and §7.1.2).
//!
//! Symmetric with [`parse_request_head_into`](crate::parse_request_head_into)
//! and [`HeaderSlots`], these entry points decode chunk-size lines, chunk-data
//! terminators, complete chunk elements, and trailer sections directly from a
//! borrowed byte slice with zero heap allocation and no connection state
//! machine:
//!
//! - [`parse_chunk_size`] parses a single `chunk-size [ chunk-ext ] CRLF` line
//!   for streaming callers that process arbitrarily large or multi-slice
//!   chunks incrementally (bounded to 272 line bytes before CRLF, 256
//!   `chunk-ext` bytes, and `u64` size accumulation);
//! - [`parse_chunk_data_end`] validates and consumes the mandatory trailing
//!   CRLF immediately following `chunk-data` for streaming callers of
//!   [`parse_chunk_size`];
//! - [`parse_chunk`] parses one complete chunk element (`chunk` or
//!   `last-chunk`) from the front of a buffer without copying `chunk-data`,
//!   rejecting any chunk whose announced size exceeds `max_data` (or single
//!   slice addressability) immediately on the call that delivers its size line;
//! - [`parse_chunk_trailers_into`] parses the closing RFC 9112 §7.1.2 trailer
//!   section into a caller-owned reusable [`HeaderSlots`] buffer under
//!   [`MAX_HEAD_BYTES`] (16,384 bytes) and `MAX_HEADERS.min(N)` (at most 64
//!   trailer fields), with the same transactional clear and byte-0 rescan
//!   contract as stateless head parsing.
//!
//! One limit of [`Connection`](crate::Connection) has no counterpart here: the
//! budget for all chunk-size lines of one body together
//! ([`Limits::max_chunk_framing_bytes`](crate::Limits::max_chunk_framing_bytes)).
//! A caller that needs it keeps the total itself, as [`parse_chunk`] describes.

use super::chunked::{
  BARE_CR_OR_LF, CHUNK_DATA_CRLF, parse_plain_size_line_fast, parse_size_line_slow,
};
use crate::{
  error::{H1Error, MalformedDetail},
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

/// The terminating zero-length `last-chunk` element (`1*("0") [ chunk-ext ] CRLF`)
/// from [`parse_chunk`].
///
/// The `last-chunk` line obeys the same 272-byte line cap and 256-byte
/// `chunk-ext` cap as any other chunk-size line, and carries zero payload
/// octets (so `max_data = 0` in [`parse_chunk`] still accepts it). It does not
/// consume the closing RFC 9112 §7.1.2 trailer section; parse the bytes after
/// [`LastChunk::consumed`] with [`parse_chunk_trailers_into`].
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
/// # Trailing CRLF requirement
///
/// When `parsed.is_last()` is `false`, `parsed.size()` octets of `chunk-data`
/// begin at `input[parsed.consumed()..]`. After reading those `parsed.size()`
/// octets, the caller **MUST** validate and consume the mandatory trailing CRLF
/// with [`parse_chunk_data_end`] before calling `parse_chunk_size` for the next
/// chunk: skipping two octets without checking them accepts non-CRLF bytes that
/// [`Connection`](crate::Connection) rejects, creating an RFC 9112 §11.2
/// framing divergence. When `parsed.is_last()` is `true`, no `chunk-data`
/// follows; the RFC 9112 §7.1.2 trailer section begins immediately at
/// `input[parsed.consumed()..]` and is parsed with
/// [`parse_chunk_trailers_into`].
///
/// # Limits
///
/// - **Chunk-size line length:** at most 272 bytes before the terminating CRLF
///   (16 hex digits plus 256 extension bytes); an unterminated or terminated
///   line exceeding 272 bytes fails at byte 272 with [`H1Error::Malformed`].
/// - **Chunk extensions:** at most 256 bytes of `chunk-ext` per line.
/// - **Chunk-size value:** checked 64-bit hexadecimal accumulation (`<= u64::MAX`);
///   no payload-size policy cap is enforced here so streaming callers can apply
///   their own per-chunk or cumulative body budget across reads.
/// - **All size lines together:** not limited here. A caller that needs the
///   budget [`parse_chunk`] describes adds up [`ParsedChunkSize::consumed`].
/// - **Rescanning:** each call scans from byte 0 of `input` (bounded to at most
///   274 bytes).
///
/// Returns:
/// - `Ok(Some(parsed))` when a complete valid chunk-size line is present.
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
  if let Some((size, _, consumed)) = parse_plain_size_line_fast(input) {
    return Ok(Some(ParsedChunkSize { size, consumed }));
  }
  Ok(parse_size_line_slow(input)?.map(|(size, consumed)| ParsedChunkSize { size, consumed }))
}

/// Validates and consumes the mandatory RFC 9112 §7.1 trailing CRLF
/// immediately following a non-empty chunk's `chunk-data` octets.
///
/// Designed for streaming callers of [`parse_chunk_size`], which **MUST** check
/// the two octets after `chunk-data` before parsing the next chunk-size line.
///
/// Returns:
/// - `Ok(Some(2))` when `input` starts with `\r\n`;
/// - `Ok(None)` when `input` is empty (`b""`) or consists of a single undecided
///   `\r` (`b"\r"`);
/// - `Err(H1Error::Malformed(_))` for any other byte sequence, reporting the
///   exact error kind, message, and offset (`1` when `\r` is followed by a
///   non-`\n` byte, `0` otherwise) that [`Connection`](crate::Connection)
///   produces.
///
/// # Errors
///
/// Returns [`H1Error::Malformed`] (suggested status `400`) when `input` cannot
/// begin with CRLF.
#[inline]
pub fn parse_chunk_data_end(input: &[u8]) -> Result<Option<usize>, H1Error> {
  match input {
    [b'\r', b'\n', ..] => Ok(Some(2)),
    [] | [b'\r'] => Ok(None),
    [b'\r', ..] => Err(malformed(1, CHUNK_DATA_CRLF)),
    _ => Err(malformed(0, CHUNK_DATA_CRLF)),
  }
}

/// Parses one complete RFC 9112 §7.1 chunk element (`chunk` or `last-chunk`)
/// from the front of `input` with zero state and zero copy, enforcing a
/// caller-supplied `max_data` payload ceiling.
///
/// # Limits
///
/// - **Chunk-size line and `last-chunk`:** enforces the 272-byte size-line cap
///   (before CRLF), the 256-byte `chunk-ext` cap, and checked 64-bit hex
///   accumulation on both data chunks and [`LastChunk`] (`1*("0") [ chunk-ext ] CRLF`).
/// - **Per-chunk payload ceiling (`max_data`):** any chunk whose valid size
///   line announces more than `max_data` octets, more than `usize::MAX` octets,
///   or a total element size (`size_line_len + size + 2`) above `usize::MAX`
///   fails **immediately on the call that delivers its size line** with
///   [`H1Error::ChunkTooLarge(max_data)`](crate::H1Error::ChunkTooLarge)
///   (suggested status `413`), before buffering `chunk-data`. Because
///   `last-chunk` announces `0` octets, `max_data = 0` still accepts
///   `last-chunk` while rejecting every non-empty chunk. Callers enforcing a
///   cumulative body budget across multiple chunks should pass their remaining
///   payload allowance as `max_data` and subtract `slice.data().len()` after
///   each [`ParsedChunk::Data`].
/// - **All size lines together:** neither `max_data` nor that allowance counts
///   them, and leading zeros and extensions let a one-octet chunk cost a line of
///   274 octets. [`Connection`](crate::Connection) charges every line, CRLF
///   included, against
///   [`Limits::max_chunk_framing_bytes`](crate::Limits::max_chunk_framing_bytes);
///   no parser here keeps that total. A caller that needs it charges
///   `consumed() - data().len() - 2` for each [`ParsedChunk::Data`], and
///   `consumed()` for the last chunk, to a budget of its own.
/// - **Trailer section:** not consumed here; once [`ParsedChunk::Last`] is
///   returned, pass `input[last.consumed()..]` to [`parse_chunk_trailers_into`],
///   which enforces [`MAX_HEAD_BYTES`] and `MAX_HEADERS.min(N)`.
///
/// Returns:
/// - `Ok(Some(ParsedChunk::Data(slice)))` when a non-empty chunk's size line
///   (`size <= max_data`), full `chunk-data`, and trailing CRLF are all present
///   in `input`.
/// - `Ok(Some(ParsedChunk::Last(last)))` when the terminating zero-length
///   `last-chunk` line is present in `input`.
/// - `Ok(None)` when the size line is incomplete, or when a valid size line
///   within `max_data` has arrived and the remaining `chunk-data` or trailing
///   CRLF octets have not yet arrived. Streaming callers that prefer not to
///   buffer an entire chunk in one slice should use [`parse_chunk_size`] and
///   [`parse_chunk_data_end`] instead.
/// - `Err(err)` when the chunk-size line is malformed, announces more than
///   `max_data` (or `usize::MAX`), or is followed after `chunk-data` by bytes
///   that cannot form CRLF (reported as soon as the offending byte arrives).
///
/// # Errors
///
/// Returns [`H1Error::Malformed`] on chunk-size line syntax/cap violations,
/// bare CR/LF, or invalid trailing `chunk-data` CRLF, and
/// [`H1Error::ChunkTooLarge`] (suggested status `413`) when the announced chunk
/// size exceeds `max_data` or single-slice `usize` bounds.
#[inline]
pub fn parse_chunk(input: &[u8], max_data: usize) -> Result<Option<ParsedChunk<'_>>, H1Error> {
  let (size, after_size, size_end) = match parse_plain_size_line_fast(input) {
    Some(triple) => triple,
    None => match parse_size_line_slow(input)? {
      Some((size, end)) => (size, input.get(end..).unwrap_or_default(), end),
      None => return Ok(None),
    },
  };
  let Ok(size_usize) = usize::try_from(size) else {
    return Err(H1Error::ChunkTooLarge(max_data));
  };
  if size_usize > max_data {
    return Err(H1Error::ChunkTooLarge(max_data));
  }
  if size_usize == 0 {
    return Ok(Some(ParsedChunk::Last(LastChunk { consumed: size_end })));
  }
  let Some(data_end) = size_end.checked_add(size_usize) else {
    return Err(H1Error::ChunkTooLarge(max_data));
  };
  let Some(total_needed) = data_end.checked_add(2) else {
    return Err(H1Error::ChunkTooLarge(max_data));
  };
  let Some((data, after_data)) = after_size.split_at_checked(size_usize) else {
    return Ok(None);
  };
  match parse_chunk_data_end(after_data) {
    Ok(Some(_)) => Ok(Some(ParsedChunk::Data(ChunkSlice {
      data,
      consumed: total_needed,
    }))),
    Ok(None) => Ok(None),
    Err(H1Error::Malformed(detail)) => Err(H1Error::Malformed(MalformedDetail::new(
      data_end.saturating_add(detail.at()),
      detail.what(),
    ))),
    Err(other) => Err(other),
  }
}

/// Parses an RFC 9112 §7.1.2 chunked trailer section (up to and including its
/// terminating empty CRLF line) from `input` into the reusable `slots` buffer
/// in one forward pass.
///
/// Each call starts scanning at byte 0 of `input` (no watermark is carried
/// across calls), so call again only once the closing empty CRLF line of the
/// trailer section has arrived or [`MAX_HEAD_BYTES`] octets are there,
/// whichever comes first (a section that never closes is refused only by such a
/// call).
///
/// # Limits and error precedence
///
/// - **Section byte cap ([`MAX_HEAD_BYTES`] = 16,384 bytes):** bounds the whole
///   trailer section, including the terminating empty CRLF line. Reaching
///   16,384 bytes without closing the trailer section fails immediately with
///   [`H1Error::HeadTooLarge(MAX_HEAD_BYTES)`](crate::H1Error::HeadTooLarge)
///   (suggested status `431`).
/// - **Field count cap (`MAX_HEADERS.min(N)`):** permits at most
///   `MAX_HEADERS.min(N)` trailer fields (where [`MAX_HEADERS`] is 64 and `N`
///   is `slots`'s capacity), failing with
///   [`H1Error::TooManyHeaders`](crate::H1Error::TooManyHeaders) (`431`).
/// - **Syntax and precedence:** enforces strict CRLF-only line termination and
///   RFC 9112 §5 field-line grammar (rejecting obs-fold on every trailer line).
///   Symmetric with [`parse_request_head_into`](crate::parse_request_head_into),
///   field-syntax errors and `TooManyHeaders` are deferred until the closing
///   empty CRLF line arrives so incomplete sections return `Ok(None)` and any
///   bare CR/LF or `HeadTooLarge` within the section takes precedence, with
///   [`MalformedDetail::at`] indexing `input` from byte 0 of the trailer
///   section.
/// - **Transactional `slots`:** `slots` is cleared on entry and remains empty
///   on every `Ok(None)` or `Err(_)` outcome.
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

/// Finishes scanning a bounded trailer section after a field-count or
/// field-syntax violation so bare CR/LF, `HeadTooLarge`, and incomplete-input
/// (`Ok(None)`) take precedence over deferred field errors, symmetric with
/// [`parse_request_head_into`](crate::parse_request_head_into).
#[cold]
#[inline(never)]
fn defer_trailer_error<T>(
  bounded: &[u8],
  input_len: usize,
  mut at: usize,
  err: H1Error,
) -> Result<Option<T>, H1Error> {
  while let Some(rest) = bounded.get(at..) {
    match delimit_line(rest) {
      LineEnd::Crlf { body, end } => {
        if body.is_empty() {
          return Err(err);
        }
        at = at.saturating_add(end);
      }
      LineEnd::Partial => break,
      LineEnd::Bare(offset) => return Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
    }
  }
  if input_len >= MAX_HEAD_BYTES {
    Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
  } else {
    Ok(None)
  }
}

/// Cold handler for a trailer line past `max_headers`: delimits the overflow
/// line first so bare CR/LF, `HeadTooLarge`, and incomplete lines take
/// precedence over `TooManyHeaders`, then defers `TooManyHeaders` until the
/// terminating empty line.
#[cold]
#[inline(never)]
fn finish_overflow_trailer<T>(
  bounded: &[u8],
  input_len: usize,
  at: usize,
  max_headers: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { end, .. } => defer_trailer_error(
      bounded,
      input_len,
      at.saturating_add(end),
      H1Error::TooManyHeaders(max_headers),
    ),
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

/// Cold handler for a trailer line that left the single-pass cursor fast
/// path: delimits the line first so bare CR/LF, `HeadTooLarge`, and incomplete
/// lines take precedence, runs the shared RFC 9112 §5 field validator for
/// exact diagnostics and byte-offset parity, and defers the resulting field
/// error until the terminating empty line.
#[cold]
#[inline(never)]
fn finish_invalid_trailer_line<T>(
  bounded: &[u8],
  input_len: usize,
  at: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { body, end } => {
      // A trailer section has no start-line, so leading whitespace on any line
      // is RFC 9112 §5.2 obs-fold (passing `false` for `first`).
      let err = match validate_field_line(body, at, false, swar::Tier::current()) {
        Err(err) => err,
        Ok(field) if core::str::from_utf8(field.name).is_err() => {
          malformed(at, "trailer field name is not a token")
        }
        Ok(_) => malformed(at, BARE_CR_OR_LF),
      };
      defer_trailer_error(bounded, input_len, at.saturating_add(end), err)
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
      let mut rest = bounded;
      let mut count = 0usize;

      while let Some(&first) = rest.first() {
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
          return finish_overflow_trailer(bounded, input.len(), at, max_headers);
        }

        let name_len = scan.skip_tchar(rest);
        let Some((name, [b':', after_colon @ ..])) = rest.split_at_checked(name_len) else {
          return finish_invalid_trailer_line(bounded, input.len(), at);
        };
        if name.is_empty() {
          return finish_invalid_trailer_line(bounded, input.len(), at);
        }

        let (lead_ows, val_rest) = swar::split_ows_fast(after_colon);
        let val_raw_len = scan.skip_field_content(val_rest);
        let Some((mut value, [b'\r', b'\n', next_rest @ ..])) =
          val_rest.split_at_checked(val_raw_len)
        else {
          return finish_invalid_trailer_line(bounded, input.len(), at);
        };

        if matches!(value.last(), Some(b' ' | b'\t')) {
          while let Some((&b, init)) = value.split_last() {
            if b != b' ' && b != b'\t' {
              break;
            }
            value = init;
          }
        }

        let value_at = at
          .wrapping_add(name_len)
          .wrapping_add(1)
          .wrapping_add(lead_ows);
        if let Some(slot) = slot_buf.get_mut(count) {
          *slot = HeaderSpan::from_bounded(at, name_len, value_at, value.len());
        }
        count = count.wrapping_add(1);
        at = value_at.wrapping_add(val_raw_len).wrapping_add(2);
        rest = next_rest;
      }

      if input.len() >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      }
    }
  }

  let task = ScanTrailers { input, slots };
  if input.len().min(MAX_HEAD_BYTES) < swar::HEAD_WIDE_DISPATCH_MIN {
    swar::dispatch_baseline(task)
  } else {
    swar::dispatch(task)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    debug_probe::{Rendered, assert_withholds_all},
    error::SuggestedStatus,
  };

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
  fn parse_chunk_data_end_handles_crlf_partial_and_errors() {
    assert_eq!(parse_chunk_data_end(b""), Ok(None));
    assert_eq!(parse_chunk_data_end(b"\r"), Ok(None));
    assert_eq!(parse_chunk_data_end(b"\r\n"), Ok(Some(2)));
    assert_eq!(parse_chunk_data_end(b"\r\n0\r\n\r\n"), Ok(Some(2)));

    assert!(matches!(
      parse_chunk_data_end(b"\rX"),
      Err(H1Error::Malformed(d)) if d.at() == 1 && d.what() == CHUNK_DATA_CRLF
    ));
    assert!(matches!(
      parse_chunk_data_end(b"\n"),
      Err(H1Error::Malformed(d)) if d.at() == 0 && d.what() == CHUNK_DATA_CRLF
    ));
    assert!(matches!(
      parse_chunk_data_end(b"XX"),
      Err(H1Error::Malformed(d)) if d.at() == 0 && d.what() == CHUNK_DATA_CRLF
    ));
  }

  #[test]
  fn parse_chunk_handles_data_last_limits_partial_and_early_crlf_errors() {
    let data = parse_chunk(b"5\r\nhello\r\n0\r\n\r\n", 16)
      .unwrap()
      .unwrap();
    match data {
      ParsedChunk::Data(slice) => {
        assert_eq!(slice.data(), b"hello");
        assert_eq!(slice.consumed(), 10);
      }
      ParsedChunk::Last(_) => panic!("expected Data"),
    }
    assert_eq!(data.consumed(), 10);

    // `max_data = 0` still accepts `last-chunk` (`size == 0`) while refusing any
    // positive chunk immediately on its size line.
    let last = parse_chunk(b"0\r\n\r\n", 0).unwrap().unwrap();
    match last {
      ParsedChunk::Last(l) => assert_eq!(l.consumed(), 3),
      ParsedChunk::Data(_) => panic!("expected Last"),
    }
    assert_eq!(last.consumed(), 3);
    assert_eq!(parse_chunk(b"1\r\n", 0), Err(H1Error::ChunkTooLarge(0)));

    // Oversized announcement fails immediately when the size line arrives,
    // without waiting for payload bytes, and suggests 413 Content Too Large.
    let too_big = parse_chunk(b"6\r\n", 5).unwrap_err();
    assert_eq!(too_big, H1Error::ChunkTooLarge(5));
    assert_eq!(too_big.suggested_status(), SuggestedStatus::ContentTooLarge);
    assert_eq!(too_big.suggested_status().code(), 413);

    // Partial chunk data and split trailing CRLF within `max_data` return Ok(None).
    assert_eq!(parse_chunk(b"5\r\n", 5).unwrap(), None);
    assert_eq!(parse_chunk(b"5\r\nhel", 5).unwrap(), None);
    assert_eq!(parse_chunk(b"5\r\nhello", 5).unwrap(), None);
    assert_eq!(parse_chunk(b"5\r\nhello\r", 5).unwrap(), None);

    // Unaddressable single-slice size fails immediately with ChunkTooLarge even
    // when `max_data` is `usize::MAX`.
    assert_eq!(
      parse_chunk(b"ffffffffffffffff\r\nabc", usize::MAX),
      Err(H1Error::ChunkTooLarge(usize::MAX))
    );

    // Bad trailing byte immediately fails with exact offset relative to input.
    let err0 = parse_chunk(b"5\r\nhelloX", 16).unwrap_err();
    assert!(matches!(err0, H1Error::Malformed(d) if d.at() == 8));
    let err1 = parse_chunk(b"5\r\nhello\rX", 16).unwrap_err();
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
      assert_eq!(trailers.get(0).unwrap().name(), "X-Sum");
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
    let parsed = parse_chunk(CHUNK, 64).unwrap().unwrap();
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
