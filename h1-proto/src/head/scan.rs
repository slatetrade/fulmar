//! The head scanner: the bounded search for the end of a head, and the single
//! forward pass that validates the field lines inside it.
//!
//! Two bounds keep a head from being a lever on memory or CPU: `MAX_HEAD_BYTES`
//! caps the block a peer may spend before terminating it, and `MAX_HEADERS`
//! caps how many field lines it may pack into that block. Neither needs an
//! allocator — the scan borrows the caller's buffer and records only what the
//! core reads back later (`KeyFields`), never a field table.
//!
//! Reading a head is two steps, because they answer different questions and run
//! at different times. `find_head_end` answers "has the peer finished sending a
//! head?" over a buffer that is still growing, and is resumable so that
//! repeated feeds stay O(n) in total. `scan_head` answers "is this head
//! well-formed, and what is in it?" over the finished block, in one forward
//! pass.

use super::{
  LineEnd, StrictErrorAction, classify_strict_line_error, delimit_line, delimit_line_scan,
  malformed,
  swar::{self, Scan, WithScan},
  unchecked::{BoundedCursor, CursorEmptyLine, StrictStopKind},
  view::HeadView,
};
use crate::{error::H1Error, grammar::Expectations};

/// Bytes a whole head may occupy, its terminating empty line included.
///
/// RFC 9110 §5.4 leaves the size of a field section to the recipient and
/// requires only that exceeding it be answered (RFC 6585 §5: 431). 16 KiB sits
/// above RFC 9112 §3's recommended 8000-octet request-line floor with room for
/// the fields around it, and keeps a head inside a single page.
pub const MAX_HEAD_BYTES: usize = 16384;

/// The RFC 9112 §3 floor: "It is RECOMMENDED that all HTTP senders and
/// recipients support, at a minimum, request-line lengths of 8000 octets."
const RECOMMENDED_REQUEST_LINE_FLOOR: usize = 8000;

// The recommendation as a compile-time fact rather than a comment, evaluated on
// every target the crate is checked against. The request-line is the first thing
// in the block, so the head cap IS what bounds it.
const _: () = assert!(MAX_HEAD_BYTES >= RECOMMENDED_REQUEST_LINE_FLOOR);
const _: () = assert!(MAX_HEAD_BYTES <= u32::MAX as usize);

/// Field lines a single head may carry (RFC 9110 §5.4).
///
/// The byte cap alone does not bound the work: thousands of one-byte fields fit
/// inside it, and every one of them is a lookup a later consumer pays for.
pub const MAX_HEADERS: usize = 64;

/// Empty lines a server skips before a request-line (RFC 9112 §2.2).
pub(crate) const MAX_LEADING_EMPTY_LINES: usize = 4;

/// Bytes a resumed scan re-reads: the head's CRLFCRLF terminator straddles the
/// watermark by at most its first three bytes.
const RESUME_OVERLAP: usize = 3;

/// RFC 9112 §2.2, and §11.2 for why it is a MUST rather than a preference.
pub(super) const BARE_CR_OR_LF: &str = "bare CR or LF in the head";

/// Byte range of a field value within the head block, OWS already trimmed off
/// (RFC 9110 §5.5).
///
/// Recorded during the scan for the few values the core reads back, so that
/// validation does not walk the block again to find them. A span costs eight
/// bytes and no allocator, and the block it indexes outlives the view.
#[derive(Debug, Copy, Clone)]
pub(crate) struct FieldSpan {
  /// Offset of the value's first byte within the head block.
  start: u32,
  /// Length of the trimmed value. Zero is a legal value, not a sentinel:
  /// `field-value = *field-content` admits a bare `Host:`.
  len: u32,
}

impl FieldSpan {
  /// Records a span from offsets already bounded by `MAX_HEAD_BYTES` (or
  /// `u16::MAX` in stateless slot parsing), both of which fit losslessly in
  /// `u32`.
  #[inline(always)]
  pub(super) const fn from_bounded(start: usize, len: usize) -> Self {
    Self {
      start: start as u32,
      len: len as u32,
    }
  }

  /// The bytes this span covers, within the head block it was recorded in.
  ///
  /// `None` if `head` is not that block: a span is only meaningful against the
  /// slice it was measured on. Reached through
  /// [`HeadView::key_value`](crate::head::HeadView::key_value), which pairs a
  /// span with the block it was measured on by construction.
  pub(crate) fn value_in<'a>(&self, head: &'a [u8]) -> Option<&'a [u8]> {
    let start = usize::try_from(self.start).ok()?;
    let len = usize::try_from(self.len).ok()?;
    head.get(start..)?.get(..len)
  }

  /// Offset of the value's first byte within the head block, for the errors
  /// message validation reports against a field it read back.
  ///
  /// The block cap keeps every recorded offset well inside `u32`, and every
  /// platform this builds for has a `usize` at least that wide; a platform
  /// where it is not reports the head's start rather than an offset that would
  /// name the wrong byte.
  pub(crate) fn value_at(&self) -> usize {
    usize::try_from(self.start).unwrap_or(0)
  }
}

/// What the single scan records for the fields whose values the core reads back
/// — RFC 9110 §7.2 `Host`, and the RFC 9112 §6 framing fields — plus the token
/// facts carried by the list-typed fields.
///
/// Counts saturate, and the field cap keeps a real head three orders of
/// magnitude below `u8::MAX`, so a duplicate count can never wrap back into a
/// legal-looking 1.
///
/// The token facts fold across EVERY line of their field: RFC 9110 §5.2 makes
/// repeated list-typed fields equivalent to one comma-joined line, so
/// `Connection: keep-alive` followed by `Connection: Upgrade` has to register
/// both. They are recorded version-agnostically — applying HTTP/1.0's
/// ignore-rules for `Upgrade` and `Expect` is validation's job, which needs the
/// facts to be there to ignore.
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct KeyFields {
  /// Value of the first `Host` line (RFC 9110 §7.2).
  pub host: Option<FieldSpan>,
  /// How many `Host` lines arrived; RFC 9112 §3.2 allows exactly one.
  pub host_count: u8,
  /// Value of the first `Content-Length` line (RFC 9110 §8.6). Repeats combine
  /// as one list, which validation walks with
  /// [`HeadView::header_all`](crate::head::HeadView::header_all).
  pub content_length: Option<FieldSpan>,
  /// How many `Content-Length` lines arrived (RFC 9112 §6.3 rejects
  /// disagreeing repeats).
  pub content_length_count: u8,
  /// Value of the first `Transfer-Encoding` line (RFC 9112 §6.1). Repeats
  /// combine as one list, which validation walks with
  /// [`HeadView::header_all`](crate::head::HeadView::header_all).
  pub transfer_encoding: Option<FieldSpan>,
  /// How many `Transfer-Encoding` lines arrived.
  pub transfer_encoding_count: u8,
  /// `Connection: close` on any line (RFC 9112 §9.6).
  pub connection_close: bool,
  /// `Connection: keep-alive` on any line (RFC 9112 §9.3).
  pub connection_keep_alive: bool,
  /// `Connection: upgrade` on any line (RFC 9110 §7.8).
  pub connection_upgrade: bool,
  /// An `Upgrade` field is present (RFC 9110 §7.8).
  pub has_upgrade_field: bool,
  /// RFC 9110 §10.1.1's `Expect`, accumulated across every field line of the
  /// section and NOT yet reduced to a fact.
  ///
  /// The accumulator rather than the two booleans it answers, because the
  /// answers are only sound once the whole combined value has been pushed:
  /// `Expect: 100-continue, @` fails the field's grammar, and a fact committed
  /// when its first member parsed delivered the ask anyway. `validate` derives
  /// both facts from a finished value — see `connection_directives`.
  pub expect: Expectations,
  /// RFC 9110 §7.6.1 `Connection` did not parse, so NO option may be derived
  /// from it — see `fold_connection_options`.
  pub connection_malformed: bool,
}

/// Finds the end of a head — the index just past its terminating CRLFCRLF —
/// within `input`, resumably.
///
/// `from` is the watermark of bytes a previous call already scanned over the
/// same append-only buffer. Only the terminator that straddles that watermark
/// is re-read (three bytes), which is what keeps repeated feeds O(n) in total
/// instead of O(n²) as a buffer grows.
///
/// `Ok(None)` means the terminator is not visible yet: the caller keeps
/// accumulating and stores the new watermark. A lone CR as the LAST byte of
/// `input` is inconclusive — its LF may be in the next read — so it yields
/// `Ok(None)` and never a bare-CR error; a bare CR or LF is only reported once
/// the following byte has disproven it (RFC 9112 §2.2).
///
/// Enforces the byte cap: once `input` has reached `MAX_HEAD_BYTES` with no
/// terminator inside it, no continuation can produce a head that fits, so the
/// scan fails there rather than buffering further. Which failure depends on
/// whether a single CRLF ever arrived — see `cap_error`.
///
/// `input` must begin at the start line: leading empty lines are
/// `skip_leading_empty_lines`' business, and an input that still carries them
/// would present one of them as the head's terminator.
pub(crate) fn find_head_end(input: &[u8], from: usize) -> Result<Option<usize>, H1Error> {
  let limit = input.len().min(MAX_HEAD_BYTES);
  let resume = from.min(input.len()).saturating_sub(RESUME_OVERLAP);
  let (at, line_start) = resume_point(input, resume);

  struct FindHeadEnd<'a> {
    input: &'a [u8],
    at: usize,
    limit: usize,
    line_start: bool,
  }

  impl WithScan for FindHeadEnd<'_> {
    type Output = Result<Option<usize>, H1Error>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let input = self.input;
      let limit = self.limit;
      let mut at = self.at;
      let mut line_start = self.line_start;

      // `get` returns None once the cursor passes the cap, which ends the walk
      // the same way an unterminated tail does.
      while let Some(rest) = input.get(at..limit) {
        match delimit_line_scan(scan, rest) {
          LineEnd::Crlf { body, end } => {
            // An empty line ends the head — but only where a line really
            // begins. A resumed scan can start inside one, and the tail of a
            // field line is not an empty line however short it is.
            if line_start && body.is_empty() {
              return Ok(Some(at.saturating_add(end)));
            }
            at = at.saturating_add(end);
            line_start = true;
          }
          LineEnd::Partial => break,
          LineEnd::Bare(offset) => return Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
        }
      }

      if input.len() >= MAX_HEAD_BYTES {
        return Err(cap_error(input.get(..limit).unwrap_or(input)));
      }
      Ok(None)
    }
  }

  swar::dispatch(FindHeadEnd {
    input,
    at,
    limit,
    line_start,
  })
}

/// Where a resumed scan may start delimiting, and whether that offset begins a
/// line.
///
/// The overlap-adjusted watermark can land anywhere, including on the LF of a
/// CRLF an earlier call already read — where taking the LF at face value would
/// condemn a legal terminator as a bare one — and in the middle of a field
/// line, where the tail it delimits must not be mistaken for the empty line
/// that ends a head. One byte of lookback settles both.
fn resume_point(input: &[u8], resume: usize) -> (usize, bool) {
  let previous = resume.checked_sub(1).and_then(|i| input.get(i)).copied();
  match (previous, input.get(resume).copied()) {
    // The buffer's first byte opens the start line.
    (None, _) => (resume, true),
    // The watermark split a CRLF: the line begins one byte later.
    (Some(b'\r'), Some(b'\n')) => (resume.saturating_add(1), true),
    // A CRLF ended just before the watermark.
    (Some(b'\n'), _) => (resume, true),
    // Mid-line: what this delimits is the tail of a line that began earlier.
    _ => (resume, false),
  }
}

/// Which cap a head that never terminated broke.
///
/// RFC 9112 §3 makes an over-long request-target a MUST-414 and RFC 9110 §5.4
/// with RFC 6585 §5 makes an over-large field section a 431, so the two answers
/// differ and the scanner has to tell them apart. Without a single CRLF in
/// everything received, nothing but the request-line has arrived at all. The
/// re-scan is one pass on a path that ends the connection, not on the parsing
/// path.
fn cap_error(scanned: &[u8]) -> H1Error {
  if scanned.windows(2).any(|pair| pair == b"\r\n") {
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  } else {
    H1Error::RequestLineTooLong(MAX_HEAD_BYTES)
  }
}

/// Skips the empty lines a server tolerates before a request-line, returning
/// how many bytes to drop.
///
/// RFC 9112 §2.2: "a server that is expecting to receive and parse a
/// request-line SHOULD ignore at least one empty line (CRLF) received prior to
/// the request-line" — the CRLF an HTTP/1.0 client trailed its last request
/// with is why. The allowance is bounded, because unbounded it is a free
/// keep-alive channel for a peer that never sends a request.
///
/// Only whole CRLF pairs count, so a bare CR or LF is left in place for the
/// scanner to reject where it sits.
pub(crate) fn skip_leading_empty_lines(input: &[u8]) -> Result<usize, H1Error> {
  let mut at = 0usize;
  let mut lines = 0usize;
  while input
    .get(at..)
    .is_some_and(|rest| rest.starts_with(b"\r\n"))
  {
    lines = lines.saturating_add(1);
    if lines > MAX_LEADING_EMPTY_LINES {
      return Err(malformed(at, "too many empty lines before the start-line"));
    }
    at = at.saturating_add(2);
  }
  Ok(at)
}

/// Finishes scanning a fresh buffer after a field-syntax or header-count
/// violation so bare CR/LF and byte-cap errors still outrank deferred field
/// errors and partial buffers still report `Ok(None)`.
#[cold]
#[inline(never)]
fn defer_scan_error<T>(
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

/// Cold handler for a field line past `MAX_HEADERS` in `scan_head_from_buffer`:
/// delimits the line first so bare CR/LF and partial still take precedence over
/// `TooManyHeaders`, then defers `TooManyHeaders` until the terminating empty
/// line.
#[cold]
#[inline(never)]
fn finish_overflow_from_buffer<T>(
  bounded: &[u8],
  input_len: usize,
  at: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { end, .. } => defer_scan_error(
      bounded,
      input_len,
      at.saturating_add(end),
      H1Error::TooManyHeaders(MAX_HEADERS),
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

/// Cold error classifier for a field line in `scan_head_from_buffer` that left
/// the fast cursor path: classifies the recorded stop point in one forward pass
/// without rescanning already-validated bytes and defers the resulting field
/// error until the empty line arrives.
#[cold]
#[inline(never)]
fn finish_invalid_from_buffer<T>(
  bounded: &[u8],
  input_len: usize,
  stop_at: usize,
  stop_kind: StrictStopKind,
  first: bool,
) -> Result<Option<T>, H1Error> {
  match classify_strict_line_error(bounded, stop_at, stop_kind, first) {
    StrictErrorAction::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    StrictErrorAction::Partial => {
      if input_len >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      }
    }
    StrictErrorAction::Deferred { next_at, err } => {
      defer_scan_error(bounded, input_len, next_at, err)
    }
  }
}

/// Cold handler for a field line past `MAX_HEADERS` in complete-block
/// `scan_head`, preserving bare CR/LF and unterminated-head precedence.
#[cold]
#[inline(never)]
fn finish_overflow_head_block<T>(head: &[u8], at: usize) -> Result<T, H1Error> {
  let rest = head.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { .. } => Err(H1Error::TooManyHeaders(MAX_HEADERS)),
    LineEnd::Partial => Err(malformed(
      head.len(),
      "head does not end with an empty line",
    )),
    LineEnd::Bare(offset) => Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
  }
}

/// Cold error classifier for a field line in complete-block `scan_head` that
/// left the fast cursor path.
#[cold]
#[inline(never)]
fn finish_invalid_head_block<T>(
  head: &[u8],
  stop_at: usize,
  stop_kind: StrictStopKind,
  first: bool,
) -> Result<T, H1Error> {
  match classify_strict_line_error(head, stop_at, stop_kind, first) {
    StrictErrorAction::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    StrictErrorAction::Partial => Err(malformed(
      head.len(),
      "head does not end with an empty line",
    )),
    StrictErrorAction::Deferred { err, .. } => Err(err),
  }
}

/// Cold tail-exit continuation for [`scan_head_from_buffer`] once a field value
/// exceeds 2048 bytes, keeping the short-line hot loop depth-1 with zero
/// non-exit calls.
#[cold]
#[inline(never)]
fn finish_long_from_buffer<'a>(
  cursor: BoundedCursor<'a>,
  field_count: u16,
  key: KeyFields,
  input_len: usize,
  start_line_end: usize,
) -> Result<Option<(usize, HeadView<'a>)>, H1Error> {
  struct FinishLongFromBuffer<'a> {
    cursor: BoundedCursor<'a>,
    field_count: u16,
    key: KeyFields,
    input_len: usize,
    start_line_end: usize,
  }

  impl<'a> WithScan for FinishLongFromBuffer<'a> {
    type Output = Result<Option<(usize, HeadView<'a>)>, H1Error>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let mut cursor = self.cursor;
      let mut field_count = self.field_count;
      let mut key = self.key;
      let input_len = self.input_len;
      let start_line_end = self.start_line_end;

      let Some(field) = cursor.finish_strict_long_value(scan) else {
        if cursor.is_partial_stop() {
          return if input_len >= MAX_HEAD_BYTES {
            Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
          } else {
            Ok(None)
          };
        }
        return finish_invalid_from_buffer(
          cursor.bounded(),
          input_len,
          cursor.pos(),
          cursor.stop_kind(),
          field_count == 0,
        );
      };
      record_key_field(
        field.name,
        field.value,
        FieldSpan::from_bounded(field.value_at, field.value.len()),
        &mut key,
      );
      field_count = field_count.wrapping_add(1);

      while let Some(first) = cursor.peek() {
        if first == b'\r' {
          match cursor.check_empty_line_end() {
            CursorEmptyLine::Done { block, end } => {
              return Ok(Some((
                end,
                HeadView::new(block, start_line_end as u32, field_count, key, None),
              )));
            }
            CursorEmptyLine::Partial => break,
            CursorEmptyLine::BareCr => return Err(malformed(cursor.pos(), BARE_CR_OR_LF)),
          }
        }
        if first == b'\n' {
          return Err(malformed(cursor.pos(), BARE_CR_OR_LF));
        }
        if usize::from(field_count) >= MAX_HEADERS {
          return finish_overflow_from_buffer(cursor.bounded(), input_len, cursor.pos());
        }

        let Some(field) = cursor.step_strict_windowed_line(scan) else {
          if cursor.is_partial_stop() {
            break;
          }
          return finish_invalid_from_buffer(
            cursor.bounded(),
            input_len,
            cursor.pos(),
            cursor.stop_kind(),
            field_count == 0,
          );
        };
        record_key_field(
          field.name,
          field.value,
          FieldSpan::from_bounded(field.value_at, field.value.len()),
          &mut key,
        );
        field_count = field_count.wrapping_add(1);
      }

      if input_len >= MAX_HEAD_BYTES {
        return Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES));
      }
      Ok(None)
    }
  }

  swar::dispatch(FinishLongFromBuffer {
    cursor,
    field_count,
    key,
    input_len,
    start_line_end,
  })
}

/// Cold tail-exit continuation for complete-block [`scan_head`] once a field
/// value exceeds 2048 bytes, keeping the short-line hot loop depth-1 with zero
/// non-exit calls.
#[cold]
#[inline(never)]
fn finish_long_head_block<'a>(
  cursor: BoundedCursor<'a>,
  field_count: u16,
  key: KeyFields,
  start_line_end: usize,
) -> Result<HeadView<'a>, H1Error> {
  struct FinishLongHeadBlock<'a> {
    cursor: BoundedCursor<'a>,
    field_count: u16,
    key: KeyFields,
    start_line_end: usize,
  }

  impl<'a> WithScan for FinishLongHeadBlock<'a> {
    type Output = Result<HeadView<'a>, H1Error>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let mut cursor = self.cursor;
      let mut field_count = self.field_count;
      let mut key = self.key;
      let start_line_end = self.start_line_end;
      let head = cursor.bounded();

      let Some(field) = cursor.finish_strict_long_value(scan) else {
        if cursor.is_partial_stop() {
          return Err(malformed(
            head.len(),
            "head does not end with an empty line",
          ));
        }
        return finish_invalid_head_block(head, cursor.pos(), cursor.stop_kind(), field_count == 0);
      };
      record_key_field(
        field.name,
        field.value,
        FieldSpan::from_bounded(field.value_at, field.value.len()),
        &mut key,
      );
      field_count = field_count.wrapping_add(1);

      loop {
        let Some(first) = cursor.peek() else {
          return Err(malformed(
            head.len(),
            "head does not end with an empty line",
          ));
        };
        if first == b'\r' {
          match cursor.check_empty_line_end() {
            CursorEmptyLine::Done { end, .. } => {
              if end != head.len() {
                return Err(malformed(end, "trailing bytes after the head"));
              }
              return Ok(HeadView::new(
                head,
                start_line_end as u32,
                field_count,
                key,
                None,
              ));
            }
            CursorEmptyLine::Partial => {
              return Err(malformed(
                head.len(),
                "head does not end with an empty line",
              ));
            }
            CursorEmptyLine::BareCr => return Err(malformed(cursor.pos(), BARE_CR_OR_LF)),
          }
        }
        if first == b'\n' {
          return Err(malformed(cursor.pos(), BARE_CR_OR_LF));
        }
        if usize::from(field_count) >= MAX_HEADERS {
          return finish_overflow_head_block(head, cursor.pos());
        }

        let Some(field) = cursor.step_strict_windowed_line(scan) else {
          if cursor.is_partial_stop() {
            return Err(malformed(
              head.len(),
              "head does not end with an empty line",
            ));
          }
          return finish_invalid_head_block(
            head,
            cursor.pos(),
            cursor.stop_kind(),
            field_count == 0,
          );
        };
        record_key_field(
          field.name,
          field.value,
          FieldSpan::from_bounded(field.value_at, field.value.len()),
          &mut key,
        );
        field_count = field_count.wrapping_add(1);
      }
    }
  }

  swar::dispatch(FinishLongHeadBlock {
    cursor,
    field_count,
    key,
    start_line_end,
  })
}

/// Exit outcome of the short-line `scan_head_from_buffer` fast pass before any
/// non-nested cold long-value continuation runs.
enum FromBufferExit<'a> {
  Done(Result<Option<(usize, HeadView<'a>)>, H1Error>),
  Long {
    cursor: BoundedCursor<'a>,
    field_count: u16,
    key: KeyFields,
    start_line_end: usize,
  },
}

/// Exit outcome of the short-line `scan_head` fast pass before any non-nested
/// cold long-value continuation runs.
enum HeadBlockExit<'a> {
  Done(Result<HeadView<'a>, H1Error>),
  Long {
    cursor: BoundedCursor<'a>,
    field_count: u16,
    key: KeyFields,
    start_line_end: usize,
  },
}

/// Fused single-pass head delimitation and validation for a fresh buffer
/// (`watermark == 0`).
///
/// Preserves exact error precedence against [`find_head_end`] followed by
/// [`scan_head`]: bare CR/LF and byte-cap errors fire immediately, while
/// field-syntax and header-count errors are deferred until the terminating
/// empty line arrives so partial buffers still report `Ok(None)`.
pub(crate) fn scan_head_from_buffer(
  input: &[u8],
) -> Result<Option<(usize, HeadView<'_>)>, H1Error> {
  struct ScanHeadFromBuffer<'a> {
    input: &'a [u8],
  }

  impl<'a> WithScan for ScanHeadFromBuffer<'a> {
    type Output = FromBufferExit<'a>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let input = self.input;
      let limit = input.len().min(MAX_HEAD_BYTES);
      let bounded = input.get(..limit).unwrap_or(input);

      let start_line_end = if bounded.starts_with(b"GET / HTTP/1.1\r\n") {
        16
      } else if bounded.starts_with(b"HTTP/1.1 200 OK\r\n") {
        17
      } else {
        match delimit_line_scan(scan, bounded) {
          LineEnd::Crlf { body: [], .. } => {
            return FromBufferExit::Done(Err(malformed(0, "head begins with an empty line")));
          }
          LineEnd::Crlf { end, .. } => end,
          LineEnd::Partial => {
            return FromBufferExit::Done(if input.len() >= MAX_HEAD_BYTES {
              Err(H1Error::RequestLineTooLong(MAX_HEAD_BYTES))
            } else {
              Ok(None)
            });
          }
          LineEnd::Bare(at) => return FromBufferExit::Done(Err(malformed(at, BARE_CR_OR_LF))),
        }
      };

      let mut cursor = BoundedCursor::new(input, MAX_HEAD_BYTES, start_line_end);
      let mut field_count: u16 = 0;
      let mut key = KeyFields::default();

      while let Some(first) = cursor.peek() {
        if first == b'\r' {
          match cursor.check_empty_line_end() {
            CursorEmptyLine::Done { block, end } => {
              return FromBufferExit::Done(Ok(Some((
                end,
                HeadView::new(block, start_line_end as u32, field_count, key, None),
              ))));
            }
            CursorEmptyLine::Partial => break,
            CursorEmptyLine::BareCr => {
              return FromBufferExit::Done(Err(malformed(cursor.pos(), BARE_CR_OR_LF)));
            }
          }
        }
        if first == b'\n' {
          return FromBufferExit::Done(Err(malformed(cursor.pos(), BARE_CR_OR_LF)));
        }
        if usize::from(field_count) >= MAX_HEADERS {
          return FromBufferExit::Done(finish_overflow_from_buffer(
            cursor.bounded(),
            input.len(),
            cursor.pos(),
          ));
        }

        let Some(field) = cursor.step_strict_short_line(scan) else {
          if cursor.is_long_value_stop() {
            return FromBufferExit::Long {
              cursor,
              field_count,
              key,
              start_line_end,
            };
          }
          if cursor.is_partial_stop() {
            break;
          }
          return FromBufferExit::Done(finish_invalid_from_buffer(
            cursor.bounded(),
            input.len(),
            cursor.pos(),
            cursor.stop_kind(),
            field_count == 0,
          ));
        };
        record_key_field(
          field.name,
          field.value,
          FieldSpan::from_bounded(field.value_at, field.value.len()),
          &mut key,
        );
        field_count = field_count.wrapping_add(1);
      }

      FromBufferExit::Done(if input.len() >= MAX_HEAD_BYTES {
        Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
      } else {
        Ok(None)
      })
    }
  }

  let exit = if input.len() < 128 {
    swar::dispatch_baseline(ScanHeadFromBuffer { input })
  } else {
    swar::dispatch(ScanHeadFromBuffer { input })
  };
  match exit {
    FromBufferExit::Done(res) => res,
    FromBufferExit::Long {
      cursor,
      field_count,
      key,
      start_line_end,
    } => finish_long_from_buffer(cursor, field_count, key, input.len(), start_line_end),
  }
}

/// Scans and validates a complete head block, returning the lazy view of it.
///
/// `head` is exactly the block `find_head_end` measured: the start line, the
/// field lines, and the empty line that ends them, both CRLFs of the terminator
/// included. Anything past that empty line is a caller error and is refused
/// rather than ignored.
///
/// One forward pass validates every field line — a `token` name (RFC 9110
/// §5.6.2) with no whitespace before its colon (RFC 9112 §5.1), a value of
/// `field-vchar`/SP/HTAB once OWS is trimmed (RFC 9110 §5.5, `obs-text`
/// included), no obs-fold continuation line (RFC 9112 §5.2), and no whitespace
/// where the first field name belongs (§2.2) — counts the lines against
/// `MAX_HEADERS`, and records `KeyFields`. No field table is built: the view
/// re-walks the block on demand.
///
/// The start line is delimited but NOT parsed. Whether it is a request-line or
/// a status-line is the caller's context, so the caller runs the matching codec
/// over `HeadView::start_line_bytes`.
pub(crate) fn scan_head(head: &[u8]) -> Result<HeadView<'_>, H1Error> {
  // Every offset the view stores is a u32 that the cap makes exact. A block
  // over the cap never came from `find_head_end`; it is refused here rather
  // than silently truncated into one.
  if head.len() > MAX_HEAD_BYTES {
    return Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES));
  }

  struct ScanHead<'a> {
    head: &'a [u8],
  }

  impl<'a> WithScan for ScanHead<'a> {
    type Output = HeadBlockExit<'a>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let head = self.head;

      let start_line_end = match delimit_line_scan(scan, head) {
        // RFC 9112 §2.1 puts a start-line before the field lines, so the first
        // empty line of a head can never be its first line.
        LineEnd::Crlf { body: [], .. } => {
          return HeadBlockExit::Done(Err(malformed(0, "head begins with an empty line")));
        }
        LineEnd::Crlf { end, .. } => end,
        LineEnd::Partial => {
          return HeadBlockExit::Done(Err(malformed(head.len(), "head has no start-line")));
        }
        LineEnd::Bare(at) => return HeadBlockExit::Done(Err(malformed(at, BARE_CR_OR_LF))),
      };

      let mut cursor = BoundedCursor::new(head, MAX_HEAD_BYTES, start_line_end);
      let mut field_count: u16 = 0;
      let mut key = KeyFields::default();

      loop {
        let Some(first) = cursor.peek() else {
          return HeadBlockExit::Done(Err(malformed(
            head.len(),
            "head does not end with an empty line",
          )));
        };
        if first == b'\r' {
          match cursor.check_empty_line_end() {
            CursorEmptyLine::Done { end, .. } => {
              if end != head.len() {
                return HeadBlockExit::Done(Err(malformed(end, "trailing bytes after the head")));
              }
              return HeadBlockExit::Done(Ok(HeadView::new(
                head,
                start_line_end as u32,
                field_count,
                key,
                None,
              )));
            }
            CursorEmptyLine::Partial => {
              return HeadBlockExit::Done(Err(malformed(
                head.len(),
                "head does not end with an empty line",
              )));
            }
            CursorEmptyLine::BareCr => {
              return HeadBlockExit::Done(Err(malformed(cursor.pos(), BARE_CR_OR_LF)));
            }
          }
        }
        if first == b'\n' {
          return HeadBlockExit::Done(Err(malformed(cursor.pos(), BARE_CR_OR_LF)));
        }
        if usize::from(field_count) >= MAX_HEADERS {
          return HeadBlockExit::Done(finish_overflow_head_block(head, cursor.pos()));
        }

        let Some(field) = cursor.step_strict_short_line(scan) else {
          if cursor.is_long_value_stop() {
            return HeadBlockExit::Long {
              cursor,
              field_count,
              key,
              start_line_end,
            };
          }
          if cursor.is_partial_stop() {
            return HeadBlockExit::Done(Err(malformed(
              head.len(),
              "head does not end with an empty line",
            )));
          }
          return HeadBlockExit::Done(finish_invalid_head_block(
            head,
            cursor.pos(),
            cursor.stop_kind(),
            field_count == 0,
          ));
        };
        record_key_field(
          field.name,
          field.value,
          FieldSpan::from_bounded(field.value_at, field.value.len()),
          &mut key,
        );
        field_count = field_count.wrapping_add(1);
      }
    }
  }

  let exit = if head.len() < 128 {
    swar::dispatch_baseline(ScanHead { head })
  } else {
    swar::dispatch(ScanHead { head })
  };
  match exit {
    HeadBlockExit::Done(res) => res,
    HeadBlockExit::Long {
      cursor,
      field_count,
      key,
      start_line_end,
    } => finish_long_head_block(cursor, field_count, key, start_line_end),
  }
}

/// Outlined accumulator for RFC 9110 §10.1.1 `Expect` so rare `Expect` parsing
/// stays out of the hot SIMD head-scanning loop.
#[cold]
#[inline(never)]
fn push_expect_cold(key: &mut KeyFields, value: &[u8]) {
  key.expect.push(value);
}

/// Outlined multi-token parser for RFC 9110 §7.6.1 `Connection = #connection-option`
/// so the hot per-header scan loop only inlines the single-token `close` /
/// `keep-alive` fast path.
#[cold]
#[inline(never)]
fn fold_connection_options_slow(key: &mut KeyFields, value: &[u8]) {
  struct FoldConnection<'a> {
    key: &'a mut KeyFields,
    value: &'a [u8],
  }

  impl WithScan for FoldConnection<'_> {
    type Output = ();

    #[inline(always)]
    fn call<S: Scan>(self, scan: S) {
      let key = self.key;
      let value = self.value;
      let mut at = 0usize;
      loop {
        at = scan.skip_ows(value, at);
        let start = at;
        // §5.6.1.2: an empty element contributes nothing.
        if !matches!(value.get(at), None | Some(b',')) {
          let Some(end) = scan.token_end_fast(value, at) else {
            key.connection_malformed = true;
            return;
          };
          at = scan.skip_ows(value, end);
          // Between one option and the next there is a comma and nothing else.
          if !matches!(value.get(at), None | Some(b',')) {
            key.connection_malformed = true;
            return;
          }
          let option = value.get(start..end).unwrap_or_default();
          match option.len() {
            5 if swar::eq_ascii_close(option) => key.connection_close = true,
            7 if swar::eq_ascii_upgrade(option) => key.connection_upgrade = true,
            10 if swar::eq_ascii_keep_alive(option) => key.connection_keep_alive = true,
            _ => {}
          }
        }
        if value.get(at).is_none() {
          return;
        }
        at = at.saturating_add(1);
      }
    }
  }

  swar::dispatch(FoldConnection { key, value });
}

/// RFC 9110 §7.6.1 `Connection = #connection-option`, where
/// `connection-option = token`, folded into the three facts this core keeps.
///
/// PARSED, not pattern-matched. A member that is not a token means the field is
/// not a `Connection` header at all, and this core may not pick the members it
/// happens to recognise out of a value it could not read: `Connection:
/// upgrade,@` was setting the upgrade fact and could authorise a protocol
/// switch off a field whose real meaning is unknown.
///
/// RFC 9110 §5.2 makes every line one list, so the facts accumulate — and so
/// does `malformed`, since one bad line spoils the value they are all part of.
/// No quoted-string can appear in this grammar, so nothing here spans the join.
#[inline]
fn fold_connection_options(key: &mut KeyFields, value: &[u8]) {
  // Fast path for the two single-token values that dominate real traffic.
  match value.len() {
    5 if swar::eq_ascii_close(value) => {
      key.connection_close = true;
      return;
    }
    10 if swar::eq_ascii_keep_alive(value) => {
      key.connection_keep_alive = true;
      return;
    }
    _ => {}
  }

  fold_connection_options_slow(key, value);
}

/// Folds one validated field line into the key-field record.
///
/// Names are compared ASCII case-insensitively (RFC 9110 §5.1). Spans keep the
/// FIRST line's value: a repeat is what the counts are for, and the value that
/// decides framing is the one that arrived first.
#[inline(always)]
pub(super) fn record_key_field(name: &[u8], value: &[u8], span: FieldSpan, key: &mut KeyFields) {
  // All six key field names have distinct byte lengths, so matching the length
  // first skips all case-insensitive comparisons on non-key headers.
  match name.len() {
    4 if swar::eq_ascii_host(name) => {
      key.host.get_or_insert(span);
      key.host_count = key.host_count.saturating_add(1);
    }
    6 if swar::eq_ascii_expect(name) => {
      push_expect_cold(key, value);
    }
    7 if swar::eq_ascii_upgrade(name) => {
      key.has_upgrade_field = true;
    }
    10 if swar::eq_ascii_connection(name) => {
      fold_connection_options(key, value);
    }
    14 if swar::eq_ascii_content_length(name) => {
      key.content_length.get_or_insert(span);
      key.content_length_count = key.content_length_count.saturating_add(1);
    }
    17 if swar::eq_ascii_transfer_encoding(name) => {
      key.transfer_encoding.get_or_insert(span);
      key.transfer_encoding_count = key.transfer_encoding_count.saturating_add(1);
    }
    _ => {}
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const HEAD: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Raw: caf\xC3\xA9\r\n\r\n";

  // RFC 9112 §2.2: a line ends at CRLF and nowhere else, so a CR whose LF has
  // not arrived proves nothing — an incremental reader that condemned it would
  // reject a message split across two reads.
  #[test]
  fn find_head_end_incremental_and_resumable() {
    // No terminator yet → Ok(None) at every prefix length — INCLUDING prefixes
    // ending in a lone CR (split-CRLF safety).
    for n in 0..HEAD.len() - 1 {
      assert_eq!(find_head_end(&HEAD[..n], 0).unwrap(), None, "prefix {n}");
    }
    assert_eq!(find_head_end(HEAD, 0).unwrap(), Some(HEAD.len()));
    // Resumability: scanning from a prior watermark finds the same boundary.
    assert_eq!(
      find_head_end(HEAD, HEAD.len() / 2).unwrap(),
      Some(HEAD.len())
    );
    // A lone trailing CR is inconclusive even where a bare CR would otherwise
    // be a violation on the NEXT byte:
    assert_eq!(find_head_end(b"GET / HTTP/1.1\r", 0).unwrap(), None);

    // EVERY watermark resumes onto the same boundary — including the ones that
    // land inside a CRLF, where an LF read out of context looks bare, and the
    // ones that land mid-line, where the tail of a field line must not pass for
    // the empty line that ends a head.
    for from in 0..=HEAD.len() {
      assert_eq!(
        find_head_end(HEAD, from).unwrap(),
        Some(HEAD.len()),
        "from {from}"
      );
    }
    // The connection's own loop: feed one byte at a time carrying the watermark
    // forward, and the boundary still arrives exactly once.
    let mut watermark = 0;
    for n in 1..HEAD.len() {
      assert_eq!(
        find_head_end(&HEAD[..n], watermark).unwrap(),
        None,
        "feed {n}"
      );
      watermark = n;
    }
    assert_eq!(find_head_end(HEAD, watermark).unwrap(), Some(HEAD.len()));

    // Pipelining and bodies: the scan stops at the FIRST terminator, so what
    // follows it belongs to the caller and is never read.
    assert_eq!(
      find_head_end(b"GET / HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n", 0).unwrap(),
      Some(18)
    );
  }

  // RFC 9112 §2.2: "a server that is expecting to receive and parse a
  // request-line SHOULD ignore at least one empty line (CRLF) received prior to
  // the request-line"; RFC 9110 §5.4 leaves every such allowance bounded.
  #[test]
  fn leading_empty_lines_bounded() {
    assert_eq!(skip_leading_empty_lines(b"\r\n\r\nGET").unwrap(), 4);
    let five = b"\r\n\r\n\r\n\r\n\r\nGET";
    assert!(skip_leading_empty_lines(five).is_err());
  }

  // RFC 9110 §7.2 (`Host`), §8.6 (`Content-Length`), RFC 9112 §6.1
  // (`Transfer-Encoding`): the scan records the FIRST value's trimmed span and
  // counts every line, which is what makes a duplicate detectable later.
  #[test]
  fn key_fields_recorded_with_counts() {
    const HOSTS: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Length: 3\r\n\r\n";
    let v = scan_head(HOSTS).unwrap();
    assert_eq!(v.key_fields().host_count, 2);
    assert_eq!(v.key_fields().content_length_count, 1);
    // The span covers the first line's OWS-trimmed value, not the repeat.
    assert_eq!(
      v.key_fields().host.and_then(|s| s.value_in(HOSTS)),
      Some(b"a".as_slice())
    );
    assert_eq!(
      v.key_fields()
        .content_length
        .and_then(|s| s.value_in(HOSTS)),
      Some(b"3".as_slice())
    );

    const CHUNKED: &[u8] = b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: \tchunked \r\n\r\n";
    let v = scan_head(CHUNKED).unwrap();
    assert_eq!(v.key_fields().transfer_encoding_count, 1);
    assert_eq!(
      v.key_fields()
        .transfer_encoding
        .and_then(|s| s.value_in(CHUNKED)),
      Some(b"chunked".as_slice())
    );
    // RFC 9110 §5.5: an empty field value is legal (`field-value = *field-content`).
    const EMPTY: &[u8] = b"GET / HTTP/1.1\r\nHost:\r\n\r\n";
    let v = scan_head(EMPTY).unwrap();
    assert_eq!(v.key_fields().host_count, 1);
    assert_eq!(
      v.key_fields().host.and_then(|s| s.value_in(EMPTY)),
      Some(b"".as_slice())
    );
  }

  // RFC 9110 §5.2 list rule across REPEATED lines (behaviour also pinned by
  // websocket-proto's "split Connection lines" tests).
  #[test]
  fn token_facts_fold_across_split_field_lines() {
    let v = scan_head(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
    assert!(v.key_fields().connection_keep_alive);
    assert!(v.key_fields().connection_upgrade); // second line still counts
    assert!(v.key_fields().has_upgrade_field);
    let v2 = scan_head(
      b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nExpect: 100-continue\r\nExpect: whatever\r\n\r\n",
    )
    .unwrap();
    assert!(v2.key_fields().connection_close);
    assert!(v2.key_fields().expect.expects_continue());
    assert!(v2.key_fields().expect.has_other());
  }

  // RFC 9112 §5.1 (ws before colon), §5.2 (obs-fold), §2.2 (bare CR/LF), §2.2 (ws before first field).
  #[test]
  fn rejects_field_syntax_violations() {
    for bad in [
      b"GET / HTTP/1.1\r\nHost : x\r\n\r\n".as_slice(), // SP before colon
      b"GET / HTTP/1.1\r\nHost\t: x\r\n\r\n",           // HTAB before colon
      b"GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",       // obs-fold
      b"GET / HTTP/1.1\r\n Host: x\r\n\r\n",            // ws before first field
      b"GET / HTTP/1.1\nHost: x\r\n\r\n",               // bare LF line ending
      b"GET / HTTP/1.1\r\nHo\rst: x\r\n\r\n",           // bare CR inside
      b"GET / HTTP/1.1\r\nBad{}Name: x\r\n\r\n",        // non-token name
      b"GET / HTTP/1.1\r\n: x\r\n\r\n",                 // empty name
      b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",        // CTL in value
    ] {
      assert!(scan_head(bad).is_err(), "{bad:?}");
    }
  }

  // RFC 9112 §5 (`field-line = field-name ":" OWS field-value OWS`) with
  // RFC 9110 §5.5: the offset names the byte that broke the grammar, rebased
  // from the value-relative offset the validator reports onto the head block.
  #[test]
  fn error_offsets_are_absolute_within_the_head() {
    let offset_of = |head: &[u8]| match scan_head(head) {
      Err(H1Error::Malformed(d)) => d.at(),
      other => panic!("expected Malformed, got {other:?}"),
    };
    // The second line begins at 16, its trimmed value 7 bytes later (past
    // `Host:` and two OWS bytes), and the NUL 6 bytes into that value: the
    // validator's value-relative 6 has to come back as 29.
    assert_eq!(
      offset_of(b"GET / HTTP/1.1\r\nHost:  abcdef\x00\r\n\r\n"),
      29
    );
    // The SP between the field name and its colon (§5.1).
    assert_eq!(offset_of(b"GET / HTTP/1.1\r\nHost : x\r\n\r\n"), 20);
    // The bare CR that is not a line terminator (§2.2).
    assert_eq!(offset_of(b"GET / HTTP/1.1\r\nHo\rst: x\r\n\r\n"), 18);
    // The obs-fold continuation line, reported where the line begins (§5.2).
    assert_eq!(offset_of(b"GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n"), 25);
  }

  #[test]
  fn fused_scan_matches_two_step_find_and_scan_across_edges() {
    let two_step = |input: &[u8]| -> Result<Option<(usize, usize)>, H1Error> {
      let Some(end) = find_head_end(input, 0)? else {
        return Ok(None);
      };
      let view = scan_head(&input[..end])?;
      Ok(Some((end, view.field_count())))
    };
    let fused = |input: &[u8]| -> Result<Option<(usize, usize)>, H1Error> {
      Ok(scan_head_from_buffer(input)?.map(|(end, view)| (end, view.field_count())))
    };

    // Every prefix of a valid head, plus complete head with trailing pipelined bytes.
    for n in 0..=HEAD.len() {
      assert_eq!(fused(&HEAD[..n]), two_step(&HEAD[..n]), "prefix {n}");
    }
    let pipelined = b"GET / HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\n\r\n";
    assert_eq!(fused(pipelined), two_step(pipelined));

    // Error precedence and partial-buffer parity.
    for sample in [
      b"".as_slice(),
      b"\r",
      b"\r\n",
      b"\r\nGET / HTTP/1.1\r\n\r\n",
      b"GET / HTTP/1.1\r\nBad Name: x\r\n",
      b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n",
      b"GET / HTTP/1.1\r\nBad Name: x\r\nFoo: bar\n\r\n",
      b"GET / HTTP/1.1\r\nBad Name: x\r\nSecond: a\x00b\r\n\r\n",
      b"GET / HTTP/1.1\nHost: h\r\n\r\n",
    ] {
      assert_eq!(fused(sample), two_step(sample), "sample {sample:?}");
    }
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc", feature = "no-atomic")))]
mod heap_tests {
  use super::*;

  // RFC 9112 §3 (a server MUST answer an over-long request-target with 414) vs
  // RFC 9110 §5.4 with RFC 6585 §5 (an over-large field section is a 431): the
  // two are told apart by whether a single CRLF ever arrived.
  #[test]
  fn head_cap_enforced_with_414_vs_431_distinction() {
    // Fields overflow after a valid request line → HeadTooLarge (431).
    let mut big = std::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    while big.len() <= MAX_HEAD_BYTES {
      big.extend_from_slice(b"A: b\r\n");
    }
    assert!(matches!(
      find_head_end(&big, 0),
      Err(H1Error::HeadTooLarge(_))
    ));
    // No CRLF at all within the cap → the request-line itself overflowed → 414.
    let mut line = std::vec::Vec::from(&b"GET /"[..]);
    while line.len() <= MAX_HEAD_BYTES {
      line.push(b'a');
    }
    assert!(matches!(
      find_head_end(&line, 0),
      Err(H1Error::RequestLineTooLong(_))
    ));
    // A lone CR sitting AT the cap is still inconclusive (RFC 9112 §2.2), so
    // the answer is the cap error and not a bare-CR one: the cap is what the
    // peer broke, and the CR may yet have been half of a CRLF.
    let mut cr = std::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    cr.resize(MAX_HEAD_BYTES - 1, b'x');
    cr.push(b'\r');
    assert_eq!(cr.len(), MAX_HEAD_BYTES);
    assert!(matches!(
      find_head_end(&cr, 0),
      Err(H1Error::HeadTooLarge(_))
    ));
  }

  // RFC 9112 §3's RECOMMENDED 8000-octet request-line floor. The arithmetic half
  // is the `const _: () = assert!(…)` beside `MAX_HEAD_BYTES`, which holds on
  // every target; this is the behavioural half — a request-line AT the floor is
  // actually scanned, rather than answered with the §3 414 that an over-long one
  // gets.
  #[test]
  fn the_head_cap_clears_the_recommended_request_line_floor() {
    let mut head = std::vec::Vec::from(&b"GET /"[..]);
    // `GET ` + target + ` HTTP/1.1` = exactly the floor, on one line.
    head.resize(RECOMMENDED_REQUEST_LINE_FLOOR - b" HTTP/1.1".len(), b'a');
    head.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
    let view = scan_head(&head).expect("a request-line at the recommended floor is scannable");
    assert_eq!(view.header("host"), Some(b"h".as_slice()));
  }

  // RFC 9110 §5.4: the cap is on the block the scanner accepts, so a block that
  // never passed `find_head_end` is refused rather than having its offsets
  // narrowed onto the wrong bytes.
  #[test]
  fn scan_refuses_a_block_over_the_byte_cap() {
    let mut over = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nX: "[..]);
    over.resize(MAX_HEAD_BYTES + 1, b'x');
    over.extend_from_slice(b"\r\n\r\n");
    assert!(matches!(scan_head(&over), Err(H1Error::HeadTooLarge(_))));
  }

  // RFC 9110 §5.4: a recipient limits how many field lines it will process, and
  // RFC 6585 §5 answers the excess with 431.
  #[test]
  fn too_many_headers_rejected() {
    let mut h = std::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    for i in 0..65 {
      h.extend_from_slice(std::format!("H{i}: v\r\n").as_bytes());
    }
    h.extend_from_slice(b"\r\n");
    assert!(matches!(scan_head(&h), Err(H1Error::TooManyHeaders(64))));

    // Exactly the cap passes: the count is a limit, not a budget one short.
    let mut at_cap = std::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    for i in 0..MAX_HEADERS {
      at_cap.extend_from_slice(std::format!("H{i}: v\r\n").as_bytes());
    }
    at_cap.extend_from_slice(b"\r\n");
    assert_eq!(scan_head(&at_cap).unwrap().field_count(), MAX_HEADERS);

    // Fused scan matches two-step cap precedence: unterminated >MAX_HEAD_BYTES
    // with bad field reports HeadTooLarge, and >MAX_HEADERS before CRLFCRLF
    // reports Ok(None) when still under MAX_HEAD_BYTES.
    let mut partial_too_many = std::vec::Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    for i in 0..65 {
      partial_too_many.extend_from_slice(std::format!("H{i}: v\r\n").as_bytes());
    }
    assert!(scan_head_from_buffer(&partial_too_many).unwrap().is_none());

    let mut over_with_bad_field = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nBad Name: x\r\n"[..]);
    while over_with_bad_field.len() <= MAX_HEAD_BYTES {
      over_with_bad_field.extend_from_slice(b"A: b\r\n");
    }
    assert!(matches!(
      scan_head_from_buffer(&over_with_bad_field),
      Err(H1Error::HeadTooLarge(_))
    ));

    let mut over_start_line = std::vec::Vec::from(&b"GET /"[..]);
    over_start_line.resize(MAX_HEAD_BYTES, b'a');
    assert!(matches!(
      scan_head_from_buffer(&over_start_line),
      Err(H1Error::RequestLineTooLong(_))
    ));
  }

  #[test]
  fn scan_head_from_buffer_long_lines_match_two_step_scan() {
    // A long start-line (260 B) and a long field line (300 B).
    let mut long_start = std::vec::Vec::from(&b"GET /"[..]);
    long_start.resize(260, b'p');
    long_start.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\nX-Long: ");
    long_start.extend(core::iter::repeat_n(b'v', 300));
    long_start.extend_from_slice(b"\r\n\r\n");
    let (end, view) = scan_head_from_buffer(&long_start).unwrap().unwrap();
    assert_eq!(end, long_start.len());
    let two_step = scan_head(&long_start).unwrap();
    assert_eq!(view.field_count(), two_step.field_count());
    assert_eq!(view.header("host"), Some(b"example.com".as_slice()));
    assert_eq!(view.header("x-long").map(<[u8]>::len), Some(300));

    // Short start-line and short headers followed by a long field line (320 B)
    // keep exact field iteration.
    let mut mid_long = std::vec::Vec::from(
      &b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nCookie: "[..],
    );
    mid_long.extend(core::iter::repeat_n(b'c', 320));
    mid_long.extend_from_slice(b"\r\nX-Tail: ok\r\n\r\n");
    let (end, view) = scan_head_from_buffer(&mid_long).unwrap().unwrap();
    assert_eq!(end, mid_long.len());
    assert_eq!(view.field_count(), 4);
    assert!(view.key_fields().connection_keep_alive);
    assert_eq!(view.header("cookie").map(<[u8]>::len), Some(320));
    assert_eq!(view.header("x-tail"), Some(b"ok".as_slice()));
    let walked: std::vec::Vec<_> = view.headers().collect();
    assert_eq!(walked.len(), 4);
    assert_eq!(walked[2].0, "Cookie");
    assert_eq!(walked[2].1.len(), 320);

    // Deferred syntax error on a short header followed by a bare LF inside a
    // long line (220 B) must still report the bare LF immediately.
    let mut bad_then_bare_lf =
      std::vec::Vec::from(&b"GET / HTTP/1.1\r\nBad Name: v\r\nX-Long: "[..]);
    bad_then_bare_lf.extend(core::iter::repeat_n(b'z', 220));
    bad_then_bare_lf.push(b'\n');
    assert_eq!(
      scan_head_from_buffer(&bad_then_bare_lf).unwrap_err(),
      find_head_end(&bad_then_bare_lf, 0).unwrap_err()
    );

    // Deferred syntax error on a short header followed by an unterminated long
    // line (< MAX_HEAD_BYTES) still returns Ok(None).
    let mut bad_then_partial =
      std::vec::Vec::from(&b"GET / HTTP/1.1\r\nBad Name: v\r\nX-Long: "[..]);
    bad_then_partial.extend(core::iter::repeat_n(b'z', 240));
    assert!(scan_head_from_buffer(&bad_then_partial).unwrap().is_none());

    // Once the terminator arrives, the deferred error from before the long-line
    // transition surfaces unchanged.
    bad_then_partial.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
      scan_head_from_buffer(&bad_then_partial).unwrap_err(),
      scan_head(&bad_then_partial).unwrap_err()
    );
  }
}
