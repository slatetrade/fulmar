//! Stateless, single-pass HTTP/1.1 head parsing into a reusable caller-owned
//! [`HeaderSlots`] buffer.
//!
//! Unlike [`Connection`](crate::Connection), which drives a full stateful
//! RFC 9112 exchange state machine and re-walks [`HeadView`](crate::HeadView)
//! on demand, [`parse_request_head_into`] and [`parse_response_head_into`]
//! parse a single message head directly into a fixed-capacity stack table of
//! compact 8-byte spans so callers can index and iterate header fields in O(1)
//! without re-scanning the wire buffer and without heap allocation.
//!
//! [`HeaderSlots`] carries no lifetime parameter, so a worker loop can allocate
//! it once on the stack and reuse it across requests by passing `&mut slots`
//! into each parse call. Both entry points are transactional: whenever a parse
//! returns `Ok(None)` (incomplete head) or `Err(_)`, `slots` is cleared so no
//! stale or partial header spans remain observable.

use core::iter::FusedIterator;

use super::{
  LineEnd, StrictErrorAction, classify_strict_line_error, delimit_line, delimit_line_scan,
  malformed,
  request_line::{RequestLine, as_str, parse_request_line_body},
  scan::{
    BARE_CR_OR_LF, FieldSpan, KeyFields, MAX_HEAD_BYTES, MAX_HEADERS, MAX_LEADING_EMPTY_LINES,
    record_key_field,
  },
  split_before_sp,
  status_line::{StatusLine, parse_code, parse_status_line_body},
  swar::{self, Scan, WithScan},
  unchecked::{
    self, BoundSpans, BoundSpansIter, EmptyLineOutcome, FinishedHead, FusedRelaxedRequest,
    FusedRelaxedResponse, FusedStrictRequest, FusedStrictResponse, HeadSpanWriter,
    MAX_SLOT_HEAD_BYTES, RelaxedOriginH11, RelaxedSpanWriter, RelaxedStep, SpanStorage,
    StrictStopKind,
  },
  version::{Version, parse_version},
};
use crate::{
  connection::{
    CONNECT, SWITCHING_PROTOCOLS,
    inbound::SWITCH_AFTER_CLOSE,
    tunnel::{
      SWITCH_NEEDS_BOTH_HALVES, SWITCH_WAS_NEVER_OFFERED, check_connect_request_head,
      names_a_protocol_with,
    },
  },
  error::H1Error,
  head::Target,
  validate::{
    check_response_head_with, has_close_option_key, validate_request_with,
    validate_stateless_origin_request_with,
  },
};

const _: () = assert!(MAX_HEAD_BYTES <= MAX_SLOT_HEAD_BYTES);
const _: () = assert!(core::mem::size_of::<HeaderSlots<MAX_HEADERS>>() <= 520);

/// Fixed-capacity, lifetime-free stack storage for parsed header spans.
///
/// Stores up to `N` compact 8-byte spans (512 bytes of span storage at the
/// default `N = MAX_HEADERS`, versus 2,048 bytes for `[(&str, &[u8]); 64]`),
/// backed by uninitialized storage inside `head::unchecked` so
/// [`HeaderSlots::new`] performs zero stack zero-fill in `const fn` with zero
/// heap allocation and no lifetime tied to any input buffer.
///
/// Allocate once and reuse across requests: [`clear`](Self::clear) is a single
/// length store, and [`parse_request_head_into`] / [`parse_response_head_into`]
/// automatically reset the active length on entry and on any `Ok(None)` or
/// `Err(_)` outcome.
#[derive(Clone)]
pub struct HeaderSlots<const N: usize = MAX_HEADERS> {
  storage: SpanStorage<N>,
}

impl<const N: usize> HeaderSlots<N> {
  /// Creates an empty slot buffer with fixed capacity `N`.
  #[inline]
  #[must_use]
  pub const fn new() -> Self {
    Self {
      storage: SpanStorage::new(),
    }
  }

  /// Maximum number of header fields this slot buffer can hold (`N`).
  #[inline]
  #[must_use]
  pub const fn capacity(&self) -> usize {
    N
  }

  /// Number of header fields currently populated from the most recent
  /// successful parse.
  #[inline]
  #[must_use]
  pub const fn len(&self) -> usize {
    self.storage.len()
  }

  /// Returns `true` when no header fields are currently stored.
  #[inline]
  #[must_use]
  pub const fn is_empty(&self) -> bool {
    self.storage.len() == 0
  }

  /// Resets the stored header count to zero in O(1) (a single store).
  #[inline]
  pub const fn clear(&mut self) {
    self.storage.clear();
  }

  /// Begins a transactional bounded strict scan into this slot buffer.
  #[inline(always)]
  pub(crate) fn begin_write<'a, 's>(
    &'s mut self,
    region: &'a [u8],
    max_head_bytes: usize,
    start_pos: usize,
    max_headers: usize,
  ) -> HeadSpanWriter<'a, 's, N> {
    HeadSpanWriter::new(
      &mut self.storage,
      region,
      max_head_bytes,
      start_pos,
      max_headers,
    )
  }

  /// Borrows the underlying span storage for fused SIMD head parsing.
  #[inline(always)]
  fn storage_mut(&mut self) -> &mut SpanStorage<N> {
    &mut self.storage
  }

  /// Returns an empty [`BoundSpans`] borrowing this cleared slot buffer.
  #[inline(always)]
  pub(crate) fn empty_bound<'a, 's>(&'s self, head: &'a [u8]) -> BoundSpans<'a, 's> {
    self.storage.empty_bound(head)
  }
}

impl<const N: usize> Default for HeaderSlots<N> {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl<const N: usize> core::fmt::Debug for HeaderSlots<N> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("HeaderSlots")
      .field("len", &self.storage.len())
      .field("capacity", &N)
      .finish_non_exhaustive()
  }
}

/// Validation posture for [`parse_request_head_into`] and
/// [`parse_response_head_into`].
///
/// [`Connection`](crate::Connection) itself always enforces strict RFC 9112 /
/// RFC 9110 validation regardless of this enum.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeadValidation {
  /// Full RFC 9112 / RFC 9110 syntax and anti-smuggling validation (default).
  ///
  /// Enforces `tchar` method and field names, `field-value` and
  /// `reason-phrase` CTL/DEL rejection, strict CRLF-only line termination,
  /// single-SP start lines, full RFC 9112 §3.2 `Target` grammar, target-method
  /// pairing, RFC 9110 §9.3.6 `CONNECT` port, no-content, and close-option
  /// rules, RFC 9112 §3.2 `Host` cardinality and authority syntax, HTTP/1.0
  /// prohibition, `Content-Length` / `Transfer-Encoding` conflict rejection
  /// with RFC 9112 §6.3 [`ResponseContext`] precedence, multi-`Content-Length`
  /// agreement, `Transfer-Encoding` coding list checks, and RFC 9110 §7.8
  /// `101 Switching Protocols` upgrade and close-option rules.
  #[default]
  Strict,
  /// Single-pass raw SWAR framing for trusted internal hops where the caller
  /// assumes downstream validation responsibility.
  ///
  /// **What `Relaxed` skips:** anti-smuggling key-field folding and semantic
  /// checks (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`,
  /// `Expect`, target-method pairing), per-byte `tchar` validation of method
  /// and header names, per-byte CTL/DEL validation of header values and
  /// response reason-phrases, and per-byte RFC 3986 validation of request
  /// targets.
  ///
  /// **What `Relaxed` still enforces:** `max_head_bytes`,
  /// `max_headers.min(N)`, bounded leading empty lines on requests, strict
  /// CRLF-only line termination (rejecting bare CR and bare LF and preserving
  /// split-CRLF partial safety), single-SP start-line delimitation, UTF-8
  /// method and request-target slices, `HTTP/1.x` version framing, 3-digit
  /// response status-codes with mandatory trailing SP, non-empty field names
  /// with a `:` delimiter, rejection of leading line whitespace (obs-fold) and
  /// whitespace immediately preceding `:`, and OWS trimming of field values.
  ///
  /// Do not use `Relaxed` at untrusted internet-facing boundaries.
  Relaxed,
}

/// Request-method context for validating an HTTP/1.x response head under
/// [`HeadValidation::Strict`].
///
/// RFC 9112 §6.3 places responses to `HEAD` requests (item 1) and `2xx`
/// responses to `CONNECT` requests (item 2) ahead of `Content-Length` and
/// `Transfer-Encoding` framing checks. Supplying the originating request's
/// method context lets [`parse_response_head_into`] apply the exact RFC 9112
/// §6.3 precedence without weakening strict validation.
///
/// Ignored by [`parse_request_head_into`] and under [`HeadValidation::Relaxed`].
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseContext {
  /// Response to an ordinary request (neither `HEAD` nor `CONNECT`).
  #[default]
  Ordinary,
  /// Response to a `HEAD` request (RFC 9112 §6.3 item 1: always bodiless, so
  /// `Content-Length` and `Transfer-Encoding` framing checks are skipped while
  /// HTTP/1.0 `Transfer-Encoding` and `101` rules still apply).
  Head,
  /// Response to a `CONNECT` request (RFC 9112 §6.3 item 2: `2xx` responses
  /// establish a tunnel, ignore `Content-Length` and `Transfer-Encoding`, and
  /// reject `Connection: close`; `101` is rejected because `CONNECT` offers no
  /// upgrade protocol).
  Connect,
}

/// Configuration for [`parse_request_head_into`] and
/// [`parse_response_head_into`].
///
/// Defaults to [`ParseOptions::strict`], matching the crate's built-in limits
/// ([`MAX_HEAD_BYTES`], [`MAX_HEADERS`], 4 leading empty lines on requests, and
/// [`ResponseContext::Ordinary`] on responses).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ParseOptions {
  validation: HeadValidation,
  max_head_bytes: usize,
  max_headers: usize,
  leading_empty_lines: usize,
  response_context: ResponseContext,
}

impl ParseOptions {
  /// Strict RFC 9112 / RFC 9110 options with the crate's default limits.
  #[inline]
  #[must_use]
  pub const fn strict() -> Self {
    Self {
      validation: HeadValidation::Strict,
      max_head_bytes: MAX_HEAD_BYTES,
      max_headers: MAX_HEADERS,
      leading_empty_lines: MAX_LEADING_EMPTY_LINES,
      response_context: ResponseContext::Ordinary,
    }
  }

  /// Relaxed framing options with the crate's default limits.
  ///
  /// See [`HeadValidation::Relaxed`] for the exact checks skipped and retained.
  #[inline]
  #[must_use]
  pub const fn relaxed() -> Self {
    Self {
      validation: HeadValidation::Relaxed,
      max_head_bytes: MAX_HEAD_BYTES,
      max_headers: MAX_HEADERS,
      leading_empty_lines: MAX_LEADING_EMPTY_LINES,
      response_context: ResponseContext::Ordinary,
    }
  }

  /// Sets the [`HeadValidation`] mode.
  #[inline]
  #[must_use]
  pub const fn with_validation(self, validation: HeadValidation) -> Self {
    Self { validation, ..self }
  }

  /// Sets the maximum head block length in bytes (terminating CRLFCRLF
  /// included, leading empty lines excluded).
  ///
  /// Values above `u16::MAX` (65,535 bytes — the largest offset representable
  /// in compact 16-bit [`HeaderSlots`] spans) are clamped to `65_535`. A value
  /// of `0` refuses every input.
  #[inline]
  #[must_use]
  pub const fn with_max_head_bytes(self, max_head_bytes: usize) -> Self {
    let clamped = if max_head_bytes > MAX_SLOT_HEAD_BYTES {
      MAX_SLOT_HEAD_BYTES
    } else {
      max_head_bytes
    };
    Self {
      max_head_bytes: clamped,
      ..self
    }
  }

  /// Sets the maximum number of header fields permitted in a head.
  ///
  /// The effective header cap for a parse call is `options.max_headers().min(N)`
  /// where `N` is the capacity of the passed [`HeaderSlots`].
  #[inline]
  #[must_use]
  pub const fn with_max_headers(self, max_headers: usize) -> Self {
    Self {
      max_headers,
      ..self
    }
  }

  /// Sets how many leading empty CRLF lines [`parse_request_head_into`] skips
  /// before the request-line (RFC 9112 §2.2).
  ///
  /// A value of `0` refuses any leading empty line. This option applies to
  /// request heads only; [`parse_response_head_into`] always rejects a leading
  /// empty line before a status-line.
  #[inline]
  #[must_use]
  pub const fn with_leading_empty_lines(self, leading_empty_lines: usize) -> Self {
    Self {
      leading_empty_lines,
      ..self
    }
  }

  /// Sets the [`ResponseContext`] used by [`parse_response_head_into`] under
  /// [`HeadValidation::Strict`].
  ///
  /// Defaults to [`ResponseContext::Ordinary`]. Ignored by
  /// [`parse_request_head_into`] and under [`HeadValidation::Relaxed`].
  #[inline]
  #[must_use]
  pub const fn with_response_context(self, response_context: ResponseContext) -> Self {
    Self {
      response_context,
      ..self
    }
  }

  /// Returns the configured [`HeadValidation`] mode.
  #[inline]
  #[must_use]
  pub const fn validation(&self) -> HeadValidation {
    self.validation
  }

  /// Returns the effective maximum head length in bytes (at most `u16::MAX`).
  #[inline]
  #[must_use]
  pub const fn max_head_bytes(&self) -> usize {
    self.max_head_bytes
  }

  /// Returns the configured maximum number of header fields.
  #[inline]
  #[must_use]
  pub const fn max_headers(&self) -> usize {
    self.max_headers
  }

  /// Returns the maximum number of leading empty CRLF lines skipped on
  /// requests.
  #[inline]
  #[must_use]
  pub const fn leading_empty_lines(&self) -> usize {
    self.leading_empty_lines
  }

  /// Returns the configured [`ResponseContext`] for strict response parsing.
  #[inline]
  #[must_use]
  pub const fn response_context(&self) -> ResponseContext {
    self.response_context
  }
}

impl Default for ParseOptions {
  #[inline]
  fn default() -> Self {
    Self::strict()
  }
}

/// One borrowed header field materialized in O(1) from a parsed [`HeaderSlots`]
/// entry.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct HeaderField<'a> {
  name: &'a [u8],
  value: &'a [u8],
}

impl<'a> HeaderField<'a> {
  /// Constructs a borrowed field from pre-resolved slices.
  #[inline(always)]
  pub(super) const fn from_parts(name: &'a [u8], value: &'a [u8]) -> Self {
    Self { name, value }
  }

  /// Raw field-name bytes, returned directly in O(1) without UTF-8 scanning.
  #[inline]
  #[must_use]
  pub const fn name_bytes(&self) -> &'a [u8] {
    self.name
  }

  /// Field name as UTF-8 `&str`, or `None` if a [`HeadValidation::Relaxed`]
  /// parse encountered non-UTF-8 name bytes.
  ///
  /// Always returns `Some` for heads parsed under [`HeadValidation::Strict`],
  /// where every field name is a validated ASCII `token`.
  #[inline]
  #[must_use]
  pub fn name(&self) -> Option<&'a str> {
    core::str::from_utf8(self.name).ok()
  }

  /// OWS-trimmed field value bytes (RFC 9110 §5.5).
  #[inline]
  #[must_use]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }
}

impl core::fmt::Debug for HeaderField<'_> {
  /// Prints only the name and value lengths; never the raw field bytes, which
  /// may carry `Authorization` or `Cookie` credentials.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("HeaderField")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .finish_non_exhaustive()
  }
}

/// O(1) slice-indexed iterator over the header fields of a [`ParsedRequestHead`]
/// or [`ParsedResponseHead`].
///
/// Reads directly from the pre-recorded spans in [`HeaderSlots`] without
/// re-scanning the wire buffer.
#[derive(Clone)]
pub struct ParsedHeaders<'a, 's> {
  inner: BoundSpansIter<'a, 's>,
}

impl<'a, 's> ParsedHeaders<'a, 's> {
  #[inline]
  pub(crate) fn from_bound(fields: BoundSpans<'a, 's>) -> Self {
    Self {
      inner: fields.iter(),
    }
  }
}

impl<'a> Iterator for ParsedHeaders<'a, '_> {
  type Item = HeaderField<'a>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    self.inner.next()
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    self.inner.size_hint()
  }
}

impl DoubleEndedIterator for ParsedHeaders<'_, '_> {
  #[inline]
  fn next_back(&mut self) -> Option<Self::Item> {
    self.inner.next_back()
  }
}

impl ExactSizeIterator for ParsedHeaders<'_, '_> {}
impl FusedIterator for ParsedHeaders<'_, '_> {}

impl core::fmt::Debug for ParsedHeaders<'_, '_> {
  /// Prints the block length and remaining header count; never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedHeaders")
      .field("head_len", &self.inner.head_len())
      .field("remaining", &self.inner.remaining())
      .finish_non_exhaustive()
  }
}

/// Result of parsing an HTTP/1.1 request head with [`parse_request_head_into`].
///
/// Borrows the wire input for `'a` and the populated span slice inside
/// [`HeaderSlots`] for `'s`. Header indexing and iteration run in O(1) per
/// field without re-scanning the input buffer.
#[derive(Copy, Clone)]
pub struct ParsedRequestHead<'a, 's> {
  consumed: usize,
  request_line: RequestLine<'a>,
  fields: BoundSpans<'a, 's>,
}

impl<'a, 's> ParsedRequestHead<'a, 's> {
  /// Total bytes consumed from the input slice, including any skipped leading
  /// empty lines and the terminating CRLFCRLF.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// Parsed RFC 9112 §3 request-line.
  #[inline]
  #[must_use]
  pub const fn request_line(&self) -> RequestLine<'a> {
    self.request_line
  }

  /// Number of header fields parsed into the slot buffer.
  #[inline]
  #[must_use]
  pub const fn header_count(&self) -> usize {
    self.fields.len()
  }

  /// Returns the `index`-th header field in arrival order in O(1), or `None`
  /// if `index >= self.header_count()`.
  #[inline]
  #[must_use]
  pub fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    self.fields.get(index)
  }

  /// O(1) slice-indexed iterator over all parsed header fields in arrival
  /// order.
  #[inline]
  #[must_use]
  pub fn headers(&self) -> ParsedHeaders<'a, 's> {
    ParsedHeaders::from_bound(self.fields)
  }

  /// Returns the first value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1).
  #[inline]
  #[must_use]
  pub fn header(&self, name: &str) -> Option<&'a [u8]> {
    self.header_all(name).next()
  }

  /// Yields every value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1), in arrival order.
  #[inline]
  pub fn header_all<'n>(
    &self,
    name: &'n str,
  ) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a, 's, 'n> {
    self.fields.matching(name.as_bytes())
  }
}

impl core::fmt::Debug for ParsedRequestHead<'_, '_> {
  /// Prints the consumed byte count, redacted request-line, and header count;
  /// never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedRequestHead")
      .field("consumed", &self.consumed)
      .field("request_line", &self.request_line)
      .field("header_count", &self.fields.len())
      .finish_non_exhaustive()
  }
}

/// Result of parsing an HTTP/1.1 response head with
/// [`parse_response_head_into`].
///
/// Borrows the wire input for `'a` and the populated span slice inside
/// [`HeaderSlots`] for `'s`. Header indexing and iteration run in O(1) per
/// field without re-scanning the input buffer.
#[derive(Copy, Clone)]
pub struct ParsedResponseHead<'a, 's> {
  consumed: usize,
  status_line: StatusLine<'a>,
  fields: BoundSpans<'a, 's>,
}

impl<'a, 's> ParsedResponseHead<'a, 's> {
  /// Total bytes consumed from the input slice, including the terminating
  /// CRLFCRLF.
  #[inline]
  #[must_use]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// Parsed RFC 9112 §4 status-line.
  #[inline]
  #[must_use]
  pub const fn status_line(&self) -> StatusLine<'a> {
    self.status_line
  }

  /// Number of header fields parsed into the slot buffer.
  #[inline]
  #[must_use]
  pub const fn header_count(&self) -> usize {
    self.fields.len()
  }

  /// Returns the `index`-th header field in arrival order in O(1), or `None`
  /// if `index >= self.header_count()`.
  #[inline]
  #[must_use]
  pub fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    self.fields.get(index)
  }

  /// O(1) slice-indexed iterator over all parsed header fields in arrival
  /// order.
  #[inline]
  #[must_use]
  pub fn headers(&self) -> ParsedHeaders<'a, 's> {
    ParsedHeaders::from_bound(self.fields)
  }

  /// Returns the first value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1).
  #[inline]
  #[must_use]
  pub fn header(&self, name: &str) -> Option<&'a [u8]> {
    self.header_all(name).next()
  }

  /// Yields every value whose field name matches `name` ASCII
  /// case-insensitively (RFC 9110 §5.1), in arrival order.
  #[inline]
  pub fn header_all<'n>(
    &self,
    name: &'n str,
  ) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a, 's, 'n> {
    self.fields.matching(name.as_bytes())
  }
}

impl core::fmt::Debug for ParsedResponseHead<'_, '_> {
  /// Prints the consumed byte count, redacted status-line, and header count;
  /// never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedResponseHead")
      .field("consumed", &self.consumed)
      .field("status_line", &self.status_line)
      .field("header_count", &self.fields.len())
      .finish_non_exhaustive()
  }
}

/// Parses a single HTTP/1.1 request head from `input` into the reusable
/// `slots` buffer in one forward pass.
///
/// Returns:
/// - `Ok(Some(head))` when a complete request head is present in `input`.
///   `head.consumed()` is the exact byte offset where any message body or
///   pipelined next message begins.
/// - `Ok(None)` when `input` does not yet contain the terminating empty line
///   (including when `input` ends with an undecided lone CR). `slots` is
///   cleared (`slots.is_empty()`).
/// - `Err(err)` when the head violates a syntax, framing, or limit rule for
///   `options`. `slots` is cleared (`slots.is_empty()`).
///
/// Under [`HeadValidation::Strict`] (the default), every syntax and
/// anti-smuggling rule enforced by [`Connection`](crate::Connection) on a
/// request head applies, including RFC 9110 §9.3.6 `CONNECT` port, no-content,
/// and close-option requirements (excluding mode-specific `General` refusal of
/// valid `CONNECT` requests, because this entry point is stateless and
/// mode-agnostic). Under [`HeadValidation::Relaxed`], key-field folding and
/// per-byte field-name, field-value, and target-grammar checks are skipped for
/// trusted internal hops; see [`HeadValidation::Relaxed`] for exact guarantees.
///
/// # Errors
///
/// Returns [`H1Error::RequestLineTooLong`] or [`H1Error::HeadTooLarge`] when
/// `options.max_head_bytes()` is reached without terminating,
/// [`H1Error::TooManyHeaders`] when header count exceeds
/// `options.max_headers().min(N)`, [`H1Error::VersionNotSupported`] for a
/// well-formed HTTP version outside 1.x, [`H1Error::Malformed`] for line or
/// field syntax violations, and (under [`HeadValidation::Strict`])
/// [`H1Error::Framing`] or [`H1Error::UnsupportedCoding`] for request framing
/// violations.
#[inline]
pub fn parse_request_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  // Transactional reset: every early `Ok(None)` or `Err(_)` leaves `slots`
  // empty; `slots.len` is committed only once the entire head is accepted.
  slots.clear();
  match options.validation {
    HeadValidation::Strict => parse_request_head_strict(input, slots, options),
    HeadValidation::Relaxed => parse_request_head_relaxed(input, slots, options),
  }
}

/// Parses a single HTTP/1.1 response head from `input` into the reusable
/// `slots` buffer in one forward pass.
///
/// Leading empty lines are never skipped before a status-line (RFC 9112 §2.2
/// scopes empty-line tolerance to requests).
///
/// Returns:
/// - `Ok(Some(head))` when a complete response head is present in `input`.
///   `head.consumed()` is the exact byte offset where any message body or
///   pipelined next message begins.
/// - `Ok(None)` when `input` does not yet contain the terminating empty line
///   (including when `input` ends with an undecided lone CR). `slots` is
///   cleared (`slots.is_empty()`).
/// - `Err(err)` when the head violates a syntax, framing, or limit rule for
///   `options`. `slots` is cleared (`slots.is_empty()`).
///
/// Under [`HeadValidation::Strict`] (the default), full RFC 9112 / RFC 9110
/// response head syntax, framing, and takeover checks run: HTTP/1.0
/// `Transfer-Encoding` prohibition, RFC 9112 §6.3 framing precedence for
/// `options.response_context()` (`Ordinary`, `Head`, or `Connect`),
/// `Content-Length` / `Transfer-Encoding` conflict rejection, `Content-Length`
/// syntax and multi-line agreement, RFC 9110 §7.8 `101 Switching Protocols`
/// upgrade and close-option checks (leaving offer matching to the exchange
/// layer), and close-option rejection on `2xx` responses to `CONNECT`. Under
/// [`HeadValidation::Relaxed`], key-field folding and per-byte field-name,
/// field-value, and reason-phrase checks are skipped for trusted internal hops;
/// see [`HeadValidation::Relaxed`] for exact guarantees.
///
/// # Errors
///
/// Returns [`H1Error::RequestLineTooLong`] or [`H1Error::HeadTooLarge`] when
/// `options.max_head_bytes()` is reached without terminating,
/// [`H1Error::TooManyHeaders`] when header count exceeds
/// `options.max_headers().min(N)`, [`H1Error::VersionNotSupported`] for a
/// well-formed HTTP version outside 1.x, [`H1Error::Malformed`] for line or
/// field syntax violations, and (under [`HeadValidation::Strict`])
/// [`H1Error::Framing`] for response framing violations.
#[inline]
pub fn parse_response_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  // Transactional reset: every early `Ok(None)` or `Err(_)` leaves `slots`
  // empty; `slots.len` is committed only once the entire head is accepted.
  slots.clear();
  match options.validation {
    HeadValidation::Strict => parse_response_head_strict(input, slots, options),
    HeadValidation::Relaxed => parse_response_head_relaxed(input, slots, options),
  }
}

/// Skips up to `max_lines` leading CRLF pairs before a request-line, returning
/// `(skipped_bytes, remaining_region)` without re-slicing on the common 0-skip
/// fast path.
///
/// When `max_lines == 0`, skips nothing so any leading CRLF is rejected as an
/// empty start-line.
#[inline(always)]
fn skip_leading_empty_lines_capped(
  input: &[u8],
  max_lines: usize,
) -> Result<(usize, &[u8]), H1Error> {
  if input.first() != Some(&b'\r') || max_lines == 0 {
    return Ok((0, input));
  }
  skip_leading_empty_lines_slow(input, max_lines)
}

#[cold]
#[inline(never)]
fn skip_leading_empty_lines_slow(
  input: &[u8],
  max_lines: usize,
) -> Result<(usize, &[u8]), H1Error> {
  let mut at = 0usize;
  let mut lines = 0usize;
  while input
    .get(at..)
    .is_some_and(|rest| rest.starts_with(b"\r\n"))
  {
    lines = lines.saturating_add(1);
    if lines > max_lines {
      return Err(malformed(at, "too many empty lines before the start-line"));
    }
    at = at.saturating_add(2);
  }
  Ok((at, input.get(at..).unwrap_or_default()))
}

/// Finishes scanning a head after a field-syntax or header-count violation so
/// error precedence matches two-step delimitation: bare CR/LF and byte-cap
/// errors still take precedence over deferred field errors, and partial
/// buffers still return `Ok(None)`.
#[cold]
#[inline(never)]
fn defer_head_error<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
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
  if region_len >= max_head_bytes {
    Err(H1Error::HeadTooLarge(max_head_bytes))
  } else {
    Ok(None)
  }
}

/// Cold handler for a header line past `max_headers`: delimits the overflow
/// line first so bare CR/LF and partial still take precedence over
/// `TooManyHeaders`, then defers `TooManyHeaders` until the empty line.
#[cold]
#[inline(never)]
fn finish_overflow_head<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
  at: usize,
  max_headers: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { end, .. } => defer_head_error(
      bounded,
      region_len,
      max_head_bytes,
      at.saturating_add(end),
      H1Error::TooManyHeaders(max_headers),
    ),
    LineEnd::Partial => {
      if region_len >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
    LineEnd::Bare(offset) => Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
  }
}

/// Cold error classifier for a strict field line that left the single-pass
/// cursor fast path: classifies the recorded stop point in one forward pass
/// without rescanning already-validated bytes and defers the resulting field
/// error until the terminating empty line.
#[cold]
#[inline(never)]
fn finish_invalid_strict_line<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
  stop_at: usize,
  stop_kind: StrictStopKind,
  first: bool,
) -> Result<Option<T>, H1Error> {
  match classify_strict_line_error(bounded, stop_at, stop_kind, first) {
    StrictErrorAction::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    StrictErrorAction::Partial => {
      if region_len >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
    StrictErrorAction::Deferred { next_at, err } => {
      defer_head_error(bounded, region_len, max_head_bytes, next_at, err)
    }
  }
}

/// Clamps `region` to `min(max_head_bytes, MAX_SLOT_HEAD_BYTES)` for cold
/// error-deferral handlers.
#[inline(always)]
fn bounded_slice(region: &[u8], max_head_bytes: usize) -> &[u8] {
  let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
  region.get(..limit).unwrap_or(region)
}

/// Outcome of scanning a complete head block in strict mode (slow fallback).
struct ScannedStrict<'a, 's, const N: usize> {
  finished: FinishedHead<'a, 's, N>,
  start_line_end: usize,
  fast_start_line: bool,
  key: KeyFields,
}

/// Cold tail-exit continuation for [`scan_head_strict`] once a field value
/// exceeds 2048 bytes: finishes the triggering long value without rescanning
/// its name/prefix and scans all remaining lines inside its own non-nested
/// SIMD dispatch, keeping the short-line hot loop depth-1 with zero non-exit
/// calls and avoiding nested SIMD stack frames.
struct FinishLongStrict<'a, 's, const N: usize> {
  writer: HeadSpanWriter<'a, 's, N>,
  key: KeyFields,
  region_len: usize,
  max_head_bytes: usize,
  max_headers: usize,
  start_line_end: usize,
  fast_start_line: bool,
}

impl<'a, 's, const N: usize> WithScan for FinishLongStrict<'a, 's, N> {
  type Output = Result<Option<ScannedStrict<'a, 's, N>>, H1Error>;

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn call<S: Scan>(self, scan: S) -> Self::Output {
    let mut writer = self.writer;
    let mut key = self.key;
    let region_len = self.region_len;
    let max_head_bytes = self.max_head_bytes;
    let max_headers = self.max_headers;
    let start_line_end = self.start_line_end;
    let fast_start_line = self.fast_start_line;

    let Some(field) = writer.finish_strict_long_value(scan) else {
      if writer.is_partial_stop() {
        return if region_len >= max_head_bytes {
          Err(H1Error::HeadTooLarge(max_head_bytes))
        } else {
          Ok(None)
        };
      }
      return finish_invalid_strict_line(
        writer.bounded(),
        region_len,
        max_head_bytes,
        writer.pos(),
        writer.stop_kind(),
        writer.written() == 0,
      );
    };
    let span = FieldSpan::from_bounded(field.value_at, field.value.len());
    record_key_field(field.name, field.value, span, &mut key);

    while let Some(first) = writer.peek() {
      if first == b'\r' {
        match writer.finish_if_empty_line() {
          Ok(finished) => {
            return Ok(Some(ScannedStrict {
              finished,
              start_line_end,
              fast_start_line,
              key,
            }));
          }
          Err(EmptyLineOutcome::Partial) => break,
          Err(EmptyLineOutcome::BareCr(at)) => return Err(malformed(at, BARE_CR_OR_LF)),
        }
      }
      if first == b'\n' {
        return Err(malformed(writer.pos(), BARE_CR_OR_LF));
      }
      if writer.is_full() {
        return finish_overflow_head(
          writer.bounded(),
          region_len,
          max_head_bytes,
          writer.pos(),
          max_headers,
        );
      }

      let Some(field) = writer.step_strict_windowed_line(scan) else {
        if writer.is_partial_stop() {
          break;
        }
        return finish_invalid_strict_line(
          writer.bounded(),
          region_len,
          max_head_bytes,
          writer.pos(),
          writer.stop_kind(),
          writer.written() == 0,
        );
      };
      let span = FieldSpan::from_bounded(field.value_at, field.value.len());
      record_key_field(field.name, field.value, span, &mut key);
    }

    if region_len >= max_head_bytes {
      Err(H1Error::HeadTooLarge(max_head_bytes))
    } else {
      Ok(None)
    }
  }
}

#[cold]
#[inline(never)]
fn finish_long_head_strict<'a, 's, const N: usize>(
  state: FinishLongStrict<'a, 's, N>,
) -> Result<Option<ScannedStrict<'a, 's, N>>, H1Error> {
  swar::dispatch(state)
}

/// Exit outcome of the short-line strict fallback pass before any non-nested
/// cold long-value continuation runs.
enum StrictFastExit<'a, 's, const N: usize> {
  Done(Result<Option<ScannedStrict<'a, 's, N>>, H1Error>),
  Long {
    writer: HeadSpanWriter<'a, 's, N>,
    key: KeyFields,
    start_line_end: usize,
    fast_start_line: bool,
  },
}

/// General strict head scan fallback for non-fast start lines (`CONNECT`,
/// `OPTIONS`, `PATCH`, `%XX` targets, non-`200 OK` responses, `ResponseContext::Connect`,
/// and malformed/partial start lines).
fn scan_head_strict<'a, 's, const N: usize, const IS_RESPONSE: bool>(
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> Result<Option<ScannedStrict<'a, 's, N>>, H1Error> {
  struct ScanHeadStrict<'a, 's, const N: usize, const IS_RESPONSE: bool> {
    region: &'a [u8],
    storage: &'s mut SpanStorage<N>,
    max_head_bytes: usize,
    max_headers: usize,
  }

  impl<'a, 's, const N: usize, const IS_RESPONSE: bool> WithScan
    for ScanHeadStrict<'a, 's, N, IS_RESPONSE>
  {
    type Output = StrictFastExit<'a, 's, N>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let region = self.region;
      let storage = self.storage;
      let max_head_bytes = self.max_head_bytes;
      let max_headers = self.max_headers.min(N);
      let bounded = bounded_slice(region, max_head_bytes);

      let (start_line_end, fast_start_line) =
        if IS_RESPONSE && bounded.starts_with(b"HTTP/1.1 200 OK\r\n") {
          (17, true)
        } else {
          match delimit_line_scan(scan, bounded) {
            LineEnd::Crlf { body: [], .. } => {
              return StrictFastExit::Done(Err(malformed(0, "head begins with an empty line")));
            }
            LineEnd::Crlf { end, .. } => (end, false),
            LineEnd::Partial => {
              return StrictFastExit::Done(if region.len() >= max_head_bytes {
                Err(H1Error::RequestLineTooLong(max_head_bytes))
              } else {
                Ok(None)
              });
            }
            LineEnd::Bare(at) => return StrictFastExit::Done(Err(malformed(at, BARE_CR_OR_LF))),
          }
        };

      let mut writer =
        HeadSpanWriter::new(storage, region, max_head_bytes, start_line_end, max_headers);
      let mut key = KeyFields::default();

      while let Some(first) = writer.peek() {
        if first == b'\r' {
          match writer.finish_if_empty_line() {
            Ok(finished) => {
              return StrictFastExit::Done(Ok(Some(ScannedStrict {
                finished,
                start_line_end,
                fast_start_line,
                key,
              })));
            }
            Err(EmptyLineOutcome::Partial) => break,
            Err(EmptyLineOutcome::BareCr(at)) => {
              return StrictFastExit::Done(Err(malformed(at, BARE_CR_OR_LF)));
            }
          }
        }
        if first == b'\n' {
          return StrictFastExit::Done(Err(malformed(writer.pos(), BARE_CR_OR_LF)));
        }
        if writer.is_full() {
          return StrictFastExit::Done(finish_overflow_head(
            writer.bounded(),
            region.len(),
            max_head_bytes,
            writer.pos(),
            max_headers,
          ));
        }

        let Some(field) = writer.step_strict_short_line(scan) else {
          if writer.is_long_value_stop() {
            return StrictFastExit::Long {
              writer,
              key,
              start_line_end,
              fast_start_line,
            };
          }
          if writer.is_partial_stop() {
            break;
          }
          return StrictFastExit::Done(finish_invalid_strict_line(
            writer.bounded(),
            region.len(),
            max_head_bytes,
            writer.pos(),
            writer.stop_kind(),
            writer.written() == 0,
          ));
        };
        let span = FieldSpan::from_bounded(field.value_at, field.value.len());
        record_key_field(field.name, field.value, span, &mut key);
      }

      StrictFastExit::Done(if region.len() >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      })
    }
  }

  let exit = swar::dispatch(ScanHeadStrict::<N, IS_RESPONSE> {
    region,
    storage,
    max_head_bytes,
    max_headers,
  });
  match exit {
    StrictFastExit::Done(res) => res,
    StrictFastExit::Long {
      writer,
      key,
      start_line_end,
      fast_start_line,
    } => finish_long_head_strict::<N>(FinishLongStrict {
      writer,
      key,
      region_len: region.len(),
      max_head_bytes,
      max_headers: max_headers.min(N),
      start_line_end,
      fast_start_line,
    }),
  }
}

/// Cold semantic validation continuation for a fused strict request head that
/// carried `Transfer-Encoding`, repeated/non-plain `Content-Length`, or
/// missing/repeated/IPv6/`%XX`/invalid `Host`.
#[cold]
#[inline(never)]
fn finish_strict_request_validate<'a, 's, const N: usize>(
  skip: usize,
  finished: FinishedHead<'a, 's, N>,
  start_line_end: usize,
  request_line: RequestLine<'a>,
  key: KeyFields,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let block = finished.block();
  let populated = finished.as_bound_spans();
  validate_stateless_origin_request_with(
    request_line.version,
    start_line_end,
    &key,
    |span| span.value_in(block),
    || populated.matching(b"transfer-encoding"),
    || populated.matching(b"content-length"),
  )?;
  let consumed = skip.saturating_add(block.len());
  let fields = finished.commit();
  Ok(Some(ParsedRequestHead {
    consumed,
    request_line,
    fields,
  }))
}

/// Cold fallback for strict request heads whose start line did not match the
/// fused SIMD origin-form fast path.
#[cold]
#[inline(never)]
fn parse_request_head_strict_slow<'a, 's, const N: usize>(
  skip: usize,
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);
  let Some(scanned) =
    scan_head_strict::<N, false>(region, storage, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let block = scanned.finished.block();
  let start_line_end = scanned.start_line_end;
  let populated = scanned.finished.as_bound_spans();
  let request_line = parse_request_line_body(
    block
      .get(..start_line_end.saturating_sub(2))
      .unwrap_or_default(),
  )?;
  let (framing, _directives) = validate_request_with(
    &request_line,
    start_line_end,
    &scanned.key,
    |span| span.value_in(block),
    || populated.matching(b"transfer-encoding"),
    || populated.matching(b"content-length"),
  )?;
  if request_line.method == CONNECT {
    check_connect_request_head(&request_line, framing, &scanned.key)?;
  }

  let consumed = skip.saturating_add(block.len());
  let fields = scanned.finished.commit();
  Ok(Some(ParsedRequestHead {
    consumed,
    request_line,
    fields,
  }))
}

/// Strict request-head implementation backing [`parse_request_head_into`].
fn parse_request_head_strict<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let (skip, region) = skip_leading_empty_lines_capped(input, options.leading_empty_lines)?;
  let max_headers = options.max_headers.min(N);

  match unchecked::parse_stateless_strict_request_fused(
    region,
    slots.storage_mut(),
    options.max_head_bytes,
    max_headers,
  ) {
    FusedStrictRequest::Done {
      consumed,
      request_line,
      fields,
    } => Ok(Some(ParsedRequestHead {
      consumed: skip.saturating_add(consumed),
      request_line,
      fields,
    })),
    FusedStrictRequest::NeedsValidate {
      finished,
      start_line_end,
      request_line,
      key,
    } => finish_strict_request_validate(skip, finished, start_line_end, request_line, key),
    FusedStrictRequest::Partial => {
      if region.len() >= options.max_head_bytes {
        Err(H1Error::HeadTooLarge(options.max_head_bytes))
      } else {
        Ok(None)
      }
    }
    FusedStrictRequest::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    FusedStrictRequest::Overflow { at } => finish_overflow_head(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      at,
      max_headers,
    ),
    FusedStrictRequest::StrictErr {
      stop_at,
      stop_kind,
      first,
    } => finish_invalid_strict_line(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      stop_at,
      stop_kind,
      first,
    ),
    FusedStrictRequest::Fallback(storage) => {
      parse_request_head_strict_slow(skip, region, storage, options)
    }
  }
}

/// Cold semantic validation continuation for a fused strict `HTTP/1.1 200 OK`
/// response head needing full `Content-Length` / `Transfer-Encoding` checks.
#[cold]
#[inline(never)]
fn finish_strict_response_validate<'a, 's, const N: usize>(
  finished: FinishedHead<'a, 's, N>,
  status_line: StatusLine<'a>,
  key: KeyFields,
  req_method_head: bool,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let block = finished.block();
  let populated = finished.as_bound_spans();
  let _ = check_response_head_with(
    &status_line,
    &key,
    req_method_head,
    false,
    |span| span.value_in(block),
    || populated.matching(b"content-length"),
  )?;
  let consumed = block.len();
  let fields = finished.commit();
  Ok(Some(ParsedResponseHead {
    consumed,
    status_line,
    fields,
  }))
}

/// Cold fallback for strict response heads that are not `HTTP/1.1 200 OK` or
/// use `ResponseContext::Connect`.
#[cold]
#[inline(never)]
fn parse_response_head_strict_slow<'a, 's, const N: usize>(
  input: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  options: ParseOptions,
  req_method_head: bool,
  req_connect: bool,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);
  let Some(scanned) =
    scan_head_strict::<N, true>(input, storage, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let block = scanned.finished.block();
  let status_line = if scanned.fast_start_line
    && let Some(reason) = block.get(13..15)
  {
    StatusLine {
      version: Version::Http11,
      code: 200,
      reason,
    }
  } else {
    parse_status_line_body(
      block
        .get(..scanned.start_line_end.saturating_sub(2))
        .unwrap_or_default(),
    )?
  };
  let populated = scanned.finished.as_bound_spans();
  let _ = check_response_head_with(
    &status_line,
    &scanned.key,
    req_method_head,
    req_connect,
    |span| span.value_in(block),
    || populated.matching(b"content-length"),
  )?;
  if status_line.code == SWITCHING_PROTOCOLS {
    if req_connect {
      return Err(H1Error::Framing(SWITCH_WAS_NEVER_OFFERED));
    }
    if has_close_option_key(&scanned.key) {
      return Err(H1Error::Framing(SWITCH_AFTER_CLOSE));
    }
    if !names_a_protocol_with(&scanned.key, populated.matching(b"upgrade")) {
      return Err(H1Error::Framing(SWITCH_NEEDS_BOTH_HALVES));
    }
  } else if req_connect
    && matches!(status_line.code, 200..=299)
    && has_close_option_key(&scanned.key)
  {
    return Err(H1Error::Framing(SWITCH_AFTER_CLOSE));
  }

  let consumed = block.len();
  let fields = scanned.finished.commit();
  Ok(Some(ParsedResponseHead {
    consumed,
    status_line,
    fields,
  }))
}

/// Strict response-head implementation backing [`parse_response_head_into`].
fn parse_response_head_strict<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);
  let (req_method_head, req_connect) = match options.response_context {
    ResponseContext::Ordinary => (false, false),
    ResponseContext::Head => (true, false),
    ResponseContext::Connect => (false, true),
  };

  if req_connect {
    return parse_response_head_strict_slow(
      input,
      slots.storage_mut(),
      options,
      req_method_head,
      true,
    );
  }

  match unchecked::parse_stateless_strict_response_fused(
    input,
    slots.storage_mut(),
    options.max_head_bytes,
    max_headers,
    req_method_head,
  ) {
    FusedStrictResponse::Done {
      consumed,
      status_line,
      fields,
    } => Ok(Some(ParsedResponseHead {
      consumed,
      status_line,
      fields,
    })),
    FusedStrictResponse::NeedsValidate {
      finished,
      status_line,
      key,
    } => finish_strict_response_validate(finished, status_line, key, req_method_head),
    FusedStrictResponse::Partial => {
      if input.len() >= options.max_head_bytes {
        Err(H1Error::HeadTooLarge(options.max_head_bytes))
      } else {
        Ok(None)
      }
    }
    FusedStrictResponse::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    FusedStrictResponse::Overflow { at } => finish_overflow_head(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      at,
      max_headers,
    ),
    FusedStrictResponse::StrictErr {
      stop_at,
      stop_kind,
      first,
    } => finish_invalid_strict_line(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      stop_at,
      stop_kind,
      first,
    ),
    FusedStrictResponse::Fallback(storage) => {
      parse_response_head_strict_slow(input, storage, options, req_method_head, false)
    }
  }
}

/// Outcome of scanning a complete head block in relaxed mode (slow fallback).
struct ScannedRelaxed<'a, 's, const N: usize> {
  finished: FinishedHead<'a, 's, N>,
  start_line_end: usize,
}

/// Cold handler for a relaxed field line beginning with SP or HTAB: delimits
/// the line first so bare CR/LF and partial still take precedence, then defers
/// `TooManyHeaders` (when already at capacity) or leading-whitespace/obs-fold.
#[cold]
#[inline(never)]
fn finish_invalid_relaxed_obs_fold<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
  at: usize,
  first: bool,
  overflow: bool,
  max_headers: usize,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { end, .. } => {
      let err = if overflow {
        H1Error::TooManyHeaders(max_headers)
      } else {
        malformed(
          at,
          if first {
            "whitespace between the start-line and the first field line"
          } else {
            "obsolete line folding"
          },
        )
      };
      defer_head_error(
        bounded,
        region_len,
        max_head_bytes,
        at.saturating_add(end),
        err,
      )
    }
    LineEnd::Partial => {
      if region_len >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
    LineEnd::Bare(offset) => Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
  }
}

/// Maximum prefix length checked by the relaxed short-line fast path before
/// exiting into [`finish_long_head_relaxed`] (2 KiB, covering real-world
/// `Authorization` and `Cookie` headers on the depth-1 SIMD loop while capping
/// worst-case duplicate work on field names and OWS trimming at a fixed O(1)
/// constant regardless of `max_head_bytes`).
const RELAXED_SHORT_LINE_CAP: usize = 2048;

/// Window size for continuation scans after [`RELAXED_SHORT_LINE_CAP`].
const RELAXED_LONG_WINDOW: usize = 256;

/// Resolved coordinates of a long (`> RELAXED_SHORT_LINE_CAP`) relaxed field
/// line scanned inside the cold tail handler's entered SIMD region.
struct LongRelaxedLine {
  cr: usize,
  colon: Option<usize>,
  val_start: usize,
  val_len: usize,
}

/// Trims trailing SP/HTAB inside `bytes[floor..end]`, returning the trimmed
/// end offset (`floor <= result <= end`).
#[inline]
fn trim_trailing_ows_in_window(bytes: &[u8], floor: usize, mut end: usize) -> usize {
  while end > floor {
    let idx = end.wrapping_sub(1);
    if !matches!(bytes.get(idx), Some(b' ' | b'\t')) {
      break;
    }
    end = idx;
  }
  end
}

/// Single-pass relaxed line scanner for lines exceeding
/// [`RELAXED_SHORT_LINE_CAP`] bytes (where `rest[..RELAXED_SHORT_LINE_CAP]`
/// has already been proven free of CR and LF).
#[inline]
fn scan_relaxed_long_line_in_region<S: Scan>(scan: S, rest: &[u8]) -> Option<LongRelaxedLine> {
  let prefix_len = RELAXED_SHORT_LINE_CAP.min(rest.len());
  let prefix = rest.get(..prefix_len).unwrap_or(rest);
  let tail = rest.get(prefix_len..).unwrap_or_default();

  let colon = if let Some(c) = scan.find_byte(prefix, b':') {
    c
  } else {
    let delim_rel = scan.find_colon_or_eol(tail)?;
    let delim = prefix_len.wrapping_add(delim_rel);
    if rest.get(delim) != Some(&b':') {
      return Some(LongRelaxedLine {
        cr: delim,
        colon: None,
        val_start: 0,
        val_len: 0,
      });
    }
    delim
  };

  let raw_off = colon.wrapping_add(1);
  let after_colon = rest.get(raw_off..).unwrap_or_default();
  if colon == 0 || matches!(rest.get(colon.wrapping_sub(1)), Some(b' ' | b'\t')) {
    let skip_known = prefix_len.saturating_sub(raw_off);
    let search = after_colon.get(skip_known..).unwrap_or_default();
    let rel = scan.find_cr_or_lf(search)?;
    return Some(LongRelaxedLine {
      cr: raw_off.wrapping_add(skip_known).wrapping_add(rel),
      colon: Some(colon),
      val_start: raw_off,
      val_len: 0,
    });
  }

  let lead = scan.skip_ows(after_colon, 0);
  let val_start = raw_off.wrapping_add(lead);
  let after_lead = after_colon.get(lead..).unwrap_or_default();

  // `rest[..prefix_len]` is already proven free of CR and LF, so when
  // `val_start < prefix_len`, `after_lead[..prefix_len - val_start]` needs no
  // CR/LF re-scan; only check its boundary byte for OWS before resuming at
  // `prefix_len - val_start`.
  let mut off = if val_start < prefix_len {
    let init_end = prefix_len.wrapping_sub(val_start);
    if matches!(after_lead.get(init_end.wrapping_sub(1)), Some(b' ' | b'\t')) {
      let skipped = scan.skip_ows(after_lead, init_end).max(init_end);
      match after_lead.get(skipped) {
        None => return None,
        Some(b'\r' | b'\n') => {
          let val_len = trim_trailing_ows_in_window(after_lead, 0, init_end);
          return Some(LongRelaxedLine {
            cr: val_start.wrapping_add(skipped),
            colon: Some(colon),
            val_start,
            val_len,
          });
        }
        Some(_) => skipped.wrapping_add(1),
      }
    } else {
      init_end
    }
  } else {
    match after_lead.first() {
      None => return None,
      Some(b'\r' | b'\n') => {
        return Some(LongRelaxedLine {
          cr: val_start,
          colon: Some(colon),
          val_start,
          val_len: 0,
        });
      }
      Some(_) => 0,
    }
  };

  // Loop invariant: `after_lead[..off]` contains no CR/LF, and either
  // `off == 0` (where `after_lead[0]` is non-OWS, non-EOL) or `off > 0`
  // and `after_lead[off - 1]` is non-OWS. Thus trailing-OWS trimming at
  // EOL can never cross `off`, bounding backward trim to `<= 256` bytes.
  while off < after_lead.len() {
    let chunk_end = after_lead.len().min(off.wrapping_add(RELAXED_LONG_WINDOW));
    let chunk = after_lead.get(off..chunk_end).unwrap_or_default();
    if let Some(rel) = scan.find_cr_or_lf(chunk) {
      let eol_rel = off.wrapping_add(rel);
      let val_len = trim_trailing_ows_in_window(after_lead, off, eol_rel);
      return Some(LongRelaxedLine {
        cr: val_start.wrapping_add(eol_rel),
        colon: Some(colon),
        val_start,
        val_len,
      });
    }
    if chunk_end == after_lead.len() {
      return None;
    }
    if !matches!(
      after_lead.get(chunk_end.wrapping_sub(1)),
      Some(b' ' | b'\t')
    ) {
      off = chunk_end;
      continue;
    }
    let skipped = scan.skip_ows(after_lead, chunk_end).max(chunk_end);
    match after_lead.get(skipped) {
      None => return None,
      Some(b'\r' | b'\n') => {
        let val_len = trim_trailing_ows_in_window(after_lead, off, chunk_end);
        return Some(LongRelaxedLine {
          cr: val_start.wrapping_add(skipped),
          colon: Some(colon),
          val_start,
          val_len,
        });
      }
      Some(_) => {
        off = skipped.wrapping_add(1);
      }
    }
  }
  None
}

/// Outlined handler for deferred relaxed field-line errors used inside
/// [`finish_long_head_relaxed`].
#[cold]
#[inline(never)]
fn finish_relaxed_step_error<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
  max_headers: usize,
  step: RelaxedStep,
) -> Result<Option<T>, H1Error> {
  match step {
    RelaxedStep::Overflow { next_pos } => defer_head_error(
      bounded,
      region_len,
      max_head_bytes,
      next_pos,
      H1Error::TooManyHeaders(max_headers),
    ),
    RelaxedStep::NoColon {
      line_end_at,
      next_pos,
    } => defer_head_error(
      bounded,
      region_len,
      max_head_bytes,
      next_pos,
      malformed(line_end_at, "field line has no colon"),
    ),
    RelaxedStep::EmptyName {
      line_start,
      next_pos,
    } => defer_head_error(
      bounded,
      region_len,
      max_head_bytes,
      next_pos,
      malformed(line_start, "empty field name"),
    ),
    RelaxedStep::WhitespaceBeforeColon { ws_at, next_pos } => defer_head_error(
      bounded,
      region_len,
      max_head_bytes,
      next_pos,
      malformed(ws_at, "whitespace between the field name and colon"),
    ),
    RelaxedStep::Bare(offset) => Err(malformed(offset, BARE_CR_OR_LF)),
    RelaxedStep::Ok | RelaxedStep::Partial => {
      if region_len >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
  }
}

/// Cold tail-exit continuation for [`scan_head_relaxed`] once a header line
/// exceeds [`RELAXED_SHORT_LINE_CAP`] bytes: completes the triggering long line
/// and all remaining lines inside one SIMD dispatch so the short-line hot loop
/// stays depth-1 with zero non-exit calls.
struct FinishLongRelaxed<'a, 's, const N: usize> {
  writer: RelaxedSpanWriter<'a, 's, N>,
  region_len: usize,
  max_head_bytes: usize,
  max_headers: usize,
  start_line_end: usize,
}

impl<'a, 's, const N: usize> WithScan for FinishLongRelaxed<'a, 's, N> {
  type Output = Result<Option<ScannedRelaxed<'a, 's, N>>, H1Error>;

  #[cfg_attr(not(debug_assertions), inline(always))]
  fn call<S: Scan>(self, scan: S) -> Self::Output {
    let mut writer = self.writer;
    let region_len = self.region_len;
    let max_head_bytes = self.max_head_bytes;
    let max_headers = self.max_headers;
    let start_line_end = self.start_line_end;

    let Some(first_long) = scan_relaxed_long_line_in_region(scan, writer.remaining()) else {
      return if region_len >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      };
    };
    match writer.step_relaxed_resolved(
      first_long.cr,
      first_long.colon,
      first_long.val_start,
      first_long.val_len,
    ) {
      RelaxedStep::Ok => {}
      RelaxedStep::Partial => {
        return if region_len >= max_head_bytes {
          Err(H1Error::HeadTooLarge(max_head_bytes))
        } else {
          Ok(None)
        };
      }
      RelaxedStep::Bare(offset) => return Err(malformed(offset, BARE_CR_OR_LF)),
      other => {
        return finish_relaxed_step_error(
          writer.bounded(),
          region_len,
          max_head_bytes,
          max_headers,
          other,
        );
      }
    }

    while let Some(first) = writer.peek() {
      if first <= b' ' {
        if first == b'\r' {
          match writer.finish_if_empty_line() {
            Ok(finished) => {
              return Ok(Some(ScannedRelaxed {
                finished,
                start_line_end,
              }));
            }
            Err(EmptyLineOutcome::Partial) => break,
            Err(EmptyLineOutcome::BareCr(at)) => return Err(malformed(at, BARE_CR_OR_LF)),
          }
        }
        if first == b'\n' {
          return Err(malformed(writer.pos(), BARE_CR_OR_LF));
        }
        if first == b' ' || first == b'\t' {
          return finish_invalid_relaxed_obs_fold(
            writer.bounded(),
            region_len,
            max_head_bytes,
            writer.pos(),
            writer.written() == 0,
            writer.is_full(),
            max_headers,
          );
        }
      }

      let probe = writer.remaining_capped(RELAXED_SHORT_LINE_CAP);
      if let Some(cr) = scan.find_cr_or_lf(probe) {
        match writer.step_relaxed_short_line(cr, |body| scan.find_byte(body, b':')) {
          RelaxedStep::Ok => continue,
          RelaxedStep::Partial => break,
          RelaxedStep::Bare(offset) => return Err(malformed(offset, BARE_CR_OR_LF)),
          other => {
            return finish_relaxed_step_error(
              writer.bounded(),
              region_len,
              max_head_bytes,
              max_headers,
              other,
            );
          }
        }
      }
      let rem = writer.remaining();
      if probe.len() == rem.len() {
        break;
      }
      let Some(long) = scan_relaxed_long_line_in_region(scan, rem) else {
        break;
      };
      match writer.step_relaxed_resolved(long.cr, long.colon, long.val_start, long.val_len) {
        RelaxedStep::Ok => {}
        RelaxedStep::Partial => break,
        RelaxedStep::Bare(offset) => return Err(malformed(offset, BARE_CR_OR_LF)),
        other => {
          return finish_relaxed_step_error(
            writer.bounded(),
            region_len,
            max_head_bytes,
            max_headers,
            other,
          );
        }
      }
    }

    if region_len >= max_head_bytes {
      Err(H1Error::HeadTooLarge(max_head_bytes))
    } else {
      Ok(None)
    }
  }
}

#[cold]
#[inline(never)]
fn finish_long_head_relaxed<'a, 's, const N: usize>(
  state: FinishLongRelaxed<'a, 's, N>,
) -> Result<Option<ScannedRelaxed<'a, 's, N>>, H1Error> {
  swar::dispatch(state)
}

/// General relaxed head scan fallback for non-fast start lines (other methods,
/// non-ASCII UTF-8 targets, non-`200 OK` status lines, malformed/partial start
/// lines).
fn scan_head_relaxed<'a, 's, const N: usize>(
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> Result<Option<ScannedRelaxed<'a, 's, N>>, H1Error> {
  struct ScanHeadRelaxed<'a, 's, const N: usize> {
    region: &'a [u8],
    storage: &'s mut SpanStorage<N>,
    max_head_bytes: usize,
    max_headers: usize,
  }

  impl<'a, 's, const N: usize> WithScan for ScanHeadRelaxed<'a, 's, N> {
    type Output = Result<Option<ScannedRelaxed<'a, 's, N>>, H1Error>;

    #[cfg_attr(not(debug_assertions), inline(always))]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let region = self.region;
      let storage = self.storage;
      let max_head_bytes = self.max_head_bytes;
      let max_headers = self.max_headers.min(N);
      let bounded = bounded_slice(region, max_head_bytes);

      let start_line_end = match delimit_line_scan(scan, bounded) {
        LineEnd::Crlf { body: [], .. } => {
          return Err(malformed(0, "head begins with an empty line"));
        }
        LineEnd::Crlf { end, .. } => end,
        LineEnd::Partial => {
          return if region.len() >= max_head_bytes {
            Err(H1Error::RequestLineTooLong(max_head_bytes))
          } else {
            Ok(None)
          };
        }
        LineEnd::Bare(at) => return Err(malformed(at, BARE_CR_OR_LF)),
      };

      let mut writer =
        RelaxedSpanWriter::new(storage, region, max_head_bytes, start_line_end, max_headers);

      while let Some(first) = writer.peek() {
        if first <= b' ' {
          if first == b'\r' {
            match writer.finish_if_empty_line() {
              Ok(finished) => {
                return Ok(Some(ScannedRelaxed {
                  finished,
                  start_line_end,
                }));
              }
              Err(EmptyLineOutcome::Partial) => break,
              Err(EmptyLineOutcome::BareCr(at)) => return Err(malformed(at, BARE_CR_OR_LF)),
            }
          }
          if first == b'\n' {
            return Err(malformed(writer.pos(), BARE_CR_OR_LF));
          }
          if first == b' ' || first == b'\t' {
            return finish_invalid_relaxed_obs_fold(
              writer.bounded(),
              region.len(),
              max_head_bytes,
              writer.pos(),
              writer.written() == 0,
              writer.is_full(),
              max_headers,
            );
          }
        }

        let probe = writer.remaining_capped(RELAXED_SHORT_LINE_CAP);
        let Some(cr) = scan.find_cr_or_lf(probe) else {
          if probe.len() == writer.remaining().len() {
            break;
          }
          return finish_long_head_relaxed(FinishLongRelaxed {
            writer,
            region_len: region.len(),
            max_head_bytes,
            max_headers,
            start_line_end,
          });
        };
        match writer.step_relaxed_short_line(cr, |body| scan.find_byte(body, b':')) {
          RelaxedStep::Ok => {}
          RelaxedStep::Partial => break,
          RelaxedStep::Bare(offset) => return Err(malformed(offset, BARE_CR_OR_LF)),
          RelaxedStep::Overflow { next_pos } => {
            return defer_head_error(
              writer.bounded(),
              region.len(),
              max_head_bytes,
              next_pos,
              H1Error::TooManyHeaders(max_headers),
            );
          }
          RelaxedStep::NoColon {
            line_end_at,
            next_pos,
          } => {
            return defer_head_error(
              writer.bounded(),
              region.len(),
              max_head_bytes,
              next_pos,
              malformed(line_end_at, "field line has no colon"),
            );
          }
          RelaxedStep::EmptyName {
            line_start,
            next_pos,
          } => {
            return defer_head_error(
              writer.bounded(),
              region.len(),
              max_head_bytes,
              next_pos,
              malformed(line_start, "empty field name"),
            );
          }
          RelaxedStep::WhitespaceBeforeColon { ws_at, next_pos } => {
            return defer_head_error(
              writer.bounded(),
              region.len(),
              max_head_bytes,
              next_pos,
              malformed(ws_at, "whitespace between the field name and colon"),
            );
          }
        }
      }

      if region.len() >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
  }

  swar::dispatch(ScanHeadRelaxed::<N> {
    region,
    storage,
    max_head_bytes,
    max_headers,
  })
}

/// Byte-level check for `://` with no preceding `/`, matching the scheme split
/// without invoking `core::str` pattern searchers so relaxed request parsing
/// stays link-provably panic-free.
#[inline]
fn has_scheme_delimiter(bytes: &[u8]) -> bool {
  let Some(colon) = swar::find_byte(bytes, b':') else {
    return false;
  };
  let Some((scheme, rest)) = bytes.split_at_checked(colon) else {
    return false;
  };
  rest.starts_with(b"://") && swar::find_byte(scheme, b'/').is_none()
}

/// Classifies a relaxed request-target without full RFC 3986 per-byte syntax
/// validation, checking UTF-8 and non-emptiness.
#[inline]
fn parse_target_relaxed(bytes: &[u8], at: usize) -> Result<Target<'_>, H1Error> {
  let target = as_str(bytes, at, "request-target is not valid UTF-8")?;
  if target.is_empty() {
    return Err(malformed(at, "empty request-target"));
  }
  if bytes.first() == Some(&b'/') {
    return Ok(Target::Origin {
      path_and_query: target,
    });
  }
  if bytes == b"*" {
    return Ok(Target::Asterisk);
  }
  if has_scheme_delimiter(bytes) {
    return Ok(Target::Absolute { uri: target });
  }
  Ok(Target::Authority { host_port: target })
}

/// Parses an already CRLF-delimited request-line body under
/// [`HeadValidation::Relaxed`], skipping per-byte method `tchar` and RFC 3986
/// target checks while preserving single-SP framing and UTF-8 validity.
#[inline]
fn parse_request_line_relaxed(body: &[u8]) -> Result<RequestLine<'_>, H1Error> {
  let (method, after_method) = if let Some(pair) = unchecked::strip_common_method(body) {
    pair
  } else {
    let Some((method_bytes, after_method)) = split_before_sp(body) else {
      return Err(malformed(
        body.len(),
        "request-line has no SP after the method",
      ));
    };
    if method_bytes.is_empty() {
      return Err(malformed(0, "empty method"));
    }
    (
      as_str(method_bytes, 0, "method is not valid UTF-8")?,
      after_method,
    )
  };

  if let Some((path_and_query, version)) = unchecked::match_root_h11_or_h10(after_method) {
    return Ok(RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version,
    });
  }

  let target_at = method.len().saturating_add(1);
  if let Some(target_bytes) = after_method.strip_suffix(b" HTTP/1.1") {
    match unchecked::scan_relaxed_origin_h11(target_bytes) {
      RelaxedOriginH11::Origin(path_and_query) => {
        return Ok(RequestLine {
          method,
          target: Target::Origin { path_and_query },
          version: Version::Http11,
        });
      }
      RelaxedOriginH11::InvalidUtf8(off) => {
        return Err(malformed(
          target_at.saturating_add(off),
          "request-target is not valid UTF-8",
        ));
      }
      RelaxedOriginH11::EmbeddedSp { target, sp } => {
        let version_bytes = after_method.get(sp.saturating_add(1)..).unwrap_or_default();
        let version_at = target_at.saturating_add(sp).saturating_add(1);
        let version = parse_version(version_bytes, version_at)?;
        return Ok(RequestLine {
          method,
          target: Target::Origin {
            path_and_query: target,
          },
          version,
        });
      }
      RelaxedOriginH11::NotOrigin => {}
    }
  }

  let Some((target_bytes, version_bytes)) = split_before_sp(after_method) else {
    return Err(malformed(
      body.len(),
      "request-line has no SP after the request-target",
    ));
  };
  let target = parse_target_relaxed(target_bytes, target_at)?;

  let version_at = target_at
    .saturating_add(target_bytes.len())
    .saturating_add(1);
  let version = parse_version(version_bytes, version_at)?;

  Ok(RequestLine {
    method,
    target,
    version,
  })
}

/// Parses an already CRLF-delimited status-line body under
/// [`HeadValidation::Relaxed`], skipping per-byte reason-phrase CTL checks.
#[inline]
fn parse_status_line_relaxed(body: &[u8]) -> Result<StatusLine<'_>, H1Error> {
  if let Some(reason) = unchecked::match_http11_200_ok_body(body) {
    return Ok(StatusLine {
      version: Version::Http11,
      code: 200,
      reason,
    });
  }

  let (version, after_version, code_at) = if let Some(rest) = body.strip_prefix(b"HTTP/1.1 ") {
    (Version::Http11, rest, 9usize)
  } else if let Some(rest) = body.strip_prefix(b"HTTP/1.0 ") {
    (Version::Http10, rest, 9usize)
  } else {
    let Some((version_bytes, after_version)) = split_before_sp(body) else {
      return Err(malformed(
        body.len(),
        "status-line has no SP after the HTTP-version",
      ));
    };
    let version = parse_version(version_bytes, 0)?;
    (
      version,
      after_version,
      version_bytes.len().saturating_add(1),
    )
  };

  let (code, reason) = parse_code(after_version, code_at)?;

  Ok(StatusLine {
    version,
    code,
    reason,
  })
}

/// Cold fallback for relaxed request heads whose start line did not match the
/// fused SIMD origin-form fast path.
#[cold]
#[inline(never)]
fn parse_request_head_relaxed_slow<'a, 's, const N: usize>(
  skip: usize,
  region: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);
  let Some(scanned) = scan_head_relaxed::<N>(region, storage, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let block = scanned.finished.block();
  let request_line = parse_request_line_relaxed(
    block
      .get(..scanned.start_line_end.saturating_sub(2))
      .unwrap_or_default(),
  )?;

  let consumed = skip.saturating_add(block.len());
  let fields = scanned.finished.commit();
  Ok(Some(ParsedRequestHead {
    consumed,
    request_line,
    fields,
  }))
}

/// Relaxed request-head implementation backing [`parse_request_head_into`].
fn parse_request_head_relaxed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let (skip, region) = skip_leading_empty_lines_capped(input, options.leading_empty_lines)?;
  let max_headers = options.max_headers.min(N);

  match unchecked::parse_stateless_relaxed_request_fused(
    region,
    slots.storage_mut(),
    options.max_head_bytes,
    max_headers,
  ) {
    FusedRelaxedRequest::Done {
      consumed,
      request_line,
      fields,
    } => Ok(Some(ParsedRequestHead {
      consumed: skip.saturating_add(consumed),
      request_line,
      fields,
    })),
    FusedRelaxedRequest::Partial => {
      if region.len() >= options.max_head_bytes {
        Err(H1Error::HeadTooLarge(options.max_head_bytes))
      } else {
        Ok(None)
      }
    }
    FusedRelaxedRequest::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    FusedRelaxedRequest::ObsFold {
      at,
      first,
      overflow,
    } => finish_invalid_relaxed_obs_fold(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      at,
      first,
      overflow,
      max_headers,
    ),
    FusedRelaxedRequest::Overflow { next_pos } => defer_head_error(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      next_pos,
      H1Error::TooManyHeaders(max_headers),
    ),
    FusedRelaxedRequest::NoColon {
      line_end_at,
      next_pos,
    } => defer_head_error(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      next_pos,
      malformed(line_end_at, "field line has no colon"),
    ),
    FusedRelaxedRequest::EmptyName {
      line_start,
      next_pos,
    } => defer_head_error(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      next_pos,
      malformed(line_start, "empty field name"),
    ),
    FusedRelaxedRequest::WhitespaceBeforeColon { ws_at, next_pos } => defer_head_error(
      bounded_slice(region, options.max_head_bytes),
      region.len(),
      options.max_head_bytes,
      next_pos,
      malformed(ws_at, "whitespace between the field name and colon"),
    ),
    FusedRelaxedRequest::Fallback(storage) => {
      parse_request_head_relaxed_slow(skip, region, storage, options)
    }
  }
}

/// Cold fallback for relaxed response heads whose status line is not
/// `HTTP/1.1 200 OK`.
#[cold]
#[inline(never)]
fn parse_response_head_relaxed_slow<'a, 's, const N: usize>(
  input: &'a [u8],
  storage: &'s mut SpanStorage<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);
  let Some(scanned) = scan_head_relaxed::<N>(input, storage, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let block = scanned.finished.block();
  let status_line = parse_status_line_relaxed(
    block
      .get(..scanned.start_line_end.saturating_sub(2))
      .unwrap_or_default(),
  )?;

  let consumed = block.len();
  let fields = scanned.finished.commit();
  Ok(Some(ParsedResponseHead {
    consumed,
    status_line,
    fields,
  }))
}

/// Relaxed response-head implementation backing [`parse_response_head_into`].
fn parse_response_head_relaxed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);

  match unchecked::parse_stateless_relaxed_response_fused(
    input,
    slots.storage_mut(),
    options.max_head_bytes,
    max_headers,
  ) {
    FusedRelaxedResponse::Done {
      consumed,
      status_line,
      fields,
    } => Ok(Some(ParsedResponseHead {
      consumed,
      status_line,
      fields,
    })),
    FusedRelaxedResponse::Partial => {
      if input.len() >= options.max_head_bytes {
        Err(H1Error::HeadTooLarge(options.max_head_bytes))
      } else {
        Ok(None)
      }
    }
    FusedRelaxedResponse::BareCrLf(at) => Err(malformed(at, BARE_CR_OR_LF)),
    FusedRelaxedResponse::ObsFold {
      at,
      first,
      overflow,
    } => finish_invalid_relaxed_obs_fold(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      at,
      first,
      overflow,
      max_headers,
    ),
    FusedRelaxedResponse::Overflow { next_pos } => defer_head_error(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      next_pos,
      H1Error::TooManyHeaders(max_headers),
    ),
    FusedRelaxedResponse::NoColon {
      line_end_at,
      next_pos,
    } => defer_head_error(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      next_pos,
      malformed(line_end_at, "field line has no colon"),
    ),
    FusedRelaxedResponse::EmptyName {
      line_start,
      next_pos,
    } => defer_head_error(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      next_pos,
      malformed(line_start, "empty field name"),
    ),
    FusedRelaxedResponse::WhitespaceBeforeColon { ws_at, next_pos } => defer_head_error(
      bounded_slice(input, options.max_head_bytes),
      input.len(),
      options.max_head_bytes,
      next_pos,
      malformed(ws_at, "whitespace between the field name and colon"),
    ),
    FusedRelaxedResponse::Fallback(storage) => {
      parse_response_head_relaxed_slow(input, storage, options)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::debug_probe::{Rendered, assert_withholds_all};

  #[test]
  fn header_slots_lifecycle_and_reuse_across_requests() {
    let mut slots = HeaderSlots::<8>::new();
    assert_eq!(slots.capacity(), 8);
    assert_eq!(slots.len(), 0);
    assert!(slots.is_empty());

    let req1 = b"GET /one HTTP/1.1\r\nHost: a.example\r\nX-A: 1\r\nX-B: 2\r\n\r\nbody";
    {
      let head = parse_request_head_into(req1, &mut slots, ParseOptions::strict())
        .unwrap()
        .unwrap();
      assert_eq!(head.consumed(), req1.len() - 4);
      assert_eq!(head.request_line().method, "GET");
      assert_eq!(
        head.request_line().target,
        Target::Origin {
          path_and_query: "/one"
        }
      );
      assert_eq!(head.request_line().version, Version::Http11);
      assert_eq!(head.header_count(), 3);
      assert_eq!(head.get(0).unwrap().name(), Some("Host"));
      assert_eq!(head.get(0).unwrap().name_bytes(), b"Host");
      assert_eq!(head.get(0).unwrap().value(), b"a.example");
      assert_eq!(head.get(2).unwrap().name(), Some("X-B"));
      assert_eq!(head.get(2).unwrap().value(), b"2");
      assert_eq!(head.get(3), None);
      assert_eq!(head.header("HOST"), Some(b"a.example".as_slice()));
      assert_eq!(head.header("missing"), None);

      // ExactSizeIterator and DoubleEndedIterator parity.
      let mut iter = head.headers();
      assert_eq!(iter.len(), 3);
      assert_eq!(iter.next_back().unwrap().name_bytes(), b"X-B");
      assert_eq!(iter.len(), 2);
      assert_eq!(iter.next().unwrap().name_bytes(), b"Host");
      assert_eq!(iter.next().unwrap().name_bytes(), b"X-A");
      assert_eq!(iter.next(), None);
      assert_eq!(iter.next_back(), None);
    }
    assert_eq!(slots.len(), 3);
    assert!(!slots.is_empty());

    // Reusing the same slots buffer without calling `clear()` replaces contents.
    let req2 = b"POST /two HTTP/1.1\r\nHost: b.example\r\n\r\n";
    {
      let head = parse_request_head_into(req2, &mut slots, ParseOptions::strict())
        .unwrap()
        .unwrap();
      assert_eq!(head.header_count(), 1);
      assert_eq!(head.get(0).unwrap().value(), b"b.example");
      assert_eq!(head.get(1), None);
    }
    assert_eq!(slots.len(), 1);

    // Explicit clear resets to empty in O(1).
    slots.clear();
    assert!(slots.is_empty());
    assert_eq!(slots.len(), 0);
  }

  #[test]
  fn slots_are_transactional_on_partial_and_error() {
    let mut slots = HeaderSlots::<8>::new();
    let ok = b"GET / HTTP/1.1\r\nHost: a.example\r\nX-A: 1\r\n\r\n";
    let _ = parse_request_head_into(ok, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_eq!(slots.len(), 2);

    // Partial request that parsed one header line still leaves `slots` empty.
    let partial = b"GET / HTTP/1.1\r\nHost: partial\r\nX-Next: val";
    assert!(
      parse_request_head_into(partial, &mut slots, ParseOptions::strict())
        .unwrap()
        .is_none()
    );
    assert!(slots.is_empty());

    // Populate again, then trigger semantic error (missing Host on HTTP/1.1).
    let _ = parse_request_head_into(ok, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_eq!(slots.len(), 2);
    let no_host = b"GET / HTTP/1.1\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
    assert!(parse_request_head_into(no_host, &mut slots, ParseOptions::strict()).is_err());
    assert!(slots.is_empty());

    // Populate again, then trigger relaxed partial & error paths.
    let _ = parse_request_head_into(ok, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(slots.len(), 2);
    assert!(
      parse_request_head_into(partial, &mut slots, ParseOptions::relaxed())
        .unwrap()
        .is_none()
    );
    assert!(slots.is_empty());

    let _ = parse_response_head_into(
      b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
      &mut slots,
      ParseOptions::strict(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(slots.len(), 1);
    assert!(
      parse_response_head_into(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        &mut slots,
        ParseOptions::strict(),
      )
      .is_err()
    );
    assert!(slots.is_empty());
  }

  #[test]
  fn parse_options_defaults_builders_and_clamping() {
    let strict = ParseOptions::default();
    assert_eq!(strict, ParseOptions::strict());
    assert_eq!(strict.validation(), HeadValidation::Strict);
    assert_eq!(strict.max_head_bytes(), MAX_HEAD_BYTES);
    assert_eq!(strict.max_headers(), MAX_HEADERS);
    assert_eq!(strict.leading_empty_lines(), MAX_LEADING_EMPTY_LINES);
    assert_eq!(strict.response_context(), ResponseContext::Ordinary);

    let relaxed = ParseOptions::relaxed();
    assert_eq!(relaxed.validation(), HeadValidation::Relaxed);
    assert_eq!(relaxed.max_head_bytes(), MAX_HEAD_BYTES);
    assert_eq!(relaxed.response_context(), ResponseContext::Ordinary);

    let custom = ParseOptions::strict()
      .with_validation(HeadValidation::Relaxed)
      .with_max_head_bytes(usize::MAX)
      .with_max_headers(12)
      .with_leading_empty_lines(0)
      .with_response_context(ResponseContext::Connect);
    assert_eq!(custom.validation(), HeadValidation::Relaxed);
    assert_eq!(custom.max_head_bytes(), MAX_SLOT_HEAD_BYTES);
    assert_eq!(custom.max_headers(), 12);
    assert_eq!(custom.leading_empty_lines(), 0);
    assert_eq!(custom.response_context(), ResponseContext::Connect);
  }

  #[test]
  fn slot_overflow_and_zero_capacity_enforce_effective_cap() {
    // Slot capacity N=2 tighter than options.max_headers=64.
    let mut small = HeaderSlots::<2>::new();
    let two = b"GET / HTTP/1.1\r\nHost: h\r\nX-1: a\r\n\r\n";
    let three = b"GET / HTTP/1.1\r\nHost: h\r\nX-1: a\r\nX-2: b\r\n\r\n";
    assert_eq!(
      parse_request_head_into(two, &mut small, ParseOptions::strict())
        .unwrap()
        .unwrap()
        .header_count(),
      2
    );
    assert_eq!(
      parse_request_head_into(three, &mut small, ParseOptions::strict()).unwrap_err(),
      H1Error::TooManyHeaders(2)
    );
    assert!(small.is_empty());
    assert_eq!(
      parse_request_head_into(three, &mut small, ParseOptions::relaxed()).unwrap_err(),
      H1Error::TooManyHeaders(2)
    );
    assert!(small.is_empty());

    // options.max_headers=1 tighter than slot capacity N=8.
    let mut wide = HeaderSlots::<8>::new();
    let opts = ParseOptions::strict().with_max_headers(1);
    assert_eq!(
      parse_request_head_into(two, &mut wide, opts).unwrap_err(),
      H1Error::TooManyHeaders(1)
    );

    // Zero-slot capacity accepts headerless HTTP/1.0 requests and responses,
    // and refuses any single header line.
    let mut zero = HeaderSlots::<0>::new();
    assert_eq!(
      parse_request_head_into(b"GET / HTTP/1.0\r\n\r\n", &mut zero, ParseOptions::strict())
        .unwrap()
        .unwrap()
        .header_count(),
      0
    );
    assert_eq!(
      parse_response_head_into(
        b"HTTP/1.1 204 No Content\r\n\r\n",
        &mut zero,
        ParseOptions::strict(),
      )
      .unwrap()
      .unwrap()
      .header_count(),
      0
    );
    assert_eq!(
      parse_request_head_into(
        b"GET / HTTP/1.0\r\nHost: h\r\n\r\n",
        &mut zero,
        ParseOptions::strict(),
      )
      .unwrap_err(),
      H1Error::TooManyHeaders(0)
    );
  }

  #[test]
  fn max_head_bytes_boundary_and_zero_limit() {
    let mut slots = HeaderSlots::<8>::new();
    let head = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    assert_eq!(head.len(), 27);

    // Exact boundary succeeds; one byte tighter fails with HeadTooLarge.
    let exact = ParseOptions::strict().with_max_head_bytes(27);
    assert_eq!(
      parse_request_head_into(head, &mut slots, exact)
        .unwrap()
        .unwrap()
        .consumed(),
      27
    );
    let tight = ParseOptions::strict().with_max_head_bytes(26);
    assert_eq!(
      parse_request_head_into(head, &mut slots, tight).unwrap_err(),
      H1Error::HeadTooLarge(26)
    );
    assert_eq!(
      parse_request_head_into(
        head,
        &mut slots,
        tight.with_validation(HeadValidation::Relaxed)
      )
      .unwrap_err(),
      H1Error::HeadTooLarge(26)
    );

    // Zero byte limit refuses even an empty buffer.
    let zero = ParseOptions::strict().with_max_head_bytes(0);
    assert_eq!(
      parse_request_head_into(b"", &mut slots, zero).unwrap_err(),
      H1Error::RequestLineTooLong(0)
    );
    assert_eq!(
      parse_response_head_into(
        b"",
        &mut slots,
        zero.with_validation(HeadValidation::Relaxed)
      )
      .unwrap_err(),
      H1Error::RequestLineTooLong(0)
    );
  }

  #[test]
  fn leading_empty_lines_apply_to_requests_only() {
    let mut slots = HeaderSlots::<8>::new();
    let req = b"\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n";
    let parsed = parse_request_head_into(req, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_eq!(parsed.consumed(), req.len());

    // Disabling leading empty lines refuses the same request.
    assert!(
      parse_request_head_into(
        req,
        &mut slots,
        ParseOptions::strict().with_leading_empty_lines(0),
      )
      .is_err()
    );

    // Responses never skip leading empty lines regardless of option value.
    let resp = b"\r\nHTTP/1.1 200 OK\r\n\r\n";
    assert!(parse_response_head_into(resp, &mut slots, ParseOptions::strict()).is_err());
    assert!(parse_response_head_into(resp, &mut slots, ParseOptions::relaxed()).is_err());
  }

  #[test]
  fn strict_vs_relaxed_differences_and_shared_framing_guards() {
    let mut slots = HeaderSlots::<8>::new();

    // Cases Strict rejects but Relaxed accepts.
    let relaxed_only_requests: &[&[u8]] = &[
      b"GET / HTTP/1.1\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
      b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: h\r\nBad{}Name: val\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: h\r\nX-Raw: a\x00b\r\n\r\n",
      b"GET /a#frag HTTP/1.1\r\nHost: h\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: h\r\nX-\xff: ok\r\n\r\n",
    ];
    for &sample in relaxed_only_requests {
      assert!(
        parse_request_head_into(sample, &mut slots, ParseOptions::strict()).is_err(),
        "strict must reject {sample:?}"
      );
      let head = parse_request_head_into(sample, &mut slots, ParseOptions::relaxed())
        .unwrap()
        .unwrap();
      assert_eq!(head.consumed(), sample.len());
    }

    // Non-UTF-8 header name in Relaxed yields `name() == None` while preserving
    // `name_bytes()` and iteration over every field.
    let non_utf8_name = b"GET / HTTP/1.1\r\nX-\xff: val\r\nX-After: ok\r\n\r\n";
    let head = parse_request_head_into(non_utf8_name, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(head.header_count(), 2);
    assert_eq!(head.get(0).unwrap().name_bytes(), b"X-\xff");
    assert_eq!(head.get(0).unwrap().name(), None);
    assert_eq!(head.get(0).unwrap().value(), b"val");
    assert_eq!(head.header("x-after"), Some(b"ok".as_slice()));

    // Framing violations rejected by BOTH Strict and Relaxed.
    let always_rejected: &[&[u8]] = &[
      b"GET / HTTP/1.1\nHost: h\r\n\r\n",
      b"GET / HTTP/1.1\rHost: h\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: h\nX: y\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",
      b"GET / HTTP/1.1\r\n Host: h\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost : h\r\n\r\n",
      b"GET / HTTP/1.1\r\n: val\r\n\r\n",
      b"GET / HTTP/1.1\r\nNoColon\r\n\r\n",
      b"GET / HTTP/2.0\r\nHost: h\r\n\r\n",
    ];
    for &sample in always_rejected {
      assert!(
        parse_request_head_into(sample, &mut slots, ParseOptions::strict()).is_err(),
        "strict must reject {sample:?}"
      );
      assert!(
        parse_request_head_into(sample, &mut slots, ParseOptions::relaxed()).is_err(),
        "relaxed must reject {sample:?}"
      );
    }

    // Response: CTL in reason-phrase and CL+TE are skipped in Relaxed, rejected
    // in Strict.
    let resp_ctl = b"HTTP/1.1 200 Bad\x00Reason\r\n\r\n";
    assert!(parse_response_head_into(resp_ctl, &mut slots, ParseOptions::strict()).is_err());
    let parsed_resp = parse_response_head_into(resp_ctl, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(parsed_resp.status_line().code, 200);
    assert_eq!(parsed_resp.status_line().reason, b"Bad\x00Reason");
  }

  #[test]
  fn header_all_handles_repeated_headers_case_insensitively() {
    let mut slots = HeaderSlots::<8>::new();
    let req = b"GET / HTTP/1.1\r\nHost: h\r\nX-Tag: one\r\nOther: x\r\nx-tag: \ttwo \r\n\r\n";
    let head = parse_request_head_into(req, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    let mut all = head.header_all("X-TAG");
    assert_eq!(all.next(), Some(b"one".as_slice()));
    assert_eq!(all.next(), Some(b"two".as_slice()));
    assert_eq!(all.next(), None);
    assert_eq!(head.header("x-tag"), Some(b"one".as_slice()));
  }

  #[test]
  fn debug_implementations_redact_sensitive_head_bytes() {
    const REQUEST: &[u8] = b"GET /PATH-MARKER HTTP/1.1\r\nHost: HOST-MARKER.example\r\nAuthorization: Bearer SECRET-MARKER\r\n\r\n";
    const RESPONSE: &[u8] =
      b"HTTP/1.1 401 REASON-MARKER\r\nSet-Cookie: session=COOKIE-MARKER\r\n\r\n";

    let mut slots = HeaderSlots::<8>::new();
    let req = parse_request_head_into(REQUEST, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_withholds_all(
      &req,
      REQUEST,
      &["PATH-MARKER", "HOST-MARKER", "SECRET-MARKER"],
    );
    assert_withholds_all(
      &req.headers(),
      REQUEST,
      &["PATH-MARKER", "HOST-MARKER", "SECRET-MARKER"],
    );
    let auth = req.get(1).unwrap();
    assert_withholds_all(&auth, REQUEST, &["SECRET-MARKER"]);

    let mut resp_slots = HeaderSlots::<8>::new();
    let resp = parse_response_head_into(RESPONSE, &mut resp_slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_withholds_all(&resp, RESPONSE, &["REASON-MARKER", "COOKIE-MARKER"]);
    assert_withholds_all(
      &resp.headers(),
      RESPONSE,
      &["REASON-MARKER", "COOKIE-MARKER"],
    );
    assert_eq!(
      Rendered::debug(&resp_slots).as_str(),
      "HeaderSlots { len: 1, capacity: 8, .. }"
    );
  }

  #[test]
  fn start_line_fast_paths_borrow_from_input_buffer() {
    fn assert_subslice(outer: &[u8], inner: &[u8]) {
      let outer_range = outer.as_ptr_range();
      let inner_range = inner.as_ptr_range();
      assert!(
        inner_range.start.addr() >= outer_range.start.addr()
          && inner_range.end.addr() <= outer_range.end.addr(),
        "subslice [{:#x}..{:#x}] outside input [{:#x}..{:#x}]",
        inner_range.start.addr(),
        inner_range.end.addr(),
        outer_range.start.addr(),
        outer_range.end.addr(),
      );
    }

    let mut slots = HeaderSlots::<8>::new();
    for mode in [ParseOptions::strict(), ParseOptions::relaxed()] {
      for req in [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
        b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n",
        b"POST /api/v1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"PUT /item HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"DELETE /item HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"OPTIONS / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"PATCH /item HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
      ] {
        // Copy onto the stack in a fresh array so the buffer cannot alias
        // static string literals.
        let mut owned = [0u8; 96];
        owned[..req.len()].copy_from_slice(req);
        let input = &owned[..req.len()];
        let head = parse_request_head_into(input, &mut slots, mode)
          .unwrap()
          .unwrap();
        let line = head.request_line();
        assert_subslice(input, line.method.as_bytes());
        match line.target {
          Target::Origin { path_and_query } => assert_subslice(input, path_and_query.as_bytes()),
          Target::Authority { host_port } => assert_subslice(input, host_port.as_bytes()),
          Target::Absolute { uri } => assert_subslice(input, uri.as_bytes()),
          Target::Asterisk => {}
        }
      }

      let raw_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
      let mut owned_resp = [0u8; 64];
      owned_resp[..raw_resp.len()].copy_from_slice(raw_resp);
      let resp_input = &owned_resp[..raw_resp.len()];
      let resp = parse_response_head_into(resp_input, &mut slots, mode)
        .unwrap()
        .unwrap();
      assert_subslice(resp_input, resp.status_line().reason);
    }
  }

  #[test]
  fn fast_start_line_and_relaxed_loop_preserve_edge_precedence() {
    let mut slots = HeaderSlots::<8>::new();

    // `max_head_bytes` boundaries across the 16-byte `GET / HTTP/1.1\r\n` and
    // 17-byte `HTTP/1.1 200 OK\r\n` literal fast paths.
    let min_req = b"GET / HTTP/1.1\r\n\r\n";
    let min_resp = b"HTTP/1.1 200 OK\r\n\r\n";
    for mode in [ParseOptions::strict(), ParseOptions::relaxed()] {
      assert_eq!(
        parse_request_head_into(min_req, &mut slots, mode.with_max_head_bytes(15)).unwrap_err(),
        H1Error::RequestLineTooLong(15)
      );
      assert_eq!(
        parse_request_head_into(min_req, &mut slots, mode.with_max_head_bytes(16)).unwrap_err(),
        H1Error::HeadTooLarge(16)
      );
      assert_eq!(
        parse_request_head_into(min_req, &mut slots, mode.with_max_head_bytes(17)).unwrap_err(),
        H1Error::HeadTooLarge(17)
      );
      assert_eq!(
        parse_response_head_into(min_resp, &mut slots, mode.with_max_head_bytes(16)).unwrap_err(),
        H1Error::RequestLineTooLong(16)
      );
      assert_eq!(
        parse_response_head_into(min_resp, &mut slots, mode.with_max_head_bytes(17)).unwrap_err(),
        H1Error::HeadTooLarge(17)
      );
      assert_eq!(
        parse_response_head_into(min_resp, &mut slots, mode.with_max_head_bytes(18)).unwrap_err(),
        H1Error::HeadTooLarge(18)
      );
      assert_eq!(
        parse_response_head_into(min_resp, &mut slots, mode.with_max_head_bytes(19))
          .unwrap()
          .unwrap()
          .consumed(),
        19
      );
    }

    // Relaxed request-line fast-path fallbacks: UTF-8 origin targets, double-SP,
    // and invalid UTF-8 exact offsets.
    let utf8_ok = b"GET /0123456789abcdef\xC3\xA9 HTTP/1.1\r\nHost: h\r\n\r\n";
    let parsed_utf8 = parse_request_head_into(utf8_ok, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(
      parsed_utf8.request_line().target,
      Target::Origin {
        path_and_query: "/0123456789abcdef\u{00E9}"
      }
    );

    let bad_utf8 = b"GET /0123456789\xff /b HTTP/1.1\r\nHost: h\r\n\r\n";
    assert!(matches!(
      parse_request_head_into(bad_utf8, &mut slots, ParseOptions::relaxed()),
      Err(H1Error::Malformed(detail)) if detail.at() == 15
    ));

    for bad_req in [
      b"GET /a /b HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
      b"GET /0123456789\xC3\xA9 /b HTTP/1.1\r\nHost: h\r\n\r\n",
      b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n",
      b"GET /bad\xff HTTP/1.1\r\nHost: h\r\n\r\n",
    ] {
      assert!(
        parse_request_head_into(bad_req, &mut slots, ParseOptions::relaxed()).is_err(),
        "relaxed must reject {bad_req:?}"
      );
    }

    // Relaxed long field names and values crossing the 256-byte short-line cap:
    // valid long value, valid long name, no-colon, bare LF, and split CRLF at 255/256.
    let mut long_val_req = [b'v'; 384];
    long_val_req[..22].copy_from_slice(b"GET / HTTP/1.1\r\nX-Big:");
    long_val_req[22] = b' ';
    long_val_req[350..354].copy_from_slice(b"\r\n\r\n");
    let parsed_lv =
      parse_request_head_into(&long_val_req[..354], &mut slots, ParseOptions::relaxed())
        .unwrap()
        .unwrap();
    assert_eq!(parsed_lv.header_count(), 1);
    assert_eq!(parsed_lv.get(0).unwrap().name_bytes(), b"X-Big");
    assert_eq!(parsed_lv.get(0).unwrap().value().len(), 327);

    let mut long_name_req = [b'X'; 384];
    long_name_req[..16].copy_from_slice(b"GET / HTTP/1.1\r\n");
    long_name_req[340..349].copy_from_slice(b": val\r\n\r\n");
    let parsed_long =
      parse_request_head_into(&long_name_req[..349], &mut slots, ParseOptions::relaxed())
        .unwrap()
        .unwrap();
    assert_eq!(parsed_long.header_count(), 1);
    assert_eq!(parsed_long.get(0).unwrap().name_bytes().len(), 324);
    assert_eq!(parsed_long.get(0).unwrap().value(), b"val");

    let mut long_no_colon = [b'X'; 384];
    long_no_colon[..16].copy_from_slice(b"GET / HTTP/1.1\r\n");
    long_no_colon[340..344].copy_from_slice(b"\r\n\r\n");
    assert!(matches!(
      parse_request_head_into(&long_no_colon[..344], &mut slots, ParseOptions::relaxed()),
      Err(H1Error::Malformed(detail)) if detail.at() == 340
    ));

    // CRLF straddling the exact 255/256 short-line boundary (`\r` at 255, `\n` at 256).
    let mut straddle = [b'a'; 300];
    straddle[..16].copy_from_slice(b"GET / HTTP/1.1\r\n");
    straddle[20] = b':';
    straddle[21] = b' ';
    straddle[16 + 255] = b'\r';
    straddle[16 + 256] = b'\n';
    straddle[16 + 257] = b'\r';
    straddle[16 + 258] = b'\n';
    let parsed_straddle =
      parse_request_head_into(&straddle[..16 + 259], &mut slots, ParseOptions::relaxed())
        .unwrap()
        .unwrap();
    assert_eq!(parsed_straddle.header_count(), 1);
    assert_eq!(parsed_straddle.get(0).unwrap().name_bytes(), b"aaaa");
    assert_eq!(parsed_straddle.get(0).unwrap().value().len(), 249);
    // Truncating after the `\r` at offset 255 stays Partial (`Ok(None)`).
    assert!(
      parse_request_head_into(&straddle[..16 + 256], &mut slots, ParseOptions::relaxed())
        .unwrap()
        .is_none()
    );

    // Relaxed header names beginning with a non-CRLF/non-OWS byte <= 0x20
    // (e.g. NUL) still parse as field lines without tripping the fast `<= ' '`
    // check.
    let nul_name = b"GET / HTTP/1.1\r\n\x00x: val\r\n\r\n";
    let parsed = parse_request_head_into(nul_name, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(parsed.header_count(), 1);
    assert_eq!(parsed.get(0).unwrap().name_bytes(), b"\x00x");
    assert_eq!(parsed.get(0).unwrap().value(), b"val");

    // Relaxed obs-fold at `max_headers` capacity: bare LF outranks
    // `TooManyHeaders`, which outranks obs-fold, and partial stays `Ok(None)`.
    let mut one_slot = HeaderSlots::<1>::new();
    let overflow_obs = b"GET / HTTP/1.1\r\nHost: h\r\n fold: v\r\n\r\n";
    assert_eq!(
      parse_request_head_into(overflow_obs, &mut one_slot, ParseOptions::relaxed()).unwrap_err(),
      H1Error::TooManyHeaders(1)
    );
    let partial_obs = b"GET / HTTP/1.1\r\nHost: h\r\n fold: v";
    assert!(
      parse_request_head_into(partial_obs, &mut one_slot, ParseOptions::relaxed())
        .unwrap()
        .is_none()
    );
    let bare_lf_obs = b"GET / HTTP/1.1\r\nHost: h\r\n fold: v\n\r\n";
    assert!(matches!(
      parse_request_head_into(bare_lf_obs, &mut one_slot, ParseOptions::relaxed()),
      Err(H1Error::Malformed(_))
    ));
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc", feature = "no-atomic")))]
mod heap_tests {
  use super::*;

  #[test]
  fn parses_head_at_u16_max_boundary_without_truncation() {
    // Build a valid request head of exact length `u16::MAX` (65,535 bytes) with
    // a trailing header at the far end of the buffer.
    const PREFIX: &[u8] = b"GET /big HTTP/1.1\r\nHost: h\r\nX-Pad: ";
    const SUFFIX: &[u8] = b"\r\nX-Tail: end-value\r\n\r\n";
    let pad_len = MAX_SLOT_HEAD_BYTES - PREFIX.len() - SUFFIX.len();
    let mut buf = std::vec::Vec::with_capacity(MAX_SLOT_HEAD_BYTES);
    buf.extend_from_slice(PREFIX);
    buf.resize(PREFIX.len() + pad_len, b'a');
    buf.extend_from_slice(SUFFIX);
    assert_eq!(buf.len(), MAX_SLOT_HEAD_BYTES);

    let mut slots = HeaderSlots::<8>::new();
    let opts = ParseOptions::strict().with_max_head_bytes(MAX_SLOT_HEAD_BYTES);
    let head = parse_request_head_into(&buf, &mut slots, opts)
      .unwrap()
      .unwrap();
    assert_eq!(head.consumed(), MAX_SLOT_HEAD_BYTES);
    assert_eq!(head.header_count(), 3);
    assert_eq!(head.header("x-tail"), Some(b"end-value".as_slice()));
    assert_eq!(head.get(1).unwrap().value().len(), pad_len);

    // One byte longer exceeds the clamped `u16::MAX` cap.
    let mut too_big = std::vec::Vec::with_capacity(MAX_SLOT_HEAD_BYTES + 1);
    too_big.extend_from_slice(PREFIX);
    too_big.resize(PREFIX.len() + pad_len + 1, b'a');
    too_big.extend_from_slice(SUFFIX);
    assert_eq!(
      parse_request_head_into(&too_big, &mut slots, opts).unwrap_err(),
      H1Error::HeadTooLarge(MAX_SLOT_HEAD_BYTES)
    );
  }

  #[test]
  fn long_ows_values_trim_accurately_in_strict_and_relaxed() {
    let mut slots = HeaderSlots::<8>::new();
    for opts in [ParseOptions::strict(), ParseOptions::relaxed()] {
      // 1. All-OWS 4,096-byte value trims to empty.
      let mut all_ows = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Blank:"[..]);
      all_ows.resize(all_ows.len() + 4096, b' ');
      all_ows.extend_from_slice(b"\r\n\r\n");
      let head = parse_request_head_into(&all_ows, &mut slots, opts)
        .unwrap()
        .unwrap();
      assert_eq!(head.header("x-blank"), Some(b"".as_slice()));

      // 2. Leading 4,096-byte OWS before value.
      let mut lead_ows = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Lead:"[..]);
      lead_ows.resize(lead_ows.len() + 4096, b'\t');
      lead_ows.extend_from_slice(b"tok\r\n\r\n");
      let head = parse_request_head_into(&lead_ows, &mut slots, opts)
        .unwrap()
        .unwrap();
      assert_eq!(head.header("x-lead"), Some(b"tok".as_slice()));

      // 3. Trailing 4,096-byte OWS after value.
      let mut trail_ows = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Trail: tok"[..]);
      trail_ows.resize(trail_ows.len() + 4096, b' ');
      trail_ows.extend_from_slice(b"\r\n\r\n");
      let head = parse_request_head_into(&trail_ows, &mut slots, opts)
        .unwrap()
        .unwrap();
      assert_eq!(head.header("x-trail"), Some(b"tok".as_slice()));

      // 4. Interior 1,024-byte OWS preserved while trailing 1,024-byte OWS trimmed.
      let mut mid_ows = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Mid: a"[..]);
      mid_ows.resize(mid_ows.len() + 1024, b' ');
      mid_ows.push(b'b');
      mid_ows.resize(mid_ows.len() + 1024, b' ');
      mid_ows.extend_from_slice(b"\r\n\r\n");
      let head = parse_request_head_into(&mid_ows, &mut slots, opts)
        .unwrap()
        .unwrap();
      let mid_val = head.header("x-mid").unwrap();
      assert_eq!(mid_val.len(), 1026);
      assert_eq!(mid_val.first(), Some(&b'a'));
      assert_eq!(mid_val.last(), Some(&b'b'));

      // 5. Long trailing OWS ending with lone CR stays Partial (`Ok(None)`), and
      //    bare LF reports Malformed at exact offset.
      let partial_end = trail_ows.len() - 3; // includes trailing `\r`
      assert!(
        parse_request_head_into(&trail_ows[..partial_end], &mut slots, opts)
          .unwrap()
          .is_none()
      );
      let mut bare_lf = trail_ows;
      let lf_at = bare_lf.len() - 4;
      bare_lf[lf_at] = b'\n';
      assert!(matches!(
        parse_request_head_into(&bare_lf, &mut slots, opts),
        Err(H1Error::Malformed(detail)) if detail.at() == lf_at
      ));
    }
  }

  #[test]
  fn long_strict_value_and_name_errors_preserve_precedence() {
    let mut slots = HeaderSlots::<8>::new();

    // 1. Strict mode still rejects a CTL/DEL byte immediately after a long OWS
    //    run at its exact byte offset, preserves `Ok(None)` when the
    //    terminating empty line is missing, lets a subsequent bare LF take
    //    precedence, and enforces `HeadTooLarge` at cap across all four strict
    //    callers.
    let mut del_after_ows = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Bad: a"[..]);
    del_after_ows.resize(del_after_ows.len() + 4096, b' ');
    let del_at = del_after_ows.len();
    del_after_ows.push(0x7F);
    del_after_ows.extend_from_slice(b"\r\n");

    // Missing terminating empty line -> Ok(None) (partial takes precedence).
    assert!(
      parse_request_head_into(&del_after_ows, &mut slots, ParseOptions::strict())
        .unwrap()
        .is_none()
    );
    assert!(
      crate::head::scan::scan_head_from_buffer(&del_after_ows)
        .unwrap()
        .is_none()
    );

    // Subsequent bare LF after DEL on the same line takes precedence over DEL.
    let mut bare_after_del = del_after_ows.clone();
    let tail_lf_at = bare_after_del.len() - 2;
    bare_after_del[tail_lf_at] = b'\n';
    assert!(matches!(
      parse_request_head_into(&bare_after_del, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.at() == tail_lf_at
    ));
    assert!(matches!(
      crate::head::scan::scan_head_from_buffer(&bare_after_del),
      Err(H1Error::Malformed(detail)) if detail.at() == tail_lf_at
    ));

    // Complete head -> deferred DEL diagnostic at exact offset.
    let mut complete_del = del_after_ows;
    complete_del.extend_from_slice(b"\r\n");
    assert!(matches!(
      parse_request_head_into(&complete_del, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.at() == del_at
    ));
    assert!(matches!(
      crate::head::scan::scan_head_from_buffer(&complete_del),
      Err(H1Error::Malformed(detail)) if detail.at() == del_at
    ));
    assert!(matches!(
      crate::head::scan::scan_head(&complete_del),
      Err(H1Error::Malformed(detail)) if detail.at() == del_at
    ));

    // Stateless chunk trailers: same exact DEL / partial / bare-LF precedence.
    let mut tr_del = std::vec::Vec::from(&b"X-Bad: a"[..]);
    tr_del.resize(tr_del.len() + 4096, b' ');
    let tr_del_at = tr_del.len();
    tr_del.push(0x7F);
    tr_del.extend_from_slice(b"\r\n");
    assert!(
      crate::parse_chunk_trailers_into(&tr_del, &mut slots)
        .unwrap()
        .is_none()
    );
    let mut tr_complete = tr_del;
    tr_complete.extend_from_slice(b"\r\n");
    assert!(matches!(
      crate::parse_chunk_trailers_into(&tr_complete, &mut slots),
      Err(H1Error::Malformed(detail)) if detail.at() == tr_del_at
    ));

    // 2. Long strict field-name errors (4,096 tchar prefix + space-before-colon
    //    / non-token / no-colon / bare-LF) preserve exact diagnostic precedence.
    let mut long_ws_colon = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\n"[..]);
    long_ws_colon.resize(long_ws_colon.len() + 4096, b'a');
    let ws_at = long_ws_colon.len();
    long_ws_colon.extend_from_slice(b" : v\r\n\r\n");
    assert!(matches!(
      parse_request_head_into(&long_ws_colon, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.at() == ws_at
    ));

    let mut long_non_token = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\n"[..]);
    long_non_token.resize(long_non_token.len() + 4096, b'a');
    let bad_tok_at = long_non_token.len();
    long_non_token.extend_from_slice(b"(x: v\r\n\r\n");
    assert!(matches!(
      parse_request_head_into(&long_non_token, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.at() == bad_tok_at
    ));

    let mut long_no_colon = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\n"[..]);
    long_no_colon.resize(long_no_colon.len() + 4096, b'a');
    let eol_at = long_no_colon.len();
    long_no_colon.extend_from_slice(b"\r\n\r\n");
    assert!(matches!(
      parse_request_head_into(&long_no_colon, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.at() == eol_at
    ));
  }
}
