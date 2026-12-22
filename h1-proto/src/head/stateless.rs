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
//!
//! Because both entry points are stateless and carry no watermark across
//! calls, **each call starts scanning at byte 0** of `input`. Feeding an
//! arriving head one byte at a time therefore rescans the prefix quadratically
//! up to `options.max_head_bytes()`; callers accumulating from a socket should
//! call again only once the end of the head (`\r\n\r\n`) has arrived, or drive
//! stateful [`Connection`](crate::Connection), whose watermark keeps
//! incremental head scanning `O(n)`.

use core::iter::FusedIterator;

use super::{
  LineEnd, delimit_line, delimit_line_scan, malformed,
  request_line::{
    RequestLine, as_str, parse_request_line_body, split_authority, split_common_method,
    split_scheme,
  },
  scan::{
    BARE_CR_OR_LF, FieldSpan, KeyFields, MAX_HEAD_BYTES, MAX_HEADERS, MAX_LEADING_EMPTY_LINES,
    record_key_field,
  },
  split_before_sp,
  status_line::{StatusLine, parse_code, parse_status_line_body},
  swar::{self, Scan, WithScan},
  validate_field_line,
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
  error::{H1Error, MalformedDetail},
  head::Target,
  validate::{BodyFraming, has_close_option_key, validate_request_with, validate_response_with},
};

/// Largest head block representable in compact 16-bit [`HeaderSpan`] offsets.
const MAX_SLOT_HEAD_BYTES: usize = u16::MAX as usize;

/// Compact 8-byte span of one parsed header field within the head block.
///
/// Offsets are relative to the start of the head block (after any skipped
/// leading empty lines). Because every head accepted by this module is bounded
/// by [`MAX_SLOT_HEAD_BYTES`] (`u16::MAX`), all four coordinates fit in `u16`
/// without truncation; [`HeaderSpan::from_bounded`] narrows offsets once the
/// head slice is clamped to [`MAX_SLOT_HEAD_BYTES`].
#[derive(Copy, Clone, Eq, PartialEq)]
struct HeaderSpan {
  /// Start offset of the field name within the head block.
  name_start: u16,
  /// Byte length of the field name.
  name_len: u16,
  /// Start offset of the OWS-trimmed field value within the head block.
  value_start: u16,
  /// Byte length of the OWS-trimmed field value.
  value_len: u16,
}

impl HeaderSpan {
  /// Zeroed placeholder used to initialize fixed-capacity [`HeaderSlots`]
  /// arrays safely without `MaybeUninit`.
  const EMPTY: Self = Self {
    name_start: 0,
    name_len: 0,
    value_start: 0,
    value_len: 0,
  };

  /// Builds a 16-bit span from offsets already bounded by
  /// [`MAX_SLOT_HEAD_BYTES`] (`u16::MAX`).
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

  /// Resolves the field name slice against `head`.
  #[inline]
  fn name_in(self, head: &[u8]) -> Option<&[u8]> {
    let start = usize::from(self.name_start);
    let end = start.checked_add(usize::from(self.name_len))?;
    head.get(start..end)
  }

  /// Resolves the trimmed field value slice against `head`.
  #[inline]
  fn value_in(self, head: &[u8]) -> Option<&[u8]> {
    let start = usize::from(self.value_start);
    let end = start.checked_add(usize::from(self.value_len))?;
    head.get(start..end)
  }

  /// Resolves both name and value slices against `head`.
  #[inline]
  fn field(self, head: &[u8]) -> Option<HeaderField<'_>> {
    Some(HeaderField {
      name: self.name_in(head)?,
      value: self.value_in(head)?,
    })
  }
}

const _: () = assert!(core::mem::size_of::<HeaderSpan>() == 8);
const _: () = assert!(MAX_HEAD_BYTES <= MAX_SLOT_HEAD_BYTES);
const _: () = assert!(core::mem::size_of::<HeaderSlots<MAX_HEADERS>>() <= 520);

/// Fixed-capacity, lifetime-free stack storage for parsed header spans.
///
/// Stores up to `N` compact 8-byte spans (512 bytes of span storage at the
/// default `N = MAX_HEADERS`, versus 2,048 bytes for `[(&str, &[u8]); 64]`),
/// initialized safely in `const fn` with zero heap allocation and no lifetime
/// tied to any input buffer.
///
/// Allocate once and reuse across requests: [`clear`](Self::clear) is a single
/// length store, and [`parse_request_head_into`] / [`parse_response_head_into`]
/// automatically reset the active length on entry and on any `Ok(None)` or
/// `Err(_)` outcome.
#[derive(Clone)]
pub struct HeaderSlots<const N: usize = MAX_HEADERS> {
  spans: [HeaderSpan; N],
  len: usize,
}

impl<const N: usize> HeaderSlots<N> {
  /// Creates an empty slot buffer with fixed capacity `N`.
  #[inline]
  #[must_use]
  pub const fn new() -> Self {
    Self {
      spans: [HeaderSpan::EMPTY; N],
      len: 0,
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
    self.len
  }

  /// Returns `true` when no header fields are currently stored.
  #[inline]
  #[must_use]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Resets the stored header count to zero in O(1) (a single store).
  #[inline]
  pub const fn clear(&mut self) {
    self.len = 0;
  }

  /// The populated prefix of header spans.
  #[inline]
  fn as_slice(&self) -> &[HeaderSpan] {
    self.spans.get(..self.len).unwrap_or_default()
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
      .field("len", &self.len)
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
  /// `Transfer-Encoding` prohibition, `Content-Length` / `Transfer-Encoding`
  /// conflict rejection with RFC 9112 §6.3 [`ResponseContext`] precedence,
  /// multi-`Content-Length` agreement, `Transfer-Encoding` coding-list
  /// classification, and RFC 9110 §7.8 `101 Switching Protocols` upgrade and
  /// close-option rules, surfacing the computed [`BodyFraming`] via
  /// [`ParsedRequestHead::framing`] and [`ParsedResponseHead::framing`].
  #[default]
  Strict,
  /// Single-pass raw SWAR framing for trusted internal hops where the caller
  /// assumes downstream validation responsibility.
  ///
  /// **What `Relaxed` skips:** anti-smuggling key-field folding and semantic
  /// checks (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`,
  /// `Expect`, target-method pairing, `CONNECT` port/no-content/close rules,
  /// and `101 Switching Protocols` upgrade/close rules), per-byte `tchar`
  /// validation of method and header names, per-byte CTL/DEL validation of
  /// header values and response reason-phrases, and per-byte RFC 3986
  /// validation of request targets. Because key-field folding does not run,
  /// [`ParsedRequestHead::framing`] and [`ParsedResponseHead::framing`] return
  /// `None`.
  ///
  /// **What `Relaxed` still enforces:** `max_head_bytes`,
  /// `max_headers.min(N)`, bounded leading empty lines on requests, strict
  /// CRLF-only line termination (rejecting bare CR and bare LF and preserving
  /// split-CRLF partial safety), single-SP start-line delimitation, UTF-8
  /// method and request-target slices, absolute-form target splitting with a
  /// non-empty authority (so [`Target::scheme`], [`Target::authority`], and
  /// [`Target::path_and_query`] all return `Some` on every `Target::Absolute`
  /// produced), `HTTP/1.x` version framing, 3-digit response status-codes with
  /// mandatory trailing SP, non-empty field names with a `:` delimiter,
  /// rejection of leading line whitespace (obs-fold) and whitespace immediately
  /// preceding `:`, and OWS trimming of field values.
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
  head: &'a [u8],
  spans: core::slice::Iter<'s, HeaderSpan>,
}

impl<'a, 's> ParsedHeaders<'a, 's> {
  #[inline]
  fn new(head: &'a [u8], spans: &'s [HeaderSpan]) -> Self {
    Self {
      head,
      spans: spans.iter(),
    }
  }
}

impl<'a> Iterator for ParsedHeaders<'a, '_> {
  type Item = HeaderField<'a>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let span = *self.spans.next()?;
    span.field(self.head)
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let len = self.spans.len();
    (len, Some(len))
  }
}

impl DoubleEndedIterator for ParsedHeaders<'_, '_> {
  #[inline]
  fn next_back(&mut self) -> Option<Self::Item> {
    let span = *self.spans.next_back()?;
    span.field(self.head)
  }
}

impl ExactSizeIterator for ParsedHeaders<'_, '_> {}
impl FusedIterator for ParsedHeaders<'_, '_> {}

impl core::fmt::Debug for ParsedHeaders<'_, '_> {
  /// Prints the block length and remaining header count; never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedHeaders")
      .field("head_len", &self.head.len())
      .field("remaining", &self.spans.len())
      .finish_non_exhaustive()
  }
}

/// Iterator over matching header values for [`ParsedRequestHead::header_all`]
/// and [`ParsedResponseHead::header_all`].
///
/// Compares the stored `name_len` against the target name before slicing the
/// input buffer so non-matching fields skip memory reads into `head`.
#[derive(Clone)]
struct MatchingSlotHeaders<'a, 's, 'n> {
  head: &'a [u8],
  spans: core::slice::Iter<'s, HeaderSpan>,
  needle: &'n [u8],
}

impl<'a> Iterator for MatchingSlotHeaders<'a, '_, '_> {
  type Item = &'a [u8];

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let needle_len = self.needle.len();
    for span in self.spans.by_ref() {
      if usize::from(span.name_len) != needle_len {
        continue;
      }
      if let Some(name) = span.name_in(self.head)
        && name.eq_ignore_ascii_case(self.needle)
      {
        return span.value_in(self.head);
      }
    }
    None
  }
}

impl FusedIterator for MatchingSlotHeaders<'_, '_, '_> {}

/// Yields every value in `spans` whose field name matches `needle` ASCII
/// case-insensitively, without re-scanning the wire block.
#[inline]
fn matching_span_values<'a, 's, 'n>(
  head: &'a [u8],
  spans: &'s [HeaderSpan],
  needle: &'n str,
) -> MatchingSlotHeaders<'a, 's, 'n> {
  MatchingSlotHeaders {
    head,
    spans: spans.iter(),
    needle: needle.as_bytes(),
  }
}

/// Result of parsing an HTTP/1.1 request head with [`parse_request_head_into`].
///
/// Borrows the wire input for `'a` and the populated span slice inside
/// [`HeaderSlots`] for `'s`. Header indexing and iteration run in O(1) per
/// field without re-scanning the input buffer.
#[derive(Copy, Clone)]
pub struct ParsedRequestHead<'a, 's> {
  head: &'a [u8],
  consumed: usize,
  request_line: RequestLine<'a>,
  validation: HeadValidation,
  framing: Option<BodyFraming>,
  spans: &'s [HeaderSpan],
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

  /// The [`HeadValidation`] mode under which this head was parsed.
  #[inline]
  #[must_use]
  pub const fn validation(&self) -> HeadValidation {
    self.validation
  }

  /// RFC 9112 §6.3 body framing computed during [`HeadValidation::Strict`]
  /// validation, or `None` when parsed under [`HeadValidation::Relaxed`].
  #[inline]
  #[must_use]
  pub const fn framing(&self) -> Option<BodyFraming> {
    self.framing
  }

  /// Number of header fields parsed into the slot buffer.
  #[inline]
  #[must_use]
  pub const fn header_count(&self) -> usize {
    self.spans.len()
  }

  /// Returns the `index`-th header field in arrival order in O(1), or `None`
  /// if `index >= self.header_count()`.
  #[inline]
  #[must_use]
  pub fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    self.spans.get(index).and_then(|span| span.field(self.head))
  }

  /// O(1) slice-indexed iterator over all parsed header fields in arrival
  /// order.
  #[inline]
  #[must_use]
  pub fn headers(&self) -> ParsedHeaders<'a, 's> {
    ParsedHeaders::new(self.head, self.spans)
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
    MatchingSlotHeaders {
      head: self.head,
      spans: self.spans.iter(),
      needle: name.as_bytes(),
    }
  }
}

impl core::fmt::Debug for ParsedRequestHead<'_, '_> {
  /// Prints the consumed byte count, redacted request-line, validation mode,
  /// framing, and header count; never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedRequestHead")
      .field("consumed", &self.consumed)
      .field("request_line", &self.request_line)
      .field("validation", &self.validation)
      .field("framing", &self.framing)
      .field("header_count", &self.spans.len())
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
  head: &'a [u8],
  consumed: usize,
  status_line: StatusLine<'a>,
  validation: HeadValidation,
  framing: Option<BodyFraming>,
  spans: &'s [HeaderSpan],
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

  /// The [`HeadValidation`] mode under which this head was parsed.
  #[inline]
  #[must_use]
  pub const fn validation(&self) -> HeadValidation {
    self.validation
  }

  /// RFC 9112 §6.3 body framing computed during [`HeadValidation::Strict`]
  /// validation for `options.response_context()`, or `None` when parsed under
  /// [`HeadValidation::Relaxed`].
  #[inline]
  #[must_use]
  pub const fn framing(&self) -> Option<BodyFraming> {
    self.framing
  }

  /// Number of header fields parsed into the slot buffer.
  #[inline]
  #[must_use]
  pub const fn header_count(&self) -> usize {
    self.spans.len()
  }

  /// Returns the `index`-th header field in arrival order in O(1), or `None`
  /// if `index >= self.header_count()`.
  #[inline]
  #[must_use]
  pub fn get(&self, index: usize) -> Option<HeaderField<'a>> {
    self.spans.get(index).and_then(|span| span.field(self.head))
  }

  /// O(1) slice-indexed iterator over all parsed header fields in arrival
  /// order.
  #[inline]
  #[must_use]
  pub fn headers(&self) -> ParsedHeaders<'a, 's> {
    ParsedHeaders::new(self.head, self.spans)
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
    MatchingSlotHeaders {
      head: self.head,
      spans: self.spans.iter(),
      needle: name.as_bytes(),
    }
  }
}

impl core::fmt::Debug for ParsedResponseHead<'_, '_> {
  /// Prints the consumed byte count, redacted status-line, validation mode,
  /// framing, and header count; never raw head bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("ParsedResponseHead")
      .field("consumed", &self.consumed)
      .field("status_line", &self.status_line)
      .field("validation", &self.validation)
      .field("framing", &self.framing)
      .field("header_count", &self.spans.len())
      .finish_non_exhaustive()
  }
}

/// Parses a single HTTP/1.1 request head from `input` into the reusable
/// `slots` buffer in one forward pass.
///
/// Each call starts scanning at byte 0 of `input` (no watermark is carried
/// across calls), so call again only once the end of the head (`\r\n\r\n`) has
/// arrived; for linear `O(n)` incremental streaming across arbitrary socket
/// reads, use [`Connection`](crate::Connection).
///
/// Returns:
/// - `Ok(Some(head))` when a complete request head is present in `input`.
///   `head.consumed()` is the exact byte offset where any message body or
///   pipelined next message begins.
/// - `Ok(None)` when `input` does not yet contain the terminating empty line
///   (including when `input` ends with an undecided lone CR). `slots` is
///   cleared (`slots.is_empty()`).
/// - `Err(err)` when the head violates a syntax, framing, or limit rule for
///   `options`. `slots` is cleared (`slots.is_empty()`), and every
///   [`MalformedDetail::at`] byte offset indexes `input` directly (counting
///   any skipped leading empty lines).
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
/// Each call starts scanning at byte 0 of `input` (no watermark is carried
/// across calls), so call again only once the end of the head (`\r\n\r\n`) has
/// arrived; for linear `O(n)` incremental streaming across arbitrary socket
/// reads, use [`Connection`](crate::Connection).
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

/// Rebases a region-relative [`H1Error::Malformed`] byte offset onto the
/// caller's `input` slice by adding `skip` skipped leading empty-line bytes.
#[inline]
const fn rebase_error(err: H1Error, skip: usize) -> H1Error {
  match err {
    H1Error::Malformed(detail) if skip > 0 => H1Error::Malformed(MalformedDetail::new(
      detail.at().saturating_add(skip),
      detail.what(),
    )),
    other => other,
  }
}

/// Skips up to `max_lines` leading CRLF pairs before a request-line.
///
/// When `max_lines == 0`, skips nothing so any leading CRLF is rejected as an
/// empty start-line.
#[inline]
fn skip_leading_empty_lines_capped(input: &[u8], max_lines: usize) -> Result<usize, H1Error> {
  if input.first() != Some(&b'\r') || max_lines == 0 {
    return Ok(0);
  }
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
  Ok(at)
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
/// cursor fast path: delimits the line first (preserving bare CR/LF and
/// partial precedence), runs the shared RFC 9112 §5 validator for exact
/// diagnostic and byte-offset parity, and defers the resulting field error.
#[cold]
#[inline(never)]
fn finish_invalid_strict_line<T>(
  bounded: &[u8],
  region_len: usize,
  max_head_bytes: usize,
  at: usize,
  first: bool,
) -> Result<Option<T>, H1Error> {
  let rest = bounded.get(at..).unwrap_or_default();
  match delimit_line(rest) {
    LineEnd::Crlf { body, end } => {
      let err = match validate_field_line(body, at, first, swar::Tier::current()) {
        Err(err) => err,
        Ok(_) => malformed(at, BARE_CR_OR_LF),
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

/// Outcome of scanning a complete head block in strict mode.
struct ScannedStrict<'a> {
  block: &'a [u8],
  start_line_body: &'a [u8],
  start_line_end: usize,
  fast_start_line: bool,
  field_count: usize,
  key: KeyFields,
}

/// Single-pass strict head scan: advances one cursor across the remaining head
/// buffer inside a single entered SIMD region, reading every header byte at
/// most once (`skip_tchar` for field names, `skip_field_content` to validate
/// field values and locate `\r\n` simultaneously), records compact spans into
/// `slots.spans`, and folds `KeyFields`. Does not update `slots.len`.
fn scan_head_strict<'a, const N: usize, const IS_RESPONSE: bool>(
  region: &'a [u8],
  slots: &mut HeaderSlots<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> Result<Option<ScannedStrict<'a>>, H1Error> {
  struct ScanHeadStrict<'a, 's, const N: usize, const IS_RESPONSE: bool> {
    region: &'a [u8],
    slots: &'s mut HeaderSlots<N>,
    max_head_bytes: usize,
    max_headers: usize,
  }

  impl<'a, const N: usize, const IS_RESPONSE: bool> WithScan
    for ScanHeadStrict<'a, '_, N, IS_RESPONSE>
  {
    type Output = Result<Option<ScannedStrict<'a>>, H1Error>;

    #[inline(always)]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let region = self.region;
      let slots = self.slots;
      let max_head_bytes = self.max_head_bytes;
      let max_headers = self.max_headers.min(N);
      let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
      let bounded = region.get(..limit).unwrap_or(region);

      let (start_line_end, fast_start_line) =
        if IS_RESPONSE && bounded.starts_with(b"HTTP/1.1 200 OK\r\n") {
          (17, true)
        } else if !IS_RESPONSE && bounded.starts_with(b"GET / HTTP/1.1\r\n") {
          (16, true)
        } else {
          match delimit_line_scan(scan, bounded) {
            LineEnd::Crlf { body: [], .. } => {
              return Err(malformed(0, "head begins with an empty line"));
            }
            LineEnd::Crlf { end, .. } => (end, false),
            LineEnd::Partial => {
              return if region.len() >= max_head_bytes {
                Err(H1Error::RequestLineTooLong(max_head_bytes))
              } else {
                Ok(None)
              };
            }
            LineEnd::Bare(at) => return Err(malformed(at, BARE_CR_OR_LF)),
          }
        };

      let slot_buf = slots.spans.get_mut(..max_headers).unwrap_or_default();
      let mut at = start_line_end;
      let mut rest = bounded.get(start_line_end..).unwrap_or_default();
      let mut count = 0usize;
      let mut key = KeyFields::default();

      while let Some(&first) = rest.first() {
        if first == b'\r' {
          if rest.get(1) == Some(&b'\n') {
            let end_of_head = at.wrapping_add(2);
            let Some(block) = region.get(..end_of_head) else {
              return Err(H1Error::HeadTooLarge(max_head_bytes));
            };
            let start_line_body = block
              .get(..start_line_end.wrapping_sub(2))
              .unwrap_or_default();
            return Ok(Some(ScannedStrict {
              block,
              start_line_body,
              start_line_end,
              fast_start_line,
              field_count: count,
              key,
            }));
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
          return finish_overflow_head(bounded, region.len(), max_head_bytes, at, max_headers);
        }

        let name_len = scan.skip_tchar(rest);
        let Some((name, [b':', after_colon @ ..])) = rest.split_at_checked(name_len) else {
          return finish_invalid_strict_line(bounded, region.len(), max_head_bytes, at, count == 0);
        };
        if name.is_empty() {
          return finish_invalid_strict_line(bounded, region.len(), max_head_bytes, at, count == 0);
        }

        let (lead_ows, val_rest) = swar::split_ows_fast(after_colon);
        let val_raw_len = scan.skip_field_content(val_rest);
        let Some((mut value, [b'\r', b'\n', next_rest @ ..])) =
          val_rest.split_at_checked(val_raw_len)
        else {
          return finish_invalid_strict_line(bounded, region.len(), max_head_bytes, at, count == 0);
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
        let val_len = value.len();
        if let Some(slot) = slot_buf.get_mut(count) {
          *slot = HeaderSpan::from_bounded(at, name_len, value_at, val_len);
        }
        record_key_field(
          name,
          value,
          FieldSpan::from_bounded(value_at, val_len),
          &mut key,
        );
        count = count.wrapping_add(1);
        at = value_at.wrapping_add(val_raw_len).wrapping_add(2);
        rest = next_rest;
      }

      if region.len() >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
  }

  let task = ScanHeadStrict::<N, IS_RESPONSE> {
    region,
    slots,
    max_head_bytes,
    max_headers,
  };
  if region.len().min(max_head_bytes) < swar::HEAD_WIDE_DISPATCH_MIN {
    swar::dispatch_baseline(task)
  } else {
    swar::dispatch(task)
  }
}

/// Strict request-head implementation backing [`parse_request_head_into`].
fn parse_request_head_strict<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let skip = skip_leading_empty_lines_capped(input, options.leading_empty_lines)?;
  let region = input.get(skip..).unwrap_or_default();
  let max_headers = options.max_headers.min(N);

  let Some(scanned) =
    scan_head_strict::<N, false>(region, slots, options.max_head_bytes, max_headers)
      .map_err(|err| rebase_error(err, skip))?
  else {
    return Ok(None);
  };

  let request_line = if scanned.fast_start_line
    && let (Some(method_bytes), Some(slash)) = (scanned.block.get(..3), scanned.block.get(4..5))
    && let (Ok(method), Ok(path_and_query)) = (
      core::str::from_utf8(method_bytes),
      core::str::from_utf8(slash),
    ) {
    RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version: Version::Http11,
    }
  } else {
    parse_request_line_body(scanned.start_line_body).map_err(|err| rebase_error(err, skip))?
  };
  let populated = slots.spans.get(..scanned.field_count).unwrap_or_default();
  let (framing, _directives) = validate_request_with(
    &request_line,
    scanned.start_line_end,
    &scanned.key,
    |span| span.value_in(scanned.block),
    || matching_span_values(scanned.block, populated, "transfer-encoding"),
    || matching_span_values(scanned.block, populated, "content-length"),
  )
  .map_err(|err| rebase_error(err, skip))?;
  if request_line.method == CONNECT {
    check_connect_request_head(&request_line, framing, &scanned.key)
      .map_err(|err| rebase_error(err, skip))?;
  }

  slots.len = scanned.field_count;
  Ok(Some(ParsedRequestHead {
    head: scanned.block,
    consumed: skip.saturating_add(scanned.block.len()),
    request_line,
    validation: HeadValidation::Strict,
    framing: Some(framing),
    spans: slots.as_slice(),
  }))
}

/// Strict response-head implementation backing [`parse_response_head_into`].
fn parse_response_head_strict<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);

  let Some(scanned) =
    scan_head_strict::<N, true>(input, slots, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let status_line = if scanned.fast_start_line
    && let Some(reason) = scanned.block.get(13..15)
  {
    StatusLine {
      version: Version::Http11,
      code: 200,
      reason,
    }
  } else {
    parse_status_line_body(scanned.start_line_body)?
  };
  let (req_method_head, req_connect) = match options.response_context {
    ResponseContext::Ordinary => (false, false),
    ResponseContext::Head => (true, false),
    ResponseContext::Connect => (false, true),
  };
  let populated = slots.spans.get(..scanned.field_count).unwrap_or_default();
  let (framing, _directives) = validate_response_with(
    &status_line,
    &scanned.key,
    req_method_head,
    req_connect,
    |span| span.value_in(scanned.block),
    || matching_span_values(scanned.block, populated, "transfer-encoding"),
    || matching_span_values(scanned.block, populated, "content-length"),
  )?;
  if status_line.code == SWITCHING_PROTOCOLS {
    if req_connect {
      return Err(H1Error::Framing(SWITCH_WAS_NEVER_OFFERED));
    }
    if has_close_option_key(&scanned.key) {
      return Err(H1Error::Framing(SWITCH_AFTER_CLOSE));
    }
    if !names_a_protocol_with(
      &scanned.key,
      matching_span_values(scanned.block, populated, "upgrade"),
    ) {
      return Err(H1Error::Framing(SWITCH_NEEDS_BOTH_HALVES));
    }
  } else if req_connect
    && matches!(status_line.code, 200..=299)
    && has_close_option_key(&scanned.key)
  {
    return Err(H1Error::Framing(SWITCH_AFTER_CLOSE));
  }

  slots.len = scanned.field_count;
  Ok(Some(ParsedResponseHead {
    head: scanned.block,
    consumed: scanned.block.len(),
    status_line,
    validation: HeadValidation::Strict,
    framing: Some(framing),
    spans: slots.as_slice(),
  }))
}

/// Outcome of scanning a complete head block in relaxed mode.
struct ScannedRelaxed<'a> {
  block: &'a [u8],
  start_line_body: &'a [u8],
  fast_start_line: bool,
  field_count: usize,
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

/// Single-pass relaxed head scan: delimits each CRLF line inside one entered
/// SIMD region so the loop-carried cursor advance (`at -> next_at`) depends
/// only on a single `\r\n` search while field-colon lookup, leaf-inline OWS
/// trimming, and span recording overlap out of order across headers without
/// spilling live slices or slot pointers across SIMD calls.
fn scan_head_relaxed<'a, const N: usize, const IS_RESPONSE: bool>(
  region: &'a [u8],
  slots: &mut HeaderSlots<N>,
  max_head_bytes: usize,
  max_headers: usize,
) -> Result<Option<ScannedRelaxed<'a>>, H1Error> {
  struct ScanHeadRelaxed<'a, 's, const N: usize, const IS_RESPONSE: bool> {
    region: &'a [u8],
    slots: &'s mut HeaderSlots<N>,
    max_head_bytes: usize,
    max_headers: usize,
  }

  impl<'a, const N: usize, const IS_RESPONSE: bool> WithScan
    for ScanHeadRelaxed<'a, '_, N, IS_RESPONSE>
  {
    type Output = Result<Option<ScannedRelaxed<'a>>, H1Error>;

    #[inline(always)]
    fn call<S: Scan>(self, scan: S) -> Self::Output {
      let region = self.region;
      let slots = self.slots;
      let max_head_bytes = self.max_head_bytes;
      let max_headers = self.max_headers.min(N);
      let limit = region.len().min(max_head_bytes).min(MAX_SLOT_HEAD_BYTES);
      let bounded = region.get(..limit).unwrap_or(region);

      let (start_line_end, fast_start_line) =
        if IS_RESPONSE && bounded.starts_with(b"HTTP/1.1 200 OK\r\n") {
          (17, true)
        } else if !IS_RESPONSE && bounded.starts_with(b"GET / HTTP/1.1\r\n") {
          (16, true)
        } else {
          match delimit_line_scan(scan, bounded) {
            LineEnd::Crlf { body: [], .. } => {
              return Err(malformed(0, "head begins with an empty line"));
            }
            LineEnd::Crlf { end, .. } => (end, false),
            LineEnd::Partial => {
              return if region.len() >= max_head_bytes {
                Err(H1Error::RequestLineTooLong(max_head_bytes))
              } else {
                Ok(None)
              };
            }
            LineEnd::Bare(at) => return Err(malformed(at, BARE_CR_OR_LF)),
          }
        };

      let slot_buf = slots.spans.get_mut(..max_headers).unwrap_or_default();
      let mut at = start_line_end;
      let mut count = 0usize;

      while let Some(rest) = bounded.get(at..) {
        let Some(&first) = rest.first() else {
          break;
        };
        if first <= b' ' {
          if first == b'\r' {
            if rest.get(1) == Some(&b'\n') {
              let end_of_head = at.wrapping_add(2);
              let Some(block) = region.get(..end_of_head) else {
                return Err(H1Error::HeadTooLarge(max_head_bytes));
              };
              let start_line_body = block
                .get(..start_line_end.wrapping_sub(2))
                .unwrap_or_default();
              return Ok(Some(ScannedRelaxed {
                block,
                start_line_body,
                fast_start_line,
                field_count: count,
              }));
            }
            if rest.len() == 1 {
              break;
            }
            return Err(malformed(at, BARE_CR_OR_LF));
          }
          if first == b'\n' {
            return Err(malformed(at, BARE_CR_OR_LF));
          }
          if first == b' ' || first == b'\t' {
            return finish_invalid_relaxed_obs_fold(
              bounded,
              region.len(),
              max_head_bytes,
              at,
              count == 0,
              count >= max_headers,
              max_headers,
            );
          }
        }

        let Some(cr) = scan.find_cr_or_lf(rest) else {
          break;
        };
        if !matches!(rest.get(cr..), Some([b'\r', b'\n', ..])) {
          if rest.get(cr..) == Some(b"\r".as_slice()) {
            break;
          }
          return Err(malformed(at.saturating_add(cr), BARE_CR_OR_LF));
        }

        let body = rest.get(..cr).unwrap_or_default();
        let next_at = at.wrapping_add(cr).wrapping_add(2);
        if count >= max_headers {
          return defer_head_error(
            bounded,
            region.len(),
            max_head_bytes,
            next_at,
            H1Error::TooManyHeaders(max_headers),
          );
        }

        let Some(colon) = scan.find_byte(body, b':') else {
          return defer_head_error(
            bounded,
            region.len(),
            max_head_bytes,
            next_at,
            malformed(at.saturating_add(body.len()), "field line has no colon"),
          );
        };
        let Some((name, [b':', raw @ ..])) = body.split_at_checked(colon) else {
          return defer_head_error(
            bounded,
            region.len(),
            max_head_bytes,
            next_at,
            malformed(at.saturating_add(body.len()), "field line has no colon"),
          );
        };
        let Some((&last_name, _)) = name.split_last() else {
          return defer_head_error(
            bounded,
            region.len(),
            max_head_bytes,
            next_at,
            malformed(at, "empty field name"),
          );
        };
        if last_name == b' ' || last_name == b'\t' {
          return defer_head_error(
            bounded,
            region.len(),
            max_head_bytes,
            next_at,
            malformed(
              at.saturating_add(colon).saturating_sub(1),
              "whitespace between the field name and colon",
            ),
          );
        }

        let (lead, mut trimmed) = swar::split_ows_fast(raw);
        if matches!(trimmed.last(), Some(b' ' | b'\t')) {
          while let Some((&b, init)) = trimmed.split_last() {
            if b != b' ' && b != b'\t' {
              break;
            }
            trimmed = init;
          }
        }
        let value_at = at.wrapping_add(colon).wrapping_add(1).wrapping_add(lead);
        if let Some(slot) = slot_buf.get_mut(count) {
          *slot = HeaderSpan::from_bounded(at, colon, value_at, trimmed.len());
        }
        count = count.wrapping_add(1);
        at = next_at;
      }

      if region.len() >= max_head_bytes {
        Err(H1Error::HeadTooLarge(max_head_bytes))
      } else {
        Ok(None)
      }
    }
  }

  let task = ScanHeadRelaxed::<N, IS_RESPONSE> {
    region,
    slots,
    max_head_bytes,
    max_headers,
  };
  if region.len().min(max_head_bytes) < swar::HEAD_WIDE_DISPATCH_MIN {
    swar::dispatch_baseline(task)
  } else {
    swar::dispatch(task)
  }
}

/// Classifies a relaxed request-target without full RFC 3986 per-byte syntax
/// validation, checking UTF-8 and non-emptiness, classifying absolute-form via
/// [`split_scheme`] (so [`Target`]'s accessors use the identical split), and
/// refusing an absolute-form target with an empty authority.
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
  if let Some((scheme, after_scheme)) = split_scheme(target) {
    if scheme.is_empty() {
      return Err(malformed(at, "invalid absolute-form request-target"));
    }
    let authority_at = at.saturating_add(scheme.len()).saturating_add(3);
    let Some((authority, _rest)) = split_authority(after_scheme) else {
      return Err(malformed(
        authority_at,
        "invalid absolute-form request-target",
      ));
    };
    if authority.is_empty() {
      return Err(malformed(
        authority_at,
        "invalid authority in absolute-form request-target",
      ));
    }
    return Ok(Target::Absolute { uri: target });
  }
  Ok(Target::Authority { host_port: target })
}

/// Parses an already CRLF-delimited request-line body under
/// [`HeadValidation::Relaxed`], skipping per-byte method `tchar` and RFC 3986
/// target checks while preserving single-SP framing and UTF-8 validity.
#[inline]
fn parse_request_line_relaxed(body: &[u8]) -> Result<RequestLine<'_>, H1Error> {
  let (method, after_method) = if let Some(pair) = split_common_method(body) {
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

  if let Some(target_bytes) = after_method.strip_suffix(b" HTTP/1.1")
    && target_bytes.first() == Some(&b'/')
    && swar::find_byte(target_bytes, b' ').is_none()
    && let Ok(path_and_query) = core::str::from_utf8(target_bytes)
  {
    return Ok(RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version: Version::Http11,
    });
  }
  if after_method == b"/ HTTP/1.0"
    && let Some(slash) = after_method.get(..1)
    && let Ok(path_and_query) = core::str::from_utf8(slash)
  {
    return Ok(RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version: Version::Http10,
    });
  }

  let target_at = method.len().saturating_add(1);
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
  if body == b"HTTP/1.1 200 OK"
    && let Some(reason) = body.get(13..15)
  {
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

/// Relaxed request-head implementation backing [`parse_request_head_into`].
fn parse_request_head_relaxed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let skip = skip_leading_empty_lines_capped(input, options.leading_empty_lines)?;
  let region = input.get(skip..).unwrap_or_default();
  let max_headers = options.max_headers.min(N);

  let Some(scanned) =
    scan_head_relaxed::<N, false>(region, slots, options.max_head_bytes, max_headers)
      .map_err(|err| rebase_error(err, skip))?
  else {
    return Ok(None);
  };

  let request_line = if scanned.fast_start_line
    && let (Some(method_bytes), Some(slash)) = (scanned.block.get(..3), scanned.block.get(4..5))
    && let (Ok(method), Ok(path_and_query)) = (
      core::str::from_utf8(method_bytes),
      core::str::from_utf8(slash),
    ) {
    RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version: Version::Http11,
    }
  } else {
    parse_request_line_relaxed(scanned.start_line_body).map_err(|err| rebase_error(err, skip))?
  };

  slots.len = scanned.field_count;
  Ok(Some(ParsedRequestHead {
    head: scanned.block,
    consumed: skip.saturating_add(scanned.block.len()),
    request_line,
    validation: HeadValidation::Relaxed,
    framing: None,
    spans: slots.as_slice(),
  }))
}

/// Relaxed response-head implementation backing [`parse_response_head_into`].
fn parse_response_head_relaxed<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let max_headers = options.max_headers.min(N);

  let Some(scanned) =
    scan_head_relaxed::<N, true>(input, slots, options.max_head_bytes, max_headers)?
  else {
    return Ok(None);
  };

  let status_line = if scanned.fast_start_line
    && let Some(reason) = scanned.block.get(13..15)
  {
    StatusLine {
      version: Version::Http11,
      code: 200,
      reason,
    }
  } else {
    parse_status_line_relaxed(scanned.start_line_body)?
  };

  slots.len = scanned.field_count;
  Ok(Some(ParsedResponseHead {
    head: scanned.block,
    consumed: scanned.block.len(),
    status_line,
    validation: HeadValidation::Relaxed,
    framing: None,
    spans: slots.as_slice(),
  }))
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

    // Relaxed request-line fast-path fallbacks: double-SP and invalid UTF-8
    // inside origin-form targets must still be rejected.
    for bad_req in [
      b"GET /a /b HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
      b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n",
      b"GET /bad\xff HTTP/1.1\r\nHost: h\r\n\r\n",
    ] {
      assert!(
        parse_request_head_into(bad_req, &mut slots, ParseOptions::relaxed()).is_err(),
        "relaxed must reject {bad_req:?}"
      );
    }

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
}
