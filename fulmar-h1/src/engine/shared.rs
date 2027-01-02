//! Shared HTTP/1.1 engine vocabulary used by both client and server engines.

use fulmar_proto::{Error, ErrorKind, Fields, Limit, RetryClass, Version};
use h1_proto::{H1Error, Headers};
use std::{error::Error as StdError, fmt};

/// Non-payload byte floor for a bounded message body and excess framing ceiling
/// for an unbounded one: 64 KiB.
pub(crate) const NON_PAYLOAD_FLOOR: u64 = 64 * 1024;

/// What one call to `handle` consumed from its input, and the event it produced.
///
/// Borrowed payloads inside the event point into the input slice passed to
/// `handle`. Copy out whatever must outlive that slice, then advance the input
/// buffer by [`consumed`](Self::consumed) bytes before the next call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step<E> {
  consumed: usize,
  event: Option<E>,
}

impl<E> Step<E> {
  /// Creates a step that consumed zero bytes and produced no event.
  #[inline]
  pub(crate) const fn empty() -> Self {
    Self {
      consumed: 0,
      event: None,
    }
  }

  /// Creates a step that consumed `consumed` bytes and produced no event.
  #[inline]
  pub(crate) const fn none(consumed: usize) -> Self {
    Self {
      consumed,
      event: None,
    }
  }

  /// Creates a step that consumed `consumed` bytes and produced `event`.
  #[inline]
  pub(crate) const fn event(consumed: usize, event: E) -> Self {
    Self {
      consumed,
      event: Some(event),
    }
  }

  /// How many bytes at the front of the input slice were consumed.
  #[inline]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// The event produced by this step, or `None` if more input is needed.
  #[inline]
  pub fn into_event(self) -> Option<E> {
    self.event
  }
}

/// A terminal fault reported by an engine's `handle` method.
///
/// Carries the [`ErrorKind`] describing what went wrong and the [`RetryClass`]
/// proving whether the request may be repeated. Converting into
/// [`fulmar_proto::Error`] preserves both without formatting any message bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fault {
  kind: ErrorKind,
  retry_class: RetryClass,
}

impl Fault {
  /// Creates a fault with this kind and retry class.
  #[inline]
  pub(crate) const fn new(kind: ErrorKind, retry_class: RetryClass) -> Self {
    Self { kind, retry_class }
  }

  /// What went wrong.
  #[inline]
  pub const fn kind(&self) -> ErrorKind {
    self.kind
  }

  /// Whether the failed request may be sent again.
  #[inline]
  pub const fn retry_class(&self) -> RetryClass {
    self.retry_class
  }
}

impl From<Fault> for Error {
  #[inline]
  fn from(fault: Fault) -> Self {
    Self::new(fault.kind, fault.retry_class)
  }
}

impl fmt::Display for Fault {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{} ({:?})", self.kind, self.retry_class)
  }
}

impl StdError for Fault {}

/// Why an outbound engine call did not write to the caller's slice.
///
/// Exhaustive: either the caller's slice was too small and the call can be
/// repeated with a larger buffer, or the core or engine state refused the call.
/// On either variant nothing was committed and no state changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutError {
  /// The caller's output slice was smaller than the exact number of bytes
  /// required. Nothing was written and state did not change.
  Full(usize),
  /// The protocol core or engine state refused the outbound call.
  Refused(h1_proto::Error),
}

impl fmt::Display for OutError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Full(need) => write!(f, "output buffer too small: need {need} bytes"),
      Self::Refused(err) => fmt::Display::fmt(err, f),
    }
  }
}

impl StdError for OutError {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    match self {
      Self::Full(_) => None,
      Self::Refused(err) => Some(err),
    }
  }
}

/// Maps an outbound [`h1_proto::Error`] into [`OutError`].
#[inline]
pub(crate) fn map_out_error(err: h1_proto::Error) -> OutError {
  match err {
    h1_proto::Error::BufferTooSmall { need, .. } => OutError::Full(need),
    other => OutError::Refused(other),
  }
}

/// Borrowed field lines for a head or a trailer section.
///
/// Constructed without allocating from either a slice of `(name, value)` pairs
/// or a [`Fields`] collection. `Debug` prints only the line count and never
/// any field name or value.
#[derive(Clone, Copy)]
pub struct FieldList<'a> {
  inner: FieldListInner<'a>,
}

/// Backing storage behind a [`FieldList`].
#[derive(Clone, Copy)]
enum FieldListInner<'a> {
  Pairs(&'a [(&'a str, &'a [u8])]),
  Fields(&'a Fields),
}

impl Default for FieldList<'_> {
  #[inline]
  fn default() -> Self {
    Self::empty()
  }
}

impl FieldList<'_> {
  /// Creates an empty field list in `const` contexts.
  #[inline]
  pub(crate) const fn empty() -> Self {
    Self {
      inner: FieldListInner::Pairs(&[]),
    }
  }
}

impl<'a> From<&'a [(&'a str, &'a [u8])]> for FieldList<'a> {
  #[inline]
  fn from(pairs: &'a [(&'a str, &'a [u8])]) -> Self {
    Self {
      inner: FieldListInner::Pairs(pairs),
    }
  }
}

impl<'a> From<&'a Fields> for FieldList<'a> {
  #[inline]
  fn from(fields: &'a Fields) -> Self {
    Self {
      inner: FieldListInner::Fields(fields),
    }
  }
}

impl FieldList<'_> {
  /// Number of field lines in this list.
  #[inline]
  pub fn len(&self) -> usize {
    match self.inner {
      FieldListInner::Pairs(pairs) => pairs.len(),
      FieldListInner::Fields(fields) => fields.len(),
    }
  }

  /// Whether this list contains no field lines.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Visits every `(name, value)` pair in order without allocating.
  #[inline]
  pub(crate) fn visit(&self, f: &mut dyn FnMut(&str, &[u8])) {
    match self.inner {
      FieldListInner::Pairs(pairs) => {
        for &(name, value) in pairs {
          f(name, value);
        }
      }
      FieldListInner::Fields(fields) => {
        for field in fields.iter() {
          f(field.name(), field.value());
        }
      }
    }
  }
}

impl<'a> FieldList<'a> {
  /// Visits every `(name, value)` pair in order, preserving the `'a` borrow
  /// lifetime and avoiding dynamic closure dispatch.
  #[inline]
  pub(crate) fn visit_borrowed(&self, mut f: impl FnMut(&'a str, &'a [u8])) {
    match self.inner {
      FieldListInner::Pairs(pairs) => {
        for &(name, value) in pairs {
          f(name, value);
        }
      }
      FieldListInner::Fields(fields) => {
        for field in fields.iter() {
          f(field.name(), field.value());
        }
      }
    }
  }
}

impl fmt::Debug for FieldList<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("FieldList")
      .field("len", &self.len())
      .finish_non_exhaustive()
  }
}

/// Adapts a [`FieldList`] as an idempotent [`h1_proto::Headers`] supplier for
/// trailer encoding without allocation.
pub(crate) struct FieldListHeaders<'a>(pub(crate) FieldList<'a>);

impl Headers for FieldListHeaders<'_> {
  #[inline]
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    self.0.visit(f);
    Ok(())
  }
}

/// One field line from a chunked body's trailer section (RFC 9112 §7.1.2).
///
/// Borrows directly from the input slice passed to `handle`. `Debug` prints
/// only the lengths and never the field name or value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrailerLine<'b> {
  name: &'b str,
  value: &'b [u8],
}

impl<'b> TrailerLine<'b> {
  /// Creates a trailer line borrowing from `handle`'s input.
  #[inline]
  pub(crate) const fn new(name: &'b str, value: &'b [u8]) -> Self {
    Self { name, value }
  }

  /// The validated trailer field name (RFC 9110 §5.6.2 `token`).
  #[inline]
  pub const fn name(&self) -> &'b str {
    self.name
  }

  /// The OWS-trimmed trailer field value bytes (RFC 9110 §5.5).
  #[inline]
  pub const fn value(&self) -> &'b [u8] {
    self.value
  }
}

impl fmt::Debug for TrailerLine<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TrailerLine")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .finish_non_exhaustive()
  }
}

/// Computes the non-payload byte budget for a body bounded by `max_body`.
///
/// When `max_body` is `None`, returns `None` and the caller bounds excess
/// framing instead. Otherwise the ceiling is `max(64 KiB, max_body / 16)`.
#[inline]
const fn non_payload_limit(max_body: Option<u64>) -> Option<u64> {
  match max_body {
    None => None,
    Some(max) => {
      let scaled = max >> 4;
      if scaled > NON_PAYLOAD_FLOOR {
        Some(scaled)
      } else {
        Some(NON_PAYLOAD_FLOOR)
      }
    }
  }
}

/// Updates the per-body non-payload framing counter for one decode step and
/// reports whether the framing budget was exceeded.
///
/// Bounded bodies (`max_body = Some(max)`) accumulate raw non-payload octets
/// against `max(64 KiB, max / 16)`. Unbounded bodies (`max_body = None`) grant
/// `16 + 2 * payload` free framing octets on steps that deliver payload and `0`
/// on steps without payload, tracking `excess = max(0, excess + overhead - free)`
/// against `NON_PAYLOAD_FLOOR` (64 KiB).
#[inline]
pub(crate) const fn track_non_payload(
  tracked: u64,
  max_body: Option<u64>,
  overhead: u64,
  payload: u64,
) -> (u64, bool) {
  match non_payload_limit(max_body) {
    Some(limit) => {
      let next = tracked.saturating_add(overhead);
      (next, next > limit)
    }
    None => {
      let free = if payload > 0 {
        16u64.saturating_add(payload.saturating_mul(2))
      } else {
        0
      };
      let next = if overhead >= free {
        tracked.saturating_add(overhead.saturating_sub(free))
      } else {
        tracked.saturating_sub(free.saturating_sub(overhead))
      };
      (next, next > NON_PAYLOAD_FLOOR)
    }
  }
}

/// Formats `value` in base 10 into `buf` without heap allocation.
pub(crate) fn format_u64(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
  let mut pos = buf.len();
  loop {
    pos = pos.saturating_sub(1);
    let digit = u8::try_from(value.checked_rem(10).unwrap_or(0)).unwrap_or(0);
    if let Some(slot) = buf.get_mut(pos) {
      *slot = b'0'.wrapping_add(digit);
    }
    value = value.checked_div(10).unwrap_or(0);
    if value == 0 || pos == 0 {
      break;
    }
  }
  buf.get(pos..).unwrap_or(b"0")
}

/// Maps `h1_proto::Version` to `fulmar_proto::Version`.
#[inline]
pub(crate) const fn map_h1_version(version: h1_proto::Version) -> Version {
  match version {
    h1_proto::Version::Http10 => Version::Http10,
    h1_proto::Version::Http11 => Version::Http11,
  }
}

/// Maps an inbound [`h1_proto::Error`] to a [`fulmar_proto::ErrorKind`].
///
/// When `after_eof` is `true`, a wire protocol error came from the second pump
/// pass after forwarding transport EOF, which reports [`ErrorKind::Closed`]
/// because the peer ended the connection rather than sending bad bytes.
pub(crate) fn map_core_error(err: &h1_proto::Error, after_eof: bool) -> ErrorKind {
  match err {
    h1_proto::Error::Protocol(h1_err) => {
      if after_eof {
        ErrorKind::Closed
      } else {
        match h1_err {
          H1Error::HeadTooLarge(_)
          | H1Error::TooManyHeaders(_)
          | H1Error::RequestLineTooLong(_) => ErrorKind::Refused(Limit::Head),
          _ => ErrorKind::Protocol,
        }
      }
    }
    h1_proto::Error::Refused(_) => ErrorKind::Refused(Limit::Body),
    _ => ErrorKind::Internal,
  }
}
