//! `Content-Encoding` header parsing and content-coding vocabulary
//! (RFC 9110 §8.4).
//!
//! RFC 9110 §8.4 defines the field grammar as:
//!
//! ```text
//! Content-Encoding = #content-coding
//! content-coding   = token
//! ```
//!
//! Each element is matched case-insensitively (§8.4.1: "All content codings are
//! case-insensitive and ought to be registered within the `HTTP Content Coding
//! Registry`, as described in Section 16.6"). Senders list codings in the
//! order they were applied, so a recipient reverses the list to decode them.

use core::fmt;

use crate::grammar::{is_token, list_elements};

/// Default upper bound on stacked non-`identity` `Content-Encoding` codings
/// (`1`), matching single-coding HTTP clients and preventing stacked layers
/// from multiplying expansion across independent per-coding limits.
pub const DEFAULT_MAX_CODING_STACK: usize = 1;

/// Hard inline storage capacity of [`CodingStack`] so header parsing requires
/// no heap allocation.
pub const MAX_CODING_STACK_CAPACITY: usize = 16;

/// A content coding recognized by this crate (RFC 9110 §8.4.1).
///
/// `#[non_exhaustive]` so additional IANA-registered codings can be introduced
/// in minor releases without breaking exhaustive matches.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum Coding {
  /// No transformation (`identity`, reserved for `Accept-Encoding` per
  /// RFC 9110 §8.4 and §12.5.3).
  Identity,
  /// Gzip coding (RFC 9110 §8.4.1.3, RFC 1952). `"x-gzip"` normalizes to this
  /// variant.
  Gzip,
  /// Deflate coding (RFC 9110 §8.4.1.2, RFC 1950 / RFC 1951).
  Deflate,
}

impl Coding {
  /// Canonical lowercase token name for this coding.
  #[inline]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Identity => "identity",
      Self::Gzip => "gzip",
      Self::Deflate => "deflate",
    }
  }

  /// Parses a single already-delimited content-coding token case-insensitively
  /// (RFC 9110 §8.4.1).
  ///
  /// Per RFC 9110 §8.4.1.3: "A recipient SHOULD consider `x-gzip` to be
  /// equivalent to `gzip`." Returns `None` for any unknown or malformed token.
  pub fn parse_token(token: &[u8]) -> Option<Self> {
    if token.eq_ignore_ascii_case(b"gzip") || token.eq_ignore_ascii_case(b"x-gzip") {
      Some(Self::Gzip)
    } else if token.eq_ignore_ascii_case(b"deflate") {
      Some(Self::Deflate)
    } else if token.eq_ignore_ascii_case(b"identity") {
      Some(Self::Identity)
    } else {
      None
    }
  }
}

impl fmt::Display for Coding {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// How [`Coding::Deflate`] interprets the wire framing (RFC 9110 §8.4.1.2).
///
/// RFC 9110 §8.4.1.2 specifies: "The `deflate` coding is a `zlib` data format
/// \[RFC1950\] containing a `deflate` compressed data stream \[RFC1951\] that uses
/// a combination of the Lempel-Ziv (LZ77) compression algorithm and Huffman
/// coding." It also notes: "Some non-conformant implementations send the
/// `deflate` compressed data without the zlib wrapper."
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum DeflateMode {
  /// Strict RFC 1950 zlib framing with header and Adler-32 verification
  /// (default).
  #[default]
  Zlib,
  /// Validate the initial two octets as an RFC 1950 zlib header; if header
  /// validation fails before any payload is decoded, fall back once to raw
  /// RFC 1951 DEFLATE.
  ///
  /// RFC 1951 §3.2.4 leaves the padding bits of a stored block unconstrained,
  /// so a raw stream starting with a non-final stored block whose padding bits
  /// happen to form a valid RFC 1950 `CMF`/`FLG` `FCHECK` pair is read as
  /// zlib. Conversely, a zlib stream with `FDICT` set falls back to raw
  /// DEFLATE and fails with `CorruptStream` rather than `InvalidZlibHeader`.
  ZlibOrRaw,
}

/// Failure while parsing or planning a `Content-Encoding` header field.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CodingError {
  /// A list element is not a valid RFC 9110 §5.6.2 `token`.
  #[error("invalid token in Content-Encoding")]
  InvalidToken,
  /// A syntactically valid `token` names a coding this decoder does not
  /// support.
  ///
  /// RFC 9110 leaves handling of unknown content codings to the recipient; a
  /// caller that prefers pass-through semantics may forward the response body
  /// encoded rather than treating this error as fatal.
  #[error("unsupported content coding")]
  UnsupportedCoding,
  /// The header lists more non-`identity` codings than the configured stack
  /// depth permits, or more than [`MAX_CODING_STACK_CAPACITY`] tokens in all.
  #[error("Content-Encoding stack exceeds configured limit")]
  StackTooDeep,
}

/// An ordered, fixed-capacity stack of parsed [`Coding`] values.
///
/// Elements are stored in **decode order** (right-to-left relative to the
/// wire `Content-Encoding` field), because RFC 9110 §8.4 requires the sender
/// to list codings in applied order: "If one or more encodings have been
/// applied to a representation, the sender that applied the encodings MUST
/// generate a Content-Encoding header field that lists the content codings in
/// the order in which they were applied."
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct CodingStack {
  /// Codings stored in decode order (`decode_order[0]` is decoded first).
  codings: [Coding; MAX_CODING_STACK_CAPACITY],
  /// Number of populated slots in `codings` (`0..=MAX_CODING_STACK_CAPACITY`).
  len: u8,
}

impl CodingStack {
  /// An empty stack representing no content codings.
  #[inline]
  pub const fn empty() -> Self {
    Self {
      codings: [Coding::Identity; MAX_CODING_STACK_CAPACITY],
      len: 0,
    }
  }

  /// Number of codings in this stack.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len as usize
  }

  /// Returns `true` when the stack contains no codings.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Codings in **decode order** (right-to-left from the wire header:
  /// `decode_order()[0]` must be undone first).
  #[inline]
  pub fn decode_order(&self) -> &[Coding] {
    self.codings.get(..self.len()).unwrap_or(&[])
  }

  /// Codings in **applied order** (left-to-right wire order as listed in
  /// `Content-Encoding`).
  #[inline]
  pub fn applied_order(&self) -> impl DoubleEndedIterator<Item = Coding> + ExactSizeIterator + '_ {
    self.decode_order().iter().copied().rev()
  }

  /// Returns `true` when at least one entry is a non-identity transform
  /// ([`Coding::Gzip`] or [`Coding::Deflate`]).
  #[inline]
  pub fn has_transform(&self) -> bool {
    self
      .decode_order()
      .iter()
      .any(|&coding| !matches!(coding, Coding::Identity))
  }

  /// Returns a copy of this stack with [`Coding::Identity`] entries removed,
  /// preserving decode order.
  pub(crate) fn without_identity(self) -> Self {
    let mut out = Self::empty();
    for &coding in self.decode_order() {
      if matches!(coding, Coding::Identity) {
        continue;
      }
      let idx = out.len();
      if let Some(slot) = out.codings.get_mut(idx) {
        *slot = coding;
        out.len = out.len.saturating_add(1);
      }
    }
    out
  }
}

/// Parses one or more `Content-Encoding` field lines (RFC 9110 §8.4) into a
/// [`CodingStack`] ordered for decoding (right-to-left).
///
/// Repeated field lines are walked as a single comma-separated list per
/// RFC 9110 §5.2 and §5.6.1.2, ignoring empty list elements and trimming OWS.
/// `max_stack` (clamped to [`MAX_CODING_STACK_CAPACITY`]) bounds the number of
/// non-`identity` codings that would be undone; `identity` entries do not count
/// toward `max_stack`, while total non-empty tokens remain capped at
/// [`MAX_CODING_STACK_CAPACITY`].
///
/// # Errors
///
/// - [`CodingError::InvalidToken`] if any element is not an RFC 9110 §5.6.2
///   `token`.
/// - [`CodingError::StackTooDeep`] if the number of non-`identity` codings
///   exceeds `max_stack`, or total non-empty tokens exceed
///   [`MAX_CODING_STACK_CAPACITY`].
/// - [`CodingError::UnsupportedCoding`] if an element is a valid `token` not
///   in `{gzip, x-gzip, deflate, identity}`.
pub fn parse_content_encoding<'a, I>(lines: I, max_stack: usize) -> Result<CodingStack, CodingError>
where
  I: IntoIterator<Item = &'a [u8]>,
{
  let cap = max_stack.min(MAX_CODING_STACK_CAPACITY);
  let mut applied = [Coding::Identity; MAX_CODING_STACK_CAPACITY];
  let mut count: usize = 0;
  let mut transforms: usize = 0;

  for line in lines {
    for element in list_elements(line) {
      if !is_token(element) {
        return Err(CodingError::InvalidToken);
      }
      if count >= MAX_CODING_STACK_CAPACITY {
        return Err(CodingError::StackTooDeep);
      }
      let coding = Coding::parse_token(element).ok_or(CodingError::UnsupportedCoding)?;
      if !matches!(coding, Coding::Identity) {
        if transforms >= cap {
          return Err(CodingError::StackTooDeep);
        }
        transforms = transforms.saturating_add(1);
      }
      let Some(slot) = applied.get_mut(count) else {
        return Err(CodingError::StackTooDeep);
      };
      *slot = coding;
      count = count.saturating_add(1);
    }
  }

  let mut stack = CodingStack::empty();
  let populated = applied.get(..count).unwrap_or(&[]);
  for &coding in populated.iter().rev() {
    let idx = stack.len();
    if let Some(slot) = stack.codings.get_mut(idx) {
      *slot = coding;
      stack.len = stack.len.saturating_add(1);
    }
  }
  Ok(stack)
}
