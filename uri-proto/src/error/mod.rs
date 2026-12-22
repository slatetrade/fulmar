//! Parse error, kind, and output buffer size error types.

#[cfg(test)]
mod tests;

/// Where and why an input is not the production its parser reads.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UriError {
  kind: UriErrorKind,
  at: usize,
}

impl UriError {
  pub(crate) const fn new(kind: UriErrorKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// The production or rule that failed.
  pub const fn kind(&self) -> UriErrorKind {
    self.kind
  }

  /// Byte offset into the parsed input.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl core::fmt::Display for UriError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "{} at byte {}", self.kind.message(), self.at)
  }
}

impl core::error::Error for UriError {}

/// Which RFC 3986 production or syntax rule a [`UriError`] reports.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum UriErrorKind {
  /// Invalid scheme (RFC 3986 §3.1).
  Scheme,
  /// Invalid userinfo (RFC 3986 §3.2.1).
  Userinfo,
  /// Invalid host (RFC 3986 §3.2.2).
  Host,
  /// Invalid IP literal (RFC 3986 §3.2.2).
  IpLiteral,
  /// Invalid port (RFC 3986 §3.2.3).
  Port,
  /// Invalid path (RFC 3986 §3.3).
  Path,
  /// Colon in the first segment of a relative-path reference (RFC 3986 §3.3, §4.2).
  ColonInFirstSegment,
  /// Invalid query (RFC 3986 §3.4).
  Query,
  /// Invalid fragment (RFC 3986 §3.5).
  Fragment,
  /// Malformed percent-encoding (RFC 3986 §2.1).
  Percent,
}

impl UriErrorKind {
  pub(crate) const fn message(self) -> &'static str {
    match self {
      Self::Scheme => "invalid scheme",
      Self::Userinfo => "invalid userinfo",
      Self::Host => "invalid host",
      Self::IpLiteral => "invalid IP literal",
      Self::Port => "invalid port",
      Self::Path => "invalid path",
      Self::ColonInFirstSegment => "colon in the first segment of a relative-path reference",
      Self::Query => "invalid query",
      Self::Fragment => "invalid fragment",
      Self::Percent => "malformed percent-encoding",
    }
  }
}

/// The caller's output slice was shorter than the call needed. Nothing was written.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct BufferTooSmall {
  /// Bytes the call needed (an exact length or an upfront worst-case bound
  /// guaranteed to suffice).
  pub need: usize,
  /// Bytes the output slice had available.
  pub have: usize,
}

impl core::fmt::Display for BufferTooSmall {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(
      f,
      "output buffer too small: need {}, have {}",
      self.need, self.have
    )
  }
}

impl core::error::Error for BufferTooSmall {}
