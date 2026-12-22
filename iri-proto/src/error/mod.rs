//! Parse, resolution, and normalisation error types.

#[cfg(test)]
mod tests;

use uri_proto::BufferTooSmall;

/// Where and why an input is not the RFC 3987 production its parser reads.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct IriError {
  kind: IriErrorKind,
  at: usize,
}

impl IriError {
  #[allow(dead_code, reason = "constructed by PR 2 parser")]
  pub(crate) const fn new(kind: IriErrorKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// The production or rule that failed.
  pub const fn kind(&self) -> IriErrorKind {
    self.kind
  }

  /// Byte offset into the parsed input.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl core::fmt::Display for IriError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "{} at byte {}", self.kind.message(), self.at)
  }
}

impl core::error::Error for IriError {}

/// Which RFC 3987 production or syntax rule an [`IriError`] reports.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum IriErrorKind {
  /// IRI required a scheme (`Iri::parse`) but none was present.
  MissingScheme,
  /// Disallowed character in `scheme` (RFC 3987 §2.2).
  Scheme,
  /// Disallowed character in `iuserinfo` (RFC 3987 §2.2).
  Userinfo,
  /// Disallowed character in `ireg-name` (RFC 3987 §2.2).
  Host,
  /// Invalid `IP-literal` (`[...]` IPv6 or IPvFuture, RFC 3987 §2.2).
  IpLiteral,
  /// Non-ASCII-digit in `port` (RFC 3987 §2.2).
  Port,
  /// Disallowed character in `ipath` (including `iprivate` outside `iquery`).
  Path,
  /// Colon `:` in the first segment of a relative `ipath-noscheme`.
  ColonInFirstSegment,
  /// Disallowed character in `iquery` (RFC 3987 §2.2).
  Query,
  /// Disallowed character in `ifragment` (RFC 3987 §2.2).
  Fragment,
  /// Malformed `%XX` percent-encoding (truncated or non-HEXDIG).
  Percent,
}

impl IriErrorKind {
  pub(crate) const fn message(self) -> &'static str {
    match self {
      Self::MissingScheme => "missing scheme",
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

/// Error returned by `Iri::resolve_into` and `Iri::resolve_to_string`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResolveError {
  /// Caller buffer `out` was smaller than `Iri::resolved_max_len`.
  BufferTooSmall(BufferTooSmall),
  /// RFC 3986 §5.2.4 / RFC 3987 §6.5: dot-segment removal on an authority-less
  /// target path produced a path starting with `//`, which cannot be serialized
  /// without reinterpreting the first segment as an authority.
  AuthoritylessDoubleSlash,
}

impl core::fmt::Display for ResolveError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::BufferTooSmall(err) => core::fmt::Display::fmt(err, f),
      Self::AuthoritylessDoubleSlash => {
        f.write_str("resolved IRI without authority has a path beginning with //")
      }
    }
  }
}

impl core::error::Error for ResolveError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::BufferTooSmall(err) => Some(err),
      Self::AuthoritylessDoubleSlash => None,
    }
  }
}

impl From<BufferTooSmall> for ResolveError {
  fn from(err: BufferTooSmall) -> Self {
    Self::BufferTooSmall(err)
  }
}

/// Error returned by `Iri::normalize_into` and `Iri::normalize_to_string`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NormalizeError {
  /// Caller buffer `out` was smaller than `Iri::normalized_max_len`.
  BufferTooSmall(BufferTooSmall),
  /// RFC 3987 §5.3.2.4: percent-decoding and dot-segment removal on an
  /// authority-less IRI produced a path starting with `//`.
  AuthoritylessDoubleSlash,
}

impl core::fmt::Display for NormalizeError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::BufferTooSmall(err) => core::fmt::Display::fmt(err, f),
      Self::AuthoritylessDoubleSlash => {
        f.write_str("normalized IRI without authority has a path beginning with //")
      }
    }
  }
}

impl core::error::Error for NormalizeError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::BufferTooSmall(err) => Some(err),
      Self::AuthoritylessDoubleSlash => None,
    }
  }
}

impl From<BufferTooSmall> for NormalizeError {
  fn from(err: BufferTooSmall) -> Self {
    Self::BufferTooSmall(err)
  }
}
