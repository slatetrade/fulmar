//! The versions of HTTP, and the two schemes.

use std::fmt;

/// A version of HTTP. A later one is greater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Version {
  /// HTTP/1.0 (RFC 1945).
  Http10,
  /// HTTP/1.1 (RFC 9112).
  Http11,
  /// HTTP/2 (RFC 9113).
  H2,
  /// HTTP/3 (RFC 9114).
  H3,
}

impl Version {
  /// `HTTP/1.0`, `HTTP/1.1`, `HTTP/2` or `HTTP/3`.
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Http10 => "HTTP/1.0",
      Self::Http11 => "HTTP/1.1",
      Self::H2 => "HTTP/2",
      Self::H3 => "HTTP/3",
    }
  }
}

impl fmt::Display for Version {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// The scheme of a URI that a request can go to (RFC 9110 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
  /// `http`: without TLS, and port 80 unless the URI says another.
  Http,
  /// `https`: with TLS, and port 443 unless the URI says another.
  Https,
}

impl Scheme {
  /// `http` or `https`.
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Http => "http",
      Self::Https => "https",
    }
  }

  /// The port of a URI that names none: 80 or 443.
  pub const fn default_port(self) -> u16 {
    match self {
      Self::Http => 80,
      Self::Https => 443,
    }
  }

  /// Whether a connection for this scheme uses TLS.
  pub const fn is_tls(self) -> bool {
    matches!(self, Self::Https)
  }
}

impl fmt::Display for Scheme {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

#[cfg(test)]
mod tests;
