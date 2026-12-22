//! RFC 3986 URI, URI-reference, authority, and host types.

mod ip;
mod normalize;
pub(crate) mod parse;
mod resolve;
#[cfg(test)]
mod tests;

pub use normalize::{NormalizeError, NormalizeMode};
pub use resolve::ResolveError;

use crate::error::UriError;

pub(crate) const FLAG_SCHEME: u8 = 1 << 0;
pub(crate) const FLAG_AUTHORITY: u8 = 1 << 1;
pub(crate) const FLAG_USERINFO: u8 = 1 << 2;
pub(crate) const FLAG_PORT: u8 = 1 << 3;
pub(crate) const FLAG_QUERY: u8 = 1 << 4;
pub(crate) const FLAG_FRAGMENT: u8 = 1 << 5;

#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum HostKind {
  RegName,
  Ipv4,
  Ipv6,
  IpvFuture,
}

#[inline]
pub(crate) fn slice_str(s: &str, start: usize, end: usize) -> &str {
  s.get(start..end).unwrap_or_default()
}

/// Interprets ASCII-by-construction bytes as `str`, returning `""` on the
/// unreachable `Err` arm instead of panicking under the no-panic link proof.
#[inline]
pub(crate) const fn ascii(bytes: &[u8]) -> &str {
  match core::str::from_utf8(bytes) {
    Ok(s) => s,
    Err(_) => "",
  }
}

/// A borrowed RFC 3986 §4.1 URI-reference (`URI-reference = URI / relative-ref`).
///
/// Component accessors return verbatim slices without decoding or case folding,
/// so there is no `PartialEq` implementation (see RFC 3986 §6). `Display`
/// writes the input verbatim; `Debug` prints component lengths only and
/// withholds every input byte.
#[derive(Copy, Clone)]
pub struct UriRef<'a> {
  pub(crate) input: &'a str,
  pub(crate) scheme_end: usize,
  pub(crate) authority_end: usize,
  pub(crate) userinfo_at: usize,
  pub(crate) port_colon: usize,
  pub(crate) path_end: usize,
  pub(crate) query_end: usize,
  pub(crate) flags: u8,
  pub(crate) host_kind: HostKind,
}

const _: () = assert!(
  core::mem::size_of::<UriRef<'static>>() <= core::mem::size_of::<usize>().saturating_mul(12)
);

impl<'a> UriRef<'a> {
  /// RFC 3986 §4.1 `URI-reference = URI / relative-ref`.
  pub fn parse(input: &'a str) -> Result<Self, UriError> {
    parse::parse_uri_ref(input, false)
  }

  /// The full input slice as parsed.
  pub const fn as_str(&self) -> &'a str {
    self.input
  }

  /// RFC 3986 §4.2: no scheme.
  #[inline]
  pub fn is_relative(&self) -> bool {
    (self.flags & FLAG_SCHEME) == 0
  }

  /// Upgrades to a [`Uri`] if a scheme is present, or `None` for a relative reference.
  pub fn as_uri(&self) -> Option<Uri<'a>> {
    if self.is_relative() {
      None
    } else {
      Some(Uri { inner: *self })
    }
  }

  /// RFC 3986 §3.1, as written. `None` for a relative reference.
  pub fn scheme(&self) -> Option<&'a str> {
    if self.is_relative() {
      None
    } else {
      Some(slice_str(self.input, 0, self.scheme_end))
    }
  }

  /// ASCII case-insensitive comparison; `false` for a relative reference.
  pub fn scheme_is(&self, scheme: &str) -> bool {
    self
      .scheme()
      .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
  }

  /// RFC 3986 §3.2. `Some` with an empty authority for `//` and for `file:///p`.
  #[inline]
  pub fn authority(&self) -> Option<Authority<'a>> {
    if (self.flags & FLAG_AUTHORITY) == 0 {
      return None;
    }
    let auth_start = if self.is_relative() {
      2
    } else {
      self.scheme_end.saturating_add(3)
    };
    Some(Authority {
      input: slice_str(self.input, auth_start, self.authority_end),
      userinfo_at: self.userinfo_at.saturating_sub(auth_start),
      port_colon: self.port_colon.saturating_sub(auth_start),
      has_userinfo: (self.flags & FLAG_USERINFO) != 0,
      has_port: (self.flags & FLAG_PORT) != 0,
      host_kind: self.host_kind,
    })
  }

  /// RFC 3986 §3.3, any of the five productions; may be empty.
  #[inline]
  pub fn path(&self) -> &'a str {
    let path_start = if (self.flags & FLAG_AUTHORITY) != 0 {
      self.authority_end
    } else if !self.is_relative() {
      self.scheme_end.saturating_add(1)
    } else {
      0
    };
    slice_str(self.input, path_start, self.path_end)
  }

  /// RFC 3986 §3.4, after its `?`. `None` with no `?`; `Some("")` for a trailing `?`.
  #[inline]
  pub fn query(&self) -> Option<&'a str> {
    if (self.flags & FLAG_QUERY) == 0 {
      None
    } else {
      Some(slice_str(
        self.input,
        self.path_end.saturating_add(1),
        self.query_end,
      ))
    }
  }

  /// RFC 3986 §3.5, after its `#`. `None` with no `#`; `Some("")` for a trailing `#`.
  #[inline]
  pub fn fragment(&self) -> Option<&'a str> {
    if (self.flags & FLAG_FRAGMENT) == 0 {
      None
    } else {
      Some(slice_str(
        self.input,
        self.query_end.saturating_add(1),
        self.input.len(),
      ))
    }
  }
}

impl core::fmt::Debug for UriRef<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("UriRef")
      .field("scheme_len", &self.scheme().map(str::len))
      .field(
        "authority_len",
        &self.authority().map(|auth| auth.as_str().len()),
      )
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .field("fragment_len", &self.fragment().map(str::len))
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for UriRef<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// A borrowed RFC 3986 §3 URI (`URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]`).
///
/// Component accessors return verbatim slices without decoding or case folding,
/// so there is no `PartialEq` implementation (see RFC 3986 §6; use
/// [`Uri::eq_normalized`] for equivalence comparison). `Display` writes the
/// input verbatim; `Debug` prints component lengths only and withholds every
/// input byte.
#[derive(Copy, Clone)]
pub struct Uri<'a> {
  inner: UriRef<'a>,
}

const _: () =
  assert!(core::mem::size_of::<Uri<'static>>() <= core::mem::size_of::<usize>().saturating_mul(12));

impl<'a> Uri<'a> {
  /// RFC 3986 §3 `URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]`.
  pub fn parse(input: &'a str) -> Result<Self, UriError> {
    parse::parse_uri_ref(input, true).map(|inner| Self { inner })
  }

  /// The full input slice as parsed.
  pub const fn as_str(&self) -> &'a str {
    self.inner.as_str()
  }

  /// RFC 3986 §3.1 scheme, as written.
  #[inline]
  pub fn scheme(&self) -> &'a str {
    slice_str(self.inner.input, 0, self.inner.scheme_end)
  }

  /// ASCII case-insensitive scheme comparison.
  pub fn scheme_is(&self, scheme: &str) -> bool {
    self.scheme().eq_ignore_ascii_case(scheme)
  }

  /// RFC 3986 §3.2 authority, when preceded by `//`.
  #[inline]
  pub fn authority(&self) -> Option<Authority<'a>> {
    self.inner.authority()
  }

  /// RFC 3986 §3.3, any of the five productions; may be empty.
  #[inline]
  pub fn path(&self) -> &'a str {
    self.inner.path()
  }

  /// RFC 3986 §3.4, after its `?`. `None` with no `?`; `Some("")` for a trailing `?`.
  #[inline]
  pub fn query(&self) -> Option<&'a str> {
    self.inner.query()
  }

  /// RFC 3986 §3.5, after its `#`. `None` with no `#`; `Some("")` for a trailing `#`.
  #[inline]
  pub fn fragment(&self) -> Option<&'a str> {
    self.inner.fragment()
  }

  /// Returns a [`Uri`] over the same slice with any `#fragment` removed.
  ///
  /// Runs in O(1) without allocating across every feature tier. When `self`
  /// carries no fragment, returns `*self` unchanged; otherwise slices off `#`
  /// and everything after it so [`Uri::fragment`] is `None` while all earlier
  /// components stay verbatim.
  #[inline]
  #[must_use]
  pub fn without_fragment(&self) -> Uri<'a> {
    if (self.inner.flags & FLAG_FRAGMENT) == 0 {
      return *self;
    }
    Uri {
      inner: UriRef {
        input: slice_str(self.inner.input, 0, self.inner.query_end),
        flags: self.inner.flags & !FLAG_FRAGMENT,
        ..self.inner
      },
    }
  }
}

impl<'a> From<Uri<'a>> for UriRef<'a> {
  fn from(uri: Uri<'a>) -> Self {
    uri.inner
  }
}

impl core::fmt::Debug for Uri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Uri")
      .field("scheme_len", &self.scheme().len())
      .field(
        "authority_len",
        &self.authority().map(|auth| auth.as_str().len()),
      )
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .field("fragment_len", &self.fragment().map(str::len))
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for Uri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// A borrowed RFC 3986 §3.2 authority (`authority = [ userinfo "@" ] host [ ":" port ]`).
///
/// `Display` writes the authority verbatim; `Debug` prints component lengths
/// and host kind only, withholding all input bytes.
#[derive(Copy, Clone)]
pub struct Authority<'a> {
  pub(crate) input: &'a str,
  pub(crate) userinfo_at: usize,
  pub(crate) port_colon: usize,
  pub(crate) has_userinfo: bool,
  pub(crate) has_port: bool,
  pub(crate) host_kind: HostKind,
}

impl<'a> Authority<'a> {
  /// RFC 3986 §3.2 `authority = [ userinfo "@" ] host [ ":" port ]`; the whole input is one authority.
  pub fn parse(input: &'a str) -> Result<Self, UriError> {
    parse::parse_authority(input)
  }

  /// The authority slice as written.
  pub const fn as_str(&self) -> &'a str {
    self.input
  }

  /// RFC 3986 §3.2.1 userinfo, without its `@`.
  #[inline]
  pub fn userinfo(&self) -> Option<&'a str> {
    if self.has_userinfo {
      Some(slice_str(self.input, 0, self.userinfo_at))
    } else {
      None
    }
  }

  #[inline]
  fn host_bounds(&self) -> (usize, usize) {
    let start = if self.has_userinfo {
      self.userinfo_at.saturating_add(1)
    } else {
      0
    };
    let end = if self.has_port {
      self.port_colon
    } else {
      self.input.len()
    };
    (start, end)
  }

  /// RFC 3986 §3.2.2 host. The payload never carries brackets.
  #[inline]
  pub fn host(&self) -> Host<'a> {
    let (start, end) = self.host_bounds();
    match self.host_kind {
      HostKind::RegName => Host::RegName(slice_str(self.input, start, end)),
      HostKind::Ipv4 => Host::Ipv4(slice_str(self.input, start, end)),
      HostKind::Ipv6 => Host::Ipv6(slice_str(
        self.input,
        start.saturating_add(1),
        end.saturating_sub(1),
      )),
      HostKind::IpvFuture => Host::IpvFuture(slice_str(
        self.input,
        start.saturating_add(1),
        end.saturating_sub(1),
      )),
    }
  }

  /// RFC 3986 §3.2.2 host, as written: an IP literal keeps its brackets.
  #[inline]
  pub fn host_str(&self) -> &'a str {
    let (start, end) = self.host_bounds();
    slice_str(self.input, start, end)
  }

  /// RFC 3986 §3.2.3: `None` when absent, `Some("")` for `host:`, `Some("8080")` for digits.
  #[inline]
  pub fn port_str(&self) -> Option<&'a str> {
    if self.has_port {
      Some(slice_str(
        self.input,
        self.port_colon.saturating_add(1),
        self.input.len(),
      ))
    } else {
      None
    }
  }

  /// The digits as a number: `Ok(None)` when absent or empty; `Ok(Some(0))` is possible.
  pub fn port(&self) -> Result<Option<u16>, PortTooLarge> {
    let Some(digits) = self.port_str() else {
      return Ok(None);
    };
    if digits.is_empty() {
      return Ok(None);
    }
    let mut val: u16 = 0;
    for &b in digits.as_bytes() {
      val = val
        .checked_mul(10)
        .and_then(|v| v.checked_add(u16::from(b.saturating_sub(b'0'))))
        .ok_or(PortTooLarge)?;
    }
    Ok(Some(val))
  }
}

impl core::fmt::Debug for Authority<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Authority")
      .field("userinfo_len", &self.userinfo().map(str::len))
      .field("host", &self.host())
      .field("port_len", &self.port_str().map(str::len))
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for Authority<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// RFC 3986 §3.2.2 `host = IP-literal / IPv4address / reg-name`.
#[derive(Copy, Clone)]
pub enum Host<'a> {
  /// `reg-name` as written: may be empty, may hold `%XX`, case as written.
  RegName(&'a str),
  /// `IPv4address`, chosen first-match-wins per RFC 3986 §3.2.2.
  Ipv4(&'a str),
  /// `IPv6address`, without its brackets.
  Ipv6(&'a str),
  /// `IPvFuture`, without its brackets.
  IpvFuture(&'a str),
}

impl<'a> Host<'a> {
  /// The payload. Never brackets; [`Authority::host_str`] is the bracketed form.
  #[inline]
  pub const fn as_str(&self) -> &'a str {
    match *self {
      Self::RegName(s) | Self::Ipv4(s) | Self::Ipv6(s) | Self::IpvFuture(s) => s,
    }
  }
}

impl core::fmt::Debug for Host<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let (name, s) = match *self {
      Self::RegName(s) => ("RegName", s),
      Self::Ipv4(s) => ("Ipv4", s),
      Self::Ipv6(s) => ("Ipv6", s),
      Self::IpvFuture(s) => ("IpvFuture", s),
    };
    f.debug_struct(name)
      .field("len", &s.len())
      .finish_non_exhaustive()
  }
}

/// The port's digits name a number above 65535. RFC 3986 §3.2.3's `port = *DIGIT` has no bound.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct PortTooLarge;

impl core::fmt::Display for PortTooLarge {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("port number exceeds 65535")
  }
}

impl core::error::Error for PortTooLarge {}
