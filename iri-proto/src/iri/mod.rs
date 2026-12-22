//! RFC 3987 IRI, IRI-reference, authority, and host types.

mod convert;
mod ip;
pub(crate) mod normalize;
pub(crate) mod parse;
pub(crate) mod resolve;
#[cfg(test)]
mod tests;

pub use convert::MappedToUri;
pub use normalize::NormalizeMode;

use core::hash::{Hash, Hasher};

use uri_proto::PortTooLarge;

use crate::{
  class::is_bidi_format_char,
  error::{IriError, IriErrorKind},
};

use parse::SchemeMode;

pub(crate) const FLAG_SCHEME: u8 = 1 << 0;
pub(crate) const FLAG_AUTHORITY: u8 = 1 << 1;
pub(crate) const FLAG_USERINFO: u8 = 1 << 2;
pub(crate) const FLAG_PORT: u8 = 1 << 3;
pub(crate) const FLAG_QUERY: u8 = 1 << 4;
pub(crate) const FLAG_FRAGMENT: u8 = 1 << 5;
pub(crate) const FLAG_ASCII: u8 = 1 << 6;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum HostKind {
  None,
  Ipv4,
  Ipv6,
  IpvFuture,
  RegName,
}

impl From<uri_proto::Host<'_>> for HostKind {
  #[inline]
  fn from(host: uri_proto::Host<'_>) -> Self {
    match host {
      uri_proto::Host::Ipv4(_) => Self::Ipv4,
      uri_proto::Host::Ipv6(_) => Self::Ipv6,
      uri_proto::Host::IpvFuture(_) => Self::IpvFuture,
      uri_proto::Host::RegName(_) => Self::RegName,
    }
  }
}

#[inline]
pub(crate) fn slice_str(s: &str, start: usize, end: usize) -> &str {
  s.get(start..end).unwrap_or_default()
}

/// A borrowed RFC 3987 §2.2 IRI-reference (`IRI-reference = IRI / irelative-ref`).
///
/// Component accessors return verbatim slices without decoding, case folding,
/// or Unicode normalization. `PartialEq`, `Eq`, and `Hash` follow RFC 3987
/// §5.3.1 simple string comparison on [`Self::as_str`]. `Display` writes the
/// input verbatim; `Debug` prints structural metadata only and withholds every
/// IRI byte.
#[derive(Copy, Clone)]
pub struct IriRef<'a> {
  pub(crate) src: &'a str,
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
  core::mem::size_of::<IriRef<'static>>() <= core::mem::size_of::<usize>().saturating_mul(12)
);

impl<'a> IriRef<'a> {
  /// Parses an RFC 3987 §2.2 `IRI-reference = IRI / irelative-ref`.
  pub fn parse(input: &'a str) -> Result<Self, IriError> {
    parse::parse_iri_ref(input, SchemeMode::Optional, true)
  }

  /// The full input slice as parsed.
  #[must_use]
  pub const fn as_str(&self) -> &'a str {
    self.src
  }

  /// Returns `true` if every byte in this reference is US-ASCII (`< 0x80`).
  #[must_use]
  pub const fn is_ascii(&self) -> bool {
    (self.flags & FLAG_ASCII) != 0
  }

  /// Returns `true` if this reference has no scheme (`irelative-ref`).
  #[must_use]
  pub const fn is_relative(&self) -> bool {
    (self.flags & FLAG_SCHEME) == 0
  }

  /// Upgrades to an [`Iri`] if a scheme is present, or `None` for a relative reference.
  #[must_use]
  pub const fn as_iri(&self) -> Option<Iri<'a>> {
    if self.is_relative() {
      None
    } else {
      Some(Iri { inner: *self })
    }
  }

  /// RFC 3987 §2.2 `scheme`, as written. `None` for a relative reference.
  #[must_use]
  pub fn scheme(&self) -> Option<&'a str> {
    if self.is_relative() {
      None
    } else {
      Some(slice_str(self.src, 0, self.scheme_end))
    }
  }

  /// ASCII case-insensitive scheme comparison; `false` for a relative reference.
  #[must_use]
  pub fn scheme_is(&self, scheme: &str) -> bool {
    self
      .scheme()
      .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
  }

  /// RFC 3987 §2.2 `iauthority`, when preceded by `//`.
  ///
  /// Returns `Some` with an empty authority for `//` and for `file:///p`.
  #[must_use]
  pub fn authority(&self) -> Option<IriAuthority<'a>> {
    if (self.flags & FLAG_AUTHORITY) == 0 {
      return None;
    }
    let auth_start = if self.is_relative() {
      2
    } else {
      self.scheme_end.saturating_add(3)
    };
    let auth_src = slice_str(self.src, auth_start, self.authority_end);
    let has_userinfo = (self.flags & FLAG_USERINFO) != 0;
    let userinfo_end = if has_userinfo {
      self.userinfo_at.saturating_sub(auth_start)
    } else {
      0
    };
    let host_start = if has_userinfo {
      userinfo_end.saturating_add(1)
    } else {
      0
    };
    let has_port = (self.flags & FLAG_PORT) != 0;
    let host_end = if has_port {
      self.port_colon.saturating_sub(auth_start)
    } else {
      auth_src.len()
    };
    let is_ascii = self.is_ascii() || auth_src.is_ascii();
    Some(IriAuthority {
      src: auth_src,
      userinfo_end,
      host_start,
      host_end,
      host_kind: self.host_kind,
      has_userinfo,
      has_port,
      is_ascii,
    })
  }

  /// RFC 3987 §2.2 `ipath`; may be empty.
  #[must_use]
  pub fn path(&self) -> &'a str {
    let path_start = if (self.flags & FLAG_AUTHORITY) != 0 {
      self.authority_end
    } else if !self.is_relative() {
      self.scheme_end.saturating_add(1)
    } else {
      0
    };
    slice_str(self.src, path_start, self.path_end)
  }

  /// RFC 3987 §2.2 `iquery`, after its `?`. `None` with no `?`; `Some("")` for a trailing `?`.
  #[must_use]
  pub fn query(&self) -> Option<&'a str> {
    if (self.flags & FLAG_QUERY) == 0 {
      None
    } else {
      Some(slice_str(
        self.src,
        self.path_end.saturating_add(1),
        self.query_end,
      ))
    }
  }

  /// RFC 3987 §2.2 `ifragment`, after its `#`. `None` with no `#`; `Some("")` for a trailing `#`.
  #[must_use]
  pub fn fragment(&self) -> Option<&'a str> {
    if (self.flags & FLAG_FRAGMENT) == 0 {
      None
    } else {
      Some(slice_str(
        self.src,
        self.query_end.saturating_add(1),
        self.src.len(),
      ))
    }
  }

  /// Returns `true` if this reference contains any Unicode bidirectional
  /// formatting control (`Bidi_Control`: RFC 3987 §4.1 LRM/RLM/LRE/RLE/LRO/RLO/PDF
  /// plus Unicode 6.3 ALM/LRI/RLI/FSI/PDI).
  ///
  /// Returns `false` in O(1) when [`Self::is_ascii`] is `true`.
  #[must_use]
  pub fn has_bidi_format_chars(&self) -> bool {
    if self.is_ascii() {
      return false;
    }
    self.src.chars().any(is_bidi_format_char)
  }
}

impl<'a> From<uri_proto::UriRef<'a>> for IriRef<'a> {
  /// O(1) zero-reparse upcast: per RFC 3987 §3.1, every URI is by definition an IRI.
  fn from(uri: uri_proto::UriRef<'a>) -> Self {
    let src = uri.as_str();
    let mut flags = FLAG_ASCII;
    let (scheme_end, after_scheme) = match uri.scheme() {
      Some(scheme) => {
        flags |= FLAG_SCHEME;
        (scheme.len(), scheme.len().saturating_add(1))
      }
      None => (0, 0),
    };
    let (authority_end, userinfo_at, port_colon, host_kind, path_start) = match uri.authority() {
      Some(auth) => {
        flags |= FLAG_AUTHORITY;
        let auth_start = after_scheme.saturating_add(2);
        let auth_end = auth_start.saturating_add(auth.as_str().len());
        let (ui_at, host_start) = match auth.userinfo() {
          Some(ui) => {
            flags |= FLAG_USERINFO;
            let at = auth_start.saturating_add(ui.len());
            (at, at.saturating_add(1))
          }
          None => (0, auth_start),
        };
        let host_end = host_start.saturating_add(auth.host_str().len());
        let p_colon = if auth.port_str().is_some() {
          flags |= FLAG_PORT;
          host_end
        } else {
          0
        };
        (
          auth_end,
          ui_at,
          p_colon,
          HostKind::from(auth.host()),
          auth_end,
        )
      }
      None => (0, 0, 0, HostKind::None, after_scheme),
    };
    let path_end = path_start.saturating_add(uri.path().len());
    let query_end = match uri.query() {
      Some(q) => {
        flags |= FLAG_QUERY;
        path_end.saturating_add(1).saturating_add(q.len())
      }
      None => path_end,
    };
    if uri.fragment().is_some() {
      flags |= FLAG_FRAGMENT;
    }
    Self {
      src,
      scheme_end,
      authority_end,
      userinfo_at,
      port_colon,
      path_end,
      query_end,
      flags,
      host_kind,
    }
  }
}

impl PartialEq<IriRef<'_>> for IriRef<'_> {
  #[inline]
  fn eq(&self, other: &IriRef<'_>) -> bool {
    self.as_str() == other.as_str()
  }
}

impl Eq for IriRef<'_> {}

impl Hash for IriRef<'_> {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_str().hash(state);
  }
}

impl core::fmt::Debug for IriRef<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("IriRef")
      .field("len", &self.src.len())
      .field("has_scheme", &(!self.is_relative()))
      .field("has_authority", &((self.flags & FLAG_AUTHORITY) != 0))
      .field("host_kind", &self.host_kind)
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .field("fragment_len", &self.fragment().map(str::len))
      .field("is_ascii", &self.is_ascii())
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for IriRef<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// A borrowed RFC 3987 §2.2 IRI (`IRI = scheme ":" ihier-part [ "?" iquery ] [ "#" ifragment ]`).
///
/// Component accessors return verbatim slices without decoding, case folding,
/// or Unicode normalization. `PartialEq`, `Eq`, and `Hash` follow RFC 3987
/// §5.3.1 simple string comparison on [`Self::as_str`]. `Display` writes the
/// input verbatim; `Debug` prints structural metadata only and withholds every
/// IRI byte.
#[derive(Copy, Clone)]
pub struct Iri<'a> {
  pub(crate) inner: IriRef<'a>,
}

const _: () =
  assert!(core::mem::size_of::<Iri<'static>>() <= core::mem::size_of::<usize>().saturating_mul(12));

impl<'a> Iri<'a> {
  /// Parses an RFC 3987 §2.2 `IRI`.
  pub fn parse(input: &'a str) -> Result<Self, IriError> {
    parse::parse_iri_ref(input, SchemeMode::Required, true).map(|inner| Self { inner })
  }

  /// The full input slice as parsed.
  #[must_use]
  pub const fn as_str(&self) -> &'a str {
    self.inner.as_str()
  }

  /// Views this IRI as an [`IriRef`].
  #[must_use]
  pub const fn as_ref_iri(&self) -> IriRef<'a> {
    self.inner
  }

  /// Returns `true` if every byte in this IRI is US-ASCII (`< 0x80`).
  #[must_use]
  pub const fn is_ascii(&self) -> bool {
    self.inner.is_ascii()
  }

  /// RFC 3987 §2.2 `scheme`, as written.
  #[must_use]
  pub fn scheme(&self) -> &'a str {
    slice_str(self.inner.src, 0, self.inner.scheme_end)
  }

  /// ASCII case-insensitive scheme comparison.
  #[must_use]
  pub fn scheme_is(&self, scheme: &str) -> bool {
    self.scheme().eq_ignore_ascii_case(scheme)
  }

  /// RFC 3987 §2.2 `iauthority`, when preceded by `//`.
  #[must_use]
  pub fn authority(&self) -> Option<IriAuthority<'a>> {
    self.inner.authority()
  }

  /// RFC 3987 §2.2 `ipath`; may be empty.
  #[must_use]
  pub fn path(&self) -> &'a str {
    self.inner.path()
  }

  /// RFC 3987 §2.2 `iquery`, after its `?`. `None` with no `?`; `Some("")` for a trailing `?`.
  #[must_use]
  pub fn query(&self) -> Option<&'a str> {
    self.inner.query()
  }

  /// RFC 3987 §2.2 `ifragment`, after its `#`. `None` with no `#`; `Some("")` for a trailing `#`.
  #[must_use]
  pub fn fragment(&self) -> Option<&'a str> {
    self.inner.fragment()
  }

  /// Returns `true` if this IRI contains any Unicode bidirectional formatting
  /// control (`Bidi_Control`).
  ///
  /// Returns `false` in O(1) when [`Self::is_ascii`] is `true`.
  #[must_use]
  pub fn has_bidi_format_chars(&self) -> bool {
    self.inner.has_bidi_format_chars()
  }
}

impl<'a> From<Iri<'a>> for IriRef<'a> {
  #[inline]
  fn from(iri: Iri<'a>) -> Self {
    iri.inner
  }
}

impl<'a> TryFrom<IriRef<'a>> for Iri<'a> {
  type Error = IriError;

  #[inline]
  fn try_from(iri_ref: IriRef<'a>) -> Result<Self, Self::Error> {
    iri_ref
      .as_iri()
      .ok_or_else(|| IriError::new(IriErrorKind::MissingScheme, 0))
  }
}

impl<'a> From<uri_proto::Uri<'a>> for Iri<'a> {
  /// O(1) zero-reparse upcast: per RFC 3987 §3.1, every URI is by definition an IRI.
  #[inline]
  fn from(uri: uri_proto::Uri<'a>) -> Self {
    let uri_ref: uri_proto::UriRef<'a> = uri.into();
    Self {
      inner: IriRef::from(uri_ref),
    }
  }
}

impl PartialEq<Iri<'_>> for Iri<'_> {
  #[inline]
  fn eq(&self, other: &Iri<'_>) -> bool {
    self.as_str() == other.as_str()
  }
}

impl Eq for Iri<'_> {}

impl Hash for Iri<'_> {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_str().hash(state);
  }
}

impl core::fmt::Debug for Iri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Iri")
      .field("len", &self.inner.src.len())
      .field("scheme_len", &self.scheme().len())
      .field("has_authority", &((self.inner.flags & FLAG_AUTHORITY) != 0))
      .field("host_kind", &self.inner.host_kind)
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .field("fragment_len", &self.fragment().map(str::len))
      .field("is_ascii", &self.is_ascii())
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for Iri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// A borrowed RFC 3987 §2.2 authority (`iauthority = [ iuserinfo "@" ] ihost [ ":" port ]`).
///
/// `Display` writes the authority verbatim; `Debug` prints structural metadata
/// only and withholds all authority bytes.
#[derive(Copy, Clone)]
pub struct IriAuthority<'a> {
  pub(crate) src: &'a str,
  pub(crate) userinfo_end: usize,
  pub(crate) host_start: usize,
  pub(crate) host_end: usize,
  pub(crate) host_kind: HostKind,
  pub(crate) has_userinfo: bool,
  pub(crate) has_port: bool,
  pub(crate) is_ascii: bool,
}

impl<'a> IriAuthority<'a> {
  /// Parses an RFC 3987 §2.2 `iauthority`; the whole input is one authority.
  pub fn parse(input: &'a str) -> Result<Self, IriError> {
    parse::parse_authority(input)
  }

  /// The authority slice as written.
  #[must_use]
  pub const fn as_str(&self) -> &'a str {
    self.src
  }

  /// Returns `true` if every byte in this authority is US-ASCII (`< 0x80`).
  #[must_use]
  pub const fn is_ascii(&self) -> bool {
    self.is_ascii
  }

  /// RFC 3987 §2.2 `iuserinfo`, without its `@`.
  #[must_use]
  pub fn userinfo(&self) -> Option<&'a str> {
    if self.has_userinfo {
      Some(slice_str(self.src, 0, self.userinfo_end))
    } else {
      None
    }
  }

  /// RFC 3987 §2.2 `ihost`. IP-literal payloads never carry brackets.
  #[must_use]
  pub fn host(&self) -> IriHost<'a> {
    match self.host_kind {
      HostKind::None | HostKind::RegName => {
        IriHost::RegName(slice_str(self.src, self.host_start, self.host_end))
      }
      HostKind::Ipv4 => IriHost::Ipv4(slice_str(self.src, self.host_start, self.host_end)),
      HostKind::Ipv6 => IriHost::Ipv6(slice_str(
        self.src,
        self.host_start.saturating_add(1),
        self.host_end.saturating_sub(1),
      )),
      HostKind::IpvFuture => IriHost::IpvFuture(slice_str(
        self.src,
        self.host_start.saturating_add(1),
        self.host_end.saturating_sub(1),
      )),
    }
  }

  /// RFC 3987 §2.2 `ihost`, as written: an IP literal keeps its brackets.
  #[must_use]
  pub fn host_str(&self) -> &'a str {
    slice_str(self.src, self.host_start, self.host_end)
  }

  /// RFC 3986 §3.2.3 `port`: `None` when absent, `Some("")` for `host:`, `Some("8080")` for digits.
  #[must_use]
  pub fn port_str(&self) -> Option<&'a str> {
    if self.has_port {
      Some(slice_str(
        self.src,
        self.host_end.saturating_add(1),
        self.src.len(),
      ))
    } else {
      None
    }
  }

  /// Parses the port digits as `u16`: `Ok(None)` when absent or empty; `Ok(Some(0))` is possible.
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

  /// Returns `true` if this authority contains any Unicode bidirectional
  /// formatting control (`Bidi_Control`).
  ///
  /// Returns `false` in O(1) when [`Self::is_ascii`] is `true`.
  #[must_use]
  pub fn has_bidi_format_chars(&self) -> bool {
    if self.is_ascii() {
      return false;
    }
    self.src.chars().any(is_bidi_format_char)
  }
}

impl<'a> From<uri_proto::Authority<'a>> for IriAuthority<'a> {
  /// O(1) zero-reparse upcast from an RFC 3986 authority.
  fn from(auth: uri_proto::Authority<'a>) -> Self {
    let src = auth.as_str();
    let (userinfo_end, has_userinfo, host_start) = match auth.userinfo() {
      Some(ui) => (ui.len(), true, ui.len().saturating_add(1)),
      None => (0, false, 0),
    };
    let host_end = host_start.saturating_add(auth.host_str().len());
    Self {
      src,
      userinfo_end,
      host_start,
      host_end,
      host_kind: HostKind::from(auth.host()),
      has_userinfo,
      has_port: auth.port_str().is_some(),
      is_ascii: true,
    }
  }
}

impl PartialEq<IriAuthority<'_>> for IriAuthority<'_> {
  #[inline]
  fn eq(&self, other: &IriAuthority<'_>) -> bool {
    self.as_str() == other.as_str()
  }
}

impl Eq for IriAuthority<'_> {}

impl Hash for IriAuthority<'_> {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.as_str().hash(state);
  }
}

impl core::fmt::Debug for IriAuthority<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("IriAuthority")
      .field("len", &self.src.len())
      .field("has_userinfo", &self.has_userinfo)
      .field("host_kind", &self.host_kind)
      .field("has_port", &self.has_port)
      .field("is_ascii", &self.is_ascii)
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for IriAuthority<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// RFC 3987 §2.2 `ihost = IP-literal / IPv4address / ireg-name`.
///
/// `Display` writes the host text (with `[...]` brackets around `Ipv6` and
/// `IpvFuture`); `Debug` prints the variant, length, and ASCII flag only,
/// withholding all host bytes.
#[derive(Copy, Clone)]
pub enum IriHost<'a> {
  /// Dotted-quad IPv4 address (`IPv4address`).
  Ipv4(&'a str),
  /// IPv6 address text inside `[...]` (brackets stripped).
  Ipv6(&'a str),
  /// `IPvFuture` text inside `[...]` (brackets stripped).
  IpvFuture(&'a str),
  /// Internationalized registered name (`ireg-name`, may contain non-ASCII UTF-8 `ucschar`).
  RegName(&'a str),
}

impl<'a> IriHost<'a> {
  /// The host payload. IP-literal payloads never carry brackets; [`IriAuthority::host_str`]
  /// returns the bracketed form.
  #[must_use]
  pub const fn as_str(&self) -> &'a str {
    match *self {
      Self::Ipv4(s) | Self::Ipv6(s) | Self::IpvFuture(s) | Self::RegName(s) => s,
    }
  }

  /// Returns `true` if every byte in this host is US-ASCII (`< 0x80`).
  #[must_use]
  pub const fn is_ascii(&self) -> bool {
    match *self {
      Self::Ipv4(_) | Self::Ipv6(_) | Self::IpvFuture(_) => true,
      Self::RegName(s) => s.is_ascii(),
    }
  }
}

impl<'a> From<uri_proto::Host<'a>> for IriHost<'a> {
  /// O(1) zero-reparse upcast from an RFC 3986 host.
  #[inline]
  fn from(host: uri_proto::Host<'a>) -> Self {
    match host {
      uri_proto::Host::Ipv4(s) => Self::Ipv4(s),
      uri_proto::Host::Ipv6(s) => Self::Ipv6(s),
      uri_proto::Host::IpvFuture(s) => Self::IpvFuture(s),
      uri_proto::Host::RegName(s) => Self::RegName(s),
    }
  }
}

impl PartialEq<IriHost<'_>> for IriHost<'_> {
  #[inline]
  fn eq(&self, other: &IriHost<'_>) -> bool {
    match (*self, *other) {
      (IriHost::Ipv4(a), IriHost::Ipv4(b))
      | (IriHost::Ipv6(a), IriHost::Ipv6(b))
      | (IriHost::IpvFuture(a), IriHost::IpvFuture(b))
      | (IriHost::RegName(a), IriHost::RegName(b)) => a == b,
      _ => false,
    }
  }
}

impl Eq for IriHost<'_> {}

impl Hash for IriHost<'_> {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    core::mem::discriminant(self).hash(state);
    self.as_str().hash(state);
  }
}

impl core::fmt::Debug for IriHost<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let (variant, s) = match *self {
      Self::Ipv4(s) => ("Ipv4", s),
      Self::Ipv6(s) => ("Ipv6", s),
      Self::IpvFuture(s) => ("IpvFuture", s),
      Self::RegName(s) => ("RegName", s),
    };
    f.debug_struct("IriHost")
      .field("variant", &variant)
      .field("len", &s.len())
      .field("is_ascii", &self.is_ascii())
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for IriHost<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match *self {
      Self::Ipv4(s) | Self::RegName(s) => f.write_str(s),
      Self::Ipv6(s) | Self::IpvFuture(s) => write!(f, "[{s}]"),
    }
  }
}
