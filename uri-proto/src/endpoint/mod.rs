//! HTTP(S)/WS(S) endpoint profile, `Host` header derivation, request targets,
//! and base-plus-relative path joining.

mod join;
#[cfg(test)]
mod tests;

pub use join::{BaseEndpoint, JoinError, JoinErrorKind, Joined};

use crate::{
  error::{BufferTooSmall, UriError, UriErrorKind},
  uri::{Host, Uri},
};

/// The four endpoint schemes of RFC 9110 §4.2 and RFC 6455 §3.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum Scheme {
  /// Plaintext HTTP (`http`, default port 80; RFC 9110 §4.2.1).
  Http,
  /// HTTP over TLS (`https`, default port 443; RFC 9110 §4.2.2).
  Https,
  /// Plaintext WebSocket (`ws`, default port 80; RFC 6455 §3).
  Ws,
  /// WebSocket over TLS (`wss`, default port 443; RFC 6455 §3).
  Wss,
}

impl Scheme {
  pub(crate) fn parse(s: &str) -> Option<Self> {
    if s.eq_ignore_ascii_case("http") {
      Some(Self::Http)
    } else if s.eq_ignore_ascii_case("https") {
      Some(Self::Https)
    } else if s.eq_ignore_ascii_case("ws") {
      Some(Self::Ws)
    } else if s.eq_ignore_ascii_case("wss") {
      Some(Self::Wss)
    } else {
      None
    }
  }

  /// Lowercase scheme name, as RFC 3986 §3.1 asks a producer to write it.
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Http => "http",
      Self::Https => "https",
      Self::Ws => "ws",
      Self::Wss => "wss",
    }
  }

  /// `Https` and `Wss`: RFC 9110 §4.2.2 TLS, RFC 6455 §3 secure flag.
  pub const fn is_tls(self) -> bool {
    matches!(self, Self::Https | Self::Wss)
  }

  /// `Ws` and `Wss` (RFC 6455 §3).
  pub const fn is_websocket(self) -> bool {
    matches!(self, Self::Ws | Self::Wss)
  }

  /// `80`, `443`, `80`, `443`: RFC 9110 §4.2.1 and §4.2.2, RFC 6455 §3.
  pub const fn default_port(self) -> u16 {
    match self {
      Self::Http | Self::Ws => 80,
      Self::Https | Self::Wss => 443,
    }
  }
}

/// An `http`, `https`, `ws`, or `wss` URI that a client can dial (RFC 9110 §4.2,
/// RFC 6455 §3).
///
/// Refuses userinfo, fragments, missing authority, empty hosts, `IPvFuture`
/// literals, percent-encoded registered names, port `0`, and ports above
/// `65535`. Empty or absent ports resolve to [`Scheme::default_port`].
/// `Display` writes the input verbatim; `Debug` prints structural metadata
/// only and withholds all host, path, and query bytes.
#[derive(Copy, Clone)]
pub struct Endpoint<'a> {
  uri: Uri<'a>,
  scheme: Scheme,
  port: u16,
}

const _: () = assert!(
  core::mem::size_of::<Endpoint<'static>>() <= core::mem::size_of::<usize>().saturating_mul(12)
);

fn find_byte(bytes: &[u8], target: u8) -> Option<usize> {
  let mut i: usize = 0;
  while let Some(&b) = bytes.get(i) {
    if b == target {
      return Some(i);
    }
    i = i.saturating_add(1);
  }
  None
}

fn parse_endpoint_port(digits: &str, port_start: usize) -> Result<u16, EndpointError> {
  let mut val: u16 = 0;
  for &b in digits.as_bytes() {
    let digit = u16::from(b.saturating_sub(b'0'));
    val = val
      .checked_mul(10)
      .and_then(|v| v.checked_add(digit))
      .ok_or_else(|| EndpointError::new(EndpointErrorKind::PortOutOfRange, port_start))?;
  }
  if val == 0 {
    return Err(EndpointError::new(
      EndpointErrorKind::PortOutOfRange,
      port_start,
    ));
  }
  Ok(val)
}

impl<'a> Endpoint<'a> {
  /// Parses an `http`, `https`, `ws`, or `wss` endpoint URI.
  ///
  /// # Errors
  ///
  /// Returns [`EndpointError`] with the byte offset of the leftmost syntax or
  /// profile violation.
  pub fn parse(input: &'a str) -> Result<Self, EndpointError> {
    let uri = Uri::parse(input)?;
    Self::from_uri_inner(uri, false)
  }

  /// Applies the endpoint profile over a [`Uri`] already parsed.
  ///
  /// # Errors
  ///
  /// Returns [`EndpointError`] with the byte offset of the leftmost profile
  /// violation.
  pub fn from_uri(uri: Uri<'a>) -> Result<Self, EndpointError> {
    Self::from_uri_inner(uri, false)
  }

  pub(crate) fn from_uri_inner(uri: Uri<'a>, reject_query: bool) -> Result<Self, EndpointError> {
    let Some(scheme) = Scheme::parse(uri.scheme()) else {
      return Err(EndpointError::new(EndpointErrorKind::UnsupportedScheme, 0));
    };
    let Some(auth) = uri.authority() else {
      return Err(EndpointError::new(
        EndpointErrorKind::MissingAuthority,
        uri.scheme().len().saturating_add(1),
      ));
    };
    let auth_start = uri.scheme().len().saturating_add(3);
    if auth.userinfo().is_some() {
      return Err(EndpointError::new(EndpointErrorKind::Userinfo, auth_start));
    }
    if auth.host_str().is_empty() {
      return Err(EndpointError::new(EndpointErrorKind::EmptyHost, auth_start));
    }
    match auth.host() {
      Host::IpvFuture(_) => {
        return Err(EndpointError::new(EndpointErrorKind::IpvFuture, auth_start));
      }
      Host::RegName(name) => {
        if let Some(rel) = find_byte(name.as_bytes(), b'%') {
          return Err(EndpointError::new(
            EndpointErrorKind::EncodedHost,
            auth_start.saturating_add(rel),
          ));
        }
      }
      Host::Ipv4(_) | Host::Ipv6(_) => {}
    }
    let port = match auth.port_str() {
      None | Some("") => scheme.default_port(),
      Some(digits) => {
        let port_start = auth_start
          .saturating_add(auth.host_str().len())
          .saturating_add(1);
        parse_endpoint_port(digits, port_start)?
      }
    };
    if reject_query && uri.query().is_some() {
      let q_mark = auth_start
        .saturating_add(auth.as_str().len())
        .saturating_add(uri.path().len());
      return Err(EndpointError::new(EndpointErrorKind::Query, q_mark));
    }
    if let Some(frag) = uri.fragment() {
      let hash_at = uri
        .as_str()
        .len()
        .saturating_sub(frag.len())
        .saturating_sub(1);
      return Err(EndpointError::new(EndpointErrorKind::Fragment, hash_at));
    }
    Ok(Self { uri, scheme, port })
  }

  /// The full input slice as parsed.
  pub const fn as_str(&self) -> &'a str {
    self.uri.as_str()
  }

  /// The underlying generic [`Uri`].
  pub const fn uri(&self) -> Uri<'a> {
    self.uri
  }

  /// The validated endpoint [`Scheme`].
  pub const fn scheme(&self) -> Scheme {
    self.scheme
  }

  /// Whether this endpoint uses TLS (`https` or `wss`).
  pub const fn is_tls(&self) -> bool {
    self.scheme.is_tls()
  }

  /// The port as written, else the scheme's default. Always in `1..=65535`.
  pub const fn port(&self) -> u16 {
    self.port
  }

  /// `RegName` (non-empty, no `%`), `Ipv4`, or `Ipv6`; never `IpvFuture`.
  pub fn host(&self) -> Host<'a> {
    if let Some(auth) = self.uri.authority() {
      auth.host()
    } else {
      Host::RegName("")
    }
  }

  /// `host().as_str()`: IPv6 brackets stripped, for DNS, the socket address,
  /// and the TLS server name.
  ///
  /// Non-canonical numeric registered names (such as `01.2.3.4` or
  /// `2130706433`) are kept as `Host::RegName`. RFC 3986 §7.4: "If this
  /// filtering is performed, literals should be converted to numeric form and
  /// filtered based on the numeric value, and not on a prefix or suffix of the
  /// string form."
  pub fn host_for_dial(&self) -> &'a str {
    self.host().as_str()
  }

  /// The `Host` header field value (RFC 9112 §3.2, RFC 6455 §4.1 item 4).
  /// Always a slice of the input.
  pub fn host_header(&self, default_port: DefaultPort) -> &'a str {
    let Some(auth) = self.uri.authority() else {
      return "";
    };
    match (default_port, auth.port_str()) {
      (_, None | Some("")) => auth.host_str(),
      (DefaultPort::Keep, Some(_)) => auth.as_str(),
      (DefaultPort::Omit, Some(_)) => {
        if self.port == self.scheme.default_port() {
          auth.host_str()
        } else {
          auth.as_str()
        }
      }
    }
  }

  /// Verbatim path component (RFC 3986 §3.3 `path-abempty`), which may be empty.
  pub fn path(&self) -> &'a str {
    self.uri.path()
  }

  /// Verbatim query component after `?` (RFC 3986 §3.4), if present.
  pub fn query(&self) -> Option<&'a str> {
    self.uri.query()
  }

  pub(crate) fn path_offset(&self) -> usize {
    let auth_len = self.uri.authority().map_or(0, |auth| auth.as_str().len());
    self
      .uri
      .scheme()
      .len()
      .saturating_add(3)
      .saturating_add(auth_len)
  }

  /// Verbatim: the path, then `?` and the query when present. It may be empty
  /// (`https://h`) or start with `?` (`https://h?q`).
  pub fn path_and_query(&self) -> &'a str {
    let start = self.path_offset();
    self.uri.as_str().get(start..).unwrap_or_default()
  }

  /// The origin-form request target (RFC 9112 §3.2.1), or a WebSocket resource
  /// name (RFC 6455 §3).
  #[must_use]
  pub fn request_target(&self) -> RequestTarget<'a> {
    let path = self.path();
    let slash = path.is_empty();
    let tail = if self.scheme.is_websocket() && self.query() == Some("") {
      path
    } else {
      self.path_and_query()
    };
    RequestTarget {
      head: "",
      slash,
      tail,
    }
  }
}

impl core::fmt::Debug for Endpoint<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let port_written = self
      .uri
      .authority()
      .and_then(|auth| auth.port_str())
      .is_some_and(|p| !p.is_empty());
    f.debug_struct("Endpoint")
      .field("scheme", &self.scheme)
      .field("host", &self.host())
      .field("port", &self.port)
      .field("port_written", &port_written)
      .field("path_len", &self.path().len())
      .field("query_len", &self.query().map(str::len))
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for Endpoint<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// How [`Endpoint::host_header`] writes a port equal to the scheme's default.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum DefaultPort {
  /// The authority as written, minus the `:` of an empty port. Explicit digits
  /// stay verbatim, an explicit default included.
  Keep,
  /// Drop the port and its `:` when it is empty or the scheme's default.
  Omit,
}

/// A request target that borrows its parts: `head`, then `/` when `slash`, then `tail`.
///
/// `Display` and [`RequestTarget::write_into`] write the target without
/// allocation; `Debug` prints the rendered length and `slash` flag only,
/// withholding all target bytes.
#[derive(Copy, Clone)]
pub struct RequestTarget<'a> {
  pub(super) head: &'a str,
  pub(super) slash: bool,
  pub(super) tail: &'a str,
}

pub(super) fn checked_rendered_len(head_len: usize, slash: bool, tail_len: usize) -> Option<usize> {
  head_len
    .checked_add(usize::from(slash))?
    .checked_add(tail_len)
}

fn put<'o>(out: &'o mut [u8], bytes: &[u8]) -> Option<&'o mut [u8]> {
  let (head, rest) = out.split_at_mut_checked(bytes.len())?;
  head.copy_from_slice(bytes);
  Some(rest)
}

pub(super) fn write_parts(out: &mut [u8], head: &[u8], slash: bool, tail: &[u8]) {
  let Some(mut rest) = put(out, head) else {
    return;
  };
  if slash {
    let Some(after) = put(rest, b"/") else {
      return;
    };
    rest = after;
  }
  let _ = put(rest, tail);
}

#[cfg(feature = "cower")]
pub(super) fn fmt_parts<W: core::fmt::Write>(
  out: &mut W,
  head: &str,
  slash: bool,
  tail: &str,
) -> core::fmt::Result {
  if !head.is_empty() {
    out.write_str(head)?;
  }
  if slash {
    out.write_str("/")?;
  }
  if !tail.is_empty() {
    out.write_str(tail)?;
  }
  Ok(())
}

impl<'a> RequestTarget<'a> {
  /// `Some` when the target is one contiguous slice of its source, or the static `"/"`.
  ///
  /// `None` otherwise: for an endpoint, only a bare query behind an empty path
  /// (`https://h?q`), which needs a `/` written in front of it; for a join,
  /// whenever the base path and the joined tail are both non-empty, and whenever
  /// the base path is empty and the tail is non-empty and does not start with
  /// `/` (`https://h` joined with `orders` or `?x`), which needs the same `/`
  /// in front.
  pub fn as_str(&self) -> Option<&'a str> {
    match (self.head.is_empty(), self.slash, self.tail.is_empty()) {
      (true, false, _) => Some(self.tail),
      (true, true, true) => Some("/"),
      (false, false, true) => Some(self.head),
      _ => None,
    }
  }

  /// What `Display` writes, in bytes. Saturates at `usize::MAX`.
  pub fn rendered_len(&self) -> usize {
    self
      .head
      .len()
      .saturating_add(usize::from(self.slash))
      .saturating_add(self.tail.len())
  }

  /// Writes the target into `out` and returns its length. Writes nothing on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] when `out.len()` is less than [`RequestTarget::rendered_len`].
  pub fn write_into(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let Some(need) = checked_rendered_len(self.head.len(), self.slash, self.tail.len()) else {
      return Err(BufferTooSmall {
        need: usize::MAX,
        have: out.len(),
      });
    };
    if need > out.len() {
      return Err(BufferTooSmall {
        need,
        have: out.len(),
      });
    }
    write_parts(out, self.head.as_bytes(), self.slash, self.tail.as_bytes());
    Ok(need)
  }

  /// Returns the target as a [`Cow<'a, str>`](std::borrow::Cow), borrowed
  /// whenever [`RequestTarget::as_str`] is `Some`.
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
  )]
  pub fn to_cow(&self) -> std::borrow::Cow<'a, str> {
    if let Some(s) = self.as_str() {
      return std::borrow::Cow::Borrowed(s);
    }
    let mut out = std::string::String::with_capacity(self.rendered_len());
    out.push_str(self.head);
    if self.slash {
      out.push('/');
    }
    out.push_str(self.tail);
    std::borrow::Cow::Owned(out)
  }

  /// Returns the target as a policy-backed [`cower::Cow<'a, str, P>`](cower::Cow),
  /// borrowing whenever [`RequestTarget::as_str`] is `Some` and writing directly
  /// into `P::Owned` otherwise (bare `no_std` compatible, zero intermediate `String`).
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the target bytes. Do not `{:?}`-log
  /// the returned value if the target carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the rendered target.
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_to_cower<P>(&self) -> Result<cower::Cow<'a, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    if let Some(s) = self.as_str() {
      return Ok(cower::Cow::borrowed(s));
    }
    let mut out = <str as cower::ToOwned<P>>::Owned::default();
    fmt_parts(&mut out, self.head, self.slash, self.tail)?;
    Ok(cower::Cow::owned(out))
  }

  /// Returns the target as a heap-backed [`cower::Cow<'a, str, P>`](cower::Cow),
  /// borrowing whenever [`RequestTarget::as_str`] is `Some`.
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the target bytes. Do not `{:?}`-log
  /// the returned value if the target carries secrets.
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  #[cfg(all(
    feature = "cower",
    any(feature = "alloc", feature = "std", feature = "no-atomic")
  ))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(
      feature = "cower",
      any(feature = "alloc", feature = "std", feature = "no-atomic")
    )))
  )]
  #[must_use]
  pub fn to_cower<P>(&self) -> cower::Cow<'a, str, P>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
  {
    match self.to_cow() {
      std::borrow::Cow::Borrowed(s) => cower::Cow::borrowed(s),
      std::borrow::Cow::Owned(s) => cower::Cow::owned(s.into()),
    }
  }
}

impl core::fmt::Debug for RequestTarget<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("RequestTarget")
      .field("len", &self.rendered_len())
      .field("slash", &self.slash)
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for RequestTarget<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.head)?;
    if self.slash {
      f.write_str("/")?;
    }
    f.write_str(self.tail)
  }
}

/// Where and why a URI does not satisfy the HTTP(S)/WS(S) endpoint profile.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct EndpointError {
  kind: EndpointErrorKind,
  at: usize,
}

impl EndpointError {
  pub(crate) const fn new(kind: EndpointErrorKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// The RFC 3986 production or endpoint profile rule that failed.
  pub const fn kind(&self) -> EndpointErrorKind {
    self.kind
  }

  /// Byte offset into the parsed input.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl From<UriError> for EndpointError {
  fn from(err: UriError) -> Self {
    Self::new(EndpointErrorKind::Syntax(err.kind()), err.at())
  }
}

impl core::fmt::Display for EndpointError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "{} at byte {}", self.kind.message(), self.at)
  }
}

impl core::error::Error for EndpointError {}

/// Which rule rejected an input in [`Endpoint`] or [`BaseEndpoint`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum EndpointErrorKind {
  /// Input is not a valid RFC 3986 URI.
  Syntax(UriErrorKind),
  /// Scheme is not `http`, `https`, `ws`, or `wss`.
  UnsupportedScheme,
  /// No authority after the scheme (`://`).
  MissingAuthority,
  /// Userinfo subcomponent is not allowed.
  Userinfo,
  /// Host subcomponent is empty.
  EmptyHost,
  /// Percent-encoded registered host names are not supported.
  EncodedHost,
  /// `IPvFuture` address mechanism is not supported.
  IpvFuture,
  /// Port number is `0` or above `65535`.
  PortOutOfRange,
  /// A base endpoint carries no query ([`BaseEndpoint`] only).
  Query,
  /// Fragment identifiers are not allowed.
  Fragment,
}

impl EndpointErrorKind {
  pub(crate) const fn message(self) -> &'static str {
    match self {
      Self::Syntax(inner) => inner.message(),
      Self::UnsupportedScheme => "scheme is not http, https, ws or wss",
      Self::MissingAuthority => "no authority after the scheme",
      Self::Userinfo => "userinfo is not allowed",
      Self::EmptyHost => "empty host",
      Self::EncodedHost => "percent-encoded host names are not supported",
      Self::IpvFuture => "IPvFuture address mechanism not supported",
      Self::PortOutOfRange => "port is 0 or above 65535",
      Self::Query => "a base endpoint carries no query",
      Self::Fragment => "fragment is not allowed",
    }
  }
}
