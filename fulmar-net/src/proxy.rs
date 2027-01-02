//! HTTP proxy configuration, environment lookup, `no_proxy` matching, and forward-proxy streams.

pub(crate) mod connect;

use crate::stream::NetStream;
use agnostic_net::Net;
use fulmar_proto::{Bytes, OptionsError, Origin, Scheme};
use std::{
  fmt,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  sync::Arc,
};
use uri_proto::{Host, Uri, pct};

/// RFC 4648 §4 standard base64 alphabet.
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Default port for `http://` proxies when omitted.
const DEFAULT_HTTP_PORT: u16 = 80;

/// Maximum DNS label length per RFC 1035 §2.3.4.
const MAX_DNS_LABEL_LEN: usize = 63;

/// Parsed destination and optional `Proxy-Authorization` value for one HTTP proxy.
#[derive(Clone)]
pub(crate) struct ProxyEndpoint {
  host: String,
  port: u16,
  authorization: Option<Bytes>,
}

impl ProxyEndpoint {
  pub(crate) fn host(&self) -> &str {
    &self.host
  }

  pub(crate) const fn port(&self) -> u16 {
    self.port
  }

  pub(crate) fn authorization(&self) -> Option<&[u8]> {
    self.authorization.as_ref().map(Bytes::as_slice)
  }

  pub(crate) fn authorization_bytes(&self) -> Option<Bytes> {
    self.authorization.clone()
  }
}

/// Source error attached to [`OptionsError`] when a `no_proxy` entry fails validation.
///
/// Prints only the 1-based entry position in the list, never the text of the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InvalidNoProxyEntry {
  position: usize,
}

impl fmt::Display for InvalidNoProxyEntry {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "invalid no_proxy entry #{}", self.position)
  }
}

impl std::error::Error for InvalidNoProxyEntry {}

/// One parsed entry from a `no_proxy` exception list.
#[derive(Clone)]
enum NoProxyRule {
  /// `*`: every origin is reached directly.
  All,
  /// Domain suffix (lowercased, without leading `.` or `*.` or trailing `.`), optional port.
  Domain { suffix: String, port: Option<u16> },
  /// Exact IP address, optional port; matches only origins written as an address.
  Ip { addr: IpAddr, port: Option<u16> },
  /// IPv4 CIDR block (`net` is pre-masked by `mask`); matches only IPv4 literal origins.
  CidrV4 { net: u32, mask: u32 },
  /// IPv6 CIDR block (`net` is pre-masked by `mask`); matches only IPv6 literal origins.
  CidrV6 { net: u128, mask: u128 },
}

impl NoProxyRule {
  fn matches(&self, origin: &Origin) -> bool {
    match self {
      Self::All => true,
      Self::Domain { suffix, port } => {
        if port.is_some_and(|p| p != origin.port()) {
          return false;
        }
        let raw_host = origin.host();
        let host = raw_host.strip_suffix('.').unwrap_or(raw_host);
        if host.eq_ignore_ascii_case(suffix) {
          return true;
        }
        let prefix_len = host.len().saturating_sub(suffix.len());
        if host.len() <= suffix.len() {
          return false;
        }
        let Some((prefix, tail)) = host.split_at_checked(prefix_len) else {
          return false;
        };
        prefix.ends_with('.') && tail.eq_ignore_ascii_case(suffix)
      }
      Self::Ip { addr, port } => {
        if port.is_some_and(|p| p != origin.port()) {
          return false;
        }
        origin
          .host()
          .parse::<IpAddr>()
          .is_ok_and(|origin_ip| origin_ip == *addr)
      }
      Self::CidrV4 { net, mask } => origin
        .host()
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| (u32::from(ip) & *mask) == *net),
      Self::CidrV6 { net, mask } => origin
        .host()
        .parse::<Ipv6Addr>()
        .is_ok_and(|ip| (u128::from(ip) & *mask) == *net),
    }
  }
}

/// Which origins are reached through an HTTP proxy, and through which one.
///
/// Nothing reads process environment variables except [`ProxyOptions::from_env`]. `Debug` prints
/// structural flags and counts only, never the proxy URI, credentials, authorization value, or
/// exception list.
#[derive(Clone)]
pub struct ProxyOptions {
  http: Option<Arc<ProxyEndpoint>>,
  https: Option<Arc<ProxyEndpoint>>,
  no_proxy: Vec<NoProxyRule>,
}

impl fmt::Debug for ProxyOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ProxyOptions")
      .field("has_http_proxy", &self.http.is_some())
      .field("has_https_proxy", &self.https.is_some())
      .field(
        "has_http_authorization",
        &self
          .http
          .as_ref()
          .is_some_and(|p| p.authorization.is_some()),
      )
      .field(
        "has_https_authorization",
        &self
          .https
          .as_ref()
          .is_some_and(|p| p.authorization.is_some()),
      )
      .field("no_proxy_rules", &self.no_proxy.len())
      .finish()
  }
}

impl ProxyOptions {
  /// Routes every origin through this HTTP proxy: ``http://[user:password@]host[:port]``.
  ///
  /// An omitted scheme defaults to `http`; an omitted port defaults to `80`. Any other scheme
  /// (such as `https://` or `socks5://`) is refused. User information is percent-decoded and
  /// encoded as `Proxy-Authorization: Basic` (RFC 7617 §2); a colon in the decoded username is
  /// refused.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"proxy"` (never repeating any part of `uri`) if the URI is
  /// invalid, uses an unsupported scheme, carries a path/query/fragment, has port `0`, or contains
  /// invalid user information.
  pub fn new(uri: &str) -> Result<Self, OptionsError> {
    let endpoint = Arc::new(parse_proxy_uri(uri, "proxy")?);
    Ok(Self {
      http: Some(Arc::clone(&endpoint)),
      https: Some(endpoint),
      no_proxy: Vec::new(),
    })
  }

  /// Reads proxy configuration from `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` (in
  /// uppercase or lowercase).
  ///
  /// For `http` origins the first non-empty variable of `HTTP_PROXY`, `http_proxy`, `ALL_PROXY`,
  /// `all_proxy` wins; for `https` origins the first non-empty variable of `HTTPS_PROXY`,
  /// `https_proxy`, `ALL_PROXY`, `all_proxy` wins; for exceptions the first non-empty variable of
  /// `NO_PROXY`, `no_proxy` wins. Returns `Ok(None)` when no proxy variable is set.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `REQUEST_METHOD` is set together with a non-empty `HTTP_PROXY`
  /// (CGI `Proxy` header injection), if a selected proxy URI uses an unsupported scheme or cannot
  /// be parsed, or if `NO_PROXY` / `no_proxy` contains an invalid entry.
  pub fn from_env() -> Result<Option<Self>, OptionsError> {
    Self::from_lookup(env_lookup)
  }

  /// Reads proxy configuration using a caller-provided variable lookup.
  pub(crate) fn from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
  ) -> Result<Option<Self>, OptionsError> {
    if lookup("REQUEST_METHOD").is_some() && lookup("HTTP_PROXY").is_some_and(|v| !v.is_empty()) {
      return Err(OptionsError::new("HTTP_PROXY"));
    }

    let http_var = first_non_empty(
      &lookup,
      &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
    );
    let https_var = first_non_empty(
      &lookup,
      &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
    );

    if http_var.is_none() && https_var.is_none() {
      return Ok(None);
    }

    let same_all_proxy = http_var
      .as_ref()
      .zip(https_var.as_ref())
      .is_some_and(|((a, _), (b, _))| a == b);

    let http = http_var
      .map(|(name, uri)| parse_proxy_uri(&uri, name).map(Arc::new))
      .transpose()?;
    let https = if same_all_proxy {
      http.clone()
    } else {
      https_var
        .map(|(name, uri)| parse_proxy_uri(&uri, name).map(Arc::new))
        .transpose()?
    };

    let no_proxy = match first_non_empty(&lookup, &["NO_PROXY", "no_proxy"]) {
      Some((name, list)) => parse_no_proxy_list(&list, name)?,
      None => Vec::new(),
    };

    Ok(Some(Self {
      http,
      https,
      no_proxy,
    }))
  }

  /// Sets the complete `Proxy-Authorization` field value, replacing any `Basic` credentials parsed
  /// from the proxy URI.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"authorization"` if `value` is empty, begins or ends with
  /// whitespace, or contains bytes forbidden in an HTTP field value (RFC 9110 §5.5).
  pub fn with_authorization(mut self, value: impl AsRef<[u8]>) -> Result<Self, OptionsError> {
    let bytes = value.as_ref();
    if !is_valid_field_value(bytes) {
      return Err(OptionsError::new("authorization"));
    }
    let auth = Some(Bytes::copy_from_slice(bytes));
    let shared = self
      .http
      .as_ref()
      .zip(self.https.as_ref())
      .is_some_and(|(a, b)| Arc::ptr_eq(a, b));
    if let Some(ep) = self.http.as_mut() {
      Arc::make_mut(ep).authorization = auth.clone();
    }
    if shared {
      self.https = self.http.clone();
    } else if let Some(ep) = self.https.as_mut() {
      Arc::make_mut(ep).authorization = auth;
    }
    Ok(self)
  }

  /// Adds hosts and address ranges that are reached directly, written as in `no_proxy`.
  ///
  /// Entries are separated by commas or whitespace. Appends to any rules already configured.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"no_proxy"` (with the 1-based entry position in its source
  /// error) if any entry is invalid. Invalid entries are never silently skipped.
  pub fn with_no_proxy(mut self, list: &str) -> Result<Self, OptionsError> {
    let parsed = parse_no_proxy_list(list, "no_proxy")?;
    self.no_proxy.extend(parsed);
    Ok(self)
  }

  /// Returns the proxy endpoint for `to`, or `None` when `to` is reached directly.
  pub(crate) fn route(&self, to: &Origin) -> Option<&ProxyEndpoint> {
    if self.no_proxy.iter().any(|rule| rule.matches(to)) {
      return None;
    }
    match to.scheme() {
      Scheme::Http => self.http.as_deref(),
      Scheme::Https => self.https.as_deref(),
      _ => None,
    }
  }
}

/// A connection that ends at an HTTP forward proxy for plain `http` origins.
///
/// Every request sent over its stream goes out in absolute-form (RFC 9112 §3.2.2) with the
/// optional authorization value as `proxy-authorization`. `Debug` prints only the stream summary
/// and whether authorization is present, never the credentials.
pub struct Forward<N: Net> {
  stream: NetStream<N::TcpStream>,
  authorization: Option<Bytes>,
}

impl<N: Net> Forward<N> {
  pub(crate) const fn new(stream: NetStream<N::TcpStream>, authorization: Option<Bytes>) -> Self {
    Self {
      stream,
      authorization,
    }
  }

  /// Unwraps the proxy stream and its optional `Proxy-Authorization` field value.
  pub fn into_parts(self) -> (NetStream<N::TcpStream>, Option<Bytes>) {
    (self.stream, self.authorization)
  }
}

impl<N: Net> fmt::Debug for Forward<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Forward")
      .field("stream", &self.stream)
      .field("has_authorization", &self.authorization.is_some())
      .finish()
  }
}

fn env_lookup(name: &str) -> Option<String> {
  let value = std::env::var_os(name)?;
  match value.into_string() {
    Ok(text) => Some(text),
    // Preserve presence with a NUL byte so non-UTF-8 proxy variables fail validation instead of
    // silently falling through to a direct connection.
    Err(_) => Some(String::from("\0")),
  }
}

fn first_non_empty(
  lookup: &impl Fn(&str) -> Option<String>,
  names: &[&'static str],
) -> Option<(&'static str, String)> {
  for &name in names {
    if let Some(value) = lookup(name)
      && !value.is_empty()
    {
      return Some((name, value));
    }
  }
  None
}

/// Parses an HTTP proxy URI (`[http://][user[:pass]@]host[:port][/]`).
fn parse_proxy_uri(uri: &str, option: &'static str) -> Result<ProxyEndpoint, OptionsError> {
  let fail = || OptionsError::new(option);
  if uri.is_empty() {
    return Err(fail());
  }

  let prefixed;
  let candidate = if uri.contains("://") {
    uri
  } else {
    prefixed = format!("http://{uri}");
    prefixed.as_str()
  };

  let parsed = Uri::parse(candidate).map_err(|_| fail())?;
  if !parsed.scheme_is("http") {
    return Err(fail());
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err(fail());
  }
  let path = parsed.path();
  if !path.is_empty() && path != "/" {
    return Err(fail());
  }

  let authority = parsed.authority().ok_or_else(fail)?;
  let host = match authority.host() {
    Host::RegName(name) if !name.is_empty() && !name.contains('%') => name.to_ascii_lowercase(),
    Host::Ipv4(addr) => addr.to_owned(),
    Host::Ipv6(addr) => addr.to_ascii_lowercase(),
    Host::RegName(_) | Host::IpvFuture(_) => return Err(fail()),
  };
  let port = match authority.port().map_err(|_| fail())? {
    Some(0) => return Err(fail()),
    Some(port) => port,
    None => DEFAULT_HTTP_PORT,
  };

  let authorization = authority
    .userinfo()
    .map(|userinfo| encode_basic_userinfo(userinfo, option))
    .transpose()?;

  Ok(ProxyEndpoint {
    host,
    port,
    authorization,
  })
}

/// Decodes RFC 3986 userinfo halves with [`pct::decode_to_vec`] and encodes `Basic <base64>`.
///
/// Refuses a decoded username containing `:` and ASCII control bytes in either decoded username or
/// password per RFC 7617 §2.
fn encode_basic_userinfo(userinfo: &str, option: &'static str) -> Result<Bytes, OptionsError> {
  let fail = || OptionsError::new(option);
  let Some((raw_user, raw_pass)) = userinfo.split_once(':') else {
    return Err(fail());
  };
  let user = pct::decode_to_vec(raw_user.as_bytes()).map_err(|_| fail())?;
  if user.contains(&b':') || user.iter().any(u8::is_ascii_control) {
    return Err(fail());
  }
  let pass = pct::decode_to_vec(raw_pass.as_bytes()).map_err(|_| fail())?;
  if pass.iter().any(u8::is_ascii_control) {
    return Err(fail());
  }

  let mut combined = Vec::with_capacity(user.len().saturating_add(1).saturating_add(pass.len()));
  combined.extend_from_slice(&user);
  combined.push(b':');
  combined.extend_from_slice(&pass);

  let encoded_cap = combined
    .len()
    .saturating_add(2)
    .checked_div(3)
    .unwrap_or(0)
    .saturating_mul(4);
  let mut header = Vec::with_capacity(6usize.saturating_add(encoded_cap));
  header.extend_from_slice(b"Basic ");
  encode_base64(&combined, &mut header);
  Ok(Bytes::from(header))
}

/// Appends RFC 4648 §4 standard base64 encoding of `input` to `out`.
pub(crate) fn encode_base64(input: &[u8], out: &mut Vec<u8>) {
  let (chunks, rem) = input.as_chunks::<3>();
  for &[b0, b1, b2] in chunks {
    let n = u32::from_be_bytes([0, b0, b1, b2]);
    push_b64(out, n.wrapping_shr(18) & 0x3f);
    push_b64(out, n.wrapping_shr(12) & 0x3f);
    push_b64(out, n.wrapping_shr(6) & 0x3f);
    push_b64(out, n & 0x3f);
  }
  match rem {
    [b0] => {
      let n = u32::from_be_bytes([0, *b0, 0, 0]);
      push_b64(out, n.wrapping_shr(18) & 0x3f);
      push_b64(out, n.wrapping_shr(12) & 0x3f);
      out.push(b'=');
      out.push(b'=');
    }
    [b0, b1] => {
      let n = u32::from_be_bytes([0, *b0, *b1, 0]);
      push_b64(out, n.wrapping_shr(18) & 0x3f);
      push_b64(out, n.wrapping_shr(12) & 0x3f);
      push_b64(out, n.wrapping_shr(6) & 0x3f);
      out.push(b'=');
    }
    _ => {}
  }
}

#[inline]
fn push_b64(out: &mut Vec<u8>, index: u32) {
  if let Some(&ch) = BASE64_TABLE.get(index as usize) {
    out.push(ch);
  }
}

/// Validates a non-empty HTTP field value without leading/trailing whitespace (RFC 9110 §5.5).
fn is_valid_field_value(bytes: &[u8]) -> bool {
  if bytes.is_empty() || u32::try_from(bytes.len()).is_err() {
    return false;
  }
  if bytes.first().is_some_and(|&b| matches!(b, b' ' | b'\t'))
    || bytes.last().is_some_and(|&b| matches!(b, b' ' | b'\t'))
  {
    return false;
  }
  bytes
    .iter()
    .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

/// Parses a comma- or whitespace-separated `no_proxy` exception list.
fn parse_no_proxy_list(list: &str, option: &'static str) -> Result<Vec<NoProxyRule>, OptionsError> {
  let mut rules = Vec::new();
  let mut position = 0usize;
  for entry in list
    .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
    .filter(|token| !token.is_empty())
  {
    position = position.saturating_add(1);
    let rule = parse_no_proxy_entry(entry)
      .ok_or_else(|| OptionsError::new(option).with_source(InvalidNoProxyEntry { position }))?;
    rules.push(rule);
  }
  Ok(rules)
}

fn parse_no_proxy_entry(entry: &str) -> Option<NoProxyRule> {
  if entry == "*" {
    return Some(NoProxyRule::All);
  }

  // CIDR block: `10.0.0.0/8` or `fd00::/8`.
  if let Some((ip_str, prefix_str)) = entry.split_once('/') {
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    let prefix: u8 = prefix_str.parse().ok()?;
    let addr: IpAddr = ip_str.parse().ok()?;
    return match addr {
      IpAddr::V4(v4) => {
        if prefix > 32 {
          return None;
        }
        let mask = if prefix == 0 {
          0
        } else {
          u32::MAX
            .checked_shl(32u32.saturating_sub(u32::from(prefix)))
            .unwrap_or(0)
        };
        Some(NoProxyRule::CidrV4 {
          net: u32::from(v4) & mask,
          mask,
        })
      }
      IpAddr::V6(v6) => {
        if prefix > 128 {
          return None;
        }
        let mask = if prefix == 0 {
          0
        } else {
          u128::MAX
            .checked_shl(128u32.saturating_sub(u32::from(prefix)))
            .unwrap_or(0)
        };
        Some(NoProxyRule::CidrV6 {
          net: u128::from(v6) & mask,
          mask,
        })
      }
    };
  }

  // Bracketed IPv6 literal with optional port: `[::1]` or `[::1]:80`.
  if let Some(after_open) = entry.strip_prefix('[') {
    let (ip_str, rest) = after_open.split_once(']')?;
    let ipv6: Ipv6Addr = ip_str.parse().ok()?;
    let port = if rest.is_empty() {
      None
    } else {
      let port_str = rest.strip_prefix(':')?;
      Some(parse_port(port_str)?)
    };
    return Some(NoProxyRule::Ip {
      addr: IpAddr::V6(ipv6),
      port,
    });
  }

  // Bare IPv6 address without brackets: `::1`.
  if let Ok(ipv6) = entry.parse::<Ipv6Addr>() {
    return Some(NoProxyRule::Ip {
      addr: IpAddr::V6(ipv6),
      port: None,
    });
  }

  // Optional `:port` suffix for IPv4 or domain entries.
  let (host_part, port) = match entry.split_once(':') {
    Some((host_part, port_str)) => (host_part, Some(parse_port(port_str)?)),
    None => (entry, None),
  };

  // IPv4 literal: `10.1.2.3` or `10.1.2.3:8080`.
  if let Ok(ipv4) = host_part.parse::<Ipv4Addr>() {
    return Some(NoProxyRule::Ip {
      addr: IpAddr::V4(ipv4),
      port,
    });
  }

  // Domain suffix: `example.com`, `.example.com`, `*.example.com` (trailing dot stripped).
  let stripped = host_part
    .strip_prefix("*.")
    .or_else(|| host_part.strip_prefix('.'))
    .unwrap_or(host_part);
  let domain = stripped.strip_suffix('.').unwrap_or(stripped);
  if !is_valid_domain(domain) {
    return None;
  }

  Some(NoProxyRule::Domain {
    suffix: domain.to_ascii_lowercase(),
    port,
  })
}

fn parse_port(text: &str) -> Option<u16> {
  if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let port: u16 = text.parse().ok()?;
  (port != 0).then_some(port)
}

/// Validates a DNS domain name (`example.com`, `localhost`), rejecting empty labels, leading or
/// trailing hyphens, non-LDH characters, IPv4 literals, and all-numeric final labels (which catch
/// mistyped IPv4 addresses such as `10.1.2.999`).
fn is_valid_domain(domain: &str) -> bool {
  if domain.is_empty() || domain.parse::<Ipv4Addr>().is_ok() {
    return false;
  }
  let mut last_label: Option<&str> = None;
  for label in domain.split('.') {
    if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
      return false;
    }
    if label.starts_with('-') || label.ends_with('-') {
      return false;
    }
    if !label
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
      return false;
    }
    last_label = Some(label);
  }
  let Some(last) = last_label else {
    return false;
  };
  !last.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests;
