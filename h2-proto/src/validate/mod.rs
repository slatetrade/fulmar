//! RFC 9113 §8 and RFC 8441 HTTP/2 message semantic validation.
//!
//! Provides a single borrow-free, zero-allocation streaming validator
//! ([`HeaderValidator`]) supporting both peer-received ([`ValidationDirection::Inbound`])
//! and locally generated ([`ValidationDirection::Outbound`]) field sections:
//! - **RFC 9113 §8.2.1**: lowercase non-empty RFC 9110 `token` field names;
//!   field values forbid NUL, CR, LF, CTLs, and leading/trailing SP/HTAB.
//! - **RFC 9113 §8.2.2**: rejects connection-specific headers (`connection`,
//!   `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`); `te` is
//!   permitted only in requests with ASCII case-insensitive `"trailers"`
//!   (RFC 9110 §10.1.4).
//! - **RFC 9113 §8.3**: pseudo-headers must precede regular fields, must not be
//!   duplicated, must be known and valid for the [`MessageKind`], and are
//!   forbidden in trailers.
//! - **RFC 9113 §8.3.1 / §8.5 / RFC 3986 §3.3 / §6.2.3**: validates `:method`,
//!   `:scheme`, `:path` (non-empty origin-form for `http`/`https`, `*` only for
//!   `OPTIONS`, no relative non-empty path when authority is present),
//!   `:authority` (no userinfo for `http`/`https`, mandatory `host:port` for
//!   plain `CONNECT`, mandatory non-empty `:authority` for outbound `http`/`https`
//!   requests), and full scheme-based normalization between `:authority` and
//!   `host` (case-folding, unreserved percent-decoding, uppercase hex escapes,
//!   and default-port removal).
//! - **RFC 9113 §8.3.2 / §8.6**: validates 3-digit `:status` (`100..=599`,
//!   rejecting `101` Switching Protocols) and interim (`1xx`) vs final
//!   (`2xx`–`5xx`) classification.
//! - **RFC 8441 §3–§4**: validates Extended `CONNECT` (`:protocol` gated on
//!   `SETTINGS_ENABLE_CONNECT_PROTOCOL`, requiring `:method=CONNECT`,
//!   `:scheme`, `:path`, and `:authority`).
//! - **RFC 9113 §8.1.1 / RFC 9110 §5.3 / §6.5.1 / §8.6**: validates decimal
//!   `content-length` syntax and inbound consistency while enforcing outbound
//!   prohibitions (no duplicate lines, no `content-length` in trailers, and no
//!   `content-length` on `1xx`, `204`, or `2xx` `CONNECT` responses).

use derive_more::{IsVariant, TryUnwrap};
use http_semantics::grammar;

use crate::{
  error::{Error, H2Error},
  headers::Headers,
};

#[cfg(test)]
mod tests;

/// Maximum inline byte snapshot size for normalized `:authority` / `host`
/// comparison.
const INLINE_HOST_CAP: usize = 256;

/// The HTTP/2 field-section role and placement being validated.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum MessageKind {
  /// A request header section (RFC 9113 §8.3.1, §8.5, RFC 8441).
  Request,
  /// A final response header section (`200..=599`, RFC 9113 §8.3.2).
  Response,
  /// An interim informational response header section (`100..=199`, excluding
  /// `101`, RFC 9113 §8.1 / §8.6).
  Interim,
  /// Either an interim (`1xx`, excluding `101`) or final (`2xx`–`5xx`) response
  /// header section, for single-pass inbound HPACK decoding before the stream
  /// has received a final response.
  ResponseAny,
  /// A trailing field section in either direction (RFC 9113 §8.1).
  Trailers,
}

/// Whether a field section is being validated on reception or before
/// transmission.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, IsVariant)]
pub enum ValidationDirection {
  /// Peer-received field section: enforces RFC 9113 §8.1.1 malformed-message
  /// rules while retaining recipient tolerance permitted by RFC 9110 §8.6 and
  /// RFC 9113 §8.3.1.
  #[default]
  Inbound,
  /// Locally generated outbound field section: additionally enforces sender
  /// MUST requirements (RFC 9113 §8.3.1 non-empty `:authority` on `http`/`https`
  /// requests; RFC 9110 §5.3 / §6.5.1 / §8.6 no duplicate `content-length`, no
  /// `content-length` in trailers, and no `content-length` on `1xx`, `204`, or
  /// `2xx` responses to `CONNECT`).
  Outbound,
}

/// Configuration flags governing HTTP/2 header validation.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct ValidationConfig {
  enable_connect_protocol: bool,
  direction: ValidationDirection,
  response_to_connect: bool,
  default_scheme_port: Option<u16>,
}

impl ValidationConfig {
  /// Creates a default inbound configuration (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 0`).
  #[inline]
  pub const fn new() -> Self {
    Self {
      enable_connect_protocol: false,
      direction: ValidationDirection::Inbound,
      response_to_connect: false,
      default_scheme_port: None,
    }
  }

  /// Creates an inbound (peer-received) validation configuration.
  #[inline]
  pub const fn inbound() -> Self {
    Self::new()
  }

  /// Creates an outbound (locally generated) validation configuration.
  #[inline]
  pub const fn outbound() -> Self {
    Self {
      enable_connect_protocol: false,
      direction: ValidationDirection::Outbound,
      response_to_connect: false,
      default_scheme_port: None,
    }
  }

  /// Sets whether validation enforces inbound or outbound rules.
  #[must_use]
  #[inline]
  pub const fn with_direction(mut self, direction: ValidationDirection) -> Self {
    self.direction = direction;
    self
  }

  /// Returns the configured validation direction.
  #[inline]
  pub const fn direction(&self) -> ValidationDirection {
    self.direction
  }

  /// Enables or disables RFC 8441 Extended `CONNECT` (`:protocol` pseudo-header).
  #[must_use]
  #[inline]
  pub const fn with_enable_connect_protocol(mut self, enabled: bool) -> Self {
    self.enable_connect_protocol = enabled;
    self
  }

  /// Returns `true` when RFC 8441 Extended `CONNECT` (`:protocol`) is enabled.
  #[inline]
  pub const fn enable_connect_protocol(&self) -> bool {
    self.enable_connect_protocol
  }

  /// Records whether a response being validated answers a plain or Extended
  /// `CONNECT` request (so outbound `2xx` responses reject `content-length` per
  /// RFC 9110 §8.6).
  #[must_use]
  #[inline]
  pub const fn with_response_to_connect(mut self, is_connect: bool) -> Self {
    self.response_to_connect = is_connect;
    self
  }

  /// Returns `true` when response validation applies `CONNECT`-request context.
  #[inline]
  pub const fn response_to_connect(&self) -> bool {
    self.response_to_connect
  }

  /// Configures a fallback default port for custom non-HTTP URI schemes
  /// (built-in defaults already cover `http`/`ws` = `80`, `https`/`wss` = `443`,
  /// and `ftp` = `21`) when normalizing `:authority` against `host`
  /// (RFC 3986 §6.2.3).
  #[must_use]
  #[inline]
  pub const fn with_default_scheme_port(mut self, port: Option<u16>) -> Self {
    self.default_scheme_port = port;
    self
  }

  /// Returns the configured fallback default port for custom non-HTTP schemes.
  #[inline]
  pub const fn default_scheme_port(&self) -> Option<u16> {
    self.default_scheme_port
  }
}

/// Semantic metadata extracted from a validated HTTP/2 field section.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ValidatedMeta {
  method_head: bool,
  is_connect: bool,
  is_extended_connect: bool,
  status_code: Option<u16>,
  content_length: Option<u64>,
}

impl ValidatedMeta {
  /// Returns `true` for a `HEAD` request.
  #[inline]
  pub const fn method_head(&self) -> bool {
    self.method_head
  }

  /// Returns `true` for a plain RFC 9113 §8.5 `CONNECT` tunnel request.
  #[inline]
  pub const fn is_connect(&self) -> bool {
    self.is_connect
  }

  /// Returns `true` for an RFC 8441 Extended `CONNECT` request (`:method=CONNECT`
  /// with `:protocol`).
  #[inline]
  pub const fn is_extended_connect(&self) -> bool {
    self.is_extended_connect
  }

  /// Returns `true` for either plain `CONNECT` or Extended `CONNECT`.
  #[inline]
  pub const fn is_any_connect(&self) -> bool {
    self.is_connect || self.is_extended_connect
  }

  /// Returns the validated 3-digit `:status` code (`100..=599`, excluding `101`)
  /// for response sections, or `None` for requests and trailers.
  #[inline]
  pub const fn status_code(&self) -> Option<u16> {
    self.status_code
  }

  /// Returns `true` when this is an interim (`100..=199`, excluding `101`)
  /// response section.
  #[inline]
  pub const fn is_interim(&self) -> bool {
    matches!(self.status_code, Some(100..=199))
  }

  /// Returns `true` when `:status` is a `2xx` (`200..=299`) success status.
  #[inline]
  pub const fn is_2xx(&self) -> bool {
    matches!(self.status_code, Some(200..=299))
  }

  /// Returns the validated `content-length` value if present on a request or
  /// response header section.
  #[inline]
  pub const fn content_length(&self) -> Option<u64> {
    self.content_length
  }

  /// Returns `true` when this response is defined as having no HTTP message
  /// content (`1xx`, `204`, `304`, or any response to `HEAD`, RFC 9113 §8.1.1 /
  /// RFC 9110 §6.4.1).
  #[inline]
  pub const fn is_bodiless_response(&self, req_method_head: bool) -> bool {
    match self.status_code {
      Some(code) => is_bodiless_status(code, req_method_head),
      None => false,
    }
  }

  /// Returns `true` when `content-length` does not constrain `DATA` frame
  /// octets for this response (`1xx`, `204`, `304`, response to `HEAD`, or
  /// `2xx` response to plain or Extended `CONNECT`, RFC 9110 §6.4.1 /
  /// RFC 9113 §8.1.1 / §8.5).
  #[inline]
  pub const fn ignores_content_length(&self, req_method_head: bool, req_any_connect: bool) -> bool {
    match self.status_code {
      Some(code) => ignores_content_length_for_status(code, req_method_head, req_any_connect),
      None => false,
    }
  }
}

/// Errors reported by [`HeaderValidator`] for malformed HTTP/2 messages
/// (RFC 9113 §8.1.1 — every variant maps to stream-scoped
/// [`H2Error::ProtocolError`]).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum ValidationError {
  /// A regular field name was empty, contained uppercase ASCII, a colon,
  /// whitespace, control characters, or non-token bytes (RFC 9113 §8.2.1).
  #[error("invalid HTTP/2 field name")]
  InvalidFieldName,
  /// A field value contained NUL/CR/LF/CTL or leading/trailing SP/HTAB
  /// (RFC 9113 §8.2.1).
  #[error("invalid HTTP/2 field value")]
  InvalidFieldValue,
  /// A prohibited connection-specific header field (`connection`, `keep-alive`,
  /// `proxy-connection`, `transfer-encoding`, `upgrade`) was present
  /// (RFC 9113 §8.2.2).
  #[error("prohibited connection-specific header field")]
  ConnectionSpecificHeader,
  /// A `te` header appeared outside a request or carried a value other than
  /// ASCII case-insensitive `"trailers"` (RFC 9113 §8.2.2 / RFC 9110 §10.1.4).
  #[error("invalid TE header field")]
  InvalidTeHeader,
  /// A pseudo-header appeared after a regular field (RFC 9113 §8.3).
  #[error("pseudo-header appeared after regular header field")]
  PseudoAfterRegular,
  /// An unrecognized `:`-prefixed pseudo-header name appeared (RFC 9113 §8.3).
  #[error("unknown pseudo-header field")]
  UnknownPseudoHeader,
  /// The same pseudo-header appeared more than once (RFC 9113 §8.3).
  #[error("duplicate pseudo-header field")]
  DuplicatePseudoHeader,
  /// A pseudo-header appeared in the wrong message kind (e.g., request pseudo
  /// in response, response pseudo in request, or any pseudo in trailers).
  #[error("misplaced pseudo-header field")]
  MisplacedPseudoHeader,
  /// A mandatory pseudo-header for the message kind was omitted.
  #[error("missing mandatory pseudo-header field")]
  MissingPseudoHeader,
  /// `:method` was empty or not a valid HTTP token (RFC 9110 §9.1).
  #[error("invalid :method pseudo-header")]
  InvalidMethod,
  /// `:scheme` was empty or not a valid RFC 3986 §3.1 scheme.
  #[error("invalid :scheme pseudo-header")]
  InvalidScheme,
  /// `:path` was malformed, empty for `http`/`https`, relative alongside an
  /// authority, or `*` for a non-`OPTIONS` method (RFC 9113 §8.3.1 / RFC 3986 §3.3).
  #[error("invalid :path pseudo-header")]
  InvalidPath,
  /// `:authority` was empty, syntactically invalid, carried userinfo for
  /// `http`/`https`, or omitted the mandatory port on plain `CONNECT`
  /// (RFC 9113 §8.3.1 / §8.5).
  #[error("invalid :authority pseudo-header")]
  InvalidAuthority,
  /// A `host` header field was duplicated or syntactically invalid
  /// (RFC 9110 §7.2).
  #[error("invalid host header field")]
  InvalidHost,
  /// A `host` header field did not match `:authority` under RFC 3986 §6.2.3
  /// scheme-based normalization (RFC 9113 §8.3.1).
  #[error("host header does not match :authority")]
  AuthorityHostMismatch,
  /// `:status` was not a valid 3-digit code in `100..=599`, was forbidden `101`
  /// (RFC 9113 §8.6), or did not match the expected interim/final class.
  #[error("invalid :status pseudo-header")]
  InvalidStatus,
  /// `:protocol` appeared when `SETTINGS_ENABLE_CONNECT_PROTOCOL` was not
  /// enabled (RFC 8441 §3–§4).
  #[error("Extended CONNECT (:protocol) is not enabled")]
  ExtendedConnectDisabled,
  /// `:protocol` had invalid syntax or was paired with a non-`CONNECT` method
  /// (RFC 8441 §4).
  #[error("invalid :protocol pseudo-header")]
  InvalidProtocol,
  /// `content-length` was malformed, inconsistent, duplicated on outbound
  /// generation, present in outbound trailers, or present on an outbound `1xx`,
  /// `204`, or `2xx` `CONNECT` response (RFC 9110 §5.3 / §6.5.1 / §8.6).
  #[error("invalid, prohibited, or inconsistent content-length header")]
  InvalidContentLength,
  /// A header field ineligible for outbound trailer sections (such as
  /// `content-type`, `content-encoding`, routing, auth, or control fields,
  /// RFC 9110 §6.5.1) appeared in an outbound trailer block.
  #[error("prohibited header field in outbound trailers")]
  ProhibitedTrailerField,
}

impl ValidationError {
  /// Projects this validation failure onto its RFC 9113 §8.1.1 stream error
  /// code ([`H2Error::ProtocolError`]).
  #[inline]
  pub const fn to_h2(self) -> H2Error {
    H2Error::ProtocolError
  }
}

/// Returns `true` when `status` is a bodiless HTTP/2 response status
/// (`1xx`, `204`, `304`, or any response to `HEAD`, RFC 9113 §8.1.1).
#[inline]
pub const fn is_bodiless_status(status: u16, req_method_head: bool) -> bool {
  req_method_head || matches!(status, 100..=199 | 204 | 304)
}

/// Returns `true` when `content-length` does not constrain `DATA` octets for a
/// response with `status` (`1xx`, `204`, `304`, response to `HEAD`, or `2xx`
/// response to plain or Extended `CONNECT`).
#[inline]
pub const fn ignores_content_length_for_status(
  status: u16,
  req_method_head: bool,
  req_any_connect: bool,
) -> bool {
  is_bodiless_status(status, req_method_head) || (req_any_connect && matches!(status, 200..=299))
}

/// Parses a `:status` value into `Some(true)` for interim (`100..=199`
/// excluding `101`), `Some(false)` for final (`200..=599`), or `None` for any
/// invalid or forbidden (`101`) status value.
#[inline]
pub const fn status_is_interim(value: &[u8]) -> Option<bool> {
  match parse_status(value) {
    Some(100..=199) => Some(true),
    Some(200..=599) => Some(false),
    _ => None,
  }
}

/// Returns `true` when `value` is a valid 3-digit `2xx` (`200..=299`) status.
#[inline]
pub const fn status_is_2xx(value: &[u8]) -> bool {
  matches!(parse_status(value), Some(200..=299))
}

/// Validates an outbound [`Headers`] supplier in a single zero-allocation pass,
/// enforcing [`ValidationDirection::Outbound`] sender rules.
pub fn validate_headers<H: Headers + ?Sized>(
  kind: MessageKind,
  config: ValidationConfig,
  headers: &H,
) -> Result<ValidatedMeta, Error> {
  let mut validator =
    HeaderValidator::new(kind, config.with_direction(ValidationDirection::Outbound));
  headers.for_each(&mut |name, value| validator.observe(name, value))?;
  validator.finish().map_err(Error::InvalidHeaders)
}

/// Validates a slice of raw `(name, value)` byte pairs in a single
/// zero-allocation pass according to `config`.
pub fn validate_slice(
  kind: MessageKind,
  config: ValidationConfig,
  fields: &[(&[u8], &[u8])],
) -> Result<ValidatedMeta, ValidationError> {
  let mut validator = HeaderValidator::new(kind, config);
  for &(name, value) in fields {
    validator.observe(name, value);
  }
  validator.finish()
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum MethodKind {
  Connect,
  Options,
  Head,
  Other,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum SchemeKind {
  Http,
  Https,
  Other,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum PathKind {
  Empty,
  Asterisk,
  AbsoluteSingleSlash,
  AbsoluteDoubleSlash,
  QueryOnly,
  Relative,
  Invalid,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum AuthorityKind {
  HostPort { has_port: bool },
  WithUserinfo,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum PortSnap {
  Empty,
  Num(u16),
  Large { len: usize, h1: u64, h2: u64 },
}

impl PortSnap {
  const fn from_digits(raw: &[u8]) -> Self {
    if raw.is_empty() {
      return Self::Empty;
    }
    let trimmed = trim_leading_zeros(raw);
    if let Some(n) = parse_u16_digits(trimmed) {
      Self::Num(n)
    } else {
      let (h1, h2) = hash_lower_pair(trimmed);
      Self::Large {
        len: trimmed.len(),
        h1,
        h2,
      }
    }
  }

  const fn normalized(self, default_port: Option<u16>) -> Self {
    match (default_port, self) {
      (Some(d), Self::Num(p)) if d == p => Self::Empty,
      (_, other) => other,
    }
  }
}

/// Zero-allocation streaming iterator normalizing a registered host name per
/// RFC 3986 §6.2.2.1 / §6.2.2.2 and RFC 9110 §4.2.3:
/// - percent-encoded unreserved octets (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
///   are decoded and ASCII-lowercased;
/// - percent-encoded non-unreserved octets are preserved intact with uppercase
///   hex digits (`%2f` -> `%2F`);
/// - literal octets are ASCII-lowercased.
struct NormalizedHostBytes<'a> {
  rest: &'a [u8],
  pending_hi: u8,
  pending_lo: u8,
  pending_len: u8,
}

impl<'a> NormalizedHostBytes<'a> {
  #[inline]
  const fn new(host: &'a [u8]) -> Self {
    Self {
      rest: host,
      pending_hi: 0,
      pending_lo: 0,
      pending_len: 0,
    }
  }
}

impl Iterator for NormalizedHostBytes<'_> {
  type Item = u8;

  #[inline]
  fn next(&mut self) -> Option<u8> {
    if self.pending_len > 0 {
      if self.pending_len == 2 {
        self.pending_len = 1;
        return Some(self.pending_hi);
      }
      self.pending_len = 0;
      return Some(self.pending_lo);
    }
    let (&b, tail) = self.rest.split_first()?;
    if b == b'%'
      && let Some((&h1, tail1)) = tail.split_first()
      && let Some((&h2, tail2)) = tail1.split_first()
      && let (Some(hi), Some(lo)) = (hex_nibble(h1), hex_nibble(h2))
    {
      self.rest = tail2;
      let decoded = hi.wrapping_shl(4) | lo;
      if is_unreserved(decoded) {
        return Some(decoded.to_ascii_lowercase());
      }
      self.pending_hi = h1.to_ascii_uppercase();
      self.pending_lo = h2.to_ascii_uppercase();
      self.pending_len = 2;
      return Some(b'%');
    }
    self.rest = tail;
    Some(b.to_ascii_lowercase())
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct HostSnap {
  inline: [u8; INLINE_HOST_CAP],
  norm_len: usize,
  h1: u64,
  h2: u64,
}

impl HostSnap {
  fn from_bytes(host: &[u8]) -> Self {
    let mut inline = [0u8; INLINE_HOST_CAP];
    let mut norm_len = 0usize;
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x517c_c1b7_2722_0a95;
    for nb in NormalizedHostBytes::new(host) {
      if let Some(slot) = inline.get_mut(norm_len) {
        *slot = nb;
      }
      h1 ^= u64::from(nb);
      h1 = h1.wrapping_mul(0x0100_0000_01b3);
      h2 = h2.rotate_left(7) ^ u64::from(nb);
      h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
      norm_len = norm_len.saturating_add(1);
    }
    Self {
      inline,
      norm_len,
      h1,
      h2,
    }
  }

  fn eq_host(&self, other: &[u8]) -> bool {
    if self.norm_len <= INLINE_HOST_CAP {
      let Some(stored) = self.inline.get(..self.norm_len) else {
        return false;
      };
      let mut iter = NormalizedHostBytes::new(other);
      for &expected in stored {
        if iter.next() != Some(expected) {
          return false;
        }
      }
      iter.next().is_none()
    } else {
      let mut other_len = 0usize;
      let mut oh1: u64 = 0xcbf2_9ce4_8422_2325;
      let mut oh2: u64 = 0x517c_c1b7_2722_0a95;
      for nb in NormalizedHostBytes::new(other) {
        oh1 ^= u64::from(nb);
        oh1 = oh1.wrapping_mul(0x0100_0000_01b3);
        oh2 = oh2.rotate_left(7) ^ u64::from(nb);
        oh2 = oh2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        other_len = other_len.saturating_add(1);
      }
      other_len == self.norm_len && oh1 == self.h1 && oh2 == self.h2
    }
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct AuthoritySnap {
  host: HostSnap,
  port: PortSnap,
}

impl AuthoritySnap {
  fn from_host_port(hp: &[u8]) -> Option<Self> {
    let (host, port) = split_host_port(hp)?;
    Some(Self {
      host: HostSnap::from_bytes(host),
      port: PortSnap::from_digits(port),
    })
  }

  fn matches_host(&self, default_port: Option<u16>, host_header: &[u8]) -> bool {
    let Some((other_host, other_port)) = split_host_port(host_header) else {
      return false;
    };
    let a_port = self.port.normalized(default_port);
    let b_port = PortSnap::from_digits(other_port).normalized(default_port);
    a_port == b_port && self.host.eq_host(other_host)
  }
}

/// Borrow-free, zero-allocation streaming HTTP/2 field-section validator.
///
/// Feed every `(name, value)` pair in wire order through
/// [`HeaderValidator::observe`], then call [`HeaderValidator::finish`] to obtain
/// [`ValidatedMeta`] or the first [`ValidationError`].
#[derive(Debug, Copy, Clone)]
pub struct HeaderValidator {
  kind: MessageKind,
  config: ValidationConfig,
  first_err: Option<ValidationError>,
  saw_regular: bool,
  any_pseudo: bool,
  method: Option<MethodKind>,
  scheme: Option<SchemeKind>,
  scheme_default_port: Option<u16>,
  path: Option<PathKind>,
  authority_kind: Option<AuthorityKind>,
  authority_snap: Option<AuthoritySnap>,
  status: Option<u16>,
  protocol: bool,
  saw_host: bool,
  saw_nonempty_host: bool,
  saw_te: bool,
  saw_te_member: bool,
  content_length: Option<u64>,
}

impl HeaderValidator {
  /// Constructs a validator for `kind` with `config`.
  #[inline]
  pub const fn new(kind: MessageKind, config: ValidationConfig) -> Self {
    Self {
      kind,
      config,
      first_err: None,
      saw_regular: false,
      any_pseudo: false,
      method: None,
      scheme: None,
      scheme_default_port: None,
      path: None,
      authority_kind: None,
      authority_snap: None,
      status: None,
      protocol: false,
      saw_host: false,
      saw_nonempty_host: false,
      saw_te: false,
      saw_te_member: false,
      content_length: None,
    }
  }

  /// Constructs an inbound validator for `kind` with default [`ValidationConfig`].
  #[inline]
  pub const fn for_kind(kind: MessageKind) -> Self {
    Self::new(kind, ValidationConfig::inbound())
  }

  /// Constructs an outbound validator for `kind` enforcing sender MUST rules.
  #[inline]
  pub const fn outbound(kind: MessageKind, config: ValidationConfig) -> Self {
    Self::new(kind, config.with_direction(ValidationDirection::Outbound))
  }

  /// Observes one `(name, value)` pair in wire order.
  ///
  /// Infallible so it can run directly inside HPACK's push callback without
  /// aborting dynamic-table updates; the first violation is latched and
  /// returned by [`HeaderValidator::finish`].
  pub fn observe(&mut self, name: &[u8], value: &[u8]) {
    if self.first_err.is_some() {
      return;
    }
    if let Err(err) = self.observe_inner(name, value) {
      self.first_err = Some(err);
    }
  }

  fn observe_inner(&mut self, name: &[u8], value: &[u8]) -> Result<(), ValidationError> {
    if let Some(pseudo) = name.strip_prefix(b":") {
      if self.saw_regular {
        return Err(ValidationError::PseudoAfterRegular);
      }
      self.any_pseudo = true;
      check_field_value(value)?;
      self.record_pseudo(pseudo, value)
    } else {
      check_regular_field_name(name)?;
      check_field_value(value)?;
      self.saw_regular = true;
      self.check_regular_field(name, value)
    }
  }

  fn record_pseudo(&mut self, pseudo: &[u8], value: &[u8]) -> Result<(), ValidationError> {
    match pseudo {
      b"method" => {
        if self.method.is_some() {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        if !grammar::is_token(value) {
          return Err(ValidationError::InvalidMethod);
        }
        let kind = if value == b"CONNECT" {
          MethodKind::Connect
        } else if value == b"OPTIONS" {
          MethodKind::Options
        } else if value == b"HEAD" {
          MethodKind::Head
        } else {
          MethodKind::Other
        };
        self.method = Some(kind);
        Ok(())
      }
      b"scheme" => {
        if self.scheme.is_some() {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        if !is_valid_scheme(value) {
          return Err(ValidationError::InvalidScheme);
        }
        let (kind, default_port) = if value.eq_ignore_ascii_case(b"http") {
          (SchemeKind::Http, Some(80))
        } else if value.eq_ignore_ascii_case(b"https") {
          (SchemeKind::Https, Some(443))
        } else if value.eq_ignore_ascii_case(b"ws") {
          (SchemeKind::Other, Some(80))
        } else if value.eq_ignore_ascii_case(b"wss") {
          (SchemeKind::Other, Some(443))
        } else if value.eq_ignore_ascii_case(b"ftp") {
          (SchemeKind::Other, Some(21))
        } else {
          (SchemeKind::Other, self.config.default_scheme_port)
        };
        self.scheme = Some(kind);
        self.scheme_default_port = default_port;
        Ok(())
      }
      b"path" => {
        if self.path.is_some() {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        self.path = Some(classify_path(value));
        Ok(())
      }
      b"authority" => {
        if self.authority_kind.is_some() {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        let (kind, snap) = parse_authority(value)?;
        self.authority_kind = Some(kind);
        self.authority_snap = Some(snap);
        Ok(())
      }
      b"status" => {
        if self.status.is_some() {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        let code = parse_status(value).ok_or(ValidationError::InvalidStatus)?;
        self.status = Some(code);
        Ok(())
      }
      b"protocol" => {
        if self.protocol {
          return Err(ValidationError::DuplicatePseudoHeader);
        }
        if !is_valid_protocol(value) {
          return Err(ValidationError::InvalidProtocol);
        }
        self.protocol = true;
        Ok(())
      }
      _ => Err(ValidationError::UnknownPseudoHeader),
    }
  }

  fn check_regular_field(&mut self, name: &[u8], value: &[u8]) -> Result<(), ValidationError> {
    // RFC 9113 §8.2.2: connection-specific header fields are prohibited.
    if matches!(
      name,
      b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    ) {
      return Err(ValidationError::ConnectionSpecificHeader);
    }
    // RFC 9113 §8.2.2 / RFC 9110 §5.2 / §5.3 / §5.6.1.2 / §10.1.4: `TE` is
    // allowed ONLY in requests and every substantive comma-separated list member
    // across all `te` field lines MUST equal `"trailers"` ASCII case-insensitively.
    if name == b"te" {
      if self.kind != MessageKind::Request {
        return Err(ValidationError::InvalidTeHeader);
      }
      self.saw_te = true;
      let outbound = self.config.direction.is_outbound();
      let mut line_member = false;
      for part in value.split(|&b| b == b',') {
        let item = grammar::trim_ows(part);
        if item.is_empty() {
          if outbound {
            return Err(ValidationError::InvalidTeHeader);
          }
          continue;
        }
        if !item.eq_ignore_ascii_case(b"trailers") {
          return Err(ValidationError::InvalidTeHeader);
        }
        line_member = true;
        self.saw_te_member = true;
      }
      if outbound && !line_member {
        return Err(ValidationError::InvalidTeHeader);
      }
      return Ok(());
    }
    // RFC 9110 §6.5.1: outbound trailer field eligibility checks.
    if self.kind == MessageKind::Trailers && self.config.direction.is_outbound() {
      if name == b"content-length" {
        return Err(ValidationError::InvalidContentLength);
      }
      if name == b"host" {
        return Err(ValidationError::InvalidHost);
      }
      if is_prohibited_outbound_trailer(name) {
        return Err(ValidationError::ProhibitedTrailerField);
      }
      return Ok(());
    }
    // RFC 9110 §7.2 / RFC 9113 §8.3.1: validate `host` syntax and `:authority`
    // consistency on requests.
    if name == b"host" {
      if self.kind != MessageKind::Request {
        return Ok(());
      }
      if self.saw_host {
        return Err(ValidationError::InvalidHost);
      }
      self.saw_host = true;
      if value.is_empty() {
        if self.authority_snap.is_some() {
          return Err(ValidationError::AuthorityHostMismatch);
        }
        return Ok(());
      }
      let host_str = core::str::from_utf8(value).map_err(|_| ValidationError::InvalidHost)?;
      if !grammar::is_valid_authority(host_str) {
        return Err(ValidationError::InvalidHost);
      }
      self.saw_nonempty_host = true;
      if let Some(ref snap) = self.authority_snap {
        if !snap.matches_host(self.scheme_default_port, value) {
          return Err(ValidationError::AuthorityHostMismatch);
        }
      } else if self.config.direction.is_outbound() {
        // RFC 9113 §8.3.1: directly generated HTTP/2 requests MUST convey
        // authority information in `:authority` rather than `host` alone.
        return Err(ValidationError::AuthorityHostMismatch);
      }
      return Ok(());
    }
    // RFC 9110 §5.3 / §6.5.1 / §8.6 / §9.3.6 & RFC 9113 §8.1.1: `content-length`.
    if name == b"content-length" {
      if self.kind == MessageKind::Trailers {
        if self.config.direction.is_outbound() {
          return Err(ValidationError::InvalidContentLength);
        }
        return Ok(());
      }
      // RFC 9110 §9.3.6: a client MUST ignore any Content-Length received in a
      // successful (2xx) response to CONNECT (after generic RFC 9113 §8.2.1
      // field validity has already been enforced above).
      if self.config.direction.is_inbound()
        && self.config.response_to_connect
        && matches!(
          self.kind,
          MessageKind::Response | MessageKind::Interim | MessageKind::ResponseAny
        )
        && matches!(self.status, Some(200..=299))
      {
        return Ok(());
      }
      let parsed = parse_content_length(value).ok_or(ValidationError::InvalidContentLength)?;
      if let Some(prev) = self.content_length
        && (self.config.direction.is_outbound() || prev != parsed)
      {
        return Err(ValidationError::InvalidContentLength);
      }
      self.content_length = Some(parsed);
    }
    Ok(())
  }

  /// Finalizes validation after all fields in the section have been observed,
  /// returning [`ValidatedMeta`] or the first [`ValidationError`].
  pub fn finish(&self) -> Result<ValidatedMeta, ValidationError> {
    if let Some(err) = self.first_err {
      return Err(err);
    }
    match self.kind {
      MessageKind::Request => self.finish_request(),
      MessageKind::Response => self.finish_response(ResponseMode::FinalOnly),
      MessageKind::Interim => self.finish_response(ResponseMode::InterimOnly),
      MessageKind::ResponseAny => self.finish_response(ResponseMode::Any),
      MessageKind::Trailers => self.finish_trailers(),
    }
  }

  fn finish_request(&self) -> Result<ValidatedMeta, ValidationError> {
    if self.status.is_some() {
      return Err(ValidationError::MisplacedPseudoHeader);
    }
    if self.saw_te && !self.saw_te_member {
      return Err(ValidationError::InvalidTeHeader);
    }
    let method = self.method.ok_or(ValidationError::MissingPseudoHeader)?;

    if self.protocol {
      if !self.config.enable_connect_protocol {
        return Err(ValidationError::ExtendedConnectDisabled);
      }
      if method != MethodKind::Connect {
        return Err(ValidationError::InvalidProtocol);
      }
      // RFC 8441 §4: Extended CONNECT requires :method=CONNECT, :protocol,
      // :scheme, :path, and :authority.
      let scheme = self.scheme.ok_or(ValidationError::MissingPseudoHeader)?;
      let path = self.path.ok_or(ValidationError::MissingPseudoHeader)?;
      let auth = self
        .authority_kind
        .ok_or(ValidationError::MissingPseudoHeader)?;
      check_scheme_authority(scheme, auth)?;
      check_scheme_path(scheme, path, MethodKind::Connect, true)?;
      return Ok(ValidatedMeta {
        method_head: false,
        is_connect: false,
        is_extended_connect: true,
        status_code: None,
        content_length: self.content_length,
      });
    }

    if method == MethodKind::Connect {
      // RFC 9113 §8.5: plain CONNECT MUST omit :scheme and :path and MUST
      // include :authority in authority-form (`host:port`).
      if self.scheme.is_some() || self.path.is_some() {
        return Err(ValidationError::MisplacedPseudoHeader);
      }
      let auth = self
        .authority_kind
        .ok_or(ValidationError::MissingPseudoHeader)?;
      if !matches!(auth, AuthorityKind::HostPort { has_port: true }) {
        return Err(ValidationError::InvalidAuthority);
      }
      return Ok(ValidatedMeta {
        method_head: false,
        is_connect: true,
        is_extended_connect: false,
        status_code: None,
        content_length: self.content_length,
      });
    }

    // Standard HTTP/2 request (RFC 9113 §8.3.1): :method, :scheme, and :path
    // are mandatory; outbound `http`/`https` requests MUST carry a non-empty
    // `:authority`, and outbound authority-less non-HTTP requests MUST include
    // an empty `host` header (RFC 9110 §7.2 / RFC 9113 §8.3.1).
    let scheme = self.scheme.ok_or(ValidationError::MissingPseudoHeader)?;
    let path = self.path.ok_or(ValidationError::MissingPseudoHeader)?;
    if self.config.direction.is_outbound() && self.authority_kind.is_none() {
      if matches!(scheme, SchemeKind::Http | SchemeKind::Https) {
        return Err(ValidationError::MissingPseudoHeader);
      }
      if !self.saw_host {
        return Err(ValidationError::InvalidHost);
      }
    }
    if let Some(auth) = self.authority_kind {
      check_scheme_authority(scheme, auth)?;
    }
    let has_authority = self.authority_kind.is_some() || self.saw_nonempty_host;
    check_scheme_path(scheme, path, method, has_authority)?;

    Ok(ValidatedMeta {
      method_head: method == MethodKind::Head,
      is_connect: false,
      is_extended_connect: false,
      status_code: None,
      content_length: self.content_length,
    })
  }

  fn finish_response(&self, mode: ResponseMode) -> Result<ValidatedMeta, ValidationError> {
    if self.method.is_some()
      || self.scheme.is_some()
      || self.path.is_some()
      || self.authority_kind.is_some()
      || self.protocol
    {
      return Err(ValidationError::MisplacedPseudoHeader);
    }
    let code = self.status.ok_or(ValidationError::MissingPseudoHeader)?;
    let valid_for_mode = match mode {
      ResponseMode::InterimOnly => matches!(code, 100..=199),
      ResponseMode::FinalOnly => matches!(code, 200..=599),
      ResponseMode::Any => matches!(code, 100..=599),
    };
    if !valid_for_mode {
      return Err(ValidationError::InvalidStatus);
    }
    // RFC 9110 §8.6: a server MUST NOT send Content-Length in any 1xx, 204, or
    // 2xx response to CONNECT (while HEAD and 304 responses MAY carry it).
    if self.config.direction.is_outbound()
      && self.content_length.is_some()
      && (matches!(code, 100..=199 | 204)
        || (self.config.response_to_connect && matches!(code, 200..=299)))
    {
      return Err(ValidationError::InvalidContentLength);
    }
    Ok(ValidatedMeta {
      method_head: false,
      is_connect: false,
      is_extended_connect: false,
      status_code: Some(code),
      content_length: self.content_length,
    })
  }

  fn finish_trailers(&self) -> Result<ValidatedMeta, ValidationError> {
    if self.any_pseudo {
      return Err(ValidationError::MisplacedPseudoHeader);
    }
    Ok(ValidatedMeta {
      method_head: false,
      is_connect: false,
      is_extended_connect: false,
      status_code: None,
      content_length: None,
    })
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ResponseMode {
  InterimOnly,
  FinalOnly,
  Any,
}

#[inline]
fn check_regular_field_name(name: &[u8]) -> Result<(), ValidationError> {
  if name.is_empty() {
    return Err(ValidationError::InvalidFieldName);
  }
  for &b in name {
    if !grammar::is_token_byte(b) || b.is_ascii_uppercase() {
      return Err(ValidationError::InvalidFieldName);
    }
  }
  Ok(())
}

#[inline]
fn check_field_value(value: &[u8]) -> Result<(), ValidationError> {
  if matches!(value.first(), Some(b' ' | b'\t')) || matches!(value.last(), Some(b' ' | b'\t')) {
    return Err(ValidationError::InvalidFieldValue);
  }
  if grammar::validate_field_value(value).is_err() {
    return Err(ValidationError::InvalidFieldValue);
  }
  Ok(())
}

#[inline]
fn is_valid_scheme(bytes: &[u8]) -> bool {
  let Some((&first, rest)) = bytes.split_first() else {
    return false;
  };
  first.is_ascii_alphabetic()
    && rest
      .iter()
      .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline]
const fn is_unreserved(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

#[inline]
const fn is_unreserved_or_subdelim(b: u8) -> bool {
  is_unreserved(b)
    || matches!(
      b,
      b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b.saturating_sub(b'0')),
    b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
    b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
    _ => None,
  }
}

fn is_valid_non_http_path(bytes: &[u8]) -> bool {
  let mut i = 0usize;
  while let Some(&b) = bytes.get(i) {
    if b == b'%' {
      let Some(&h1) = bytes.get(i.saturating_add(1)) else {
        return false;
      };
      let Some(&h2) = bytes.get(i.saturating_add(2)) else {
        return false;
      };
      if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return false;
      }
      i = i.saturating_add(3);
    } else if is_unreserved_or_subdelim(b) || matches!(b, b':' | b'@' | b'/' | b'?') {
      i = i.saturating_add(1);
    } else {
      return false;
    }
  }
  true
}

fn is_valid_userinfo(bytes: &[u8]) -> bool {
  let mut i = 0usize;
  while let Some(&b) = bytes.get(i) {
    if b == b'%' {
      let Some(&h1) = bytes.get(i.saturating_add(1)) else {
        return false;
      };
      let Some(&h2) = bytes.get(i.saturating_add(2)) else {
        return false;
      };
      if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return false;
      }
      i = i.saturating_add(3);
    } else if is_unreserved_or_subdelim(b) || b == b':' {
      i = i.saturating_add(1);
    } else {
      return false;
    }
  }
  true
}

/// Returns `true` for standard HTTP fields ineligible for generation in
/// outbound trailers (framing, routing, content-format, authentication,
/// caching, conditionals, and response-control fields per RFC 9110 §6.5.1).
#[inline]
fn is_prohibited_outbound_trailer(name: &[u8]) -> bool {
  matches!(
    name,
    b"age"
      | b"authorization"
      | b"cache-control"
      | b"content-encoding"
      | b"content-language"
      | b"content-location"
      | b"content-range"
      | b"content-type"
      | b"date"
      | b"expect"
      | b"expires"
      | b"if-match"
      | b"if-modified-since"
      | b"if-none-match"
      | b"if-range"
      | b"if-unmodified-since"
      | b"location"
      | b"max-forwards"
      | b"pragma"
      | b"proxy-authenticate"
      | b"proxy-authorization"
      | b"range"
      | b"retry-after"
      | b"trailer"
      | b"vary"
      | b"warning"
      | b"www-authenticate"
  )
}

fn classify_path(value: &[u8]) -> PathKind {
  if value.is_empty() {
    return PathKind::Empty;
  }
  if value == b"*" {
    return PathKind::Asterisk;
  }
  let Ok(s) = core::str::from_utf8(value) else {
    return PathKind::Invalid;
  };
  if s.starts_with('/') {
    if !grammar::is_valid_path_and_query(s) {
      return PathKind::Invalid;
    }
    return if s.starts_with("//") {
      PathKind::AbsoluteDoubleSlash
    } else {
      PathKind::AbsoluteSingleSlash
    };
  }
  if let Some(query) = s.strip_prefix('?') {
    return if grammar::is_valid_query(query) {
      PathKind::QueryOnly
    } else {
      PathKind::Invalid
    };
  }
  if is_valid_non_http_path(value) {
    PathKind::Relative
  } else {
    PathKind::Invalid
  }
}

fn check_scheme_path(
  scheme: SchemeKind,
  path: PathKind,
  method: MethodKind,
  has_authority: bool,
) -> Result<(), ValidationError> {
  match (scheme, path) {
    (_, PathKind::Invalid) => Err(ValidationError::InvalidPath),
    (_, PathKind::Asterisk) => {
      if method == MethodKind::Options {
        Ok(())
      } else {
        Err(ValidationError::InvalidPath)
      }
    }
    (SchemeKind::Http | SchemeKind::Https, PathKind::AbsoluteSingleSlash) => Ok(()),
    // RFC 3986 §3.3: a path beginning with `//` is valid only when an authority
    // component is present; without an authority it would be reparsed as an
    // authority delimiter on URI reconstruction.
    (_, PathKind::AbsoluteDoubleSlash) => {
      if has_authority {
        Ok(())
      } else {
        Err(ValidationError::InvalidPath)
      }
    }
    (
      SchemeKind::Http | SchemeKind::Https,
      PathKind::Empty | PathKind::QueryOnly | PathKind::Relative,
    ) => Err(ValidationError::InvalidPath),
    (SchemeKind::Other, PathKind::Empty | PathKind::AbsoluteSingleSlash | PathKind::QueryOnly) => {
      Ok(())
    }
    // RFC 3986 §3.3: if a URI contains an authority component, any non-empty
    // path component MUST begin with `/` (relative paths are invalid).
    (SchemeKind::Other, PathKind::Relative) => {
      if has_authority {
        Err(ValidationError::InvalidPath)
      } else {
        Ok(())
      }
    }
  }
}

fn check_scheme_authority(scheme: SchemeKind, auth: AuthorityKind) -> Result<(), ValidationError> {
  match (scheme, auth) {
    (SchemeKind::Http | SchemeKind::Https, AuthorityKind::WithUserinfo) => {
      Err(ValidationError::InvalidAuthority)
    }
    _ => Ok(()),
  }
}

fn parse_authority(value: &[u8]) -> Result<(AuthorityKind, AuthoritySnap), ValidationError> {
  if value.is_empty() {
    return Err(ValidationError::InvalidAuthority);
  }
  let s = core::str::from_utf8(value).map_err(|_| ValidationError::InvalidAuthority)?;
  if grammar::is_valid_authority(s) {
    let (_, port) = split_host_port(value).ok_or(ValidationError::InvalidAuthority)?;
    let has_port = !port.is_empty() && parse_u16_digits(trim_leading_zeros(port)).is_some();
    let snap = AuthoritySnap::from_host_port(value).ok_or(ValidationError::InvalidAuthority)?;
    return Ok((AuthorityKind::HostPort { has_port }, snap));
  }
  // Allow RFC 3986 `userinfo@host_port` here; `check_scheme_authority` rejects
  // userinfo for `http` and `https` schemes in `finish_request`.
  let at = value
    .iter()
    .position(|&b| b == b'@')
    .ok_or(ValidationError::InvalidAuthority)?;
  let userinfo = value.get(..at).ok_or(ValidationError::InvalidAuthority)?;
  let host_port = value
    .get(at.saturating_add(1)..)
    .ok_or(ValidationError::InvalidAuthority)?;
  if !is_valid_userinfo(userinfo) {
    return Err(ValidationError::InvalidAuthority);
  }
  let hp_str = core::str::from_utf8(host_port).map_err(|_| ValidationError::InvalidAuthority)?;
  if !grammar::is_valid_authority(hp_str) {
    return Err(ValidationError::InvalidAuthority);
  }
  let snap = AuthoritySnap::from_host_port(host_port).ok_or(ValidationError::InvalidAuthority)?;
  Ok((AuthorityKind::WithUserinfo, snap))
}

fn split_host_port(hp: &[u8]) -> Option<(&[u8], &[u8])> {
  if hp.first() == Some(&b'[') {
    let close = hp.iter().position(|&b| b == b']')?;
    let host = hp.get(..=close)?;
    let rest = hp.get(close.saturating_add(1)..)?;
    if rest.is_empty() {
      Some((host, b""))
    } else if let Some(port) = rest.strip_prefix(b":") {
      Some((host, port))
    } else {
      None
    }
  } else if let Some(colon) = hp.iter().position(|&b| b == b':') {
    Some((hp.get(..colon)?, hp.get(colon.saturating_add(1)..)?))
  } else {
    Some((hp, b""))
  }
}

const fn trim_leading_zeros(digits: &[u8]) -> &[u8] {
  let mut rest = digits;
  while let [b'0', tail @ ..] = rest {
    if tail.is_empty() {
      break;
    }
    rest = tail;
  }
  rest
}

const fn parse_u16_digits(digits: &[u8]) -> Option<u16> {
  if digits.is_empty() {
    return None;
  }
  let mut acc = 0u16;
  let mut rest = digits;
  while let [b, tail @ ..] = rest {
    if !b.is_ascii_digit() {
      return None;
    }
    let Some(scaled) = acc.checked_mul(10) else {
      return None;
    };
    let Some(next) = scaled.checked_add(b.saturating_sub(b'0') as u16) else {
      return None;
    };
    acc = next;
    rest = tail;
  }
  Some(acc)
}

const fn hash_lower_pair(bytes: &[u8]) -> (u64, u64) {
  let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
  let mut h2: u64 = 0x517c_c1b7_2722_0a95;
  let mut rest = bytes;
  while let [b, tail @ ..] = rest {
    let lower = b.to_ascii_lowercase();
    h1 ^= lower as u64;
    h1 = h1.wrapping_mul(0x0100_0000_01b3);
    h2 = h2.rotate_left(7) ^ (lower as u64);
    h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    rest = tail;
  }
  (h1, h2)
}

#[inline]
const fn parse_status(bytes: &[u8]) -> Option<u16> {
  let [d0, d1, d2] = *bytes else {
    return None;
  };
  if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
    return None;
  }
  let code = (d0.saturating_sub(b'0') as u16)
    .saturating_mul(100)
    .saturating_add((d1.saturating_sub(b'0') as u16).saturating_mul(10))
    .saturating_add(d2.saturating_sub(b'0') as u16);
  if code < 100 || code > 599 || code == 101 {
    return None;
  }
  Some(code)
}

#[inline]
fn is_valid_protocol(bytes: &[u8]) -> bool {
  if let Some(slash) = bytes.iter().position(|&b| b == b'/') {
    let Some(name) = bytes.get(..slash) else {
      return false;
    };
    let Some(version) = bytes.get(slash.saturating_add(1)..) else {
      return false;
    };
    grammar::is_token(name) && grammar::is_token(version)
  } else {
    grammar::is_token(bytes)
  }
}

#[inline]
fn parse_content_length(bytes: &[u8]) -> Option<u64> {
  if bytes.is_empty() {
    return None;
  }
  let mut acc = 0u64;
  for &b in bytes {
    if !b.is_ascii_digit() {
      return None;
    }
    let digit = u64::from(b.saturating_sub(b'0'));
    acc = acc.checked_mul(10)?.checked_add(digit)?;
  }
  Some(acc)
}
