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

use core::fmt;

use derive_more::{IsVariant, TryUnwrap};
use http_semantics::{
  grammar,
  uri::{Authority, validate as uri_validate},
};

#[cfg(test)]
use crate::{error::Error, headers::Headers};
use crate::{error::H2Error, hpack::Tag};

#[cfg(test)]
mod tests;

/// Maximum inline byte snapshot size for normalized `:authority` / `host`
/// comparison.
const INLINE_HOST_CAP: usize = 256;

/// The HTTP/2 field-section role and placement being validated.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum MessageKind {
  /// A request header section (RFC 9113 §8.3.1, §8.5, RFC 8441).
  Request,
  /// A final response header section (`200..=599`, RFC 9113 §8.3.2).
  #[cfg(any(test, feature = "test-no-panic"))]
  Response,
  /// An interim informational response header section (`100..=199`, excluding
  /// `101`, RFC 9113 §8.1 / §8.6).
  #[cfg(any(test, feature = "test-no-panic"))]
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
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
#[non_exhaustive]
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

impl ValidationDirection {
  #[inline]
  const fn is_inbound(self) -> bool {
    matches!(self, Self::Inbound)
  }

  #[inline]
  const fn is_outbound(self) -> bool {
    matches!(self, Self::Outbound)
  }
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
  #[cfg(test)]
  #[must_use]
  #[inline]
  pub const fn with_direction(mut self, direction: ValidationDirection) -> Self {
    self.direction = direction;
    self
  }

  /// Enables or disables RFC 8441 Extended `CONNECT` (`:protocol` pseudo-header).
  #[must_use]
  #[inline]
  pub const fn with_enable_connect_protocol(mut self, enabled: bool) -> Self {
    self.enable_connect_protocol = enabled;
    self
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

  /// Configures a fallback default port for custom non-HTTP URI schemes
  /// (built-in defaults already cover `http`/`ws` = `80`, `https`/`wss` = `443`,
  /// and `ftp` = `21`) when normalizing `:authority` against `host`
  /// (RFC 3986 §6.2.3).
  #[cfg(test)]
  #[must_use]
  #[inline]
  pub const fn with_default_scheme_port(mut self, port: Option<u16>) -> Self {
    self.default_scheme_port = port;
    self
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
  /// What is taken for granted of a request whose header list was too long to
  /// be read: no `HEAD`, no `CONNECT`, and no `content-length`.
  #[inline]
  pub(crate) const fn unread_request() -> Self {
    Self {
      method_head: false,
      is_connect: false,
      is_extended_connect: false,
      status_code: None,
      content_length: None,
    }
  }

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

/// Errors reported for malformed HTTP/2 messages (RFC 9113 §8.1.1 — every
/// variant maps to stream-scoped [`H2Error::ProtocolError`]).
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
#[cfg(any(test, feature = "test-no-panic"))]
#[inline]
pub const fn status_is_interim(value: &[u8]) -> Option<bool> {
  match parse_status(value) {
    Some(100..=199) => Some(true),
    Some(200..=599) => Some(false),
    _ => None,
  }
}

/// Returns `true` when `value` is a valid 3-digit `2xx` (`200..=299`) status.
#[cfg(any(test, feature = "test-no-panic"))]
#[inline]
pub const fn status_is_2xx(value: &[u8]) -> bool {
  matches!(parse_status(value), Some(200..=299))
}

/// Validates an outbound `Headers` supplier in a single zero-allocation pass,
/// enforcing [`ValidationDirection::Outbound`] sender rules.
#[cfg(test)]
pub fn validate_headers<H: Headers + ?Sized>(
  kind: MessageKind,
  config: ValidationConfig,
  headers: &H,
) -> Result<ValidatedMeta, Error> {
  let mut validator =
    HeaderValidator::new(kind, config.with_direction(ValidationDirection::Outbound));
  headers.for_each(&mut |field| {
    let _ = validator.observe(field.name(), field.value(), Tag::NONE);
  })?;
  validator.finish().map_err(Error::InvalidHeaders)
}

/// Validates a slice of raw `(name, value)` byte pairs in a single
/// zero-allocation pass according to `config`.
#[cfg(test)]
pub fn validate_slice(
  kind: MessageKind,
  config: ValidationConfig,
  fields: &[(&[u8], &[u8])],
) -> Result<ValidatedMeta, ValidationError> {
  let mut validator = HeaderValidator::new(kind, config);
  for &(name, value) in fields {
    let _ = validator.observe(name, value, Tag::NONE);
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

impl PathKind {
  /// The kind with this number.
  const fn of(number: u16) -> Self {
    match number {
      0 => Self::Empty,
      1 => Self::Asterisk,
      2 => Self::AbsoluteSingleSlash,
      3 => Self::AbsoluteDoubleSlash,
      4 => Self::QueryOnly,
      5 => Self::Relative,
      _ => Self::Invalid,
    }
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum PortSnap {
  Empty,
  Num(u16),
  TooLarge,
}

impl PortSnap {
  #[inline]
  fn from_authority(auth: Authority<'_>) -> Self {
    match auth.port() {
      Ok(None) => Self::Empty,
      Ok(Some(n)) => Self::Num(n),
      Err(_) => Self::TooLarge,
    }
  }

  #[inline]
  const fn normalized(self, default_port: Option<u16>) -> Self {
    match (default_port, self) {
      (Some(d), Self::Num(p)) if d == p => Self::Empty,
      (_, other) => other,
    }
  }
}

/// What the rules ask about an `:authority`, one bit for each.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct AuthorityKind(u16);

impl AuthorityKind {
  const USERINFO: u16 = 1;
  const EMPTY_HOST: u16 = 1 << 1;
  /// A port from 1 to 65,535.
  const PORT: u16 = 1 << 2;
  const PORT_TOO_LARGE: u16 = 1 << 3;

  fn of(authority: Authority<'_>) -> Self {
    let mut bits = match PortSnap::from_authority(authority) {
      PortSnap::Num(1..) => Self::PORT,
      PortSnap::TooLarge => Self::PORT_TOO_LARGE,
      PortSnap::Num(0) | PortSnap::Empty => 0,
    };
    if authority.userinfo().is_some() {
      bits |= Self::USERINFO;
    }
    if authority.host_str().is_empty() {
      bits |= Self::EMPTY_HOST;
    }
    Self(bits)
  }

  #[inline]
  const fn has(self, bits: u16) -> bool {
    self.0 & bits != 0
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

/// The `:authority` of a request, for a `host` that may follow. It is only read then.
#[derive(Copy, Clone)]
struct HeldAuthority {
  octets: [u8; INLINE_HOST_CAP],
  len: usize,
  /// The port, if `octets` has the normalized host alone: that of an authority that is
  /// longer than the room.
  port: Option<PortSnap>,
  /// Not even the normalized host has found room.
  overflowed: bool,
}

impl HeldAuthority {
  const NONE: Self = Self {
    octets: [0; INLINE_HOST_CAP],
    len: 0,
    port: None,
    overflowed: false,
  };

  #[inline]
  fn hold(&mut self, value: &[u8]) {
    if let Some(room) = self.octets.get_mut(..value.len()) {
      room.copy_from_slice(value);
      self.len = value.len();
    } else {
      self.hold_long(value);
    }
  }

  #[cold]
  fn hold_long(&mut self, value: &[u8]) {
    let Some(authority) = parse_authority(value) else {
      self.overflowed = true;
      return;
    };
    self.port = Some(PortSnap::from_authority(authority));
    for octet in NormalizedHostBytes::new(authority.host_str().as_bytes()) {
      let Some(room) = self.octets.get_mut(self.len) else {
        self.overflowed = true;
        return;
      };
      *room = octet;
      self.len = self.len.saturating_add(1);
    }
  }

  /// The host and the port, or `None` if they are too long to be compared.
  fn parts(&self) -> Option<(&[u8], PortSnap)> {
    let octets = self.octets.get(..self.len)?;
    if self.overflowed {
      return None;
    }
    if let Some(port) = self.port {
      return Some((octets, port));
    }
    let authority = parse_authority(octets)?;
    let port = PortSnap::from_authority(authority);
    Some((authority.host_str().as_bytes(), port))
  }

  fn is_empty(&self) -> bool {
    matches!(self.parts(), Some((b"", PortSnap::Empty)))
  }

  /// Whether this and `host` name the same origin server (RFC 9110 §7.2), with
  /// `default_port` as that of the scheme.
  fn matches_host(
    &self,
    default_port: Option<u16>,
    plain_connect: bool,
    host: Authority<'_>,
  ) -> bool {
    let Some((ours, port)) = self.parts() else {
      return false;
    };
    let other_port = PortSnap::from_authority(host);
    if matches!(port, PortSnap::TooLarge) || matches!(other_port, PortSnap::TooLarge) {
      return false;
    }
    let ports_match = if plain_connect && matches!(other_port, PortSnap::Empty) {
      true
    } else {
      port.normalized(default_port) == other_port.normalized(default_port)
    };
    let theirs = host.host_str().as_bytes();
    // What is normalized already stays as it is.
    ports_match && NormalizedHostBytes::new(ours).eq(NormalizedHostBytes::new(theirs))
  }
}

/// The names that a rule knows. A tag has one of them in its lowest four bits, and above
/// them what else the octets of the field say, by the name:
///
/// - `Method`, `Path`: the number of the [`MethodKind`] or [`PathKind`],
/// - `Scheme`: the place in [`SCHEMES`], or `0`,
/// - `Authority`: the bits of an [`AuthorityKind`],
/// - `Status`: the code,
/// - `Te`: a [`TeKind`].
///
/// So a field that comes by its index gives the verdict of the same field written out:
/// both go through [`HeaderValidator::apply`] with the same tag.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u16)]
enum Name {
  Other = 1,
  Method,
  Scheme,
  Path,
  Authority,
  Status,
  Protocol,
  Te,
  Host,
  ContentLength,
  /// `expect` and `trailer`.
  NotInTrailers,
}

impl Name {
  const BITS: u32 = 4;

  const fn of(tag: Tag) -> Self {
    match tag.get() & 0xf {
      2 => Self::Method,
      3 => Self::Scheme,
      4 => Self::Path,
      5 => Self::Authority,
      6 => Self::Status,
      7 => Self::Protocol,
      8 => Self::Te,
      9 => Self::Host,
      10 => Self::ContentLength,
      11 => Self::NotInTrailers,
      _ => Self::Other,
    }
  }

  const fn tag(self, detail: u16) -> Tag {
    Tag::new(detail.wrapping_shl(Self::BITS) | self as u16)
  }
}

/// The schemes with a port that we know.
const SCHEMES: [(&[u8], SchemeKind, u16); 5] = [
  (b"http", SchemeKind::Http, 80),
  (b"https", SchemeKind::Https, 443),
  (b"ws", SchemeKind::Other, 80),
  (b"wss", SchemeKind::Other, 443),
  (b"ftp", SchemeKind::Other, 21),
];

/// What the value of a `te` says.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u16)]
enum TeKind {
  /// `trailers`, and nothing else.
  Trailers,
  /// A list of nothing else, in any case and with empty members.
  List,
  /// Empty members alone.
  Empty,
  /// Anything else.
  Other,
}

/// The tags of the static table, by its indices. They have no tag for what HTTP/2 does
/// not allow.
pub(crate) static STATIC_TAGS: [Tag; 62] = static_tags();

/// The compiler runs this, so a wrong index does not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn static_tags() -> [Tag; 62] {
  let mut tags = [Name::Other.tag(0); 62];
  tags[0] = Tag::NONE;
  tags[1] = Name::Authority.tag(AuthorityKind::EMPTY_HOST);
  tags[2] = Name::Method.tag(MethodKind::Other as u16);
  tags[3] = tags[2];
  tags[4] = Name::Path.tag(PathKind::AbsoluteSingleSlash as u16);
  tags[5] = tags[4];
  tags[6] = Name::Scheme.tag(1);
  tags[7] = Name::Scheme.tag(2);
  let codes = [200, 204, 206, 304, 400, 404, 500];
  let mut i = 0;
  while i < codes.len() {
    tags[8 + i] = Name::Status.tag(codes[i]);
    i += 1;
  }
  tags[28] = Name::ContentLength.tag(0);
  tags[35] = Name::NotInTrailers.tag(0);
  tags[38] = Name::Host.tag(0);
  // transfer-encoding
  tags[57] = Tag::NONE;
  tags
}

/// Says what a field is by its octets alone, or what is wrong with them. Which message it
/// stands in and what stands in front of it is for [`HeaderValidator::apply`].
fn classify(name: &[u8], value: &[u8]) -> Result<Tag, ValidationError> {
  if let Some(pseudo) = name.strip_prefix(b":") {
    check_field_value(value)?;
    return classify_pseudo(pseudo, value);
  }
  check_regular_field_name(name)?;
  check_field_value(value)?;
  Ok(match name {
    // RFC 9113 §8.2.2: connection-specific header fields are prohibited.
    b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
      return Err(ValidationError::ConnectionSpecificHeader);
    }
    b"te" => Name::Te.tag(te_kind(value) as u16),
    b"host" => Name::Host.tag(0),
    b"content-length" => Name::ContentLength.tag(0),
    b"expect" | b"trailer" => Name::NotInTrailers.tag(0),
    _ => Name::Other.tag(0),
  })
}

/// The tag of a field, or none if no message may have it.
#[cfg(test)]
pub(crate) fn tag_of(name: &[u8], value: &[u8]) -> Tag {
  classify(name, value).unwrap_or(Tag::NONE)
}

fn classify_pseudo(pseudo: &[u8], value: &[u8]) -> Result<Tag, ValidationError> {
  match pseudo {
    b"method" => {
      if !grammar::is_token(value) {
        return Err(ValidationError::InvalidMethod);
      }
      let kind = match value {
        b"CONNECT" => MethodKind::Connect,
        b"OPTIONS" => MethodKind::Options,
        b"HEAD" => MethodKind::Head,
        _ => MethodKind::Other,
      };
      Ok(Name::Method.tag(kind as u16))
    }
    b"scheme" => {
      if !is_valid_scheme(value) {
        return Err(ValidationError::InvalidScheme);
      }
      let mut schemes = SCHEMES.iter();
      let place = schemes.position(|(scheme, ..)| value.eq_ignore_ascii_case(scheme));
      let place = place.map_or(0, |place| place.saturating_add(1));
      Ok(Name::Scheme.tag(place as u16))
    }
    b"path" => Ok(Name::Path.tag(classify_path(value) as u16)),
    b"authority" => {
      let authority = parse_authority(value).ok_or(ValidationError::InvalidAuthority)?;
      Ok(Name::Authority.tag(AuthorityKind::of(authority).0))
    }
    b"status" => {
      let code = parse_status(value).ok_or(ValidationError::InvalidStatus)?;
      Ok(Name::Status.tag(code))
    }
    b"protocol" => {
      if !is_valid_protocol(value) {
        return Err(ValidationError::InvalidProtocol);
      }
      Ok(Name::Protocol.tag(0))
    }
    _ => Err(ValidationError::UnknownPseudoHeader),
  }
}

fn te_kind(value: &[u8]) -> TeKind {
  if value == b"trailers" {
    return TeKind::Trailers;
  }
  let mut kind = TeKind::Empty;
  for part in value.split(|&b| b == b',') {
    let item = grammar::trim_ows(part);
    if item.is_empty() {
      continue;
    }
    if !item.eq_ignore_ascii_case(b"trailers") {
      return TeKind::Other;
    }
    kind = TeKind::List;
  }
  kind
}

/// Borrow-free, zero-allocation streaming HTTP/2 field-section validator.
///
/// Feed every `(name, value)` pair in wire order through
/// [`HeaderValidator::observe`], then call [`HeaderValidator::finish`] to obtain
/// [`ValidatedMeta`] or the first [`ValidationError`].
#[derive(Copy, Clone)]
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
  authority: HeldAuthority,
  status: Option<u16>,
  protocol: bool,
  saw_host: bool,
  saw_nonempty_host: bool,
  saw_te: bool,
  saw_te_member: bool,
  content_length: Option<u64>,
}

impl fmt::Debug for HeaderValidator {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HeaderValidator")
      .field("kind", &self.kind)
      .field("config", &self.config)
      .field("saw_regular", &self.saw_regular)
      .field("has_error", &self.first_err.is_some())
      .finish_non_exhaustive()
  }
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
      authority: HeldAuthority::NONE,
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
  #[cfg(any(test, feature = "test-no-panic"))]
  #[inline]
  pub const fn for_kind(kind: MessageKind) -> Self {
    Self::new(kind, ValidationConfig::inbound())
  }

  /// Observes one `(name, value)` pair in wire order, and returns its tag. `tag` is what a
  /// table has kept with the field, and then its octets are not looked at again.
  ///
  /// Infallible so it can run directly inside HPACK's push callback without
  /// aborting dynamic-table updates; the first violation is latched and
  /// returned by [`HeaderValidator::finish`]. A field that no message may have gets no
  /// tag, and neither does one behind a violation.
  #[inline]
  pub(crate) fn observe(&mut self, name: &[u8], value: &[u8], tag: Tag) -> Tag {
    if self.first_err.is_some() {
      return Tag::NONE;
    }
    let tag = if tag.is_none() {
      match classify(name, value) {
        Ok(tag) => tag,
        Err(err) => {
          let is_misplaced = self.saw_regular && name.starts_with(b":");
          self.first_err = Some(if is_misplaced {
            ValidationError::PseudoAfterRegular
          } else {
            err
          });
          return Tag::NONE;
        }
      }
    } else {
      tag
    };
    if let Err(err) = self.apply(tag, value) {
      self.first_err = Some(err);
    }
    tag
  }

  /// Holds a field that is right in itself against the message and what came before.
  fn apply(&mut self, tag: Tag, value: &[u8]) -> Result<(), ValidationError> {
    let detail = tag.get().wrapping_shr(Name::BITS);
    let name = Name::of(tag);
    if matches!(
      name,
      Name::Method | Name::Scheme | Name::Path | Name::Authority | Name::Status | Name::Protocol
    ) {
      if self.saw_regular {
        return Err(ValidationError::PseudoAfterRegular);
      }
      self.any_pseudo = true;
      return self.apply_pseudo(name, detail, value);
    }
    self.saw_regular = true;
    match name {
      Name::Te => self.apply_te(detail),
      Name::Host => self.apply_host(value),
      Name::ContentLength => self.apply_content_length(value),
      // RFC 9110 §6.5.1: outbound trailer field eligibility checks.
      Name::NotInTrailers if self.is_outbound_trailers() => {
        Err(ValidationError::ProhibitedTrailerField)
      }
      _ => Ok(()),
    }
  }

  #[inline]
  fn is_outbound_trailers(&self) -> bool {
    self.kind == MessageKind::Trailers && self.config.direction.is_outbound()
  }

  fn apply_pseudo(&mut self, name: Name, detail: u16, value: &[u8]) -> Result<(), ValidationError> {
    let is_double = match name {
      Name::Method => {
        let kind = match detail {
          0 => MethodKind::Connect,
          1 => MethodKind::Options,
          2 => MethodKind::Head,
          _ => MethodKind::Other,
        };
        self.method.replace(kind).is_some()
      }
      Name::Scheme => {
        let known = usize::from(detail).checked_sub(1);
        let known = known.and_then(|place| SCHEMES.get(place));
        let (kind, port) = known.map_or(
          (SchemeKind::Other, self.config.default_scheme_port),
          |&(_, kind, port)| (kind, Some(port)),
        );
        self.scheme_default_port = port;
        self.scheme.replace(kind).is_some()
      }
      Name::Path => self.path.replace(PathKind::of(detail)).is_some(),
      Name::Authority => {
        self.authority.hold(value);
        self.authority_kind.replace(AuthorityKind(detail)).is_some()
      }
      Name::Status => self.status.replace(detail).is_some(),
      _ => core::mem::replace(&mut self.protocol, true),
    };
    if is_double {
      Err(ValidationError::DuplicatePseudoHeader)
    } else {
      Ok(())
    }
  }

  /// RFC 9113 §8.2.2 / RFC 9110 §5.2 / §5.3 / §5.6.1.2 / §10.1.4: `TE` is
  /// allowed ONLY in requests. Outbound requests emit at most one `te` line
  /// equal to `"trailers"`; inbound requests accept any comma-separated list
  /// whose substantive members are ASCII case-insensitively `"trailers"`.
  fn apply_te(&mut self, detail: u16) -> Result<(), ValidationError> {
    let is_one = detail == TeKind::Trailers as u16;
    let is_refused = if self.config.direction.is_outbound() {
      self.saw_te || !is_one
    } else {
      detail == TeKind::Other as u16
    };
    if self.kind != MessageKind::Request || is_refused {
      return Err(ValidationError::InvalidTeHeader);
    }
    self.saw_te = true;
    self.saw_te_member |= detail != TeKind::Empty as u16;
    Ok(())
  }

  /// RFC 9110 §7.2 / RFC 9113 §8.3.1: validates `host` syntax and `:authority`
  /// consistency on requests.
  fn apply_host(&mut self, value: &[u8]) -> Result<(), ValidationError> {
    if self.is_outbound_trailers() {
      return Err(ValidationError::InvalidHost);
    }
    if self.kind != MessageKind::Request {
      return Ok(());
    }
    if self.saw_host {
      return Err(ValidationError::InvalidHost);
    }
    self.saw_host = true;
    let has_authority = self.authority_kind.is_some();
    if value.is_empty() {
      if has_authority && !self.authority.is_empty() {
        return Err(ValidationError::AuthorityHostMismatch);
      }
      return Ok(());
    }
    let host_str = core::str::from_utf8(value).map_err(|_| ValidationError::InvalidHost)?;
    if uri_validate::host_port(host_str).is_err() {
      return Err(ValidationError::InvalidHost);
    }
    let host = Authority::parse(host_str).map_err(|_| ValidationError::InvalidHost)?;
    if matches!(self.scheme, Some(SchemeKind::Http | SchemeKind::Https)) && host.port().is_err() {
      return Err(ValidationError::InvalidHost);
    }
    self.saw_nonempty_host = true;
    let is_right = if has_authority {
      let plain_connect = self.method == Some(MethodKind::Connect) && !self.protocol;
      let default_port = self.scheme_default_port;
      self
        .authority
        .matches_host(default_port, plain_connect, host)
    } else {
      // RFC 9113 §8.3.1: directly generated HTTP/2 requests convey authority
      // in `:authority` rather than `host` alone, except asterisk-form
      // `OPTIONS *` whose request target never includes authority.
      self.config.direction.is_inbound()
        || (self.method == Some(MethodKind::Options) && self.path == Some(PathKind::Asterisk))
    };
    if is_right {
      Ok(())
    } else {
      Err(ValidationError::AuthorityHostMismatch)
    }
  }

  /// RFC 9110 §5.3 / §6.5.1 / §8.6 / §9.3.6 & RFC 9113 §8.1.1.
  fn apply_content_length(&mut self, value: &[u8]) -> Result<(), ValidationError> {
    if self.kind == MessageKind::Trailers {
      return if self.config.direction.is_outbound() {
        Err(ValidationError::InvalidContentLength)
      } else {
        Ok(())
      };
    }
    // RFC 9110 §9.3.6: a client MUST ignore any Content-Length received in a
    // successful (2xx) response to CONNECT.
    if self.config.direction.is_inbound()
      && self.config.response_to_connect
      && self.kind != MessageKind::Request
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
    Ok(())
  }

  /// Returns `true` if a field has broken a rule.
  #[inline]
  pub const fn has_failed(&self) -> bool {
    self.first_err.is_some()
  }

  /// Finalizes validation after all fields in the section have been observed,
  /// returning [`ValidatedMeta`] or the first [`ValidationError`].
  pub fn finish(&self) -> Result<ValidatedMeta, ValidationError> {
    if let Some(err) = self.first_err {
      return Err(err);
    }
    match self.kind {
      MessageKind::Request => self.finish_request(),
      #[cfg(any(test, feature = "test-no-panic"))]
      MessageKind::Response => self.finish_response(ResponseMode::FinalOnly),
      #[cfg(any(test, feature = "test-no-panic"))]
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
      // RFC 9113 §8.5 / RFC 9110 §9.3.6: plain CONNECT MUST omit :scheme and
      // :path and MUST include :authority in authority-form (`host:port`) with
      // a non-zero port (`1..=65535`).
      if self.scheme.is_some() || self.path.is_some() {
        return Err(ValidationError::MisplacedPseudoHeader);
      }
      let auth = self
        .authority_kind
        .ok_or(ValidationError::MissingPseudoHeader)?;
      if auth.has(AuthorityKind::USERINFO | AuthorityKind::EMPTY_HOST)
        || !auth.has(AuthorityKind::PORT)
      {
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
    // `:authority` (except `OPTIONS *` with `host`), and outbound authority-less
    // non-HTTP requests MUST include a `host` header (RFC 9110 §7.2).
    let scheme = self.scheme.ok_or(ValidationError::MissingPseudoHeader)?;
    let path = self.path.ok_or(ValidationError::MissingPseudoHeader)?;
    if self.config.direction.is_outbound() && self.authority_kind.is_none() {
      if matches!(scheme, SchemeKind::Http | SchemeKind::Https) {
        if !(method == MethodKind::Options && path == PathKind::Asterisk && self.saw_host) {
          return Err(ValidationError::MissingPseudoHeader);
        }
      } else if !self.saw_host {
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
      #[cfg(any(test, feature = "test-no-panic"))]
      ResponseMode::InterimOnly => matches!(code, 100..=199),
      #[cfg(any(test, feature = "test-no-panic"))]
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
  #[cfg(any(test, feature = "test-no-panic"))]
  InterimOnly,
  #[cfg(any(test, feature = "test-no-panic"))]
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

/// Returns `true` for the remaining outbound trailer fields forbidden by
/// RFC 9110 §6.5.1 beyond `connection`, `transfer-encoding`, `upgrade`, `te`,
/// `content-length`, and `host` (matching `h1-proto`'s 8-field forbidden
/// trailer set).
#[inline]
fn is_prohibited_outbound_trailer(name: &[u8]) -> bool {
  matches!(name, b"expect" | b"trailer")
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
    if uri_validate::origin_form(s).is_err() {
      return PathKind::Invalid;
    }
    return if s.starts_with("//") {
      PathKind::AbsoluteDoubleSlash
    } else {
      PathKind::AbsoluteSingleSlash
    };
  }
  if let Some(query) = s.strip_prefix('?') {
    return if uri_validate::query(query).is_ok() {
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
  if matches!(scheme, SchemeKind::Http | SchemeKind::Https)
    && auth.has(AuthorityKind::USERINFO | AuthorityKind::EMPTY_HOST | AuthorityKind::PORT_TOO_LARGE)
  {
    return Err(ValidationError::InvalidAuthority);
  }
  Ok(())
}

#[inline]
fn parse_authority(value: &[u8]) -> Option<Authority<'_>> {
  Authority::parse(core::str::from_utf8(value).ok()?).ok()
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
