//! Role-aware HTTP/3 message semantic validation (RFC 9114 §4.1–§4.5, §5;
//! RFC 8441 / RFC 9220 for Extended CONNECT). Validates message *control-data*
//! structure only — presence/ordering/duplication/placement of pseudo-headers,
//! connection-specific field rejection, status/method consistency. Application
//! semantics (routing, auth, value meaning) stay with the driver.
//!
//! Boundary: this module enforces the protocol-layer message structure (which
//! pseudo-headers are present, that they precede regular fields, that none are
//! duplicated or misplaced, that connection-specific fields are absent, and that
//! `:status`/`:method` are mutually consistent). It does **not** interpret what a
//! field value *means* — e.g. whether a WebSocket `:status` is 2xx or a
//! `:protocol` is `websocket` stays a driver-level concern. The driver's checks
//! are additive on top of this layer, not replaced by it.

use crate::{HeaderSet, error::H3Error, qpack::SectionLimits};

/// The message context being validated.
///
/// Selects which RFC 9114 §4.3 rule set applies: a request leading section, a
/// final-response leading section, an interim (1xx) response section, or a
/// trailing section. The connection layer picks the variant from the stream role
/// and the section's placement (leading vs trailing) and, for client leading
/// sections, the `:status` class (see [`response_is_interim`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum MessageKind {
  /// A request leading field section (server-received).
  Request,
  /// A final response leading field section (client-received).
  Response,
  /// An interim (1xx) response leading field section.
  Interim,
  /// A trailers field section (either direction).
  Trailers,
}

/// Classification of `:method` pseudo-header values relevant to HTTP/3 framing.
#[derive(Clone, Copy, Eq, PartialEq)]
enum MethodKind {
  Connect,
  Head,
  Other,
}

/// The pseudo-header facts a single decode pass records, without retaining any
/// borrow into the (lending) [`HeaderSet`]. Presence/value of each pseudo-header
/// the rule sets care about, plus the structural flags needed to enforce
/// ordering, duplication, and `Content-Length` rules.
#[derive(Default)]
struct Scan {
  /// A regular (non-pseudo) field has been seen; any pseudo-header after this
  /// point violates the "pseudo-headers precede regular fields" rule.
  saw_regular: bool,
  /// A pseudo-header name not in the known request/response set was seen.
  unknown_pseudo: bool,
  /// A known single-valued pseudo-header appeared more than once.
  dup_pseudo: bool,
  /// A pseudo-header (`:`-prefixed name) was present at all.
  any_pseudo: bool,
  /// `:method` classification, if present.
  method: Option<MethodKind>,
  /// `:scheme` was present.
  scheme: bool,
  /// `:scheme` was ASCII case-insensitively `http` or `https` (mandatory authority
  /// component per RFC 9114 §4.3.1).
  scheme_requires_authority: bool,
  /// `:path` was present.
  path: bool,
  /// `:authority` was present.
  authority: bool,
  /// `:authority` was present with an empty value.
  authority_empty: bool,
  /// `:authority` is a valid RFC 9110 §7.1 authority-form (`host:port`, port `1..=65535`, no
  /// userinfo) required by plain `CONNECT` (RFC 9114 §4.4).
  connect_authority_valid: bool,
  /// A regular `host` header field was present.
  saw_host: bool,
  /// More than one `host` header field was present.
  dup_host: bool,
  /// A `host` header field was present with an empty value.
  host_empty: bool,
  /// A `host` header field did not match `:authority`.
  host_mismatch: bool,
  /// `:status` class and three-digit code, if a `:status` was present.
  status: Option<StatusClass>,
  /// `:protocol` classification, if present (Extended CONNECT, RFC 8441/9220).
  protocol: Option<ProtocolKind>,
  /// Whether the section carried a header forbidden on Capsule Protocol
  /// messages (`content-length`, `content-type`; `transfer-encoding` is
  /// already rejected globally by `check_field`).
  forbidden_capsule_hdr: bool,
  /// Parsed `content-length` value if present and valid.
  content_length: Option<u64>,
  /// Whether any `content-length` field line appeared in this section.
  saw_content_length: bool,
  /// Whether more than one `content-length` field line appeared in this section.
  dup_content_length: bool,
  /// Whether a `content-length` field line failed decimal `u64` parsing.
  bad_content_length: bool,
}

/// Classification of the Extended CONNECT `:protocol` pseudo-header value
/// (RFC 8441 / RFC 9220).
#[derive(Clone, Copy, Eq, PartialEq)]
enum ProtocolKind {
  /// Recognized HTTP Datagram protocol (`"connect-udp"` per RFC 9298 or
  /// `"connect-ip"` per RFC 9484).
  Datagram,
  /// RFC 8441 / RFC 9220 `"websocket"`, which has no HTTP Datagram semantics.
  WebSocket,
  /// Any other `:protocol` token unknown to the core.
  Unknown,
}

impl Scan {
  /// A fresh scan with nothing observed (the `const` twin of the derived
  /// `Default`, so the outbound accumulator can be `const`-constructed).
  const fn new() -> Self {
    Self {
      saw_regular: false,
      unknown_pseudo: false,
      dup_pseudo: false,
      any_pseudo: false,
      method: None,
      scheme: false,
      scheme_requires_authority: false,
      path: false,
      authority: false,
      authority_empty: false,
      connect_authority_valid: false,
      saw_host: false,
      dup_host: false,
      host_empty: false,
      host_mismatch: false,
      status: None,
      protocol: None,
      forbidden_capsule_hdr: false,
      content_length: None,
      saw_content_length: false,
      dup_content_length: false,
      bad_content_length: false,
    }
  }
}

/// The class and three-digit numeric value of a `:status` pseudo-header value,
/// used to enforce response and `Content-Length` rules without retaining a
/// borrow into the section.
#[derive(Clone, Copy, Eq, PartialEq)]
enum StatusClass {
  /// An interim informational status (`100..=199`, RFC 9110 §15.2).
  Interim(u16),
  /// A successful final status (`200..=299`).
  Final2xx(u16),
  /// A non-2xx final status (`300..=599`).
  FinalOther(u16),
  /// Not exactly three ASCII digits, or three digits outside `100..=599`.
  Invalid,
}

impl StatusClass {
  #[inline]
  const fn code(self) -> Option<u16> {
    match self {
      Self::Interim(c) | Self::Final2xx(c) | Self::FinalOther(c) => Some(c),
      Self::Invalid => None,
    }
  }
}

/// Summary of validated section semantics returned to the connection layer
/// without retaining borrows into the decoded field section.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ValidatedSection {
  /// Whether `:method` was `CONNECT` (for request sections).
  pub(crate) is_connect: bool,
  /// Whether `:method` was `HEAD` (for request sections).
  pub(crate) is_head: bool,
  /// Whether `:method` was `CONNECT` and `:protocol` was a recognized HTTP
  /// Datagram protocol (`"connect-udp"` or `"connect-ip"`).
  pub(crate) is_datagram_protocol: bool,
  /// Whether `:method` was `CONNECT` and `:protocol` was present (Extended CONNECT,
  /// RFC 8441 / RFC 9220).
  pub(crate) is_extended_connect: bool,
  /// Whether `:method` was `CONNECT` and `:protocol` was an extension token
  /// unknown to the core (neither `"connect-udp"`, `"connect-ip"`, nor
  /// `"websocket"`).
  pub(crate) is_unknown_protocol: bool,
  /// Whether `:status` was in the `2xx` (`200..=299`) class (for response sections).
  pub(crate) is_2xx: bool,
  /// Numeric three-digit `:status` code, if present and valid.
  pub(crate) status_code: Option<u16>,
  /// Validated `content-length` value, if present (and not ignored on trailers
  /// or inbound `2xx` responses to `CONNECT`).
  pub(crate) content_length: Option<u64>,
}

/// Parses an RFC 9110 §8.6 decimal `Content-Length` value (`1*DIGIT`) into `u64`.
/// Rejects empty values, signs, commas, whitespace, non-digits, and `u64` overflow.
#[inline]
pub(crate) fn parse_content_length(bytes: &[u8]) -> Option<u64> {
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

/// Validates a decoded field section for `kind`, draining `headers`. Returns
/// `Ok(())` if the message control-data is well-formed, else
/// [`H3Error::MessageError`] (a stream error per RFC 9114 §4.1.2).
///
/// Enforced (RFC 9114 §4.3 unless noted):
/// - pseudo-headers precede regular fields; no unknown/misplaced pseudo-headers;
///   no duplicate single-valued pseudo-headers;
/// - **Request:** `:method` required; non-CONNECT methods require `:scheme` +
///   `:path` (and for `http`/`https`, a non-empty `:authority` or `host`, equal
///   if both are present); **CONNECT** = only `:method` + `:authority` (no
///   `:scheme`/`:path`); **Extended CONNECT** (`:method`=CONNECT + `:protocol`) =
///   `:protocol` + `:scheme`/`:path`/`:authority` (RFC 8441/9220, following the
///   same `http`/`https` authority and `host` rules);
/// - **Response/Interim:** `:status` required (exactly three ASCII digits in the
///   `1xx`–`5xx` classes); an interim status is `1xx`; a final status is `2xx`–`5xx`;
/// - **Field rules (§4.2):** reject `Connection`/`Keep-Alive`/`Proxy-Connection`/
///   `Transfer-Encoding`/`Upgrade`; `TE` may only be `trailers`; field names must
///   be lowercase;
/// - **Trailers:** no pseudo-headers; no connection-specific fields.
///
/// When a decoded `http`/`https` request carries both `:authority` and `host`,
/// `:authority` values longer than 264 octets cannot be verified equal and are
/// rejected with [`H3Error::MessageError`]; without a `host` field, longer
/// `:authority` values remain accepted.
pub fn validate(kind: MessageKind, headers: &mut HeaderSet<'_>) -> Result<(), H3Error> {
  validate_with(
    kind,
    headers,
    crate::qpack::QpackError::to_h3,
    SectionLimits::DEFAULT,
    false,
    false,
  )
  .map(|_| ())
}

/// Connection-layer sibling of [`validate`]: maps local decoder limits
/// (`QpackError::Buffer` -> [`H3Error::ExcessiveLoad`]) and non-UTF-8 field
/// names (`QpackError::InvalidString` -> [`H3Error::MessageError`]) while
/// keeping peer QPACK wire decompression violations as
/// [`H3Error::QpackDecompressionFailed`], takes no section over `limits`, enforces RFC
/// 9297 §3.2 capsule rules
/// when `capsule_rules` is `true` (for responses on `connect-udp`/`connect-ip`
/// streams), ignores `content-length` on inbound `2xx` responses to `CONNECT`
/// when `response_to_connect` is `true` (RFC 9110 §9.3.6), and returns the
/// validated section summary.
pub(crate) fn validate_connection(
  kind: MessageKind,
  headers: &mut HeaderSet<'_>,
  limits: SectionLimits,
  capsule_rules: bool,
  response_to_connect: bool,
) -> Result<ValidatedSection, H3Error> {
  validate_with(
    kind,
    headers,
    crate::qpack::QpackError::to_connection_h3,
    limits,
    capsule_rules,
    response_to_connect,
  )
}

/// Maximum `:authority` length copied onto the stack for direct octet
/// comparison against `host` in a decoded field section (253-octet DNS name,
/// optional trailing dot, and `:65535`, rounded up).
const MAX_AUTHORITY_COMPARE: usize = 264;

fn validate_with(
  kind: MessageKind,
  headers: &mut HeaderSet<'_>,
  map_qpack: fn(crate::qpack::QpackError) -> H3Error,
  limits: SectionLimits,
  capsule_rules: bool,
  response_to_connect: bool,
) -> Result<ValidatedSection, H3Error> {
  let mut scan = Scan::default();
  let mut auth_buf = [0u8; MAX_AUTHORITY_COMPARE];
  let mut auth_len: usize = 0;
  let mut auth_overlong = false;
  let mut stream_err: Option<H3Error> = None;
  let mut line_count: usize = 0;
  let mut decoded_bytes: usize = 0;
  loop {
    match headers.next() {
      Ok(None) => break,
      Ok(Some(pair)) => {
        if stream_err.is_some() {
          // A stream-scoped semantic or local error was already recorded; finish
          // decoding the remaining lines so any later peer QPACK decompression failure
          // still surfaces and takes precedence (RFC 9204 §3.1).
          continue;
        }
        let name = pair.name();
        let value = pair.value();
        line_count = line_count.saturating_add(1);
        decoded_bytes = decoded_bytes
          .saturating_add(name.len())
          .saturating_add(value.len())
          .saturating_add(crate::qpack::FIELD_LINE_OVERHEAD);
        if line_count > limits.lines || decoded_bytes > limits.bytes {
          stream_err = Some(H3Error::ExcessiveLoad);
          continue;
        }
        let tag = pair.tag();
        if tag.has_valid_regular_name() {
          if !tag.has_valid_value() && !is_valid_field_value(value) {
            stream_err = Some(H3Error::MessageError);
            continue;
          }
          if tag.is_forbidden_capsule() {
            scan.forbidden_capsule_hdr = true;
          }
          scan.saw_regular = true;
          continue;
        }
        if let Some(pseudo) = name.strip_prefix(':') {
          // A pseudo-header. It must precede every regular field, and (for the names
          // this layer tracks) be single-valued. An unknown or context-wrong pseudo
          // name is rejected by the per-kind rules below via `unknown_pseudo`.
          if scan.saw_regular {
            stream_err = Some(H3Error::MessageError);
            continue;
          }
          scan.any_pseudo = true;
          let had_authority = scan.authority;
          record_pseudo(&mut scan, pseudo, value);
          if !had_authority && scan.authority {
            if let Some(dst) = auth_buf.get_mut(..value.len()) {
              dst.copy_from_slice(value);
              auth_len = value.len();
            } else {
              auth_overlong = true;
            }
          }
        } else {
          // A regular field: enforce the §4.2 field rules inline.
          if let Err(e) = check_field(name, value) {
            stream_err = Some(e);
            continue;
          }
          if crate::capsule::is_forbidden_capsule_header(name) {
            scan.forbidden_capsule_hdr = true;
          }
          if name == "host" {
            record_host(&mut scan, value);
            if scan.authority && (auth_overlong || auth_buf.get(..auth_len) != Some(value)) {
              scan.host_mismatch = true;
            }
          }
          if name == "content-length" {
            // RFC 9110 §6.5.1: inbound trailers ignore Content-Length.
            // RFC 9110 §9.3.6: a client MUST ignore any Content-Length received
            // in a successful (2xx) response to CONNECT (capsule-protocol
            // responses still reject it via `forbidden_capsule_hdr` above).
            let ignore_inbound_cl = kind == MessageKind::Trailers
              || (kind == MessageKind::Response
                && response_to_connect
                && matches!(scan.status, Some(StatusClass::Final2xx(_))));
            if !ignore_inbound_cl {
              match parse_content_length(value) {
                Some(parsed) => match scan.content_length {
                  Some(prev) if prev != parsed => {
                    stream_err = Some(H3Error::MessageError);
                    continue;
                  }
                  _ => scan.content_length = Some(parsed),
                },
                None => {
                  stream_err = Some(H3Error::MessageError);
                  continue;
                }
              }
            }
          }
          scan.saw_regular = true;
        }
      }
      Err(qerr) => {
        let mapped = map_qpack(qerr);
        if mapped == H3Error::QpackDecompressionFailed {
          return Err(mapped);
        }
        stream_err.get_or_insert(mapped);
      }
    }
  }
  if let Some(err) = stream_err {
    return Err(err);
  }
  finish_with_capsule(&scan, kind, capsule_rules)?;
  let is_connect = scan.method == Some(MethodKind::Connect);
  Ok(ValidatedSection {
    is_connect,
    is_head: scan.method == Some(MethodKind::Head),
    is_extended_connect: is_connect && scan.protocol.is_some(),
    is_datagram_protocol: is_connect && matches!(scan.protocol, Some(ProtocolKind::Datagram)),
    is_unknown_protocol: is_connect && matches!(scan.protocol, Some(ProtocolKind::Unknown)),
    is_2xx: matches!(scan.status, Some(StatusClass::Final2xx(_))),
    status_code: scan.status.and_then(StatusClass::code),
    content_length: scan.content_length,
  })
}

/// The shared finalizer for a completed [`Scan`]: the duplicate-pseudo check then
/// the per-[`MessageKind`] rule set, additionally enforcing RFC 9297 §3.2 Capsule
/// Protocol response rules when `capsule_rules` is `true`.
fn finish_with_capsule(scan: &Scan, kind: MessageKind, capsule_rules: bool) -> Result<(), H3Error> {
  if scan.dup_pseudo {
    return Err(H3Error::MessageError);
  }
  match kind {
    MessageKind::Request => check_request(scan),
    MessageKind::Response => check_response(scan, false, capsule_rules),
    MessageKind::Interim => check_response(scan, true, capsule_rules),
    MessageKind::Trailers => check_trailers(scan),
  }
}

/// A borrow-free accumulator that validates an OUTBOUND field section in the SAME
/// single traversal that QPACK-encodes it, instead of a second pass over the
/// non-replayable [`Headers`](crate::headers::Headers) supplier.
///
/// The connection's outbound encoder visits every `(name, value)` exactly once
/// (its `for_each` both writes the wire bytes and bounds the decoded size); each
/// visited pair is fed to [`observe`](Self::observe), which applies the SAME
/// pseudo-ordering rule, [`record_pseudo`], and [`check_field`] the inbound
/// [`validate`] loop applies. After the pass [`finish`](Self::finish) runs the
/// SHARED [`finish_with_capsule`] finalizer for the section's [`MessageKind`]. A field that
/// fails the inline §4.2 rules is remembered (the encoder's visitor cannot return
/// a `Result`) and surfaced by [`finish`](Self::finish), so the outcome matches
/// the inbound validator's even though the iteration is push-style.
#[derive(Default)]
pub(crate) struct OutboundScan {
  scan: Scan,
  /// The first inline field-rule (§4.2) violation seen during the pass. The
  /// push-style visitor cannot return early, so a failing [`check_field`] is
  /// recorded here and reported by [`finish`](Self::finish).
  field_err: bool,
}

impl OutboundScan {
  /// A fresh accumulator with no field observed yet.
  pub(crate) const fn new() -> Self {
    Self {
      scan: Scan::new(),
      field_err: false,
    }
  }

  /// Observes one outbound `(name, value)` pair, mirroring the inbound
  /// [`validate`] loop body: a pseudo-header must precede every regular field and
  /// is recorded via [`record_pseudo`]; a regular field is checked against the
  /// §4.2 rules via [`check_field`], a failure latched into `field_err`.
  pub(crate) fn observe(&mut self, name: &str, value: &[u8]) {
    if let Some(pseudo) = name.strip_prefix(':') {
      // A pseudo after a regular field is a placement violation (the inbound loop
      // returns immediately here); record it so `finish` rejects the section.
      if self.scan.saw_regular {
        self.field_err = true;
      }
      self.scan.any_pseudo = true;
      record_pseudo(&mut self.scan, pseudo, value);
    } else {
      if check_field(name, value).is_err() {
        self.field_err = true;
      }
      if crate::capsule::is_forbidden_capsule_header(name) {
        self.scan.forbidden_capsule_hdr = true;
      }
      if name == "host" {
        record_host(&mut self.scan, value);
      }
      if name == "content-length" {
        if self.scan.saw_content_length {
          self.scan.dup_content_length = true;
        }
        self.scan.saw_content_length = true;
        match parse_content_length(value) {
          Some(parsed) => self.scan.content_length = Some(parsed),
          None => self.scan.bad_content_length = true,
        }
      }
      self.scan.saw_regular = true;
    }
  }

  /// Whether `:method` observed in this outbound section was `CONNECT`.
  pub(crate) const fn is_connect(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Connect))
  }

  /// Whether `:method` observed in this outbound section was `HEAD`.
  pub(crate) const fn is_head(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Head))
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was present (Extended
  /// CONNECT, RFC 8441 / RFC 9220).
  pub(crate) const fn is_extended_connect(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Connect)) && self.scan.protocol.is_some()
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was a recognized HTTP
  /// Datagram protocol (`"connect-udp"` or `"connect-ip"`).
  pub(crate) const fn is_datagram_protocol(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Connect))
      && matches!(self.scan.protocol, Some(ProtocolKind::Datagram))
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was an extension token
  /// unknown to the core (neither `"connect-udp"`, `"connect-ip"`, nor
  /// `"websocket"`).
  pub(crate) const fn is_unknown_protocol(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Connect))
      && matches!(self.scan.protocol, Some(ProtocolKind::Unknown))
  }

  /// Validated three-digit `:status` code, if present.
  pub(crate) const fn status_code(&self) -> Option<u16> {
    match self.scan.status {
      Some(s) => s.code(),
      None => None,
    }
  }

  /// Validated `content-length` value, if present.
  pub(crate) const fn content_length(&self) -> Option<u64> {
    self.scan.content_length
  }

  /// Finalizes an outbound scan with default context (`capsule_rules = false`,
  /// `response_to_connect = false`).
  pub(crate) fn finish(&self, kind: MessageKind) -> Result<(), H3Error> {
    self.finish_outbound(kind, false, false)
  }

  /// Finalizes the accumulated outbound scan for `kind`, enforcing RFC 9110
  /// §5.3 / §6.5.1 / §8.6 outbound `Content-Length` prohibitions (no duplicate
  /// `content-length`, no unreadable `content-length`, none in outbound
  /// trailers, and none on outbound `1xx`, `204`, or `2xx` `CONNECT`
  /// responses) alongside RFC 9297 §3.2 capsule rules when `capsule_rules` is
  /// `true`.
  pub(crate) fn finish_outbound(
    &self,
    kind: MessageKind,
    capsule_rules: bool,
    response_to_connect: bool,
  ) -> Result<(), H3Error> {
    if self.field_err {
      return Err(H3Error::MessageError);
    }
    if self.scan.saw_content_length {
      if kind == MessageKind::Trailers
        || self.scan.bad_content_length
        || self.scan.dup_content_length
      {
        return Err(H3Error::MessageError);
      }
      if kind == MessageKind::Interim {
        return Err(H3Error::MessageError);
      }
      if kind == MessageKind::Response {
        let forbidden_resp_cl = match self.scan.status {
          Some(StatusClass::Final2xx(code)) => code == 204 || response_to_connect,
          Some(StatusClass::Interim(_)) => true,
          _ => false,
        };
        if forbidden_resp_cl {
          return Err(H3Error::MessageError);
        }
      }
    }
    finish_with_capsule(&self.scan, kind, capsule_rules)
  }

  /// Whether this completed scan requires an exact octet comparison between
  /// `:authority` and `host` via [`verify_outbound_authority_host`].
  #[inline]
  pub(crate) const fn needs_authority_host_match(&self, kind: MessageKind) -> bool {
    matches!(kind, MessageKind::Request)
      && (!matches!(self.scan.method, Some(MethodKind::Connect)) || self.scan.protocol.is_some())
      && self.scan.scheme_requires_authority
      && self.scan.authority
      && self.scan.saw_host
  }
}

/// Stack window size for comparing outbound `:authority` against `host`
/// without heap allocation when both fields are present.
const OUTBOUND_AUTHORITY_WINDOW: usize = 64;

/// Verifies exact octet equality between `:authority` and `host` on an
/// outbound [`Headers`](crate::Headers) supplier that Pass 1 already observed
/// to carry both non-empty fields in order (no duplicates).
///
/// Pass 0 checks lengths first and compares the leading 64 octets; if both
/// values exceed 64 octets, subsequent passes compare 64-octet windows on the
/// stack until every octet has been verified.
#[cold]
#[inline(never)]
pub(crate) fn verify_outbound_authority_host<H: crate::Headers + ?Sized>(
  headers: &H,
) -> Result<(), crate::Error> {
  let mut total_len: Option<usize> = None;
  let mut offset: usize = 0;

  loop {
    let mut auth_buf = [0u8; OUTBOUND_AUTHORITY_WINDOW];
    let mut chunk_len: usize = 0;
    let mut saw_auth = false;
    let mut saw_host = false;
    let mut mismatch = false;

    headers.for_each(&mut |field| {
      if mismatch {
        return;
      }
      let name = field.name();
      let value = field.value();
      if name == ":authority" {
        if saw_auth {
          mismatch = true;
          return;
        }
        saw_auth = true;
        let expected_len = match total_len {
          Some(len) => {
            if value.len() != len {
              mismatch = true;
              return;
            }
            len
          }
          None => {
            total_len = Some(value.len());
            value.len()
          }
        };
        let end = offset
          .saturating_add(OUTBOUND_AUTHORITY_WINDOW)
          .min(expected_len);
        let Some(src) = value.get(offset..end) else {
          mismatch = true;
          return;
        };
        let Some(dst) = auth_buf.get_mut(..src.len()) else {
          mismatch = true;
          return;
        };
        dst.copy_from_slice(src);
        chunk_len = src.len();
      } else if name == "host" {
        if !saw_auth || saw_host {
          mismatch = true;
          return;
        }
        saw_host = true;
        let Some(expected_len) = total_len else {
          mismatch = true;
          return;
        };
        if value.len() != expected_len {
          mismatch = true;
          return;
        }
        let end = offset.saturating_add(chunk_len);
        let (Some(host_slice), Some(auth_slice)) =
          (value.get(offset..end), auth_buf.get(..chunk_len))
        else {
          mismatch = true;
          return;
        };
        if host_slice != auth_slice {
          mismatch = true;
        }
      }
    })?;

    if mismatch || !saw_auth || !saw_host {
      return Err(crate::Error::Protocol(H3Error::MessageError));
    }
    let Some(expected_len) = total_len else {
      return Err(crate::Error::Protocol(H3Error::MessageError));
    };
    let next_offset = offset.saturating_add(chunk_len);
    if next_offset >= expected_len || chunk_len == 0 {
      return Ok(());
    }
    offset = next_offset;
  }
}

/// Records one pseudo-header (`name` is the part after the leading `:`) into the
/// scan: known single-valued names flip a duplicate flag if seen twice; an
/// unrecognized name sets `unknown_pseudo` (rejected by the per-kind rules). The
/// `:method`/`:status` *values* are stored as their classification so no borrow
/// into the section is retained.
fn record_pseudo(scan: &mut Scan, name: &str, value: &[u8]) {
  match name {
    "method" => {
      let kind = if value == b"CONNECT" {
        MethodKind::Connect
      } else if value == b"HEAD" {
        MethodKind::Head
      } else {
        MethodKind::Other
      };
      set_once_value(&mut scan.method, kind, &mut scan.dup_pseudo);
    }
    "scheme" => {
      set_once(&mut scan.scheme, &mut scan.dup_pseudo);
      if value.eq_ignore_ascii_case(b"http") || value.eq_ignore_ascii_case(b"https") {
        scan.scheme_requires_authority = true;
      }
    }
    "path" => set_once(&mut scan.path, &mut scan.dup_pseudo),
    "authority" => {
      set_once(&mut scan.authority, &mut scan.dup_pseudo);
      if value.is_empty() {
        scan.authority_empty = true;
      }
      // Only a plain `CONNECT` needs it, and `:method` nearly always comes first.
      if matches!(scan.method, None | Some(MethodKind::Connect)) {
        scan.connect_authority_valid = is_valid_connect_authority(value);
      }
    }
    "status" => {
      set_once_value(
        &mut scan.status,
        classify_status_bytes(value),
        &mut scan.dup_pseudo,
      );
    }
    "protocol" => set_once_value(
      &mut scan.protocol,
      if value.eq_ignore_ascii_case(crate::connect_udp::PROTOCOL.as_bytes())
        || value.eq_ignore_ascii_case(crate::connect_ip::PROTOCOL.as_bytes())
      {
        ProtocolKind::Datagram
      } else if value.eq_ignore_ascii_case(b"websocket") {
        ProtocolKind::WebSocket
      } else {
        ProtocolKind::Unknown
      },
      &mut scan.dup_pseudo,
    ),
    _ => scan.unknown_pseudo = true,
  }
}

/// Marks a boolean presence flag, flagging a duplicate if it was already set.
fn set_once(flag: &mut bool, dup: &mut bool) {
  if *flag {
    *dup = true;
  }
  *flag = true;
}

/// Returns `true` when `value` is a valid RFC 9110 §7.1 authority-form (`host:port`,
/// non-empty host, no userinfo, and numeric port in `1..=65535`) for plain `CONNECT`
/// (RFC 9114 §4.4).
fn is_valid_connect_authority(value: &[u8]) -> bool {
  let Ok(s) = core::str::from_utf8(value) else {
    return false;
  };
  let Ok(auth) = http_semantics::uri::Authority::parse(s) else {
    return false;
  };
  auth.userinfo().is_none() && !auth.host_str().is_empty() && matches!(auth.port(), Ok(Some(1..)))
}

/// Records presence, duplication, and emptiness of a regular `host` header
/// field for RFC 9114 §4.3.1 authority validation.
fn record_host(scan: &mut Scan, value: &[u8]) {
  if scan.saw_host {
    scan.dup_host = true;
  }
  scan.saw_host = true;
  if value.is_empty() {
    scan.host_empty = true;
  }
}

/// Stores a derived value for an at-most-once pseudo-header (`:method` CONNECT
/// flag, `:status` class), flagging a duplicate if a value was already recorded.
fn set_once_value<T>(slot: &mut Option<T>, derived: T, dup: &mut bool) {
  if slot.is_some() {
    *dup = true;
  } else {
    *slot = Some(derived);
  }
}

/// Classifies a `:status` byte slice as interim (`100..=199`, RFC 9110 §15.2),
/// final (`200..=599`), or invalid, carrying the exact three-digit numeric code.
fn classify_status_bytes(value: &[u8]) -> StatusClass {
  // Exactly three ASCII digits — no more, no fewer, no sign, no non-digit.
  let [d0, d1, d2] = *value else {
    return StatusClass::Invalid;
  };
  if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
    return StatusClass::Invalid;
  }
  let code = u16::from(d0.saturating_sub(b'0'))
    .saturating_mul(100)
    .saturating_add(u16::from(d1.saturating_sub(b'0')).saturating_mul(10))
    .saturating_add(u16::from(d2.saturating_sub(b'0')));
  match d0 {
    b'1' => StatusClass::Interim(code),
    b'2' => StatusClass::Final2xx(code),
    b'3'..=b'5' => StatusClass::FinalOther(code),
    // `0xx` (`< 100`, incl. leading-zero `099`) and `6xx`–`9xx` (`> 599`).
    _ => StatusClass::Invalid,
  }
}

/// Whether a `:status` value is interim (`Some(true)`, `100..=199`) or final
/// (`Some(false)`, `200..=599`); `None` for any other form — not exactly three
/// ASCII digits, or three digits outside `100..=599`.
///
/// The outbound-side twin of [`response_is_interim`] (which classifies a DECODED
/// inbound section): both route through the one `classify_status_bytes`, so a
/// SERVER's `send_response` derives interim-vs-final from the `:status` it is
/// about to encode by exactly the rule the connection applies to a CLIENT's
/// received response.
pub fn status_class_is_interim(value: &str) -> Option<bool> {
  status_class_is_interim_bytes(value.as_bytes())
}

/// Byte-slice sibling of [`status_class_is_interim`].
pub(crate) fn status_class_is_interim_bytes(value: &[u8]) -> Option<bool> {
  match classify_status_bytes(value) {
    StatusClass::Interim(_) => Some(true),
    StatusClass::Final2xx(_) | StatusClass::FinalOther(_) => Some(false),
    StatusClass::Invalid => None,
  }
}

/// Whether a `:status` value is a valid `2xx` (`200..=299`) success code: exactly
/// three ASCII digits whose leading digit is `2`. A `1xx` interim, a `3xx`–`5xx`
/// final, and any malformed `:status` (wrong length, non-digit, or out of the
/// `1xx`–`5xx` classes) all return `false`.
pub fn status_is_2xx(value: &str) -> bool {
  status_is_2xx_bytes(value.as_bytes())
}

/// Byte-slice sibling of [`status_is_2xx`].
pub(crate) fn status_is_2xx_bytes(value: &[u8]) -> bool {
  matches!(classify_status_bytes(value), StatusClass::Final2xx(_))
}

/// Evaluates whether `b` is an RFC 9110 §5.6.2 `tchar` excluding ASCII
/// uppercase letters (RFC 9114 §4.2 field-name grammar).
const fn lower_tchar_bit(b: u8) -> bool {
  matches!(
    b,
    b'!'
      | b'#'
      | b'$'
      | b'%'
      | b'&'
      | b'\''
      | b'*'
      | b'+'
      | b'-'
      | b'.'
      | b'^'
      | b'_'
      | b'`'
      | b'|'
      | b'~'
      | b'0'..=b'9'
      | b'a'..=b'z'
  )
}

/// 256-entry lookup table for lowercase RFC 9110 §5.6.2 `tchar`.
#[rustfmt::skip]
const LOWER_TCHAR: [bool; 256] = [
  lower_tchar_bit(0x00), lower_tchar_bit(0x01), lower_tchar_bit(0x02), lower_tchar_bit(0x03), lower_tchar_bit(0x04), lower_tchar_bit(0x05), lower_tchar_bit(0x06), lower_tchar_bit(0x07), lower_tchar_bit(0x08), lower_tchar_bit(0x09), lower_tchar_bit(0x0a), lower_tchar_bit(0x0b), lower_tchar_bit(0x0c), lower_tchar_bit(0x0d), lower_tchar_bit(0x0e), lower_tchar_bit(0x0f),
  lower_tchar_bit(0x10), lower_tchar_bit(0x11), lower_tchar_bit(0x12), lower_tchar_bit(0x13), lower_tchar_bit(0x14), lower_tchar_bit(0x15), lower_tchar_bit(0x16), lower_tchar_bit(0x17), lower_tchar_bit(0x18), lower_tchar_bit(0x19), lower_tchar_bit(0x1a), lower_tchar_bit(0x1b), lower_tchar_bit(0x1c), lower_tchar_bit(0x1d), lower_tchar_bit(0x1e), lower_tchar_bit(0x1f),
  lower_tchar_bit(0x20), lower_tchar_bit(0x21), lower_tchar_bit(0x22), lower_tchar_bit(0x23), lower_tchar_bit(0x24), lower_tchar_bit(0x25), lower_tchar_bit(0x26), lower_tchar_bit(0x27), lower_tchar_bit(0x28), lower_tchar_bit(0x29), lower_tchar_bit(0x2a), lower_tchar_bit(0x2b), lower_tchar_bit(0x2c), lower_tchar_bit(0x2d), lower_tchar_bit(0x2e), lower_tchar_bit(0x2f),
  lower_tchar_bit(0x30), lower_tchar_bit(0x31), lower_tchar_bit(0x32), lower_tchar_bit(0x33), lower_tchar_bit(0x34), lower_tchar_bit(0x35), lower_tchar_bit(0x36), lower_tchar_bit(0x37), lower_tchar_bit(0x38), lower_tchar_bit(0x39), lower_tchar_bit(0x3a), lower_tchar_bit(0x3b), lower_tchar_bit(0x3c), lower_tchar_bit(0x3d), lower_tchar_bit(0x3e), lower_tchar_bit(0x3f),
  lower_tchar_bit(0x40), lower_tchar_bit(0x41), lower_tchar_bit(0x42), lower_tchar_bit(0x43), lower_tchar_bit(0x44), lower_tchar_bit(0x45), lower_tchar_bit(0x46), lower_tchar_bit(0x47), lower_tchar_bit(0x48), lower_tchar_bit(0x49), lower_tchar_bit(0x4a), lower_tchar_bit(0x4b), lower_tchar_bit(0x4c), lower_tchar_bit(0x4d), lower_tchar_bit(0x4e), lower_tchar_bit(0x4f),
  lower_tchar_bit(0x50), lower_tchar_bit(0x51), lower_tchar_bit(0x52), lower_tchar_bit(0x53), lower_tchar_bit(0x54), lower_tchar_bit(0x55), lower_tchar_bit(0x56), lower_tchar_bit(0x57), lower_tchar_bit(0x58), lower_tchar_bit(0x59), lower_tchar_bit(0x5a), lower_tchar_bit(0x5b), lower_tchar_bit(0x5c), lower_tchar_bit(0x5d), lower_tchar_bit(0x5e), lower_tchar_bit(0x5f),
  lower_tchar_bit(0x60), lower_tchar_bit(0x61), lower_tchar_bit(0x62), lower_tchar_bit(0x63), lower_tchar_bit(0x64), lower_tchar_bit(0x65), lower_tchar_bit(0x66), lower_tchar_bit(0x67), lower_tchar_bit(0x68), lower_tchar_bit(0x69), lower_tchar_bit(0x6a), lower_tchar_bit(0x6b), lower_tchar_bit(0x6c), lower_tchar_bit(0x6d), lower_tchar_bit(0x6e), lower_tchar_bit(0x6f),
  lower_tchar_bit(0x70), lower_tchar_bit(0x71), lower_tchar_bit(0x72), lower_tchar_bit(0x73), lower_tchar_bit(0x74), lower_tchar_bit(0x75), lower_tchar_bit(0x76), lower_tchar_bit(0x77), lower_tchar_bit(0x78), lower_tchar_bit(0x79), lower_tchar_bit(0x7a), lower_tchar_bit(0x7b), lower_tchar_bit(0x7c), lower_tchar_bit(0x7d), lower_tchar_bit(0x7e), lower_tchar_bit(0x7f),
  lower_tchar_bit(0x80), lower_tchar_bit(0x81), lower_tchar_bit(0x82), lower_tchar_bit(0x83), lower_tchar_bit(0x84), lower_tchar_bit(0x85), lower_tchar_bit(0x86), lower_tchar_bit(0x87), lower_tchar_bit(0x88), lower_tchar_bit(0x89), lower_tchar_bit(0x8a), lower_tchar_bit(0x8b), lower_tchar_bit(0x8c), lower_tchar_bit(0x8d), lower_tchar_bit(0x8e), lower_tchar_bit(0x8f),
  lower_tchar_bit(0x90), lower_tchar_bit(0x91), lower_tchar_bit(0x92), lower_tchar_bit(0x93), lower_tchar_bit(0x94), lower_tchar_bit(0x95), lower_tchar_bit(0x96), lower_tchar_bit(0x97), lower_tchar_bit(0x98), lower_tchar_bit(0x99), lower_tchar_bit(0x9a), lower_tchar_bit(0x9b), lower_tchar_bit(0x9c), lower_tchar_bit(0x9d), lower_tchar_bit(0x9e), lower_tchar_bit(0x9f),
  lower_tchar_bit(0xa0), lower_tchar_bit(0xa1), lower_tchar_bit(0xa2), lower_tchar_bit(0xa3), lower_tchar_bit(0xa4), lower_tchar_bit(0xa5), lower_tchar_bit(0xa6), lower_tchar_bit(0xa7), lower_tchar_bit(0xa8), lower_tchar_bit(0xa9), lower_tchar_bit(0xaa), lower_tchar_bit(0xab), lower_tchar_bit(0xac), lower_tchar_bit(0xad), lower_tchar_bit(0xae), lower_tchar_bit(0xaf),
  lower_tchar_bit(0xb0), lower_tchar_bit(0xb1), lower_tchar_bit(0xb2), lower_tchar_bit(0xb3), lower_tchar_bit(0xb4), lower_tchar_bit(0xb5), lower_tchar_bit(0xb6), lower_tchar_bit(0xb7), lower_tchar_bit(0xb8), lower_tchar_bit(0xb9), lower_tchar_bit(0xba), lower_tchar_bit(0xbb), lower_tchar_bit(0xbc), lower_tchar_bit(0xbd), lower_tchar_bit(0xbe), lower_tchar_bit(0xbf),
  lower_tchar_bit(0xc0), lower_tchar_bit(0xc1), lower_tchar_bit(0xc2), lower_tchar_bit(0xc3), lower_tchar_bit(0xc4), lower_tchar_bit(0xc5), lower_tchar_bit(0xc6), lower_tchar_bit(0xc7), lower_tchar_bit(0xc8), lower_tchar_bit(0xc9), lower_tchar_bit(0xca), lower_tchar_bit(0xcb), lower_tchar_bit(0xcc), lower_tchar_bit(0xcd), lower_tchar_bit(0xce), lower_tchar_bit(0xcf),
  lower_tchar_bit(0xd0), lower_tchar_bit(0xd1), lower_tchar_bit(0xd2), lower_tchar_bit(0xd3), lower_tchar_bit(0xd4), lower_tchar_bit(0xd5), lower_tchar_bit(0xd6), lower_tchar_bit(0xd7), lower_tchar_bit(0xd8), lower_tchar_bit(0xd9), lower_tchar_bit(0xda), lower_tchar_bit(0xdb), lower_tchar_bit(0xdc), lower_tchar_bit(0xdd), lower_tchar_bit(0xde), lower_tchar_bit(0xdf),
  lower_tchar_bit(0xe0), lower_tchar_bit(0xe1), lower_tchar_bit(0xe2), lower_tchar_bit(0xe3), lower_tchar_bit(0xe4), lower_tchar_bit(0xe5), lower_tchar_bit(0xe6), lower_tchar_bit(0xe7), lower_tchar_bit(0xe8), lower_tchar_bit(0xe9), lower_tchar_bit(0xea), lower_tchar_bit(0xeb), lower_tchar_bit(0xec), lower_tchar_bit(0xed), lower_tchar_bit(0xee), lower_tchar_bit(0xef),
  lower_tchar_bit(0xf0), lower_tchar_bit(0xf1), lower_tchar_bit(0xf2), lower_tchar_bit(0xf3), lower_tchar_bit(0xf4), lower_tchar_bit(0xf5), lower_tchar_bit(0xf6), lower_tchar_bit(0xf7), lower_tchar_bit(0xf8), lower_tchar_bit(0xf9), lower_tchar_bit(0xfa), lower_tchar_bit(0xfb), lower_tchar_bit(0xfc), lower_tchar_bit(0xfd), lower_tchar_bit(0xfe), lower_tchar_bit(0xff),
];

#[inline]
fn is_lower_tchar(b: u8) -> bool {
  LOWER_TCHAR.get(usize::from(b)).copied().unwrap_or(false)
}

/// Whether `s` is a non-empty lowercase RFC 9110 §5.6.2 token, checked in one pass.
#[inline]
fn is_lowercase_field_name(s: &[u8]) -> bool {
  if s.is_empty() {
    return false;
  }
  let (quads, rem) = s.as_chunks::<4>();
  for &[a, b, c, d] in quads {
    if !(is_lower_tchar(a) & is_lower_tchar(b) & is_lower_tchar(c) & is_lower_tchar(d)) {
      return false;
    }
  }
  for &b in rem {
    if !is_lower_tchar(b) {
      return false;
    }
  }
  true
}

/// Whether `value` satisfies RFC 9110 §5.5 / RFC 9114 §4.2 (no CTLs, no
/// leading/trailing SP or HTAB, permitting opaque `obs-text`).
#[inline]
pub(crate) fn is_valid_field_value(value: &[u8]) -> bool {
  !matches!(value.first(), Some(b' ' | b'\t'))
    && !matches!(value.last(), Some(b' ' | b'\t'))
    && http_semantics::grammar::validate_field_value(value).is_ok()
}

/// Classifies a regular field name once (e.g. on QPACK dynamic-table insert)
/// into a [`FieldTag`](crate::qpack::FieldTag). Returns `UNKNOWN` for
/// pseudo-headers, invalid names, connection-specific headers, `te`, `host`,
/// and `content-length`, so [`validate_with`] routes all of those through its
/// full path unchanged.
#[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn classify_regular_name(name: &[u8]) -> crate::qpack::FieldTag {
  use crate::qpack::FieldTag;
  if !is_lowercase_field_name(name) {
    return FieldTag::UNKNOWN;
  }
  match name {
    b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    | b"te" | b"host" | b"content-length" => FieldTag::UNKNOWN,
    b"content-type" => FieldTag::CAPSULE_VALID_NAME,
    _ => FieldTag::PLAIN_VALID_NAME,
  }
}

/// Promotes a pre-classified name [`FieldTag`](crate::qpack::FieldTag) to
/// include `VALUE_VALID` when `value` passes [`is_valid_field_value`].
#[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
#[inline]
pub(crate) fn promote_value_tag(
  name_tag: crate::qpack::FieldTag,
  value: &[u8],
) -> crate::qpack::FieldTag {
  if name_tag.has_valid_regular_name() && is_valid_field_value(value) {
    name_tag.with_valid_value()
  } else {
    name_tag
  }
}

/// Classifies a `(name, value)` field once into a [`FieldTag`](crate::qpack::FieldTag).
#[cfg(any(test, feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn classify_regular_field(name: &[u8], value: &[u8]) -> crate::qpack::FieldTag {
  promote_value_tag(classify_regular_name(name), value)
}

/// Enforces the RFC 9114 §4.2 / RFC 9110 §5.5–§5.6.2 field rules on one regular
/// (non-pseudo) field: lowercase token name, valid field value bytes (allowing
/// `obs-text` `0x80..=0xFF`, rejecting CTLs and leading/trailing SP/HTAB), no
/// connection-specific field, and `TE` restricted to `trailers`.
fn check_field(name: &str, value: &[u8]) -> Result<(), H3Error> {
  // RFC 9114 §4.2 / RFC 9110 §5.6.2: field names MUST be lowercase tokens.
  if !is_lowercase_field_name(name.as_bytes()) {
    return Err(H3Error::MessageError);
  }
  // RFC 9110 §5.5 / RFC 9114 §4.2: reject CTLs (including NUL, CR, LF) and
  // leading/trailing ASCII SP/HTAB, while permitting opaque obs-text (0x80..=0xFF).
  if !is_valid_field_value(value) {
    return Err(H3Error::MessageError);
  }
  // RFC 9114 §4.2: connection-specific fields are forbidden.
  if matches!(
    name,
    "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
  ) {
    return Err(H3Error::MessageError);
  }
  // RFC 9114 §4.2: the only permitted `TE` value is `trailers`.
  if name == "te" && value != b"trailers" {
    return Err(H3Error::MessageError);
  }
  Ok(())
}

/// Applies the request rule set (RFC 9114 §4.3.1, RFC 8441/9220): `:method`
/// required; no unknown/response pseudo-headers; CONNECT, Extended CONNECT, and
/// normal-method shapes.
fn check_request(scan: &Scan) -> Result<(), H3Error> {
  // No response pseudo-header and no unrecognized pseudo-header in a request.
  if scan.status.is_some() || scan.unknown_pseudo {
    return Err(H3Error::MessageError);
  }
  let Some(method) = scan.method else {
    // `:method` is mandatory for every request.
    return Err(H3Error::MessageError);
  };
  if method == MethodKind::Connect {
    if let Some(proto) = scan.protocol {
      // Extended CONNECT (RFC 8441/9220): :method=CONNECT + :protocol, and the
      // request takes the normal-method origin form (:scheme + :path +
      // :authority). For Capsule Protocol tokens (`connect-udp`, `connect-ip`),
      // RFC 9297 §3.2 additionally forbids `content-length`, `content-type`,
      // and `transfer-encoding`. For `http` and `https` (RFC 8441 §4),
      // `:authority` must be non-empty, `host` must not be empty or repeated,
      // and if `host` is present it must match `:authority`.
      if !(scan.scheme
        && scan.path
        && scan.authority
        && !(matches!(proto, ProtocolKind::Datagram) && scan.forbidden_capsule_hdr))
      {
        return Err(H3Error::MessageError);
      }
      if scan.scheme_requires_authority
        && (scan.authority_empty || scan.host_empty || scan.dup_host || scan.host_mismatch)
      {
        return Err(H3Error::MessageError);
      }
      Ok(())
    } else {
      // Plain CONNECT (RFC 9114 §4.3.1, §4.4): exactly :method + :authority in authority-form
      // (`host:port` with port `1..=65535` and no userinfo) — no :scheme, no :path.
      if scan.authority && scan.connect_authority_valid && !scan.scheme && !scan.path {
        Ok(())
      } else {
        Err(H3Error::MessageError)
      }
    }
  } else {
    // A normal method: :scheme + :path required; a stray :protocol (only valid with
    // CONNECT) is rejected. For `http` and `https` (RFC 9114 §4.3.1), either
    // `:authority` or `host` MUST be present, whichever is present MUST be non-empty,
    // and if both are present they MUST carry the same value.
    if !(scan.scheme && scan.path && scan.protocol.is_none()) {
      return Err(H3Error::MessageError);
    }
    if scan.scheme_requires_authority {
      let has_target = scan.authority || scan.saw_host;
      if !has_target
        || scan.authority_empty
        || scan.host_empty
        || scan.dup_host
        || scan.host_mismatch
      {
        return Err(H3Error::MessageError);
      }
    }
    Ok(())
  }
}

/// Applies the response rule set (RFC 9114 §4.3.2): exactly a `:status`
/// pseudo-header whose class matches `interim`; no request pseudo-headers and no
/// unrecognized pseudo-header. When `capsule_rules` is `true` (a response to a
/// `connect-udp` or `connect-ip` request), RFC 9297 §3.2 forbids status codes
/// `204`, `205`, and `206` as well as `content-length`, `content-type`, and
/// `transfer-encoding` on `2xx` responses.
fn check_response(scan: &Scan, interim: bool, capsule_rules: bool) -> Result<(), H3Error> {
  // No request pseudo-header and no unrecognized pseudo-header in a response.
  if scan.method.is_some()
    || scan.scheme
    || scan.path
    || scan.authority
    || scan.protocol.is_some()
    || scan.unknown_pseudo
  {
    return Err(H3Error::MessageError);
  }
  let ok = match scan.status {
    Some(StatusClass::Interim(_)) => interim,
    Some(StatusClass::Final2xx(code)) => {
      let forbidden_status = matches!(code, 204..=206);
      !interim && !(capsule_rules && (forbidden_status || scan.forbidden_capsule_hdr))
    }
    Some(StatusClass::FinalOther(_)) => !interim,
    _ => false,
  };
  if ok {
    Ok(())
  } else {
    Err(H3Error::MessageError)
  }
}

/// Applies the trailers rule set (RFC 9114 §4.1): no pseudo-headers at all and no
/// connection-specific fields (the latter enforced inline during the scan via
/// [`check_field`]).
fn check_trailers(scan: &Scan) -> Result<(), H3Error> {
  if scan.any_pseudo {
    return Err(H3Error::MessageError);
  }
  Ok(())
}

/// Whether a decoded response section's `:status` is interim (`100..=199`).
/// `Ok(None)` if there is no `:status` (the caller treats that as a validation
/// error in response context). Drains `headers`.
///
/// This is the focused `:status`-class scan the connection layer uses to tag a
/// client leading section as interim before choosing the [`MessageKind`] for the
/// full [`validate`] pass; the full pseudo-header validation lives in [`validate`].
pub fn response_is_interim(headers: &mut HeaderSet<'_>) -> Result<Option<bool>, H3Error> {
  response_is_interim_with(headers, crate::qpack::QpackError::to_h3)
}

/// Connection-layer sibling of [`response_is_interim`]: maps local decoder limits
/// (`QpackError::Buffer`, `QpackError::InvalidString`) to [`H3Error::ExcessiveLoad`]
/// while keeping peer QPACK wire decompression violations as
/// [`H3Error::QpackDecompressionFailed`].
pub(crate) fn response_is_interim_connection(
  headers: &mut HeaderSet<'_>,
) -> Result<Option<bool>, H3Error> {
  response_is_interim_with(headers, crate::qpack::QpackError::to_connection_h3)
}

fn response_is_interim_with(
  headers: &mut HeaderSet<'_>,
  map_qpack: fn(crate::qpack::QpackError) -> H3Error,
) -> Result<Option<bool>, H3Error> {
  let mut local_err: Option<H3Error> = None;
  let mut interim: Option<bool> = None;
  loop {
    match headers.next() {
      Ok(None) => break,
      Ok(Some(pair)) => {
        if interim.is_none() && pair.name() == ":status" {
          interim = Some(matches!(
            classify_status_bytes(pair.value()),
            StatusClass::Interim(_)
          ));
          if local_err.is_none() {
            return Ok(interim);
          }
        }
      }
      Err(qerr) => {
        let mapped = map_qpack(qerr);
        if mapped == H3Error::QpackDecompressionFailed {
          return Err(mapped);
        }
        local_err.get_or_insert(mapped);
      }
    }
  }
  if let Some(err) = local_err {
    return Err(err);
  }
  Ok(interim)
}

/// Order-sensitive 128-bit digest of a decompressed field section used to
/// detect accidental differences when the same Push ID appears in multiple
/// `PUSH_PROMISE` frames without heap-copying every promised header.
///
/// RFC 9114 §7.2.5 asks a client to act on a mismatch it detects and does not
/// oblige it to detect every possible difference.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) struct FieldFingerprint {
  lo: u64,
  hi: u64,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl FieldFingerprint {
  /// Initial digest state using two distinct 64-bit FNV-1a / golden-ratio seeds.
  pub(crate) const fn new() -> Self {
    Self {
      lo: 0xcbf2_9ce4_8422_2325,
      hi: 0x9e37_79b9_7f4a_7c15,
    }
  }

  /// Digests a single byte slice (used for zero-allocation `:authority` vs
  /// `Host` consistency verification in `PUSH_PROMISE` validation).
  pub(crate) fn of_bytes(bytes: &[u8]) -> Self {
    let mut fp = Self::new();
    fp.mix_len(bytes.len());
    for &b in bytes {
      fp.mix_byte(b);
    }
    fp
  }

  /// Mixes one `(name, value)` header pair into the digest, length-delimiting
  /// both values so boundaries and field order remain unambiguous.
  pub(crate) fn update(&mut self, name: &str, value: &[u8]) {
    self.mix_len(name.len());
    for &b in name.as_bytes() {
      self.mix_byte(b);
    }
    self.mix_byte(0xff);
    self.mix_len(value.len());
    for &b in value {
      self.mix_byte(b);
    }
    self.mix_byte(0xfe);
  }

  #[inline]
  fn mix_len(&mut self, len: usize) {
    let n = u64::try_from(len).unwrap_or(u64::MAX);
    self.lo ^= n;
    self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
    self.hi = self.hi.rotate_left(13) ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    self.hi = self.hi.wrapping_mul(0xbf58_476d_1ce4_e5b9);
  }

  #[inline]
  fn mix_byte(&mut self, b: u8) {
    let v = u64::from(b);
    self.lo ^= v;
    self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
    self.hi = self.hi.rotate_left(7) ^ v;
    self.hi = self.hi.wrapping_mul(0x94d0_49bb_1331_11eb);
  }
}

/// Returns `true` if `b` is an RFC 3986 §2.2–§2.3 `unreserved` or `sub-delims`
/// character.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[inline]
const fn is_reg_name_unencoded(b: u8) -> bool {
  b.is_ascii_alphanumeric()
    || matches!(
      b,
      b'-'
        | b'.'
        | b'_'
        | b'~'
        | b'!'
        | b'$'
        | b'&'
        | b'\''
        | b'('
        | b')'
        | b'*'
        | b'+'
        | b','
        | b';'
        | b'='
    )
}

/// Returns `true` if `literal` matches RFC 3986 §3.2.2 `IPvFuture`
/// (leading `v`/`V`, one or more hex digits, a dot, and a non-empty tail of
/// `unreserved`, `sub-delims`, or `:` characters).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn is_valid_ipvfuture(literal: &str) -> bool {
  let bytes = literal.as_bytes();
  if !matches!(bytes.first(), Some(b'v' | b'V')) {
    return false;
  }
  let rest = bytes.get(1..).unwrap_or(&[]);
  let Some(dot) = rest.iter().position(|&b| b == b'.') else {
    return false;
  };
  let ver = rest.get(..dot).unwrap_or(&[]);
  let tail = rest.get(dot.saturating_add(1)..).unwrap_or(&[]);
  !ver.is_empty()
    && ver.iter().all(u8::is_ascii_hexdigit)
    && !tail.is_empty()
    && tail.iter().all(|&b| is_reg_name_unencoded(b) || b == b':')
}

/// Returns `true` if `host` is a non-empty RFC 3986 §3.2.2 `reg-name`
/// (including IPv4 literals), enforcing complete `% HEXDIG HEXDIG` escapes.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn is_valid_reg_name(host: &str) -> bool {
  if host.is_empty() {
    return false;
  }
  let bytes = host.as_bytes();
  let mut i = 0usize;
  while let Some(&b) = bytes.get(i) {
    if b == b'%' {
      let hi = bytes.get(i.saturating_add(1));
      let lo = bytes.get(i.saturating_add(2));
      if !matches!((hi, lo), (Some(h), Some(l)) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit()) {
        return false;
      }
      i = i.saturating_add(3);
    } else if is_reg_name_unencoded(b) {
      i = i.saturating_add(1);
    } else {
      return false;
    }
  }
  true
}

/// Returns `true` if `authority` is a syntactically valid non-empty HTTP/3
/// `:authority` value (host with optional `:port`, RFC 3986 §3.2.2–§3.2.3 /
/// RFC 9110 §4.2.2 / RFC 9114 §4.3.1): valid non-empty IPv6 or IPvFuture
/// literal or RFC 3986 `reg-name`, no userinfo (`@`), and optional numeric
/// port `0..=65535`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn is_valid_promise_authority(authority: &str) -> bool {
  if authority.is_empty() {
    return false;
  }
  let port = if let Some(rest) = authority.strip_prefix('[') {
    let Some(close) = rest.find(']') else {
      return false;
    };
    let literal = rest.get(..close).unwrap_or("");
    let after = rest.get(close.saturating_add(1)..).unwrap_or("");
    let ip_ok = is_valid_ipvfuture(literal) || literal.parse::<core::net::Ipv6Addr>().is_ok();
    if !ip_ok {
      return false;
    }
    if after.is_empty() {
      None
    } else if let Some(p) = after.strip_prefix(':') {
      Some(p)
    } else {
      return false;
    }
  } else {
    let (host, port) = match authority.split_once(':') {
      Some((h, p)) => (h, Some(p)),
      None => (authority, None),
    };
    if !is_valid_reg_name(host) {
      return false;
    }
    port
  };
  if let Some(p) = port {
    if !p.bytes().all(|b| b.is_ascii_digit()) {
      return false;
    }
    if !p.is_empty() && p.parse::<u16>().is_err() {
      return false;
    }
  }
  true
}

/// Outcome of validating an inbound `PUSH_PROMISE` field section (RFC 9114 §4.6).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub(crate) enum PromiseValidation {
  /// The promised request is well-formed and eligible for server push; carries
  /// its digest for RFC 9114 §7.2.5 duplicate-promise consistency checks and
  /// whether the promised `:method` was `HEAD`.
  Valid {
    fingerprint: FieldFingerprint,
    method_head: bool,
  },
  /// The promised request has valid HTTP/3 request framing and mandatory
  /// pseudo-headers, but is not eligible for server push (unsafe/non-cacheable
  /// method, `content-length`, `:protocol`, missing/invalid `:authority` or
  /// mismatched `host`, etc.). The client cancels the Push ID and keeps the
  /// request stream open (RFC 9114 §4.6).
  Unpushable,
}

/// Validates an RFC 9114 §4.6 / §7.2.5 promised request field section in one
/// pass, returning [`PromiseValidation::Valid`] with its order-sensitive
/// [`FieldFingerprint`] and `HEAD` flag, [`PromiseValidation::Unpushable`] when
/// the request is well-formed HTTP/3 but not pushable, or `Err` when framing,
/// QPACK, field syntax, or mandatory request pseudo-headers fail validation.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn validate_push_promise_connection(
  headers: &mut HeaderSet<'_>,
  limits: SectionLimits,
) -> Result<PromiseValidation, H3Error> {
  let mut scan = Scan::new();
  let mut fp = FieldFingerprint::new();
  let mut safe_cacheable = false;
  let mut scheme_ok = false;
  let mut is_http_scheme = false;
  let mut authority_ok = false;
  let mut authority_fp = FieldFingerprint::new();
  let mut path_non_empty = false;
  let mut path_starts_slash = false;
  let mut saw_host = false;
  let mut target_err = false;
  let mut has_cl = false;
  let mut stream_err: Option<H3Error> = None;
  let mut line_count: usize = 0;
  let mut decoded_bytes: usize = 0;

  loop {
    match headers.next() {
      Ok(None) => break,
      Ok(Some(pair)) => {
        if stream_err.is_some() {
          continue;
        }
        let name = pair.name();
        let value = pair.value();
        line_count = line_count.saturating_add(1);
        decoded_bytes = decoded_bytes
          .saturating_add(name.len())
          .saturating_add(value.len())
          .saturating_add(crate::qpack::FIELD_LINE_OVERHEAD);
        if line_count > limits.lines || decoded_bytes > limits.bytes {
          stream_err = Some(H3Error::ExcessiveLoad);
          continue;
        }
        fp.update(name, value);
        if let Some(pseudo) = name.strip_prefix(':') {
          if scan.saw_regular {
            stream_err = Some(H3Error::MessageError);
            continue;
          }
          scan.any_pseudo = true;
          match pseudo {
            "method" => safe_cacheable = matches!(value, b"GET" | b"HEAD"),
            "scheme" => {
              scheme_ok = !value.is_empty();
              is_http_scheme =
                value.eq_ignore_ascii_case(b"http") || value.eq_ignore_ascii_case(b"https");
            }
            "authority" => {
              authority_ok = core::str::from_utf8(value).is_ok_and(is_valid_promise_authority);
              authority_fp = FieldFingerprint::of_bytes(value);
            }
            "path" => {
              path_non_empty = !value.is_empty();
              path_starts_slash = value.starts_with(b"/");
            }
            _ => {}
          }
          record_pseudo(&mut scan, pseudo, value);
        } else {
          if let Err(e) = check_field(name, value) {
            stream_err = Some(e);
            continue;
          }
          if name == "content-length" {
            has_cl = true;
          } else if name == "host" {
            record_host(&mut scan, value);
            if saw_host || !authority_ok || FieldFingerprint::of_bytes(value) != authority_fp {
              target_err = true;
            }
            saw_host = true;
          }
          scan.saw_regular = true;
        }
      }
      Err(qerr) => {
        let mapped = qerr.to_connection_h3();
        if mapped == H3Error::QpackDecompressionFailed {
          return Err(mapped);
        }
        stream_err.get_or_insert(mapped);
      }
    }
  }
  if let Some(err) = stream_err {
    return Err(err);
  }
  finish_with_capsule(&scan, MessageKind::Request, false)?;
  let path_ok = if is_http_scheme {
    path_starts_slash
  } else {
    path_non_empty
  };
  if !safe_cacheable
    || !scheme_ok
    || !authority_ok
    || !path_ok
    || target_err
    || scan.protocol.is_some()
    || has_cl
  {
    return Ok(PromiseValidation::Unpushable);
  }
  Ok(PromiseValidation::Valid {
    fingerprint: fp,
    method_head: scan.method == Some(MethodKind::Head),
  })
}

/// Outbound single-pass validator + fingerprint accumulator for server
/// `PUSH_PROMISE` frames (RFC 9114 §4.6 / §7.2.5), matching
/// [`validate_push_promise_connection`] identically.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) struct OutboundPushScan {
  scan: Scan,
  fp: FieldFingerprint,
  safe_cacheable: bool,
  scheme_ok: bool,
  is_http_scheme: bool,
  authority_ok: bool,
  authority_fp: FieldFingerprint,
  path_non_empty: bool,
  path_starts_slash: bool,
  saw_host: bool,
  target_err: bool,
  has_cl: bool,
  field_err: bool,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl Default for OutboundPushScan {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl OutboundPushScan {
  /// A fresh outbound `PUSH_PROMISE` scan.
  pub(crate) const fn new() -> Self {
    Self {
      scan: Scan::new(),
      fp: FieldFingerprint::new(),
      safe_cacheable: false,
      scheme_ok: false,
      is_http_scheme: false,
      authority_ok: false,
      authority_fp: FieldFingerprint::new(),
      path_non_empty: false,
      path_starts_slash: false,
      saw_host: false,
      target_err: false,
      has_cl: false,
      field_err: false,
    }
  }

  /// Observes one outbound `(name, value)` pair during QPACK encoding.
  pub(crate) fn observe(&mut self, name: &str, value: &[u8]) {
    self.fp.update(name, value);
    if let Some(pseudo) = name.strip_prefix(':') {
      if self.scan.saw_regular {
        self.field_err = true;
      }
      self.scan.any_pseudo = true;
      match pseudo {
        "method" => self.safe_cacheable = matches!(value, b"GET" | b"HEAD"),
        "scheme" => {
          self.scheme_ok = !value.is_empty();
          self.is_http_scheme =
            value.eq_ignore_ascii_case(b"http") || value.eq_ignore_ascii_case(b"https");
        }
        "authority" => {
          self.authority_ok = core::str::from_utf8(value).is_ok_and(is_valid_promise_authority);
          self.authority_fp = FieldFingerprint::of_bytes(value);
        }
        "path" => {
          self.path_non_empty = !value.is_empty();
          self.path_starts_slash = value.starts_with(b"/");
        }
        _ => {}
      }
      record_pseudo(&mut self.scan, pseudo, value);
    } else {
      if check_field(name, value).is_err() {
        self.field_err = true;
      }
      if name == "content-length" {
        self.has_cl = true;
      } else if name == "host" {
        record_host(&mut self.scan, value);
        if self.saw_host
          || !self.authority_ok
          || FieldFingerprint::of_bytes(value) != self.authority_fp
        {
          self.target_err = true;
        }
        self.saw_host = true;
      }
      self.scan.saw_regular = true;
    }
  }

  /// Whether the promised `:method` was `HEAD`.
  pub(crate) const fn is_head(&self) -> bool {
    matches!(self.scan.method, Some(MethodKind::Head))
  }

  /// Finalizes validation and returns the order-sensitive field fingerprint.
  pub(crate) fn finish(&self) -> Result<FieldFingerprint, H3Error> {
    if self.field_err {
      return Err(H3Error::MessageError);
    }
    finish_with_capsule(&self.scan, MessageKind::Request, false)?;
    let path_ok = if self.is_http_scheme {
      self.path_starts_slash
    } else {
      self.path_non_empty
    };
    if !self.safe_cacheable
      || !self.scheme_ok
      || !self.authority_ok
      || !path_ok
      || self.target_err
      || self.scan.protocol.is_some()
      || self.has_cl
    {
      return Err(H3Error::MessageError);
    }
    Ok(self.fp)
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod tests;
