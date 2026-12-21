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

use crate::{HeaderSet, error::H3Error};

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

/// The pseudo-header facts a single decode pass records, without retaining any
/// borrow into the (lending) [`HeaderSet`]. Presence/value of each pseudo-header
/// the rule sets care about, plus the structural flags needed to enforce
/// ordering and duplication.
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
  /// `:method` value, if present.
  method: Option<bool>,
  /// `:scheme` was present.
  scheme: bool,
  /// `:path` was present.
  path: bool,
  /// `:authority` was present.
  authority: bool,
  /// `:status` class, if a `:status` was present.
  status: Option<StatusClass>,
  /// `:protocol` classification, if present (Extended CONNECT, RFC 8441/9220).
  protocol: Option<ProtocolKind>,
}

/// Classification of the Extended CONNECT `:protocol` pseudo-header value
/// (RFC 8441 / RFC 9220).
#[derive(Clone, Copy, Eq, PartialEq)]
enum ProtocolKind {
  /// Recognized HTTP Datagram protocol (`"connect-udp"` per RFC 9298 or
  /// `"connect-ip"` per RFC 9484).
  Datagram,
  /// Any other `:protocol` token (e.g. `"websocket"`), which does not define
  /// RFC 9297 HTTP Datagram semantics on its own.
  Other,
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
      path: false,
      authority: false,
      status: None,
      protocol: None,
    }
  }
}

/// The class of a `:status` pseudo-header value, used to enforce the response
/// rules without retaining a borrow into the section.
#[derive(Clone, Copy, Eq, PartialEq)]
enum StatusClass {
  /// An interim informational status (`100..=199`, RFC 9110 §15.2).
  Interim,
  /// A successful final status (`200..=299`).
  Final2xx,
  /// A non-2xx final status (`300..=599`).
  FinalOther,
  /// Not exactly three ASCII digits, or three digits outside `100..=599`.
  Invalid,
}

/// Summary of validated section semantics returned to the connection layer
/// without retaining borrows into the decoded field section.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ValidatedSection {
  /// Whether `:method` was `CONNECT` (for request sections).
  pub(crate) is_connect: bool,
  /// Whether `:method` was `CONNECT` and `:protocol` was a recognized HTTP
  /// Datagram protocol (`"connect-udp"` or `"connect-ip"`).
  pub(crate) is_datagram_protocol: bool,
  /// Whether `:status` was in the `2xx` (`200..=299`) class (for response sections).
  pub(crate) is_2xx: bool,
}

/// Validates a decoded field section for `kind`, draining `headers`. Returns
/// `Ok(())` if the message control-data is well-formed, else
/// [`H3Error::MessageError`] (a stream error per RFC 9114 §4.1.2).
///
/// Enforced (RFC 9114 §4.3 unless noted):
/// - pseudo-headers precede regular fields; no unknown/misplaced pseudo-headers;
///   no duplicate single-valued pseudo-headers;
/// - **Request:** `:method` required; non-CONNECT methods require `:scheme` +
///   `:path` (`:authority` optional); **CONNECT** = only `:method` + `:authority`
///   (no `:scheme`/`:path`); **Extended CONNECT** (`:method`=CONNECT +
///   `:protocol`) = `:protocol` + `:scheme`/`:path`/`:authority` (RFC 8441/9220);
/// - **Response/Interim:** `:status` required (exactly three ASCII digits in the
///   `1xx`–`5xx` classes); an interim status is `1xx`; a final status is `2xx`–`5xx`;
/// - **Field rules (§4.2):** reject `Connection`/`Keep-Alive`/`Proxy-Connection`/
///   `Transfer-Encoding`/`Upgrade`; `TE` may only be `trailers`; field names must
///   be lowercase;
/// - **Trailers:** no pseudo-headers; no connection-specific fields.
pub fn validate(kind: MessageKind, headers: &mut HeaderSet<'_>) -> Result<(), H3Error> {
  validate_with(kind, headers, crate::qpack::QpackError::to_h3).map(|_| ())
}

/// Connection-layer sibling of [`validate`]: maps local decoder limits
/// (`QpackError::Buffer`, `QpackError::InvalidString`) to [`H3Error::ExcessiveLoad`]
/// while keeping peer QPACK wire decompression violations as
/// [`H3Error::QpackDecompressionFailed`], and returns the validated CONNECT/2xx
/// summary needed for RFC 9114 §4.4 tunnel placement checks.
pub(crate) fn validate_connection(
  kind: MessageKind,
  headers: &mut HeaderSet<'_>,
) -> Result<ValidatedSection, H3Error> {
  validate_with(kind, headers, crate::qpack::QpackError::to_connection_h3)
}

fn validate_with(
  kind: MessageKind,
  headers: &mut HeaderSet<'_>,
  map_qpack: fn(crate::qpack::QpackError) -> H3Error,
) -> Result<ValidatedSection, H3Error> {
  let mut scan = Scan::default();
  let mut stream_err: Option<H3Error> = None;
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
        if let Some(pseudo) = name.strip_prefix(':') {
          // A pseudo-header. It must precede every regular field, and (for the names
          // this layer tracks) be single-valued. An unknown or context-wrong pseudo
          // name is rejected by the per-kind rules below via `unknown_pseudo`.
          if scan.saw_regular {
            stream_err = Some(H3Error::MessageError);
            continue;
          }
          scan.any_pseudo = true;
          record_pseudo(&mut scan, pseudo, pair.value());
        } else {
          // A regular field: enforce the §4.2 field rules inline.
          if let Err(e) = check_field(name, pair.value()) {
            stream_err = Some(e);
            continue;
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
  finish(&scan, kind)?;
  Ok(ValidatedSection {
    is_connect: scan.method == Some(true),
    is_datagram_protocol: scan.method == Some(true)
      && matches!(scan.protocol, Some(ProtocolKind::Datagram)),
    is_2xx: scan.status == Some(StatusClass::Final2xx),
  })
}

/// The shared finalizer for a completed [`Scan`]: the duplicate-pseudo check then
/// the per-[`MessageKind`] rule set. Run after every field has been observed, by
/// BOTH the inbound [`validate`] draining a [`HeaderSet`] and the outbound
/// single-pass [`OutboundScan`] accumulating the encoder's `for_each` — so the
/// rules a SENT field section is held to are byte-for-byte the rules a RECEIVED one
/// is, with no second rule set.
fn finish(scan: &Scan, kind: MessageKind) -> Result<(), H3Error> {
  if scan.dup_pseudo {
    return Err(H3Error::MessageError);
  }
  match kind {
    MessageKind::Request => check_request(scan),
    MessageKind::Response => check_response(scan, false),
    MessageKind::Interim => check_response(scan, true),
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
/// SHARED [`finish`] finalizer for the section's [`MessageKind`]. A field that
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
  pub(crate) fn observe(&mut self, name: &str, value: &str) {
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
      self.scan.saw_regular = true;
    }
  }

  /// Whether `:method` observed in this outbound section was `CONNECT`.
  pub(crate) const fn is_connect(&self) -> bool {
    matches!(self.scan.method, Some(true))
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was present (Extended
  /// CONNECT, RFC 8441 / RFC 9220).
  pub(crate) const fn is_extended_connect(&self) -> bool {
    matches!(self.scan.method, Some(true)) && self.scan.protocol.is_some()
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was a recognized HTTP
  /// Datagram protocol (`"connect-udp"` or `"connect-ip"`).
  pub(crate) const fn is_datagram_protocol(&self) -> bool {
    matches!(self.scan.method, Some(true))
      && matches!(self.scan.protocol, Some(ProtocolKind::Datagram))
  }

  /// Finalizes the accumulated scan for `kind`: any latched inline field-rule
  /// violation, then the SHARED [`finish`] finalizer (duplicate-pseudo + per-kind
  /// rules). `Ok(())` iff the outbound section is well-formed.
  pub(crate) fn finish(&self, kind: MessageKind) -> Result<(), H3Error> {
    if self.field_err {
      return Err(H3Error::MessageError);
    }
    finish(&self.scan, kind)
  }
}

/// Records one pseudo-header (`name` is the part after the leading `:`) into the
/// scan: known single-valued names flip a duplicate flag if seen twice; an
/// unrecognized name sets `unknown_pseudo` (rejected by the per-kind rules). The
/// `:method`/`:status` *values* are stored as their CONNECT / interim
/// classification so no borrow into the section is retained.
fn record_pseudo(scan: &mut Scan, name: &str, value: &str) {
  match name {
    "method" => set_once_value(&mut scan.method, value == "CONNECT", &mut scan.dup_pseudo),
    "scheme" => set_once(&mut scan.scheme, &mut scan.dup_pseudo),
    "path" => set_once(&mut scan.path, &mut scan.dup_pseudo),
    "authority" => set_once(&mut scan.authority, &mut scan.dup_pseudo),
    "status" => set_once_value(
      &mut scan.status,
      classify_status(value),
      &mut scan.dup_pseudo,
    ),
    "protocol" => set_once_value(
      &mut scan.protocol,
      if value.eq_ignore_ascii_case(crate::connect_udp::PROTOCOL)
        || value.eq_ignore_ascii_case(crate::connect_ip::PROTOCOL)
      {
        ProtocolKind::Datagram
      } else {
        ProtocolKind::Other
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

/// Stores a derived value for an at-most-once pseudo-header (`:method` CONNECT
/// flag, `:status` class), flagging a duplicate if a value was already recorded.
fn set_once_value<T>(slot: &mut Option<T>, derived: T, dup: &mut bool) {
  if slot.is_some() {
    *dup = true;
  } else {
    *slot = Some(derived);
  }
}

/// Classifies a `:status` value as interim (`100..=199`, RFC 9110 §15.2), final
/// (`200..=599`), or invalid.
///
/// A valid HTTP status-code is EXACTLY three ASCII digits in the `1xx`–`5xx`
/// classes (RFC 9110 §15). This rejects anything else WITHOUT parsing the string
/// as an integer and WITHOUT arithmetic: a wrong length (`99`, `0200`, `1000`) or
/// a non-digit byte fails the shape check; once the shape is three digits, the
/// FIRST digit alone fixes the class — `1` is `100..=199`, `2`–`5` is `200..=599`,
/// and `0`/`6`–`9` are out of class (`000`–`099` incl. the leading-zero `099`, and
/// `600`–`999`). The trailing two digits only need to be digits (range-irrelevant
/// once the leading digit is in class), so no value reconstruction is needed.
fn classify_status(value: &str) -> StatusClass {
  // Exactly three ASCII digits — no more, no fewer, no sign, no non-digit.
  let [d0, d1, d2] = *value.as_bytes() else {
    return StatusClass::Invalid;
  };
  if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
    return StatusClass::Invalid;
  }
  // The leading digit alone determines the class for an in-shape three-digit code.
  match d0 {
    b'1' => StatusClass::Interim,
    b'2' => StatusClass::Final2xx,
    b'3'..=b'5' => StatusClass::FinalOther,
    // `0xx` (`< 100`, incl. leading-zero `099`) and `6xx`–`9xx` (`> 599`).
    _ => StatusClass::Invalid,
  }
}

/// Whether a `:status` value is interim (`Some(true)`, `100..=199`) or final
/// (`Some(false)`, `200..=599`); `None` for any other form — not exactly three
/// ASCII digits, or three digits outside `100..=599` (see `classify_status`).
///
/// The outbound-side twin of [`response_is_interim`] (which classifies a DECODED
/// inbound section): both route through the one `classify_status`, so a SERVER's
/// `send_response` derives interim-vs-final from the `:status` it is about to encode
/// by exactly the rule the connection applies to a CLIENT's received response.
pub fn status_class_is_interim(value: &str) -> Option<bool> {
  match classify_status(value) {
    StatusClass::Interim => Some(true),
    StatusClass::Final2xx | StatusClass::FinalOther => Some(false),
    StatusClass::Invalid => None,
  }
}

/// Whether a `:status` value is a valid `2xx` (`200..=299`) success code: exactly
/// three ASCII digits whose leading digit is `2`. A `1xx` interim, a `3xx`–`5xx`
/// final, and any malformed `:status` (wrong length, non-digit, or out of the
/// `1xx`–`5xx` classes) all return `false`.
///
/// The CONNECT-acceptance specialization of [`status_class_is_interim`]: a CONNECT
/// tunnel is established only by a `2xx` final response (RFC 9110 §15.3 / RFC 9114
/// §4.4), so `accept_with` enforces this exact class on the response it is about to
/// commit. Final non-`2xx` responses (e.g. `4xx`) are well-formed but do NOT accept
/// the tunnel. Shares `classify_status`'s leading-digit shape check, so it parses no
/// integer and does no arithmetic.
pub fn status_is_2xx(value: &str) -> bool {
  // Exactly three ASCII digits, leading digit `2` (`200..=299`).
  matches!(value.as_bytes(), [b'2', d1, d2]
    if d1.is_ascii_digit() && d2.is_ascii_digit())
}

/// Enforces the §4.2 field rules on one regular (non-pseudo) field: a lowercase
/// name, no connection-specific field, and `TE` (which cannot appear here as a
/// regular field name unless lowercase) restricted to `trailers`.
fn check_field(name: &str, value: &str) -> Result<(), H3Error> {
  // RFC 9114 §4.2: field names MUST be lowercase.
  if name.bytes().any(|b| b.is_ascii_uppercase()) {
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
  if name == "te" && value != "trailers" {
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
  let Some(is_connect) = scan.method else {
    // `:method` is mandatory for every request.
    return Err(H3Error::MessageError);
  };
  if is_connect {
    if scan.protocol.is_some() {
      // Extended CONNECT (RFC 8441/9220): :method=CONNECT + :protocol, and the
      // request takes the normal-method origin form (:scheme + :path +
      // :authority).
      if scan.scheme && scan.path && scan.authority {
        Ok(())
      } else {
        Err(H3Error::MessageError)
      }
    } else {
      // Plain CONNECT (RFC 9114 §4.3.1): exactly :method + :authority — no
      // :scheme, no :path.
      if scan.authority && !scan.scheme && !scan.path {
        Ok(())
      } else {
        Err(H3Error::MessageError)
      }
    }
  } else {
    // A normal method: :scheme + :path required; :authority is optional; a stray
    // :protocol (only valid with CONNECT) is rejected.
    if scan.scheme && scan.path && scan.protocol.is_none() {
      Ok(())
    } else {
      Err(H3Error::MessageError)
    }
  }
}

/// Applies the response rule set (RFC 9114 §4.3.2): exactly a `:status`
/// pseudo-header whose class matches `interim`; no request pseudo-headers and no
/// unrecognized pseudo-header.
fn check_response(scan: &Scan, interim: bool) -> Result<(), H3Error> {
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
    Some(StatusClass::Interim) => interim,
    Some(StatusClass::Final2xx | StatusClass::FinalOther) => !interim,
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
          interim = Some(classify_status(pair.value()) == StatusClass::Interim);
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
/// verify RFC 9114 §7.2.5 header consistency when the same Push ID appears in
/// multiple `PUSH_PROMISE` frames without heap-copying every promised header.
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
  /// both strings so boundaries and field order remain unambiguous.
  pub(crate) fn update(&mut self, name: &str, value: &str) {
    self.mix_len(name.len());
    for &b in name.as_bytes() {
      self.mix_byte(b);
    }
    self.mix_byte(0xff);
    self.mix_len(value.len());
    for &b in value.as_bytes() {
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

/// Validates an RFC 9114 §4.6 / §7.2.5 promised request field section in one
/// pass, returning its order-sensitive [`FieldFingerprint`] for duplicate
/// `PUSH_PROMISE` consistency verification.
///
/// Enforces:
/// - full RFC 9114 §4.2 / §4.3 request validity;
/// - safe and cacheable method (`GET` or `HEAD`, RFC 9114 §4.6);
/// - non-empty `:scheme`, valid non-empty `:authority`, and non-empty `:path`
///   (starting with `'/'` for `http`/`https`, RFC 9114 §4.3.1; no `:protocol`);
/// - if `host` is present, it is single-valued and matches `:authority`
///   (RFC 9114 §4.3.1);
/// - no `content-length` header (pushed requests carry no message body).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub(crate) fn validate_push_promise_connection(
  headers: &mut HeaderSet<'_>,
) -> Result<FieldFingerprint, H3Error> {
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

  loop {
    match headers.next() {
      Ok(None) => break,
      Ok(Some(pair)) => {
        if stream_err.is_some() {
          continue;
        }
        let name = pair.name();
        let value = pair.value();
        fp.update(name, value);
        if let Some(pseudo) = name.strip_prefix(':') {
          if scan.saw_regular {
            stream_err = Some(H3Error::MessageError);
            continue;
          }
          scan.any_pseudo = true;
          match pseudo {
            "method" => safe_cacheable = matches!(value, "GET" | "HEAD"),
            "scheme" => {
              scheme_ok = !value.is_empty();
              is_http_scheme =
                value.eq_ignore_ascii_case("http") || value.eq_ignore_ascii_case("https");
            }
            "authority" => {
              authority_ok = is_valid_promise_authority(value);
              authority_fp = FieldFingerprint::of_bytes(value.as_bytes());
            }
            "path" => {
              path_non_empty = !value.is_empty();
              path_starts_slash = value.starts_with('/');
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
            if saw_host
              || !authority_ok
              || FieldFingerprint::of_bytes(value.as_bytes()) != authority_fp
            {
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
  finish(&scan, MessageKind::Request)?;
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
    return Err(H3Error::MessageError);
  }
  Ok(fp)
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
  pub(crate) fn observe(&mut self, name: &str, value: &str) {
    self.fp.update(name, value);
    if let Some(pseudo) = name.strip_prefix(':') {
      if self.scan.saw_regular {
        self.field_err = true;
      }
      self.scan.any_pseudo = true;
      match pseudo {
        "method" => self.safe_cacheable = matches!(value, "GET" | "HEAD"),
        "scheme" => {
          self.scheme_ok = !value.is_empty();
          self.is_http_scheme =
            value.eq_ignore_ascii_case("http") || value.eq_ignore_ascii_case("https");
        }
        "authority" => {
          self.authority_ok = is_valid_promise_authority(value);
          self.authority_fp = FieldFingerprint::of_bytes(value.as_bytes());
        }
        "path" => {
          self.path_non_empty = !value.is_empty();
          self.path_starts_slash = value.starts_with('/');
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
        if self.saw_host
          || !self.authority_ok
          || FieldFingerprint::of_bytes(value.as_bytes()) != self.authority_fp
        {
          self.target_err = true;
        }
        self.saw_host = true;
      }
      self.scan.saw_regular = true;
    }
  }

  /// Finalizes validation and returns the order-sensitive field fingerprint.
  pub(crate) fn finish(&self) -> Result<FieldFingerprint, H3Error> {
    if self.field_err {
      return Err(H3Error::MessageError);
    }
    finish(&self.scan, MessageKind::Request)?;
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
