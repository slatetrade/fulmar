//! RFC 9298 Proxying UDP in HTTP (`connect-udp`) validation and Context ID `0`
//! datagram / capsule payload framing.
//!
//! Covers:
//! - Extended CONNECT request/response header validation (`:protocol` set to
//!   `connect-udp`, `:scheme`, `:authority`, `:path`, and `Capsule-Protocol: ?1`);
//! - RFC 9298 §3.1 default well-known URI template parsing
//!   (`/.well-known/masque/udp/{target_host}/{target_port}/`);
//! - RFC 9298 §5 Context ID `0` HTTP Datagram / `DATAGRAM` capsule payload codec.
//!
//! Transport-agnostic, `no_std`, zero-allocation, and panic-free.

use core::fmt;

use crate::{
  capsule,
  error::{BufferTooSmallDetail, TruncatedDetail},
  validate::{MessageKind, OutboundScan},
  varint::{self, VarintError},
};

/// RFC 9298 Extended CONNECT `:protocol` token (`"connect-udp"`).
pub const PROTOCOL: &str = "connect-udp";

/// RFC 9298 §5 Context ID for proxied UDP payloads (`0`).
pub const CONTEXT_ID_UDP: u64 = 0;

/// Maximum UDP payload byte length permitted for Context ID `0` per RFC 9298
/// §5 (`65_527` bytes = max 16-bit UDP length minus the 8-byte UDP header).
pub const MAX_UDP_PAYLOAD_LEN: usize = 65_527;

/// RFC 9298 §3.1 well-known default URI template prefix.
const WELL_KNOWN_UDP_PREFIX: &str = "/.well-known/masque/udp/";

/// Errors returned by RFC 9298 `CONNECT-UDP` validators and codecs.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectUdpError {
  /// The request headers do not form a valid RFC 9298 `connect-udp` Extended
  /// CONNECT request.
  #[error("invalid connect-udp request headers")]
  InvalidRequest,
  /// The response headers do not form a valid 2xx `connect-udp` response.
  #[error("invalid connect-udp response headers")]
  InvalidResponse,
  /// The `:path` does not match the RFC 9298 §3.1 default well-known URI
  /// template or carries an invalid target host/port.
  #[error("invalid connect-udp well-known target path")]
  InvalidTargetPath,
  /// A `capsule-protocol` header was duplicated or did not carry `?1`.
  #[error("invalid or unsupported Capsule-Protocol header")]
  InvalidCapsuleProtocol,
  /// A Context ID `0` UDP payload exceeded RFC 9298 §5's `65_527`-byte limit.
  #[error("UDP payload exceeds RFC 9298 maximum of 65527 bytes")]
  PayloadTooLarge,
  /// Input ended mid-Context-ID varint.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// Output buffer was too small for the encoded payload.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// Encoding or decoding the Context ID varint failed.
  #[error(transparent)]
  Varint(#[from] VarintError),
}

/// A decoded RFC 9298 §5 HTTP Datagram / `DATAGRAM` capsule payload carrying
/// its leading Context ID varint and borrowed payload bytes.
///
/// `Debug` prints the context ID and payload length, never raw payload bytes.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct UdpPayload<'a> {
  context_id: u64,
  payload: &'a [u8],
}

impl fmt::Debug for UdpPayload<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UdpPayload")
      .field("context_id", &self.context_id)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> UdpPayload<'a> {
  /// Constructs a `UdpPayload` from a `context_id` and borrowed `payload`.
  #[inline(always)]
  pub const fn new(context_id: u64, payload: &'a [u8]) -> Self {
    Self {
      context_id,
      payload,
    }
  }

  /// The leading RFC 9298 §5 Context ID (`0` for standard UDP payloads).
  #[inline(always)]
  pub const fn context_id(&self) -> u64 {
    self.context_id
  }

  /// Returns `true` when `context_id == CONTEXT_ID_UDP` (`0`).
  #[inline(always)]
  pub const fn is_udp_packet(&self) -> bool {
    self.context_id == CONTEXT_ID_UDP
  }

  /// The UDP payload bytes following the Context ID varint.
  #[inline(always)]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

/// Validates an inbound RFC 9298 `connect-udp` Extended CONNECT request's
/// header pairs.
///
/// Enforces:
/// - full RFC 9114 §4.2 / §4.3 / RFC 9220 request structure (pseudo-headers
///   first, no duplicates, lowercase field names, no forbidden connection fields);
/// - `:method` is `CONNECT`, `:protocol` is `connect-udp`;
/// - `:scheme` is `http` or `https`;
/// - `:authority` passes [`http_semantics::grammar::is_valid_authority`];
/// - `:path` passes [`http_semantics::grammar::is_valid_path_and_query`];
/// - per RFC 9297 §3.4, on input a `capsule-protocol` field that is false
///   (`?0`), repeated, or unparsable counts as absent. Use
///   [`validate_outbound_connect_udp_request`] for the strict sender check.
pub fn validate_connect_udp_request<'a, I>(headers: I) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_udp_request_inner(headers, false)
}

/// Validates an outbound RFC 9298 `connect-udp` Extended CONNECT request's
/// header pairs, additionally requiring that any `capsule-protocol` header
/// appears at most once and parses as RFC 8941 Boolean `?1` (RFC 9297 §3.4).
pub fn validate_outbound_connect_udp_request<'a, I>(headers: I) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_udp_request_inner(headers, true)
}

fn validate_connect_udp_request_inner<'a, I>(
  headers: I,
  strict_capsule_proto: bool,
) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  let mut scan = OutboundScan::new();
  let mut is_connect = false;
  let mut protocol_ok = false;
  let mut scheme_ok = false;
  let mut authority: Option<&'a str> = None;
  let mut authority_ok = false;
  let mut host: Option<&'a str> = None;
  let mut dup_host = false;
  let mut path_ok = false;
  let mut seen_capsule_proto = false;
  let mut forbidden_capsule_hdr = false;

  for (name, value) in headers {
    scan.observe(name, value.as_bytes());
    if capsule::is_forbidden_capsule_header(name)
      || !capsule::is_valid_connect_field(name, value, true)
    {
      forbidden_capsule_hdr = true;
    }
    match name {
      ":method" => is_connect = value == "CONNECT",
      ":protocol" => protocol_ok = value.eq_ignore_ascii_case(PROTOCOL),
      ":scheme" => {
        scheme_ok = value.eq_ignore_ascii_case("https") || value.eq_ignore_ascii_case("http");
      }
      ":authority" => {
        authority = Some(value);
        authority_ok = http_semantics::grammar::is_valid_authority(value);
      }
      "host" => {
        if host.is_some() {
          dup_host = true;
        } else {
          host = Some(value);
        }
      }
      ":path" => path_ok = http_semantics::grammar::is_valid_path_and_query(value),
      "capsule-protocol" if strict_capsule_proto => {
        if seen_capsule_proto {
          return Err(ConnectUdpError::InvalidCapsuleProtocol);
        }
        seen_capsule_proto = true;
        if capsule::parse_capsule_protocol(value.as_bytes()) != Ok(true) {
          return Err(ConnectUdpError::InvalidCapsuleProtocol);
        }
      }
      _ => {}
    }
  }

  scan
    .finish(MessageKind::Request)
    .map_err(|_| ConnectUdpError::InvalidRequest)?;
  if forbidden_capsule_hdr
    || !(is_connect && protocol_ok && scheme_ok && authority_ok && path_ok)
    || !capsule::host_matches_authority(authority, host, dup_host)
  {
    return Err(ConnectUdpError::InvalidRequest);
  }
  Ok(())
}

/// Validates an inbound RFC 9298 `connect-udp` 2xx response's header pairs.
///
/// Enforces full RFC 9114 response structure, a capsule-eligible `2xx`
/// `:status` (excluding `204`, `205`, and `206` per RFC 9297 §3.2), and
/// absence of `content-length` / `content-type` / `transfer-encoding`. Per
/// RFC 9297 §3.4, on input a false, repeated, or unparsable `capsule-protocol`
/// header counts as absent; use [`validate_outbound_connect_udp_response`] for
/// the strict sender check.
pub fn validate_connect_udp_response<'a, I>(headers: I) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_udp_response_inner(headers, false)
}

/// Validates an outbound RFC 9298 `connect-udp` 2xx response's header pairs,
/// additionally requiring that any `capsule-protocol` header appears at most
/// once and parses as RFC 8941 Boolean `?1` (RFC 9297 §3.4).
pub fn validate_outbound_connect_udp_response<'a, I>(headers: I) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_udp_response_inner(headers, true)
}

fn validate_connect_udp_response_inner<'a, I>(
  headers: I,
  strict_capsule_proto: bool,
) -> Result<(), ConnectUdpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  let mut scan = OutboundScan::new();
  let mut status_2xx = false;
  let mut seen_capsule_proto = false;
  let mut forbidden_capsule_hdr = false;

  for (name, value) in headers {
    scan.observe(name, value.as_bytes());
    if capsule::is_forbidden_capsule_header(name)
      || !capsule::is_valid_connect_field(name, value, false)
    {
      forbidden_capsule_hdr = true;
    }
    match name {
      ":status" => {
        status_2xx = capsule::is_valid_capsule_2xx_status(value);
      }
      "capsule-protocol" if strict_capsule_proto => {
        if seen_capsule_proto {
          return Err(ConnectUdpError::InvalidCapsuleProtocol);
        }
        seen_capsule_proto = true;
        if capsule::parse_capsule_protocol(value.as_bytes()) != Ok(true) {
          return Err(ConnectUdpError::InvalidCapsuleProtocol);
        }
      }
      _ => {}
    }
  }

  scan
    .finish_outbound(MessageKind::Response, true, true)
    .map_err(|_| ConnectUdpError::InvalidResponse)?;
  if forbidden_capsule_hdr || !status_2xx {
    return Err(ConnectUdpError::InvalidResponse);
  }
  Ok(())
}

/// Parses an RFC 9298 §3.1 default well-known MASQUE UDP target path
/// (`/.well-known/masque/udp/{target_host}/{target_port}/`), returning the
/// validated `{target_host}` segment and numeric UDP port (`1..=65535`).
///
/// Enforces the exact prefix and trailing `/`, rejects query/fragment suffixes,
/// empty hosts, extra path segments, invalid percent-escapes, and port `0` or
/// ports above `65535`. Leading decimal zeros (e.g. `00443`) are accepted per
/// RFC 9298 §3 / RFC 3986 §3.2.3. Percent-decodes `{target_host}` and verifies
/// that the decoded target is an IPv6 address without a zone identifier (e.g.
/// `2001%3Adb8%3A%3A1`, rejecting `%25` zone IDs), an IPv4 address, or a valid
/// RFC 3986 `reg-name` (rejecting decoded `/`, NUL, `%`, brackets, or control
/// characters).
pub fn parse_well_known_masque_udp_path(path: &str) -> Result<(&str, u16), ConnectUdpError> {
  let rest = path
    .strip_prefix(WELL_KNOWN_UDP_PREFIX)
    .ok_or(ConnectUdpError::InvalidTargetPath)?;
  let rest = rest
    .strip_suffix('/')
    .ok_or(ConnectUdpError::InvalidTargetPath)?;
  let (host, port_str) = rest
    .split_once('/')
    .ok_or(ConnectUdpError::InvalidTargetPath)?;
  if host.is_empty()
    || port_str.is_empty()
    || port_str.contains('/')
    || !is_valid_target_host_segment(host.as_bytes())
  {
    return Err(ConnectUdpError::InvalidTargetPath);
  }
  let port = parse_udp_port(port_str.as_bytes())?;
  Ok((host, port))
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
    b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
    b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
    _ => None,
  }
}

#[inline]
const fn is_unencoded_reg_name_byte(b: u8) -> bool {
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

/// Validates a `{target_host}` URI path segment per RFC 9298 §3:
/// - raw segment uses only RFC 3986 `unreserved / sub-delims / pct-encoded`;
/// - percent-decoded target is either an unbracketed IPv6 address with no zone
///   identifier (if it contains `:`), an IPv4 address, or a valid RFC 3986
///   `reg-name` (no decoded `/`, NUL, `%`, brackets, whitespace, or CTLs).
fn is_valid_target_host_segment(bytes: &[u8]) -> bool {
  if bytes.is_empty() {
    return false;
  }
  let mut saw_colon = false;
  let mut non_reg_name = false;
  let mut v6_buf = [0u8; 45];
  let mut v6_len = 0usize;
  let mut v6_overflow = false;

  let mut i = 0usize;
  while let Some(&b) = bytes.get(i) {
    let decoded = if b == b'%' {
      let Some(hi) = bytes.get(i.saturating_add(1)).copied().and_then(hex_val) else {
        return false;
      };
      let Some(lo) = bytes.get(i.saturating_add(2)).copied().and_then(hex_val) else {
        return false;
      };
      i = i.saturating_add(3);
      hi.wrapping_shl(4) | lo
    } else if is_unencoded_reg_name_byte(b) {
      i = i.saturating_add(1);
      b
    } else {
      return false;
    };

    if decoded == b':' {
      saw_colon = true;
    } else if !is_unencoded_reg_name_byte(decoded) {
      non_reg_name = true;
    }
    if let Some(slot) = v6_buf.get_mut(v6_len) {
      *slot = decoded;
      v6_len = v6_len.saturating_add(1);
    } else {
      v6_overflow = true;
    }
  }

  if saw_colon {
    if v6_overflow {
      return false;
    }
    let slice = v6_buf.get(..v6_len).unwrap_or(&[]);
    let Ok(s) = core::str::from_utf8(slice) else {
      return false;
    };
    s.parse::<core::net::Ipv6Addr>().is_ok()
  } else {
    !non_reg_name
  }
}

/// Parses a non-empty decimal UDP port (`1..=65535`, RFC 9298 §3 / RFC 3986
/// §3.2.3). Leading decimal zeros are accepted; port `0` and values above
/// `65535` are rejected.
fn parse_udp_port(bytes: &[u8]) -> Result<u16, ConnectUdpError> {
  if bytes.is_empty() {
    return Err(ConnectUdpError::InvalidTargetPath);
  }
  let mut port: u16 = 0;
  for &b in bytes {
    if !b.is_ascii_digit() {
      return Err(ConnectUdpError::InvalidTargetPath);
    }
    let digit = u16::from(b.wrapping_sub(b'0'));
    port = port
      .checked_mul(10)
      .and_then(|v| v.checked_add(digit))
      .ok_or(ConnectUdpError::InvalidTargetPath)?;
  }
  if port == 0 {
    return Err(ConnectUdpError::InvalidTargetPath);
  }
  Ok(port)
}

/// Decodes an RFC 9298 §5 HTTP Datagram / `DATAGRAM` capsule payload into its
/// leading Context ID varint and trailing payload bytes.
///
/// Non-zero Context IDs are returned cleanly (`is_udp_packet() == false`) so
/// callers can inspect or drop unknown extensions per RFC 9298 §5.
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_udp_payload(input: &[u8]) -> Result<UdpPayload<'_>, ConnectUdpError> {
  let (width, context_id) = match varint::decode(input) {
    Ok(pair) => pair,
    Err(VarintError::Truncated(t)) => return Err(ConnectUdpError::Truncated(t)),
    Err(e) => return Err(ConnectUdpError::Varint(e)),
  };
  let payload = input.get(width..).unwrap_or(&[]);
  if context_id == CONTEXT_ID_UDP && payload.len() > MAX_UDP_PAYLOAD_LEN {
    return Err(ConnectUdpError::PayloadTooLarge);
  }
  Ok(UdpPayload {
    context_id,
    payload,
  })
}

/// Encodes a UDP packet payload with RFC 9298 §5 Context ID `0` into `out`,
/// returning exact bytes written (`1 + payload.len()`).
#[inline]
pub fn encode_udp_payload(payload: &[u8], out: &mut [u8]) -> Result<usize, ConnectUdpError> {
  encode_udp_context_payload(CONTEXT_ID_UDP, payload, out)
}

/// Encodes a payload with an explicit RFC 9298 §5 `context_id` varint into
/// `out`, returning exact bytes written. Accepts exact-size buffers.
#[inline]
pub fn encode_udp_context_payload(
  context_id: u64,
  payload: &[u8],
  out: &mut [u8],
) -> Result<usize, ConnectUdpError> {
  if context_id > varint::MAX {
    return Err(ConnectUdpError::Varint(VarintError::TooLarge));
  }
  if context_id == CONTEXT_ID_UDP && payload.len() > MAX_UDP_PAYLOAD_LEN {
    return Err(ConnectUdpError::PayloadTooLarge);
  }
  let id_len = varint::len_of(context_id);
  let total = id_len
    .checked_add(payload.len())
    .ok_or(ConnectUdpError::Varint(VarintError::TooLarge))?;
  let out_len = out.len();
  if out_len < total {
    return Err(ConnectUdpError::Buffer(BufferTooSmallDetail::new(
      total, out_len,
    )));
  }
  let n = varint::encode(context_id, out)?;
  let dst = out
    .get_mut(n..total)
    .ok_or_else(|| ConnectUdpError::Buffer(BufferTooSmallDetail::new(total, out_len)))?;
  dst.copy_from_slice(payload);
  Ok(total)
}

#[cfg(test)]
mod tests;
