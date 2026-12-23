//! RFC 9484 Proxying IP in HTTP (`connect-ip`) validation, Context ID `0` IP
//! packet framing, and control capsule codecs (`ADDRESS_ASSIGN`,
//! `ADDRESS_REQUEST`, `ROUTE_ADVERTISEMENT`).
//!
//! IP proxies must additionally validate that decoded URI template `target` and
//! `ipproto` variables meet RFC 9484 §4.6 (with wildcard `*` encoded as `%2A`
//! per RFC 9484 Erratum 8444).
//!
//! Transport-agnostic, `no_std`, zero-allocation, and panic-free.

use core::{
  fmt,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
  capsule,
  error::{BufferTooSmallDetail, TruncatedDetail},
  validate::{MessageKind, OutboundScan},
  varint::{self, VarintError},
};

/// RFC 9484 Extended CONNECT `:protocol` token (`"connect-ip"`).
pub const PROTOCOL: &str = "connect-ip";

/// RFC 9484 §4.3 Context ID for proxied IP packets (`0`).
pub const CONTEXT_ID_IP: u64 = 0;

/// RFC 9484 §4.7.1 `ADDRESS_ASSIGN` capsule type (`0x01`).
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;

/// RFC 9484 §4.7.2 `ADDRESS_REQUEST` capsule type (`0x02`).
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;

/// RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` capsule type (`0x03`).
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Maximum number of requested address records accepted in a single RFC 9484
/// §4.7.2 `ADDRESS_REQUEST` capsule (`64`). Bounds zero-allocation duplicate
/// `request_id` verification to a small constant number of record comparisons
/// across all feature tiers (including bare `no_std`).
///
/// If a peer sends an `ADDRESS_REQUEST` capsule with more than 64 records,
/// [`decode_address_request`] returns [`ConnectIpError::TooManyAddressRequests`]
/// and the driver must abort the tunnel stream.
pub const MAX_ADDRESS_REQUEST_RECORDS: usize = 64;

/// Errors returned by RFC 9484 `CONNECT-IP` validators and codecs.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectIpError {
  /// The request headers do not form a valid RFC 9484 `connect-ip` Extended
  /// CONNECT request.
  #[error("invalid connect-ip request headers")]
  InvalidRequest,
  /// The response headers do not form a valid 2xx `connect-ip` response.
  #[error("invalid connect-ip response headers")]
  InvalidResponse,
  /// A `capsule-protocol` header was duplicated or did not carry `?1`.
  #[error("invalid or unsupported Capsule-Protocol header")]
  InvalidCapsuleProtocol,
  /// An IP version byte was neither `4` nor `6` (RFC 9484 §4.7).
  #[error("invalid IP version {0} (expected 4 or 6)")]
  InvalidIpVersion(u8),
  /// An IP prefix length exceeded `32` (IPv4) or `128` (IPv6), or host bits
  /// past the prefix length were non-zero (RFC 9484 §4.7.1–§4.7.2).
  #[error("invalid IP prefix length or non-zero host bits")]
  InvalidPrefixLength,
  /// A `ROUTE_ADVERTISEMENT` range had mismatched IP address families or
  /// `start > end` (RFC 9484 §4.7.3).
  #[error("invalid IP address range")]
  InvalidAddressRange,
  /// An `ADDRESS_REQUEST` capsule contained a zero `request_id`
  /// (RFC 9484 §4.7.2 forbids `request_id == 0`).
  #[error("ADDRESS_REQUEST capsule request_id must be non-zero")]
  InvalidRequestId,
  /// An `ADDRESS_REQUEST` capsule reused a `request_id` across two records
  /// (RFC 9484 §4.7.2 forbids identifier reuse within a capsule).
  #[error("ADDRESS_REQUEST capsule reuses a request_id")]
  DuplicateRequestId,
  /// An `ADDRESS_REQUEST` capsule contained zero requested addresses
  /// (RFC 9484 §4.7.2 requires at least one).
  #[error("ADDRESS_REQUEST capsule must contain at least one requested address")]
  EmptyAddressRequest,
  /// An `ADDRESS_REQUEST` capsule exceeded [`MAX_ADDRESS_REQUEST_RECORDS`].
  #[error("ADDRESS_REQUEST capsule exceeds maximum supported record count")]
  TooManyAddressRequests,
  /// Input ended mid-varint or mid-capsule record.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// Output buffer was too small.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// A varint field was malformed or exceeded the 62-bit QUIC varint ceiling.
  #[error(transparent)]
  Varint(#[from] VarintError),
}

/// A decoded RFC 9484 §4.3 HTTP Datagram / `DATAGRAM` capsule payload carrying
/// its leading Context ID varint and borrowed IP packet bytes.
///
/// `Debug` prints the context ID and payload length, never raw IP packet bytes.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct IpPayload<'a> {
  context_id: u64,
  payload: &'a [u8],
}

impl fmt::Debug for IpPayload<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IpPayload")
      .field("context_id", &self.context_id)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl<'a> IpPayload<'a> {
  /// Constructs an `IpPayload` from a `context_id` and borrowed `payload`.
  #[inline(always)]
  pub const fn new(context_id: u64, payload: &'a [u8]) -> Self {
    Self {
      context_id,
      payload,
    }
  }

  /// The leading RFC 9484 §4.3 Context ID (`0` for standard IP packets).
  #[inline(always)]
  pub const fn context_id(&self) -> u64 {
    self.context_id
  }

  /// Returns `true` when `context_id == CONTEXT_ID_IP` (`0`).
  #[inline(always)]
  pub const fn is_ip_packet(&self) -> bool {
    self.context_id == CONTEXT_ID_IP
  }

  /// The IP packet bytes following the Context ID varint.
  #[inline(always)]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }
}

/// Validates an inbound RFC 9484 `connect-ip` Extended CONNECT request's header
/// pairs.
///
/// Per RFC 9297 §3.4, on input a `capsule-protocol` field that is false (`?0`),
/// repeated, or unparsable counts as absent; use
/// [`validate_outbound_connect_ip_request`] for the strict sender check. IP
/// proxies must also validate decoded URI template `target` and `ipproto`
/// variables per RFC 9484 §4.6 (Erratum 8444 `%2A`).
pub fn validate_connect_ip_request<'a, I>(headers: I) -> Result<(), ConnectIpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_ip_request_inner(headers, false)
}

/// Validates an outbound RFC 9484 `connect-ip` Extended CONNECT request's
/// header pairs, additionally requiring that any `capsule-protocol` header
/// appears at most once and parses as RFC 8941 Boolean `?1` (RFC 9297 §3.4).
pub fn validate_outbound_connect_ip_request<'a, I>(headers: I) -> Result<(), ConnectIpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_ip_request_inner(headers, true)
}

fn validate_connect_ip_request_inner<'a, I>(
  headers: I,
  strict_capsule_proto: bool,
) -> Result<(), ConnectIpError>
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
          return Err(ConnectIpError::InvalidCapsuleProtocol);
        }
        seen_capsule_proto = true;
        if capsule::parse_capsule_protocol(value.as_bytes()) != Ok(true) {
          return Err(ConnectIpError::InvalidCapsuleProtocol);
        }
      }
      _ => {}
    }
  }

  scan
    .finish(MessageKind::Request)
    .map_err(|_| ConnectIpError::InvalidRequest)?;
  if forbidden_capsule_hdr
    || !(is_connect && protocol_ok && scheme_ok && authority_ok && path_ok)
    || !capsule::host_matches_authority(authority, host, dup_host)
  {
    return Err(ConnectIpError::InvalidRequest);
  }
  Ok(())
}

/// Validates an inbound RFC 9484 `connect-ip` 2xx response's header pairs.
///
/// Per RFC 9297 §3.4, on input a false, repeated, or unparsable
/// `capsule-protocol` field counts as absent; use
/// [`validate_outbound_connect_ip_response`] for the strict sender check.
pub fn validate_connect_ip_response<'a, I>(headers: I) -> Result<(), ConnectIpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_ip_response_inner(headers, false)
}

/// Validates an outbound RFC 9484 `connect-ip` 2xx response's header pairs,
/// additionally requiring that any `capsule-protocol` header appears at most
/// once and parses as RFC 8941 Boolean `?1` (RFC 9297 §3.4).
pub fn validate_outbound_connect_ip_response<'a, I>(headers: I) -> Result<(), ConnectIpError>
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  validate_connect_ip_response_inner(headers, true)
}

fn validate_connect_ip_response_inner<'a, I>(
  headers: I,
  strict_capsule_proto: bool,
) -> Result<(), ConnectIpError>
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
          return Err(ConnectIpError::InvalidCapsuleProtocol);
        }
        seen_capsule_proto = true;
        if capsule::parse_capsule_protocol(value.as_bytes()) != Ok(true) {
          return Err(ConnectIpError::InvalidCapsuleProtocol);
        }
      }
      _ => {}
    }
  }

  scan
    .finish_outbound(MessageKind::Response, true, true)
    .map_err(|_| ConnectIpError::InvalidResponse)?;
  if forbidden_capsule_hdr || !status_2xx {
    return Err(ConnectIpError::InvalidResponse);
  }
  Ok(())
}

/// Decodes an RFC 9484 §4.3 HTTP Datagram / `DATAGRAM` capsule payload into its
/// leading Context ID varint and trailing IP packet bytes.
///
/// Panic-free leaf primitive link-checked in `tests/no_panic.rs`.
#[inline]
pub fn decode_ip_payload(input: &[u8]) -> Result<IpPayload<'_>, ConnectIpError> {
  let (width, context_id) = match varint::decode(input) {
    Ok(pair) => pair,
    Err(VarintError::Truncated(t)) => return Err(ConnectIpError::Truncated(t)),
    Err(e) => return Err(ConnectIpError::Varint(e)),
  };
  let payload = input.get(width..).unwrap_or(&[]);
  Ok(IpPayload {
    context_id,
    payload,
  })
}

/// Encodes an IP packet payload with RFC 9484 §4.3 Context ID `0` into `out`,
/// returning exact bytes written (`1 + payload.len()`).
#[inline]
pub fn encode_ip_payload(payload: &[u8], out: &mut [u8]) -> Result<usize, ConnectIpError> {
  encode_ip_context_payload(CONTEXT_ID_IP, payload, out)
}

/// Encodes a payload with an explicit RFC 9484 §4.3 `context_id` varint into
/// `out`, returning exact bytes written. Accepts exact-size buffers.
#[inline]
pub fn encode_ip_context_payload(
  context_id: u64,
  payload: &[u8],
  out: &mut [u8],
) -> Result<usize, ConnectIpError> {
  if context_id > varint::MAX {
    return Err(ConnectIpError::Varint(VarintError::TooLarge));
  }
  let id_len = varint::len_of(context_id);
  let total = id_len
    .checked_add(payload.len())
    .ok_or(ConnectIpError::Varint(VarintError::TooLarge))?;
  let out_len = out.len();
  if out_len < total {
    return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
      total, out_len,
    )));
  }
  let n = varint::encode(context_id, out)?;
  let dst = out
    .get_mut(n..total)
    .ok_or_else(|| ConnectIpError::Buffer(BufferTooSmallDetail::new(total, out_len)))?;
  dst.copy_from_slice(payload);
  Ok(total)
}

/// One RFC 9484 §4.7.1 `Assigned Address` record inside an `ADDRESS_ASSIGN`
/// (`0x01`) capsule.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct AssignedAddress {
  request_id: u64,
  ip: IpAddr,
  prefix_len: u8,
}

impl AssignedAddress {
  /// Constructs a validated [`AssignedAddress`].
  ///
  /// Enforces `request_id <= varint::MAX`, `prefix_len <= 32` (IPv4) or
  /// `<= 128` (IPv6), and that all host bits past `prefix_len` are zero per
  /// RFC 9484 §4.7.1.
  pub const fn new(request_id: u64, ip: IpAddr, prefix_len: u8) -> Result<Self, ConnectIpError> {
    if request_id > varint::MAX {
      return Err(ConnectIpError::Varint(VarintError::TooLarge));
    }
    if !valid_ip_prefix(ip, prefix_len) {
      return Err(ConnectIpError::InvalidPrefixLength);
    }
    Ok(Self {
      request_id,
      ip,
      prefix_len,
    })
  }

  /// The request ID correlating this assignment to a prior request (or `0` if
  /// unprompted).
  #[inline(always)]
  pub const fn request_id(&self) -> u64 {
    self.request_id
  }

  /// The assigned IP address or prefix base.
  #[inline(always)]
  pub const fn ip(&self) -> IpAddr {
    self.ip
  }

  /// The prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
  #[inline(always)]
  pub const fn prefix_len(&self) -> u8 {
    self.prefix_len
  }

  /// Returns `true` when this record signals an RFC 9484 §4.7.2 refusal of the
  /// corresponding address request: an all-zero address (`0.0.0.0/32` for IPv4
  /// or `::/128` for IPv6).
  #[inline(always)]
  pub const fn is_refusal(&self) -> bool {
    match self.ip {
      IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()) == 0 && self.prefix_len == 32,
      IpAddr::V6(v6) => u128::from_be_bytes(v6.octets()) == 0 && self.prefix_len == 128,
    }
  }

  /// Exact encoded byte length of this record on the wire.
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    let ip_bytes = match self.ip {
      IpAddr::V4(_) => 4,
      IpAddr::V6(_) => 16,
    };
    // varint(request_id) + 1(version) + ip_bytes + 1(prefix_len)
    varint::len_of(self.request_id)
      .saturating_add(ip_bytes)
      .saturating_add(2)
  }
}

/// One RFC 9484 §4.7.2 `Requested Address` record inside an `ADDRESS_REQUEST`
/// (`0x02`) capsule.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct RequestedAddress {
  request_id: u64,
  ip: IpAddr,
  prefix_len: u8,
}

impl RequestedAddress {
  /// Constructs a validated [`RequestedAddress`].
  ///
  /// Enforces `1 <= request_id <= varint::MAX` (RFC 9484 §4.7.2 forbids zero),
  /// `prefix_len <= 32` (IPv4) or `<= 128` (IPv6), and that all host bits past
  /// `prefix_len` are zero. An all-zeros IP address (`0.0.0.0` or `::`)
  /// requests any address of that family with the given prefix length.
  pub const fn new(request_id: u64, ip: IpAddr, prefix_len: u8) -> Result<Self, ConnectIpError> {
    if request_id == 0 {
      return Err(ConnectIpError::InvalidRequestId);
    }
    if request_id > varint::MAX {
      return Err(ConnectIpError::Varint(VarintError::TooLarge));
    }
    if !valid_ip_prefix(ip, prefix_len) {
      return Err(ConnectIpError::InvalidPrefixLength);
    }
    Ok(Self {
      request_id,
      ip,
      prefix_len,
    })
  }

  /// The client-chosen request ID.
  #[inline(always)]
  pub const fn request_id(&self) -> u64 {
    self.request_id
  }

  /// The requested IP address (or all-zeros for no preference).
  #[inline(always)]
  pub const fn ip(&self) -> IpAddr {
    self.ip
  }

  /// The requested prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
  #[inline(always)]
  pub const fn prefix_len(&self) -> u8 {
    self.prefix_len
  }

  /// Exact encoded byte length of this record on the wire.
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    let ip_bytes = match self.ip {
      IpAddr::V4(_) => 4,
      IpAddr::V6(_) => 16,
    };
    varint::len_of(self.request_id)
      .saturating_add(ip_bytes)
      .saturating_add(2)
  }
}

/// One RFC 9484 §4.7.3 `IP Address Range` record inside a `ROUTE_ADVERTISEMENT`
/// (`0x03`) capsule.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct IpAddressRange {
  start: IpAddr,
  end: IpAddr,
  ip_protocol: u8,
}

impl IpAddressRange {
  /// Constructs a validated [`IpAddressRange`].
  ///
  /// Enforces matching address families and `start <= end` per RFC 9484 §4.7.3.
  /// `ip_protocol` set to `0` matches all IP protocols.
  pub const fn new(start: IpAddr, end: IpAddr, ip_protocol: u8) -> Result<Self, ConnectIpError> {
    let valid = match (start, end) {
      (IpAddr::V4(a), IpAddr::V4(b)) => {
        u32::from_be_bytes(a.octets()) <= u32::from_be_bytes(b.octets())
      }
      (IpAddr::V6(a), IpAddr::V6(b)) => {
        u128::from_be_bytes(a.octets()) <= u128::from_be_bytes(b.octets())
      }
      _ => false,
    };
    if !valid {
      return Err(ConnectIpError::InvalidAddressRange);
    }
    Ok(Self {
      start,
      end,
      ip_protocol,
    })
  }

  /// Inclusive start IP address of the advertised route range.
  #[inline(always)]
  pub const fn start(&self) -> IpAddr {
    self.start
  }

  /// Inclusive end IP address of the advertised route range.
  #[inline(always)]
  pub const fn end(&self) -> IpAddr {
    self.end
  }

  /// IP protocol number (`0` matches any protocol).
  #[inline(always)]
  pub const fn ip_protocol(&self) -> u8 {
    self.ip_protocol
  }

  /// Exact encoded byte length of this record on the wire (`10` for IPv4, `34`
  /// for IPv6).
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    match self.start {
      IpAddr::V4(_) => 10,
      IpAddr::V6(_) => 34,
    }
  }
}

/// Checks `prefix_len <= max_bits` and that all host bits below `prefix_len`
/// are zero (RFC 9484 §4.7.1–§4.7.2).
const fn valid_ip_prefix(ip: IpAddr, prefix_len: u8) -> bool {
  match ip {
    IpAddr::V4(v4) => {
      if prefix_len > 32 {
        return false;
      }
      let bits = u32::from_be_bytes(v4.octets());
      if prefix_len == 0 {
        bits == 0
      } else if prefix_len == 32 {
        true
      } else {
        let host_bits = 32u32.saturating_sub(prefix_len as u32);
        let mask = 1u32.wrapping_shl(host_bits).wrapping_sub(1);
        (bits & mask) == 0
      }
    }
    IpAddr::V6(v6) => {
      if prefix_len > 128 {
        return false;
      }
      let bits = u128::from_be_bytes(v6.octets());
      if prefix_len == 0 {
        bits == 0
      } else if prefix_len == 128 {
        true
      } else {
        let host_bits = 128u32.saturating_sub(prefix_len as u32);
        let mask = 1u128.wrapping_shl(host_bits).wrapping_sub(1);
        (bits & mask) == 0
      }
    }
  }
}

/// Encodes one `(request_id, ip, prefix_len)` record into `out[at..]`.
fn encode_ip_prefix_record(
  request_id: u64,
  ip: IpAddr,
  prefix_len: u8,
  out: &mut [u8],
  at: usize,
) -> Result<usize, ConnectIpError> {
  let out_len = out.len();
  let id_len = varint::len_of(request_id);
  let ip_len = match ip {
    IpAddr::V4(_) => 4usize,
    IpAddr::V6(_) => 16usize,
  };
  let record_len = id_len
    .checked_add(ip_len)
    .and_then(|n| n.checked_add(2))
    .ok_or(ConnectIpError::Varint(VarintError::TooLarge))?;
  let end = at
    .checked_add(record_len)
    .ok_or(ConnectIpError::Varint(VarintError::TooLarge))?;
  let dst = out
    .get_mut(at..end)
    .ok_or_else(|| ConnectIpError::Buffer(BufferTooSmallDetail::new(end, out_len)))?;
  let n = varint::encode(request_id, dst)?;
  let ver_pos = n;
  let ip_start = ver_pos.saturating_add(1);
  let ip_end = ip_start.saturating_add(ip_len);
  let Some(ver_slot) = dst.get_mut(ver_pos) else {
    return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
      end, out_len,
    )));
  };
  *ver_slot = match ip {
    IpAddr::V4(_) => 4,
    IpAddr::V6(_) => 6,
  };
  let Some(ip_dst) = dst.get_mut(ip_start..ip_end) else {
    return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
      end, out_len,
    )));
  };
  match ip {
    IpAddr::V4(v4) => ip_dst.copy_from_slice(&v4.octets()),
    IpAddr::V6(v6) => ip_dst.copy_from_slice(&v6.octets()),
  }
  let Some(plen_slot) = dst.get_mut(ip_end) else {
    return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
      end, out_len,
    )));
  };
  *plen_slot = prefix_len;
  Ok(end)
}

/// Decodes one `(request_id, ip, prefix_len)` record from the front of `input`.
fn decode_ip_prefix_record(input: &[u8]) -> Result<(usize, u64, IpAddr, u8), ConnectIpError> {
  let (n, request_id) = match varint::decode(input) {
    Ok(pair) => pair,
    Err(VarintError::Truncated(t)) => return Err(ConnectIpError::Truncated(t)),
    Err(e) => return Err(ConnectIpError::Varint(e)),
  };
  let &version = input
    .get(n)
    .ok_or(ConnectIpError::Truncated(TruncatedDetail::new(1)))?;
  let ip_start = n.saturating_add(1);
  let (ip, ip_end) = match version {
    4 => {
      let end = ip_start.saturating_add(4);
      let raw = input.get(ip_start..end).ok_or_else(|| {
        ConnectIpError::Truncated(TruncatedDetail::new(end.saturating_sub(input.len())))
      })?;
      let [a, b, c, d] = *raw else {
        return Err(ConnectIpError::Truncated(TruncatedDetail::new(1)));
      };
      (IpAddr::V4(Ipv4Addr::new(a, b, c, d)), end)
    }
    6 => {
      let end = ip_start.saturating_add(16);
      let raw = input.get(ip_start..end).ok_or_else(|| {
        ConnectIpError::Truncated(TruncatedDetail::new(end.saturating_sub(input.len())))
      })?;
      let Ok(octets) = <[u8; 16]>::try_from(raw) else {
        return Err(ConnectIpError::Truncated(TruncatedDetail::new(1)));
      };
      (IpAddr::V6(Ipv6Addr::from(octets)), end)
    }
    other => return Err(ConnectIpError::InvalidIpVersion(other)),
  };
  let &prefix_len = input
    .get(ip_end)
    .ok_or(ConnectIpError::Truncated(TruncatedDetail::new(1)))?;
  if !valid_ip_prefix(ip, prefix_len) {
    return Err(ConnectIpError::InvalidPrefixLength);
  }
  Ok((ip_end.saturating_add(1), request_id, ip, prefix_len))
}

/// Encodes an RFC 9484 §4.7.1 `ADDRESS_ASSIGN` capsule payload (`0x01`) into
/// `out`, returning bytes written. Empty iterators encode a valid empty
/// `ADDRESS_ASSIGN` payload (`0` bytes).
pub fn encode_address_assign<I>(addresses: I, out: &mut [u8]) -> Result<usize, ConnectIpError>
where
  I: IntoIterator<Item = AssignedAddress>,
{
  let mut at = 0usize;
  for addr in addresses {
    at = encode_ip_prefix_record(addr.request_id, addr.ip, addr.prefix_len, out, at)?;
  }
  Ok(at)
}

/// Borrowing zero-allocation iterator over a pre-validated RFC 9484 §4.7.1
/// `ADDRESS_ASSIGN` capsule payload.
///
/// `Debug` prints payload length and cursor position only, never raw peer
/// address bytes.
#[derive(Clone)]
pub struct AddressAssignIter<'a> {
  payload: &'a [u8],
  pos: usize,
}

impl fmt::Debug for AddressAssignIter<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AddressAssignIter")
      .field("payload_len", &self.payload.len())
      .field("pos", &self.pos)
      .finish_non_exhaustive()
  }
}

/// Validates and decodes an entire RFC 9484 §4.7.1 `ADDRESS_ASSIGN` capsule
/// payload upfront, returning an infallible zero-allocation iterator of
/// [`AssignedAddress`] records so no record is yielded from a malformed capsule.
pub fn decode_address_assign(payload: &[u8]) -> Result<AddressAssignIter<'_>, ConnectIpError> {
  let mut pos = 0usize;
  while pos < payload.len() {
    let rest = payload.get(pos..).unwrap_or(&[]);
    let (consumed, _, _, _) = decode_ip_prefix_record(rest)?;
    pos = pos.saturating_add(consumed);
  }
  Ok(AddressAssignIter { payload, pos: 0 })
}

impl Iterator for AddressAssignIter<'_> {
  type Item = AssignedAddress;

  fn next(&mut self) -> Option<Self::Item> {
    if self.pos >= self.payload.len() {
      return None;
    }
    let rest = self.payload.get(self.pos..).unwrap_or(&[]);
    let (consumed, request_id, ip, prefix_len) = decode_ip_prefix_record(rest).ok()?;
    self.pos = self.pos.saturating_add(consumed);
    Some(AssignedAddress {
      request_id,
      ip,
      prefix_len,
    })
  }
}

/// Returns `true` when `target` already appears as the `request_id` of any
/// validated `(request_id, ip_version, ip, prefix_len)` record in `encoded`.
///
/// Zero-allocation scan over already-validated wire bytes so both
/// `encode_address_request` and `AddressRequestIter` reject duplicate request
/// identifiers on every feature tier (RFC 9484 §4.7.2).
fn contains_request_id(encoded: &[u8], target: u64) -> bool {
  let mut pos = 0usize;
  while pos < encoded.len() {
    let rest = encoded.get(pos..).unwrap_or(&[]);
    let Ok((n, id)) = varint::decode(rest) else {
      break;
    };
    if id == target {
      return true;
    }
    let ver_pos = pos.saturating_add(n);
    let Some(&ver) = encoded.get(ver_pos) else {
      break;
    };
    let tail_len = match ver {
      4 => 6usize,  // 1 version + 4 IPv4 + 1 prefix_len
      6 => 18usize, // 1 version + 16 IPv6 + 1 prefix_len
      _ => break,
    };
    pos = ver_pos.saturating_add(tail_len);
  }
  false
}

/// Encodes an RFC 9484 §4.7.2 `ADDRESS_REQUEST` capsule payload (`0x02`) into
/// `out`, returning bytes written.
///
/// Rejects empty iterators with [`ConnectIpError::EmptyAddressRequest`], zero
/// request IDs with [`ConnectIpError::InvalidRequestId`], duplicate request
/// IDs within the capsule with [`ConnectIpError::DuplicateRequestId`], and
/// capsules exceeding [`MAX_ADDRESS_REQUEST_RECORDS`] with
/// [`ConnectIpError::TooManyAddressRequests`] per RFC 9484 §4.7.2.
pub fn encode_address_request<I>(addresses: I, out: &mut [u8]) -> Result<usize, ConnectIpError>
where
  I: IntoIterator<Item = RequestedAddress>,
{
  let mut at = 0usize;
  let mut count = 0usize;
  for addr in addresses {
    if count >= MAX_ADDRESS_REQUEST_RECORDS {
      return Err(ConnectIpError::TooManyAddressRequests);
    }
    if addr.request_id == 0 {
      return Err(ConnectIpError::InvalidRequestId);
    }
    if contains_request_id(out.get(..at).unwrap_or(&[]), addr.request_id) {
      return Err(ConnectIpError::DuplicateRequestId);
    }
    count = count.saturating_add(1);
    at = encode_ip_prefix_record(addr.request_id, addr.ip, addr.prefix_len, out, at)?;
  }
  if count == 0 {
    return Err(ConnectIpError::EmptyAddressRequest);
  }
  Ok(at)
}

/// Borrowing zero-allocation iterator over a pre-validated RFC 9484 §4.7.2
/// `ADDRESS_REQUEST` capsule payload.
///
/// `Debug` prints payload length and cursor position only, never raw peer
/// address bytes.
#[derive(Clone)]
pub struct AddressRequestIter<'a> {
  payload: &'a [u8],
  pos: usize,
}

impl fmt::Debug for AddressRequestIter<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AddressRequestIter")
      .field("payload_len", &self.payload.len())
      .field("pos", &self.pos)
      .finish_non_exhaustive()
  }
}

/// Validates and decodes an entire RFC 9484 §4.7.2 `ADDRESS_REQUEST` capsule
/// payload upfront, returning an infallible zero-allocation iterator of
/// [`RequestedAddress`] records so no record is yielded from a malformed
/// capsule.
///
/// Rejects empty payloads with [`ConnectIpError::EmptyAddressRequest`], zero
/// request IDs with [`ConnectIpError::InvalidRequestId`], duplicate request
/// IDs within the capsule with [`ConnectIpError::DuplicateRequestId`], and
/// capsules exceeding [`MAX_ADDRESS_REQUEST_RECORDS`] (64) with
/// [`ConnectIpError::TooManyAddressRequests`] (upon which the driver must abort
/// the tunnel stream). The driver must also track Request ID uniqueness across
/// multiple `ADDRESS_REQUEST` capsules on the same tunnel stream per RFC 9484
/// §4.7.2.
pub fn decode_address_request(payload: &[u8]) -> Result<AddressRequestIter<'_>, ConnectIpError> {
  if payload.is_empty() {
    return Err(ConnectIpError::EmptyAddressRequest);
  }
  let mut pos = 0usize;
  let mut count = 0usize;
  while pos < payload.len() {
    if count >= MAX_ADDRESS_REQUEST_RECORDS {
      return Err(ConnectIpError::TooManyAddressRequests);
    }
    let rest = payload.get(pos..).unwrap_or(&[]);
    let (consumed, request_id, _, _) = decode_ip_prefix_record(rest)?;
    if request_id == 0 {
      return Err(ConnectIpError::InvalidRequestId);
    }
    if contains_request_id(payload.get(..pos).unwrap_or(&[]), request_id) {
      return Err(ConnectIpError::DuplicateRequestId);
    }
    count = count.saturating_add(1);
    pos = pos.saturating_add(consumed);
  }
  Ok(AddressRequestIter { payload, pos: 0 })
}

impl Iterator for AddressRequestIter<'_> {
  type Item = RequestedAddress;

  fn next(&mut self) -> Option<Self::Item> {
    if self.pos >= self.payload.len() {
      return None;
    }
    let rest = self.payload.get(self.pos..).unwrap_or(&[]);
    let (consumed, request_id, ip, prefix_len) = decode_ip_prefix_record(rest).ok()?;
    self.pos = self.pos.saturating_add(consumed);
    Some(RequestedAddress {
      request_id,
      ip,
      prefix_len,
    })
  }
}

/// Enforces RFC 9484 §4.7.3 strict ordering between consecutive ranges:
/// ascending IP version (`4 <= 6`), then ascending `ip_protocol`, then strict
/// address separation (`prev.end < cur.start`) within the same family and
/// protocol.
const fn range_follows_strictly(prev: IpAddressRange, cur: IpAddressRange) -> bool {
  match (prev.end, cur.start) {
    (IpAddr::V4(_), IpAddr::V6(_)) => true,
    (IpAddr::V6(_), IpAddr::V4(_)) => false,
    (IpAddr::V4(pe), IpAddr::V4(cs)) => {
      if prev.ip_protocol < cur.ip_protocol {
        true
      } else if prev.ip_protocol > cur.ip_protocol {
        false
      } else {
        u32::from_be_bytes(pe.octets()) < u32::from_be_bytes(cs.octets())
      }
    }
    (IpAddr::V6(pe), IpAddr::V6(cs)) => {
      if prev.ip_protocol < cur.ip_protocol {
        true
      } else if prev.ip_protocol > cur.ip_protocol {
        false
      } else {
        u128::from_be_bytes(pe.octets()) < u128::from_be_bytes(cs.octets())
      }
    }
  }
}

/// Checks whether IPv4 range `[s, e]` overlaps any already-encoded sorted,
/// disjoint IPv4 wildcard (`ip_protocol == 0`) range in `encoded_wc` (`count`
/// fixed `10`-byte records) in `O(log count)` time.
fn overlaps_v4_wildcard(encoded_wc: &[u8], count: usize, s: u32, e: u32) -> bool {
  let mut lo = 0usize;
  let mut hi = count;
  while lo < hi {
    let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
    let pos = mid.saturating_mul(10);
    let Some(we) = encoded_wc
      .get(pos.saturating_add(5)..pos.saturating_add(9))
      .and_then(|b| <[u8; 4]>::try_from(b).ok())
      .map(u32::from_be_bytes)
    else {
      return false;
    };
    if we < s {
      lo = mid.saturating_add(1);
    } else {
      hi = mid;
    }
  }
  if lo >= count {
    return false;
  }
  let pos = lo.saturating_mul(10);
  let Some(ws) = encoded_wc
    .get(pos.saturating_add(1)..pos.saturating_add(5))
    .and_then(|b| <[u8; 4]>::try_from(b).ok())
    .map(u32::from_be_bytes)
  else {
    return false;
  };
  ws <= e
}

/// Checks whether IPv6 range `[s, e]` overlaps any already-encoded sorted,
/// disjoint IPv6 wildcard (`ip_protocol == 0`) range in `encoded_wc` (`count`
/// fixed `34`-byte records) in `O(log count)` time.
fn overlaps_v6_wildcard(encoded_wc: &[u8], count: usize, s: u128, e: u128) -> bool {
  let mut lo = 0usize;
  let mut hi = count;
  while lo < hi {
    let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
    let pos = mid.saturating_mul(34);
    let Some(we) = encoded_wc
      .get(pos.saturating_add(17)..pos.saturating_add(33))
      .and_then(|b| <[u8; 16]>::try_from(b).ok())
      .map(u128::from_be_bytes)
    else {
      return false;
    };
    if we < s {
      lo = mid.saturating_add(1);
    } else {
      hi = mid;
    }
  }
  if lo >= count {
    return false;
  }
  let pos = lo.saturating_mul(34);
  let Some(ws) = encoded_wc
    .get(pos.saturating_add(1)..pos.saturating_add(17))
    .and_then(|b| <[u8; 16]>::try_from(b).ok())
    .map(u128::from_be_bytes)
  else {
    return false;
  };
  ws <= e
}

/// Encodes an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` capsule payload (`0x03`)
/// into `out`, returning bytes written.
///
/// Enforces ascending `(ip_version, ip_protocol)` ordering, strict address
/// separation (`prev.end < cur.start`) within each group, and rejects
/// outbound overlaps between wildcard (`ip_protocol == 0`) and specific
/// protocols of the same address family in `O(log N)` per range.
pub fn encode_route_advertisement<I>(ranges: I, out: &mut [u8]) -> Result<usize, ConnectIpError>
where
  I: IntoIterator<Item = IpAddressRange>,
{
  let mut at = 0usize;
  let out_len = out.len();
  let mut prev: Option<IpAddressRange> = None;
  let mut v4_wc_end = 0usize;
  let mut v4_wc_count = 0usize;
  let mut v6_wc_start: Option<usize> = None;
  let mut v6_wc_end = 0usize;
  let mut v6_wc_count = 0usize;
  for range in ranges {
    if let Some(p) = prev
      && !range_follows_strictly(p, range)
    {
      return Err(ConnectIpError::InvalidAddressRange);
    }
    match (range.start, range.end) {
      (IpAddr::V4(s), IpAddr::V4(e)) => {
        if range.ip_protocol != 0 && v4_wc_count > 0 {
          let wc = out.get(..v4_wc_end).unwrap_or(&[]);
          if overlaps_v4_wildcard(
            wc,
            v4_wc_count,
            u32::from_be_bytes(s.octets()),
            u32::from_be_bytes(e.octets()),
          ) {
            return Err(ConnectIpError::InvalidAddressRange);
          }
        }
      }
      (IpAddr::V6(s), IpAddr::V6(e)) => {
        if range.ip_protocol != 0
          && v6_wc_count > 0
          && let Some(start) = v6_wc_start
        {
          let wc = out.get(start..v6_wc_end).unwrap_or(&[]);
          if overlaps_v6_wildcard(
            wc,
            v6_wc_count,
            u128::from_be_bytes(s.octets()),
            u128::from_be_bytes(e.octets()),
          ) {
            return Err(ConnectIpError::InvalidAddressRange);
          }
        }
      }
      _ => return Err(ConnectIpError::InvalidAddressRange),
    }
    let rec_len = range.encoded_len();
    let end = at
      .checked_add(rec_len)
      .ok_or(ConnectIpError::Varint(VarintError::TooLarge))?;
    let dst = out
      .get_mut(at..end)
      .ok_or_else(|| ConnectIpError::Buffer(BufferTooSmallDetail::new(end, out_len)))?;
    match (range.start, range.end) {
      (IpAddr::V4(s), IpAddr::V4(e)) => {
        let Some(ver) = dst.get_mut(0) else {
          return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
            end, out_len,
          )));
        };
        *ver = 4;
        if let Some(slot) = dst.get_mut(1..5) {
          slot.copy_from_slice(&s.octets());
        }
        if let Some(slot) = dst.get_mut(5..9) {
          slot.copy_from_slice(&e.octets());
        }
        if let Some(proto) = dst.get_mut(9) {
          *proto = range.ip_protocol;
        }
        if range.ip_protocol == 0 {
          v4_wc_end = end;
          v4_wc_count = v4_wc_count.saturating_add(1);
        }
      }
      (IpAddr::V6(s), IpAddr::V6(e)) => {
        let Some(ver) = dst.get_mut(0) else {
          return Err(ConnectIpError::Buffer(BufferTooSmallDetail::new(
            end, out_len,
          )));
        };
        *ver = 6;
        if let Some(slot) = dst.get_mut(1..17) {
          slot.copy_from_slice(&s.octets());
        }
        if let Some(slot) = dst.get_mut(17..33) {
          slot.copy_from_slice(&e.octets());
        }
        if let Some(proto) = dst.get_mut(33) {
          *proto = range.ip_protocol;
        }
        if range.ip_protocol == 0 {
          v6_wc_start.get_or_insert(at);
          v6_wc_end = end;
          v6_wc_count = v6_wc_count.saturating_add(1);
        }
      }
      _ => return Err(ConnectIpError::InvalidAddressRange),
    }
    prev = Some(range);
    at = end;
  }
  Ok(at)
}

/// Decodes one `ROUTE_ADVERTISEMENT` range record from the front of `rest`.
fn decode_route_record(rest: &[u8]) -> Result<(usize, IpAddressRange), ConnectIpError> {
  let &version = rest
    .first()
    .ok_or(ConnectIpError::Truncated(TruncatedDetail::new(1)))?;
  match version {
    4 => {
      if rest.len() < 10 {
        Err(ConnectIpError::Truncated(TruncatedDetail::new(
          10usize.saturating_sub(rest.len()),
        )))
      } else {
        let s_bytes = rest.get(1..5).unwrap_or(&[]);
        let e_bytes = rest.get(5..9).unwrap_or(&[]);
        let proto = rest.get(9).copied().unwrap_or(0);
        match (<[u8; 4]>::try_from(s_bytes), <[u8; 4]>::try_from(e_bytes)) {
          (Ok(s), Ok(e)) => IpAddressRange::new(
            IpAddr::V4(Ipv4Addr::from(s)),
            IpAddr::V4(Ipv4Addr::from(e)),
            proto,
          )
          .map(|r| (10usize, r)),
          _ => Err(ConnectIpError::Truncated(TruncatedDetail::new(1))),
        }
      }
    }
    6 => {
      if rest.len() < 34 {
        Err(ConnectIpError::Truncated(TruncatedDetail::new(
          34usize.saturating_sub(rest.len()),
        )))
      } else {
        let s_bytes = rest.get(1..17).unwrap_or(&[]);
        let e_bytes = rest.get(17..33).unwrap_or(&[]);
        let proto = rest.get(33).copied().unwrap_or(0);
        match (<[u8; 16]>::try_from(s_bytes), <[u8; 16]>::try_from(e_bytes)) {
          (Ok(s), Ok(e)) => IpAddressRange::new(
            IpAddr::V6(Ipv6Addr::from(s)),
            IpAddr::V6(Ipv6Addr::from(e)),
            proto,
          )
          .map(|r| (34usize, r)),
          _ => Err(ConnectIpError::Truncated(TruncatedDetail::new(1))),
        }
      }
    }
    other => Err(ConnectIpError::InvalidIpVersion(other)),
  }
}

/// Borrowing zero-allocation iterator over a pre-validated RFC 9484 §4.7.3
/// `ROUTE_ADVERTISEMENT` capsule payload.
///
/// `Debug` prints payload length and cursor position only, never raw peer
/// route bytes.
#[derive(Clone)]
pub struct RouteAdvertisementIter<'a> {
  payload: &'a [u8],
  pos: usize,
}

impl fmt::Debug for RouteAdvertisementIter<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RouteAdvertisementIter")
      .field("payload_len", &self.payload.len())
      .field("pos", &self.pos)
      .finish_non_exhaustive()
  }
}

/// Validates and decodes an entire RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT`
/// capsule payload upfront, returning an infallible zero-allocation iterator of
/// [`IpAddressRange`] records so no route is installed from a malformed capsule.
pub fn decode_route_advertisement(
  payload: &[u8],
) -> Result<RouteAdvertisementIter<'_>, ConnectIpError> {
  let mut pos = 0usize;
  let mut prev: Option<IpAddressRange> = None;
  let mut v4_wc_end = 0usize;
  let mut v4_wc_count = 0usize;
  let mut v6_wc_start: Option<usize> = None;
  let mut v6_wc_end = 0usize;
  let mut v6_wc_count = 0usize;
  while pos < payload.len() {
    let rest = payload.get(pos..).unwrap_or(&[]);
    let (consumed, range) = decode_route_record(rest)?;
    if let Some(p) = prev
      && !range_follows_strictly(p, range)
    {
      return Err(ConnectIpError::InvalidAddressRange);
    }
    let next_pos = pos.saturating_add(consumed);
    match (range.start, range.end) {
      (IpAddr::V4(s), IpAddr::V4(e)) => {
        if range.ip_protocol == 0 {
          v4_wc_end = next_pos;
          v4_wc_count = v4_wc_count.saturating_add(1);
        } else if v4_wc_count > 0 {
          let wc = payload.get(..v4_wc_end).unwrap_or(&[]);
          if overlaps_v4_wildcard(
            wc,
            v4_wc_count,
            u32::from_be_bytes(s.octets()),
            u32::from_be_bytes(e.octets()),
          ) {
            return Err(ConnectIpError::InvalidAddressRange);
          }
        }
      }
      (IpAddr::V6(s), IpAddr::V6(e)) => {
        if range.ip_protocol == 0 {
          v6_wc_start.get_or_insert(pos);
          v6_wc_end = next_pos;
          v6_wc_count = v6_wc_count.saturating_add(1);
        } else if v6_wc_count > 0
          && let Some(start) = v6_wc_start
        {
          let wc = payload.get(start..v6_wc_end).unwrap_or(&[]);
          if overlaps_v6_wildcard(
            wc,
            v6_wc_count,
            u128::from_be_bytes(s.octets()),
            u128::from_be_bytes(e.octets()),
          ) {
            return Err(ConnectIpError::InvalidAddressRange);
          }
        }
      }
      _ => return Err(ConnectIpError::InvalidAddressRange),
    }
    prev = Some(range);
    pos = next_pos;
  }
  Ok(RouteAdvertisementIter { payload, pos: 0 })
}

impl Iterator for RouteAdvertisementIter<'_> {
  type Item = IpAddressRange;

  fn next(&mut self) -> Option<Self::Item> {
    if self.pos >= self.payload.len() {
      return None;
    }
    let rest = self.payload.get(self.pos..).unwrap_or(&[]);
    let (consumed, range) = decode_route_record(rest).ok()?;
    self.pos = self.pos.saturating_add(consumed);
    Some(range)
  }
}

#[cfg(test)]
mod tests;
