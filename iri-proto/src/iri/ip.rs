//! RFC 3986 §3.2.2 / RFC 3987 §2.2 IP-literal (`IPv6address` and `IPvFuture`)
//! and `IPv4address` recognizers.
//!
//! Per RFC 3987 §2.2: "This syntax does not support IPv6 scoped addressing zone
//! identifiers."

use crate::{
  class::{DIGIT, HEX, USERINFO, class, scan},
  error::{IriError, IriErrorKind},
  iri::HostKind,
};

/// Parses an RFC 3986 §3.2.2 `IP-literal` starting at its opening `[`.
///
/// On success returns the `HostKind` (`Ipv6` or `IpvFuture`) and the byte
/// index of the closing `]`. On any failure, reports `IpLiteral` at `open`.
pub(crate) fn parse_ip_literal(bytes: &[u8], open: usize) -> Result<(HostKind, usize), IriError> {
  let err = IriError::new(IriErrorKind::IpLiteral, open);
  let start = open.saturating_add(1);
  if matches!(bytes.get(start), Some(b'v' | b'V')) {
    return parse_ipv_future(bytes, start, err);
  }
  parse_ipv6(bytes, start, err)
}

/// Parses RFC 3986 §3.2.2 `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
fn parse_ipv_future(
  bytes: &[u8],
  v_pos: usize,
  err: IriError,
) -> Result<(HostKind, usize), IriError> {
  let ver_start = v_pos.saturating_add(1);
  let ver_end = scan(bytes, ver_start, HEX);
  if ver_end == ver_start || bytes.get(ver_end) != Some(&b'.') {
    return Err(err);
  }
  let tail_start = ver_end.saturating_add(1);
  let tail_end = scan(bytes, tail_start, USERINFO);
  if tail_end == tail_start || bytes.get(tail_end) != Some(&b']') {
    return Err(err);
  }
  Ok((HostKind::IpvFuture, tail_end))
}

/// Parses RFC 3986 §3.2.2 `IPv6address` starting immediately after `[`.
fn parse_ipv6(bytes: &[u8], start: usize, err: IriError) -> Result<(HostKind, usize), IriError> {
  let mut groups: u8 = 0;
  let mut compressed = false;
  let mut i = start;

  if bytes.get(i) == Some(&b':') {
    if bytes.get(i.saturating_add(1)) != Some(&b':') {
      return Err(err);
    }
    compressed = true;
    i = i.saturating_add(2);
    if bytes.get(i) == Some(&b']') {
      return Ok((HostKind::Ipv6, i));
    }
  }

  loop {
    let p = i;
    let mut hex_len: u8 = 0;
    while hex_len < 4 {
      let Some(&b) = bytes.get(i) else {
        return Err(err);
      };
      if (class(b) & HEX) == 0 {
        break;
      }
      i = i.saturating_add(1);
      hex_len = hex_len.saturating_add(1);
    }
    if hex_len == 0 {
      return Err(err);
    }
    match bytes.get(i) {
      Some(&b'.') => {
        let v4_end = scan_ipv4(bytes, p).ok_or(err)?;
        if bytes.get(v4_end) != Some(&b']') {
          return Err(err);
        }
        groups = groups.saturating_add(2);
        i = v4_end;
        break;
      }
      Some(&b':') => {
        groups = groups.saturating_add(1);
        // Work bound only; the final count is the rule.
        if groups >= 8 {
          return Err(err);
        }
        if bytes.get(i.saturating_add(1)) == Some(&b':') {
          if compressed {
            return Err(err);
          }
          compressed = true;
          i = i.saturating_add(2);
          if bytes.get(i) == Some(&b']') {
            break;
          }
        } else {
          i = i.saturating_add(1);
        }
      }
      Some(&b']') => {
        groups = groups.saturating_add(1);
        break;
      }
      _ => return Err(err),
    }
  }

  let valid = if compressed { groups <= 7 } else { groups == 8 };
  if valid {
    Ok((HostKind::Ipv6, i))
  } else {
    Err(err)
  }
}

/// Scans one RFC 3986 §3.2.2 `dec-octet` (0..=255, no leading zeros) at `i`.
fn scan_dec_octet(bytes: &[u8], i: usize) -> Option<usize> {
  let &d0 = bytes.get(i)?;
  if (class(d0) & DIGIT) == 0 {
    return None;
  }
  if d0 == b'0' {
    return Some(i.saturating_add(1));
  }
  let i1 = i.saturating_add(1);
  let Some(&d1) = bytes.get(i1) else {
    return Some(i1);
  };
  if (class(d1) & DIGIT) == 0 {
    return Some(i1);
  }
  let i2 = i.saturating_add(2);
  let Some(&d2) = bytes.get(i2) else {
    return Some(i2);
  };
  if (class(d2) & DIGIT) == 0 {
    return Some(i2);
  }
  let val = u16::from(d0.saturating_sub(b'0'))
    .saturating_mul(100)
    .saturating_add(u16::from(d1.saturating_sub(b'0')).saturating_mul(10))
    .saturating_add(u16::from(d2.saturating_sub(b'0')));
  if val > 255 {
    return None;
  }
  Some(i.saturating_add(3))
}

/// Scans `IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet` at `i`.
fn scan_ipv4(bytes: &[u8], mut i: usize) -> Option<usize> {
  let mut octet: u8 = 0;
  loop {
    i = scan_dec_octet(bytes, i)?;
    if octet == 3 {
      return Some(i);
    }
    if bytes.get(i) != Some(&b'.') {
      return None;
    }
    i = i.saturating_add(1);
    octet = octet.saturating_add(1);
  }
}

/// Whether the entire `bytes` slice matches RFC 3986 §3.2.2 `IPv4address`.
#[inline]
pub(crate) fn is_ipv4(bytes: &[u8]) -> bool {
  bytes.len() <= 15 && scan_ipv4(bytes, 0) == Some(bytes.len())
}
