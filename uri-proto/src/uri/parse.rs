//! RFC 3986 URI, URI-reference, and authority parsers.

use crate::{
  class::{ALPHA, DIGIT, HEX, PATH, QUERY, REG_NAME, SCHEME, SEG_NC, USERINFO, class, run, scan},
  error::{UriError, UriErrorKind},
  uri::{
    Authority, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
    HostKind, UriRef,
  },
};

use super::ip::{is_ipv4, parse_ip_literal};

pub(crate) struct ParsedAuthority {
  pub(crate) userinfo_at: usize,
  pub(crate) has_userinfo: bool,
  pub(crate) host_start: usize,
  pub(crate) host_end: usize,
  pub(crate) host_kind: HostKind,
  pub(crate) port_colon: usize,
  pub(crate) has_port: bool,
  pub(crate) auth_end: usize,
}

#[inline]
fn is_auth_end(bytes: &[u8], i: usize, stop_at_delims: bool) -> bool {
  match bytes.get(i) {
    None => true,
    Some(b'/' | b'?' | b'#') => stop_at_delims,
    Some(_) => false,
  }
}

/// Error-path lookahead for `@` before `/`, `?`, `#`, or end of input.
fn at_ahead_in_authority(bytes: &[u8], mut i: usize) -> bool {
  while let Some(&b) = bytes.get(i) {
    match b {
      b'@' => return true,
      b'/' | b'?' | b'#' => return false,
      _ => i = i.saturating_add(1),
    }
  }
  false
}

/// Parses an already-bounded host (`host_start..host_end`) and optional `:port`
/// through to the authority's end.
fn finish_host_and_port(
  bytes: &[u8],
  userinfo_at: usize,
  has_userinfo: bool,
  host_start: usize,
  host_end: usize,
  host_kind: HostKind,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, UriError> {
  if is_auth_end(bytes, host_end, stop_at_delims) {
    return Ok(ParsedAuthority {
      userinfo_at,
      has_userinfo,
      host_start,
      host_end,
      host_kind,
      port_colon: 0,
      has_port: false,
      auth_end: host_end,
    });
  }
  if bytes.get(host_end) == Some(&b':') {
    let port_start = host_end.saturating_add(1);
    let port_end = scan(bytes, port_start, DIGIT);
    if is_auth_end(bytes, port_end, stop_at_delims) {
      return Ok(ParsedAuthority {
        userinfo_at,
        has_userinfo,
        host_start,
        host_end,
        host_kind,
        port_colon: host_end,
        has_port: true,
        auth_end: port_end,
      });
    }
    return Err(UriError::new(UriErrorKind::Port, port_end));
  }
  Err(UriError::new(UriErrorKind::Host, host_end))
}

/// Parses `[...]` plus optional `:port` starting at `[` (`host_start`).
fn parse_ip_host_and_port(
  bytes: &[u8],
  userinfo_at: usize,
  has_userinfo: bool,
  host_start: usize,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, UriError> {
  let (host_kind, close_bracket) = parse_ip_literal(bytes, host_start)?;
  finish_host_and_port(
    bytes,
    userinfo_at,
    has_userinfo,
    host_start,
    close_bracket.saturating_add(1),
    host_kind,
    stop_at_delims,
  )
}

/// One-pass RFC 3986 §3.2 authority parser shared by `UriRef`, `Uri`,
/// `Authority`, and `validate::host_port`.
pub(crate) fn parse_authority_inner(
  bytes: &[u8],
  start: usize,
  allow_userinfo: bool,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, UriError> {
  if bytes.get(start) == Some(&b'[') {
    return parse_ip_host_and_port(bytes, 0, false, start, stop_at_delims);
  }

  let mut i = start;
  let mut first_colon: Option<usize> = None;
  let mut first_non_digit_after_colon: Option<usize> = None;
  let mut first_pct_after_colon: Option<usize> = None;
  let mut maybe_ipv4 = true;

  while let Some(&b) = bytes.get(i) {
    let c = class(b);
    if (c & USERINFO) != 0 {
      if b == b':' {
        if first_colon.is_none() {
          first_colon = Some(i);
        } else if first_non_digit_after_colon.is_none() {
          first_non_digit_after_colon = Some(i);
        }
      } else if first_colon.is_some() {
        if (c & DIGIT) == 0 && first_non_digit_after_colon.is_none() {
          first_non_digit_after_colon = Some(i);
        }
      } else if (c & DIGIT) == 0 && b != b'.' {
        maybe_ipv4 = false;
      }
      i = i.saturating_add(1);
    } else if b == b'%' {
      if first_colon.is_some() && !allow_userinfo {
        return Err(UriError::new(
          UriErrorKind::Port,
          first_non_digit_after_colon.unwrap_or(i),
        ));
      }
      let valid_triplet = bytes
        .get(i.saturating_add(1))
        .is_some_and(|&h1| (class(h1) & HEX) != 0)
        && bytes
          .get(i.saturating_add(2))
          .is_some_and(|&h2| (class(h2) & HEX) != 0);
      if !valid_triplet {
        if first_colon.is_some() && !at_ahead_in_authority(bytes, i) {
          return Err(UriError::new(
            UriErrorKind::Port,
            first_non_digit_after_colon.unwrap_or(i),
          ));
        }
        return Err(UriError::new(UriErrorKind::Percent, i));
      }
      if first_colon.is_some() {
        if first_non_digit_after_colon.is_none() {
          first_non_digit_after_colon = Some(i);
        }
        if first_pct_after_colon.is_none() {
          first_pct_after_colon = Some(i);
        }
      } else {
        maybe_ipv4 = false;
      }
      i = i.saturating_add(3);
    } else {
      break;
    }
  }

  if allow_userinfo && bytes.get(i) == Some(&b'@') {
    let userinfo_at = i;
    let host_start = i.saturating_add(1);
    if bytes.get(host_start) == Some(&b'[') {
      return parse_ip_host_and_port(bytes, userinfo_at, true, host_start, stop_at_delims);
    }
    let host_end =
      run(bytes, host_start, REG_NAME).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
    let host_slice = bytes.get(host_start..host_end).unwrap_or_default();
    let host_kind = if is_ipv4(host_slice) {
      HostKind::Ipv4
    } else {
      HostKind::RegName
    };
    return finish_host_and_port(
      bytes,
      userinfo_at,
      true,
      host_start,
      host_end,
      host_kind,
      stop_at_delims,
    );
  }

  if is_auth_end(bytes, i, stop_at_delims) {
    if let Some(bad) = first_non_digit_after_colon {
      return Err(UriError::new(UriErrorKind::Port, bad));
    }
    let (host_end, port_colon, has_port) = match first_colon {
      Some(colon) => (colon, colon, true),
      None => (i, 0, false),
    };
    let host_kind = if maybe_ipv4 && is_ipv4(bytes.get(start..host_end).unwrap_or_default()) {
      HostKind::Ipv4
    } else {
      HostKind::RegName
    };
    return Ok(ParsedAuthority {
      userinfo_at: 0,
      has_userinfo: false,
      host_start: start,
      host_end,
      host_kind,
      port_colon,
      has_port,
      auth_end: i,
    });
  }

  if allow_userinfo && at_ahead_in_authority(bytes, i) {
    return Err(UriError::new(UriErrorKind::Userinfo, i));
  }
  if first_colon.is_some() {
    let at = if first_pct_after_colon.is_some() {
      first_non_digit_after_colon.unwrap_or(i)
    } else {
      i
    };
    return Err(UriError::new(UriErrorKind::Port, at));
  }
  Err(UriError::new(UriErrorKind::Host, i))
}

pub(crate) fn parse_authority(input: &str) -> Result<Authority<'_>, UriError> {
  let parsed = parse_authority_inner(input.as_bytes(), 0, true, false)?;
  Ok(Authority {
    input,
    userinfo_at: parsed.userinfo_at,
    port_colon: parsed.port_colon,
    has_userinfo: parsed.has_userinfo,
    has_port: parsed.has_port,
    host_kind: parsed.host_kind,
  })
}

pub(crate) fn parse_uri_ref(input: &str, require_scheme: bool) -> Result<UriRef<'_>, UriError> {
  let bytes = input.as_bytes();
  let mut flags: u8 = 0;
  let mut scheme_end: usize = 0;
  let mut pos: usize = 0;
  let mut first_seg_start: usize = 0;

  match bytes.first().copied() {
    Some(b0) if (class(b0) & ALPHA) != 0 => {
      let end = scan(bytes, 1, SCHEME);
      if bytes.get(end) == Some(&b':') {
        flags |= FLAG_SCHEME;
        scheme_end = end;
        pos = end.saturating_add(1);
      } else if require_scheme {
        return Err(UriError::new(UriErrorKind::Scheme, end));
      } else {
        first_seg_start = end;
      }
    }
    _ if require_scheme => return Err(UriError::new(UriErrorKind::Scheme, 0)),
    _ => {}
  }

  let mut authority_end: usize = 0;
  let mut userinfo_at: usize = 0;
  let mut port_colon: usize = 0;
  let mut host_kind = HostKind::RegName;
  let path_start: usize;

  if bytes.get(pos) == Some(&b'/') && bytes.get(pos.saturating_add(1)) == Some(&b'/') {
    let auth_start = pos.saturating_add(2);
    let parsed = parse_authority_inner(bytes, auth_start, true, true)?;
    flags |= FLAG_AUTHORITY;
    if parsed.has_userinfo {
      flags |= FLAG_USERINFO;
    }
    if parsed.has_port {
      flags |= FLAG_PORT;
    }
    authority_end = parsed.auth_end;
    userinfo_at = parsed.userinfo_at;
    port_colon = parsed.port_colon;
    host_kind = parsed.host_kind;
    path_start = parsed.auth_end;
  } else {
    path_start = pos;
  }

  let mut path_cursor = path_start;
  if (flags & (FLAG_SCHEME | FLAG_AUTHORITY)) == 0
    && let Some(&b) = bytes.get(path_cursor)
    && b != b'/'
    && b != b'?'
    && b != b'#'
  {
    // Every `SCHEME` byte is a `SEG_NC` byte, so `0..first_seg_start` is
    // already valid `segment-nz-nc` without `:`.
    let resume = if first_seg_start > path_cursor {
      first_seg_start
    } else {
      path_cursor
    };
    let seg_end =
      run(bytes, resume, SEG_NC).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
    if bytes.get(seg_end) == Some(&b':') {
      return Err(UriError::new(UriErrorKind::ColonInFirstSegment, seg_end));
    }
    path_cursor = seg_end;
  }

  let path_end =
    run(bytes, path_cursor, PATH).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
  let mut query_end = path_end;

  match bytes.get(path_end) {
    None => {}
    Some(&b'?') => {
      flags |= FLAG_QUERY;
      let q_start = path_end.saturating_add(1);
      query_end =
        run(bytes, q_start, QUERY).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
      match bytes.get(query_end) {
        None => {}
        Some(&b'#') => {
          flags |= FLAG_FRAGMENT;
          let f_start = query_end.saturating_add(1);
          let f_end =
            run(bytes, f_start, QUERY).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
          if f_end < bytes.len() {
            return Err(UriError::new(UriErrorKind::Fragment, f_end));
          }
        }
        Some(_) => return Err(UriError::new(UriErrorKind::Query, query_end)),
      }
    }
    Some(&b'#') => {
      flags |= FLAG_FRAGMENT;
      let f_start = path_end.saturating_add(1);
      let f_end =
        run(bytes, f_start, QUERY).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
      if f_end < bytes.len() {
        return Err(UriError::new(UriErrorKind::Fragment, f_end));
      }
    }
    Some(_) => return Err(UriError::new(UriErrorKind::Path, path_end)),
  }

  Ok(UriRef {
    input,
    scheme_end,
    authority_end,
    userinfo_at,
    port_colon,
    path_end,
    query_end,
    flags,
    host_kind,
  })
}

/// Validates RFC 3986 §3.4 `query` bytes starting at `start` (refuses `#`).
pub(crate) fn validate_query_from(bytes: &[u8], start: usize) -> Result<(), UriError> {
  let end = run(bytes, start, QUERY).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
  if end < bytes.len() {
    return Err(UriError::new(UriErrorKind::Query, end));
  }
  Ok(())
}
