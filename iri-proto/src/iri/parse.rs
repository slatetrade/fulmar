//! Single-pass RFC 3987 §2.2 IRI, IRI-reference, and authority parsers.

use crate::{
  class::{
    ALPHA, DIGIT, HEX, PATH, QUERY, REG_NAME, SCHEME, SEG_NC, USERINFO, class, decode_str_char,
    is_iprivate, is_ucschar, scan,
  },
  error::{IriError, IriErrorKind},
  iri::{
    FLAG_ASCII, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
    HostKind, IriAuthority, IriRef,
  },
};

use super::ip::{is_ipv4, parse_ip_literal};

/// How [`parse_iri_ref`] treats a leading `scheme ":"`.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum SchemeMode {
  /// Accept both `IRI` and `irelative-ref` (`IRI-reference`).
  Optional,
  /// Require a scheme (`IRI`, `absolute-IRI`).
  Required,
  /// Forbid a scheme (`irelative-ref`).
  Forbidden,
}

pub(crate) struct ParsedAuthority {
  pub(crate) userinfo_at: usize,
  pub(crate) has_userinfo: bool,
  pub(crate) host_start: usize,
  pub(crate) host_end: usize,
  pub(crate) host_kind: HostKind,
  pub(crate) port_colon: usize,
  pub(crate) has_port: bool,
  pub(crate) auth_end: usize,
  pub(crate) is_ascii: bool,
}

/// Scans ASCII bytes matching `ascii_mask`, valid `%XX` triplets, and non-ASCII
/// UTF-8 scalars matching `ucschar` (plus `iprivate` when `allow_iprivate`).
///
/// Sets `*is_ascii = false` when any non-ASCII scalar is accepted. Stops at the
/// first disallowed byte (or lead byte of a disallowed scalar) and returns
/// `Ok(offset)`, or `Err(percent_offset)` on a malformed `%`.
#[inline]
pub(crate) fn run_iri(
  src: &str,
  mut i: usize,
  ascii_mask: u16,
  allow_iprivate: bool,
  is_ascii: &mut bool,
) -> Result<usize, usize> {
  let bytes = src.as_bytes();
  while let Some(&b) = bytes.get(i) {
    if b < 0x80 {
      if (class(b) & ascii_mask) != 0 {
        i = i.saturating_add(1);
      } else if b == b'%' {
        let Some(&h1) = bytes.get(i.saturating_add(1)) else {
          return Err(i);
        };
        let Some(&h2) = bytes.get(i.saturating_add(2)) else {
          return Err(i);
        };
        if (class(h1) & HEX) == 0 || (class(h2) & HEX) == 0 {
          return Err(i);
        }
        i = i.saturating_add(3);
      } else {
        break;
      }
    } else {
      let Some((ch, len)) = decode_str_char(src, i) else {
        break;
      };
      if is_ucschar(ch) || (allow_iprivate && is_iprivate(ch)) {
        *is_ascii = false;
        i = i.saturating_add(len);
      } else {
        break;
      }
    }
  }
  Ok(i)
}

#[inline]
fn is_auth_end(bytes: &[u8], i: usize, stop_at_delims: bool) -> bool {
  match bytes.get(i) {
    None => true,
    Some(b'/' | b'?' | b'#') => stop_at_delims,
    Some(_) => false,
  }
}

/// Error-path lookahead for `@` before the authority ends (`/`/`?`/`#` when
/// `stop_at_delims` is `true`, or end of input otherwise).
fn at_ahead_in_authority(bytes: &[u8], mut i: usize, stop_at_delims: bool) -> bool {
  while let Some(&b) = bytes.get(i) {
    match b {
      b'@' => return true,
      b'/' | b'?' | b'#' if stop_at_delims => return false,
      _ => i = i.saturating_add(1),
    }
  }
  false
}

/// Error-path lookahead for `:` before `/`, `?`, `#`, or end of input.
fn colon_before_delim(bytes: &[u8], mut i: usize) -> bool {
  while let Some(&b) = bytes.get(i) {
    match b {
      b':' => return true,
      b'/' | b'?' | b'#' => return false,
      _ => i = i.saturating_add(1),
    }
  }
  false
}

/// Finishes an already-bounded host (`host_start..host_end`) and optional `:port`
/// through to the authority's end.
fn finish_host_and_port(
  bytes: &[u8],
  userinfo_at: Option<usize>,
  host_start: usize,
  host_end: usize,
  host_kind: HostKind,
  is_ascii: bool,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, IriError> {
  let (userinfo_at, has_userinfo) = match userinfo_at {
    Some(at) => (at, true),
    None => (0, false),
  };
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
      is_ascii,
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
        is_ascii,
      });
    }
    return Err(IriError::new(IriErrorKind::Port, port_end));
  }
  let kind = match host_kind {
    HostKind::Ipv6 | HostKind::IpvFuture => IriErrorKind::IpLiteral,
    HostKind::None | HostKind::Ipv4 | HostKind::RegName => IriErrorKind::Host,
  };
  Err(IriError::new(kind, host_end))
}

/// Parses `[...]` plus optional `:port` starting at `[` (`host_start`).
fn parse_ip_host_and_port(
  bytes: &[u8],
  userinfo_at: Option<usize>,
  host_start: usize,
  is_ascii: bool,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, IriError> {
  let (host_kind, close_bracket) = parse_ip_literal(bytes, host_start)?;
  finish_host_and_port(
    bytes,
    userinfo_at,
    host_start,
    close_bracket.saturating_add(1),
    host_kind,
    is_ascii,
    stop_at_delims,
  )
}

/// One-pass RFC 3987 §2.2 `iauthority` parser shared by `IriRef`, `Iri`, and `IriAuthority`.
pub(crate) fn parse_authority_inner(
  src: &str,
  start: usize,
  stop_at_delims: bool,
) -> Result<ParsedAuthority, IriError> {
  let bytes = src.as_bytes();
  if bytes.get(start) == Some(&b'[') {
    return match parse_ip_host_and_port(bytes, None, start, true, stop_at_delims) {
      Ok(parsed) => Ok(parsed),
      Err(err) => {
        if at_ahead_in_authority(bytes, start.saturating_add(1), stop_at_delims) {
          Err(IriError::new(IriErrorKind::Userinfo, start))
        } else {
          Err(err)
        }
      }
    };
  }

  let mut i = start;
  let mut first_colon: Option<usize> = None;
  let mut first_non_digit_after_colon: Option<usize> = None;
  let mut maybe_ipv4 = true;
  let mut is_ascii = true;

  while let Some(&b) = bytes.get(i) {
    if b < 0x80 {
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
        let valid_triplet = bytes
          .get(i.saturating_add(1))
          .is_some_and(|&h1| (class(h1) & HEX) != 0)
          && bytes
            .get(i.saturating_add(2))
            .is_some_and(|&h2| (class(h2) & HEX) != 0);
        if !valid_triplet {
          if first_colon.is_some() && !at_ahead_in_authority(bytes, i, stop_at_delims) {
            return Err(IriError::new(
              IriErrorKind::Port,
              first_non_digit_after_colon.unwrap_or(i),
            ));
          }
          return Err(IriError::new(IriErrorKind::Percent, i));
        }
        if first_colon.is_some() {
          if first_non_digit_after_colon.is_none() {
            first_non_digit_after_colon = Some(i);
          }
        } else {
          maybe_ipv4 = false;
        }
        i = i.saturating_add(3);
      } else {
        break;
      }
    } else {
      let Some((ch, len)) = decode_str_char(src, i) else {
        break;
      };
      if is_ucschar(ch) {
        is_ascii = false;
        if first_colon.is_some() {
          if first_non_digit_after_colon.is_none() {
            first_non_digit_after_colon = Some(i);
          }
        } else {
          maybe_ipv4 = false;
        }
        i = i.saturating_add(len);
      } else {
        break;
      }
    }
  }

  if bytes.get(i) == Some(&b'@') {
    let userinfo_at = i;
    let host_start = i.saturating_add(1);
    if bytes.get(host_start) == Some(&b'[') {
      return parse_ip_host_and_port(
        bytes,
        Some(userinfo_at),
        host_start,
        is_ascii,
        stop_at_delims,
      );
    }
    let mut host_is_ascii = true;
    let host_end = run_iri(src, host_start, REG_NAME, false, &mut host_is_ascii)
      .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
    is_ascii &= host_is_ascii;
    let host_slice = bytes.get(host_start..host_end).unwrap_or_default();
    let host_kind = if host_is_ascii && is_ipv4(host_slice) {
      HostKind::Ipv4
    } else {
      HostKind::RegName
    };
    return finish_host_and_port(
      bytes,
      Some(userinfo_at),
      host_start,
      host_end,
      host_kind,
      is_ascii,
      stop_at_delims,
    );
  }

  if is_auth_end(bytes, i, stop_at_delims) {
    if let Some(bad) = first_non_digit_after_colon {
      return Err(IriError::new(IriErrorKind::Port, bad));
    }
    let (host_end, port_colon, has_port) = match first_colon {
      Some(colon) => (colon, colon, true),
      None => (i, 0, false),
    };
    let host_kind =
      if is_ascii && maybe_ipv4 && is_ipv4(bytes.get(start..host_end).unwrap_or_default()) {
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
      is_ascii,
    });
  }

  if at_ahead_in_authority(bytes, i, stop_at_delims) {
    return Err(IriError::new(IriErrorKind::Userinfo, i));
  }
  if first_colon.is_some() {
    return Err(IriError::new(
      IriErrorKind::Port,
      first_non_digit_after_colon.unwrap_or(i),
    ));
  }
  Err(IriError::new(IriErrorKind::Host, i))
}

pub(crate) fn parse_authority(input: &str) -> Result<IriAuthority<'_>, IriError> {
  let parsed = parse_authority_inner(input, 0, false)?;
  Ok(IriAuthority {
    src: input,
    userinfo_end: parsed.userinfo_at,
    host_start: parsed.host_start,
    host_end: parsed.host_end,
    host_kind: parsed.host_kind,
    has_userinfo: parsed.has_userinfo,
    has_port: parsed.has_port,
    is_ascii: parsed.is_ascii,
  })
}

pub(crate) fn parse_iri_ref(
  input: &str,
  scheme_mode: SchemeMode,
  allow_fragment: bool,
) -> Result<IriRef<'_>, IriError> {
  let bytes = input.as_bytes();
  let mut flags: u8 = 0;
  let mut scheme_end: usize = 0;
  let mut pos: usize = 0;
  let mut first_seg_start: usize = 0;
  let mut is_ascii = true;

  if scheme_mode != SchemeMode::Forbidden {
    if let Some(&b0) = bytes.first()
      && (class(b0) & ALPHA) != 0
    {
      let end = scan(bytes, 1, SCHEME);
      if bytes.get(end) == Some(&b':') {
        flags |= FLAG_SCHEME;
        scheme_end = end;
        pos = end.saturating_add(1);
      } else if scheme_mode == SchemeMode::Required {
        if colon_before_delim(bytes, end) {
          return Err(IriError::new(IriErrorKind::Scheme, end));
        }
        return Err(IriError::new(IriErrorKind::MissingScheme, 0));
      } else {
        first_seg_start = end;
      }
    } else if scheme_mode == SchemeMode::Required {
      if bytes.first() == Some(&b':') {
        return Err(IriError::new(IriErrorKind::MissingScheme, 0));
      }
      if colon_before_delim(bytes, 0) {
        return Err(IriError::new(IriErrorKind::Scheme, 0));
      }
      return Err(IriError::new(IriErrorKind::MissingScheme, 0));
    }
  }

  let mut authority_end: usize = 0;
  let mut userinfo_at: usize = 0;
  let mut port_colon: usize = 0;
  let mut host_kind = HostKind::None;
  let path_start: usize;

  if bytes.get(pos) == Some(&b'/') && bytes.get(pos.saturating_add(1)) == Some(&b'/') {
    let auth_start = pos.saturating_add(2);
    let parsed = parse_authority_inner(input, auth_start, true)?;
    flags |= FLAG_AUTHORITY;
    if parsed.has_userinfo {
      flags |= FLAG_USERINFO;
    }
    if parsed.has_port {
      flags |= FLAG_PORT;
    }
    is_ascii &= parsed.is_ascii;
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
    // Every `SCHEME` byte is an ASCII `SEG_NC` byte, so `0..first_seg_start` is
    // already valid `isegment-nz-nc` without `:` and pure ASCII.
    let resume = if first_seg_start > path_cursor {
      first_seg_start
    } else {
      path_cursor
    };
    let seg_end = run_iri(input, resume, SEG_NC, false, &mut is_ascii)
      .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
    if bytes.get(seg_end) == Some(&b':') {
      return Err(IriError::new(IriErrorKind::ColonInFirstSegment, seg_end));
    }
    path_cursor = seg_end;
  }

  let path_end = run_iri(input, path_cursor, PATH, false, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  let mut query_end = path_end;

  match bytes.get(path_end) {
    None => {}
    Some(&b'?') => {
      flags |= FLAG_QUERY;
      let q_start = path_end.saturating_add(1);
      query_end = run_iri(input, q_start, QUERY, true, &mut is_ascii)
        .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
      match bytes.get(query_end) {
        None => {}
        Some(&b'#') => {
          if !allow_fragment {
            return Err(IriError::new(IriErrorKind::Fragment, query_end));
          }
          flags |= FLAG_FRAGMENT;
          let f_start = query_end.saturating_add(1);
          let f_end = run_iri(input, f_start, QUERY, false, &mut is_ascii)
            .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
          if f_end < bytes.len() {
            return Err(IriError::new(IriErrorKind::Fragment, f_end));
          }
        }
        Some(_) => return Err(IriError::new(IriErrorKind::Query, query_end)),
      }
    }
    Some(&b'#') => {
      if !allow_fragment {
        return Err(IriError::new(IriErrorKind::Fragment, path_end));
      }
      flags |= FLAG_FRAGMENT;
      let f_start = path_end.saturating_add(1);
      let f_end = run_iri(input, f_start, QUERY, false, &mut is_ascii)
        .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
      if f_end < bytes.len() {
        return Err(IriError::new(IriErrorKind::Fragment, f_end));
      }
    }
    Some(_) => return Err(IriError::new(IriErrorKind::Path, path_end)),
  }

  if is_ascii {
    flags |= FLAG_ASCII;
  }

  Ok(IriRef {
    src: input,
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
