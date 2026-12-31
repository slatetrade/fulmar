//! Reader for the RFC 7838 §3 `Alt-Svc` response header field.
//!
//! Works over borrowed field lines on every tier with no allocation and no
//! panics. `tests/no_panic.rs` holds the link-time proof over [`alt_svc`].

use crate::grammar::{ParamValue, QuotedScan, scan_quoted, skip_ows, token_end};

const DEFAULT_MAX_AGE: u64 = 86_400;

/// Walks the members of all `Alt-Svc` lines of one message, in their order, as
/// one list. After an error: `None`.
pub fn alt_svc<'a, I>(lines: I) -> impl Iterator<Item = Result<AltSvc<'a>, AltSvcError>>
where
  I: IntoIterator<Item = &'a [u8]>,
{
  AltSvcIter {
    lines: lines.into_iter(),
    line: &[],
    at: 0,
    done: false,
  }
}

/// One member of an `Alt-Svc` field (RFC 7838 §3). Exhaustive.
#[derive(Debug, Clone, Copy)]
pub enum AltSvc<'a> {
  /// `clear`, with this case. All alternatives of the origin go, "including
  /// those specified in the same response": so whoever reads the list goes on
  /// to its end (RFC 7838 §3).
  Clear,
  /// One advertised alternative service.
  Service(Alternative<'a>),
}

/// One alternative service member of an `Alt-Svc` field (RFC 7838 §3).
#[derive(Debug, Clone, Copy)]
pub struct Alternative<'a> {
  protocol: &'a [u8],
  host: &'a [u8],
  port: u16,
  max_age: u64,
  persist: bool,
}

impl<'a> Alternative<'a> {
  /// As it is written. There is one way to write a name, so it is compared
  /// octet by octet, and `h3` is `h3`.
  pub const fn protocol(&self) -> &'a [u8] {
    self.protocol
  }

  /// Whether it names no host, which means the origin's own, or this one. An
  /// IPv6 address is given without its brackets.
  pub fn is_at(&self, host: &str) -> bool {
    self.host.is_empty() || ParamValue::Quoted(self.host).eq_unescaped_ignore_ascii_case(host)
  }

  /// The alternative service's port (`1..=65535`).
  pub const fn port(&self) -> u16 {
    self.port
  }

  /// `ma` in seconds; 86,400 without it, `u64::MAX` if it does not fit.
  pub const fn max_age(&self) -> u64 {
    self.max_age
  }

  /// `persist=1`. Any other value counts as none.
  pub const fn persist(&self) -> bool {
    self.persist
  }
}

/// Why an [`alt_svc`] walk stopped.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AltSvcError {
  /// Neither `clear` nor `token "=" quoted-string` with valid parameters.
  #[error("not an Alt-Svc member")]
  NotAMember,
  /// A quoted-string is not closed on its field line.
  #[error("quoted-string is never closed")]
  UnterminatedString,
  /// Authority has no port, port 0, port above 65,535, or bad IPv6 brackets.
  #[error("invalid Alt-Svc authority")]
  InvalidAuthority,
  /// `ma` parameter is not a decimal integer (`1*DIGIT`).
  #[error("Alt-Svc ma parameter is not delta-seconds")]
  InvalidMaxAge,
}

struct AltSvcIter<'a, I> {
  lines: I,
  line: &'a [u8],
  at: usize,
  done: bool,
}

impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for AltSvcIter<'a, I> {
  type Item = Result<AltSvc<'a>, AltSvcError>;

  fn next(&mut self) -> Option<Self::Item> {
    while !self.done {
      self.at = skip_ows(self.line, self.at);
      match self.line.get(self.at) {
        Some(&b',') => self.at = self.at.saturating_add(1),
        None => match self.lines.next() {
          Some(line) => (self.line, self.at) = (line, 0),
          None => self.done = true,
        },
        Some(_) => {
          return Some(
            member(self.line, self.at)
              .map(|(item, end)| {
                self.at = end;
                item
              })
              .inspect_err(|_| self.done = true),
          );
        }
      }
    }
    None
  }
}

fn member(line: &[u8], at: usize) -> Result<(AltSvc<'_>, usize), AltSvcError> {
  use AltSvcError as E;
  let sub = |a, b| line.get(a..b).unwrap_or_default();
  let tok_end = token_end(line, at).ok_or(E::NotAMember)?;
  let protocol = sub(at, tok_end);
  if line.get(tok_end) != Some(&b'=') {
    let end = skip_ows(line, tok_end);
    let ok = protocol == b"clear" && matches!(line.get(end), None | Some(b','));
    return ok.then_some((AltSvc::Clear, end)).ok_or(E::NotAMember);
  }
  let (raw_auth, after_auth) = read_quoted(line, tok_end.saturating_add(1))?;
  let (host, port) = parse_authority(raw_auth)?;

  let (mut pos, mut max_age, mut persist) = (skip_ows(line, after_auth), None, false);
  while line.get(pos) == Some(&b';') {
    let name_at = skip_ows(line, pos.saturating_add(1));
    let name_end = token_end(line, name_at).ok_or(E::NotAMember)?;
    if line.get(name_end) != Some(&b'=') {
      return Err(E::NotAMember);
    }
    let val_at = name_end.saturating_add(1);
    let (value, val_end) = match line.get(val_at) {
      Some(&b'"') => read_quoted(line, val_at).map(|(s, e)| (ParamValue::Quoted(s), e))?,
      _ => {
        let end = token_end(line, val_at).ok_or(E::NotAMember)?;
        (ParamValue::Token(sub(val_at, end)), end)
      }
    };
    let name = sub(name_at, name_end);
    if name.eq_ignore_ascii_case(b"ma") {
      max_age.get_or_insert(parse_digits(value, true).ok_or(E::InvalidMaxAge)?);
    } else if name.eq_ignore_ascii_case(b"persist") {
      let mut bytes = value.unescaped();
      persist |= bytes.next() == Some(b'1') && bytes.next().is_none();
    }
    pos = skip_ows(line, val_end);
  }
  matches!(line.get(pos), None | Some(b','))
    .then_some(())
    .ok_or(E::NotAMember)?;
  let max_age = max_age.unwrap_or(DEFAULT_MAX_AGE);
  Ok((
    AltSvc::Service(Alternative {
      protocol,
      host,
      port,
      max_age,
      persist,
    }),
    pos,
  ))
}

fn read_quoted(line: &[u8], at: usize) -> Result<(&[u8], usize), AltSvcError> {
  if line.get(at) != Some(&b'"') {
    return Err(AltSvcError::NotAMember);
  }
  let start = at.saturating_add(1);
  let closed = match scan_quoted(line, start, false) {
    QuotedScan::Closed(end) => end,
    QuotedScan::Open { .. } => return Err(AltSvcError::UnterminatedString),
    QuotedScan::Invalid => return Err(AltSvcError::NotAMember),
  };
  let end = closed.saturating_sub(1);
  Ok((line.get(start..end).unwrap_or_default(), closed))
}

fn next_unescaped(raw: &[u8], at: usize) -> Option<(u8, usize)> {
  match *raw.get(at)? {
    b'\\' => Some((*raw.get(at.saturating_add(1))?, at.saturating_add(2))),
    b => Some((b, at.saturating_add(1))),
  }
}

fn parse_authority(raw: &[u8]) -> Result<(&[u8], u16), AltSvcError> {
  use AltSvcError::InvalidAuthority as Bad;
  let (first, after) = next_unescaped(raw, 0).ok_or(Bad)?;
  let (start, sep) = match first {
    b'[' => (after, b']'),
    _ => (0, b':'),
  };
  let mut i = start;
  let (end, mut port_at) = loop {
    match next_unescaped(raw, i).ok_or(Bad)? {
      (b, next) if b == sep => break (i, next),
      (b'[' | b']', _) => return Err(Bad),
      (_, next) => i = next,
    }
  };
  if sep == b']' {
    match next_unescaped(raw, port_at) {
      Some((b':', next)) if end > start => port_at = next,
      _ => return Err(Bad),
    }
  }
  let host = raw.get(start..end).ok_or(Bad)?;
  if sep == b']' && !is_ipv6_literal(host) {
    return Err(Bad);
  }
  let port_raw = ParamValue::Quoted(raw.get(port_at..).unwrap_or_default());
  let n = parse_digits(port_raw, false).ok_or(Bad)?;
  let port = u16::try_from(n).ok().filter(|&p| p != 0).ok_or(Bad)?;
  Ok((host, port))
}

/// Validates RFC 3986 §3.2.2 `IPv6address` on unescaped quoted-string bytes (`no_std`, no-panic).
fn is_ipv6_literal(raw: &[u8]) -> bool {
  let mut buf = [0u8; 48];
  let mut len = 0usize;
  let Some(slot) = buf.get_mut(len) else {
    return false;
  };
  *slot = b'[';
  len = len.saturating_add(1);
  for b in ParamValue::Quoted(raw).unescaped() {
    if b == b']' || b == b'[' {
      return false;
    }
    let Some(slot) = buf.get_mut(len) else {
      return false;
    };
    *slot = b;
    len = len.saturating_add(1);
  }
  let Some(slot) = buf.get_mut(len) else {
    return false;
  };
  *slot = b']';
  len = len.saturating_add(1);
  let Some(slice) = buf.get(..len) else {
    return false;
  };
  let Ok(s) = core::str::from_utf8(slice) else {
    return false;
  };
  matches!(
    uri_proto::Authority::parse(s).map(|a| a.host()),
    Ok(uri_proto::Host::Ipv6(_))
  )
}

fn parse_digits(value: ParamValue<'_>, saturate: bool) -> Option<u64> {
  let (mut acc, mut any) = (0u64, false);
  for b in value.unescaped() {
    let d = u64::from(b.checked_sub(b'0').filter(|&d| d < 10)?);
    any = true;
    let next = acc.checked_mul(10).and_then(|n| n.checked_add(d));
    acc = next.or_else(|| saturate.then_some(u64::MAX))?;
  }
  any.then_some(acc)
}

#[cfg(test)]
mod tests;
