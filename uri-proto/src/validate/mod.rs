//! RFC 3986 / RFC 9110 / RFC 9112 component validators returning [`UriError`] offsets.

#[cfg(test)]
mod tests;

use crate::{
  class::{PATH, run},
  error::{UriError, UriErrorKind},
  uri::parse::{parse_authority_inner, validate_query_from},
};

/// RFC 9112 §3.2.1 `origin-form = absolute-path [ "?" query ]`, with RFC 9110 §4.1
/// `absolute-path = 1*( "/" segment )`. A `#` is refused: no request-target carries one.
pub fn origin_form(input: &str) -> Result<(), UriError> {
  let bytes = input.as_bytes();
  if bytes.first() != Some(&b'/') {
    return Err(UriError::new(UriErrorKind::Path, 0));
  }
  let path_end = run(bytes, 1, PATH).map_err(|at| UriError::new(UriErrorKind::Percent, at))?;
  match bytes.get(path_end) {
    None => Ok(()),
    Some(&b'?') => validate_query_from(bytes, path_end.saturating_add(1)),
    Some(_) => Err(UriError::new(UriErrorKind::Path, path_end)),
  }
}

/// RFC 3986 §3.4 `query`, the bytes after its `?`.
pub fn query(input: &str) -> Result<(), UriError> {
  validate_query_from(input.as_bytes(), 0)
}

/// RFC 9110 §7.2 `Host = uri-host [ ":" port ]` with a non-empty host and no userinfo:
/// the shape of a `Host` header field value.
///
/// The port and its `:` delimiter are optional here (and an empty port such as
/// `example.com:` is accepted), so an RFC 9112 §3.2.3 CONNECT authority-form
/// target needs the caller's own port check (as `h1-proto` enforces).
pub fn host_port(input: &str) -> Result<(), UriError> {
  let bytes = input.as_bytes();
  if bytes.is_empty() || bytes.first() == Some(&b':') {
    return Err(UriError::new(UriErrorKind::Host, 0));
  }
  let parsed = parse_authority_inner(bytes, 0, false, false)?;
  if parsed.host_start == parsed.host_end {
    return Err(UriError::new(UriErrorKind::Host, parsed.host_start));
  }
  Ok(())
}
