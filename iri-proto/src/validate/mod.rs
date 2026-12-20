//! Zero-allocation RFC 3987 §2.2 component validators and scalar predicates.

#[cfg(test)]
mod tests;

use crate::{
  class::{self, PATH, QUERY, REG_NAME, USERINFO},
  error::{IriError, IriErrorKind},
  iri::parse::{SchemeMode, parse_authority, parse_iri_ref, run_iri},
};

/// Validates an RFC 3987 §2.2 `IRI`.
pub fn iri(input: &str) -> Result<(), IriError> {
  parse_iri_ref(input, SchemeMode::Required, true).map(|_| ())
}

/// Validates an RFC 3987 §2.2 `IRI-reference = IRI / irelative-ref`.
pub fn iri_reference(input: &str) -> Result<(), IriError> {
  parse_iri_ref(input, SchemeMode::Optional, true).map(|_| ())
}

/// Validates an RFC 3987 §2.2 `absolute-IRI = scheme ":" ihier-part [ "?" iquery ]`
/// (an IRI without `#ifragment`).
pub fn absolute_iri(input: &str) -> Result<(), IriError> {
  parse_iri_ref(input, SchemeMode::Required, false).map(|_| ())
}

/// Validates an RFC 3987 §2.2 `irelative-ref = irelative-part [ "?" iquery ] [ "#" ifragment ]`
/// (an IRI-reference without a scheme).
pub fn irelative_ref(input: &str) -> Result<(), IriError> {
  parse_iri_ref(input, SchemeMode::Forbidden, true).map(|_| ())
}

/// Validates an RFC 3987 §2.2 `iauthority = [ iuserinfo "@" ] ihost [ ":" port ]`.
pub fn iauthority(input: &str) -> Result<(), IriError> {
  parse_authority(input).map(|_| ())
}

/// Validates an RFC 3987 §2.2 `iuserinfo = *( iunreserved / pct-encoded / sub-delims / ":" )`.
pub fn iuserinfo(input: &str) -> Result<(), IriError> {
  let mut is_ascii = true;
  let end = run_iri(input, 0, USERINFO, false, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  if end < input.len() {
    return Err(IriError::new(IriErrorKind::Userinfo, end));
  }
  Ok(())
}

/// Validates an RFC 3987 §2.2 `ireg-name = *( iunreserved / pct-encoded / sub-delims )`.
pub fn ireg_name(input: &str) -> Result<(), IriError> {
  let mut is_ascii = true;
  let end = run_iri(input, 0, REG_NAME, false, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  if end < input.len() {
    return Err(IriError::new(IriErrorKind::Host, end));
  }
  Ok(())
}

/// Validates an RFC 3987 §2.2 `ipath` (`*( ipchar / "/" )`).
pub fn ipath(input: &str) -> Result<(), IriError> {
  let mut is_ascii = true;
  let end = run_iri(input, 0, PATH, false, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  if end < input.len() {
    return Err(IriError::new(IriErrorKind::Path, end));
  }
  Ok(())
}

/// Validates an RFC 3987 §2.2 `iquery = *( ipchar / iprivate / "/" / "?" )`.
pub fn iquery(input: &str) -> Result<(), IriError> {
  let mut is_ascii = true;
  let end = run_iri(input, 0, QUERY, true, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  if end < input.len() {
    return Err(IriError::new(IriErrorKind::Query, end));
  }
  Ok(())
}

/// Validates an RFC 3987 §2.2 `ifragment = *( ipchar / "/" / "?" )`.
pub fn ifragment(input: &str) -> Result<(), IriError> {
  let mut is_ascii = true;
  let end = run_iri(input, 0, QUERY, false, &mut is_ascii)
    .map_err(|at| IriError::new(IriErrorKind::Percent, at))?;
  if end < input.len() {
    return Err(IriError::new(IriErrorKind::Fragment, end));
  }
  Ok(())
}

/// Returns `true` if `ch` matches RFC 3987 §2.2 `ucschar` (17 disjoint ranges).
#[inline]
#[must_use]
pub const fn is_ucschar(ch: char) -> bool {
  class::is_ucschar(ch)
}

/// Returns `true` if `ch` matches RFC 3987 §2.2 `iprivate` (allowed only in `iquery`).
#[inline]
#[must_use]
pub const fn is_iprivate(ch: char) -> bool {
  class::is_iprivate(ch)
}

/// Returns `true` if `ch` is a Unicode bidirectional formatting control
/// (`Bidi_Control`: RFC 3987 §4.1 LRM/RLM/LRE/RLE/LRO/RLO/PDF plus Unicode 6.3
/// ALM/LRI/RLI/FSI/PDI).
#[inline]
#[must_use]
pub const fn is_bidi_format_char(ch: char) -> bool {
  class::is_bidi_format_char(ch)
}
