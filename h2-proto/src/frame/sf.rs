//! RFC 8941 §4.2 Structured Fields Dictionary syntax validator and member
//! visitor for RFC 9218 `Priority` / `PRIORITY_UPDATE` field values.
//!
//! Operates in a single linear pass with zero allocation, zero recursion, and
//! zero panics.

use http_semantics::grammar::is_token_byte;

/// Parsed bare value of an RFC 8941 Dictionary member relevant to RFC 9218
/// Extensible Priorities.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum SfValue {
  /// An RFC 8941 Integer (`-999_999_999_999_999..=999_999_999_999_999`).
  Integer(i64),
  /// An RFC 8941 Boolean (`?0`, `?1`, or omitted `=true` dictionary member).
  Boolean(bool),
  /// Any other valid RFC 8941 value (decimal, string, token, byte sequence, or
  /// inner list).
  Other,
}

/// Returns `true` when `input` is a syntactically valid RFC 8941 §4.2.2
/// Structured Fields Dictionary (including the empty dictionary).
#[inline]
pub(crate) fn is_valid_dictionary(input: &[u8]) -> bool {
  visit_dictionary(input, |_, _| {})
}

/// Validates an RFC 8941 §4.2.2 Structured Fields Dictionary and invokes
/// `on_member(key, value)` for each member in wire order.
///
/// Returns `false` if `input` violates RFC 8941 Dictionary syntax (callers
/// MUST discard any members visited before a syntax error).
#[inline]
pub(crate) fn visit_dictionary<'a, F>(input: &'a [u8], on_member: F) -> bool
where
  F: FnMut(&'a [u8], SfValue),
{
  if !input.is_ascii() {
    return false;
  }
  let rest = trim_leading_sp(input);
  if rest.is_empty() {
    return true;
  }
  parse_dictionary(rest, on_member).is_some()
}

#[inline]
fn trim_leading_sp(mut s: &[u8]) -> &[u8] {
  while let Some((&b' ', rest)) = s.split_first() {
    s = rest;
  }
  s
}

#[inline]
fn trim_leading_ows(mut s: &[u8]) -> &[u8] {
  while let Some((&b, rest)) = s.split_first() {
    if b != b' ' && b != b'\t' {
      break;
    }
    s = rest;
  }
  s
}

/// RFC 8941 §4.2.2 Parsing a Dictionary.
fn parse_dictionary<'a, F>(mut s: &'a [u8], mut on_member: F) -> Option<()>
where
  F: FnMut(&'a [u8], SfValue),
{
  while !s.is_empty() {
    let (key, rest) = parse_key_slice(s)?;
    let (val, next) = if let Some(after_eq) = rest.strip_prefix(b"=") {
      if after_eq.first() == Some(&b'(') {
        (SfValue::Other, parse_inner_list(after_eq)?)
      } else {
        parse_item_value(after_eq)?
      }
    } else {
      (SfValue::Boolean(true), parse_parameters(rest)?)
    };
    on_member(key, val);

    s = trim_leading_ows(next);
    if s.is_empty() {
      return Some(());
    }
    let after_comma = s.strip_prefix(b",")?;
    s = trim_leading_ows(after_comma);
    if s.is_empty() {
      return None;
    }
  }
  Some(())
}

/// RFC 8941 §4.2.1.2 Parsing an Inner List.
fn parse_inner_list(s: &[u8]) -> Option<&[u8]> {
  let mut s = s.strip_prefix(b"(")?;
  while !s.is_empty() {
    s = trim_leading_sp(s);
    if let Some(after_close) = s.strip_prefix(b")") {
      return parse_parameters(after_close);
    }
    s = parse_item(s)?;
    if !matches!(s.first(), Some(b' ' | b')')) {
      return None;
    }
  }
  None
}

/// RFC 8941 §4.2.3 Parsing an Item.
#[inline]
fn parse_item(s: &[u8]) -> Option<&[u8]> {
  let (_, rest) = parse_item_value(s)?;
  Some(rest)
}

#[inline]
fn parse_item_value(s: &[u8]) -> Option<(SfValue, &[u8])> {
  let (val, rest) = parse_bare_item_value(s)?;
  let rest = parse_parameters(rest)?;
  Some((val, rest))
}

/// RFC 8941 §4.2.3.1 Parsing a Bare Item.
#[inline]
fn parse_bare_item(s: &[u8]) -> Option<&[u8]> {
  let (_, rest) = parse_bare_item_value(s)?;
  Some(rest)
}

fn parse_bare_item_value(s: &[u8]) -> Option<(SfValue, &[u8])> {
  let &first = s.first()?;
  match first {
    b'-' | b'0'..=b'9' => parse_number_value(s),
    b'"' => parse_string(s).map(|rest| (SfValue::Other, rest)),
    b'a'..=b'z' | b'A'..=b'Z' | b'*' => parse_token(s).map(|rest| (SfValue::Other, rest)),
    b':' => parse_byte_sequence(s).map(|rest| (SfValue::Other, rest)),
    b'?' => parse_boolean_value(s),
    _ => None,
  }
}

/// RFC 8941 §4.2.3.2 Parsing Parameters.
fn parse_parameters(mut s: &[u8]) -> Option<&[u8]> {
  while let Some(after_semi) = s.strip_prefix(b";") {
    s = trim_leading_sp(after_semi);
    s = parse_key(s)?;
    if let Some(after_eq) = s.strip_prefix(b"=") {
      s = parse_bare_item(after_eq)?;
    }
  }
  Some(s)
}

/// RFC 8941 §4.2.3.3 Parsing a Key.
#[inline]
fn parse_key(s: &[u8]) -> Option<&[u8]> {
  let (_, rest) = parse_key_slice(s)?;
  Some(rest)
}

fn parse_key_slice(s: &[u8]) -> Option<(&[u8], &[u8])> {
  let (&first, mut rest) = s.split_first()?;
  if !matches!(first, b'a'..=b'z' | b'*') {
    return None;
  }
  let mut len = 1usize;
  while let Some((&b, next)) = rest.split_first() {
    if !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*') {
      break;
    }
    len = len.saturating_add(1);
    rest = next;
  }
  let key = s.get(..len)?;
  Some((key, rest))
}

/// RFC 8941 §4.2.4 Parsing an Integer or Decimal.
fn parse_number_value(mut s: &[u8]) -> Option<(SfValue, &[u8])> {
  let mut negative = false;
  if let Some(after_sign) = s.strip_prefix(b"-") {
    negative = true;
    s = after_sign;
  }
  if !s.first().is_some_and(u8::is_ascii_digit) {
    return None;
  }
  let mut is_decimal = false;
  let mut int_digits = 0usize;
  let mut frac_digits = 0usize;
  let mut acc: i64 = 0;
  while let Some((&b, next)) = s.split_first() {
    if b.is_ascii_digit() {
      s = next;
      if is_decimal {
        frac_digits = frac_digits.saturating_add(1);
        if frac_digits > 3 {
          return None;
        }
      } else {
        int_digits = int_digits.saturating_add(1);
        if int_digits > 15 {
          return None;
        }
        let digit = i64::from(b.wrapping_sub(b'0'));
        acc = acc.checked_mul(10)?.checked_add(digit)?;
      }
    } else if !is_decimal && b == b'.' {
      if int_digits > 12 {
        return None;
      }
      is_decimal = true;
      s = next;
    } else {
      break;
    }
  }
  if is_decimal && frac_digits == 0 {
    return None;
  }
  if is_decimal {
    Some((SfValue::Other, s))
  } else {
    let val = if negative { acc.checked_neg()? } else { acc };
    Some((SfValue::Integer(val), s))
  }
}

/// RFC 8941 §4.2.5 Parsing a String.
fn parse_string(s: &[u8]) -> Option<&[u8]> {
  let mut s = s.strip_prefix(b"\"")?;
  while let Some((&b, next)) = s.split_first() {
    if b == b'\\' {
      let (&esc, after_esc) = next.split_first()?;
      if esc != b'"' && esc != b'\\' {
        return None;
      }
      s = after_esc;
    } else if b == b'"' {
      return Some(next);
    } else if matches!(b, 0x20..=0x7e) {
      s = next;
    } else {
      return None;
    }
  }
  None
}

/// RFC 8941 §4.2.6 Parsing a Token.
fn parse_token(s: &[u8]) -> Option<&[u8]> {
  let (&first, mut rest) = s.split_first()?;
  if !(first.is_ascii_alphabetic() || first == b'*') {
    return None;
  }
  while let Some((&b, next)) = rest.split_first() {
    if !(is_token_byte(b) || b == b':' || b == b'/') {
      break;
    }
    rest = next;
  }
  Some(rest)
}

#[inline]
const fn b64_val(b: u8) -> Option<u8> {
  match b {
    b'A'..=b'Z' => Some(b.wrapping_sub(b'A')),
    b'a'..=b'z' => Some(b.wrapping_sub(b'a').wrapping_add(26)),
    b'0'..=b'9' => Some(b.wrapping_sub(b'0').wrapping_add(52)),
    b'+' => Some(62),
    b'/' => Some(63),
    _ => None,
  }
}

/// RFC 8941 §4.2.7 / §4.1.8 Parsing a canonical RFC 4648 Byte Sequence.
fn parse_byte_sequence(s: &[u8]) -> Option<&[u8]> {
  let s = s.strip_prefix(b":")?;
  let close = s.iter().position(|&b| b == b':')?;
  let content = s.get(..close)?;
  let rest = s.get(close.saturating_add(1)..)?;
  let (chunks, rem) = content.as_chunks::<4>();
  if !rem.is_empty() {
    return None;
  }
  let Some((last, prefix)) = chunks.split_last() else {
    return Some(rest);
  };
  for chunk in prefix {
    for &b in chunk {
      let _ = b64_val(b)?;
    }
  }
  let [c0, c1, c2, c3] = *last;
  let _ = b64_val(c0)?;
  let v1 = b64_val(c1)?;
  let valid_tail = match (c2, c3) {
    (b'=', b'=') => (v1 & 0x0f) == 0,
    (c2, b'=') => b64_val(c2).is_some_and(|v2| (v2 & 0x03) == 0),
    (c2, c3) => b64_val(c2).is_some() && b64_val(c3).is_some(),
  };
  if valid_tail { Some(rest) } else { None }
}

/// RFC 8941 §4.2.8 Parsing a Boolean.
fn parse_boolean_value(s: &[u8]) -> Option<(SfValue, &[u8])> {
  let s = s.strip_prefix(b"?")?;
  let (&flag, rest) = s.split_first()?;
  match flag {
    b'0' => Some((SfValue::Boolean(false), rest)),
    b'1' => Some((SfValue::Boolean(true), rest)),
    _ => None,
  }
}
