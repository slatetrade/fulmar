//! RFC 8941 §4.2 Structured Fields Dictionary syntax validator for outbound
//! RFC 9218 §7.1 `PRIORITY_UPDATE` frames.
//!
//! Operates in a single linear pass with zero allocation, zero recursion, and
//! zero panics.

use http_semantics::grammar::is_token_byte;

/// Returns `true` when `input` is a syntactically valid RFC 8941 §4.2.2
/// Structured Fields Dictionary (including the empty dictionary).
#[inline]
pub(crate) fn is_valid_dictionary(input: &[u8]) -> bool {
  if !input.is_ascii() {
    return false;
  }
  let rest = trim_leading_sp(input);
  if rest.is_empty() {
    return true;
  }
  parse_dictionary(rest).is_some()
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
fn parse_dictionary(mut s: &[u8]) -> Option<()> {
  while !s.is_empty() {
    let rest = parse_key(s)?;
    s = if let Some(after_eq) = rest.strip_prefix(b"=") {
      if after_eq.first() == Some(&b'(') {
        parse_inner_list(after_eq)?
      } else {
        parse_item(after_eq)?
      }
    } else {
      parse_parameters(rest)?
    };

    s = trim_leading_ows(s);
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
  let s = parse_bare_item(s)?;
  parse_parameters(s)
}

/// RFC 8941 §4.2.3.1 Parsing a Bare Item.
fn parse_bare_item(s: &[u8]) -> Option<&[u8]> {
  let &first = s.first()?;
  match first {
    b'-' | b'0'..=b'9' => parse_number(s),
    b'"' => parse_string(s),
    b'a'..=b'z' | b'A'..=b'Z' | b'*' => parse_token(s),
    b':' => parse_byte_sequence(s),
    b'?' => parse_boolean(s),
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
fn parse_key(s: &[u8]) -> Option<&[u8]> {
  let (&first, mut rest) = s.split_first()?;
  if !matches!(first, b'a'..=b'z' | b'*') {
    return None;
  }
  while let Some((&b, next)) = rest.split_first() {
    if !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*') {
      break;
    }
    rest = next;
  }
  Some(rest)
}

/// RFC 8941 §4.2.4 Parsing an Integer or Decimal.
fn parse_number(mut s: &[u8]) -> Option<&[u8]> {
  if let Some(after_sign) = s.strip_prefix(b"-") {
    s = after_sign;
  }
  if !s.first().is_some_and(u8::is_ascii_digit) {
    return None;
  }
  let mut is_decimal = false;
  let mut int_digits = 0usize;
  let mut frac_digits = 0usize;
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
  Some(s)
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
fn parse_boolean(s: &[u8]) -> Option<&[u8]> {
  let s = s.strip_prefix(b"?")?;
  let (&flag, rest) = s.split_first()?;
  if matches!(flag, b'0' | b'1') {
    Some(rest)
  } else {
    None
  }
}
