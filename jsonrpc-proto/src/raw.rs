use core::fmt;
#[cfg(any(feature = "std", feature = "alloc"))]
use std::{borrow::Cow, string::String};

/// The unquoted, still-escaped text inside a JSON string token.
///
/// Built by the classifier. It derives neither `PartialEq` nor `Hash` because
/// byte equality disagrees with JSON string escapes. Use
/// [`eq_str`](Self::eq_str) for allocation-free canonical comparison.
///
/// Its `Debug` implementation prints only its byte length and never prints peer
/// bytes.
#[derive(Clone, Copy)]
pub struct RawStr<'a> {
  escaped: &'a str,
}

impl<'a> RawStr<'a> {
  /// Wraps the unquoted escaped content of a JSON string token.
  #[cfg_attr(not(any(feature = "std", feature = "alloc")), allow(dead_code))]
  #[inline]
  pub(crate) const fn from_escaped(escaped: &'a str) -> Self {
    Self { escaped }
  }

  /// The raw escaped text between the JSON string's quotes.
  #[must_use]
  #[inline]
  pub const fn as_str(&self) -> &'a str {
    self.escaped
  }

  /// The raw escaped bytes between the JSON string's quotes.
  #[must_use]
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.escaped.as_bytes()
  }

  /// The byte length of the raw escaped text.
  #[must_use]
  #[inline]
  pub const fn len(&self) -> usize {
    self.escaped.len()
  }

  /// Whether the raw escaped text is empty.
  #[must_use]
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.escaped.is_empty()
  }

  /// Compares the unescaped value against `s` without allocating.
  ///
  /// Any lone surrogate escape (`\uD800`..`\uDFFF` without a matching pair)
  /// returns `false` for every `&str`.
  #[must_use]
  pub fn eq_str(&self, s: &str) -> bool {
    let mut rest = self.escaped;
    let mut expected = s.as_bytes();
    while let Some((plain, after_bs)) = rest.split_once('\\') {
      let Some(tail) = expected.strip_prefix(plain.as_bytes()) else {
        return false;
      };
      let Some((DecodedEscape::Char(ch), consumed)) = decode_escape_after_bs(after_bs.as_bytes())
      else {
        return false;
      };
      let mut utf8 = [0u8; 4];
      let encoded = ch.encode_utf8(&mut utf8);
      let Some(tail) = tail.strip_prefix(encoded.as_bytes()) else {
        return false;
      };
      let Some(next_rest) = after_bs.get(consumed..) else {
        return false;
      };
      rest = next_rest;
      expected = tail;
    }
    expected == rest.as_bytes()
  }
}

cfg_alloc! {
  impl<'a> RawStr<'a> {
    /// Decodes all JSON escapes, borrowing directly when no escape is present
    /// and replacing any lone surrogate escape with `U+FFFD`.
    #[must_use]
    pub fn to_str_lossy(&self) -> Cow<'a, str> {
      let Some((plain, mut after_bs)) = self.escaped.split_once('\\') else {
        return Cow::Borrowed(self.escaped);
      };
      let mut out = String::with_capacity(self.escaped.len());
      out.push_str(plain);
      loop {
        match decode_escape_after_bs(after_bs.as_bytes()) {
          Some((DecodedEscape::Char(ch), consumed)) => {
            out.push(ch);
            after_bs = match after_bs.get(consumed..) {
              Some(tail) => tail,
              None => break,
            };
          }
          Some((DecodedEscape::LoneSurrogate, consumed)) => {
            out.push(char::REPLACEMENT_CHARACTER);
            after_bs = match after_bs.get(consumed..) {
              Some(tail) => tail,
              None => break,
            };
          }
          None => {
            // Classifier-validated strings only hold valid RFC 8259 escapes;
            // advance defensively if a test builds a raw string directly.
            out.push('\\');
            if let Some(ch) = after_bs.chars().next() {
              out.push(ch);
              after_bs = match after_bs.get(ch.len_utf8()..) {
                Some(tail) => tail,
                None => break,
              };
            } else {
              break;
            }
          }
        }
        match after_bs.split_once('\\') {
          Some((chunk, rest)) => {
            out.push_str(chunk);
            after_bs = rest;
          }
          None => {
            out.push_str(after_bs);
            break;
          }
        }
      }
      Cow::Owned(out)
    }
  }
}

impl fmt::Debug for RawStr<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RawStr")
      .field("len", &self.escaped.len())
      .finish()
  }
}

enum DecodedEscape {
  Char(char),
  LoneSurrogate,
}

/// Decodes one RFC 8259 escape sequence starting right after the leading
/// backslash, returning the decoded unit and how many bytes of `after_bs` it
/// consumed.
fn decode_escape_after_bs(after_bs: &[u8]) -> Option<(DecodedEscape, usize)> {
  let first = *after_bs.first()?;
  match first {
    b'"' => Some((DecodedEscape::Char('"'), 1)),
    b'\\' => Some((DecodedEscape::Char('\\'), 1)),
    b'/' => Some((DecodedEscape::Char('/'), 1)),
    b'b' => Some((DecodedEscape::Char('\x08'), 1)),
    b'f' => Some((DecodedEscape::Char('\x0c'), 1)),
    b'n' => Some((DecodedEscape::Char('\n'), 1)),
    b'r' => Some((DecodedEscape::Char('\r'), 1)),
    b't' => Some((DecodedEscape::Char('\t'), 1)),
    b'u' => {
      let code = parse_hex4(after_bs.get(1..5))?;
      if (0xD800..=0xDBFF).contains(&code) {
        if after_bs.get(5..7) == Some(b"\\u")
          && let Some(low) = parse_hex4(after_bs.get(7..11))
          && (0xDC00..=0xDFFF).contains(&low)
        {
          let hi_part = code.checked_sub(0xD800)?;
          let lo_part = low.checked_sub(0xDC00)?;
          let scalar = hi_part
            .checked_mul(1024)?
            .checked_add(lo_part)?
            .checked_add(0x1_0000)?;
          return char::from_u32(scalar).map(|ch| (DecodedEscape::Char(ch), 11));
        }
        return Some((DecodedEscape::LoneSurrogate, 5));
      }
      if (0xDC00..=0xDFFF).contains(&code) {
        return Some((DecodedEscape::LoneSurrogate, 5));
      }
      char::from_u32(code).map(|ch| (DecodedEscape::Char(ch), 5))
    }
    _ => None,
  }
}

fn hex_nibble(byte: u8) -> Option<u32> {
  match byte {
    b'0'..=b'9' => Some(u32::from(byte.saturating_sub(b'0'))),
    b'a'..=b'f' => Some(u32::from(byte.saturating_sub(b'a')).saturating_add(10)),
    b'A'..=b'F' => Some(u32::from(byte.saturating_sub(b'A')).saturating_add(10)),
    _ => None,
  }
}

fn parse_hex4(bytes: Option<&[u8]>) -> Option<u32> {
  let [a, b, c, d] = bytes? else {
    return None;
  };
  let a = hex_nibble(*a)?;
  let b = hex_nibble(*b)?;
  let c = hex_nibble(*c)?;
  let d = hex_nibble(*d)?;
  a.checked_mul(4096)?
    .checked_add(b.checked_mul(256)?)?
    .checked_add(c.checked_mul(16)?)?
    .checked_add(d)
}

/// A borrowed span of one complete, valid JSON value captured by the
/// classifier.
///
/// Because the classifier does not bound nesting, a span may be arbitrarily
/// deep.
///
/// Its `Debug` implementation prints only its byte length and never prints peer
/// bytes.
#[derive(Clone, Copy)]
pub struct RawJson<'a> {
  span: &'a str,
}

impl<'a> RawJson<'a> {
  /// Wraps a complete, valid JSON value span.
  #[cfg_attr(not(any(feature = "std", feature = "alloc")), allow(dead_code))]
  #[inline]
  pub(crate) const fn from_span(span: &'a str) -> Self {
    Self { span }
  }

  /// The complete JSON value text.
  #[must_use]
  #[inline]
  pub const fn as_str(&self) -> &'a str {
    self.span
  }

  /// The complete JSON value bytes.
  #[must_use]
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.span.as_bytes()
  }

  /// The byte length of the JSON value span.
  #[must_use]
  #[inline]
  pub const fn len(&self) -> usize {
    self.span.len()
  }

  /// Whether the span is empty.
  #[must_use]
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.span.is_empty()
  }

  /// Whether the span is exactly `null`.
  #[must_use]
  #[inline]
  pub const fn is_null(&self) -> bool {
    matches!(self.span.as_bytes(), b"null")
  }
}

impl fmt::Debug for RawJson<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RawJson")
      .field("len", &self.span.len())
      .finish()
  }
}

cfg_alloc! {
  impl<'a> RawJson<'a> {
    /// Decodes this captured JSON value span into `T` using codec `C`.
    pub fn decode<T: serde::Deserialize<'a>, C: crate::JsonCodec>(
      &self,
    ) -> Result<T, crate::DecodeError> {
      C::decode::<T>(self.as_str())
    }
  }

  /// Owned form of a [`RawJson`] value span.
  ///
  /// Its `Debug` implementation prints only its byte length and never prints peer
  /// bytes.
  #[derive(Clone)]
  pub struct RawJsonBuf {
    span: String,
  }

  impl RawJsonBuf {
    /// Borrows the owned JSON value span as a [`RawJson`].
    #[must_use]
    #[inline]
    pub fn as_raw(&self) -> RawJson<'_> {
      RawJson::from_span(&self.span)
    }
  }

  impl From<RawJson<'_>> for RawJsonBuf {
    #[inline]
    fn from(raw: RawJson<'_>) -> Self {
      Self {
        span: String::from(raw.as_str()),
      }
    }
  }

  impl fmt::Debug for RawJsonBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("RawJsonBuf")
        .field("len", &self.span.len())
        .finish()
    }
  }
}

#[cfg(test)]
mod tests;
