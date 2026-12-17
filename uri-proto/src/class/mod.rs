//! 256-entry RFC 3986 character-class table and byte-scanning primitives.

#[cfg(test)]
mod tests;

pub(crate) const ALPHA: u16 = 1 << 0;
pub(crate) const DIGIT: u16 = 1 << 1;
pub(crate) const HEX: u16 = 1 << 2;
pub(crate) const SCHEME: u16 = 1 << 3;
pub(crate) const UNRESERVED: u16 = 1 << 4;
pub(crate) const SUB_DELIMS: u16 = 1 << 5;
pub(crate) const COLON: u16 = 1 << 6;
pub(crate) const AT: u16 = 1 << 7;
pub(crate) const SLASH: u16 = 1 << 8;
pub(crate) const QMARK: u16 = 1 << 9;

/// RFC 3986 §3.2.2 `reg-name` literal bytes (beside `pct-encoded`).
pub(crate) const REG_NAME: u16 = UNRESERVED | SUB_DELIMS;
/// RFC 3986 §3.2.1 `userinfo` literal bytes, and `IPvFuture`'s tail (scanned
/// without triplets).
pub(crate) const USERINFO: u16 = REG_NAME | COLON;
/// RFC 3986 §3.3 `segment-nz-nc` literal bytes (non-zero-length without a colon).
pub(crate) const SEG_NC: u16 = REG_NAME | AT;
/// RFC 3986 §3.3 `pchar` literal bytes.
pub(crate) const PCHAR: u16 = REG_NAME | COLON | AT;
/// RFC 3986 §3.3 path literal bytes.
pub(crate) const PATH: u16 = PCHAR | SLASH;
/// RFC 3986 §3.4 `query` and §3.5 `fragment` literal bytes.
pub(crate) const QUERY: u16 = PATH | QMARK;

const fn class_of_byte(b: u8) -> u16 {
  let mut bits = 0;
  if matches!(b, b'A'..=b'Z' | b'a'..=b'z') {
    bits |= ALPHA | SCHEME | UNRESERVED;
  }
  if matches!(b, b'0'..=b'9') {
    bits |= DIGIT | HEX | SCHEME | UNRESERVED;
  }
  if matches!(b, b'A'..=b'F' | b'a'..=b'f') {
    bits |= HEX;
  }
  if matches!(b, b'+' | b'-' | b'.') {
    bits |= SCHEME;
  }
  if matches!(b, b'-' | b'.' | b'_' | b'~') {
    bits |= UNRESERVED;
  }
  if matches!(
    b,
    b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
  ) {
    bits |= SUB_DELIMS;
  }
  if b == b':' {
    bits |= COLON;
  }
  if b == b'@' {
    bits |= AT;
  }
  if b == b'/' {
    bits |= SLASH;
  }
  if b == b'?' {
    bits |= QMARK;
  }
  bits
}

const CLASS: [u16; 256] = {
  let mut table = [0; 256];
  let mut i = 0u8;
  loop {
    if let Some(slot) = table.get_mut(i as usize) {
      *slot = class_of_byte(i);
    }
    if i == u8::MAX {
      break;
    }
    i = i.saturating_add(1);
  }
  table
};

/// Returns the character-class bitmask for `b`, or `0` for non-URI bytes.
#[inline]
pub(crate) fn class(b: u8) -> u16 {
  CLASS.get(usize::from(b)).copied().unwrap_or(0)
}

/// Advances across bytes matching `mask` only (no percent-encoded triplets).
#[inline]
pub(crate) fn scan(bytes: &[u8], mut i: usize, mask: u16) -> usize {
  while let Some(&b) = bytes.get(i) {
    if (class(b) & mask) == 0 {
      break;
    }
    i = i.saturating_add(1);
  }
  i
}

/// Advances across bytes matching `mask` and valid `%XX` triplets.
///
/// Returns `Err(offset)` if a `%` is not followed by two `HEXDIG` bytes.
#[inline]
pub(crate) fn run(bytes: &[u8], mut i: usize, mask: u16) -> Result<usize, usize> {
  while let Some(&b) = bytes.get(i) {
    if (class(b) & mask) != 0 {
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
  }
  Ok(i)
}
