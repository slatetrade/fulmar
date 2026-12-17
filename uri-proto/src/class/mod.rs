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

#[rustfmt::skip]
const CLASS: [u16; 256] = [
  class_of_byte(0x00), class_of_byte(0x01), class_of_byte(0x02), class_of_byte(0x03), class_of_byte(0x04), class_of_byte(0x05), class_of_byte(0x06), class_of_byte(0x07), class_of_byte(0x08), class_of_byte(0x09), class_of_byte(0x0a), class_of_byte(0x0b), class_of_byte(0x0c), class_of_byte(0x0d), class_of_byte(0x0e), class_of_byte(0x0f),
  class_of_byte(0x10), class_of_byte(0x11), class_of_byte(0x12), class_of_byte(0x13), class_of_byte(0x14), class_of_byte(0x15), class_of_byte(0x16), class_of_byte(0x17), class_of_byte(0x18), class_of_byte(0x19), class_of_byte(0x1a), class_of_byte(0x1b), class_of_byte(0x1c), class_of_byte(0x1d), class_of_byte(0x1e), class_of_byte(0x1f),
  class_of_byte(0x20), class_of_byte(0x21), class_of_byte(0x22), class_of_byte(0x23), class_of_byte(0x24), class_of_byte(0x25), class_of_byte(0x26), class_of_byte(0x27), class_of_byte(0x28), class_of_byte(0x29), class_of_byte(0x2a), class_of_byte(0x2b), class_of_byte(0x2c), class_of_byte(0x2d), class_of_byte(0x2e), class_of_byte(0x2f),
  class_of_byte(0x30), class_of_byte(0x31), class_of_byte(0x32), class_of_byte(0x33), class_of_byte(0x34), class_of_byte(0x35), class_of_byte(0x36), class_of_byte(0x37), class_of_byte(0x38), class_of_byte(0x39), class_of_byte(0x3a), class_of_byte(0x3b), class_of_byte(0x3c), class_of_byte(0x3d), class_of_byte(0x3e), class_of_byte(0x3f),
  class_of_byte(0x40), class_of_byte(0x41), class_of_byte(0x42), class_of_byte(0x43), class_of_byte(0x44), class_of_byte(0x45), class_of_byte(0x46), class_of_byte(0x47), class_of_byte(0x48), class_of_byte(0x49), class_of_byte(0x4a), class_of_byte(0x4b), class_of_byte(0x4c), class_of_byte(0x4d), class_of_byte(0x4e), class_of_byte(0x4f),
  class_of_byte(0x50), class_of_byte(0x51), class_of_byte(0x52), class_of_byte(0x53), class_of_byte(0x54), class_of_byte(0x55), class_of_byte(0x56), class_of_byte(0x57), class_of_byte(0x58), class_of_byte(0x59), class_of_byte(0x5a), class_of_byte(0x5b), class_of_byte(0x5c), class_of_byte(0x5d), class_of_byte(0x5e), class_of_byte(0x5f),
  class_of_byte(0x60), class_of_byte(0x61), class_of_byte(0x62), class_of_byte(0x63), class_of_byte(0x64), class_of_byte(0x65), class_of_byte(0x66), class_of_byte(0x67), class_of_byte(0x68), class_of_byte(0x69), class_of_byte(0x6a), class_of_byte(0x6b), class_of_byte(0x6c), class_of_byte(0x6d), class_of_byte(0x6e), class_of_byte(0x6f),
  class_of_byte(0x70), class_of_byte(0x71), class_of_byte(0x72), class_of_byte(0x73), class_of_byte(0x74), class_of_byte(0x75), class_of_byte(0x76), class_of_byte(0x77), class_of_byte(0x78), class_of_byte(0x79), class_of_byte(0x7a), class_of_byte(0x7b), class_of_byte(0x7c), class_of_byte(0x7d), class_of_byte(0x7e), class_of_byte(0x7f),
  class_of_byte(0x80), class_of_byte(0x81), class_of_byte(0x82), class_of_byte(0x83), class_of_byte(0x84), class_of_byte(0x85), class_of_byte(0x86), class_of_byte(0x87), class_of_byte(0x88), class_of_byte(0x89), class_of_byte(0x8a), class_of_byte(0x8b), class_of_byte(0x8c), class_of_byte(0x8d), class_of_byte(0x8e), class_of_byte(0x8f),
  class_of_byte(0x90), class_of_byte(0x91), class_of_byte(0x92), class_of_byte(0x93), class_of_byte(0x94), class_of_byte(0x95), class_of_byte(0x96), class_of_byte(0x97), class_of_byte(0x98), class_of_byte(0x99), class_of_byte(0x9a), class_of_byte(0x9b), class_of_byte(0x9c), class_of_byte(0x9d), class_of_byte(0x9e), class_of_byte(0x9f),
  class_of_byte(0xa0), class_of_byte(0xa1), class_of_byte(0xa2), class_of_byte(0xa3), class_of_byte(0xa4), class_of_byte(0xa5), class_of_byte(0xa6), class_of_byte(0xa7), class_of_byte(0xa8), class_of_byte(0xa9), class_of_byte(0xaa), class_of_byte(0xab), class_of_byte(0xac), class_of_byte(0xad), class_of_byte(0xae), class_of_byte(0xaf),
  class_of_byte(0xb0), class_of_byte(0xb1), class_of_byte(0xb2), class_of_byte(0xb3), class_of_byte(0xb4), class_of_byte(0xb5), class_of_byte(0xb6), class_of_byte(0xb7), class_of_byte(0xb8), class_of_byte(0xb9), class_of_byte(0xba), class_of_byte(0xbb), class_of_byte(0xbc), class_of_byte(0xbd), class_of_byte(0xbe), class_of_byte(0xbf),
  class_of_byte(0xc0), class_of_byte(0xc1), class_of_byte(0xc2), class_of_byte(0xc3), class_of_byte(0xc4), class_of_byte(0xc5), class_of_byte(0xc6), class_of_byte(0xc7), class_of_byte(0xc8), class_of_byte(0xc9), class_of_byte(0xca), class_of_byte(0xcb), class_of_byte(0xcc), class_of_byte(0xcd), class_of_byte(0xce), class_of_byte(0xcf),
  class_of_byte(0xd0), class_of_byte(0xd1), class_of_byte(0xd2), class_of_byte(0xd3), class_of_byte(0xd4), class_of_byte(0xd5), class_of_byte(0xd6), class_of_byte(0xd7), class_of_byte(0xd8), class_of_byte(0xd9), class_of_byte(0xda), class_of_byte(0xdb), class_of_byte(0xdc), class_of_byte(0xdd), class_of_byte(0xde), class_of_byte(0xdf),
  class_of_byte(0xe0), class_of_byte(0xe1), class_of_byte(0xe2), class_of_byte(0xe3), class_of_byte(0xe4), class_of_byte(0xe5), class_of_byte(0xe6), class_of_byte(0xe7), class_of_byte(0xe8), class_of_byte(0xe9), class_of_byte(0xea), class_of_byte(0xeb), class_of_byte(0xec), class_of_byte(0xed), class_of_byte(0xee), class_of_byte(0xef),
  class_of_byte(0xf0), class_of_byte(0xf1), class_of_byte(0xf2), class_of_byte(0xf3), class_of_byte(0xf4), class_of_byte(0xf5), class_of_byte(0xf6), class_of_byte(0xf7), class_of_byte(0xf8), class_of_byte(0xf9), class_of_byte(0xfa), class_of_byte(0xfb), class_of_byte(0xfc), class_of_byte(0xfd), class_of_byte(0xfe), class_of_byte(0xff),
];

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
