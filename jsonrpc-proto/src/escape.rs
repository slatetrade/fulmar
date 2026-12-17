use std::vec::Vec;

const fn hex_nibble(nibble: u8) -> u8 {
  let n = nibble & 0x0f;
  if n < 10 {
    b'0'.saturating_add(n)
  } else {
    b'a'.saturating_add(n.saturating_sub(10))
  }
}

/// Appends `s` as an RFC 8259 §7 JSON string literal (including surrounding
/// quotes), copying plain runs in slices.
pub(crate) fn write_json_str(out: &mut Vec<u8>, s: &str) {
  out.push(b'"');
  let bytes = s.as_bytes();
  let mut start = 0usize;

  for (idx, &byte) in bytes.iter().enumerate() {
    let esc: Option<&[u8]> = match byte {
      b'"' => Some(br#"\""#),
      b'\\' => Some(br#"\\"#),
      0x08 => Some(br#"\b"#),
      0x0C => Some(br#"\f"#),
      0x0A => Some(br#"\n"#),
      0x0D => Some(br#"\r"#),
      0x09 => Some(br#"\t"#),
      0x00..=0x1F => None,
      _ => continue,
    };

    if let Some(plain) = bytes.get(start..idx) {
      out.extend_from_slice(plain);
    }

    match esc {
      Some(seq) => out.extend_from_slice(seq),
      None => {
        let escaped = [
          b'\\',
          b'u',
          b'0',
          b'0',
          hex_nibble(byte >> 4),
          hex_nibble(byte),
        ];
        out.extend_from_slice(&escaped);
      }
    }

    start = idx.saturating_add(1);
  }

  if let Some(tail) = bytes.get(start..) {
    out.extend_from_slice(tail);
  }
  out.push(b'"');
}

/// Writes `value` in base 10 using checked division and remainder.
pub(crate) fn write_u64(out: &mut Vec<u8>, value: u64) {
  if value == 0 {
    out.push(b'0');
    return;
  }

  let mut buf = [0u8; 20];
  let mut pos = buf.len();
  let mut n = value;
  while n != 0 {
    let rem = n.checked_rem(10).unwrap_or(0);
    let digit = u8::try_from(rem).unwrap_or(0);
    pos = pos.saturating_sub(1);
    if let Some(slot) = buf.get_mut(pos) {
      *slot = b'0'.saturating_add(digit);
    }
    n = n.checked_div(10).unwrap_or(0);
  }

  if let Some(digits) = buf.get(pos..) {
    out.extend_from_slice(digits);
  }
}

/// Writes `value` in base 10 without overflowing on `i64::MIN`.
pub(crate) fn write_i64(out: &mut Vec<u8>, value: i64) {
  if value < 0 {
    out.push(b'-');
  }
  write_u64(out, value.unsigned_abs());
}
