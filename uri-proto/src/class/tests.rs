use super::*;

fn is_alpha(b: u8) -> bool {
  matches!(b, b'A'..=b'Z' | b'a'..=b'z')
}

fn is_digit(b: u8) -> bool {
  matches!(b, b'0'..=b'9')
}

fn is_hex(b: u8) -> bool {
  matches!(b, b'0'..=b'9' | b'A'..=b'F' | b'a'..=b'f')
}

fn is_scheme(b: u8) -> bool {
  is_alpha(b) || is_digit(b) || matches!(b, b'+' | b'-' | b'.')
}

fn is_unreserved(b: u8) -> bool {
  is_alpha(b) || is_digit(b) || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delims(b: u8) -> bool {
  matches!(
    b,
    b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
  )
}

#[test]
fn all_256_bytes_match_abnf_rules_bit_by_bit() {
  for b in 0u8..=u8::MAX {
    let c = class(b);
    assert_eq!((c & ALPHA) != 0, is_alpha(b), "ALPHA at {b:#04x}");
    assert_eq!((c & DIGIT) != 0, is_digit(b), "DIGIT at {b:#04x}");
    assert_eq!((c & HEX) != 0, is_hex(b), "HEX at {b:#04x}");
    assert_eq!((c & SCHEME) != 0, is_scheme(b), "SCHEME at {b:#04x}");
    assert_eq!(
      (c & UNRESERVED) != 0,
      is_unreserved(b),
      "UNRESERVED at {b:#04x}"
    );
    assert_eq!(
      (c & SUB_DELIMS) != 0,
      is_sub_delims(b),
      "SUB_DELIMS at {b:#04x}"
    );
    assert_eq!((c & COLON) != 0, b == b':', "COLON at {b:#04x}");
    assert_eq!((c & AT) != 0, b == b'@', "AT at {b:#04x}");
    assert_eq!((c & SLASH) != 0, b == b'/', "SLASH at {b:#04x}");
    assert_eq!((c & QMARK) != 0, b == b'?', "QMARK at {b:#04x}");

    assert_eq!(
      (c & REG_NAME) != 0,
      is_unreserved(b) || is_sub_delims(b),
      "REG_NAME at {b:#04x}"
    );
    assert_eq!(
      (c & USERINFO) != 0,
      is_unreserved(b) || is_sub_delims(b) || b == b':',
      "USERINFO at {b:#04x}"
    );
    assert_eq!(
      (c & SEG_NC) != 0,
      is_unreserved(b) || is_sub_delims(b) || b == b'@',
      "SEG_NC at {b:#04x}"
    );
    assert_eq!(
      (c & PCHAR) != 0,
      is_unreserved(b) || is_sub_delims(b) || b == b':' || b == b'@',
      "PCHAR at {b:#04x}"
    );
    assert_eq!(
      (c & PATH) != 0,
      is_unreserved(b) || is_sub_delims(b) || b == b':' || b == b'@' || b == b'/',
      "PATH at {b:#04x}"
    );
    assert_eq!(
      (c & QUERY) != 0,
      is_unreserved(b) || is_sub_delims(b) || b == b':' || b == b'@' || b == b'/' || b == b'?',
      "QUERY at {b:#04x}"
    );

    if b < 0x20 || b == 0x7F || b >= 0x80 || b == b'%' {
      assert_eq!(c, 0, "control/non-ASCII/percent at {b:#04x}");
    }
  }
}

#[test]
fn scan_and_run_handle_percent_escapes_correctly() {
  assert_eq!(scan(b"abc%41", 0, REG_NAME), 3);
  assert_eq!(run(b"abc%41!", 0, REG_NAME), Ok(7));
  assert_eq!(run(b"abc%4", 0, REG_NAME), Err(3));
  assert_eq!(run(b"abc%", 0, REG_NAME), Err(3));
  assert_eq!(run(b"abc%4z", 0, REG_NAME), Err(3));
  assert_eq!(run(b"abc%%41", 0, REG_NAME), Err(3));
}
