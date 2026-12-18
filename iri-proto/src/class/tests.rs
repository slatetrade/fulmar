use super::*;

const UCSCHAR_RANGES: [(u32, u32); 17] = [
  (0x00A0, 0xD7FF),
  (0xF900, 0xFDCF),
  (0xFDF0, 0xFFEF),
  (0x1_0000, 0x1_FFFD),
  (0x2_0000, 0x2_FFFD),
  (0x3_0000, 0x3_FFFD),
  (0x4_0000, 0x4_FFFD),
  (0x5_0000, 0x5_FFFD),
  (0x6_0000, 0x6_FFFD),
  (0x7_0000, 0x7_FFFD),
  (0x8_0000, 0x8_FFFD),
  (0x9_0000, 0x9_FFFD),
  (0xA_0000, 0xA_FFFD),
  (0xB_0000, 0xB_FFFD),
  (0xC_0000, 0xC_FFFD),
  (0xD_0000, 0xD_FFFD),
  (0xE_1000, 0xE_FFFD),
];

const IPRIVATE_RANGES: [(u32, u32); 3] = [
  (0xE000, 0xF8FF),
  (0xF_0000, 0xF_FFFD),
  (0x10_0000, 0x10_FFFD),
];

const BIDI_CONTROLS: [u32; 12] = [
  0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
];

fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
  ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

fn is_alpha(b: u8) -> bool {
  b.is_ascii_alphabetic()
}

fn is_digit(b: u8) -> bool {
  b.is_ascii_digit()
}

fn is_hex(b: u8) -> bool {
  b.is_ascii_hexdigit()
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
fn ucschar_all_17_ranges_and_boundaries() {
  for &(lo, hi) in &UCSCHAR_RANGES {
    for cp in [
      lo.saturating_sub(1),
      lo,
      lo.saturating_add(1),
      lo + (hi - lo) / 2,
      hi.saturating_sub(1),
      hi,
      hi.saturating_add(1),
    ] {
      if let Some(ch) = char::from_u32(cp) {
        assert_eq!(
          is_ucschar(ch),
          in_ranges(cp, &UCSCHAR_RANGES),
          "ucschar mismatch at U+{cp:04X}"
        );
      }
    }
  }

  for cp in 0x0000u32..=0xFFFFu32 {
    if let Some(ch) = char::from_u32(cp) {
      assert_eq!(
        is_ucschar(ch),
        in_ranges(cp, &UCSCHAR_RANGES),
        "BMP ucschar mismatch at U+{cp:04X}"
      );
    }
  }

  // Plane 14 tags (0xE0000..=0xE0FFF) and plane 15/16 PUA must be excluded from ucschar.
  for cp in [
    0xE_0000, 0xE_0001, 0xE_007F, 0xE_0FFF, 0xF_0000, 0xF_FFFD, 0x10_0000, 0x10_FFFD,
  ] {
    let ch = char::from_u32(cp).expect("valid scalar");
    assert!(!is_ucschar(ch), "U+{cp:04X} must not be ucschar");
  }
}

#[test]
fn iprivate_all_3_ranges_and_boundaries() {
  for &(lo, hi) in &IPRIVATE_RANGES {
    for cp in [
      lo.saturating_sub(1),
      lo,
      lo.saturating_add(1),
      lo + (hi - lo) / 2,
      hi.saturating_sub(1),
      hi,
      hi.saturating_add(1),
    ] {
      if let Some(ch) = char::from_u32(cp) {
        let expected = in_ranges(cp, &IPRIVATE_RANGES);
        assert_eq!(is_iprivate(ch), expected, "iprivate mismatch at U+{cp:04X}");
        assert!(
          !(is_iprivate(ch) && is_ucschar(ch)),
          "iprivate and ucschar overlap at U+{cp:04X}"
        );
      }
    }
  }
  // Plane 15/16 noncharacters must be excluded.
  for cp in [0xF_FFFE, 0xF_FFFF, 0x10_FFFE, 0x10_FFFF] {
    let ch = char::from_u32(cp).expect("valid scalar");
    assert!(!is_iprivate(ch), "U+{cp:04X} must not be iprivate");
  }
}

#[test]
fn bidi_format_chars_all_12_scalars_and_neighbors() {
  for &cp in &BIDI_CONTROLS {
    let ch = char::from_u32(cp).expect("valid bidi scalar");
    assert!(is_bidi_format_char(ch), "U+{cp:04X} must be bidi control");
    assert!(
      is_ucschar(ch),
      "RFC 3987 §2.2 ucschar covers U+{cp:04X} at syntax layer"
    );

    if let Some(prev) = char::from_u32(cp - 1) {
      assert_eq!(
        is_bidi_format_char(prev),
        BIDI_CONTROLS.contains(&(cp - 1)),
        "neighbor U+{:04X}",
        cp - 1
      );
    }
    if let Some(next) = char::from_u32(cp + 1) {
      assert_eq!(
        is_bidi_format_char(next),
        BIDI_CONTROLS.contains(&(cp + 1)),
        "neighbor U+{:04X}",
        cp + 1
      );
    }
  }
}

#[test]
fn iunreserved_matches_ascii_unreserved_plus_ucschar() {
  for b in 0u8..=0x7F {
    let ch = char::from(b);
    assert_eq!(
      is_iunreserved(ch),
      is_unreserved(b),
      "ASCII iunreserved mismatch at {b:#04x}"
    );
  }
  for &(lo, hi) in &UCSCHAR_RANGES {
    for cp in [lo, hi] {
      let ch = char::from_u32(cp).expect("valid scalar");
      assert!(is_iunreserved(ch), "U+{cp:04X} must be iunreserved");
    }
  }
  for &(lo, hi) in &IPRIVATE_RANGES {
    for cp in [lo, hi] {
      let ch = char::from_u32(cp).expect("valid scalar");
      assert!(
        !is_iunreserved(ch),
        "iprivate U+{cp:04X} is not iunreserved"
      );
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

#[test]
fn hex_digit_and_parse_pct_cover_all_bytes() {
  for b in 0u8..=u8::MAX {
    let got = hex_digit(b);
    let want = match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'A'..=b'F' => Some(b - b'A' + 10),
      b'a'..=b'f' => Some(b - b'a' + 10),
      _ => None,
    };
    assert_eq!(got, want, "hex_digit at {b:#04x}");
  }
  assert_eq!(parse_pct(b"%C3%A9", 0), Some(0xC3));
  assert_eq!(parse_pct(b"%c3%a9", 3), Some(0xA9));
  assert_eq!(parse_pct(b"%2", 0), None);
  assert_eq!(parse_pct(b"%2G", 0), None);
  assert_eq!(parse_pct(b"abc", 0), None);
}

#[test]
fn decode_str_char_and_strict_utf8_non_ascii() {
  assert_eq!(decode_str_char("aé𐌀", 0), Some(('a', 1)));
  assert_eq!(decode_str_char("aé𐌀", 1), Some(('é', 2)));
  assert_eq!(decode_str_char("aé𐌀", 3), Some(('𐌀', 4)));
  assert_eq!(decode_str_char("aé𐌀", 7), None);

  assert_eq!(decode_utf8_non_ascii(&[0xC3, 0xA9]), Some(('é', 2)));
  assert_eq!(
    decode_utf8_non_ascii(&[0xEE, 0x80, 0x80]),
    Some(('\u{E000}', 3))
  );
  assert_eq!(
    decode_utf8_non_ascii(&[0xF0, 0x90, 0x8C, 0x80]),
    Some(('𐌀', 4))
  );
  // Boundary valid scalars: U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+10FFFF
  assert_eq!(decode_utf8_non_ascii(&[0xC2, 0x80]), Some(('\u{0080}', 2)));
  assert_eq!(decode_utf8_non_ascii(&[0xDF, 0xBF]), Some(('\u{07FF}', 2)));
  assert_eq!(
    decode_utf8_non_ascii(&[0xE0, 0xA0, 0x80]),
    Some(('\u{0800}', 3))
  );
  assert_eq!(
    decode_utf8_non_ascii(&[0xED, 0x9F, 0xBF]),
    Some(('\u{D7FF}', 3))
  );
  assert_eq!(
    decode_utf8_non_ascii(&[0xF4, 0x8F, 0xBF, 0xBF]),
    Some(('\u{10FFFF}', 4))
  );

  // Reject ASCII, continuation, overlongs, surrogates, > U+10FFFF, and truncated sequences.
  assert_eq!(decode_utf8_non_ascii(b"a"), None);
  assert_eq!(decode_utf8_non_ascii(&[0x80]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xC0, 0xAF]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xC1, 0xBF]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xE0, 0x9F, 0xBF]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xED, 0xA0, 0x80]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xED, 0xBF, 0xBF]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xF0, 0x8F, 0xBF, 0xBF]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xF4, 0x90, 0x80, 0x80]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xF5, 0x80, 0x80, 0x80]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xC3]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xE2, 0x82]), None);
  assert_eq!(decode_utf8_non_ascii(&[0xF0, 0x90, 0x8C]), None);
}
