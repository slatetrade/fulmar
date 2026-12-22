use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn table_d_pct_encode_vectors() {
  let cases: [(IriEncodeSet, &str, &str); 6] = [
    (IUNRESERVED, "café 100%/a?b#c", "café%20100%25%2Fa%3Fb%23c"),
    (IREG_NAME, "bücher.de:80/a", "bücher.de%3A80%2Fa"),
    (
      IPATH,
      "/パス/a b/\u{E000}/\u{202E}/\u{009F}",
      "/パス/a%20b/%EE%80%80/%E2%80%AE/%C2%9F",
    ),
    (
      IQUERY,
      "q=東京&p=\u{E000}&b=\u{202E}&s=a b#c",
      "q=東京&p=\u{E000}&b=%E2%80%AE&s=a%20b%23c",
    ),
    (
      IFRAGMENT,
      "résumé/\u{E000}/\u{202E}#frag",
      "résumé/%EE%80%80/%E2%80%AE%23frag",
    ),
    (IUSERINFO, "üser:p@ss", "üser:p%40ss"),
  ];

  for (set, input, want) in cases {
    assert_eq!(encoded_len(input, set), Some(want.len()), "{input}");
    assert_eq!(
      Rendered::new(format_args!("{}", encode(input, set))).as_str(),
      want,
      "{input}"
    );

    let mut short = [0x99u8; 128];
    let err = encode_into(input, set, &mut short[..want.len() - 1]).unwrap_err();
    assert_eq!(err.need, want.len());
    assert_eq!(err.have, want.len() - 1);
    assert!(short[..want.len() - 1].iter().all(|&b| b == 0x99));

    let mut buf = [0u8; 128];
    let n = encode_into(input, set, &mut buf).unwrap();
    assert_eq!(n, want.len());
    assert_eq!(&buf[..n], want.as_bytes(), "{input}");
  }
}

#[test]
fn encode_set_predicates_remove_ascii_and_bidi_exclusion() {
  let stricter = IQUERY
    .remove_ascii(b'&')
    .remove_ascii(b'=')
    .remove_ascii(0xFF);
  assert!(!stricter.contains_char('&'));
  assert!(!stricter.contains_char('='));
  assert!(stricter.contains_char('?'));
  assert!(stricter.contains_char('\u{E000}'));
  assert!(stricter.contains_char('é'));

  // All 12 UAX #9 Bidi_Control scalars are excluded from every set.
  let bidi_chars = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
  ];
  for set in [
    IUNRESERVED,
    IUSERINFO,
    IREG_NAME,
    IPCHAR,
    IPATH,
    IQUERY,
    IFRAGMENT,
  ] {
    for ch in bidi_chars {
      assert!(!set.contains_char(ch), "bidi U+{:04X} leaked", ch as u32);
    }
    assert!(!set.contains_char('%'));
    assert!(!set.contains_char(' '));
    assert!(set.contains_char('a'));
    assert!(set.contains_char('é'));
  }

  assert!(IQUERY.contains_char('\u{E000}'));
  assert!(IQUERY.contains_char('\u{10FFFD}'));
  assert!(!IPATH.contains_char('\u{E000}'));
  assert!(!IFRAGMENT.contains_char('\u{E000}'));
  assert!(IPCHAR.contains_char('@'));
  assert!(!IPCHAR.contains_char('/'));
}

#[test]
fn debug_redaction_withholds_all_nine_spec_markers() {
  let full =
    "https://s3cr3t-üs3r:p4ss-ö@priv-höst.internal:8443/s3ns1t1ve/päth?t0k3n=αβγ\u{E000}#fr4g-秘密";
  let markers = [
    "s3cr3t",
    "üs3r",
    "p4ss",
    "priv-höst",
    "8443",
    "s3ns1t1ve",
    "t0k3n",
    "αβγ",
    "秘密",
  ];
  let enc = encode(full, IUNRESERVED);
  assert_withholds_all(&enc, full.as_bytes(), &markers);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn heap_encode_to_cow_borrows_when_unchanged() {
  use std::borrow::Cow;

  assert!(matches!(
    encode_to_cow("café-123_~.", IUNRESERVED),
    Cow::Borrowed("café-123_~.")
  ));
  assert!(matches!(
    encode_to_cow("café 100%", IUNRESERVED),
    Cow::Owned(ref s) if s == "café%20100%25"
  ));
  assert!(matches!(
    encode_to_cow("p=\u{E000}", IQUERY),
    Cow::Borrowed("p=\u{E000}")
  ));
  assert!(matches!(
    encode_to_cow("b=\u{202E}", IQUERY),
    Cow::Owned(ref s) if s == "b=%E2%80%AE"
  ));
}
