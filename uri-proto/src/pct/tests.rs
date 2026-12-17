use super::*;
use crate::{
  class,
  debug_probe::{Rendered, assert_withholds_all},
};

fn is_unreserved_abnf(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delims_abnf(b: u8) -> bool {
  matches!(
    b,
    b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
  )
}

fn is_userinfo_abnf(b: u8) -> bool {
  is_unreserved_abnf(b) || is_sub_delims_abnf(b) || b == b':'
}

fn is_pchar_abnf(b: u8) -> bool {
  is_unreserved_abnf(b) || is_sub_delims_abnf(b) || b == b':' || b == b'@'
}

fn is_path_abnf(b: u8) -> bool {
  is_pchar_abnf(b) || b == b'/'
}

fn is_query_abnf(b: u8) -> bool {
  is_pchar_abnf(b) || b == b'/' || b == b'?'
}

#[test]
fn encode_sets_match_abnf_byte_by_byte_and_exact_sizes() {
  let sets = [
    (
      "UNRESERVED",
      EncodeSet::UNRESERVED,
      66usize,
      class::UNRESERVED,
      is_unreserved_abnf as fn(u8) -> bool,
    ),
    (
      "PCHAR",
      EncodeSet::PCHAR,
      79usize,
      class::PCHAR,
      is_pchar_abnf as fn(u8) -> bool,
    ),
    (
      "PATH",
      EncodeSet::PATH,
      80usize,
      class::PATH,
      is_path_abnf as fn(u8) -> bool,
    ),
    (
      "USERINFO",
      EncodeSet::USERINFO,
      78usize,
      class::USERINFO,
      is_userinfo_abnf as fn(u8) -> bool,
    ),
    (
      "QUERY",
      EncodeSet::QUERY,
      81usize,
      class::QUERY,
      is_query_abnf as fn(u8) -> bool,
    ),
  ];

  for (name, set, expected_len, class_mask, abnf) in sets {
    let mut count = 0usize;
    for b in 0u8..=u8::MAX {
      let in_set = set.contains(b);
      assert_eq!(in_set, abnf(b), "{name} mismatch against ABNF at {b:#04x}");
      assert_eq!(
        in_set,
        (class::class(b) & class_mask) != 0,
        "{name} mismatch against class table at {b:#04x}"
      );
      if b >= 0x80 {
        assert!(!in_set, "{name} must not include non-ASCII byte {b:#04x}");
      }
      if in_set {
        count += 1;
      }
    }
    assert_eq!(count, expected_len, "{name} size mismatch");
    assert!(!set.contains(b'%'), "{name} must never leave '%' literal");
    assert!(!set.contains(b' '), "{name} must never leave SP literal");
    assert_eq!(set.remove(0x80), set);
    assert_eq!(set.remove(0xFF), set);
    assert_eq!(set.remove(b'%'), set);
    assert_eq!(set.remove(b' '), set);
  }
}

#[test]
fn encode_set_debug_prints_sorted_literal_bytes_and_unreserved_is_pinned() {
  assert_eq!(
    Rendered::debug(&EncodeSet::UNRESERVED).as_str(),
    "EncodeSet(\"-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~\")"
  );

  for set in [
    EncodeSet::UNRESERVED,
    EncodeSet::USERINFO,
    EncodeSet::PCHAR,
    EncodeSet::PATH,
    EncodeSet::QUERY,
    EncodeSet::QUERY.remove(b'&').remove(b'=').remove(b'+'),
  ] {
    let rendered = Rendered::debug(&set);
    let inner = rendered
      .as_str()
      .strip_prefix("EncodeSet(\"")
      .and_then(|s| s.strip_suffix("\")"))
      .expect("EncodeSet Debug format");
    let bytes = inner.as_bytes();
    assert!(bytes.windows(2).all(|w| w[0] < w[1]));
    for b in 0u8..=u8::MAX {
      assert_eq!(set.contains(b), bytes.contains(&b));
    }
  }
}

#[test]
fn debug_redaction_withholds_markers_on_percent_encode_decode_and_errors() {
  let enc = encode(b"SECRET_MARKER", EncodeSet::UNRESERVED);
  assert_withholds_all(&enc, b"SECRET_MARKER", &["SECRET", "MARKER"]);
  let enc_debug = Rendered::debug(&enc);
  assert!(enc_debug.as_str().contains("input_len: 13"));
  assert!(enc_debug.as_str().contains("EncodeSet("));

  let mut dec = decode(b"SECRET%5FMARKER");
  assert_withholds_all(&dec, b"SECRET%5FMARKER", &["SECRET", "MARKER"]);
  assert_eq!(dec.next(), Some(Ok(b'S')));
  assert_withholds_all(&dec, b"SECRET%5FMARKER", &["SECRET", "MARKER"]);

  let mut dec_err = decode(b"SECRET%ZZ");
  while let Some(res) = dec_err.next() {
    if let Err(err) = res {
      assert_withholds_all(&err, b"SECRET%ZZ", &["SECRET"]);
      assert!(
        !Rendered::new(format_args!("{err}"))
          .as_str()
          .contains("SECRET")
      );
    }
  }
  assert_withholds_all(&dec_err, b"SECRET%ZZ", &["SECRET"]);
  assert!(Rendered::debug(&dec_err).as_str().contains("failed: true"));

  let mut small = [0u8; 2];
  let into_err = decode_into(b"SECRET%ZZ", &mut small).unwrap_err();
  assert_withholds_all(&into_err, b"SECRET%ZZ", &["SECRET"]);
  assert!(
    !Rendered::new(format_args!("{into_err}"))
      .as_str()
      .contains("SECRET")
  );

  let mut buf = [0u8; 1];
  let cap_err = decode_into(b"SECRET", &mut buf).unwrap_err();
  assert_withholds_all(&cap_err, b"SECRET", &["SECRET"]);
  assert!(
    !Rendered::new(format_args!("{cap_err}"))
      .as_str()
      .contains("SECRET")
  );
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn debug_redaction_withholds_markers_on_decode_utf8_error() {
  let err_pct = decode_utf8(b"SECRET%4").unwrap_err();
  assert_withholds_all(&err_pct, b"SECRET%4", &["SECRET"]);
  assert!(
    !Rendered::new(format_args!("{err_pct}"))
      .as_str()
      .contains("SECRET")
  );

  let err_utf8 = decode_utf8(b"SECRET%FF").unwrap_err();
  assert_withholds_all(&err_utf8, b"SECRET%FF", &["SECRET"]);
  assert!(
    !Rendered::new(format_args!("{err_utf8}"))
      .as_str()
      .contains("SECRET")
  );
}

#[test]
fn errors_implement_display_and_source() {
  let trunc = DecodeError::new(DecodeErrorKind::Truncated, 3);
  assert_eq!(trunc.kind(), DecodeErrorKind::Truncated);
  assert_eq!(trunc.at(), 3);
  assert_eq!(
    Rendered::new(format_args!("{trunc}")).as_str(),
    "truncated percent-encoding at byte 3"
  );
  let _: &dyn core::error::Error = &trunc;

  let not_hex = DecodeError::new(DecodeErrorKind::NotHex, 0);
  assert_eq!(not_hex.kind(), DecodeErrorKind::NotHex);
  assert_eq!(not_hex.at(), 0);
  assert_eq!(
    Rendered::new(format_args!("{not_hex}")).as_str(),
    "percent-encoding with a non-hex digit at byte 0"
  );

  let into_inv = DecodeIntoError::Invalid(not_hex);
  assert_eq!(
    Rendered::new(format_args!("{into_inv}")).as_str(),
    "percent-encoding with a non-hex digit at byte 0"
  );
  assert!(core::error::Error::source(&into_inv).is_some());

  let into_small = DecodeIntoError::BufferTooSmall(BufferTooSmall { need: 4, have: 1 });
  assert_eq!(
    Rendered::new(format_args!("{into_small}")).as_str(),
    "output buffer too small: need 4, have 1"
  );
  assert!(core::error::Error::source(&into_small).is_some());
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn decode_utf8_error_implements_display_and_source() {
  let err_pct = decode_utf8(b"%").unwrap_err();
  assert_eq!(
    Rendered::new(format_args!("{err_pct}")).as_str(),
    "truncated percent-encoding at byte 0"
  );
  assert!(core::error::Error::source(&err_pct).is_some());

  let err_utf8 = decode_utf8(b"a%FF").unwrap_err();
  let DecodeUtf8Error::NotUtf8(utf8) = err_utf8 else {
    panic!("expected NotUtf8");
  };
  assert_eq!(utf8.valid_up_to(), 1);
  assert!(core::error::Error::source(&err_utf8).is_some());
}

#[test]
fn decode_iterator_is_fused_and_decode_into_validates_before_writing() {
  let mut it = decode(b"a%20%4");
  assert_eq!(it.next(), Some(Ok(b'a')));
  assert_eq!(it.next(), Some(Ok(b' ')));
  assert_eq!(
    it.next(),
    Some(Err(DecodeError::new(DecodeErrorKind::Truncated, 4)))
  );
  assert_eq!(it.next(), None);
  assert_eq!(it.next(), None);
  assert_eq!(it.size_hint(), (0, Some(0)));

  let mut clone_test = decode(b"%41%42");
  assert_eq!(clone_test.next(), Some(Ok(b'A')));
  let mut cloned = clone_test.clone();
  assert_eq!(clone_test.next(), Some(Ok(b'B')));
  assert_eq!(clone_test.next(), None);
  assert_eq!(cloned.next(), Some(Ok(b'B')));
  assert_eq!(cloned.next(), None);

  // Invalid input + empty buffer reports Invalid, not BufferTooSmall, and leaves buffer untouched.
  let mut out = [0xAAu8; 4];
  let err = decode_into(b"%ZZ", &mut []).unwrap_err();
  assert_eq!(
    err,
    DecodeIntoError::Invalid(DecodeError::new(DecodeErrorKind::NotHex, 0))
  );
  let err2 = decode_into(b"ab%4", &mut out[..1]).unwrap_err();
  assert_eq!(
    err2,
    DecodeIntoError::Invalid(DecodeError::new(DecodeErrorKind::Truncated, 2))
  );
  assert_eq!(out, [0xAA; 4]);

  // Exact buffer and oversized buffer only touch written prefix.
  assert_eq!(decode_into(b"%41%42", &mut out[..2]), Ok(2));
  assert_eq!(out, [b'A', b'B', 0xAA, 0xAA]);
}

#[test]
fn encode_into_leaves_short_buffer_untouched_and_writes_exact_prefix() {
  let mut buf = [0x55u8; 8];
  for cap in 0..5 {
    assert_eq!(
      encode_into(b"a b", EncodeSet::UNRESERVED, &mut buf[..cap]),
      Err(BufferTooSmall { need: 5, have: cap })
    );
    assert_eq!(buf, [0x55u8; 8]);
  }
  assert_eq!(
    encode_into(b"a b", EncodeSet::UNRESERVED, &mut buf[..5]),
    Ok(5)
  );
  assert_eq!(&buf, b"a%20b\x55\x55\x55");

  let lazy = encode(b"a b", EncodeSet::UNRESERVED);
  assert_eq!(Rendered::new(format_args!("{lazy}")).as_str(), "a%20b");
}
