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
  for res in dec_err.by_ref() {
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

#[test]
fn percent_encode_display_covers_empty_literal_single_heavy_utf8_and_stack_flush() {
  for (input, expected) in [
    (b"".as_slice(), ""),
    (b"abc-._~123".as_slice(), "abc-._~123"),
    (b"a b".as_slice(), "a%20b"),
    (
      b"caf\xC3\xA9 & cr\xC3\xA8me".as_slice(),
      "caf%C3%A9%20%26%20cr%C3%A8me",
    ),
  ] {
    let rendered = Rendered::new(format_args!("{}", encode(input, EncodeSet::UNRESERVED)));
    assert_eq!(rendered.as_str(), expected);
  }

  let exact_flush = [b' '; 20];
  let exact_rendered = Rendered::new(format_args!(
    "{}",
    encode(&exact_flush, EncodeSet::UNRESERVED)
  ));
  assert_eq!(exact_rendered.as_str().len(), 60);
  let (exact_chunks, exact_rem) = exact_rendered.as_str().as_bytes().as_chunks::<3>();
  assert!(exact_rem.is_empty());
  assert!(exact_chunks.iter().all(|chunk| chunk == b"%20"));

  let over_flush = [b' '; 21];
  let over_rendered = Rendered::new(format_args!(
    "{}",
    encode(&over_flush, EncodeSet::UNRESERVED)
  ));
  assert_eq!(over_rendered.as_str().len(), 63);
  let (over_chunks, over_rem) = over_rendered.as_str().as_bytes().as_chunks::<3>();
  assert!(over_rem.is_empty());
  assert!(over_chunks.iter().all(|chunk| chunk == b"%20"));

  let mut mixed = [0xFFu8; 28];
  mixed[25] = b'o';
  mixed[26] = b'k';
  mixed[27] = b' ';
  let mixed_rendered = Rendered::new(format_args!("{}", encode(&mixed, EncodeSet::UNRESERVED)));
  let mut expected = [0u8; 25 * 3 + 2 + 3];
  let (prefix_chunks, prefix_rem) = expected[..75].as_chunks_mut::<3>();
  assert!(prefix_rem.is_empty());
  for chunk in prefix_chunks {
    *chunk = *b"%FF";
  }
  expected[75] = b'o';
  expected[76] = b'k';
  expected[77..80].copy_from_slice(b"%20");
  assert_eq!(mixed_rendered.as_str().as_bytes(), &expected);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn encode_to_cow_covers_empty_borrowed_single_and_heavy_utf8() {
  use std::borrow::Cow;

  let empty = b"";
  let empty_out = encode_to_cow(empty, EncodeSet::UNRESERVED);
  assert!(matches!(empty_out, Cow::Borrowed("")));
  assert_eq!(empty_out.as_ptr(), empty.as_ptr());

  let plain = b"abc-._~123";
  let plain_out = encode_to_cow(plain, EncodeSet::UNRESERVED);
  assert!(matches!(plain_out, Cow::Borrowed("abc-._~123")));
  assert_eq!(plain_out.as_ptr(), plain.as_ptr());

  let single_out = encode_to_cow(b"a b", EncodeSet::UNRESERVED);
  assert!(matches!(single_out, Cow::Owned(ref s) if s == "a%20b"));

  let heavy = "caf\u{00E9} & cr\u{00E8}me".as_bytes();
  let heavy_out = encode_to_cow(heavy, EncodeSet::UNRESERVED);
  assert!(matches!(heavy_out, Cow::Owned(ref s) if s == "caf%C3%A9%20%26%20cr%C3%A8me"));

  let raw_out = encode_to_cow(&[0xFF, 0x00, 0x80], EncodeSet::UNRESERVED);
  assert!(matches!(raw_out, Cow::Owned(ref s) if s == "%FF%00%80"));

  let long_utf8 = "€".repeat(25);
  let long_out = encode_to_cow(long_utf8.as_bytes(), EncodeSet::UNRESERVED);
  let need = encoded_len(long_utf8.as_bytes(), EncodeSet::UNRESERVED).unwrap();
  let mut into_buf = std::vec![0u8; need];
  assert_eq!(
    encode_into(long_utf8.as_bytes(), EncodeSet::UNRESERVED, &mut into_buf),
    Ok(need)
  );
  assert!(matches!(long_out, Cow::Owned(_)));
  assert_eq!(long_out.as_bytes(), into_buf.as_slice());
  assert_eq!(
    long_out.as_ref(),
    Rendered::new(format_args!(
      "{}",
      encode(long_utf8.as_bytes(), EncodeSet::UNRESERVED)
    ))
    .as_str()
  );
}
