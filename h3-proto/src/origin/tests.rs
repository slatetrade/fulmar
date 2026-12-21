use super::*;

#[test]
fn ascii_origin_validation() {
  for valid in [
    "https://example.com",
    "https://example.com:443",
    "http://127.0.0.1:8080",
    "https://[::1]:8443",
    "https://[2001:db8::1]",
    "https://sub.example.co.uk:65535",
    "h3+tls://a-b.example",
  ] {
    assert!(is_valid_ascii_origin(valid.as_bytes()), "{valid}");
  }

  for invalid in [
    "",
    "example.com",
    "://example.com",
    "1http://example.com",
    "https://",
    "https://example.com/",
    "https://example.com/path",
    "https://example.com?q=1",
    "https://example.com#frag",
    "https://user@example.com",
    "https://example.com:",
    "https://example.com:65536",
    "https://example.com:abc",
    "https://[::1]:",
    "https://[::1]extra",
    "https://bad host",
    " https://example.com",
    "https://example.com\r\n",
    "https://caf\u{00e9}.example",
  ] {
    assert!(!is_valid_ascii_origin(invalid.as_bytes()), "{invalid:?}");
  }
}

#[test]
fn encode_decode_origin_payload_roundtrip() {
  let origins = ["https://example.com", "https://api.example.com:8443"];
  let mut buf = [0u8; 128];
  let n = encode_origin_payload(origins, &mut buf).expect("encode");
  assert_eq!(validate_origin_payload(&buf[..n]), Ok(2));

  let mut iter = decode_origin_payload(&buf[..n]);
  assert_eq!(iter.next(), Some(Ok("https://example.com")));
  assert_eq!(iter.next(), Some(Ok("https://api.example.com:8443")));
  assert_eq!(iter.next(), None);

  let mut peer = PeerOrigins::new(&buf[..n]);
  assert_eq!(peer.next(), Some("https://example.com"));
  assert_eq!(peer.next(), Some("https://api.example.com:8443"));
  assert_eq!(peer.next(), None);
}

#[test]
fn empty_origin_frame_roundtrip() {
  let mut buf = [0u8; 32];
  let n = encode_origin_frame(core::iter::empty::<&str>(), &mut buf).expect("encode empty");
  assert_eq!(&buf[..n], &[0x0c, 0x00]);
  assert_eq!(validate_origin_payload(&[]), Ok(0));
  assert_eq!(decode_origin_payload(&[]).next(), None);
}

#[test]
fn truncated_and_malformed_origin_payloads_rejected() {
  // 1-byte length prefix.
  assert!(matches!(
    validate_origin_payload(&[0x00]),
    Err(OriginError::Truncated(_))
  ));
  // Length claims 5 bytes, only 3 follow.
  assert!(matches!(
    validate_origin_payload(&[0x00, 0x05, b'a', b'b', b'c']),
    Err(OriginError::Truncated(_))
  ));
  // Valid length prefix, invalid origin syntax.
  assert_eq!(
    validate_origin_payload(&[0x00, 0x04, b'n', b'o', b'p', b'e']),
    Err(OriginError::InvalidOrigin)
  );
  // Zero-length origin entry is invalid.
  assert_eq!(
    validate_origin_payload(&[0x00, 0x00]),
    Err(OriginError::InvalidOrigin)
  );
  // Iter fuses after first error.
  let mut iter = decode_origin_payload(&[0x00, 0x04, b'n', b'o', b'p', b'e', 0x00, 0x00]);
  assert_eq!(iter.next(), Some(Err(OriginError::InvalidOrigin)));
  assert_eq!(iter.next(), None);
}

#[test]
fn origin_bounds_enforced() {
  // Too many origins.
  let mut buf = [0u8; MAX_ORIGIN_PAYLOAD_LEN + 64];
  let too_many = core::iter::repeat_n("http://a", MAX_ORIGINS_PER_FRAME + 1);
  assert_eq!(
    encode_origin_payload(too_many, &mut buf),
    Err(OriginError::TooManyOrigins)
  );

  // Oversize payload.
  let oversize = [0u8; MAX_ORIGIN_PAYLOAD_LEN + 1];
  assert_eq!(
    validate_origin_payload(&oversize),
    Err(OriginError::PayloadTooLarge)
  );

  // Small output buffer.
  let mut tiny = [0u8; 4];
  assert!(matches!(
    encode_origin_payload(["https://example.com"], &mut tiny),
    Err(OriginError::Buffer(_))
  ));
}

#[test]
fn encode_origin_frame_roundtrips_with_frame_header() {
  let origins = ["https://a.example", "https://[::1]:443"];
  let mut buf = [0u8; 128];
  let n = encode_origin_frame(origins, &mut buf).expect("encode frame");
  let (hdr_len, hdr) = frame::decode_header(&buf[..n]).expect("decode header");
  assert_eq!(hdr.kind(), frame::FrameKind::Origin);
  assert_eq!(hdr.length(), (n - hdr_len) as u64);
  assert_eq!(validate_origin_payload(&buf[hdr_len..n]), Ok(2));
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn decode_and_validate_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..=128)) {
      let _ = decode_origin_entry(&bytes);
      let validated = validate_origin_payload(&bytes);
      let mut iter_count = 0usize;
      let mut iter_err = false;
      for item in decode_origin_payload(&bytes) {
        match item {
          Ok(_) => iter_count += 1,
          Err(_) => {
            iter_err = true;
            break;
          }
        }
      }
      if let Ok(expected) = validated {
        prop_assert!(!iter_err);
        prop_assert_eq!(iter_count, expected);
      } else {
        prop_assert!(iter_err);
      }
    }
  }
}
