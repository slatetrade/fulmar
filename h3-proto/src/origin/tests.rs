use super::*;

#[test]
fn ascii_origin_validation() {
  for valid in [
    "https://example.com",
    "https://a%6a.example",
    "https://example.com:8443",
    "https://example.com:80",
    "http://127.0.0.1:8080",
    "http://example.com:443",
    "https://[::1]:8443",
    "https://[2001:db8::1]",
    "https://[::ffff:192.0.2.128]:8443",
    "https://[::]",
    "https://[2001:db8:1:2:3:4:5:6]",
    "https://[v1.fe80::1]",
    "https://sub.example.co.uk:65535",
    "h3+tls://a-b.example:443",
  ] {
    assert!(is_valid_ascii_origin(valid.as_bytes()), "{valid}");
    // Incremental byte-by-byte validator must agree identically.
    let mut v = OriginValidator::new();
    for &b in valid.as_bytes() {
      v.push(b);
    }
    assert!(v.finish(), "streaming {valid}");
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
    "https://example.com:443",
    "HTTPS://EXAMPLE.COM:443",
    "HTTPS://example.com",
    "https://Example.COM",
    "https://[2001:DB8::1]",
    "https://[V1.fe80::1]",
    "https://a%6A.example",
    "https://a%6A",
    "https://[::1]:443",
    "http://example.com:80",
    "ws://example.com:80",
    "wss://example.com:443",
    "https://example.com:0443",
    "https://example.com:08443",
    "https://example.com:00",
    "https://example.com:65536",
    "https://example.com:abc",
    "https://[::1]:",
    "https://[::1]extra",
    "https://[]",
    "https://[:1]",
    "https://[1:]",
    "https://[1:2:3:4:5:6:7:8:9]",
    "https://[1::2::3]",
    "https://[::ffff:256.0.0.1]",
    "https://[::ffff:01.0.0.1]",
    "https://[::ffff:1.2.3]",
    "https://bad host",
    " https://example.com",
    "https://example.com\r\n",
    "https://caf\u{00e9}.example",
    "https://example.com%2",
    "https://example.com%ZZ",
  ] {
    assert!(!is_valid_ascii_origin(invalid.as_bytes()), "{invalid:?}");
    let mut v = OriginValidator::new();
    for &b in invalid.as_bytes() {
      v.push(b);
    }
    assert!(!v.finish(), "streaming {invalid:?}");
  }
}

#[test]
fn encode_decode_origin_payload_roundtrip() {
  let origins = ["https://example.com", "https://api.example.com:8443"];
  let mut buf = [0u8; 128];
  let n = encode_origin_payload(origins, &mut buf).expect("encode");

  let mut iter = decode_origin_payload(&buf[..n]);
  assert_eq!(iter.next(), Some(Ok("https://example.com")));
  assert_eq!(iter.next(), Some(Ok("https://api.example.com:8443")));
  assert_eq!(iter.next(), None);

  let mut peer = PeerOrigins::new(&buf[..n]);
  assert_eq!(peer.next(), Some("https://example.com"));
  assert_eq!(peer.next(), Some("https://api.example.com:8443"));
  assert_eq!(peer.next(), None);
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn origin_iterators_redact_peer_bytes_in_debug() {
  // OriginIter and PeerOrigins must print lengths/positions only, never
  // raw hostnames or decimal byte lists, in both compact and pretty Debug.
  let secret = "https://secret-host-marker.example:8443";
  let mut buf = [0u8; 128];
  let n = encode_origin_payload([secret], &mut buf).unwrap();
  let iter = decode_origin_payload(&buf[..n]);
  let peer = PeerOrigins::new(&buf[..n]);
  let marker_bytes = std::format!("{:?}", b"secret-host-marker".as_slice());
  let marker_list = marker_bytes.trim_start_matches('[').trim_end_matches(']');
  let marker_list_squeezed: std::string::String =
    marker_list.chars().filter(|c| !c.is_whitespace()).collect();
  for rendered in [
    std::format!("{iter:?}"),
    std::format!("{iter:#?}"),
    std::format!("{peer:?}"),
    std::format!("{peer:#?}"),
  ] {
    assert!(
      !rendered.contains("secret-host-marker"),
      "leaked text: {rendered}"
    );
    let squeezed: std::string::String = rendered.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
      !squeezed.contains(&marker_list_squeezed),
      "leaked bytes: {rendered}"
    );
    assert!(rendered.contains("payload_len"));
    assert!(rendered.contains("pos"));
  }
}

#[test]
fn empty_origin_frame_roundtrip() {
  let mut buf = [0u8; 32];
  let n = encode_origin_frame(core::iter::empty::<&str>(), &mut buf).expect("encode empty");
  assert_eq!(&buf[..n], &[0x0c, 0x00]);
  assert_eq!(decode_origin_payload(&[]).next(), None);
}

#[test]
fn truncated_and_malformed_origin_payloads_rejected() {
  // 1-byte length prefix.
  assert!(matches!(
    decode_origin_payload(&[0x00]).next(),
    Some(Err(OriginError::Truncated(_)))
  ));
  // Length claims 5 bytes, only 3 follow.
  assert!(matches!(
    decode_origin_payload(&[0x00, 0x05, b'a', b'b', b'c']).next(),
    Some(Err(OriginError::Truncated(_)))
  ));
  // Valid length prefix, invalid origin syntax.
  assert_eq!(
    decode_origin_payload(&[0x00, 0x04, b'n', b'o', b'p', b'e']).next(),
    Some(Err(OriginError::InvalidOrigin))
  );
  // Zero-length origin entry is invalid.
  assert_eq!(
    decode_origin_payload(&[0x00, 0x00]).next(),
    Some(Err(OriginError::InvalidOrigin))
  );
  // Iter reports InvalidOrigin without fusing so callers can skip bad entries,
  // while Truncated fuses iteration.
  let mut mixed = [0u8; 64];
  let prefix = b"\x00\x04nope\x00\x00";
  mixed[..prefix.len()].copy_from_slice(prefix);
  let valid_len =
    encode_origin_payload(["https://ok.example"], &mut mixed[prefix.len()..]).unwrap();
  let mut iter = decode_origin_payload(&mixed[..prefix.len() + valid_len]);
  assert_eq!(iter.next(), Some(Err(OriginError::InvalidOrigin)));
  assert_eq!(iter.next(), Some(Err(OriginError::InvalidOrigin)));
  assert_eq!(iter.next(), Some(Ok("https://ok.example")));
  assert_eq!(iter.next(), None);

  let mut trunc_iter = decode_origin_payload(&[0x00, 0x05, b'a', b'b']);
  assert!(matches!(
    trunc_iter.next(),
    Some(Err(OriginError::Truncated(_)))
  ));
  assert_eq!(trunc_iter.next(), None);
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
    decode_origin_payload(&oversize).next(),
    Some(Err(OriginError::PayloadTooLarge))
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
  let origins = ["https://a.example", "https://[::1]:8443"];
  let mut buf = [0u8; 128];
  let n = encode_origin_frame(origins, &mut buf).expect("encode frame");
  let (hdr_len, hdr) = frame::decode_header(&buf[..n]).expect("decode header");
  assert_eq!(hdr.kind(), frame::FrameKind::Origin);
  assert_eq!(hdr.length(), (n - hdr_len) as u64);
  let mut it = decode_origin_payload(&buf[hdr_len..n]);
  assert_eq!(it.next(), Some(Ok("https://a.example")));
  assert_eq!(it.next(), Some(Ok("https://[::1]:8443")));
  assert_eq!(it.next(), None);
}

#[test]
fn encode_origin_frame_accepts_exact_size_buffers_across_varint_boundary() {
  // Empty ORIGIN frame fits in an exact 2-byte buffer (`[0x0c, 0x00]`).
  let mut exact_empty = [0u8; 2];
  assert_eq!(
    encode_origin_frame(core::iter::empty::<&str>(), &mut exact_empty),
    Ok(2)
  );
  assert_eq!(exact_empty, [0x0c, 0x00]);
  let mut short_empty = [0u8; 1];
  assert!(matches!(
    encode_origin_frame(core::iter::empty::<&str>(), &mut short_empty),
    Err(OriginError::Buffer(_))
  ));

  // Payload length 63 (1-byte length varint): 1 entry of 61 bytes + 2-byte len = 63;
  // exact frame size = 2 + 63 = 65 bytes.
  let origin_61 = "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com";
  assert_eq!(origin_61.len(), 61);
  let mut exact_63 = [0u8; 65];
  assert_eq!(encode_origin_frame([origin_61], &mut exact_63), Ok(65));
  let (hlen, hdr) = frame::decode_header(&exact_63).unwrap();
  assert_eq!(
    (hlen, hdr.kind(), hdr.length()),
    (2, frame::FrameKind::Origin, 63)
  );
  assert_eq!(
    decode_origin_payload(&exact_63[hlen..]).next(),
    Some(Ok(origin_61))
  );

  // Payload length 64 (2-byte length varint): 1 entry of 62 bytes + 2-byte len = 64;
  // exact frame size = 3 + 64 = 67 bytes; 66 bytes must fail with BufferTooSmall.
  let origin_62 = "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com";
  assert_eq!(origin_62.len(), 62);
  let mut exact_64 = [0u8; 67];
  assert_eq!(encode_origin_frame([origin_62], &mut exact_64), Ok(67));
  let (hlen, hdr) = frame::decode_header(&exact_64).unwrap();
  assert_eq!(
    (hlen, hdr.kind(), hdr.length()),
    (3, frame::FrameKind::Origin, 64)
  );
  assert_eq!(
    decode_origin_payload(&exact_64[hlen..]).next(),
    Some(Ok(origin_62))
  );
  let mut short_64 = [0u8; 66];
  assert!(matches!(
    encode_origin_frame([origin_62], &mut short_64),
    Err(OriginError::Buffer(_))
  ));

  // Max payload length 1024 (64 entries of 14 bytes + 2-byte len = 1024):
  // exact frame size = 3 + 1024 = 1027 bytes.
  let origin_14 = "https://aa.com";
  assert_eq!(origin_14.len(), 14);
  let mut exact_max = [0u8; 1027];
  let n = encode_origin_frame(core::iter::repeat_n(origin_14, 64), &mut exact_max)
    .expect("max exact buffer");
  assert_eq!(n, 1027);
  let (hlen, hdr) = frame::decode_header(&exact_max[..n]).unwrap();
  assert_eq!(
    (hlen, hdr.kind(), hdr.length()),
    (3, frame::FrameKind::Origin, 1024)
  );
  let ok_count = decode_origin_payload(&exact_max[hlen..n])
    .filter(|r| r.is_ok())
    .count();
  assert_eq!(ok_count, 64);
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..=128)) {
      let _ = decode_origin_entry(&bytes);
      for item in decode_origin_payload(&bytes) {
        if matches!(item, Err(OriginError::Truncated(_) | OriginError::PayloadTooLarge | OriginError::TooManyOrigins)) {
          break;
        }
      }
    }
  }
}
