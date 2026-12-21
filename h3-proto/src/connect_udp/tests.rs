use super::*;

#[test]
fn connect_udp_request_and_response_validation() {
  let valid_req = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example:443"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ("capsule-protocol", "?1"),
  ];
  assert_eq!(validate_connect_udp_request(valid_req), Ok(()));

  // Without optional Capsule-Protocol header is also valid for request/response.
  assert_eq!(
    validate_connect_udp_request(valid_req[..5].iter().copied()),
    Ok(())
  );

  // Wrong protocol rejected.
  let wrong_proto = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
  ];
  assert_eq!(
    validate_connect_udp_request(wrong_proto),
    Err(ConnectUdpError::InvalidRequest)
  );

  // Capsule-Protocol: ?0 or malformed rejected.
  let bad_cap = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ("capsule-protocol", "?0"),
  ];
  assert_eq!(
    validate_connect_udp_request(bad_cap),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );

  // Duplicate Capsule-Protocol rejected.
  let dup_cap = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ("capsule-protocol", "?1"),
    ("capsule-protocol", "?1"),
  ];
  assert_eq!(
    validate_connect_udp_request(dup_cap),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );

  // Valid 2xx response vs 4xx response.
  assert_eq!(
    validate_connect_udp_response([(":status", "200"), ("capsule-protocol", "?1")]),
    Ok(())
  );
  assert_eq!(
    validate_connect_udp_response([(":status", "403")]),
    Err(ConnectUdpError::InvalidResponse)
  );
  assert_eq!(
    validate_connect_udp_response([(":status", "200"), ("capsule-protocol", "bogus")]),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );
}

#[test]
fn well_known_masque_udp_path_parsing() {
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/192.0.2.6/443/"),
    Ok(("192.0.2.6", 443))
  );
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/example.com/53/"),
    Ok(("example.com", 53))
  );
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/2001%3Adb8%3A%3A1/65535/"),
    Ok(("2001%3Adb8%3A%3A1", 65535))
  );

  for bad in [
    "/.well-known/masque/udp/192.0.2.6/443",
    "/.well-known/masque/udp//443/",
    "/.well-known/masque/udp/192.0.2.6/0/",
    "/.well-known/masque/udp/192.0.2.6/0443/",
    "/.well-known/masque/udp/192.0.2.6/65536/",
    "/.well-known/masque/udp/192.0.2.6/443/extra/",
    "/.well-known/masque/udp/192.0.2.6/443/?q=1",
    "/.well-known/masque/udp/bad%ZZ/443/",
    "/.well-known/masque/udp/[::1]/443/",
    "/other/192.0.2.6/443/",
  ] {
    assert_eq!(
      parse_well_known_masque_udp_path(bad),
      Err(ConnectUdpError::InvalidTargetPath),
      "{bad}"
    );
  }
}

#[test]
fn udp_context_payload_codec_roundtrip() {
  let mut buf = [0u8; 32];
  let n = encode_udp_payload(b"dns-query", &mut buf[..10]).unwrap();
  assert_eq!(n, 10);
  assert_eq!(buf[0], 0x00);
  let decoded = decode_udp_payload(&buf[..n]).unwrap();
  assert!(decoded.is_udp_packet());
  assert_eq!(decoded.context_id(), 0);
  assert_eq!(decoded.payload(), b"dns-query");

  // Non-zero context ID preserved so caller can drop unknown extensions.
  let n2 = encode_udp_context_payload(64, b"ext", &mut buf[..5]).unwrap();
  let dec2 = decode_udp_payload(&buf[..n2]).unwrap();
  assert!(!dec2.is_udp_packet());
  assert_eq!(dec2.context_id(), 64);
  assert_eq!(dec2.payload(), b"ext");

  // Truncated / empty rejected.
  assert!(matches!(
    decode_udp_payload(&[]),
    Err(ConnectUdpError::Truncated(_))
  ));
  assert!(matches!(
    encode_udp_payload(b"abc", &mut buf[..3]),
    Err(ConnectUdpError::Buffer(_))
  ));
}
