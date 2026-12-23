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
  // RFC 9110 §4.2.3 & §16.7: HTTP/HTTPS schemes and Upgrade Tokens (:protocol)
  // are case-insensitive; other schemes rejected.
  for (scheme, proto) in [("HTTPS", "Connect-UDP"), ("HtTp", "CONNECT-UDP")] {
    assert_eq!(
      validate_connect_udp_request([
        (":method", "CONNECT"),
        (":protocol", proto),
        (":scheme", scheme),
        (":authority", "proxy.example"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
      ]),
      Ok(())
    );
  }
  assert_eq!(
    validate_connect_udp_request([
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "ws"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ]),
    Err(ConnectUdpError::InvalidRequest)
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

  // RFC 9297 §3.4: inbound `capsule-protocol` with ?0, malformed, or repeated
  // values MUST be treated as absent (not fatal); strict outbound validation
  // rejects all of them.
  let bad_cap = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ("capsule-protocol", "?0"),
  ];
  assert_eq!(validate_connect_udp_request(bad_cap), Ok(()));
  assert_eq!(
    validate_outbound_connect_udp_request(bad_cap),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );

  // Duplicate Capsule-Protocol: ignored on input, rejected on outbound.
  let dup_cap = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ("capsule-protocol", "?1"),
    ("capsule-protocol", "?1"),
  ];
  assert_eq!(validate_connect_udp_request(dup_cap), Ok(()));
  assert_eq!(
    validate_outbound_connect_udp_request(dup_cap),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );

  // Valid 2xx response vs 4xx response.
  assert_eq!(
    validate_connect_udp_response([(":status", "200"), ("capsule-protocol", "?1")]),
    Ok(())
  );
  assert_eq!(
    validate_outbound_connect_udp_response([(":status", "200"), ("capsule-protocol", "?1")]),
    Ok(())
  );
  assert_eq!(
    validate_connect_udp_response([(":status", "403")]),
    Err(ConnectUdpError::InvalidResponse)
  );
  // RFC 9297 §3.4: unparsable / ?0 / duplicate `capsule-protocol` on input
  // counts as absent (accepted), while outbound validation rejects it.
  assert_eq!(
    validate_connect_udp_response([(":status", "200"), ("capsule-protocol", "bogus")]),
    Ok(())
  );
  assert_eq!(
    validate_outbound_connect_udp_response([(":status", "200"), ("capsule-protocol", "bogus")]),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );
  assert_eq!(
    validate_outbound_connect_udp_response([(":status", "200"), ("capsule-protocol", "?0")]),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );
  assert_eq!(
    validate_outbound_connect_udp_response([
      (":status", "200"),
      ("capsule-protocol", "?1"),
      ("capsule-protocol", "?1"),
    ]),
    Err(ConnectUdpError::InvalidCapsuleProtocol)
  );
  // RFC 9297 §3.2: 204/205/206 responses and content-length/content-type/transfer-encoding forbidden.
  for bad_status in ["204", "205", "206"] {
    assert_eq!(
      validate_connect_udp_response([(":status", bad_status), ("capsule-protocol", "?1")]),
      Err(ConnectUdpError::InvalidResponse),
      "status {bad_status} must be rejected"
    );
  }
  for forbidden in [
    ("content-length", "0"),
    ("content-type", "application/octet-stream"),
    ("transfer-encoding", "chunked"),
  ] {
    assert_eq!(
      validate_connect_udp_request([
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "proxy.example"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
        forbidden,
      ]),
      Err(ConnectUdpError::InvalidRequest)
    );
    assert_eq!(
      validate_connect_udp_response([(":status", "200"), forbidden]),
      Err(ConnectUdpError::InvalidResponse)
    );
  }

  // RFC 9114 §4.3.1: Host matching :authority is accepted; conflicting, empty,
  // or duplicate Host is rejected.
  assert_eq!(
    validate_connect_udp_request([
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
      ("host", "proxy.example"),
    ]),
    Ok(())
  );
  for bad_host in ["other.example", ""] {
    assert_eq!(
      validate_connect_udp_request([
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "proxy.example"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
        ("host", bad_host),
      ]),
      Err(ConnectUdpError::InvalidRequest)
    );
  }
  assert_eq!(
    validate_connect_udp_request([
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
      ("host", "proxy.example"),
      ("host", "proxy.example"),
    ]),
    Err(ConnectUdpError::InvalidRequest)
  );

  // RFC 9114 §§4.1.2-4.2: TE: trailers is request-only (rejected in responses);
  // invalid regular field names and CR/LF/NUL/leading-trailing OWS values are
  // rejected in both requests and responses.
  assert_eq!(
    validate_connect_udp_request([
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "proxy.example"),
      (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
      ("te", "trailers"),
    ]),
    Ok(())
  );
  assert_eq!(
    validate_connect_udp_response([(":status", "200"), ("te", "trailers")]),
    Err(ConnectUdpError::InvalidResponse)
  );
  for bad_field in [
    ("bad name", "ok"),
    ("", "ok"),
    ("x-ctl", "a\r\nb"),
    ("x-nul", "a\0b"),
    ("x-ows", " leading"),
    ("x-ows2", "trailing\t"),
  ] {
    assert_eq!(
      validate_connect_udp_request([
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "proxy.example"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
        bad_field,
      ]),
      Err(ConnectUdpError::InvalidRequest),
      "bad request field {bad_field:?}"
    );
    assert_eq!(
      validate_connect_udp_response([(":status", "200"), bad_field]),
      Err(ConnectUdpError::InvalidResponse),
      "bad response field {bad_field:?}"
    );
  }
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
    parse_well_known_masque_udp_path("/.well-known/masque/udp/example.org/00443/"),
    Ok(("example.org", 443))
  );
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/2001%3Adb8%3A%3A1/65535/"),
    Ok(("2001%3Adb8%3A%3A1", 65535))
  );

  for bad in [
    "/.well-known/masque/udp/192.0.2.6/443",
    "/.well-known/masque/udp//443/",
    "/.well-known/masque/udp/192.0.2.6/0/",
    "/.well-known/masque/udp/192.0.2.6/000/",
    "/.well-known/masque/udp/192.0.2.6/65536/",
    "/.well-known/masque/udp/192.0.2.6/443/extra/",
    "/.well-known/masque/udp/192.0.2.6/443/?q=1",
    "/.well-known/masque/udp/bad%ZZ/443/",
    "/.well-known/masque/udp/[::1]/443/",
    "/.well-known/masque/udp/%5B%3A%3A1%5D/443/",
    "/.well-known/masque/udp/fe80%3A%3A1%25en0/443/",
    "/.well-known/masque/udp/2001%3Adb8%3A%3Azzzz/443/",
    "/.well-known/masque/udp/a%2Fb/443/",
    "/.well-known/masque/udp/bad%00host/443/",
    "/.well-known/masque/udp/2001:db8::1/443/",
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

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn udp_context_zero_payload_enforces_rfc_9298_max_len() {
  let max_ok = std::vec![0xabu8; MAX_UDP_PAYLOAD_LEN];
  let mut out = std::vec![0u8; MAX_UDP_PAYLOAD_LEN + 8];
  let n = encode_udp_payload(&max_ok, &mut out).unwrap();
  assert_eq!(n, 1 + MAX_UDP_PAYLOAD_LEN);
  let dec = decode_udp_payload(&out[..n]).unwrap();
  assert_eq!(dec.payload().len(), MAX_UDP_PAYLOAD_LEN);

  // 65,528 bytes exceeds RFC 9298 §5 limit for Context ID 0 on both encode and decode.
  let too_big = std::vec![0xabu8; MAX_UDP_PAYLOAD_LEN + 1];
  assert_eq!(
    encode_udp_payload(&too_big, &mut out),
    Err(ConnectUdpError::PayloadTooLarge)
  );
  let mut wire_too_big = std::vec![0u8; MAX_UDP_PAYLOAD_LEN + 2];
  wire_too_big[0] = 0x00;
  assert_eq!(
    decode_udp_payload(&wire_too_big),
    Err(ConnectUdpError::PayloadTooLarge)
  );

  // Non-zero extension Context IDs are not capped by UDP's 65,527-byte payload limit.
  let n_ext = encode_udp_context_payload(2, &too_big, &mut out).unwrap();
  let dec_ext = decode_udp_payload(&out[..n_ext]).unwrap();
  assert_eq!(dec_ext.context_id(), 2);
  assert_eq!(dec_ext.payload().len(), MAX_UDP_PAYLOAD_LEN + 1);
}
