use super::*;

#[test]
fn connect_ip_request_and_response_validation() {
  let valid_req = [
    (":method", "CONNECT"),
    (":protocol", "connect-ip"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/.well-known/masque/ip/*/*/"),
    ("capsule-protocol", "?1"),
  ];
  assert_eq!(validate_connect_ip_request(valid_req), Ok(()));
  // RFC 9110 §4.2.3 & §16.7: HTTP/HTTPS schemes and Upgrade Tokens (:protocol)
  // are case-insensitive; other schemes rejected.
  for (scheme, proto) in [("HTTPS", "Connect-IP"), ("HtTp", "CONNECT-IP")] {
    assert_eq!(
      validate_connect_ip_request([
        (":method", "CONNECT"),
        (":protocol", proto),
        (":scheme", scheme),
        (":authority", "vpn.example"),
        (":path", "/ip"),
      ]),
      Ok(())
    );
  }
  assert_eq!(
    validate_connect_ip_request([
      (":method", "CONNECT"),
      (":protocol", "connect-ip"),
      (":scheme", "ftp"),
      (":authority", "vpn.example"),
      (":path", "/ip"),
    ]),
    Err(ConnectIpError::InvalidRequest)
  );
  assert_eq!(
    validate_connect_ip_request([
      (":method", "CONNECT"),
      (":protocol", "connect-udp"),
      (":scheme", "https"),
      (":authority", "vpn.example"),
      (":path", "/ip"),
    ]),
    Err(ConnectIpError::InvalidRequest)
  );
  assert_eq!(
    validate_connect_ip_response([(":status", "200"), ("capsule-protocol", "?1")]),
    Ok(())
  );
  assert_eq!(
    validate_connect_ip_response([(":status", "502")]),
    Err(ConnectIpError::InvalidResponse)
  );
  for bad_status in ["204", "205", "206"] {
    assert_eq!(
      validate_connect_ip_response([(":status", bad_status), ("capsule-protocol", "?1")]),
      Err(ConnectIpError::InvalidResponse)
    );
  }
  for forbidden in [
    ("content-length", "0"),
    ("content-type", "application/octet-stream"),
    ("transfer-encoding", "chunked"),
  ] {
    assert_eq!(
      validate_connect_ip_request([
        (":method", "CONNECT"),
        (":protocol", "connect-ip"),
        (":scheme", "https"),
        (":authority", "vpn.example"),
        (":path", "/ip"),
        forbidden,
      ]),
      Err(ConnectIpError::InvalidRequest)
    );
    assert_eq!(
      validate_connect_ip_response([(":status", "200"), forbidden]),
      Err(ConnectIpError::InvalidResponse)
    );
  }

  // RFC 9114 §4.3.1: Host matching :authority is accepted; conflicting, empty,
  // or duplicate Host is rejected.
  assert_eq!(
    validate_connect_ip_request([
      (":method", "CONNECT"),
      (":protocol", "connect-ip"),
      (":scheme", "https"),
      (":authority", "vpn.example"),
      (":path", "/ip"),
      ("host", "vpn.example"),
    ]),
    Ok(())
  );
  for bad_host in ["other.example", ""] {
    assert_eq!(
      validate_connect_ip_request([
        (":method", "CONNECT"),
        (":protocol", "connect-ip"),
        (":scheme", "https"),
        (":authority", "vpn.example"),
        (":path", "/ip"),
        ("host", bad_host),
      ]),
      Err(ConnectIpError::InvalidRequest)
    );
  }
  assert_eq!(
    validate_connect_ip_request([
      (":method", "CONNECT"),
      (":protocol", "connect-ip"),
      (":scheme", "https"),
      (":authority", "vpn.example"),
      (":path", "/ip"),
      ("host", "vpn.example"),
      ("host", "vpn.example"),
    ]),
    Err(ConnectIpError::InvalidRequest)
  );

  // RFC 9114 §§4.1.2-4.2: TE: trailers is request-only; invalid field names
  // and CR/LF/NUL/leading-trailing OWS values are rejected in both directions.
  assert_eq!(
    validate_connect_ip_request([
      (":method", "CONNECT"),
      (":protocol", "connect-ip"),
      (":scheme", "https"),
      (":authority", "vpn.example"),
      (":path", "/ip"),
      ("te", "trailers"),
    ]),
    Ok(())
  );
  assert_eq!(
    validate_connect_ip_response([(":status", "200"), ("te", "trailers")]),
    Err(ConnectIpError::InvalidResponse)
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
      validate_connect_ip_request([
        (":method", "CONNECT"),
        (":protocol", "connect-ip"),
        (":scheme", "https"),
        (":authority", "vpn.example"),
        (":path", "/ip"),
        bad_field,
      ]),
      Err(ConnectIpError::InvalidRequest),
      "bad request field {bad_field:?}"
    );
    assert_eq!(
      validate_connect_ip_response([(":status", "200"), bad_field]),
      Err(ConnectIpError::InvalidResponse),
      "bad response field {bad_field:?}"
    );
  }
}

#[test]
fn ip_payload_context_zero_roundtrip() {
  let pkt = b"\x45\x00\x00\x14ipv4-hdr";
  let mut buf = [0u8; 32];
  let n = encode_ip_payload(pkt, &mut buf[..1 + pkt.len()]).unwrap();
  assert_eq!(n, 1 + pkt.len());
  let dec = decode_ip_payload(&buf[..n]).unwrap();
  assert!(dec.is_ip_packet());
  assert_eq!(dec.context_id(), 0);
  assert_eq!(dec.payload(), pkt);
}

#[test]
fn address_assign_and_request_codecs_validate_prefixes_and_host_bits() {
  let v4 = AssignedAddress::new(0, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap();
  let v6 = AssignedAddress::new(
    1,
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    128,
  )
  .unwrap();
  let any_v4 = AssignedAddress::new(2, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();

  // Prefix length > max or non-zero host bits rejected per RFC 9484 §4.7.1–§4.7.2.
  assert_eq!(
    AssignedAddress::new(0, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
    Err(ConnectIpError::InvalidPrefixLength)
  );
  assert_eq!(
    AssignedAddress::new(0, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 33),
    Err(ConnectIpError::InvalidPrefixLength)
  );
  assert_eq!(
    AssignedAddress::new(0, IpAddr::V4(Ipv4Addr::new(1, 0, 0, 0)), 0),
    Err(ConnectIpError::InvalidPrefixLength)
  );
  assert_eq!(
    AssignedAddress::new(
      0,
      IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
      64
    ),
    Err(ConnectIpError::InvalidPrefixLength)
  );
  assert_eq!(
    AssignedAddress::new(0, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 129),
    Err(ConnectIpError::InvalidPrefixLength)
  );

  let needed = v4.encoded_len() + v6.encoded_len() + any_v4.encoded_len();
  let mut buf = [0u8; 64];
  let n = encode_address_assign([v4, v6, any_v4], &mut buf[..needed]).unwrap();
  assert_eq!(n, needed);
  let mut iter = decode_address_assign(&buf[..n]);
  assert_eq!(iter.next(), Some(Ok(v4)));
  assert_eq!(iter.next(), Some(Ok(v6)));
  assert_eq!(iter.next(), Some(Ok(any_v4)));
  assert_eq!(iter.next(), None);

  // Empty ADDRESS_ASSIGN is valid.
  assert_eq!(encode_address_assign([], &mut buf).unwrap(), 0);
  assert_eq!(decode_address_assign(&[]).next(), None);

  // ADDRESS_REQUEST requires at least one entry (RFC 9484 §4.7.2).
  assert_eq!(
    encode_address_request([], &mut buf),
    Err(ConnectIpError::EmptyAddressRequest)
  );
  assert!(matches!(
    decode_address_request(&[]),
    Err(ConnectIpError::EmptyAddressRequest)
  ));

  let req = RequestedAddress::new(7, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).unwrap();
  let rn = encode_address_request([req], &mut buf[..req.encoded_len()]).unwrap();
  let mut riter = decode_address_request(&buf[..rn]).unwrap();
  assert_eq!(riter.next(), Some(Ok(req)));
  assert_eq!(riter.next(), None);

  // RFC 9484 §4.7.2: Request ID 0 is forbidden in ADDRESS_REQUEST (both construct and decode).
  assert_eq!(
    RequestedAddress::new(0, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32),
    Err(ConnectIpError::InvalidRequestId)
  );
  let zero_req_wire = [0x00u8, 4, 0, 0, 0, 0, 32];
  assert_eq!(
    decode_address_request(&zero_req_wire).unwrap().next(),
    Some(Err(ConnectIpError::InvalidRequestId))
  );

  // RFC 9484 §4.7.2: duplicate Request IDs within one ADDRESS_REQUEST capsule
  // are rejected on both encode and decode; distinct Request IDs succeed.
  let req7_a = RequestedAddress::new(7, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32).unwrap();
  let req7_b = RequestedAddress::new(7, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128).unwrap();
  let req9 = RequestedAddress::new(9, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128).unwrap();
  assert_eq!(
    encode_address_request([req7_a, req7_b], &mut buf),
    Err(ConnectIpError::DuplicateRequestId)
  );
  let n_ok = encode_address_request([req7_a, req9], &mut buf).unwrap();
  let mut ok_it = decode_address_request(&buf[..n_ok]).unwrap();
  assert_eq!(ok_it.next(), Some(Ok(req7_a)));
  assert_eq!(ok_it.next(), Some(Ok(req9)));
  assert_eq!(ok_it.next(), None);
  // Hand-crafted wire payload with reused Request ID 7 across two records.
  let mut dup_wire = [0u8; 64];
  let n1 = encode_address_request([req7_a], &mut dup_wire).unwrap();
  let n2 = encode_address_request([req7_b], &mut dup_wire[n1..]).unwrap();
  let mut dup_it = decode_address_request(&dup_wire[..n1 + n2]).unwrap();
  assert_eq!(dup_it.next(), Some(Ok(req7_a)));
  assert_eq!(dup_it.next(), Some(Err(ConnectIpError::DuplicateRequestId)));
  assert_eq!(dup_it.next(), None);

  // Bounded record count: MAX_ADDRESS_REQUEST_RECORDS (64) succeeds; 65th fails
  // on both encode and decode to prevent quadratic duplicate scans.
  let exact_64 = (1u64..=(MAX_ADDRESS_REQUEST_RECORDS as u64))
    .map(|id| RequestedAddress::new(id, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).unwrap());
  let mut big_buf = [0u8; 1024];
  let n64 = encode_address_request(exact_64, &mut big_buf).unwrap();
  let it64 = decode_address_request(&big_buf[..n64]).unwrap();
  let mut seen64 = 0usize;
  for res in it64 {
    assert!(res.is_ok());
    seen64 += 1;
  }
  assert_eq!(seen64, MAX_ADDRESS_REQUEST_RECORDS);

  let over_65 = (1u64..=((MAX_ADDRESS_REQUEST_RECORDS + 1) as u64))
    .map(|id| RequestedAddress::new(id, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).unwrap());
  assert_eq!(
    encode_address_request(over_65, &mut big_buf),
    Err(ConnectIpError::TooManyAddressRequests)
  );
  // Append one extra distinct record (ID 65) onto the valid 64-record wire -> decode stops at 65th.
  let extra = RequestedAddress::new(65, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).unwrap();
  let nextra = encode_address_request([extra], &mut big_buf[n64..]).unwrap();
  let mut it65 = decode_address_request(&big_buf[..n64 + nextra]).unwrap();
  for _ in 0..MAX_ADDRESS_REQUEST_RECORDS {
    assert!(it65.next().unwrap().is_ok());
  }
  assert_eq!(
    it65.next(),
    Some(Err(ConnectIpError::TooManyAddressRequests))
  );
  assert_eq!(it65.next(), None);

  // Invalid IP version (e.g. 5) rejected on decode.
  let bad_ver = [0x00u8, 5, 0, 0, 0, 0, 32];
  assert_eq!(
    decode_address_assign(&bad_ver).next(),
    Some(Err(ConnectIpError::InvalidIpVersion(5)))
  );
}

#[test]
fn route_advertisement_codec_validates_ordering_and_versions() {
  let r4 = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
    IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255)),
    0,
  )
  .unwrap();
  let r6 = IpAddressRange::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
    IpAddr::V6(Ipv6Addr::new(
      0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    )),
    6,
  )
  .unwrap();

  // Reversed range or mismatched address families rejected.
  assert_eq!(
    IpAddressRange::new(
      IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
      IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
      0
    ),
    Err(ConnectIpError::InvalidAddressRange)
  );
  assert_eq!(
    IpAddressRange::new(
      IpAddr::V4(Ipv4Addr::LOCALHOST),
      IpAddr::V6(Ipv6Addr::LOCALHOST),
      0
    ),
    Err(ConnectIpError::InvalidAddressRange)
  );

  let needed = r4.encoded_len() + r6.encoded_len();
  let mut buf = [0u8; 64];
  let n = encode_route_advertisement([r4, r6], &mut buf[..needed]).unwrap();
  assert_eq!(n, needed);
  let mut iter = decode_route_advertisement(&buf[..n]);
  assert_eq!(iter.next(), Some(Ok(r4)));
  assert_eq!(iter.next(), Some(Ok(r6)));
  assert_eq!(iter.next(), None);

  // Truncated IPv4 range rejected.
  assert!(matches!(
    decode_route_advertisement(&buf[..9]).next(),
    Some(Err(ConnectIpError::Truncated(_)))
  ));

  // RFC 9484 §4.7.3 sequence rules on both encode and decode:
  // 1. Overlapping / shared-endpoint same-family same-protocol ranges rejected.
  let a = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
    6,
  )
  .unwrap();
  let touching = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
    6,
  )
  .unwrap();
  let disjoint = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
    6,
  )
  .unwrap();
  assert_eq!(
    encode_route_advertisement([a, touching], &mut buf),
    Err(ConnectIpError::InvalidAddressRange)
  );
  assert!(encode_route_advertisement([a, disjoint], &mut buf).is_ok());
  // Manually craft touching ranges on wire -> decode must fail with InvalidAddressRange.
  let mut bad_wire = [0u8; 64];
  let n_a = encode_route_advertisement([a], &mut bad_wire).unwrap();
  let n_t = encode_route_advertisement([touching], &mut bad_wire[n_a..]).unwrap();
  let mut it = decode_route_advertisement(&bad_wire[..n_a + n_t]);
  assert_eq!(it.next(), Some(Ok(a)));
  assert_eq!(it.next(), Some(Err(ConnectIpError::InvalidAddressRange)));

  // 2. Decreasing IP version (IPv6 before IPv4) rejected on encode and decode.
  assert_eq!(
    encode_route_advertisement([r6, r4], &mut buf),
    Err(ConnectIpError::InvalidAddressRange)
  );
  let n_6 = encode_route_advertisement([r6], &mut bad_wire).unwrap();
  let n_4 = encode_route_advertisement([r4], &mut bad_wire[n_6..]).unwrap();
  let mut it_ver = decode_route_advertisement(&bad_wire[..n_6 + n_4]);
  assert_eq!(it_ver.next(), Some(Ok(r6)));
  assert_eq!(
    it_ver.next(),
    Some(Err(ConnectIpError::InvalidAddressRange))
  );

  // 3. Decreasing protocol number within same IP family rejected on encode and decode.
  let p17 = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    17,
  )
  .unwrap();
  let p6 = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    6,
  )
  .unwrap();
  assert_eq!(
    encode_route_advertisement([p17, p6], &mut buf),
    Err(ConnectIpError::InvalidAddressRange)
  );
  let n_p17 = encode_route_advertisement([p17], &mut bad_wire).unwrap();
  let n_p6 = encode_route_advertisement([p6], &mut bad_wire[n_p17..]).unwrap();
  let mut it_proto = decode_route_advertisement(&bad_wire[..n_p17 + n_p6]);
  assert_eq!(it_proto.next(), Some(Ok(p17)));
  assert_eq!(
    it_proto.next(),
    Some(Err(ConnectIpError::InvalidAddressRange))
  );

  // 4. Outbound wildcard protocol (0) overlapping a specific protocol rejected
  //    (tested across multiple disjoint wildcard ranges for binary search).
  let wc1 = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)),
    0,
  )
  .unwrap();
  let wc2 = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 2, 0)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 2, 255)),
    0,
  )
  .unwrap();
  let gap_tcp = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 1, 20)),
    6,
  )
  .unwrap();
  let overlap_tcp = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 2, 20)),
    6,
  )
  .unwrap();
  assert!(encode_route_advertisement([wc1, wc2, gap_tcp], &mut buf).is_ok());
  assert_eq!(
    encode_route_advertisement([wc1, wc2, overlap_tcp], &mut buf),
    Err(ConnectIpError::InvalidAddressRange)
  );
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn decode_capsules_arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..=128)) {
      let _ = decode_ip_payload(&bytes);
      for item in decode_address_assign(&bytes) {
        if item.is_err() {
          break;
        }
      }
      if let Ok(iter) = decode_address_request(&bytes) {
        for item in iter {
          if item.is_err() {
            break;
          }
        }
      }
      for item in decode_route_advertisement(&bytes) {
        if item.is_err() {
          break;
        }
      }
    }
  }
}
