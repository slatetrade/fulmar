//! What a build without an allocator has: every codec, over memory of the caller. A
//! `Connection` needs a heap.
//!
//! ```sh
//! cargo test -p h3-proto --no-default-features --test without_alloc
//! ```

use h3_proto::{
  H3Error, MessageKind, Priority, PriorityTarget, PriorityUpdate, StreamId, datagram,
  frame::{self, FrameKind, FrameType},
  origin, qpack,
  settings::Settings,
  validate, varint,
};

#[test]
fn varints_and_frame_headers_round_trip() {
  let cases: &[(u64, &[u8])] = &[
    (0, &[0x00]),
    (63, &[0x3f]),
    (64, &[0x40, 0x40]),
    (16383, &[0x7f, 0xff]),
  ];
  for &(value, wire) in cases {
    assert_eq!(varint::decode(wire), Ok((wire.len(), value)));
    let mut buf = [0u8; 8];
    assert_eq!(varint::encode(value, &mut buf), Ok(wire.len()));
    assert_eq!(&buf[..wire.len()], wire);
  }
  let mut buf = [0u8; 16];
  let n = frame::encode_header(FrameType::Data, 10, &mut buf).expect("a DATA header");
  assert_eq!(&buf[..n], &[0x00, 0x0a]);
  let (taken, header) = frame::decode_header(&buf[..n]).expect("a frame header");
  assert_eq!((taken, header.length()), (n, 10));
  assert!(matches!(header.kind(), FrameKind::Data));
}

#[test]
fn settings_round_trip() {
  let sent = Settings::for_server().with_h3_datagram(true);
  let mut payload = [0u8; 64];
  let n = sent
    .encode_payload(&mut payload)
    .expect("a SETTINGS payload");
  let read = Settings::decode_payload(&payload[..n]).expect("the same payload");
  assert_eq!(
    read.enable_connect_protocol(),
    sent.enable_connect_protocol()
  );
  assert!(read.enable_h3_datagram());
  assert_eq!(read.max_field_section_size(), sent.max_field_section_size());
}

#[test]
fn a_field_section_is_written_read_and_checked() {
  let request = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
    ("x-kept", "in the memory of the caller"),
  ];
  let mut section = [0u8; 256];
  let n = qpack::encode_field_section(request.iter().copied(), &mut section).expect("encode");
  let mut scratch = [0u8; 256];
  let mut lines = qpack::decode_field_section_into(&section[..n], &mut scratch).expect("decode");
  for (name, value) in request {
    let pair = lines.next().expect("a line").expect("one more line");
    assert_eq!((pair.name(), pair.value()), (name, value.as_bytes()));
  }
  assert!(lines.next().expect("no error at the end").is_none());

  let mut lines = qpack::decode_field_section_into(&section[..n], &mut scratch).expect("decode");
  assert_eq!(validate::validate(MessageKind::Request, &mut lines), Ok(()));
  let mut lines = qpack::decode_field_section_into(&section[..n], &mut scratch).expect("decode");
  assert_eq!(
    validate::validate(MessageKind::Response, &mut lines),
    Err(H3Error::MessageError)
  );
}

#[test]
fn origins_priorities_and_push_ids_round_trip() {
  let origins = ["https://example.com", "https://cdn.example.com:8443"];
  let mut wire = [0u8; 128];
  let n = origin::encode_origin_frame(origins, &mut wire).expect("an ORIGIN frame");
  let (header, _) = frame::decode_header(&wire[..n]).expect("its header");
  let mut read = origin::decode_origin_payload(&wire[header..n]);
  for want in origins {
    assert_eq!(read.next(), Some(Ok(want)));
  }
  assert_eq!(read.next(), None);

  let id = StreamId::new(4);
  let priority = Priority::new(1, true).expect("an urgency in range");
  let n = frame::encode_priority_update(PriorityTarget::Request(id), priority, &mut wire)
    .expect("a PRIORITY_UPDATE frame");
  let (header, _) = frame::decode_header(&wire[..n]).expect("its header");
  assert_eq!(
    frame::decode_priority_update(false, &wire[header..n]),
    Ok(Some(PriorityUpdate::for_request(id, priority)))
  );

  let n = frame::encode_max_push_id(5, &mut wire).expect("a MAX_PUSH_ID frame");
  let (header, kind) = frame::decode_header(&wire[..n]).expect("its header");
  assert_eq!(kind.kind(), FrameKind::MaxPushId);
  assert_eq!(frame::decode_max_push_id(&wire[header..n]), Ok(5));
  let n = frame::encode_cancel_push(2, &mut wire).expect("a CANCEL_PUSH frame");
  let (header, kind) = frame::decode_header(&wire[..n]).expect("its header");
  assert_eq!(kind.kind(), FrameKind::CancelPush);
  assert_eq!(frame::decode_cancel_push(&wire[header..n]), Ok(2));
  assert_eq!(
    frame::split_push_promise(&[0x03, 0x00, 0x00]),
    Ok((3, [0x00, 0x00].as_slice()))
  );
}

#[test]
fn datagrams_and_capsules_carry_udp_and_ip() {
  use core::net::{IpAddr, Ipv4Addr};
  use h3_proto::{
    capsule::{
      CAPSULE_PROTOCOL_HEADER, CapsuleDecoder, CapsuleFilter, encode_capsule,
      encode_datagram_capsule, parse_capsule_protocol,
    },
    connect_ip::{
      AssignedAddress, CAPSULE_ADDRESS_ASSIGN, decode_address_assign, decode_ip_payload,
      encode_address_assign, encode_ip_payload, validate_connect_ip_request,
      validate_connect_ip_response,
    },
    connect_udp::{
      decode_udp_payload, encode_udp_payload, parse_well_known_masque_udp_path,
      validate_connect_udp_request, validate_connect_udp_response,
    },
  };

  validate_connect_udp_request([
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    CAPSULE_PROTOCOL_HEADER,
  ])
  .expect("a connect-udp request");
  assert_eq!(
    parse_well_known_masque_udp_path("/.well-known/masque/udp/192.0.2.6/443/"),
    Ok(("192.0.2.6", 443))
  );
  validate_connect_udp_response([(":status", "200"), CAPSULE_PROTOCOL_HEADER])
    .expect("a connect-udp response");
  assert_eq!(parse_capsule_protocol(b"?1"), Ok(true));
  validate_connect_ip_request([
    (":method", "CONNECT"),
    (":protocol", "connect-ip"),
    (":scheme", "https"),
    (":authority", "vpn.example"),
    (":path", "/ip"),
    CAPSULE_PROTOCOL_HEADER,
  ])
  .expect("a connect-ip request");
  validate_connect_ip_response([(":status", "200"), CAPSULE_PROTOCOL_HEADER])
    .expect("a connect-ip response");

  // An HTTP datagram around a UDP payload with context 0.
  let id = StreamId::new(0);
  let mut udp = [0u8; 32];
  let udp_len = encode_udp_payload(b"without a heap", &mut udp).expect("a UDP payload");
  let mut wire = [0u8; 64];
  let n = datagram::encode_http_datagram(id, &udp[..udp_len], &mut wire).expect("a datagram");
  let read = datagram::decode_http_datagram(&wire[..n]).expect("the same datagram");
  assert_eq!(read.stream_id(), id);
  let inner = decode_udp_payload(read.payload()).expect("the UDP payload");
  assert!(inner.is_udp_packet());
  assert_eq!(inner.payload(), b"without a heap");

  // An ADDRESS_ASSIGN capsule and one with an IP packet, read octet by octet.
  let mut ip = [0u8; 32];
  let ip_len = encode_ip_payload(b"\x45\x00\x00\x14", &mut ip).expect("an IP payload");
  let packet = decode_ip_payload(&ip[..ip_len]).expect("the IP payload");
  assert!(packet.is_ip_packet());
  assert_eq!(packet.payload(), b"\x45\x00\x00\x14");
  let assign = AssignedAddress::new(7, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).unwrap();
  let mut assign_payload = [0u8; 32];
  let assign_len = encode_address_assign([assign], &mut assign_payload).unwrap();
  let first = encode_capsule(
    CAPSULE_ADDRESS_ASSIGN,
    &assign_payload[..assign_len],
    &mut wire,
  )
  .unwrap();
  let second = encode_datagram_capsule(&ip[..ip_len], &mut wire[first..]).unwrap();
  let mut held = [0u8; 64];
  let mut decoder = CapsuleDecoder::with_buffer_and_filter(&mut held[..], CapsuleFilter::All);
  let mut count = 0usize;
  for byte in wire[..first + second].chunks(1) {
    let mut items = decoder.feed(byte);
    while let Some(item) = items.next().expect("capsules") {
      let capsule = item.as_capsule().expect("a whole capsule");
      if count == 0 {
        assert_eq!(capsule.ty(), CAPSULE_ADDRESS_ASSIGN);
        let mut read = decode_address_assign(capsule.payload()).expect("its addresses");
        assert_eq!(read.next(), Some(assign));
        assert_eq!(read.next(), None);
      } else {
        assert!(capsule.is_datagram());
        assert_eq!(capsule.payload(), &ip[..ip_len]);
      }
      count += 1;
    }
  }
  decoder.fin().expect("no capsule is cut off");
  assert_eq!(count, 2);
}
