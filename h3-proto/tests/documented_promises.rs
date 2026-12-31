//! Tests covering documented contracts in `h3-proto` across all feature tiers.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use h3_proto::{
  Error,
  capsule::{self, CapsuleDecoder},
  connect_ip::{self, ConnectIpError, IpAddressRange},
  frame::FrameType,
  headers::{HeaderField, Headers},
  qpack::{self, EncodeError},
  settings::{Settings, SettingsError},
  validate::status_class_is_interim,
  varint::{self, VarintError},
};

#[test]
fn varint_len_of_matches_encoded_width_at_all_boundaries() {
  let boundaries: &[(u64, usize)] = &[
    (0, 1),
    (63, 1),
    (64, 2),
    (16_383, 2),
    (16_384, 4),
    (1_073_741_823, 4),
    (1_073_741_824, 8),
    (varint::MAX, 8),
  ];
  for &(value, expected_len) in boundaries {
    assert_eq!(varint::len_of(value), expected_len, "value {value}");
    let mut buf = [0u8; 8];
    let n = varint::encode(value, &mut buf).expect("encode boundary varint");
    assert_eq!(n, expected_len, "encoded width for {value}");
  }
}

#[test]
fn frame_type_as_str_covers_all_variants() {
  assert_eq!(FrameType::Data.as_str(), "DATA");
  assert_eq!(FrameType::Headers.as_str(), "HEADERS");
  assert_eq!(FrameType::Settings.as_str(), "SETTINGS");
  assert_eq!(FrameType::GoAway.as_str(), "GOAWAY");
}

#[test]
fn settings_builder_setters_roundtrip_clamp_and_validate() {
  let custom = Settings::for_server()
    .with_qpack_max_table_capacity(4_096)
    .with_qpack_blocked_streams(16)
    .with_max_field_section_size(12_345)
    .with_enable_connect_protocol(false);

  assert_eq!(custom.qpack_max_table_capacity(), 4_096);
  assert_eq!(custom.qpack_blocked_streams(), 16);
  assert_eq!(custom.max_field_section_size(), Some(12_345));
  assert!(!custom.enable_connect_protocol());

  let mut wire = [0u8; 64];
  let n = custom.encode_payload(&mut wire).expect("encode settings");
  // Extended CONNECT disabled must not emit setting 0x08.
  assert!(!wire[..n].windows(2).any(|w| w == [0x08, 0x01]));
  let decoded = Settings::decode_payload(&wire[..n]).expect("decode settings");
  assert_eq!(decoded, custom);

  // `with_max_field_section_size` clamps values above `varint::MAX` to `varint::MAX`,
  // and handles `0` losslessly through its internal `NonZeroU64` representation.
  let clamped = Settings::for_client().with_max_field_section_size(u64::MAX);
  assert_eq!(clamped.max_field_section_size(), Some(varint::MAX));
  let n_clamped = clamped.encode_payload(&mut wire).expect("encode clamped");
  assert_eq!(
    Settings::decode_payload(&wire[..n_clamped])
      .expect("decode clamped")
      .max_field_section_size(),
    Some(varint::MAX)
  );

  let zero_max = Settings::for_client().with_max_field_section_size(0);
  assert_eq!(zero_max.max_field_section_size(), Some(0));
  let n_zero = zero_max.encode_payload(&mut wire).expect("encode zero max");
  assert_eq!(
    Settings::decode_payload(&wire[..n_zero])
      .expect("decode zero max")
      .max_field_section_size(),
    Some(0)
  );

  // Values above `varint::MAX` in QPACK settings fail encoding with `VarintError::TooLarge`.
  let bad_cap = Settings::for_client().with_qpack_max_table_capacity(varint::MAX + 1);
  assert_eq!(
    bad_cap.encode_payload(&mut wire),
    Err(SettingsError::Varint(VarintError::TooLarge))
  );
  let bad_blocked = Settings::for_client().with_qpack_blocked_streams(varint::MAX + 1);
  assert_eq!(
    bad_blocked.encode_payload(&mut wire),
    Err(SettingsError::Varint(VarintError::TooLarge))
  );
}

#[test]
fn status_class_is_interim_covers_valid_and_invalid_inputs() {
  for interim in ["100", "101", "103", "199"] {
    assert_eq!(status_class_is_interim(interim), Some(true), "{interim}");
  }
  for final_status in [
    "200", "204", "299", "300", "304", "400", "431", "500", "599",
  ] {
    assert_eq!(
      status_class_is_interim(final_status),
      Some(false),
      "{final_status}"
    );
  }
  for invalid in [
    "", "2", "20", "2000", "099", "000", "600", "999", "20a", " 200",
  ] {
    assert_eq!(status_class_is_interim(invalid), None, "{invalid:?}");
  }
}

#[test]
fn encode_field_section_from_precedence_size_and_supplier_error() {
  struct FailingSupplier;
  impl Headers for FailingSupplier {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), Error> {
      f(HeaderField::new(":method", b"GET"));
      Err(Error::GoingAway)
    }
  }

  let headers: &[(&str, &str)] = &[(":method", "GET"), ("x-custom", "1234567890")];
  // Decoded size = (7 + 3 + 32) + (8 + 10 + 32) = 42 + 50 = 92 octets.
  let mut buf = [0u8; 64];
  let (enc_len, decoded_size) =
    qpack::encode_field_section_from(headers, &mut buf, Some(92)).expect("exact limit fits");
  assert_eq!(decoded_size, 92);
  assert!(enc_len > 2);

  // `max_decoded` check runs before encoding each line, so `TooLarge` takes precedence
  // over `BufferExhausted` even when the output buffer only fits the 2-byte prefix.
  let mut prefix_only = [0u8; 2];
  assert_eq!(
    qpack::encode_field_section_from(headers, &mut prefix_only, Some(41)),
    Err(EncodeError::TooLarge)
  );
  // Within `max_decoded` on the same tight buffer reports `BufferExhausted`.
  assert_eq!(
    qpack::encode_field_section_from(headers, &mut prefix_only, Some(92)),
    Err(EncodeError::BufferExhausted)
  );
  // Supplier errors propagate verbatim as `EncodeError::Supplier`.
  assert_eq!(
    qpack::encode_field_section_from(&FailingSupplier, &mut buf, Some(256)),
    Err(EncodeError::Supplier(Error::GoingAway))
  );
}

#[test]
fn connect_ip_context_payload_and_route_ip_protocol_accessors() {
  for ctx_id in [0u64, 1, 63, 64, 16_384, varint::MAX] {
    let payload = b"ip-ext-payload";
    let need = varint::len_of(ctx_id) + payload.len();
    let mut exact = [0u8; 32];
    let n = connect_ip::encode_ip_context_payload(ctx_id, payload, &mut exact[..need])
      .expect("exact-size buffer");
    assert_eq!(n, need);
    let dec = connect_ip::decode_ip_payload(&exact[..n]).expect("decode");
    assert_eq!(dec.context_id(), ctx_id);
    assert_eq!(dec.is_ip_packet(), ctx_id == 0);
    assert_eq!(dec.payload(), payload);

    assert!(matches!(
      connect_ip::encode_ip_context_payload(ctx_id, payload, &mut exact[..need - 1]),
      Err(ConnectIpError::Buffer(detail)) if detail.needed() == need && detail.have() == need - 1
    ));
  }

  let mut out = [0u8; 32];
  assert_eq!(
    connect_ip::encode_ip_context_payload(varint::MAX + 1, b"x", &mut out),
    Err(ConnectIpError::Varint(VarintError::TooLarge))
  );

  let r_any = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    0,
  )
  .expect("v4 wildcard");
  let r_tcp = IpAddressRange::new(
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
    6,
  )
  .expect("v4 tcp");
  let r_udp_v6 = IpAddressRange::new(
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    17,
  )
  .expect("v6 udp");
  assert_eq!(r_any.ip_protocol(), 0);
  assert_eq!(r_tcp.ip_protocol(), 6);
  assert_eq!(r_udp_v6.ip_protocol(), 17);
}

#[test]
fn capsule_item_oversized_datagram_len_accessor() {
  let mut wire = [0u8; 64];
  let n1 = capsule::encode_datagram_capsule(b"0123456789", &mut wire).expect("oversized dgram");
  let n2 = capsule::encode_datagram_capsule(b"ok", &mut wire[n1..]).expect("small dgram");

  let mut storage = [0u8; 4];
  let mut dec = CapsuleDecoder::with_buffer(&mut storage[..]);
  {
    let mut items = dec.feed(&wire[..n1 + n2]);

    let first = items.next().expect("no error").expect("oversized item");
    assert_eq!(first.oversized_datagram_len(), Some(10));
    assert!(first.as_capsule().is_none());

    let second = items.next().expect("no error").expect("small capsule");
    assert_eq!(second.oversized_datagram_len(), None);
    let cap = second.as_capsule().expect("capsule");
    assert_eq!(cap.payload(), b"ok");

    assert_eq!(items.next(), Ok(None));
  }
  assert_eq!(dec.fin(), Ok(()));
}

// `qpack::decode_field_section` is currently gated on `std`/`alloc` only (not `no-atomic`).
#[cfg(any(feature = "std", feature = "alloc"))]
mod owned_qpack_decode {
  use h3_proto::qpack::{self, QpackError};

  #[test]
  fn decode_field_section_handles_raw_huffman_obs_text_and_errors() {
    let mut wire = [0u8; 128];
    let n = qpack::encode_field_section(
      [
        (":method", "GET"),
        (":scheme", "https"),
        ("authorization", "Bearer secret"),
        ("x-plain", "value"),
      ]
      .into_iter(),
      &mut wire,
    )
    .expect("encode");

    let mut lines = qpack::decode_field_section(&wire[..n]).expect("decode");
    let p0 = lines.next().unwrap().unwrap();
    assert_eq!(
      (p0.name(), p0.value(), p0.never_index()),
      (":method", b"GET".as_slice(), false)
    );
    let p1 = lines.next().unwrap().unwrap();
    assert_eq!(
      (p1.name(), p1.value(), p1.never_index()),
      (":scheme", b"https".as_slice(), false)
    );
    let p2 = lines.next().unwrap().unwrap();
    assert_eq!(
      (p2.name(), p2.value(), p2.never_index()),
      ("authorization", b"Bearer secret".as_slice(), true)
    );
    let p3 = lines.next().unwrap().unwrap();
    assert_eq!(
      (p3.name(), p3.value(), p3.never_index()),
      ("x-plain", b"value".as_slice(), false)
    );
    assert!(lines.next().unwrap().is_none());

    // Dense 5-bit Huffman literal (`"00000000"` = 40 bits = 5 bytes, 1.6x expansion):
    // literal with literal name (001 N=0 H=1 len=5), 5 zero bytes ("00000000"),
    // value H=1 len=5, 5 zero bytes ("00000000").
    let huff_section: &[u8] = &[
      0x00,
      0x00, // RIC=0, Base=0
      0x28 | 5,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00, // H=1 name: "00000000"
      0x80 | 5,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00, // H=1 value: "00000000"
    ];
    let mut huff = qpack::decode_field_section(huff_section).expect("decode huffman");
    let hp = huff.next().unwrap().unwrap();
    assert_eq!(hp.name(), "00000000");
    assert_eq!(hp.value(), b"00000000");
    assert!(huff.next().unwrap().is_none());

    // Empty section (prefix only) yields no lines.
    let mut empty = qpack::decode_field_section(&[0x00, 0x00]).expect("empty");
    assert!(empty.next().unwrap().is_none());

    // Truncated prefix and dynamic references fail upfront.
    assert!(matches!(
      qpack::decode_field_section(&[0x00]),
      Err(QpackError::Truncated(_))
    ));
    assert!(matches!(
      qpack::decode_field_section(&[0x01, 0x00]),
      Err(QpackError::DynamicReference)
    ));
    assert!(matches!(
      qpack::decode_field_section(&[0x00, 0x80]),
      Err(QpackError::DynamicReference)
    ));
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod heap_contracts {
  use h3_proto::{
    Client, Connection, Error, Frame, General, H3Error, Limits, Priority, PriorityTarget, Server,
    StreamId, StreamKind, StreamRole, Tunnel, backend, capsule::OwnedCapsuleBuf, frame::FrameType,
  };

  const GET_REQUEST: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
  ];
  const EXT_CONNECT_REQUEST: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/ws"),
  ];

  fn drain_setup<Ro: h3_proto::Role, Mo: h3_proto::Mode>(
    conn: &mut Connection<Ro, Mo>,
    ctrl_id: u64,
    enc_id: u64,
    dec_id: u64,
  ) -> Vec<u8> {
    conn.start().expect("start");
    let mut ctrl_bytes = Vec::new();
    while let Some(tx) = conn.poll_transmit() {
      match tx.kind() {
        StreamKind::OpenUni(StreamRole::ControlOut) => {
          ctrl_bytes.extend_from_slice(tx.bytes());
          conn.provide_stream(StreamRole::ControlOut, StreamId::new(ctrl_id));
        }
        StreamKind::OpenUni(StreamRole::QpackEncOut) => {
          conn.provide_stream(StreamRole::QpackEncOut, StreamId::new(enc_id));
        }
        StreamKind::OpenUni(StreamRole::QpackDecOut) => {
          conn.provide_stream(StreamRole::QpackDecOut, StreamId::new(dec_id));
        }
        _ => {}
      }
    }
    ctrl_bytes
  }

  fn feed_peer_settings<Ro: h3_proto::Role, Mo: h3_proto::Mode>(
    conn: &mut Connection<Ro, Mo>,
    peer_ctrl_id: u64,
    settings_payload: &[u8],
  ) {
    let mut wire = Vec::with_capacity(16 + settings_payload.len());
    wire.push(0x00); // control stream type
    let mut hdr = [0u8; 16];
    let n =
      h3_proto::frame::encode_header(FrameType::Settings, settings_payload.len() as u64, &mut hdr)
        .expect("settings hdr");
    wire.extend_from_slice(&hdr[..n]);
    wire.extend_from_slice(settings_payload);
    let mut scratch = [0u8; 256];
    let mut frames = conn
      .handle_stream(StreamId::new(peer_ctrl_id), &wire, &mut scratch)
      .expect("peer settings");
    assert!(frames.next().expect("no error").is_none());
  }

  #[test]
  fn owned_capsule_buf_max_len_and_backend_copy_from_slice() {
    let buf = OwnedCapsuleBuf::new(2_048);
    assert_eq!(buf.max_len(), 2_048);
    let zero = OwnedCapsuleBuf::new(0);
    assert_eq!(zero.max_len(), 0);

    let data = backend::copy_from_slice(b"tier-neutral");
    assert_eq!(&data[..], b"tier-neutral");
    let empty = backend::copy_from_slice(b"");
    assert!(empty.is_empty());
  }

  #[test]
  fn open_request_documented_error_precedence() {
    let s0 = StreamId::new(0);
    let s4 = StreamId::new(4);
    let bad_id = StreamId::new(1); // server-initiated bidi

    // 1. `Closed` (Created) beats invalid stream id (`StreamCreation`).
    let mut c = Connection::<Client, General>::new(Limits::new());
    assert_eq!(c.open_request(bad_id, &GET_REQUEST[..]), Err(Error::Closed));

    // 2. `GoingAway` beats invalid stream id (`StreamCreation`).
    let mut c = Connection::<Client, General>::new(Limits::new());
    drain_setup(&mut c, 2, 6, 10);
    c.goaway().expect("goaway");
    assert_eq!(
      c.open_request(bad_id, &GET_REQUEST[..]),
      Err(Error::GoingAway)
    );
    // `Closed` (Failed) beats `GoingAway` and `StreamCreation`.
    // Induce failure via duplicate control stream registration.
    c.provide_stream(StreamRole::ControlOut, StreamId::new(14));
    assert!(c.is_failed());
    assert_eq!(c.open_request(bad_id, &GET_REQUEST[..]), Err(Error::Closed));

    // 3. `StreamCreation` (non-client-bidi, live duplicate, pending reset) beats full-ring `WouldBlock`.
    let mut c = Connection::<Client, General>::new(Limits::new());
    drain_setup(&mut c, 2, 6, 10);
    c.open_request(s0, &GET_REQUEST[..]).expect("live s0");
    c.open_request(s4, &GET_REQUEST[..]).expect("live s4");
    c.reset_stream(s4, H3Error::RequestCancelled.code()); // pending reset on s4
    // Fill all 8 transmit ring slots without draining `poll_transmit`.
    for i in 1..20u64 {
      let id = StreamId::new(i * 4 + 8);
      if c.open_request(id, &GET_REQUEST[..]) == Err(Error::WouldBlock) {
        break;
      }
    }
    assert_eq!(
      c.open_request(StreamId::new(100), &GET_REQUEST[..]),
      Err(Error::WouldBlock),
      "ring must be full"
    );
    // Permanent ID errors must beat transient full-ring `WouldBlock`.
    assert_eq!(
      c.open_request(bad_id, &GET_REQUEST[..]),
      Err(Error::Protocol(H3Error::StreamCreation))
    );
    assert_eq!(
      c.open_request(s0, &GET_REQUEST[..]),
      Err(Error::Protocol(H3Error::StreamCreation))
    );
    assert_eq!(
      c.open_request(s4, &GET_REQUEST[..]),
      Err(Error::Protocol(H3Error::StreamCreation))
    );
    // 5. Full-ring `WouldBlock` beats `MessageError` and `FieldSectionTooLarge`.
    assert_eq!(
      c.open_request(StreamId::new(104), &[(":method", "GET")][..]),
      Err(Error::WouldBlock)
    );
    let huge = "v".repeat(3_000);
    let huge_req = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/"),
      ("x-big", huge.as_str()),
    ];
    assert_eq!(
      c.open_request(StreamId::new(104), &huge_req[..]),
      Err(Error::WouldBlock)
    );

    // 6. `FieldSectionTooLarge` / `MessageError` beat Extended CONNECT's `WouldBlock`
    //    (missing peer SETTINGS) and `ExtendedConnectUnsupported`.
    let mut c_before = Connection::<Client, General>::new(Limits::new());
    drain_setup(&mut c_before, 2, 6, 10);
    let mut huge_ext = EXT_CONNECT_REQUEST.to_vec();
    huge_ext.push(("x-big", huge.as_str()));
    assert_eq!(
      c_before.open_request(s0, &huge_ext[..]),
      Err(Error::FieldSectionTooLarge)
    );
    let bad_ext = [
      (":method", "CONNECT"),
      (":protocol", "websocket"),
      (":scheme", "https"),
      // missing :path and :authority -> MessageError
    ];
    assert_eq!(
      c_before.open_request(s0, &bad_ext[..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    // Same precedence against explicit peer opt-out (`ExtendedConnectUnsupported`).
    feed_peer_settings(&mut c_before, 3, &[0x08, 0x00]);
    assert_eq!(
      c_before.open_request(s0, &huge_ext[..]),
      Err(Error::FieldSectionTooLarge)
    );
    assert_eq!(
      c_before.open_request(s0, &bad_ext[..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert_eq!(
      c_before.open_request(s0, &EXT_CONNECT_REQUEST[..]),
      Err(Error::ExtendedConnectUnsupported)
    );
  }

  #[test]
  fn start_data_documented_error_precedence() {
    let mut s = Connection::<Server, General>::new(Limits::new());
    let mut c = Connection::<Client, General>::new(Limits::new());
    let s_ctrl = drain_setup(&mut s, 3, 7, 11);
    let c_ctrl = drain_setup(&mut c, 2, 6, 10);
    let mut scratch = [0u8; 256];
    s.handle_stream(StreamId::new(2), &c_ctrl, &mut scratch)
      .expect("server reads client control stream");
    c.handle_stream(StreamId::new(3), &s_ctrl, &mut scratch)
      .expect("client reads server control stream");
    assert!(s.peer_settings().is_some());
    assert!(c.peer_settings().is_some());

    let req_id = StreamId::new(0);
    let mut req_wire = Vec::new();
    c.open_request_into(req_id, &GET_REQUEST[..], &mut req_wire)
      .expect("open request");
    s.provide_stream(StreamRole::Request, req_id);
    {
      let mut frames = s
        .handle_stream(req_id, &req_wire, &mut scratch)
        .expect("req");
      assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    }

    // Queue an interim 103 in the ring (not yet drained): both `WouldBlock` (ring holds
    // stream transmit) and `FrameUnexpected` (no final response yet) apply -> `WouldBlock` wins.
    s.send_response(req_id, &[(":status", "103")][..], false)
      .expect("interim");
    assert_eq!(s.start_data(req_id, 1, false), Err(Error::WouldBlock));
    while s.poll_transmit().is_some() {}
    assert_eq!(
      s.start_data(req_id, 1, false),
      Err(Error::Protocol(H3Error::FrameUnexpected))
    );

    // Queue final 200 with `content-length: 5` in the ring: asking for 10 bytes while the
    // response still sits in the ring -> `WouldBlock` beats `MessageError`.
    let resp_cl5 = [(":status", "200"), ("content-length", "5")];
    s.send_response(req_id, &resp_cl5[..], true)
      .expect("response");
    assert_eq!(s.start_data(req_id, 10, false), Err(Error::WouldBlock));
    while s.poll_transmit().is_some() {}
    assert_eq!(
      s.start_data(req_id, 10, false),
      Err(Error::Protocol(H3Error::MessageError))
    );
    // Error left state untouched: exact 5 bytes + end_stream still succeeds.
    let ds = s.start_data(req_id, 5, true).expect("exact 5 bytes");
    assert_eq!(ds.len(), 5);
    assert!(ds.end_stream());

    // `Closed` beats `WouldBlock` and `Protocol` on unknown stream or terminal connection.
    assert_eq!(s.start_data(StreamId::new(8), 1, false), Err(Error::Closed));
  }

  #[cfg(not(miri))]
  #[test]
  fn into_send_paths_enforce_one_mib_ceiling_and_preserve_output_buffer() {
    const ONE_MIB: usize = 1_048_576;
    const PREFIX: &[u8] = b"existing-driver-bytes";
    // Peer advertises 2 MiB (`SETTINGS_MAX_FIELD_SECTION_SIZE = 2_097_152`), plus dynamic table.
    let two_mib_settings: &[u8] = &[
      0x06, 0x80, 0x20, 0x00, 0x00, // MAX_FIELD_SECTION_SIZE = 2_097_152
      0x01, 0x50, 0x00, // QPACK_MAX_TABLE_CAPACITY = 4096
      0x07, 0x04, // QPACK_BLOCKED_STREAMS = 4
    ];

    for (dynamic, peer_settings) in [
      (false, &[][..]),
      (false, two_mib_settings),
      (true, two_mib_settings),
    ] {
      let limits = if dynamic {
        Limits::new().with_qpack(0, 0, 4_096)
      } else {
        Limits::new()
      };

      // 1. `open_request_into`: exact 1 MiB succeeds, 1 MiB + 1 fails and leaves `out` untouched.
      let mut c = Connection::<Client, General>::new(limits);
      drain_setup(&mut c, 2, 6, 10);
      if !peer_settings.is_empty() {
        feed_peer_settings(&mut c, 3, peer_settings);
      }
      let base_req_decoded: usize = GET_REQUEST
        .iter()
        .map(|(n, v)| n.len() + v.len() + 32)
        .sum();
      // Single field `("x-pad", val)` adds `5 + val.len() + 32`.
      let exact_val = "a".repeat(ONE_MIB - base_req_decoded - 5 - 32);
      let over_val = "a".repeat(ONE_MIB - base_req_decoded - 5 - 32 + 1);

      let mut over_req = GET_REQUEST.to_vec();
      over_req.push(("x-pad", &over_val));
      let mut out = PREFIX.to_vec();
      assert_eq!(
        c.open_request_into(StreamId::new(0), &over_req[..], &mut out),
        Err(Error::FieldSectionTooLarge),
        "dynamic={dynamic}"
      );
      assert_eq!(out, PREFIX, "output buffer must stay unchanged on error");
      // Failed open must not have registered stream 0: exact 1 MiB on stream 0 now succeeds.
      let mut exact_req = GET_REQUEST.to_vec();
      exact_req.push(("x-pad", &exact_val));
      assert_eq!(
        c.open_request_into(StreamId::new(0), &exact_req[..], &mut out),
        Ok(()),
        "dynamic={dynamic}"
      );
      assert!(out.starts_with(PREFIX) && out.len() > PREFIX.len() + exact_val.len());

      // 2. `send_response_into` and `send_trailers_into`: exact 1 MiB vs 1 MiB + 1.
      let mut s = Connection::<Server, General>::new(limits);
      drain_setup(&mut s, 3, 7, 11);
      if !peer_settings.is_empty() {
        feed_peer_settings(&mut s, 2, peer_settings);
      }
      let mut req_wire = Vec::new();
      let mut c_small = Connection::<Client, General>::new(Limits::new());
      drain_setup(&mut c_small, 2, 6, 10);
      c_small
        .open_request_into(StreamId::new(0), &GET_REQUEST[..], &mut req_wire)
        .expect("small req");
      s.provide_stream(StreamRole::Request, StreamId::new(0));
      let mut scratch = [0u8; 256];
      {
        let mut frames = s
          .handle_stream(StreamId::new(0), &req_wire, &mut scratch)
          .expect("handle req");
        assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
      }

      let status_decoded = ":status".len() + "200".len() + 32;
      let resp_exact_val = "b".repeat(ONE_MIB - status_decoded - 5 - 32);
      let resp_over_val = "b".repeat(ONE_MIB - status_decoded - 5 - 32 + 1);
      let mut out = PREFIX.to_vec();
      assert_eq!(
        s.send_response_into(
          StreamId::new(0),
          &[(":status", "200"), ("x-pad", resp_over_val.as_str())][..],
          true,
          &mut out,
        ),
        Err(Error::FieldSectionTooLarge)
      );
      assert_eq!(out, PREFIX);
      assert_eq!(
        s.send_response_into(
          StreamId::new(0),
          &[(":status", "200"), ("x-pad", resp_exact_val.as_str())][..],
          true,
          &mut out,
        ),
        Ok(())
      );

      let tr_exact_val = "c".repeat(ONE_MIB - 5 - 32);
      let tr_over_val = "c".repeat(ONE_MIB - 5 - 32 + 1);
      let mut tr_out = PREFIX.to_vec();
      assert_eq!(
        s.send_trailers_into(
          StreamId::new(0),
          &[("x-pad", tr_over_val.as_str())][..],
          &mut tr_out,
        ),
        Err(Error::FieldSectionTooLarge)
      );
      assert_eq!(tr_out, PREFIX);
      assert_eq!(
        s.send_trailers_into(
          StreamId::new(0),
          &[("x-pad", tr_exact_val.as_str())][..],
          &mut tr_out,
        ),
        Ok(())
      );
      assert!(tr_out.starts_with(PREFIX) && tr_out.len() > PREFIX.len() + tr_exact_val.len());
    }
  }

  #[test]
  fn send_origin_and_send_priority_update_lifecycle_and_bound_errors() {
    // `send_origin`: Created -> Closed; before ControlOut -> WouldBlock; over bounds -> FrameError
    // leaving connection live; full ring -> WouldBlock; Closing / Failed -> Closed.
    let mut s = Connection::<Server, Tunnel>::new(Limits::new());
    assert_eq!(s.send_origin(["https://a.example"]), Err(Error::Closed));
    s.start().expect("start");
    assert_eq!(s.send_origin(["https://a.example"]), Err(Error::WouldBlock));
    s.provide_stream(StreamRole::ControlOut, StreamId::new(3));
    while s.poll_transmit().is_some() {}

    let too_many =
      core::iter::repeat_n("https://a.co", h3_proto::origin::MAX_ORIGINS_PER_FRAME + 1);
    assert_eq!(
      s.send_origin(too_many),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(
      !s.is_failed(),
      "local origin refusal must keep connection live"
    );

    let big_origin = format!("https://{}.example", "a".repeat(1_020));
    assert_eq!(
      s.send_origin([big_origin.as_str()]),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(!s.is_failed());

    // Fill the 8-slot transmit ring with valid ORIGIN frames -> 9th returns WouldBlock.
    for _ in 0..8 {
      s.send_origin(["https://ok.example"]).expect("fits ring");
    }
    assert_eq!(
      s.send_origin(["https://ok.example"]),
      Err(Error::WouldBlock)
    );
    while s.poll_transmit().is_some() {}

    s.close();
    assert_eq!(s.send_origin(["https://ok.example"]), Err(Error::Closed));

    let mut s_fail = Connection::<Server, General>::new(Limits::new());
    drain_setup(&mut s_fail, 3, 7, 11);
    s_fail.provide_stream(StreamRole::ControlOut, StreamId::new(15)); // duplicate critical -> Failed
    assert!(s_fail.is_failed());
    assert_eq!(
      s_fail.send_origin(["https://ok.example"]),
      Err(Error::Closed)
    );

    // `send_priority_update`: Created -> Closed; before ControlOut -> WouldBlock;
    // stream ID > varint::MAX -> IdError; full ring -> WouldBlock; Closing / Failed -> Closed.
    let mut c = Connection::<Client, Tunnel>::new(Limits::new());
    assert_eq!(
      c.send_priority_update(PriorityTarget::Request(StreamId::new(0)), Priority::DEFAULT),
      Err(Error::Closed)
    );
    c.start().expect("start");
    assert_eq!(
      c.send_priority_update(PriorityTarget::Request(StreamId::new(0)), Priority::DEFAULT),
      Err(Error::WouldBlock)
    );
    c.provide_stream(StreamRole::ControlOut, StreamId::new(2));
    while c.poll_transmit().is_some() {}

    // Client-bidi low bits clear, but exceeds 62-bit varint ceiling -> IdError.
    assert_eq!(
      c.send_priority_update(
        PriorityTarget::Request(StreamId::new(1u64 << 62)),
        Priority::DEFAULT
      ),
      Err(Error::Protocol(H3Error::IdError))
    );
    for i in 0..8u64 {
      c.send_priority_update(
        PriorityTarget::Request(StreamId::new(i * 4)),
        Priority::DEFAULT,
      )
      .expect("fits ring");
    }
    assert_eq!(
      c.send_priority_update(
        PriorityTarget::Request(StreamId::new(32)),
        Priority::DEFAULT
      ),
      Err(Error::WouldBlock)
    );
    while c.poll_transmit().is_some() {}

    c.close();
    assert_eq!(
      c.send_priority_update(PriorityTarget::Request(StreamId::new(0)), Priority::DEFAULT),
      Err(Error::Closed)
    );

    let mut c_fail = Connection::<Client, General>::new(Limits::new());
    drain_setup(&mut c_fail, 2, 6, 10);
    c_fail.provide_stream(StreamRole::ControlOut, StreamId::new(14));
    assert!(c_fail.is_failed());
    assert_eq!(
      c_fail.send_priority_update(PriorityTarget::Request(StreamId::new(0)), Priority::DEFAULT),
      Err(Error::Closed)
    );
  }

  #[test]
  fn datagram_config_saturation_zero_clearing_and_terminal_guards() {
    let mut c = Connection::<Client, Tunnel>::new(Limits::new());
    c.enable_h3_datagram(usize::MAX).expect("saturates");
    let expected_max = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
    assert_eq!(c.local_max_datagram_size(), expected_max);
    assert!(c.can_receive_datagrams());

    // `Some(0)` clears `peer_max_datagram_size()` to `None`.
    c.set_peer_max_datagram_size(Some(1_200));
    assert_eq!(c.peer_max_datagram_size(), Some(1_200));
    c.set_peer_max_datagram_size(Some(0));
    assert_eq!(c.peer_max_datagram_size(), None);

    // `enable_h3_datagram` returns `Error::Closed` once `Closing`.
    c.close();
    assert_eq!(c.enable_h3_datagram(1_200), Err(Error::Closed));

    // `Failed` connection rejects `enable_h3_datagram` with `Closed` and makes
    // `set_peer_max_datagram_size` a no-op.
    let mut cf = Connection::<Client, General>::new(Limits::new());
    cf.set_peer_max_datagram_size(Some(1_200));
    drain_setup(&mut cf, 2, 6, 10);
    cf.provide_stream(StreamRole::ControlOut, StreamId::new(14));
    assert!(cf.is_failed());
    assert_eq!(cf.enable_h3_datagram(1_200), Err(Error::Closed));
    cf.set_peer_max_datagram_size(Some(500));
    assert_eq!(cf.peer_max_datagram_size(), Some(1_200));
    cf.set_peer_max_datagram_size(None);
    assert_eq!(cf.peer_max_datagram_size(), Some(1_200));
  }
}
