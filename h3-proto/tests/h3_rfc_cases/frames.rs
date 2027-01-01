use h3_proto::{
  Client, Connection, Error, Event, Frame, General, H3Error, Limits, Priority, PriorityTarget,
  PriorityUpdate, Server, StreamId, StreamKind, StreamRole,
  frame::{self, FrameKind},
  settings::Settings,
};

use crate::{
  CLIENT_CTRL, SERVER_CTRL, drain_local_uni, encode_qpack_literal_section,
  encode_raw_headers_frame, feed_and_expect_conn_error, open_client_request, push_frame,
  push_prefixed_int, push_qpack_literal_field, push_varint, start_client_with_settings,
  start_server_with_settings,
};

#[test]
fn non_minimal_varints_in_frame_headers_settings_push_promise_and_priority_update() {
  // 1. Frame headers: non-minimal 2/4/8-byte type & length varints report exact wire width.
  {
    // Type 0x01 (2-byte: 0x40 0x01) + Length 5 (4-byte: 0x80 0x00 0x00 0x05) + payload.
    let (n, hdr) = frame::decode_header(&[
      0x40, 0x01, 0x80, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o',
    ])
    .expect("decode non-minimal HEADERS header");
    assert_eq!(n, 6);
    assert_eq!(hdr.kind(), FrameKind::Headers);
    assert_eq!(hdr.length(), 5);

    // Type 0x04 (8-byte) + Length 0 (2-byte).
    let (n, hdr) =
      frame::decode_header(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x40, 0x00])
        .expect("decode non-minimal SETTINGS header");
    assert_eq!(n, 10);
    assert_eq!(hdr.kind(), FrameKind::Settings);
    assert_eq!(hdr.length(), 0);

    // Type 0x05 (4-byte) + Length 12 (8-byte).
    let (n, hdr) = frame::decode_header(&[
      0x80, 0x00, 0x00, 0x05, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
    ])
    .expect("decode non-minimal PUSH_PROMISE header");
    assert_eq!(n, 12);
    assert_eq!(hdr.kind(), FrameKind::PushPromise);
    assert_eq!(hdr.length(), 12);

    // End-to-end on Server request stream: non-minimal HEADERS immediately followed by non-minimal DATA.
    let qpack = encode_qpack_literal_section(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/non-minimal"),
    ]);
    let mut wire = Vec::new();
    // 2-byte type 0x01 + 4-byte length.
    wire.extend_from_slice(&[0x40, 0x01]);
    wire.extend_from_slice(&((qpack.len() as u32) | 0x8000_0000).to_be_bytes());
    wire.extend_from_slice(&qpack);
    // 4-byte type 0x00 (DATA) + 2-byte length 2 + b"ok".
    wire.extend_from_slice(&[0x80, 0x00, 0x00, 0x00, 0x40, 0x02, b'o', b'k']);

    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut scratch = [0u8; 512];
    {
      let mut frames = server
        .handle_stream(req_id, &wire, &mut scratch)
        .expect("non-minimal frame headers on request stream");
      assert!(matches!(
        frames.next().expect("req"),
        Some(Frame::Request(_))
      ));
      match frames.next().expect("data") {
        Some(Frame::Data(d)) => assert_eq!(d.payload(), b"ok"),
        other => panic!("expected DATA(\"ok\"), got {}", other.is_some()),
      }
      assert!(frames.next().expect("end").is_none());
    }
    server
      .handle_stream_fin(req_id)
      .expect("clean FIN after non-minimal frames");
  }

  // 2. SETTINGS: non-minimal IDs and values advance payload cursor by actual encoded width.
  {
    let mut payload = Vec::new();
    // 0x06 (2-byte) = 16_384 (4-byte)
    payload.extend_from_slice(&[0x40, 0x06, 0x80, 0x00, 0x40, 0x00]);
    // 0x08 (8-byte) = 1 (2-byte)
    payload.extend_from_slice(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, 0x01]);
    // 0x33 (4-byte) = 1 (2-byte)
    payload.extend_from_slice(&[0x80, 0x00, 0x00, 0x33, 0x40, 0x01]);

    let decoded = Settings::decode_payload(&payload).expect("non-minimal SETTINGS payload");
    assert_eq!(decoded.max_field_section_size(), Some(16_384));
    assert!(decoded.enable_connect_protocol());
    assert!(decoded.enable_h3_datagram());

    // End-to-end on Client control stream with non-minimal SETTINGS frame header + trailing unknown frame.
    let mut ctrl = vec![0x00, 0x40, 0x04]; // control type 0x00, 2-byte SETTINGS type 0x04
    ctrl.extend_from_slice(&((payload.len() as u32) | 0x8000_0000).to_be_bytes());
    ctrl.extend_from_slice(&payload);
    // Immediately followed by non-minimal unknown frame 0x21 (2-byte type, 2-byte length 2).
    ctrl.extend_from_slice(&[0x40, 0x21, 0x40, 0x02, b'h', b'i']);

    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().expect("client start");
    drain_local_uni(&mut client);
    let mut scratch = [0u8; 256];
    {
      let mut frames = client
        .handle_stream(SERVER_CTRL, &ctrl, &mut scratch)
        .expect("non-minimal SETTINGS on control stream");
      assert!(frames.next().expect("no frames").is_none());
    }
    let peer = client.peer_settings().expect("peer settings decoded");
    assert_eq!(peer.max_field_section_size(), Some(16_384));
    assert!(peer.enable_connect_protocol());
    assert!(peer.enable_h3_datagram());
    assert!(!client.is_failed());
  }

  // 3. PUSH_PROMISE: non-minimal Push ID varint consumes full width without leaking into QPACK.
  {
    assert_eq!(
      frame::split_push_promise(&[0x40, 0x00, 0xaa, 0xbb]),
      Ok((0, [0xaa, 0xbb].as_slice()))
    );
    assert_eq!(
      frame::split_push_promise(&[0x80, 0x00, 0x00, 0x01, 0xcc]),
      Ok((1, [0xcc].as_slice()))
    );
    assert_eq!(
      frame::split_push_promise(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xdd, 0xee]),
      Ok((2, [0xdd, 0xee].as_slice()))
    );

    let mut client = start_client_with_settings(Limits::new(), &[]);
    client.set_max_push_id(5).expect("set_max_push_id");
    while client.poll_transmit().is_some() {}
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
      ],
    );

    let mut pp_payload = vec![0x80, 0x00, 0x00, 0x03]; // 4-byte non-minimal Push ID 3
    pp_payload.extend_from_slice(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/non-min-push"),
    ]));
    // 2-byte PUSH_PROMISE frame type 0x05 + 4-byte non-minimal length.
    let mut pp_wire = vec![0x40, 0x05];
    pp_wire.extend_from_slice(&((pp_payload.len() as u32) | 0x8000_0000).to_be_bytes());
    pp_wire.extend_from_slice(&pp_payload);

    let mut scratch = [0u8; 512];
    let mut got_path = Vec::new();
    {
      let mut frames = client
        .handle_stream(req_id, &pp_wire, &mut scratch)
        .expect("non-minimal PUSH_PROMISE");
      let Some(Frame::PushPromise(mut pp)) = frames.next().expect("push promise") else {
        panic!("expected Frame::PushPromise");
      };
      assert_eq!(pp.push_id(), 3);
      while let Some(pair) = pp.headers_mut().next().expect("pair") {
        if pair.name() == ":path" {
          got_path.extend_from_slice(pair.value());
        }
      }
      assert!(frames.next().expect("end").is_none());
    }
    assert_eq!(got_path, b"/non-min-push");
    assert!(!client.is_failed());
  }

  // 4. PRIORITY_UPDATE: non-minimal Prioritized Element ID and frame header varints.
  {
    let expected_req = PriorityUpdate::for_request(
      StreamId::new(4),
      Priority::new(1, true).expect("valid priority"),
    );
    let mut req_payload = vec![0x40, 0x04]; // 2-byte non-minimal stream ID 4
    req_payload.extend_from_slice(b"u=1, i");
    assert_eq!(
      frame::decode_priority_update(false, &req_payload),
      Ok(Some(expected_req))
    );

    let mut req_payload_8 = vec![0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    req_payload_8.extend_from_slice(b"u=5");
    assert_eq!(
      frame::decode_priority_update(false, &req_payload_8),
      Ok(Some(PriorityUpdate::for_request(
        StreamId::new(0),
        Priority::new(5, false).expect("valid priority"),
      )))
    );

    let mut push_payload_4 = vec![0x80, 0x00, 0x00, 0x02];
    push_payload_4.extend_from_slice(b"i");
    assert_eq!(
      frame::decode_priority_update(true, &push_payload_4),
      Ok(Some(PriorityUpdate::for_push(
        2,
        Priority::new(3, true).expect("valid priority"),
      )))
    );

    // End-to-end on Server control stream: 8-byte type 0xf0700 + 4-byte length + 2-byte stream ID 4.
    let mut pu_wire = vec![
      0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x07, 0x00, // 8-byte frame type 0xf0700
      0x80, 0x00, 0x00, 0x08, // 4-byte length 8
    ];
    pu_wire.extend_from_slice(&req_payload);

    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut scratch = [0u8; 256];
    {
      let mut frames = server
        .handle_stream(CLIENT_CTRL, &pu_wire, &mut scratch)
        .expect("non-minimal PRIORITY_UPDATE on control stream");
      assert!(frames.next().expect("no frames").is_none());
    }
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(expected_req))
    );
    assert_eq!(
      server.stream_priority(StreamId::new(4)),
      Some(Priority::new(1, true).expect("valid priority"))
    );
    assert!(!server.is_failed());
  }
}

#[test]
fn fin_mid_unknown_frame_is_frame_error_while_complete_unknown_frame_closes_cleanly() {
  let req_headers = encode_raw_headers_frame(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/unknown"),
  ]);
  let resp_headers = encode_raw_headers_frame(&[(b":status", b"200")]);

  let mut complete_unknown = Vec::new();
  push_frame(&mut complete_unknown, 0x21, b"abcdef");

  // Unknown frame type 0x21 declaring 6 payload bytes, truncated at 3 bytes.
  let mut truncated_unknown = Vec::new();
  push_varint(&mut truncated_unknown, 0x21);
  push_varint(&mut truncated_unknown, 6);
  truncated_unknown.extend_from_slice(b"abc");

  // 1. Server: FIN after complete unknown frame closes cleanly.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = req_headers.clone();
    wire.extend_from_slice(&complete_unknown);
    let mut scratch = [0u8; 512];
    {
      let mut frames = server.handle_stream(req_id, &wire, &mut scratch).unwrap();
      assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(server.handle_stream_fin(req_id), Ok(()));
    assert!(!server.is_failed());
    assert_eq!(server.poll_event(), None);
  }

  // 2. Server: FIN in the middle of an unknown frame payload after HEADERS -> H3_FRAME_ERROR.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = req_headers;
    wire.extend_from_slice(&truncated_unknown);
    let mut scratch = [0u8; 512];
    {
      let mut frames = server.handle_stream(req_id, &wire, &mut scratch).unwrap();
      assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(server.is_failed());
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 3. Server: FIN in the middle of an unknown frame payload before any HEADERS -> H3_FRAME_ERROR.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut scratch = [0u8; 512];
    {
      let mut frames = server
        .handle_stream(req_id, &truncated_unknown, &mut scratch)
        .unwrap();
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(server.is_failed());
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 4. Client: FIN after complete unknown frame closes cleanly.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/unknown"),
      ],
    );
    let mut wire = resp_headers.clone();
    wire.extend_from_slice(&complete_unknown);
    let mut scratch = [0u8; 512];
    {
      let mut frames = client.handle_stream(req_id, &wire, &mut scratch).unwrap();
      assert!(matches!(
        frames.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(client.handle_stream_fin(req_id), Ok(()));
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
  }

  // 5. Client: FIN in the middle of an unknown frame payload -> H3_FRAME_ERROR.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/unknown"),
      ],
    );
    let mut wire = resp_headers;
    wire.extend_from_slice(&truncated_unknown);
    let mut scratch = [0u8; 512];
    {
      let mut frames = client.handle_stream(req_id, &wire, &mut scratch).unwrap();
      assert!(matches!(
        frames.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      client.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(client.is_failed());
    assert_eq!(
      client.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 6. Server: FIN mid unknown frame header (&[0x21], missing length varint) -> H3_FRAME_ERROR.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut scratch = [0u8; 256];
    {
      let mut frames = server.handle_stream(req_id, &[0x21], &mut scratch).unwrap();
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      server.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(server.is_failed());
    assert_eq!(
      server.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }

  // 7. Client: FIN mid unknown frame header (&[0x21], missing length varint) after response
  //    HEADERS -> H3_FRAME_ERROR.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/unknown-hdr"),
      ],
    );
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    wire.push(0x21);
    let mut scratch = [0u8; 512];
    {
      let mut frames = client.handle_stream(req_id, &wire, &mut scratch).unwrap();
      assert!(matches!(
        frames.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      client.handle_stream_fin(req_id),
      Err(Error::Protocol(H3Error::FrameError))
    );
    assert!(client.is_failed());
    assert_eq!(
      client.poll_event(),
      Some(Event::ConnError(H3Error::FrameError))
    );
  }
}

#[test]
fn cancel_push_zero_and_overlong_payload_is_frame_error() {
  let cases: &[&[u8]] = &[
    // 0-byte payload (missing Push ID varint).
    &[0x03, 0x00],
    // 9-byte payload (exceeds 8-byte maximum QUIC varint width).
    &[0x03, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    // Header-only 9-byte length (rejected before payload buffering).
    &[0x03, 0x09],
    // 2-byte payload holding a 1-byte varint plus a trailing byte.
    &[0x03, 0x02, 0x00, 0x00],
  ];

  for &wire in cases {
    // Server control stream without MAX_PUSH_ID.
    let mut server = start_server_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(&mut server, CLIENT_CTRL, wire, H3Error::FrameError);

    // Server control stream with MAX_PUSH_ID enabled (still FrameError, not IdError).
    let mut server_push = start_server_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 256];
    {
      let mut f = server_push
        .handle_stream(CLIENT_CTRL, &[0x0d, 0x01, 0x05], &mut sc)
        .expect("MAX_PUSH_ID");
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server_push.poll_event(), Some(Event::MaxPushId(5)));
    feed_and_expect_conn_error(&mut server_push, CLIENT_CTRL, wire, H3Error::FrameError);

    // Client control stream without server push enabled.
    let mut client = start_client_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, wire, H3Error::FrameError);

    // Client control stream with MAX_PUSH_ID enabled (still FrameError, not IdError).
    let mut client_push = start_client_with_settings(Limits::new(), &[]);
    client_push.set_max_push_id(5).expect("set_max_push_id");
    while client_push.poll_transmit().is_some() {}
    feed_and_expect_conn_error(&mut client_push, SERVER_CTRL, wire, H3Error::FrameError);
  }
}

#[test]
fn max_push_id_zero_and_overlong_payload_is_frame_error() {
  let cases: &[&[u8]] = &[
    // 0-byte payload (missing Push ID varint).
    &[0x0d, 0x00],
    // 9-byte payload (exceeds 8-byte maximum QUIC varint width).
    &[0x0d, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    // Header-only 9-byte length (rejected before payload buffering).
    &[0x0d, 0x09],
    // 2-byte payload holding a 1-byte varint plus a trailing byte.
    &[0x0d, 0x02, 0x00, 0x00],
  ];

  for &wire in cases {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(&mut server, CLIENT_CTRL, wire, H3Error::FrameError);
  }
}

#[test]
fn goaway_zero_and_overlong_payload_is_frame_error() {
  let cases: &[&[u8]] = &[
    // 0-byte payload.
    &[0x07, 0x00],
    // 9-byte payload (exceeds 8-byte maximum QUIC varint width).
    &[0x07, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    // Header-only 9-byte length (rejected before payload buffering).
    &[0x07, 0x09],
    // 2-byte payload holding a 1-byte varint plus a trailing byte.
    &[0x07, 0x02, 0x00, 0x00],
  ];

  for &wire in cases {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(&mut server, CLIENT_CTRL, wire, H3Error::FrameError);

    let mut client = start_client_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, wire, H3Error::FrameError);
  }
}

#[test]
fn settings_and_priority_update_exact_cap_accepted_and_over_cap_rejected_immediately() {
  const CTRL_CAP: usize = 1024;

  // 1. SETTINGS payload of exactly 1024 bytes is accepted on both Client and Server.
  let mut settings_1024 = Vec::with_capacity(CTRL_CAP);
  for i in 0u64..255 {
    // Distinct 2-byte GREASE identifiers (95..=7969) with 2-byte value 64 -> 4 bytes each = 1020 bytes.
    let grease_id = 0x1f * (i + 2) + 0x21;
    push_varint(&mut settings_1024, grease_id);
    push_varint(&mut settings_1024, 64);
  }
  push_varint(&mut settings_1024, 0x06);
  push_varint(&mut settings_1024, 42);
  push_varint(&mut settings_1024, 0x08);
  push_varint(&mut settings_1024, 1);
  assert_eq!(settings_1024.len(), CTRL_CAP);

  let mut ctrl_1024 = vec![0x00];
  push_frame(&mut ctrl_1024, 0x04, &settings_1024);

  {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().expect("client start");
    drain_local_uni(&mut client);
    let mut sc = [0u8; 256];
    {
      let mut f = client
        .handle_stream(SERVER_CTRL, &ctrl_1024, &mut sc)
        .expect("1024-byte SETTINGS accepted on client");
      assert!(f.next().unwrap().is_none());
    }
    let s = client.peer_settings().expect("client peer settings");
    assert_eq!(s.max_field_section_size(), Some(42));
    assert!(s.enable_connect_protocol());
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
  }
  {
    let mut server = Connection::<Server, General>::new(Limits::new());
    server.start().expect("server start");
    drain_local_uni(&mut server);
    let mut sc = [0u8; 256];
    {
      let mut f = server
        .handle_stream(CLIENT_CTRL, &ctrl_1024, &mut sc)
        .expect("1024-byte SETTINGS accepted on server");
      assert!(f.next().unwrap().is_none());
    }
    let s = server.peer_settings().expect("server peer settings");
    assert_eq!(s.max_field_section_size(), Some(42));
    assert!(s.enable_connect_protocol());
    assert!(!server.is_failed());
    assert_eq!(server.poll_event(), None);
  }

  // 2. SETTINGS declaring 1025 bytes (header only, zero payload bytes) is rejected immediately
  //    with H3_EXCESSIVE_LOAD before buffering.
  let mut settings_1025_hdr = vec![0x00];
  push_varint(&mut settings_1025_hdr, 0x04);
  push_varint(&mut settings_1025_hdr, (CTRL_CAP + 1) as u64);
  {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().expect("client start");
    drain_local_uni(&mut client);
    feed_and_expect_conn_error(
      &mut client,
      SERVER_CTRL,
      &settings_1025_hdr,
      H3Error::ExcessiveLoad,
    );
  }
  {
    let mut server = Connection::<Server, General>::new(Limits::new());
    server.start().expect("server start");
    drain_local_uni(&mut server);
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_CTRL,
      &settings_1025_hdr,
      H3Error::ExcessiveLoad,
    );
  }

  // 3. Request PRIORITY_UPDATE (0xf0700) at exact 1024-byte payload is accepted.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut payload = Vec::with_capacity(CTRL_CAP);
    payload.push(0x00); // StreamId 0 (1 byte)
    payload.resize(CTRL_CAP - 6, b' '); // 1017 leading ASCII spaces (RFC 8941 §4.2)
    payload.extend_from_slice(b"u=1, i");
    assert_eq!(payload.len(), CTRL_CAP);

    let mut wire = Vec::new();
    push_frame(&mut wire, 0xf0700, &payload);
    let mut sc = [0u8; 256];
    {
      let mut f = server
        .handle_stream(CLIENT_CTRL, &wire, &mut sc)
        .expect("1024-byte request PRIORITY_UPDATE accepted");
      assert!(f.next().unwrap().is_none());
    }
    let expected = Priority::new(1, true).expect("valid priority");
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(PriorityUpdate::for_request(
        StreamId::new(0),
        expected,
      )))
    );
    assert_eq!(server.stream_priority(StreamId::new(0)), Some(expected));
    assert!(!server.is_failed());
  }

  // 4. Push PRIORITY_UPDATE (0xf0701) at exact 1024-byte payload is accepted for a promised push ID.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 512];
    {
      let mut f = server
        .handle_stream(CLIENT_CTRL, &[0x0d, 0x01, 0x04], &mut sc)
        .expect("MAX_PUSH_ID");
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server.poll_event(), Some(Event::MaxPushId(4)));

    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/"),
    ]);
    {
      let mut f = server.handle_stream(req_id, &req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    server
      .send_push_promise(
        req_id,
        0,
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/cap-push"),
        ],
      )
      .expect("send_push_promise");
    while server.poll_transmit().is_some() {}

    let mut payload = Vec::with_capacity(CTRL_CAP);
    payload.push(0x00); // Push ID 0 (1 byte)
    payload.resize(CTRL_CAP - 6, b' ');
    payload.extend_from_slice(b"u=2, i");
    assert_eq!(payload.len(), CTRL_CAP);

    let mut wire = Vec::new();
    push_frame(&mut wire, 0xf0701, &payload);
    {
      let mut f = server
        .handle_stream(CLIENT_CTRL, &wire, &mut sc)
        .expect("1024-byte push PRIORITY_UPDATE accepted");
      assert!(f.next().unwrap().is_none());
    }
    let expected = Priority::new(2, true).expect("valid priority");
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(PriorityUpdate::for_push(0, expected)))
    );
    assert!(!server.is_failed());
  }

  // 5. Request and Push PRIORITY_UPDATE declaring 1025 bytes (header only, zero payload bytes)
  //    are rejected immediately with H3_EXCESSIVE_LOAD before buffering.
  for ty in [0xf0700u64, 0xf0701u64] {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut hdr_only = Vec::new();
    push_varint(&mut hdr_only, ty);
    push_varint(&mut hdr_only, (CTRL_CAP + 1) as u64);
    feed_and_expect_conn_error(&mut server, CLIENT_CTRL, &hdr_only, H3Error::ExcessiveLoad);
  }
}

#[test]
fn headers_and_push_promise_exact_cap_accepted_and_over_cap_rejected_immediately() {
  const CAP: usize = 1_024;
  const PUSH_CAP: usize = CAP + 8;
  let limits = Limits::new().with_max_field_section(CAP, 64);

  let push_qpack_huff_literal_field = |out: &mut Vec<u8>, name: &[u8], value: &[u8]| {
    push_prefixed_int(out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name);
    let mut huff = vec![0u8; value.len().saturating_mul(4).saturating_add(8)];
    let n = http_semantics::huffman::encode(value, &mut huff).expect("huffman encode");
    push_prefixed_int(out, 7, 0x80, n as u64);
    out.extend_from_slice(&huff[..n]);
  };

  let req = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/cap"),
  ];

  // 1. Client leading HEADERS at exact cap (1,024 wire bytes, decoded size 694 <= 1,024) is accepted.
  {
    let mut qpack = vec![0x00, 0x00];
    push_qpack_literal_field(&mut qpack, b":status", b"200");
    push_qpack_huff_literal_field(&mut qpack, b"x-pad", &[b'~'; 615]);
    assert_eq!(qpack.len(), CAP);

    let mut wire = Vec::new();
    push_frame(&mut wire, 0x01, &qpack);

    let mut client = start_client_with_settings(limits, &[]);
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);
    let mut sc = [0u8; 2048];
    {
      let mut f = client
        .handle_stream(req_id, &wire, &mut sc)
        .expect("exact-cap client HEADERS accepted");
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(f.next().unwrap().is_none());
    }
    assert!(!client.is_failed());
    assert_eq!(client.handle_stream_fin(req_id), Ok(()));
  }

  // 2. Client leading HEADERS declaring cap + 1 (1,025 bytes, header only, zero payload bytes)
  //    is rejected immediately with Frame::HeadersTooLarge before buffering.
  {
    let mut hdr_only = Vec::new();
    push_varint(&mut hdr_only, 0x01);
    push_varint(&mut hdr_only, (CAP + 1) as u64);

    let mut client = start_client_with_settings(limits, &[]);
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);
    let mut sc = [0u8; 256];
    {
      let mut f = client
        .handle_stream(req_id, &hdr_only, &mut sc)
        .expect("over-cap leading HEADERS reports Frame::HeadersTooLarge");
      assert!(matches!(f.next().unwrap(), Some(Frame::HeadersTooLarge)));
      assert!(f.next().unwrap().is_none());
    }
    assert!(!client.is_failed());
  }

  // 3. Trailer HEADERS at exact cap (1,024 wire bytes) is accepted; declaring cap + 1
  //    (header only, zero payload bytes) is rejected immediately with H3_EXCESSIVE_LOAD.
  {
    let mut tr_qpack = vec![0x00, 0x00];
    push_qpack_huff_literal_field(&mut tr_qpack, b"x-pad", &[b'~'; 623]);
    assert_eq!(tr_qpack.len(), CAP);

    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    push_frame(&mut wire, 0x00, b"ok");
    push_frame(&mut wire, 0x01, &tr_qpack);

    let mut client = start_client_with_settings(limits, &[]);
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);
    let mut sc = [0u8; 2048];
    {
      let mut f = client
        .handle_stream(req_id, &wire, &mut sc)
        .expect("exact-cap trailer HEADERS accepted");
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(matches!(f.next().unwrap(), Some(Frame::Data(_))));
      assert!(matches!(f.next().unwrap(), Some(Frame::Trailers(_))));
      assert!(f.next().unwrap().is_none());
    }
    assert!(!client.is_failed());
    assert_eq!(client.handle_stream_fin(req_id), Ok(()));
  }
  {
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    push_frame(&mut wire, 0x00, b"ok");
    push_varint(&mut wire, 0x01);
    push_varint(&mut wire, (CAP + 1) as u64);

    let mut client = start_client_with_settings(limits, &[]);
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);
    let mut sc = [0u8; 512];
    let err = {
      let mut f = client
        .handle_stream(req_id, &wire, &mut sc)
        .expect("trailer cap+1 yields stream reset");
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(matches!(f.next().unwrap(), Some(Frame::Data(_))));
      f.next().err()
    };
    assert_eq!(err, Some(H3Error::ExcessiveLoad));
    assert!(!client.is_failed());
    let mut saw_reset = false;
    let mut saw_stop = false;
    while let Some(tx) = client.poll_transmit() {
      match tx.kind() {
        StreamKind::ResetStream { id, code }
          if id == req_id && code == H3Error::ExcessiveLoad.code() =>
        {
          saw_reset = true;
        }
        StreamKind::StopSending { id, code }
          if id == req_id && code == H3Error::ExcessiveLoad.code() =>
        {
          saw_stop = true;
        }
        _ => {}
      }
    }
    assert!(saw_reset && saw_stop);
  }

  // 4. PUSH_PROMISE at exact cap (limits.bytes + 8 = 1,032 wire bytes) is accepted.
  {
    let mut pp_payload = vec![0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]; // 8-byte Push ID 0
    pp_payload.extend_from_slice(&[0x00, 0x00]);
    push_qpack_literal_field(&mut pp_payload, b":method", b"GET");
    push_qpack_literal_field(&mut pp_payload, b":scheme", b"https");
    push_qpack_literal_field(&mut pp_payload, b":authority", b"example.com");
    push_qpack_literal_field(&mut pp_payload, b":path", b"/p");
    let mut pad = vec![b'~'; 585];
    pad.push(b'a');
    push_qpack_huff_literal_field(&mut pp_payload, b"x-pad", &pad);
    assert_eq!(pp_payload.len(), PUSH_CAP);

    let mut wire = Vec::new();
    push_frame(&mut wire, 0x05, &pp_payload);

    let mut client = start_client_with_settings(limits, &[]);
    client.set_max_push_id(5).expect("set_max_push_id");
    while client.poll_transmit().is_some() {}
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);

    let mut sc = [0u8; 2048];
    {
      let mut f = client
        .handle_stream(req_id, &wire, &mut sc)
        .expect("exact-cap PUSH_PROMISE accepted");
      match f.next().unwrap() {
        Some(Frame::PushPromise(p)) => assert_eq!(p.push_id(), 0),
        other => panic!("expected PushPromise, got {other:?}"),
      }
      assert!(f.next().unwrap().is_none());
    }
    assert!(!client.is_failed());
  }

  // 5. PUSH_PROMISE declaring limits.bytes + 9 (1,033 bytes, header only, zero payload bytes)
  //    is rejected immediately with H3_EXCESSIVE_LOAD before buffering.
  {
    let mut hdr_only = Vec::new();
    push_varint(&mut hdr_only, 0x05);
    push_varint(&mut hdr_only, (PUSH_CAP + 1) as u64);

    let mut client = start_client_with_settings(limits, &[]);
    client.set_max_push_id(5).expect("set_max_push_id");
    while client.poll_transmit().is_some() {}
    let req_id = StreamId::new(0);
    open_client_request(&mut client, req_id, &req);

    let mut sc = [0u8; 256];
    let err = {
      let mut f = client
        .handle_stream(req_id, &hdr_only, &mut sc)
        .expect("over-cap PUSH_PROMISE yields stream reset");
      f.next().err()
    };
    assert_eq!(err, Some(H3Error::ExcessiveLoad));
    assert!(!client.is_failed());
    let mut saw_reset = false;
    let mut saw_stop = false;
    while let Some(tx) = client.poll_transmit() {
      match tx.kind() {
        StreamKind::ResetStream { id, code }
          if id == req_id && code == H3Error::ExcessiveLoad.code() =>
        {
          saw_reset = true;
        }
        StreamKind::StopSending { id, code }
          if id == req_id && code == H3Error::ExcessiveLoad.code() =>
        {
          saw_stop = true;
        }
        _ => {}
      }
    }
    assert!(saw_reset && saw_stop);
  }
}

#[test]
fn extensible_priority_wire_serialization_omits_defaults() {
  let req_target = PriorityTarget::Request(StreamId::new(4));
  let push_target = PriorityTarget::Push(2);
  let mut prio_buf = [0u8; 8];
  let mut frame_buf = [0u8; 32];

  // 1. Default (u=3, i=false) emits empty field value bytes.
  let n = Priority::DEFAULT
    .format_into(&mut prio_buf)
    .expect("format default");
  assert_eq!(&prio_buf[..n], b"");
  let nf = frame::encode_priority_update(req_target, Priority::DEFAULT, &mut frame_buf)
    .expect("encode default request PRIORITY_UPDATE");
  assert_eq!(&frame_buf[..nf], &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x04]);
  let nf_push = frame::encode_priority_update(push_target, Priority::DEFAULT, &mut frame_buf)
    .expect("encode default push PRIORITY_UPDATE");
  assert_eq!(&frame_buf[..nf_push], &[0x80, 0x0f, 0x07, 0x01, 0x01, 0x02]);

  // 2. Non-default urgency alone (i=false) emits "u=<n>".
  for u in [0u8, 1, 2, 4, 5, 6, 7] {
    let p = Priority::new(u, false).expect("valid urgency");
    let n = p.format_into(&mut prio_buf).expect("format urgency only");
    let expected_val = [b'u', b'=', b'0' + u];
    assert_eq!(&prio_buf[..n], &expected_val);
    let nf = frame::encode_priority_update(req_target, p, &mut frame_buf)
      .expect("encode urgency-only PRIORITY_UPDATE");
    assert_eq!(
      &frame_buf[..nf],
      &[0x80, 0x0f, 0x07, 0x00, 0x04, 0x04, b'u', b'=', b'0' + u]
    );
  }

  // 3. Incremental alone (u=3, i=true) emits "i".
  let inc_only = Priority::new(3, true).expect("valid incremental");
  let n = inc_only
    .format_into(&mut prio_buf)
    .expect("format incremental only");
  assert_eq!(&prio_buf[..n], b"i");
  let nf = frame::encode_priority_update(req_target, inc_only, &mut frame_buf)
    .expect("encode incremental-only request PRIORITY_UPDATE");
  assert_eq!(
    &frame_buf[..nf],
    &[0x80, 0x0f, 0x07, 0x00, 0x02, 0x04, b'i']
  );
  let nf_push = frame::encode_priority_update(push_target, inc_only, &mut frame_buf)
    .expect("encode incremental-only push PRIORITY_UPDATE");
  assert_eq!(
    &frame_buf[..nf_push],
    &[0x80, 0x0f, 0x07, 0x01, 0x02, 0x02, b'i']
  );

  // 4. Both non-default urgency and incremental emits "u=<n>, i".
  for u in [0u8, 1, 2, 4, 5, 6, 7] {
    let p = Priority::new(u, true).expect("valid urgency + incremental");
    let n = p.format_into(&mut prio_buf).expect("format both");
    let expected_val = [b'u', b'=', b'0' + u, b',', b' ', b'i'];
    assert_eq!(&prio_buf[..n], &expected_val);
    let nf = frame::encode_priority_update(req_target, p, &mut frame_buf)
      .expect("encode combined PRIORITY_UPDATE");
    assert_eq!(
      &frame_buf[..nf],
      &[
        0x80,
        0x0f,
        0x07,
        0x00,
        0x07,
        0x04,
        b'u',
        b'=',
        b'0' + u,
        b',',
        b' ',
        b'i'
      ]
    );
  }

  // 5. Connection::send_priority_update emits the exact same canonical wire bytes on ControlOut.
  let mut client = start_client_with_settings(Limits::new(), &[]);
  let conn_cases: &[(Priority, &[u8])] = &[
    (Priority::DEFAULT, &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x04]),
    (
      Priority::new(0, false).unwrap(),
      &[0x80, 0x0f, 0x07, 0x00, 0x04, 0x04, b'u', b'=', b'0'],
    ),
    (
      Priority::new(3, true).unwrap(),
      &[0x80, 0x0f, 0x07, 0x00, 0x02, 0x04, b'i'],
    ),
    (
      Priority::new(5, true).unwrap(),
      &[
        0x80, 0x0f, 0x07, 0x00, 0x07, 0x04, b'u', b'=', b'5', b',', b' ', b'i',
      ],
    ),
  ];
  for &(prio, expected_wire) in conn_cases {
    client
      .send_priority_update(req_target, prio)
      .expect("send_priority_update");
    let tx = client.poll_transmit().expect("control transmit");
    assert_eq!(tx.kind(), StreamKind::Existing(CLIENT_CTRL));
    assert_eq!(tx.bytes(), expected_wire);
    assert!(client.poll_transmit().is_none());
  }
}
