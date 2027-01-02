use h3_proto::{
  Client, Connection, Error, Event, Frame, General, H3Error, Limits, Provided, Server, StreamId,
  StreamKind, StreamRole, backend,
  connect_udp::{self, ConnectUdpError, MAX_UDP_PAYLOAD_LEN},
  datagram, frame,
};

use crate::{
  CLIENT_CTRL, CLIENT_QPACK_DEC, CLIENT_QPACK_ENC, SERVER_CTRL, SERVER_QPACK_DEC, SERVER_QPACK_ENC,
  drain_local_uni, encode_raw_headers_frame, encode_settings_control, feed_and_expect_conn_error,
  open_client_request, push_frame, push_qpack_literal_field, push_varint,
  start_client_with_settings, start_server_with_settings,
};

#[test]
fn default_field_section_limit_accepts_16kib_push_promise() {
  const TARGET_PAYLOAD_LEN: usize = 16 * 1024;

  let limits = Limits::new();
  assert_eq!(limits.max_field_section_bytes(), 65_536);
  let mut client = start_client_with_settings(limits, &[]);
  client.set_max_push_id(5).expect("enable server push");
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

  // Build an exact 16 KiB (16,384-byte) PUSH_PROMISE payload:
  // 1-byte Push ID 0 + QPACK literal section with required pseudo-headers + padding headers.
  let mut pp_payload = Vec::with_capacity(TARGET_PAYLOAD_LEN);
  push_varint(&mut pp_payload, 0);
  pp_payload.extend_from_slice(&[0x00, 0x00]); // QPACK static prefix
  for &(n, v) in &[
    (b":method".as_slice(), b"GET".as_slice()),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/large-push"),
  ] {
    push_qpack_literal_field(&mut pp_payload, n, v);
  }
  let pad_val = [b'a'; 1000];
  for idx in 0..15u8 {
    let name = format!("x-pad-{idx:02}");
    push_qpack_literal_field(&mut pp_payload, name.as_bytes(), &pad_val);
  }
  // Tune the final header so the PUSH_PROMISE payload is exactly 16 KiB.
  let final_name = b"x-pad-final";
  let rem = TARGET_PAYLOAD_LEN - pp_payload.len();
  // 2-byte name prefix + 11-byte name + 3-byte 7-bit value prefix (for len in 255..16511).
  let final_val_len = rem - (2 + final_name.len() + 3);
  let final_val = vec![b'b'; final_val_len];
  push_qpack_literal_field(&mut pp_payload, final_name, &final_val);
  assert_eq!(pp_payload.len(), TARGET_PAYLOAD_LEN);

  let mut pp_frame = Vec::new();
  push_frame(&mut pp_frame, 0x05, &pp_payload);

  // Feed in 4 KiB chunks to verify incremental buffering and full decoding.
  let mut scratch = [0u8; 512];
  let mut got_push_id = None;
  let mut got_path = Vec::new();
  let mut field_count = 0usize;
  let mut pad_bytes = 0usize;
  for chunk in pp_frame.chunks(4096) {
    let mut frames = client
      .handle_stream(req_id, chunk, &mut scratch)
      .expect("16 KiB PUSH_PROMISE accepted under default limits");
    while let Some(frame) = frames.next().expect("decode chunk") {
      let Frame::PushPromise(mut pp) = frame else {
        panic!("unexpected non-PushPromise frame");
      };
      got_push_id = Some(pp.push_id());
      while let Some(pair) = pp.headers_mut().next().expect("promised header") {
        field_count += 1;
        if pair.name() == ":path" {
          got_path.extend_from_slice(pair.value());
        } else if pair.name().starts_with("x-pad-") {
          pad_bytes += pair.value().len();
        }
      }
    }
  }
  assert_eq!(got_push_id, Some(0));
  assert_eq!(got_path, b"/large-push");
  assert_eq!(field_count, 20);
  assert_eq!(pad_bytes, 15 * 1000 + final_val_len);
  assert!(!client.is_failed());

  // Response HEADERS + FIN on the same request stream complete cleanly.
  let resp = encode_raw_headers_frame(&[(b":status", b"200")]);
  {
    let mut frames = client.handle_stream(req_id, &resp, &mut scratch).unwrap();
    assert!(matches!(
      frames.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    assert!(frames.next().unwrap().is_none());
  }
  assert_eq!(client.handle_stream_fin(req_id), Ok(()));
  assert_eq!(client.poll_event(), None);
}

#[test]
fn zero_length_push_promise_on_request_stream_is_frame_error() {
  // 1. Zero-length PUSH_PROMISE (0x05, 0x00) before response HEADERS with push enabled.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    client.set_max_push_id(5).expect("enable server push");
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
    feed_and_expect_conn_error(&mut client, req_id, &[0x05, 0x00], H3Error::FrameError);
  }

  // 2. Zero-length PUSH_PROMISE after response HEADERS with push enabled.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    client.set_max_push_id(5).expect("enable server push");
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
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    wire.extend_from_slice(&[0x05, 0x00]);
    feed_and_expect_conn_error(&mut client, req_id, &wire, H3Error::FrameError);
  }

  // 3. Truncated Push ID varint inside PUSH_PROMISE payload (length 1, 2-byte prefix 0x40).
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    client.set_max_push_id(5).expect("enable server push");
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
    feed_and_expect_conn_error(
      &mut client,
      req_id,
      &[0x05, 0x01, 0x40],
      H3Error::FrameError,
    );
  }
}

#[test]
fn zero_length_push_priority_update_is_frame_error() {
  // 1. Direct codec rejects empty push PRIORITY_UPDATE payload with H3_FRAME_ERROR.
  assert_eq!(
    frame::decode_priority_update(true, &[]),
    Err(H3Error::FrameError)
  );

  // Frame type 0xf0701 (4-byte varint: 0x80 0x0f 0x07 0x01), payload length 0.
  let empty_push_pu = [0x80u8, 0x0f, 0x07, 0x01, 0x00];
  // Frame type 0xf0701, payload length 1 with truncated 2-byte Push ID varint 0x40.
  let truncated_push_pu = [0x80u8, 0x0f, 0x07, 0x01, 0x01, 0x40];

  // 2. Server control stream without MAX_PUSH_ID -> H3_FRAME_ERROR (not H3_ID_ERROR).
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_CTRL,
      &empty_push_pu,
      H3Error::FrameError,
    );
  }

  // 3. Server control stream with MAX_PUSH_ID advertised -> H3_FRAME_ERROR.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 256];
    {
      let mut f = server
        .handle_stream(CLIENT_CTRL, &[0x0d, 0x01, 0x05], &mut sc)
        .expect("MAX_PUSH_ID");
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server.poll_event(), Some(Event::MaxPushId(5)));
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_CTRL,
      &empty_push_pu,
      H3Error::FrameError,
    );
  }

  // 4. Truncated Push ID varint on control stream -> H3_FRAME_ERROR.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_CTRL,
      &truncated_push_pu,
      H3Error::FrameError,
    );
  }
}

#[test]
fn http_datagram_non_minimal_quarter_stream_id_consumes_full_varint() {
  // 1. Direct codec: 2-byte, 4-byte, and 8-byte non-minimal Quarter Stream IDs consume full
  //    varint width without leaking trailing zero bytes into the payload.
  let d2 =
    datagram::decode_http_datagram(&[0x40, 0x00, b'p', b'i', b'n', b'g']).expect("2-byte QSID 0");
  assert_eq!(d2.stream_id(), StreamId::new(0));
  assert_eq!(d2.quarter_stream_id(), 0);
  assert_eq!(d2.payload(), b"ping");

  let d4 =
    datagram::decode_http_datagram(&[0x80, 0x00, 0x00, 0x00, b'a', b'b']).expect("4-byte QSID 0");
  assert_eq!(d4.stream_id(), StreamId::new(0));
  assert_eq!(d4.quarter_stream_id(), 0);
  assert_eq!(d4.payload(), b"ab");

  let d8_empty = datagram::decode_http_datagram(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    .expect("8-byte QSID 0 empty payload");
  assert_eq!(d8_empty.stream_id(), StreamId::new(0));
  assert_eq!(d8_empty.quarter_stream_id(), 0);
  assert_eq!(d8_empty.payload(), b"");

  let d_qsid1 = datagram::decode_http_datagram(&[0x40, 0x01, 0xde, 0xad]).expect("2-byte QSID 1");
  assert_eq!(d_qsid1.stream_id(), StreamId::new(4));
  assert_eq!(d_qsid1.quarter_stream_id(), 1);
  assert_eq!(d_qsid1.payload(), &[0xde, 0xad]);

  let d_qsid64 =
    datagram::decode_http_datagram(&[0x80, 0x00, 0x00, 0x40, b'z']).expect("4-byte QSID 64");
  assert_eq!(d_qsid64.stream_id(), StreamId::new(256));
  assert_eq!(d_qsid64.quarter_stream_id(), 64);
  assert_eq!(d_qsid64.payload(), b"z");

  // 2. End-to-end on Server Connection::handle_datagram with connect-udp stream 0.
  let mut server = Connection::<Server, General>::new(Limits::new());
  server
    .enable_h3_datagram(1_200)
    .expect("enable_h3_datagram before start");
  server.start().expect("server start");
  drain_local_uni(&mut server);
  server.set_peer_max_datagram_size(Some(1_200));

  let peer_ctrl = encode_settings_control(&[(0x33, 1)]);
  let mut sc = [0u8; 512];
  {
    let mut f = server
      .handle_stream(CLIENT_CTRL, &peer_ctrl, &mut sc)
      .expect("peer datagram SETTINGS");
    assert!(f.next().unwrap().is_none());
  }
  assert!(server.can_receive_datagrams());

  let req_id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, req_id);
  let connect_udp_req = encode_raw_headers_frame(&[
    (b":method", b"CONNECT"),
    (b":protocol", b"connect-udp"),
    (b":scheme", b"https"),
    (b":authority", b"proxy.example"),
    (b":path", b"/.well-known/masque/udp/192.0.2.6/443/"),
  ]);
  {
    let mut f = server
      .handle_stream(req_id, &connect_udp_req, &mut sc)
      .expect("connect-udp request");
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }

  // 2-byte non-minimal QSID 0 (`0x40 0x00`) followed by Context ID 0 (`0x00`) and payload `hi`.
  let dg = server
    .handle_datagram(&[0x40, 0x00, 0x00, b'h', b'i'])
    .expect("handle_datagram")
    .expect("datagram delivered to stream 0");
  assert_eq!(dg.stream_id(), StreamId::new(0));
  assert_eq!(dg.quarter_stream_id(), 0);
  assert_eq!(dg.payload(), b"\x00hi");
}

#[test]
fn connect_udp_context_id_zero_minimal_and_non_minimal_varints() {
  let prefixes: &[&[u8]] = &[
    &[0x00],
    &[0x40, 0x00],
    &[0x80, 0x00, 0x00, 0x00],
    &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
  ];

  for &prefix in prefixes {
    // Non-empty UDP payload.
    let mut wire = prefix.to_vec();
    wire.extend_from_slice(b"udp-data");
    let dec = connect_udp::decode_udp_payload(&wire).expect("decode Context ID 0");
    assert_eq!(dec.context_id(), 0);
    assert!(dec.is_udp_packet());
    assert_eq!(dec.payload(), b"udp-data");

    // Empty UDP payload.
    let dec_empty = connect_udp::decode_udp_payload(prefix).expect("decode empty Context ID 0");
    assert_eq!(dec_empty.context_id(), 0);
    assert!(dec_empty.is_udp_packet());
    assert_eq!(dec_empty.payload(), b"");
  }

  // Non-zero Context ID encoded non-minimally is distinguished from Context ID 0.
  let non_zero =
    connect_udp::decode_udp_payload(&[0x40, 0x01, b'e', b'x', b't']).expect("non-minimal ctx 1");
  assert_eq!(non_zero.context_id(), 1);
  assert!(!non_zero.is_udp_packet());
  assert_eq!(non_zero.payload(), b"ext");

  // Exact MAX_UDP_PAYLOAD_LEN boundary with a 2-byte Context ID 0 proves the full varint
  // width is excluded from payload length and Context ID 0 ceiling still applies.
  let mut exact_max = Vec::with_capacity(2 + MAX_UDP_PAYLOAD_LEN);
  exact_max.extend_from_slice(&[0x40, 0x00]);
  exact_max.resize(2 + MAX_UDP_PAYLOAD_LEN, 0x55);
  let dec_max = connect_udp::decode_udp_payload(&exact_max).expect("exact MAX_UDP_PAYLOAD_LEN");
  assert_eq!(dec_max.context_id(), 0);
  assert!(dec_max.is_udp_packet());
  assert_eq!(dec_max.payload().len(), MAX_UDP_PAYLOAD_LEN);

  exact_max.push(0x55);
  assert_eq!(
    connect_udp::decode_udp_payload(&exact_max),
    Err(ConnectUdpError::PayloadTooLarge)
  );
}

#[test]
fn empty_input_on_newly_opened_request_stream_yields_none_without_error() {
  // 1. Server: empty slice on freshly provided request stream yields None with no error.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    assert_eq!(
      server.provide_stream(StreamRole::Request, req_id),
      Provided::Registered
    );
    let mut scratch = [0u8; 512];
    for _ in 0..2 {
      let mut frames = server
        .handle_stream(req_id, &[], &mut scratch)
        .expect("empty slice on new request stream must not error");
      assert!(frames.next().expect("no frame yet").is_none());
      assert_eq!(frames.taken(), 0);
    }
    assert!(!server.is_failed());
    assert_eq!(server.poll_event(), None);
    assert!(server.poll_transmit().is_none());
    // Request headers have not arrived yet, so send_response still returns WouldBlock.
    assert_eq!(
      server.send_response(req_id, &[(":status", "200")], true),
      Err(Error::WouldBlock)
    );

    // Subsequent valid request HEADERS + FIN succeed normally.
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/after-empty"),
    ]);
    {
      let mut frames = server.handle_stream(req_id, &req, &mut scratch).unwrap();
      assert!(matches!(frames.next().unwrap(), Some(Frame::Request(_))));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(server.handle_stream_fin(req_id), Ok(()));

    // Contrast: FIN immediately after empty input with no HEADERS is H3_REQUEST_INCOMPLETE.
    let empty_fin_id = StreamId::new(4);
    assert_eq!(
      server.provide_stream(StreamRole::Request, empty_fin_id),
      Provided::Registered
    );
    {
      let mut frames = server
        .handle_stream(empty_fin_id, &[], &mut scratch)
        .unwrap();
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(
      server.handle_stream_fin(empty_fin_id),
      Err(Error::Protocol(H3Error::RequestIncomplete))
    );
  }

  // 2. Client: empty slice on newly opened request stream before any response bytes yields None.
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
        (":path", "/after-empty"),
      ],
    );
    let mut scratch = [0u8; 512];
    for _ in 0..2 {
      let mut frames = client
        .handle_stream(req_id, &[], &mut scratch)
        .expect("empty slice on awaiting response stream must not error");
      assert!(frames.next().expect("no frame yet").is_none());
      assert_eq!(frames.taken(), 0);
    }
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
    assert!(client.poll_transmit().is_none());

    let resp = encode_raw_headers_frame(&[(b":status", b"200")]);
    {
      let mut frames = client.handle_stream(req_id, &resp, &mut scratch).unwrap();
      assert!(matches!(
        frames.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(client.handle_stream_fin(req_id), Ok(()));
  }
}

#[test]
fn data_forbidden_on_unknown_uninitialized_control_and_qpack_streams() {
  // 1. Unstarted (Created) connections reject DATA on any stream ID.
  {
    let mut c = Connection::<Client, General>::new(Limits::new());
    assert_eq!(
      c.send_data_on(StreamId::new(0), backend::copy_from_slice(b"x")),
      Err(Error::Closed)
    );
    assert_eq!(c.start_data(StreamId::new(0), 1, false), Err(Error::Closed));

    let mut s = Connection::<Server, General>::new(Limits::new());
    assert_eq!(
      s.send_data_on(StreamId::new(0), backend::copy_from_slice(b"x")),
      Err(Error::Closed)
    );
    assert_eq!(s.start_data(StreamId::new(0), 1, false), Err(Error::Closed));
  }

  // 2. Active Client: local & peer control/QPACK uni streams and unknown request stream.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 256];
    // Open peer QPACK encoder and decoder streams so all 6 uni streams are actively tracked.
    for (sid, ty) in [(SERVER_QPACK_ENC, 0x02u8), (SERVER_QPACK_DEC, 0x03u8)] {
      let ty_byte = [ty];
      let mut f = client.handle_stream(sid, &ty_byte, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }

    let forbidden_ids = [
      CLIENT_CTRL,
      CLIENT_QPACK_ENC,
      CLIENT_QPACK_DEC,
      SERVER_CTRL,
      SERVER_QPACK_ENC,
      SERVER_QPACK_DEC,
      StreamId::new(8), // unknown request stream
    ];
    for id in forbidden_ids {
      assert_eq!(
        client.send_data_on(id, backend::copy_from_slice(b"body")),
        Err(Error::Closed),
        "client send_data_on must reject {id:?}"
      );
      assert_eq!(
        client.start_data(id, 4, false),
        Err(Error::Closed),
        "client start_data must reject {id:?}"
      );
      assert_eq!(
        client.start_data(id, 4, true),
        Err(Error::Closed),
        "client start_data(fin) must reject {id:?}"
      );
    }
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
    assert!(client.poll_transmit().is_none());

    // Valid request stream still accepts DATA cleanly.
    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/upload"),
        ],
      )
      .expect("open POST");
    client
      .send_data_on(req_id, backend::copy_from_slice(b"ok"))
      .expect("valid request DATA");
    client.finish(req_id).expect("finish");
  }

  // 3. Active Server: local & peer control/QPACK uni streams, unknown request stream, and
  //    uninitialized request stream (before final response HEADERS).
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 512];
    for (sid, ty) in [(CLIENT_QPACK_ENC, 0x02u8), (CLIENT_QPACK_DEC, 0x03u8)] {
      let ty_byte = [ty];
      let mut f = server.handle_stream(sid, &ty_byte, &mut sc).unwrap();
      assert!(f.next().unwrap().is_none());
    }

    let closed_ids = [
      SERVER_CTRL,
      SERVER_QPACK_ENC,
      SERVER_QPACK_DEC,
      CLIENT_CTRL,
      CLIENT_QPACK_ENC,
      CLIENT_QPACK_DEC,
      StreamId::new(8), // unknown request stream
    ];
    for id in closed_ids {
      assert_eq!(
        server.send_data_on(id, backend::copy_from_slice(b"body")),
        Err(Error::Closed),
        "server send_data_on must reject {id:?}"
      );
      assert_eq!(
        server.start_data(id, 4, false),
        Err(Error::Closed),
        "server start_data must reject {id:?}"
      );
      assert_eq!(
        server.start_data(id, 4, true),
        Err(Error::Closed),
        "server start_data(fin) must reject {id:?}"
      );
    }

    // Uninitialized request stream (provided before request HEADERS, and after request HEADERS
    // before final response HEADERS): DATA must be refused with FrameUnexpected.
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    assert_eq!(
      server.send_data_on(req_id, backend::copy_from_slice(b"early")),
      Err(Error::Protocol(H3Error::FrameUnexpected))
    );
    assert_eq!(
      server.start_data(req_id, 5, false),
      Err(Error::Protocol(H3Error::FrameUnexpected))
    );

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
    assert_eq!(
      server.send_data_on(req_id, backend::copy_from_slice(b"no-resp-yet")),
      Err(Error::Protocol(H3Error::FrameUnexpected))
    );
    assert_eq!(
      server.start_data(req_id, 11, false),
      Err(Error::Protocol(H3Error::FrameUnexpected))
    );
    assert!(!server.is_failed());
    assert_eq!(server.poll_event(), None);
    assert!(server.poll_transmit().is_none());

    // Once final response HEADERS are sent, DATA succeeds.
    server
      .send_response(req_id, &[(":status", "200")], true)
      .expect("send_response");
    server
      .send_data_on(req_id, backend::copy_from_slice(b"ok"))
      .expect("DATA after final response");
    server.finish(req_id).expect("finish");
  }
}

#[test]
fn server_refuses_response_headers_on_control_streams() {
  let mut server = start_server_with_settings(Limits::new(), &[]);
  let mut sc = [0u8; 512];
  // Activate peer QPACK uni streams as well so every uni stream ID is live.
  for (sid, ty) in [(CLIENT_QPACK_ENC, 0x02u8), (CLIENT_QPACK_DEC, 0x03u8)] {
    let ty_byte = [ty];
    let mut f = server.handle_stream(sid, &ty_byte, &mut sc).unwrap();
    assert!(f.next().unwrap().is_none());
  }

  let control_and_uni_ids = [
    CLIENT_CTRL,
    SERVER_CTRL,
    CLIENT_QPACK_ENC,
    CLIENT_QPACK_DEC,
    SERVER_QPACK_ENC,
    SERVER_QPACK_DEC,
  ];
  for id in control_and_uni_ids {
    assert_eq!(
      server.send_response(id, &[(":status", "200")], true),
      Err(Error::Closed),
      "final send_response must refuse {id:?}"
    );
    assert_eq!(
      server.send_response(id, &[(":status", "103")], false),
      Err(Error::Closed),
      "interim send_response must refuse {id:?}"
    );
    let mut out = vec![0xaa];
    assert_eq!(
      server.send_response_into(id, &[(":status", "200")], true, &mut out),
      Err(Error::Closed),
      "send_response_into must refuse {id:?}"
    );
    assert_eq!(out, [0xaa], "refused send_response_into must not write");
  }
  assert!(!server.is_failed());
  assert_eq!(server.poll_event(), None);
  assert!(server.poll_transmit().is_none());

  // Connection remains healthy and serves a normal request on StreamId(0).
  let req_id = StreamId::new(0);
  server.provide_stream(StreamRole::Request, req_id);
  let req = encode_raw_headers_frame(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/ok"),
  ]);
  {
    let mut f = server.handle_stream(req_id, &req, &mut sc).unwrap();
    assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    assert!(f.next().unwrap().is_none());
  }
  server
    .send_response(req_id, &[(":status", "200")], true)
    .expect("valid request stream response");
  server.finish(req_id).expect("finish response");
}

#[test]
fn peer_reset_mid_data_frame_avoids_conn_error_and_clean_completion() {
  let post_headers = encode_raw_headers_frame(&[
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/stream"),
  ]);
  let resp_headers = encode_raw_headers_frame(&[(b":status", b"200")]);

  // Partial DATA frame declaring 10 payload bytes with only 4 delivered.
  let mut partial_data = Vec::new();
  push_varint(&mut partial_data, 0x00);
  push_varint(&mut partial_data, 10);
  partial_data.extend_from_slice(b"part");

  // 1. Server: client resets mid-DATA -> no ConnError, no clean completion, sibling survives.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = post_headers.clone();
    wire.extend_from_slice(&partial_data);
    let mut sc = [0u8; 512];
    {
      let mut f = server.handle_stream(req_id, &wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      match f.next().unwrap() {
        Some(Frame::Data(d)) => assert_eq!(d.payload(), b"part"),
        other => panic!("expected partial DATA chunk, got {}", other.is_some()),
      }
      assert!(f.next().unwrap().is_none());
    }

    server.handle_stream_reset(req_id, H3Error::RequestCancelled.code());
    assert!(!server.is_failed());
    assert_eq!(server.poll_event(), None);
    // Does not signal clean completion: stream is aborted/closed.
    assert_eq!(server.handle_stream_fin(req_id), Err(Error::Closed));
    assert_eq!(
      server.send_response(req_id, &[(":status", "200")], true),
      Err(Error::Closed)
    );
    let mut saw_local_reset = false;
    while let Some(tx) = server.poll_transmit() {
      match tx.kind() {
        StreamKind::ResetStream { id, code }
          if id == req_id && code == H3Error::RequestCancelled.code() =>
        {
          saw_local_reset = true;
        }
        StreamKind::StopSending { id, .. } if id == req_id => {
          panic!("peer already reset stream; must not emit StopSending");
        }
        _ => {}
      }
    }
    assert!(saw_local_reset);

    // Sibling request completes cleanly.
    let sib = StreamId::new(4);
    server.provide_stream(StreamRole::Request, sib);
    let sib_req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/sibling"),
    ]);
    {
      let mut f = server.handle_stream(sib, &sib_req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(server.handle_stream_fin(sib), Ok(()));
  }

  // 2. Client (finished local send half and open local send half): server resets mid-DATA ->
  //    no ConnError, no clean completion, sibling survives.
  for finish_request in [true, false] {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[
          (":method", "POST"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/stream"),
        ],
      )
      .expect("open_request");
    if finish_request {
      client.finish(req_id).expect("finish");
    }
    while client.poll_transmit().is_some() {}

    let mut wire = resp_headers.clone();
    wire.extend_from_slice(&partial_data);
    let mut sc = [0u8; 512];
    {
      let mut f = client.handle_stream(req_id, &wire, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      match f.next().unwrap() {
        Some(Frame::Data(d)) => assert_eq!(d.payload(), b"part"),
        other => panic!("expected partial DATA chunk, got {}", other.is_some()),
      }
      assert!(f.next().unwrap().is_none());
    }

    client.handle_stream_reset(req_id, H3Error::InternalError.code());
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
    // Does not signal clean completion.
    assert_eq!(client.handle_stream_fin(req_id), Err(Error::Closed));
    while client.poll_transmit().is_some() {}

    // Sibling request completes cleanly.
    let sib = StreamId::new(4);
    open_client_request(
      &mut client,
      sib,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/sibling"),
      ],
    );
    {
      let mut f = client.handle_stream(sib, &resp_headers, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(client.handle_stream_fin(sib), Ok(()));
  }

  // 3. Contrast: FIN (rather than RESET_STREAM) in the middle of that exact partial DATA frame
  //    closes the connection with H3_FRAME_ERROR on both Server and Client.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut wire = post_headers;
    wire.extend_from_slice(&partial_data);
    let mut sc = [0u8; 512];
    {
      let mut f = server.handle_stream(req_id, &wire, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(matches!(f.next().unwrap(), Some(Frame::Data(_))));
      assert!(f.next().unwrap().is_none());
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
        (":path", "/"),
      ],
    );
    let mut wire = resp_headers;
    wire.extend_from_slice(&partial_data);
    let mut sc = [0u8; 512];
    {
      let mut f = client.handle_stream(req_id, &wire, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(matches!(f.next().unwrap(), Some(Frame::Data(_))));
      assert!(f.next().unwrap().is_none());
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
