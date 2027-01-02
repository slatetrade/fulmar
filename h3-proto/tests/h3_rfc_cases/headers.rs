use h3_proto::{
  Client, Connection, Error, Event, Frame, H3Error, Limits, MessageKind, StreamId, StreamKind,
  StreamRole, Tunnel, qpack, validate,
};

use crate::{
  FieldSlice, SERVER_CTRL, SERVER_QPACK_ENC, drain_local_uni, encode_qpack_insert_literal,
  encode_qpack_literal_section, encode_qpack_set_capacity, encode_raw_headers_frame,
  encode_settings_control, open_client_request, push_frame, push_qpack_literal_field,
  start_client_with_settings, start_server_with_settings,
};

#[test]
fn classic_connect_request_with_cr_in_header_value_rejected_and_rolled_back() {
  let bad_connect = [
    (":method", "CONNECT"),
    (":authority", "proxy.example:443"),
    ("x-extra", "a\rb"),
  ];
  let good_connect = [
    (":method", "CONNECT"),
    (":authority", "proxy.example:443"),
    ("x-extra", "clean"),
  ];

  // 1. General client open_request rejects CR in header value, sends nothing, stays healthy,
  //    and rolls back StreamId(0) so a subsequent valid classic CONNECT succeeds on the same ID.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let id = StreamId::new(0);
    assert_eq!(
      client.open_request(id, &bad_connect[..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(client.poll_transmit().is_none());
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);

    client
      .open_request(id, &good_connect[..])
      .expect("valid classic CONNECT succeeds on same StreamId(0) after rollback");
    assert!(client.poll_transmit().is_some());
    assert!(!client.is_failed());
  }

  // 2. Tunnel client open_with rejects CR in header value, sends nothing, stays healthy,
  //    and leaves the tunnel unsent so a subsequent valid classic CONNECT succeeds.
  {
    let mut tunnel = Connection::<Client, Tunnel>::new(Limits::new());
    tunnel.start().expect("tunnel start");
    drain_local_uni(&mut tunnel);
    let ctrl = encode_settings_control(&[(0x08, 1)]);
    let mut sc = [0u8; 256];
    {
      let mut f = tunnel
        .handle_stream(SERVER_CTRL, &ctrl, &mut sc)
        .expect("peer SETTINGS");
      assert!(f.next().unwrap().is_none());
    }

    assert_eq!(
      tunnel.open_with(&bad_connect[..]),
      Err(Error::Protocol(H3Error::MessageError))
    );
    assert!(tunnel.poll_transmit().is_none());
    assert!(!tunnel.is_failed());
    assert_eq!(tunnel.poll_event(), None);

    tunnel
      .open_with(&good_connect[..])
      .expect("valid classic CONNECT succeeds in Tunnel after rollback");
    assert!(tunnel.poll_transmit().is_some());
    assert!(!tunnel.is_failed());
  }
}

#[test]
fn response_status_with_non_utf8_bytes_rejected_as_message_error() {
  let bad_statuses: &[&[u8]] = &[b"20\xff", b"\x80\x80\x80", b"\xff\xfe\xfd", b"\xc0\xaf0"];

  for &bad_status in bad_statuses {
    // 1. Direct QPACK decode + validator check: QPACK preserves raw value octets and
    //    validator rejects non-UTF-8 :status as H3_MESSAGE_ERROR.
    let section = encode_qpack_literal_section(&[(b":status", bad_status)]);
    let mut scratch = [0u8; 256];
    let mut headers = qpack::decode_field_section_into(&section, &mut scratch)
      .expect("raw non-UTF-8 value decodes in QPACK");
    assert_eq!(
      validate::validate(MessageKind::Response, &mut headers),
      Err(H3Error::MessageError)
    );

    // 2. End-to-end on Client connection: stream-scoped H3_MESSAGE_ERROR, sibling survives.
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

    let wire = encode_raw_headers_frame(&[(b":status", bad_status)]);
    let mut conn_scratch = [0u8; 512];
    let err = {
      let mut frames = client
        .handle_stream(req_id, &wire, &mut conn_scratch)
        .expect("malformed :status must remain stream-scoped");
      frames.next().err()
    };
    assert_eq!(err, Some(H3Error::MessageError));
    assert!(!client.is_failed());
    while let Some(ev) = client.poll_event() {
      assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
    }

    let mut saw_abort = false;
    while let Some(tx) = client.poll_transmit() {
      match tx.kind() {
        StreamKind::ResetStream { id, code } | StreamKind::StopSending { id, code }
          if id == req_id && code == H3Error::MessageError.code() =>
        {
          saw_abort = true;
        }
        _ => {}
      }
    }
    assert!(saw_abort, "expected stream abort with H3_MESSAGE_ERROR");

    // Sibling request completes cleanly on the same connection.
    let sib = StreamId::new(4);
    open_client_request(
      &mut client,
      sib,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/ok"),
      ],
    );
    let ok_resp = encode_raw_headers_frame(&[(b":status", b"200")]);
    {
      let mut frames = client
        .handle_stream(sib, &ok_resp, &mut conn_scratch)
        .expect("sibling survives");
      assert!(matches!(
        frames.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(client.handle_stream_fin(sib), Ok(()));
  }
}

#[test]
fn response_headers_not_subject_to_request_host_validation_rules() {
  // 1. Client accepts responses with empty Host, duplicate Host, or Host differing from
  //    the request's :authority.
  let response_cases: &[(FieldSlice<'_>, &[&[u8]])] = &[
    (&[(b":status", b"200"), (b"host", b"")], &[b""]),
    (
      &[
        (b":status", b"200"),
        (b"host", b"a.example"),
        (b"host", b"b.example"),
      ],
      &[b"a.example", b"b.example"],
    ),
    (
      &[
        (b":status", b"200"),
        (b"host", b"other.example"),
        (b"host", b""),
      ],
      &[b"other.example", b""],
    ),
  ];

  let mut client = start_client_with_settings(Limits::new(), &[]);
  let mut scratch = [0u8; 512];
  for (i, &(fields, expected_hosts)) in response_cases.iter().enumerate() {
    let req_id = StreamId::new((i as u64) * 4);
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
    let resp_wire = encode_raw_headers_frame(fields);
    let mut got_hosts = Vec::new();
    {
      let mut frames = client
        .handle_stream(req_id, &resp_wire, &mut scratch)
        .expect("response with host headers accepted");
      let Some(Frame::Response {
        interim: false,
        mut headers,
      }) = frames.next().expect("response frame")
      else {
        panic!("expected final Frame::Response");
      };
      while let Some(pair) = headers.next().expect("header pair") {
        if pair.name() == "host" {
          got_hosts.push(pair.value().to_vec());
        }
      }
      assert!(frames.next().expect("end").is_none());
    }
    let expected: Vec<Vec<u8>> = expected_hosts.iter().map(|h| h.to_vec()).collect();
    assert_eq!(got_hosts, expected);
    assert_eq!(client.handle_stream_fin(req_id), Ok(()));
    assert!(!client.is_failed());
    assert_eq!(client.poll_event(), None);
    assert!(client.poll_transmit().is_none());
  }

  // 2. Server outbound send_response also permits empty and duplicate Host headers.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/"),
    ]);
    {
      let mut f = server.handle_stream(req_id, &req, &mut scratch).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
      assert!(f.next().unwrap().is_none());
    }
    server
      .send_response(
        req_id,
        &[(":status", "200"), ("host", ""), ("host", "other.example")],
        true,
      )
      .expect("server response allows empty/duplicate host");
    server.finish(req_id).expect("finish response");
  }

  // 3. Contrast: request headers with empty or duplicate Host ARE rejected on Server.
  let bad_req_cases: &[FieldSlice<'_>] = &[
    &[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/"),
      (b"host", b""),
    ],
    &[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/"),
      (b"host", b"example.com"),
      (b"host", b"example.com"),
    ],
  ];
  for &req_fields in bad_req_cases {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let wire = encode_raw_headers_frame(req_fields);
    let err = {
      let mut frames = server.handle_stream(req_id, &wire, &mut scratch).unwrap();
      frames.next().err()
    };
    assert_eq!(err, Some(H3Error::MessageError));
  }
}

#[test]
fn unblocked_qpack_response_with_request_pseudo_header_resets_with_message_error() {
  let dyn_limits = Limits::new().with_qpack(4096, 4, 4096);
  let peer_dyn = [(0x01u64, 4096u64), (0x07, 4)];

  let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
  let req_id = StreamId::new(0);
  open_client_request(
    &mut client,
    req_id,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/blocked-bad-resp"),
    ],
  );

  // Dynamic field section with RIC = 1 (EncodedInsertCount = 2, DeltaBase = 0 -> Base = 1):
  // literal `:status: 200` + pre-base dynamic index 0 (0x80 -> abs index 0), arriving before
  // the QPACK encoder stream inserts entry 0.
  let mut sec = vec![0x02, 0x00];
  push_qpack_literal_field(&mut sec, b":status", b"200");
  sec.push(0x80); // Indexed Field Line, dynamic (T=0), rel=0 -> abs=0
  let mut resp_frame = Vec::new();
  push_frame(&mut resp_frame, 0x01, &sec);

  let mut scratch = [0u8; 512];
  {
    let mut frames = client
      .handle_stream(req_id, &resp_frame, &mut scratch)
      .expect("blocked section buffers without error");
    assert!(frames.next().expect("blocked yields None").is_none());
  }
  assert!(client.is_stream_blocked(req_id));
  assert_eq!(client.qpack_blocked_streams(), 1);
  assert_eq!(
    client.handle_stream(req_id, &[], &mut scratch).err(),
    Some(Error::Blocked)
  );
  assert_eq!(client.handle_stream_fin(req_id), Err(Error::Blocked));

  // Unblock via QPACK encoder stream by inserting a malformed response pseudo-header (`:method: GET`).
  let mut enc = vec![0x02];
  enc.extend_from_slice(&encode_qpack_set_capacity(4096));
  enc.extend_from_slice(&encode_qpack_insert_literal(b":method", b"GET"));
  {
    let mut frames = client
      .handle_stream(SERVER_QPACK_ENC, &enc, &mut scratch)
      .expect("QPACK encoder stream insert");
    assert!(frames.next().unwrap().is_none());
  }
  assert_eq!(client.poll_event(), Some(Event::StreamUnblocked(req_id)));
  assert!(!client.is_stream_blocked(req_id));
  assert_eq!(client.qpack_blocked_streams(), 0);

  // Replay empty slice on the unblocked stream -> decodes `:status: 200` + `:method: GET`
  // and resets the stream with H3_MESSAGE_ERROR.
  let err = {
    let mut frames = client
      .handle_stream(req_id, &[], &mut scratch)
      .expect("stream-scoped error on replay");
    frames.next().err()
  };
  assert_eq!(err, Some(H3Error::MessageError));
  assert!(!client.is_failed());
  while let Some(ev) = client.poll_event() {
    assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
  }

  let mut saw_reset = false;
  let mut saw_stop = false;
  while let Some(tx) = client.poll_transmit() {
    match tx.kind() {
      StreamKind::ResetStream { id, code }
        if id == req_id && code == H3Error::MessageError.code() =>
      {
        saw_reset = true;
      }
      StreamKind::StopSending { id, code }
        if id == req_id && code == H3Error::MessageError.code() =>
      {
        saw_stop = true;
      }
      _ => {}
    }
  }
  assert!(saw_reset, "expected ResetStream(H3_MESSAGE_ERROR)");
  assert!(saw_stop, "expected StopSending(H3_MESSAGE_ERROR)");

  // Sibling request stream still completes cleanly on the same connection.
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
  let ok_resp = encode_raw_headers_frame(&[(b":status", b"200")]);
  {
    let mut frames = client
      .handle_stream(sib, &ok_resp, &mut scratch)
      .expect("sibling stream survives");
    assert!(matches!(
      frames.next().unwrap(),
      Some(Frame::Response { interim: false, .. })
    ));
    assert!(frames.next().unwrap().is_none());
  }
  assert_eq!(client.handle_stream_fin(sib), Ok(()));
}
