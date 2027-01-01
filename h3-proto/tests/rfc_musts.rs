//! HTTP/3, QPACK, Extended CONNECT, HTTP Datagrams, and Extensible Priority
//! protocol conformance tests across both `Client` and `Server` roles of
//! `h3_proto::Connection`.
#![cfg(feature = "std")]
#![forbid(unsafe_code)]

use h3_proto::{
  Client, Connection, Error, Event, Frame, General, H3Error, Limits, Priority, PriorityTarget,
  PriorityUpdate, Role, Server, StreamId, StreamKind, StreamRole, frame, varint,
};

const CLIENT_CTRL: StreamId = StreamId::new(2);
const CLIENT_QPACK_ENC: StreamId = StreamId::new(6);
const CLIENT_QPACK_DEC: StreamId = StreamId::new(10);

const SERVER_CTRL: StreamId = StreamId::new(3);
const SERVER_QPACK_ENC: StreamId = StreamId::new(7);
const SERVER_QPACK_DEC: StreamId = StreamId::new(11);

fn push_varint(out: &mut Vec<u8>, v: u64) {
  let mut tmp = [0u8; 8];
  let n = varint::encode(v, &mut tmp).expect("varint encode");
  out.extend_from_slice(&tmp[..n]);
}

fn push_frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
  push_varint(out, ty);
  push_varint(out, payload.len() as u64);
  out.extend_from_slice(payload);
}

fn push_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, value: u64) {
  let max_prefix = (1u64 << prefix_bits) - 1;
  if value < max_prefix {
    out.push(high_mask | (value as u8));
  } else {
    out.push(high_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      out.push(((rem as u8) & 0x7f) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

fn encode_qpack_literal_section(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut out = vec![0x00, 0x00]; // RIC=0, Sign=0, DeltaBase=0
  for &(name, value) in fields {
    push_prefixed_int(&mut out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name);
    push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
    out.extend_from_slice(value);
  }
  out
}

fn encode_raw_headers_frame(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let qpack = encode_qpack_literal_section(fields);
  let mut frame_wire = Vec::new();
  push_frame(&mut frame_wire, 0x01, &qpack);
  frame_wire
}

fn encode_settings_control(settings: &[(u64, u64)]) -> Vec<u8> {
  let mut payload = Vec::new();
  for &(id, val) in settings {
    push_varint(&mut payload, id);
    push_varint(&mut payload, val);
  }
  let mut ctrl = vec![0x00];
  push_frame(&mut ctrl, 0x04, &payload);
  ctrl
}

fn encode_qpack_set_capacity(cap: u64) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x20, cap);
  out
}

fn encode_qpack_insert_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x40, name.len() as u64);
  out.extend_from_slice(name);
  push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
  out
}

fn encode_qpack_insert_name_ref(is_static: bool, index: u64, value: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  let mask = if is_static { 0xc0 } else { 0x80 };
  push_prefixed_int(&mut out, 6, mask, index);
  push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
  out
}

fn encode_qpack_duplicate(rel_index: u64) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x00, rel_index);
  out
}

fn drain_local_uni<Ro: Role>(conn: &mut Connection<Ro, General>) {
  let mut next_uni = if Ro::IS_CLIENT { 2u64 } else { 3u64 };
  while let Some(kind) = conn.poll_transmit().map(|tx| tx.kind()) {
    if let StreamKind::OpenUni(role) = kind {
      conn.provide_stream(role, StreamId::new(next_uni));
      next_uni += 4;
    }
  }
}

fn start_client_with_settings(
  limits: Limits,
  peer_settings: &[(u64, u64)],
) -> Connection<Client, General> {
  let mut conn = Connection::<Client, General>::new(limits);
  conn.start().expect("client start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(SERVER_CTRL, &ctrl, &mut scratch)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn start_server_with_settings(
  limits: Limits,
  peer_settings: &[(u64, u64)],
) -> Connection<Server, General> {
  let mut conn = Connection::<Server, General>::new(limits);
  conn.start().expect("server start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(CLIENT_CTRL, &ctrl, &mut scratch)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn feed_and_expect_conn_error<Ro: Role>(
  conn: &mut Connection<Ro, General>,
  stream_id: StreamId,
  bytes: &[u8],
  expected: H3Error,
) {
  let mut scratch = [0u8; 2048];
  let got = match conn.handle_stream(stream_id, bytes, &mut scratch) {
    Err(Error::Protocol(e)) => Some(e),
    Err(other) => {
      panic!("unexpected non-protocol error on {stream_id:?}: {other:?}");
    }
    Ok(mut frames) => {
      let mut found = None;
      loop {
        match frames.next() {
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(e) => {
            found = Some(e);
            break;
          }
        }
      }
      found
    }
  };
  assert_eq!(got, Some(expected), "error mismatch on {stream_id:?}");

  let mut saw_conn_error = false;
  while let Some(ev) = conn.poll_event() {
    if ev == Event::ConnError(expected) {
      saw_conn_error = true;
    }
  }
  assert!(
    saw_conn_error,
    "expected Event::ConnError({expected:?}) on {stream_id:?}"
  );
}

fn open_client_request(
  conn: &mut Connection<Client, General>,
  stream_id: StreamId,
  headers: &[(&str, &str)],
) {
  conn.open_request(stream_id, headers).expect("open_request");
  conn.finish(stream_id).expect("finish request");
  while conn.poll_transmit().is_some() {}
}

fn expect_client_stream_message_error(
  conn: &mut Connection<Client, General>,
  stream_id: StreamId,
  response_wire: &[u8],
  label: &str,
) {
  let mut scratch = [0u8; 2048];
  let got = {
    let mut frames = conn
      .handle_stream(stream_id, response_wire, &mut scratch)
      .unwrap_or_else(|e| panic!("{label}: stream error must not fail connection: {e:?}"));
    let mut err = None;
    loop {
      match frames.next() {
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(e) => {
          err = Some(e);
          break;
        }
      }
    }
    err
  };
  assert_eq!(
    got,
    Some(H3Error::MessageError),
    "{label}: expected H3_MESSAGE_ERROR"
  );

  while let Some(ev) = conn.poll_event() {
    assert!(
      !ev.is_conn_error(),
      "{label}: stream error must not emit ConnError: {ev:?}"
    );
  }
  let mut saw_reset_or_stop = false;
  while let Some(tx) = conn.poll_transmit() {
    match tx.kind() {
      StreamKind::ResetStream { id, code } | StreamKind::StopSending { id, code }
        if id == stream_id && code == H3Error::MessageError.code() =>
      {
        saw_reset_or_stop = true;
      }
      _ => {}
    }
  }
  assert!(
    saw_reset_or_stop,
    "{label}: expected ResetStream or StopSending with H3_MESSAGE_ERROR"
  );

  // A sibling request on the same connection must still succeed.
  let sibling = StreamId::new(stream_id.get() + 4);
  open_client_request(
    conn,
    sibling,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/sibling"),
    ],
  );
  let ok_resp = encode_raw_headers_frame(&[(b":status", b"200")]);
  {
    let mut frames = conn
      .handle_stream(sibling, &ok_resp, &mut scratch)
      .unwrap_or_else(|e| panic!("{label}: sibling failed: {e:?}"));
    assert!(matches!(
      frames.next(),
      Ok(Some(Frame::Response { interim: false, .. }))
    ));
    assert!(frames.next().expect("sibling trailing").is_none());
  }
  conn
    .handle_stream_fin(sibling)
    .unwrap_or_else(|e| panic!("{label}: sibling FIN failed: {e:?}"));
}

fn setup_client_with_promised_push() -> (Connection<Client, General>, Vec<u8>) {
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

  // Deliver a valid PUSH_PROMISE(push_id = 0) on request stream 0.
  let mut pp_payload = Vec::new();
  push_varint(&mut pp_payload, 0);
  pp_payload.extend_from_slice(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/pushed.js"),
  ]));
  let mut pp_frame = Vec::new();
  push_frame(&mut pp_frame, 0x05, &pp_payload);

  let mut scratch = [0u8; 1024];
  {
    let mut frames = client
      .handle_stream(req_id, &pp_frame, &mut scratch)
      .expect("valid PUSH_PROMISE on request stream");
    match frames.next().expect("promise frame") {
      Some(Frame::PushPromise(pp)) => assert_eq!(pp.push_id(), 0),
      _ => panic!("expected PushPromise"),
    }
    assert!(frames.next().expect("end").is_none());
  }
  (client, pp_frame)
}

#[test]
fn push_promise_forbidden_on_push_stream_and_established_connect() {
  let push_sid = StreamId::new(15);

  // 1. PUSH_PROMISE immediately on a server push stream before response HEADERS -> H3_FRAME_UNEXPECTED.
  {
    let (mut client, pp_frame) = setup_client_with_promised_push();
    let mut wire = vec![0x01, 0x00]; // push stream type (0x01), push_id = 0
    wire.extend_from_slice(&pp_frame);
    feed_and_expect_conn_error(&mut client, push_sid, &wire, H3Error::FrameUnexpected);
  }

  // 2. PUSH_PROMISE on a server push stream after response HEADERS -> H3_FRAME_UNEXPECTED.
  {
    let (mut client, pp_frame) = setup_client_with_promised_push();
    let mut wire = vec![0x01, 0x00];
    wire.extend_from_slice(&encode_raw_headers_frame(&[(b":status", b"200")]));
    wire.extend_from_slice(&pp_frame);
    feed_and_expect_conn_error(&mut client, push_sid, &wire, H3Error::FrameUnexpected);
  }

  // 3. Drop-drain path: dropping `Frames` without polling on a push stream containing PUSH_PROMISE
  //    must still fail the connection with H3_FRAME_UNEXPECTED.
  {
    let (mut client, pp_frame) = setup_client_with_promised_push();
    let mut wire = vec![0x01, 0x00];
    wire.extend_from_slice(&pp_frame);
    let mut scratch = [0u8; 1024];
    {
      let _frames = client
        .handle_stream(push_sid, &wire, &mut scratch)
        .expect("push stream carrier");
    }
    let mut saw_conn_error = false;
    while let Some(ev) = client.poll_event() {
      if ev == Event::ConnError(H3Error::FrameUnexpected) {
        saw_conn_error = true;
      }
    }
    assert!(
      saw_conn_error,
      "drop-drain on push stream with PUSH_PROMISE must emit ConnError(FrameUnexpected)"
    );
  }

  // 4. PUSH_PROMISE on an established plain CONNECT tunnel with server push enabled ->
  //    H3_FRAME_UNEXPECTED (not H3_ID_ERROR).
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    client.set_max_push_id(5).expect("enable server push");
    while client.poll_transmit().is_some() {}

    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[(":method", "CONNECT"), (":authority", "proxy.example:443")][..],
      )
      .expect("open CONNECT");
    while client.poll_transmit().is_some() {}

    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    let mut pp_payload = Vec::new();
    push_varint(&mut pp_payload, 0);
    pp_payload.extend_from_slice(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/tunnel-push"),
    ]));
    push_frame(&mut wire, 0x05, &pp_payload);
    feed_and_expect_conn_error(&mut client, req_id, &wire, H3Error::FrameUnexpected);
  }

  // 5. PUSH_PROMISE on an established Extended CONNECT tunnel with server push enabled ->
  //    H3_FRAME_UNEXPECTED (not H3_ID_ERROR).
  {
    let mut client = start_client_with_settings(Limits::new(), &[(0x08, 1)]);
    client.set_max_push_id(5).expect("enable server push");
    while client.poll_transmit().is_some() {}

    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[
          (":method", "CONNECT"),
          (":protocol", "websocket"),
          (":scheme", "https"),
          (":authority", "ws.example"),
          (":path", "/chat"),
        ][..],
      )
      .expect("open extended CONNECT");
    while client.poll_transmit().is_some() {}

    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    let mut pp_payload = Vec::new();
    push_varint(&mut pp_payload, 0);
    pp_payload.extend_from_slice(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/push"),
    ]));
    push_frame(&mut wire, 0x05, &pp_payload);
    feed_and_expect_conn_error(&mut client, req_id, &wire, H3Error::FrameUnexpected);
  }
}

#[test]
fn client_control_settings_framing_and_critical_stream_errors() {
  // 1. Non-SETTINGS first frame on server control stream -> H3_MISSING_SETTINGS.
  for (ty, payload) in [(0x07u64, &[0x00u8][..]), (0x00, &[][..]), (0x21, b"grease")] {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().unwrap();
    drain_local_uni(&mut client);
    let mut wire = vec![0x00];
    push_frame(&mut wire, ty, payload);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &wire, H3Error::MissingSettings);
  }

  // 2. Duplicate SETTINGS, DATA, HEADERS, PUSH_PROMISE, MAX_PUSH_ID, and H2-reserved frames
  //    on server control stream after initial SETTINGS -> H3_FRAME_UNEXPECTED.
  for (ty, payload) in [
    (0x04u64, &[][..]),
    (0x00, b"x"),
    (0x01, &[0x00, 0x00]),
    (0x05, &[0x00]),
    (0x0d, &[0x00]),
    (0x02, &[]),
    (0x06, &[]),
    (0x08, &[]),
    (0x09, &[]),
  ] {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut bad = Vec::new();
    push_frame(&mut bad, ty, payload);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &bad, H3Error::FrameUnexpected);
  }

  // 3. HTTP/2 reserved setting IDs (0x02..=0x05) and duplicate known setting on server control
  //    stream -> H3_SETTINGS_ERROR; truncated SETTINGS payload -> H3_FRAME_ERROR.
  for reserved_id in 0x02u64..=0x05 {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().unwrap();
    drain_local_uni(&mut client);
    let wire = encode_settings_control(&[(reserved_id, 1)]);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &wire, H3Error::SettingsError);
  }
  {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().unwrap();
    drain_local_uni(&mut client);
    let wire = encode_settings_control(&[(0x06, 16_384), (0x06, 32_768)]);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &wire, H3Error::SettingsError);
  }
  {
    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().unwrap();
    drain_local_uni(&mut client);
    // SETTINGS frame length 1 holding only a 1-byte identifier with no value.
    let mut wire = vec![0x00];
    push_frame(&mut wire, 0x04, &[0x06]);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &wire, H3Error::FrameError);
  }

  // 4. Both roles: SETTINGS_ENABLE_CONNECT_PROTOCOL=2 and SETTINGS_H3_DATAGRAM=2 -> H3_SETTINGS_ERROR.
  for (setting_id, bad_val) in [(0x08u64, 2u64), (0x33, 2)] {
    let wire = encode_settings_control(&[(setting_id, bad_val)]);

    let mut client = Connection::<Client, General>::new(Limits::new());
    client.start().unwrap();
    drain_local_uni(&mut client);
    feed_and_expect_conn_error(&mut client, SERVER_CTRL, &wire, H3Error::SettingsError);

    let mut server = Connection::<Server, General>::new(Limits::new());
    server.start().unwrap();
    drain_local_uni(&mut server);
    feed_and_expect_conn_error(&mut server, CLIENT_CTRL, &wire, H3Error::SettingsError);
  }

  // 5. Forbidden frame types on client request stream -> H3_FRAME_UNEXPECTED.
  for ty in [
    0x03u64, 0x04, 0x07, 0x0d, 0x02, 0x06, 0x08, 0x09, 0x0f0700, 0x0f0701,
  ] {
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
    let mut bad = Vec::new();
    push_frame(&mut bad, ty, &[0x00]);
    feed_and_expect_conn_error(&mut client, req_id, &bad, H3Error::FrameUnexpected);
  }

  // 6. DATA after trailing HEADERS on client request stream -> H3_FRAME_UNEXPECTED.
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
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    push_frame(&mut wire, 0x00, b"body");
    wire.extend_from_slice(&encode_raw_headers_frame(&[(b"x-trailer", b"done")]));
    push_frame(&mut wire, 0x00, b"after-trailers");
    feed_and_expect_conn_error(&mut client, req_id, &wire, H3Error::FrameUnexpected);
  }

  // 7. Duplicate peer QPACK encoder (0x02) and decoder (0x03) streams on Client ->
  //    H3_STREAM_CREATION_ERROR.
  for (ty_byte, first_sid, second_sid) in [
    (0x02u8, SERVER_QPACK_ENC, StreamId::new(15)),
    (0x03u8, SERVER_QPACK_DEC, StreamId::new(19)),
  ] {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut scratch = [0u8; 256];
    let ty_buf = [ty_byte];
    {
      let mut f = client
        .handle_stream(first_sid, &ty_buf, &mut scratch)
        .expect("first critical QPACK stream");
      assert!(f.next().unwrap().is_none());
    }
    feed_and_expect_conn_error(&mut client, second_sid, &ty_buf, H3Error::StreamCreation);
  }

  // 8. Server closing QPACK encoder or QPACK decoder stream with FIN -> H3_CLOSED_CRITICAL_STREAM.
  for (ty_byte, sid) in [(0x02u8, SERVER_QPACK_ENC), (0x03u8, SERVER_QPACK_DEC)] {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut scratch = [0u8; 256];
    let ty_buf = [ty_byte];
    {
      let mut f = client
        .handle_stream(sid, &ty_buf, &mut scratch)
        .expect("open critical QPACK stream");
      assert!(f.next().unwrap().is_none());
    }
    assert_eq!(
      client.handle_stream_fin(sid),
      Err(Error::Protocol(H3Error::ClosedCriticalStream))
    );
    let mut saw_conn_error = false;
    while let Some(ev) = client.poll_event() {
      if ev == Event::ConnError(H3Error::ClosedCriticalStream) {
        saw_conn_error = true;
      }
    }
    assert!(saw_conn_error);
  }
}

type HeaderCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);

#[test]
fn client_malformed_response_and_response_trailers_matrix() {
  let bad_heads: &[HeaderCase<'_>] = &[
    ("missing-status", &[(b"content-type", b"text/plain")]),
    ("dup-status", &[(b":status", b"200"), (b":status", b"200")]),
    ("short-status", &[(b":status", b"20")]),
    ("long-status", &[(b":status", b"2000")]),
    ("non-digit-status", &[(b":status", b"20a")]),
    ("status-below-100", &[(b":status", b"099")]),
    ("status-above-599", &[(b":status", b"600")]),
    ("status-999", &[(b":status", b"999")]),
    (
      "req-pseudo-method",
      &[(b":status", b"200"), (b":method", b"GET")],
    ),
    (
      "req-pseudo-scheme",
      &[(b":status", b"200"), (b":scheme", b"https")],
    ),
    (
      "req-pseudo-authority",
      &[(b":status", b"200"), (b":authority", b"example.com")],
    ),
    ("req-pseudo-path", &[(b":status", b"200"), (b":path", b"/")]),
    (
      "req-pseudo-protocol",
      &[(b":status", b"200"), (b":protocol", b"websocket")],
    ),
    ("unknown-pseudo", &[(b":status", b"200"), (b":foo", b"bar")]),
    (
      "pseudo-after-regular",
      &[(b"x-a", b"1"), (b":status", b"200")],
    ),
    (
      "conn-close",
      &[(b":status", b"200"), (b"connection", b"close")],
    ),
    (
      "keep-alive",
      &[(b":status", b"200"), (b"keep-alive", b"timeout=5")],
    ),
    (
      "proxy-connection",
      &[(b":status", b"200"), (b"proxy-connection", b"keep-alive")],
    ),
    (
      "transfer-encoding",
      &[(b":status", b"200"), (b"transfer-encoding", b"chunked")],
    ),
    (
      "upgrade",
      &[(b":status", b"200"), (b"upgrade", b"websocket")],
    ),
    ("te-gzip", &[(b":status", b"200"), (b"te", b"gzip")]),
    ("uppercase-name", &[(b":status", b"200"), (b"X-Bad", b"1")]),
    (
      "illegal-name-space",
      &[(b":status", b"200"), (b"bad name", b"1")],
    ),
    ("val-nul", &[(b":status", b"200"), (b"x-a", b"a\0b")]),
    ("val-cr", &[(b":status", b"200"), (b"x-a", b"a\rb")]),
    ("val-lf", &[(b":status", b"200"), (b"x-a", b"a\nb")]),
    ("val-del", &[(b":status", b"200"), (b"x-a", b"a\x7fb")]),
    ("val-ctl", &[(b":status", b"200"), (b"x-a", b"a\x01b")]),
    (
      "val-leading-sp",
      &[(b":status", b"200"), (b"x-a", b" lead")],
    ),
    (
      "val-trailing-tab",
      &[(b":status", b"200"), (b"x-a", b"trail\t")],
    ),
  ];

  for &(label, fields) in bad_heads {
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
    let wire = encode_raw_headers_frame(fields);
    expect_client_stream_message_error(&mut client, req_id, &wire, label);
  }

  // Malformed response trailers: pseudo-headers, connection-specific, uppercase field name.
  let bad_trailers: &[HeaderCase<'_>] = &[
    ("trailer-status-pseudo", &[(b":status", b"200")]),
    ("trailer-path-pseudo", &[(b":path", b"/")]),
    ("trailer-connection", &[(b"connection", b"close")]),
    ("trailer-uppercase", &[(b"X-Checksum", b"abc")]),
  ];
  for &(label, trailers) in bad_trailers {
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
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200")]);
    push_frame(&mut wire, 0x00, b"ok");
    wire.extend_from_slice(&encode_raw_headers_frame(trailers));
    expect_client_stream_message_error(&mut client, req_id, &wire, label);
  }

  // Non-empty DATA on HEAD response (200) -> H3_MESSAGE_ERROR.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "HEAD"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
      ],
    );
    let mut wire = encode_raw_headers_frame(&[(b":status", b"200"), (b"content-length", b"4")]);
    push_frame(&mut wire, 0x00, b"body");
    expect_client_stream_message_error(&mut client, req_id, &wire, "head-with-data");
  }

  // Non-empty DATA and trailing HEADERS on 204 and 304 responses -> H3_MESSAGE_ERROR.
  for status in [b"204".as_slice(), b"304".as_slice()] {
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
    let mut wire = encode_raw_headers_frame(&[(b":status", status)]);
    push_frame(&mut wire, 0x00, b"x");
    expect_client_stream_message_error(&mut client, req_id, &wire, "bodiless-status-with-data");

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
    let mut wire = encode_raw_headers_frame(&[(b":status", status)]);
    wire.extend_from_slice(&encode_raw_headers_frame(&[(b"x-tr", b"1")]));
    expect_client_stream_message_error(&mut client, req_id, &wire, "bodiless-status-with-trailers");
  }
}

#[test]
fn dynamic_qpack_connection_errors_and_boundaries() {
  let dyn_limits = Limits::new().with_qpack(4096, 4, 4096);
  let peer_dyn = [(0x01u64, 4096u64), (0x07, 4)];

  // 1. RIC > 0 referencing abs_idx >= RIC (RIC = 1, Base = 1, post-base 0 -> abs 1) ->
  //    QPACK_DECOMPRESSION_FAILED on both Server and Client.
  {
    let mut enc = vec![0x02];
    enc.extend_from_slice(&encode_qpack_set_capacity(4096));
    enc.extend_from_slice(&encode_qpack_insert_literal(b"x-a", b"1"));
    enc.extend_from_slice(&encode_qpack_insert_literal(b"x-b", b"2"));

    // MaxEntries = 4096 / 32 = 128; RIC = 1 -> EncodedInsertCount = 2; S = 0, DeltaBase = 0 -> Base = 1.
    // Post-Base Index 0 (`0x10`) refers to abs_idx = 1 >= RIC = 1.
    let bad_sec = [0x02u8, 0x00, 0x10];
    let mut bad_hdr = Vec::new();
    push_frame(&mut bad_hdr, 0x01, &bad_sec);

    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    let mut sc = [0u8; 512];
    {
      let mut f = server
        .handle_stream(CLIENT_QPACK_ENC, &enc, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    feed_and_expect_conn_error(
      &mut server,
      StreamId::new(0),
      &bad_hdr,
      H3Error::QpackDecompressionFailed,
    );

    let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
    {
      let mut f = client
        .handle_stream(SERVER_QPACK_ENC, &enc, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    open_client_request(
      &mut client,
      StreamId::new(0),
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
      ],
    );
    feed_and_expect_conn_error(
      &mut client,
      StreamId::new(0),
      &bad_hdr,
      H3Error::QpackDecompressionFailed,
    );
  }

  // 2. Evicted dynamic entry referenced on encoder stream (InsertWithNameRef(T=0) and Duplicate) ->
  //    QPACK_ENCODER_STREAM_ERROR on both Server and Client.
  {
    // Capacity 80 holds two 40-byte entries (32 + 4 + 4); inserting a third evicts abs 0.
    let mut seed = vec![0x02];
    seed.extend_from_slice(&encode_qpack_set_capacity(80));
    seed.extend_from_slice(&encode_qpack_insert_literal(b"aaaa", b"1111"));
    seed.extend_from_slice(&encode_qpack_insert_literal(b"bbbb", b"2222"));
    seed.extend_from_slice(&encode_qpack_insert_literal(b"cccc", b"3333"));

    let mut ref_evicted = seed.clone();
    ref_evicted.extend_from_slice(&encode_qpack_insert_name_ref(false, 2, b"4444"));

    let mut dup_evicted = seed;
    dup_evicted.extend_from_slice(&encode_qpack_duplicate(2));

    for bad_enc in [&ref_evicted, &dup_evicted] {
      let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
      feed_and_expect_conn_error(
        &mut server,
        CLIENT_QPACK_ENC,
        bad_enc,
        H3Error::QpackEncoderStreamError,
      );

      let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
      feed_and_expect_conn_error(
        &mut client,
        SERVER_QPACK_ENC,
        bad_enc,
        H3Error::QpackEncoderStreamError,
      );
    }
  }

  // 3. Invalid static table index (>= 99) on encoder stream -> QPACK_ENCODER_STREAM_ERROR.
  {
    let mut bad_static = vec![0x02];
    bad_static.extend_from_slice(&encode_qpack_set_capacity(4096));
    bad_static.extend_from_slice(&encode_qpack_insert_name_ref(true, 99, b"val"));

    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_QPACK_ENC,
      &bad_static,
      H3Error::QpackEncoderStreamError,
    );

    let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
    feed_and_expect_conn_error(
      &mut client,
      SERVER_QPACK_ENC,
      &bad_static,
      H3Error::QpackEncoderStreamError,
    );
  }

  // 4. Duplicate dynamic table entries accepted by decoder & both indices referenced cleanly.
  {
    let mut enc = vec![0x02];
    enc.extend_from_slice(&encode_qpack_set_capacity(4096));
    enc.extend_from_slice(&encode_qpack_insert_literal(b"x-dup", b"same"));
    enc.extend_from_slice(&encode_qpack_insert_literal(b"x-dup", b"same"));

    // RIC = 2 -> EncodedInsertCount = 3; S = 0, DeltaBase = 0 -> Base = 2.
    // Static indexed lines for GET / https / example.com + dynamic pre-base rel=0 (abs 1) and rel=1 (abs 0).
    let mut sec = vec![0x03, 0x00];
    // Literal :method GET, :scheme https, :authority example.com, :path /
    for &(n, v) in &[
      (b":method".as_slice(), b"GET".as_slice()),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/"),
    ] {
      push_prefixed_int(&mut sec, 3, 0x20, n.len() as u64);
      sec.extend_from_slice(n);
      push_prefixed_int(&mut sec, 7, 0x00, v.len() as u64);
      sec.extend_from_slice(v);
    }
    // Dynamic Indexed Field Line (pre-base): `10xxxxxx` -> rel 0 (abs 1) and rel 1 (abs 0).
    sec.push(0x80);
    sec.push(0x81);
    let mut req_frame = Vec::new();
    push_frame(&mut req_frame, 0x01, &sec);

    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    let mut sc = [0u8; 1024];
    {
      let mut f = server
        .handle_stream(CLIENT_QPACK_ENC, &enc, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let mut saw_dups = 0usize;
    {
      let mut frames = server.handle_stream(req_id, &req_frame, &mut sc).unwrap();
      let Some(Frame::Request(mut hdrs)) = frames.next().unwrap() else {
        panic!("expected decoded Request frame");
      };
      while let Some(pair) = hdrs.next().unwrap() {
        if pair.name() == "x-dup" && pair.value() == b"same" {
          saw_dups += 1;
        }
      }
      assert!(frames.next().unwrap().is_none());
    }
    assert_eq!(saw_dups, 2, "both duplicate dynamic entries must decode");
  }

  // 5. Entry larger than active dynamic table capacity -> QPACK_ENCODER_STREAM_ERROR.
  {
    let mut bad_enc = vec![0x02];
    bad_enc.extend_from_slice(&encode_qpack_set_capacity(64));
    bad_enc.extend_from_slice(&encode_qpack_insert_literal(b"x-too-big", &[b'a'; 40]));

    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    feed_and_expect_conn_error(
      &mut server,
      CLIENT_QPACK_ENC,
      &bad_enc,
      H3Error::QpackEncoderStreamError,
    );
  }

  // 6. Duplicate SectionAck on decoder stream -> QPACK_DECODER_STREAM_ERROR.
  {
    let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/dyn-ack"),
        ("x-dynamic-custom", "inserted-into-table"),
      ],
    );
    let mut sc = [0u8; 512];
    // First SectionAck(stream 0) (`1` + 7-bit 0 = 0x80) succeeds.
    {
      let mut f = client
        .handle_stream(SERVER_QPACK_DEC, &[0x03, 0x80], &mut sc)
        .expect("first SectionAck must succeed");
      assert!(f.next().unwrap().is_none());
    }
    // Second SectionAck(stream 0) has no unacked section left -> QPACK_DECODER_STREAM_ERROR.
    feed_and_expect_conn_error(
      &mut client,
      SERVER_QPACK_DEC,
      &[0x80],
      H3Error::QpackDecoderStreamError,
    );
  }

  // 7. InsertCountIncrement exceeding sent inserts -> QPACK_DECODER_STREAM_ERROR.
  {
    let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
    // Zero dynamic inserts sent yet; InsertCountIncrement(1) (`0x01`) exceeds sent count.
    feed_and_expect_conn_error(
      &mut client,
      SERVER_QPACK_DEC,
      &[0x03, 0x01],
      H3Error::QpackDecoderStreamError,
    );
  }

  // 8. Invalid EncodedInsertCount (> 2*MaxEntries) and Sign=1 with RIC <= DeltaBase ->
  //    QPACK_DECOMPRESSION_FAILED.
  {
    // MaxEntries = 4096 / 32 = 128; 2 * MaxEntries = 256; EncodedInsertCount = 257 -> invalid.
    let mut bad_eic = Vec::new();
    push_prefixed_int(&mut bad_eic, 8, 0x00, 257);
    bad_eic.push(0x00);
    let mut bad_eic_frame = Vec::new();
    push_frame(&mut bad_eic_frame, 0x01, &bad_eic);

    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    feed_and_expect_conn_error(
      &mut server,
      StreamId::new(0),
      &bad_eic_frame,
      H3Error::QpackDecompressionFailed,
    );

    // Sign=1, RIC=1, DeltaBase=1 -> Base = RIC - DeltaBase - 1 < 0 -> QPACK_DECOMPRESSION_FAILED.
    let mut enc = vec![0x02];
    enc.extend_from_slice(&encode_qpack_set_capacity(4096));
    enc.extend_from_slice(&encode_qpack_insert_literal(b"x-k", b"v"));

    let mut bad_base_frame = Vec::new();
    // EncodedInsertCount = 2 (RIC = 1), Sign = 1 + DeltaBase = 1 (`0x81`).
    push_frame(&mut bad_base_frame, 0x01, &[0x02, 0x81]);

    let mut server2 = start_server_with_settings(dyn_limits, &peer_dyn);
    let mut sc = [0u8; 512];
    {
      let mut f = server2
        .handle_stream(CLIENT_QPACK_ENC, &enc, &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    server2.provide_stream(StreamRole::Request, StreamId::new(0));
    feed_and_expect_conn_error(
      &mut server2,
      StreamId::new(0),
      &bad_base_frame,
      H3Error::QpackDecompressionFailed,
    );
  }

  // 9. Prefixed integer overflowing u64::MAX on field section, encoder stream, and decoder stream.
  {
    let overflow_cont = [0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];

    // Field section EncodedInsertCount overflow -> QPACK_DECOMPRESSION_FAILED.
    let mut bad_sec = vec![0xff];
    bad_sec.extend_from_slice(&overflow_cont);
    let mut bad_hdr = Vec::new();
    push_frame(&mut bad_hdr, 0x01, &bad_sec);
    let mut server = start_server_with_settings(dyn_limits, &peer_dyn);
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    feed_and_expect_conn_error(
      &mut server,
      StreamId::new(0),
      &bad_hdr,
      H3Error::QpackDecompressionFailed,
    );

    // Encoder stream SetCapacity integer overflow -> QPACK_ENCODER_STREAM_ERROR.
    let mut bad_enc = vec![0x02, 0x3f];
    bad_enc.extend_from_slice(&overflow_cont);
    let mut server2 = start_server_with_settings(dyn_limits, &peer_dyn);
    feed_and_expect_conn_error(
      &mut server2,
      CLIENT_QPACK_ENC,
      &bad_enc,
      H3Error::QpackEncoderStreamError,
    );

    // Decoder stream InsertCountIncrement integer overflow -> QPACK_DECODER_STREAM_ERROR.
    let mut bad_dec = vec![0x03, 0x3f];
    bad_dec.extend_from_slice(&overflow_cont);
    let mut client = start_client_with_settings(dyn_limits, &peer_dyn);
    feed_and_expect_conn_error(
      &mut client,
      SERVER_QPACK_DEC,
      &bad_dec,
      H3Error::QpackDecoderStreamError,
    );
  }

  // 10. Peer opening idle QPACK encoder and decoder streams when QPACK_MAX_TABLE_CAPACITY == 0
  //     must be accepted on both roles, and normal requests continue cleanly.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let mut sc = [0u8; 512];
    {
      let mut f = server
        .handle_stream(CLIENT_QPACK_ENC, &[0x02], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    {
      let mut f = server
        .handle_stream(CLIENT_QPACK_DEC, &[0x03], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    server.provide_stream(StreamRole::Request, StreamId::new(0));
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/idle-qpack"),
    ]);
    {
      let mut f = server
        .handle_stream(StreamId::new(0), &req, &mut sc)
        .unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }

    let mut client = start_client_with_settings(Limits::new(), &[]);
    {
      let mut f = client
        .handle_stream(SERVER_QPACK_ENC, &[0x02], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    {
      let mut f = client
        .handle_stream(SERVER_QPACK_DEC, &[0x03], &mut sc)
        .unwrap();
      assert!(f.next().unwrap().is_none());
    }
    open_client_request(
      &mut client,
      StreamId::new(0),
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/idle-qpack"),
      ],
    );
    let resp = encode_raw_headers_frame(&[(b":status", b"200")]);
    {
      let mut f = client
        .handle_stream(StreamId::new(0), &resp, &mut sc)
        .unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
    }
  }
}

#[test]
fn zero_byte_unidirectional_streams_tolerated_both_roles() {
  // Server tolerates 0-byte FIN and 0-byte RESET on client-initiated uni streams.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    server
      .handle_stream_fin(StreamId::new(14))
      .expect("0-byte uni FIN on server must succeed");
    server.handle_stream_reset(StreamId::new(18), H3Error::NoError.code());
    while let Some(ev) = server.poll_event() {
      assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
    }

    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/after-zero-uni"),
    ]);
    let mut sc = [0u8; 512];
    {
      let mut f = server.handle_stream(req_id, &req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    server.handle_stream_fin(req_id).unwrap();
  }

  // Client tolerates 0-byte FIN and 0-byte RESET on server-initiated uni streams.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    client
      .handle_stream_fin(StreamId::new(15))
      .expect("0-byte uni FIN on client must succeed");
    client.handle_stream_reset(StreamId::new(19), H3Error::NoError.code());
    while let Some(ev) = client.poll_event() {
      assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
    }

    let req_id = StreamId::new(0);
    open_client_request(
      &mut client,
      req_id,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/after-zero-uni"),
      ],
    );
    let resp = encode_raw_headers_frame(&[(b":status", b"200")]);
    let mut sc = [0u8; 512];
    {
      let mut f = client.handle_stream(req_id, &resp, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
    }
    client.handle_stream_fin(req_id).unwrap();
  }
}

#[test]
fn unknown_and_grease_error_codes_treated_as_no_error() {
  let grease_code = 0x1fu64 * 7 + 0x21; // 0xfa
  assert!(H3Error::from_code(grease_code).is_none());

  // 1. Server: client resets observed request stream with GREASE code -> treated like H3_NO_ERROR,
  //    so server send half stays open and response completes cleanly.
  {
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let req = encode_raw_headers_frame(&[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/early"),
    ]);
    let mut sc = [0u8; 512];
    {
      let mut f = server.handle_stream(req_id, &req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }

    server.handle_stream_reset(req_id, grease_code);
    while let Some(ev) = server.poll_event() {
      assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
    }
    while let Some(tx) = server.poll_transmit() {
      assert!(
        !matches!(tx.kind(), StreamKind::ResetStream { id, .. } if id == req_id),
        "GREASE reset code must not cancel server response half"
      );
    }
    server
      .send_response(req_id, &[(":status", "200")][..], true)
      .expect("response must still succeed after GREASE reset");
    server.finish(req_id).expect("finish after GREASE reset");

    // Contrast: H3_REQUEST_CANCELLED aborts the server response half.
    let cancel_id = StreamId::new(4);
    server.provide_stream(StreamRole::Request, cancel_id);
    {
      let mut f = server.handle_stream(cancel_id, &req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    server.handle_stream_reset(cancel_id, H3Error::RequestCancelled.code());
    assert_eq!(
      server.send_response(cancel_id, &[(":status", "200")][..], true),
      Err(Error::Closed)
    );
  }

  // 2. Client: server resets request stream with GREASE code -> no ConnError, sibling succeeds.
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
    client.handle_stream_reset(req_id, grease_code);
    while let Some(ev) = client.poll_event() {
      assert!(!ev.is_conn_error(), "unexpected ConnError: {ev:?}");
    }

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
    let resp = encode_raw_headers_frame(&[(b":status", b"200")]);
    let mut sc = [0u8; 512];
    {
      let mut f = client.handle_stream(sib, &resp, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
    }
    client.handle_stream_fin(sib).unwrap();
  }
}

#[test]
fn options_asterisk_and_non_http_scheme_without_authority() {
  // 1. OPTIONS * round-trip across Client and Server connections.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[
          (":method", "OPTIONS"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "*"),
        ][..],
      )
      .expect("client open OPTIONS *");
    client.finish(req_id).unwrap();
    let mut req_wire = Vec::new();
    while let Some(tx) = client.poll_transmit() {
      req_wire.extend_from_slice(tx.bytes());
    }

    server.provide_stream(StreamRole::Request, req_id);
    let mut sc = [0u8; 512];
    let mut method = String::new();
    let mut path = String::new();
    {
      let mut f = server
        .handle_stream(req_id, &req_wire, &mut sc)
        .expect("server accepts OPTIONS *");
      let Some(Frame::Request(mut hdrs)) = f.next().unwrap() else {
        panic!("expected Request");
      };
      while let Some(p) = hdrs.next().unwrap() {
        match p.name() {
          ":method" => method = String::from_utf8(p.value().to_vec()).unwrap(),
          ":path" => path = String::from_utf8(p.value().to_vec()).unwrap(),
          _ => {}
        }
      }
      assert!(f.next().unwrap().is_none());
    }
    server.handle_stream_fin(req_id).unwrap();
    assert_eq!(method, "OPTIONS");
    assert_eq!(path, "*");

    server
      .send_response(req_id, &[(":status", "200")][..], true)
      .unwrap();
    server.finish(req_id).unwrap();
    let mut resp_wire = Vec::new();
    while let Some(tx) = server.poll_transmit() {
      resp_wire.extend_from_slice(tx.bytes());
    }
    {
      let mut f = client.handle_stream(req_id, &resp_wire, &mut sc).unwrap();
      assert!(matches!(
        f.next().unwrap(),
        Some(Frame::Response { interim: false, .. })
      ));
    }
    client.handle_stream_fin(req_id).unwrap();
  }

  // 2. Non-http/https scheme without :authority or host accepted on both Client and Server.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut server = start_server_with_settings(Limits::new(), &[]);
    let req_id = StreamId::new(0);
    client
      .open_request(
        req_id,
        &[
          (":method", "GET"),
          (":scheme", "urn"),
          (":path", "isbn:0451450523"),
        ][..],
      )
      .expect("non-http scheme without authority allowed outbound");
    client.finish(req_id).unwrap();
    let mut req_wire = Vec::new();
    while let Some(tx) = client.poll_transmit() {
      req_wire.extend_from_slice(tx.bytes());
    }

    server.provide_stream(StreamRole::Request, req_id);
    let mut sc = [0u8; 512];
    {
      let mut f = server
        .handle_stream(req_id, &req_wire, &mut sc)
        .expect("server accepts non-http scheme without authority");
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    server.handle_stream_fin(req_id).unwrap();
  }
}

#[test]
fn priority_update_push_rejected_on_client_and_unknown_params_ignored() {
  // 1. Client receiving PRIORITY_UPDATE for push stream (0x0f0701) -> H3_FRAME_UNEXPECTED.
  {
    let mut client = start_client_with_settings(Limits::new(), &[]);
    let mut frame_buf = [0u8; 32];
    let n = frame::encode_priority_update(
      PriorityTarget::Push(0),
      Priority::new(1, false).unwrap(),
      &mut frame_buf,
    )
    .expect("encode push PRIORITY_UPDATE");
    feed_and_expect_conn_error(
      &mut client,
      SERVER_CTRL,
      &frame_buf[..n],
      H3Error::FrameUnexpected,
    );
  }

  // 2. Server receiving PRIORITY_UPDATE with unknown, wrong-type, out-of-range, or malformed
  //    parameters must ignore invalid items while applying valid sibling parameters and keeping
  //    the connection open.
  {
    fn push_pu(server: &mut Connection<Server, General>, stream_id: u64, value: &[u8]) {
      let mut payload = Vec::new();
      push_varint(&mut payload, stream_id);
      payload.extend_from_slice(value);
      let mut wire = Vec::new();
      push_frame(&mut wire, 0x0f0700, &payload);
      let mut sc = [0u8; 512];
      let mut f = server
        .handle_stream(CLIENT_CTRL, &wire, &mut sc)
        .expect("PRIORITY_UPDATE with unknown/invalid params must not fail");
      assert!(f.next().unwrap().is_none());
    }

    let mut server = start_server_with_settings(Limits::new(), &[]);

    // Unknown `foo=bar` and wrong-type `i=42` ignored; valid `u=1` applies.
    push_pu(&mut server, 0, b"u=1, foo=bar, i=42");
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(PriorityUpdate::for_request(
        StreamId::new(0),
        Priority::new(1, false).unwrap()
      )))
    );

    // Out-of-range `u=9` ignored; valid `i` applies with default urgency 3.
    push_pu(&mut server, 4, b"u=9, i");
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(PriorityUpdate::for_request(
        StreamId::new(4),
        Priority::new(3, true).unwrap()
      )))
    );

    // Negative `u=-1` and wrong-type `u="1"` ignored; resolves to default priority.
    push_pu(&mut server, 8, b"u=-1, u=\"1\"");
    assert_eq!(
      server.poll_event(),
      Some(Event::PriorityUpdate(PriorityUpdate::for_request(
        StreamId::new(8),
        Priority::DEFAULT
      )))
    );

    // Syntactically broken SF dictionary ignored cleanly (no event, no connection error).
    push_pu(&mut server, 12, b"!!!not-a-dict!!!");
    assert_eq!(server.poll_event(), None);

    // Connection remains healthy for subsequent requests.
    let mut sc = [0u8; 512];
    let req_id = StreamId::new(0);
    server.provide_stream(StreamRole::Request, req_id);
    let req = encode_raw_headers_frame(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"example.com"),
      (b":path", b"/after-pu"),
    ]);
    {
      let mut f = server.handle_stream(req_id, &req, &mut sc).unwrap();
      assert!(matches!(f.next().unwrap(), Some(Frame::Request(_))));
    }
    server.handle_stream_fin(req_id).unwrap();
  }
}
