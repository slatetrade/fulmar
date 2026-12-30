//! Sans-I/O RFC 9114 §3–§7 & RFC 9204 HTTP/3 server conformance matrix modeled
//! directly after `kazu-yamamoto/h3spec` (`HTTP3Error.hs`).
//!
//! Drives `h3_proto::Connection<Server, General>` with raw QUIC stream bytes
//! (both coalesced and 1-byte chunked) and verifies exact `H3Error` wire codes,
//! stream-scoped vs connection-fatal error scoping, critical-stream closure and
//! duplication handling, GREASE/unknown frame resilience, and QPACK error
//! propagation.
#![forbid(unsafe_code)]

use h3_proto::{
  Connection, Error, Event, Frame, General, H3Error, Limits, Server, StreamId, StreamKind,
  StreamRole, qpack, varint,
};

const CTRL_IN: StreamId = StreamId::new(2);
const QPACK_ENC_IN: StreamId = StreamId::new(6);
const QPACK_DEC_IN: StreamId = StreamId::new(10);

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

fn encode_headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
  let mut qbuf = [0u8; 2048];
  let n = qpack::encode_field_section(fields.iter().copied(), &mut qbuf).expect("qpack encode");
  let mut frame = Vec::new();
  push_frame(&mut frame, 0x01, &qbuf[..n]);
  frame
}

fn start_server(qpack_cap: usize, qpack_blocked: u64) -> Connection<Server, General> {
  let limits = Limits::new().with_qpack(qpack_cap, qpack_blocked, qpack_cap);
  let mut conn = Connection::<Server, General>::new(limits);
  conn.start().expect("server start");

  let mut next_uni = 3u64;
  while let Some(kind) = conn.poll_transmit().map(|tx| tx.kind()) {
    if let StreamKind::OpenUni(role) = kind {
      let id = StreamId::new(next_uni);
      next_uni += 4;
      conn.provide_stream(role, id);
    }
  }
  conn
}

fn server_with_peer_settings(qpack_cap: usize, qpack_blocked: u64) -> Connection<Server, General> {
  let mut conn = start_server(qpack_cap, qpack_blocked);
  let mut ctrl = vec![0x00]; // control stream type
  let mut settings_payload = Vec::new();
  if qpack_cap > 0 {
    push_varint(&mut settings_payload, 0x01);
    push_varint(&mut settings_payload, qpack_cap as u64);
  }
  if qpack_blocked > 0 {
    push_varint(&mut settings_payload, 0x07);
    push_varint(&mut settings_payload, qpack_blocked);
  }
  push_frame(&mut ctrl, 0x04, &settings_payload);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(CTRL_IN, &ctrl, &mut scratch)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no control frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn feed_and_expect_conn_error(
  conn: &mut Connection<Server, General>,
  stream_id: StreamId,
  bytes: &[u8],
  expected: H3Error,
) {
  let mut scratch = [0u8; 2048];
  let got = match conn.handle_stream(stream_id, bytes, &mut scratch) {
    Err(Error::Protocol(e)) => Some(e),
    Err(other) => {
      panic!("unexpected non-protocol handle_stream error on {stream_id:?}: {other:?}")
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
  assert_eq!(
    got,
    Some(expected),
    "direct error mismatch on {stream_id:?}"
  );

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

fn feed_and_expect_stream_message_error(
  conn: &mut Connection<Server, General>,
  stream_id: StreamId,
  bytes: &[u8],
) {
  conn.provide_stream(StreamRole::Request, stream_id);
  let mut scratch = [0u8; 2048];
  let got = {
    let mut frames = conn
      .handle_stream(stream_id, bytes, &mut scratch)
      .expect("stream-scoped error must not fail handle_stream directly");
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
    "expected H3_MESSAGE_ERROR on {stream_id:?}"
  );

  // Must NOT emit a terminal ConnError; must emit ResetStream(H3_MESSAGE_ERROR).
  while let Some(ev) = conn.poll_event() {
    assert!(
      !ev.is_conn_error(),
      "stream error must not emit ConnError: {ev:?}"
    );
  }
  let mut saw_reset = false;
  while let Some(tx) = conn.poll_transmit() {
    if tx.kind()
      == (StreamKind::ResetStream {
        id: stream_id,
        code: H3Error::MessageError.code(),
      })
    {
      saw_reset = true;
    }
  }
  assert!(
    saw_reset,
    "expected ResetStream(H3_MESSAGE_ERROR) for {stream_id:?}"
  );

  // Sibling request stream must still be accepted cleanly.
  let sibling = StreamId::new(stream_id.get() + 4);
  conn.provide_stream(StreamRole::Request, sibling);
  let ok_req = encode_headers_frame(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/"),
  ]);
  let mut frames = conn
    .handle_stream(sibling, &ok_req, &mut scratch)
    .expect("sibling stream must survive stream error");
  assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
}

#[test]
fn h3spec_request_frame_ordering_and_forbidden_frames() {
  // DATA before HEADERS on request stream -> H3_FRAME_UNEXPECTED [HTTP/3 4.1].
  let mut conn = server_with_peer_settings(0, 0);
  let req_id = StreamId::new(0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut data_before_headers = Vec::new();
  push_frame(&mut data_before_headers, 0x00, b"");
  feed_and_expect_conn_error(
    &mut conn,
    req_id,
    &data_before_headers,
    H3Error::FrameUnexpected,
  );

  // CANCEL_PUSH on request stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.3].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut req_cancel_push = Vec::new();
  push_frame(&mut req_cancel_push, 0x03, &[0x00]);
  feed_and_expect_conn_error(
    &mut conn,
    req_id,
    &req_cancel_push,
    H3Error::FrameUnexpected,
  );

  // Client-sent PUSH_PROMISE on request stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.5].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut req_push_promise = Vec::new();
  push_frame(&mut req_push_promise, 0x05, &[0x00]);
  feed_and_expect_conn_error(
    &mut conn,
    req_id,
    &req_push_promise,
    H3Error::FrameUnexpected,
  );

  // SETTINGS on request stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.4].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut req_settings = Vec::new();
  push_frame(&mut req_settings, 0x04, &[]);
  feed_and_expect_conn_error(&mut conn, req_id, &req_settings, H3Error::FrameUnexpected);

  // GOAWAY / MAX_PUSH_ID / PRIORITY_UPDATE / HTTP/2-reserved frame types on request stream -> H3_FRAME_UNEXPECTED.
  for ty in [0x07u64, 0x0d, 0x02, 0x06, 0x08, 0x09, 0xf0700, 0xf0701] {
    let mut conn = server_with_peer_settings(0, 0);
    conn.provide_stream(StreamRole::Request, req_id);
    let mut bad = Vec::new();
    push_frame(&mut bad, ty, &[0x00]);
    feed_and_expect_conn_error(&mut conn, req_id, &bad, H3Error::FrameUnexpected);
  }

  // RFC 9412 §2.1 / RFC 8336 §2.2: ORIGIN (0x0c) on an ordinary request stream MUST be ignored.
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut origin_then_req = Vec::new();
  push_frame(&mut origin_then_req, 0x0c, &[]);
  origin_then_req.extend_from_slice(&encode_headers_frame(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/"),
  ]));
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(req_id, &origin_then_req, &mut scratch)
      .expect("ORIGIN on request stream must be ignored");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    assert!(frames.next().expect("no more frames").is_none());
  }
  assert!(conn.poll_event().is_none());

  // DATA after trailing HEADERS on request stream -> H3_FRAME_UNEXPECTED [HTTP/3 4.1].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut data_after_trailers = encode_headers_frame(&[
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/"),
  ]);
  push_frame(&mut data_after_trailers, 0x00, b"body");
  data_after_trailers.extend_from_slice(&encode_headers_frame(&[("x-checksum", "ok")]));
  push_frame(&mut data_after_trailers, 0x00, b"after-trailers");
  feed_and_expect_conn_error(
    &mut conn,
    req_id,
    &data_after_trailers,
    H3Error::FrameUnexpected,
  );

  // Request stream ending cleanly (FIN) mid-frame -> H3_FRAME_ERROR [HTTP/3 7.1].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  let mut scratch = [0u8; 256];
  {
    let mut frames = conn
      .handle_stream(req_id, &[0x01, 0x05, 0x00, 0x00], &mut scratch)
      .expect("partial HEADERS frame buffered");
    assert!(frames.next().expect("incomplete").is_none());
  }
  assert_eq!(
    conn.handle_stream_fin(req_id),
    Err(Error::Protocol(H3Error::FrameError))
  );
  assert_eq!(
    conn.poll_event(),
    Some(Event::ConnError(H3Error::FrameError))
  );

  // Request stream ending cleanly (FIN) before any HEADERS -> stream-scoped H3_REQUEST_INCOMPLETE [HTTP/3 4.1].
  let mut conn = server_with_peer_settings(0, 0);
  conn.provide_stream(StreamRole::Request, req_id);
  assert_eq!(
    conn.handle_stream_fin(req_id),
    Err(Error::Protocol(H3Error::RequestIncomplete))
  );
  assert!(
    conn.poll_event().is_none(),
    "empty-stream FIN must not fail General connection"
  );
  let mut saw_incomplete = false;
  while let Some(tx) = conn.poll_transmit() {
    if tx.kind()
      == (StreamKind::ResetStream {
        id: req_id,
        code: H3Error::RequestIncomplete.code(),
      })
    {
      saw_incomplete = true;
    }
  }
  assert!(
    saw_incomplete,
    "expected ResetStream(H3_REQUEST_INCOMPLETE) on empty request FIN"
  );
}

#[test]
fn h3spec_pseudo_header_and_connection_specific_field_validation() {
  // Exact h3spec raw QPACK wire payloads for pseudo-header violations:
  // 1. Duplicated :method [HTTP/3 4.3.1]
  let mut dup_method = Vec::new();
  push_frame(
    &mut dup_method,
    0x01,
    b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\xd1",
  );
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &dup_method);

  // 2. Prohibited unknown pseudo-header :foo [HTTP/3 4.3]
  let mut unknown_pseudo = Vec::new();
  push_frame(
    &mut unknown_pseudo,
    0x01,
    b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x24:foo\x03bar",
  );
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &unknown_pseudo);

  // 3. Pseudo-header (:path) after regular field (foo) [HTTP/3 4.3]
  let mut late_pseudo = Vec::new();
  push_frame(
    &mut late_pseudo,
    0x01,
    b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\x23foo\x03bar\xc1",
  );
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &late_pseudo);

  // 4. Missing mandatory pseudo-headers (:method, :scheme, :path, http(s) missing :authority/host,
  // empty :authority/host, mismatched :authority+host, or CONNECT without :authority) [HTTP/3 4.3.1]
  let mut missing_authority_raw = Vec::new();
  push_frame(&mut missing_authority_raw, 0x01, b"\x00\x00\xd1\xd7\xc1");
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &missing_authority_raw);

  let missing_cases: &[&[(&str, &str)]] = &[
    &[
      (":scheme", "https"),
      (":authority", "127.0.0.1"),
      (":path", "/"),
    ],
    &[
      (":method", "GET"),
      (":authority", "127.0.0.1"),
      (":path", "/"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "127.0.0.1"),
    ],
    &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
    &[(":method", "GET"), (":scheme", "HTTPS"), (":path", "/")],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", ""),
      (":path", "/"),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      ("host", ""),
    ],
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "a.example"),
      (":path", "/"),
      ("host", "b.example"),
    ],
    &[(":method", "CONNECT")],
  ];
  for fields in missing_cases {
    let mut conn = server_with_peer_settings(0, 0);
    let wire = encode_headers_frame(fields);
    feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &wire);
  }

  // 5. Connection-specific headers and non-trailers TE [HTTP/3 4.2]
  let forbidden_fields = [
    ("connection", "close"),
    ("keep-alive", "timeout=5"),
    ("proxy-connection", "keep-alive"),
    ("transfer-encoding", "chunked"),
    ("upgrade", "websocket"),
    ("te", "gzip"),
    ("Host", "127.0.0.1"), // uppercase field name [HTTP/3 4.2]
  ];
  for (name, val) in forbidden_fields {
    let mut conn = server_with_peer_settings(0, 0);
    let wire = encode_headers_frame(&[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "127.0.0.1"),
      (":path", "/"),
      (name, val),
    ]);
    feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &wire);
  }

  // 6. MUST accept TE: trailers [HTTP/3 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  let sid = StreamId::new(0);
  conn.provide_stream(StreamRole::Request, sid);
  let ok_te = encode_headers_frame(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/"),
    ("te", "trailers"),
  ]);
  let mut scratch = [0u8; 2048];
  {
    let mut frames = conn
      .handle_stream(sid, &ok_te, &mut scratch)
      .expect("TE: trailers must be accepted");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
    assert!(frames.next().expect("no more frames").is_none());
  }

  // 7. Request trailers carrying `connection: close` -> H3_MESSAGE_ERROR [HTTP/3 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  let mut req_and_bad_trailers = encode_headers_frame(&[
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/drain"),
  ]);
  push_frame(&mut req_and_bad_trailers, 0x00, b"hello");
  req_and_bad_trailers.extend_from_slice(&encode_headers_frame(&[("connection", "close")]));
  feed_and_expect_stream_message_error(&mut conn, StreamId::new(0), &req_and_bad_trailers);
}

#[test]
fn h3spec_control_stream_frames_settings_and_ids() {
  // 1. First control frame is not SETTINGS -> H3_MISSING_SETTINGS [HTTP/3 6.2.1]
  let mut conn = start_server(0, 0);
  let mut bad = vec![0x00];
  push_frame(&mut bad, 0x0d, &[0x01]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::MissingSettings);

  // 2. DATA on control stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.1]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x00, &[]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::FrameUnexpected);

  // 3. HEADERS on control stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.2]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x01, &[]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::FrameUnexpected);

  // 4. Second SETTINGS on control stream -> H3_FRAME_UNEXPECTED [HTTP/3 7.2.4]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x04, &[]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::FrameUnexpected);

  // 5. HTTP/2 reserved settings (0x02..=0x05) -> H3_SETTINGS_ERROR [HTTP/3 7.2.4.1]
  for reserved_id in [0x02u8, 0x03, 0x04, 0x05] {
    let mut conn = start_server(0, 0);
    let mut bad = vec![0x00];
    push_frame(&mut bad, 0x04, &[reserved_id, 0x00]);
    feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::SettingsError);
  }

  // 6. SETTINGS stops mid-parameter or mid-varint -> H3_FRAME_ERROR [HTTP/3 7.1]
  for truncated_payload in [&[0x01u8][..], &[0x40][..], &[0x01, 0x80, 0x00][..]] {
    let mut conn = start_server(0, 0);
    let mut bad = vec![0x00];
    push_frame(&mut bad, 0x04, truncated_payload);
    feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::FrameError);
  }

  // 7. MUST NOT stop reading settings at GREASE 0x21 before HTTP/2 setting 0x02 -> H3_SETTINGS_ERROR [HTTP/3 7.2.4.1]
  let mut conn = start_server(0, 0);
  let mut bad = vec![0x00];
  push_frame(&mut bad, 0x04, &[0x21, 0x00, 0x02, 0x00]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::SettingsError);

  // 8. Duplicate known setting identifier -> H3_SETTINGS_ERROR [HTTP/3 7.2.4]
  let mut conn = start_server(0, 0);
  let mut bad = vec![0x00];
  push_frame(
    &mut bad,
    0x04,
    &[0x07, 0x40, 0x64, 0x01, 0x50, 0x00, 0x07, 0x40, 0x64],
  );
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::SettingsError);

  // 9. CANCEL_PUSH naming push ID not allowed -> H3_ID_ERROR [HTTP/3 7.2.3]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x03, &[0x00]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::IdError);

  // 10. MAX_PUSH_ID goes down (5 -> 3) -> H3_ID_ERROR [HTTP/3 7.2.7]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x0d, &[0x05]);
  push_frame(&mut bad, 0x0d, &[0x03]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::IdError);

  // 11. GOAWAY goes up (0 -> 4) -> H3_ID_ERROR [HTTP/3 5.2]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x07, &[0x00]);
  push_frame(&mut bad, 0x07, &[0x04]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::IdError);

  // 12. MAX_PUSH_ID with trailing octet -> H3_FRAME_ERROR [HTTP/3 7.1]
  let mut conn = server_with_peer_settings(0, 0);
  let mut bad = Vec::new();
  push_frame(&mut bad, 0x0d, &[0x05, 0x00]);
  feed_and_expect_conn_error(&mut conn, CTRL_IN, &bad, H3Error::FrameError);

  // 13. MUST ignore long unknown/GREASE frame (0x21, 40_000 bytes) [HTTP/3 7.2.8]
  let mut conn = server_with_peer_settings(0, 0);
  let mut unknown = Vec::new();
  let big_payload = vec![0u8; 40_000];
  push_frame(&mut unknown, 0x21, &big_payload);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(CTRL_IN, &unknown, &mut scratch)
      .expect("long GREASE frame must be ignored");
    assert!(frames.next().expect("no frames").is_none());
  }
  let sid = StreamId::new(0);
  conn.provide_stream(StreamRole::Request, sid);
  let ok_req = encode_headers_frame(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/"),
  ]);
  {
    let mut frames = conn
      .handle_stream(sid, &ok_req, &mut scratch)
      .expect("request after long GREASE must succeed");
    assert!(matches!(frames.next(), Ok(Some(Frame::Request(_)))));
  }

  // 14. Over-long frame on control stream must be rejected immediately without buffering [HTTP/3 7.1]:
  // - GOAWAY declaring 2^30 bytes -> immediate H3_FRAME_ERROR (payload exceeds 8-byte varint max)
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_conn_error(
    &mut conn,
    CTRL_IN,
    b"\x07\xc0\x00\x00\x00\x40\x00\x00\x00",
    H3Error::FrameError,
  );
  // - SETTINGS declaring 2^30 bytes -> immediate H3_EXCESSIVE_LOAD without buffering
  let mut conn = start_server(0, 0);
  feed_and_expect_conn_error(
    &mut conn,
    CTRL_IN,
    b"\x00\x04\xc0\x00\x00\x00\x40\x00\x00\x00",
    H3Error::ExcessiveLoad,
  );
}

#[test]
fn h3spec_critical_stream_creation_and_closure() {
  // 1. Control stream closed -> H3_CLOSED_CRITICAL_STREAM [HTTP/3 6.2.1]
  let mut conn = server_with_peer_settings(0, 0);
  assert_eq!(
    conn.handle_stream_fin(CTRL_IN),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert_eq!(
    conn.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );

  // 2. Second control stream opened -> H3_STREAM_CREATION_ERROR [HTTP/3 6.2.1]
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_conn_error(
    &mut conn,
    StreamId::new(14),
    b"\x00\x04\x00",
    H3Error::StreamCreation,
  );

  // 3. Client opens push stream (0x01) -> H3_STREAM_CREATION_ERROR [HTTP/3 6.2.2]
  let mut conn = server_with_peer_settings(0, 0);
  feed_and_expect_conn_error(
    &mut conn,
    StreamId::new(14),
    b"\x01\x00",
    H3Error::StreamCreation,
  );

  // 4. Second QPACK encoder stream (0x02) -> H3_STREAM_CREATION_ERROR [QPACK 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  let mut scratch = [0u8; 64];
  assert!(
    conn
      .handle_stream(QPACK_ENC_IN, &[0x02], &mut scratch)
      .is_ok()
  );
  feed_and_expect_conn_error(
    &mut conn,
    StreamId::new(14),
    &[0x02],
    H3Error::StreamCreation,
  );

  // 5. Second QPACK decoder stream (0x03) -> H3_STREAM_CREATION_ERROR [QPACK 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  assert!(
    conn
      .handle_stream(QPACK_DEC_IN, &[0x03], &mut scratch)
      .is_ok()
  );
  feed_and_expect_conn_error(
    &mut conn,
    StreamId::new(14),
    &[0x03],
    H3Error::StreamCreation,
  );

  // 6. QPACK encoder stream closed -> H3_CLOSED_CRITICAL_STREAM [QPACK 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  assert!(
    conn
      .handle_stream(QPACK_ENC_IN, &[0x02], &mut scratch)
      .is_ok()
  );
  assert_eq!(
    conn.handle_stream_fin(QPACK_ENC_IN),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert_eq!(
    conn.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );

  // 7. QPACK decoder stream closed -> H3_CLOSED_CRITICAL_STREAM [QPACK 4.2]
  let mut conn = server_with_peer_settings(0, 0);
  assert!(
    conn
      .handle_stream(QPACK_DEC_IN, &[0x03], &mut scratch)
      .is_ok()
  );
  assert_eq!(
    conn.handle_stream_fin(QPACK_DEC_IN),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert_eq!(
    conn.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );

  // 8. QPACK encoder stream ends mid-instruction (\x3f) -> H3_CLOSED_CRITICAL_STREAM [QPACK 4.2]
  let mut conn = server_with_peer_settings(4096, 100);
  assert!(
    conn
      .handle_stream(QPACK_ENC_IN, &[0x02, 0x3f], &mut scratch)
      .is_ok()
  );
  assert_eq!(
    conn.handle_stream_fin(QPACK_ENC_IN),
    Err(Error::Protocol(H3Error::ClosedCriticalStream))
  );
  assert_eq!(
    conn.poll_event(),
    Some(Event::ConnError(H3Error::ClosedCriticalStream))
  );

  // 9. Unknown/GREASE unidirectional stream (0x21) opened and closed with FIN -> ignored without error [HTTP/3 6.2.3]
  let mut conn = server_with_peer_settings(0, 0);
  let grease_uni = StreamId::new(14);
  assert!(
    conn
      .handle_stream(grease_uni, &[0x21, 0xde, 0xad, 0xbe, 0xef], &mut scratch)
      .is_ok()
  );
  assert_eq!(conn.handle_stream_fin(grease_uni), Ok(()));
  assert!(
    conn.poll_event().is_none(),
    "GREASE unidirectional stream open+FIN must be ignored cleanly"
  );
}

#[test]
fn h3spec_qpack_decompression_and_stream_errors_static_and_dynamic() {
  // Exact h3spec QPACK field-section error payloads tested in BOTH static-only
  // and dynamic-table modes:
  let bad_sections: &[(&str, &[u8])] = &[
    (
      "invalid static index 99 [QPACK 3.1]",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\xff\x24",
    ),
    (
      "dynamic index 0 with RIC 0 [QPACK 2.2.3]",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x80",
    ),
    (
      "truncated field line [QPACK 2.2.3]",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x52\x05ab",
    ),
    (
      "badly padded Huffman string [QPACK 4.1.2]",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x52\x81\x00",
    ),
  ];

  for (cap, blocked) in [(0usize, 0u64), (4096, 100)] {
    for &(_name, section) in bad_sections {
      let mut conn = server_with_peer_settings(cap, blocked);
      let sid = StreamId::new(0);
      conn.provide_stream(StreamRole::Request, sid);
      let mut frame = Vec::new();
      push_frame(&mut frame, 0x01, section);
      feed_and_expect_conn_error(&mut conn, sid, &frame, H3Error::QpackDecompressionFailed);
    }
  }

  // SetDynamicTableCapacity exceeding limit (10_000_000_000) -> QPACK_ENCODER_STREAM_ERROR [QPACK 4.3.1]
  for (cap, blocked) in [(0usize, 0u64), (4096, 100)] {
    let mut conn = server_with_peer_settings(cap, blocked);
    feed_and_expect_conn_error(
      &mut conn,
      QPACK_ENC_IN,
      b"\x02\x3f\xe1\xc7\xaf\xa0\x25",
      H3Error::QpackEncoderStreamError,
    );
  }

  // InsertCountIncrement(0) on decoder stream -> QPACK_DECODER_STREAM_ERROR [QPACK 4.4.3]
  for (cap, blocked) in [(0usize, 0u64), (4096, 100)] {
    let mut conn = server_with_peer_settings(cap, blocked);
    feed_and_expect_conn_error(
      &mut conn,
      QPACK_DEC_IN,
      b"\x03\x00",
      H3Error::QpackDecoderStreamError,
    );
  }
}

#[test]
fn h3spec_one_byte_incremental_control_and_request_chunking() {
  // Feed control stream SETTINGS (with GREASE setting + normal setting) followed
  // by truncated SETTINGS error on a separate connection 1 byte at a time.
  let mut conn = start_server(0, 0);
  let mut ctrl = vec![0x00];
  push_frame(&mut ctrl, 0x04, &[0x21, 0x00, 0x06, 0x40, 0x80]);
  let mut scratch = [0u8; 512];
  for b in &ctrl {
    let mut frames = conn
      .handle_stream(CTRL_IN, core::slice::from_ref(b), &mut scratch)
      .expect("1-byte chunked valid SETTINGS");
    assert!(frames.next().expect("no control frames").is_none());
  }
  assert_eq!(
    conn
      .peer_settings()
      .expect("settings decoded")
      .max_field_section_size(),
    Some(128)
  );

  // Feed a valid GET request 1 byte at a time.
  let sid = StreamId::new(0);
  conn.provide_stream(StreamRole::Request, sid);
  let req = encode_headers_frame(&[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "127.0.0.1"),
    (":path", "/chunked"),
    ("te", "trailers"),
  ]);
  let mut saw_req = false;
  for b in &req {
    let mut frames = conn
      .handle_stream(sid, core::slice::from_ref(b), &mut scratch)
      .expect("1-byte chunked valid request");
    while let Some(frame) = frames.next().expect("frame") {
      if matches!(frame, Frame::Request(_)) {
        saw_req = true;
      }
    }
  }
  assert!(saw_req, "expected Request frame after 1-byte chunking");

  // Feed truncated SETTINGS (mid-parameter) 1 byte at a time -> H3_FRAME_ERROR on final byte.
  let mut conn = start_server(0, 0);
  let mut bad = vec![0x00];
  push_frame(&mut bad, 0x04, &[0x01]);
  let (init, last) = bad.split_at(bad.len() - 1);
  for b in init {
    assert!(
      conn
        .handle_stream(CTRL_IN, core::slice::from_ref(b), &mut scratch)
        .is_ok()
    );
  }
  feed_and_expect_conn_error(&mut conn, CTRL_IN, last, H3Error::FrameError);
}
