//! Integration tests for chunked body/trailer edges, outbound body framing,
//! connection persistence tokens, and protocol-switch/tunnel handshakes.

use h1_proto::{
  BodyFraming, BodyPlan, Client, ClientTunnelOutcome, Connection, Error, General, H1Error,
  HeaderSlots, Item, MAX_HEAD_BYTES, MAX_HEADERS, NO_TRAILERS, ParseOptions, Server,
  ServerTunnelRequest, StartLine, Target, TransitionRefused, Transport, Tunnel, parse_chunk,
  parse_chunk_size, parse_chunk_trailers_into, parse_response_head_into,
};

const EMPTY_FIELDS: &[(&str, &[u8])] = &[];
const HOST_ONLY: &[(&str, &[u8])] = &[("Host", b"example.com")];
const CL_ZERO: &[(&str, &[u8])] = &[("Content-Length", b"0")];
const CHUNKED_REQ_HEAD: &[u8] =
  b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";

fn open_client_get(conn: &mut Connection<Client, General>) {
  let mut out = [0u8; 256];
  conn
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/",
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut out,
    )
    .expect("open GET");
}

#[test]
fn chunk_size_parser_rejects_empty_lines_missing_digits_signs_nul_and_non_hex() {
  let bad_lines: &[&[u8]] = &[
    b"\r\n",
    b";ext=1\r\n",
    b"+5\r\nhello\r\n0\r\n\r\n",
    b"-5\r\nhello\r\n0\r\n\r\n",
    b"5\x00\r\nhello\r\n0\r\n\r\n",
    b"\x005\r\nhello\r\n0\r\n\r\n",
    b"5g\r\nhello\r\n0\r\n\r\n",
    b"xyz\r\n0\r\n\r\n",
  ];

  for &bad in bad_lines {
    assert!(
      parse_chunk_size(bad).is_err(),
      "parse_chunk_size must reject {bad:?}"
    );
    assert!(
      parse_chunk(bad, 1024).is_err(),
      "parse_chunk must reject {bad:?}"
    );

    let mut wire = CHUNKED_REQ_HEAD.to_vec();
    wire.extend_from_slice(bad);
    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(&wire);
    assert!(matches!(
      items.next().expect("head"),
      Some(Item::Head { .. })
    ));
    let err = items
      .next()
      .expect_err("Connection must reject invalid chunk-size line");
    assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
    drop(items);
    assert_eq!(server.transport(), Transport::Failed);
  }
}

#[test]
fn chunked_trailers_support_colons_repeated_names_and_keep_pipelined_followup_intact() {
  let trailers_wire = concat!(
    "X-Single: one\r\n",
    "X-Colon: a:b:c\r\n",
    "X-Time: 12:34:56\r\n",
    "X-Dup: first\r\n",
    "X-Dup: second\r\n",
    "\r\n",
  );
  let mut wire = CHUNKED_REQ_HEAD.to_vec();
  wire.extend_from_slice(b"5\r\nhello\r\n0\r\n");
  wire.extend_from_slice(trailers_wire.as_bytes());
  let first_end = wire.len();
  wire.extend_from_slice(b"GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n");

  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(&wire);
  assert!(matches!(
    items.next().expect("head"),
    Some(Item::Head { .. })
  ));

  let mut body = Vec::new();
  let mut trailers = Vec::new();
  let mut done = false;
  while let Some(item) = items.next().expect("body + trailers") {
    match item {
      Item::BodyChunk { data, .. } => {
        assert!(trailers.is_empty(), "trailers must arrive only after body");
        body.extend_from_slice(data);
      }
      Item::Trailer { name, value, .. } => {
        trailers.push((name.to_owned(), value.to_vec()));
      }
      Item::ExchangeComplete { .. } => {
        done = true;
        break;
      }
      other => panic!("unexpected item: {other:?}"),
    }
  }
  assert!(done);
  assert_eq!(body, b"hello");
  assert_eq!(
    trailers,
    vec![
      ("X-Single".to_owned(), b"one".to_vec()),
      ("X-Colon".to_owned(), b"a:b:c".to_vec()),
      ("X-Time".to_owned(), b"12:34:56".to_vec()),
      ("X-Dup".to_owned(), b"first".to_vec()),
      ("X-Dup".to_owned(), b"second".to_vec()),
    ]
  );
  assert_eq!(items.consumed(), first_end);
  drop(items);

  let mut out = [0u8; 256];
  server
    .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut out)
    .expect("re-arm");
  assert_eq!(server.transport(), Transport::Live);

  let mut items2 = server.handle(&wire[first_end..]);
  match items2.next().expect("pipelined request intact") {
    Some(Item::Head {
      line: StartLine::Request(req),
      ..
    }) => assert_eq!(
      req.target,
      Target::Origin {
        path_and_query: "/after"
      }
    ),
    other => panic!("expected pipelined GET /after, got {other:?}"),
  }

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_chunk_trailers_into(trailers_wire.as_bytes(), &mut slots)
    .expect("stateless trailers parse")
    .expect("complete trailers");
  assert_eq!(parsed.consumed(), trailers_wire.len());
  let stateless_pairs: Vec<(String, Vec<u8>)> = parsed
    .headers()
    .map(|f| (f.name().to_owned(), f.value().to_vec()))
    .collect();
  assert_eq!(stateless_pairs, trailers);
}

#[test]
fn chunked_trailers_validate_syntax_and_never_dispatch_pipelined_bytes_behind_fault() {
  // Valid trailer containing HTAB, SP, VCHAR, and obs-text (0x80..=0xFF).
  let valid_trailer = b"X-Obs: a\tb caf\xe9 \x80\xff\r\n\r\n";
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_chunk_trailers_into(valid_trailer, &mut slots)
    .expect("valid obs-text trailer parses")
    .expect("complete");
  assert_eq!(
    parsed.get(0).expect("trailer 0").value(),
    b"a\tb caf\xe9 \x80\xff"
  );

  let bad_trailers: &[&[u8]] = &[
    b"X-Bad: a\rb\r\n\r\n",
    b"X-Bad: a\nb\r\n\r\n",
    b"NoColonLine\r\n\r\n",
    b"X-Bad: a\x00b\r\n\r\n",
    b"X-Bad: a\x01b\r\n\r\n",
    b"X-Bad: a\x0bb\r\n\r\n",
    b"X-Bad: a\x0cb\r\n\r\n",
    b"X-Bad: a\x1fb\r\n\r\n",
    b"X-Bad: a\x7fb\r\n\r\n",
    b"X-Bad : ws-before-colon\r\n\r\n",
  ];
  let pipelined_decoy = b"GET /smuggled HTTP/1.1\r\nHost: example.com\r\n\r\n";

  for &bad in bad_trailers {
    assert!(
      parse_chunk_trailers_into(bad, &mut slots).is_err(),
      "stateless trailers must reject {bad:?}"
    );
    assert!(slots.is_empty());

    let mut wire = CHUNKED_REQ_HEAD.to_vec();
    wire.extend_from_slice(b"0\r\n");
    wire.extend_from_slice(bad);
    wire.extend_from_slice(pipelined_decoy);

    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(&wire);
    let mut heads_seen = 0usize;
    let mut saw_error = false;
    loop {
      match items.next() {
        Ok(Some(Item::Head { .. })) => heads_seen += 1,
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(Error::Protocol(H1Error::Malformed(_))) => {
          saw_error = true;
          break;
        }
        Err(other) => panic!("unexpected error for {bad:?}: {other:?}"),
      }
    }
    assert!(saw_error, "malformed trailer {bad:?} must fail");
    assert_eq!(
      heads_seen, 1,
      "pipelined decoy behind malformed trailer must never dispatch"
    );
    drop(items);
    assert_eq!(server.transport(), Transport::Failed);
    assert!(!server.wants_read());
  }
}

#[test]
fn chunked_trailer_count_counts_duplicates_and_enforces_byte_cap_and_single_line_commas() {
  // MAX_HEADERS repeated trailer names accepted; MAX_HEADERS + 1 rejected.
  let mut at_cap = Vec::new();
  for _ in 0..MAX_HEADERS {
    at_cap.extend_from_slice(b"X-Dup: v\r\n");
  }
  at_cap.extend_from_slice(b"\r\n");

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_chunk_trailers_into(&at_cap, &mut slots)
    .expect("MAX_HEADERS duplicate trailers accepted")
    .expect("complete");
  assert_eq!(parsed.header_count(), MAX_HEADERS);

  let mut wire_at_cap = CHUNKED_REQ_HEAD.to_vec();
  wire_at_cap.extend_from_slice(b"0\r\n");
  wire_at_cap.extend_from_slice(&at_cap);
  let mut server_ok = Connection::<Server, General>::new();
  let mut items_ok = server_ok.handle(&wire_at_cap);
  let mut trailer_count = 0usize;
  let mut done = false;
  while let Some(item) = items_ok.next().expect("MAX_HEADERS dup trailers ok") {
    match item {
      Item::Trailer { .. } => trailer_count += 1,
      Item::ExchangeComplete { .. } => done = true,
      _ => {}
    }
  }
  assert!(done);
  assert_eq!(trailer_count, MAX_HEADERS);

  let mut over_cap = Vec::new();
  for _ in 0..=MAX_HEADERS {
    over_cap.extend_from_slice(b"X-Dup: v\r\n");
  }
  over_cap.extend_from_slice(b"\r\n");

  let err_stateless = parse_chunk_trailers_into(&over_cap, &mut slots)
    .expect_err("MAX_HEADERS + 1 duplicate trailers must fail");
  assert_eq!(err_stateless, H1Error::TooManyHeaders(MAX_HEADERS));

  let mut wire_over_cap = CHUNKED_REQ_HEAD.to_vec();
  wire_over_cap.extend_from_slice(b"0\r\n");
  wire_over_cap.extend_from_slice(&over_cap);
  let mut server_bad = Connection::<Server, General>::new();
  let mut items_bad = server_bad.handle(&wire_over_cap);
  let mut got_err = None;
  loop {
    match items_bad.next() {
      Ok(Some(_)) => {}
      Ok(None) => break,
      Err(e) => {
        got_err = Some(e);
        break;
      }
    }
  }
  assert_eq!(
    got_err,
    Some(Error::Protocol(H1Error::TooManyHeaders(MAX_HEADERS)))
  );

  // Cumulative trailer byte cap: exact MAX_HEAD_BYTES accepted; MAX_HEAD_BYTES + 1 rejected.
  // Line format: "X-Pad: " (7) + pad + "\r\n" (2) + closing "\r\n" (2) => 11 + pad.
  let exact_pad = MAX_HEAD_BYTES - 11;
  let mut exact_bytes = b"X-Pad: ".to_vec();
  exact_bytes.extend(core::iter::repeat_n(b'a', exact_pad));
  exact_bytes.extend_from_slice(b"\r\n\r\n");
  assert_eq!(exact_bytes.len(), MAX_HEAD_BYTES);

  let parsed_exact = parse_chunk_trailers_into(&exact_bytes, &mut slots)
    .expect("exact MAX_HEAD_BYTES trailer section accepted")
    .expect("complete");
  assert_eq!(parsed_exact.consumed(), MAX_HEAD_BYTES);

  let mut wire_exact = CHUNKED_REQ_HEAD.to_vec();
  wire_exact.extend_from_slice(b"0\r\n");
  wire_exact.extend_from_slice(&exact_bytes);
  let mut server_exact = Connection::<Server, General>::new();
  let mut it_exact = server_exact.handle(&wire_exact);
  let mut exact_done = false;
  while let Some(item) = it_exact.next().expect("exact byte cap ok") {
    if matches!(item, Item::ExchangeComplete { .. }) {
      exact_done = true;
    }
  }
  assert!(exact_done);

  let mut over_bytes = b"X-Pad: ".to_vec();
  over_bytes.extend(core::iter::repeat_n(b'a', exact_pad + 1));
  over_bytes.extend_from_slice(b"\r\n\r\n");
  assert_eq!(over_bytes.len(), MAX_HEAD_BYTES + 1);

  assert_eq!(
    parse_chunk_trailers_into(&over_bytes, &mut slots).expect_err("over byte cap must fail"),
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  );

  let mut wire_over_bytes = CHUNKED_REQ_HEAD.to_vec();
  wire_over_bytes.extend_from_slice(b"0\r\n");
  wire_over_bytes.extend_from_slice(&over_bytes);
  let mut server_over = Connection::<Server, General>::new();
  let mut it_over = server_over.handle(&wire_over_bytes);
  let mut over_err = None;
  loop {
    match it_over.next() {
      Ok(Some(_)) => {}
      Ok(None) => break,
      Err(e) => {
        over_err = Some(e);
        break;
      }
    }
  }
  assert_eq!(
    over_err,
    Some(Error::Protocol(H1Error::HeadTooLarge(MAX_HEAD_BYTES)))
  );

  // Single trailer line with more than MAX_HEADERS comma-separated values counts as 1 line.
  let mut comma_line = b"X-List: a".to_vec();
  for _ in 0..(MAX_HEADERS + 10) {
    comma_line.extend_from_slice(b", a");
  }
  comma_line.extend_from_slice(b"\r\n\r\n");

  let parsed_comma = parse_chunk_trailers_into(&comma_line, &mut slots)
    .expect("single comma-rich trailer counts as 1 line")
    .expect("complete");
  assert_eq!(parsed_comma.header_count(), 1);

  let mut wire_comma = CHUNKED_REQ_HEAD.to_vec();
  wire_comma.extend_from_slice(b"0\r\n");
  wire_comma.extend_from_slice(&comma_line);
  let mut server_comma = Connection::<Server, General>::new();
  let mut it_comma = server_comma.handle(&wire_comma);
  let mut seen = 0usize;
  let mut comma_done = false;
  while let Some(item) = it_comma.next().expect("single comma-rich trailer ok") {
    match item {
      Item::Trailer { name, .. } => {
        assert_eq!(name, "X-List");
        seen += 1;
      }
      Item::ExchangeComplete { .. } => comma_done = true,
      _ => {}
    }
  }
  assert!(comma_done);
  assert_eq!(seen, 1);
}

#[test]
fn outbound_chunked_encoder_uses_lowercase_hex_skips_empty_chunks_and_emits_repeated_trailers() {
  let req_headers: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Transfer-Encoding", b"chunked"),
    ("Trailer", b"X-Sig"),
  ];
  let mut client = Connection::<Client, General>::new();
  let mut wire = Vec::new();
  let mut buf = [0u8; 512];

  let n = client
    .open_request(
      "POST",
      &Target::Origin {
        path_and_query: "/upload",
      },
      &req_headers,
      BodyPlan::Chunked,
      &mut buf,
    )
    .expect("open chunked POST");
  wire.extend_from_slice(&buf[..n]);

  // Empty data slice writes zero bytes and never emits a premature 0\r\n.
  assert_eq!(client.send_body(b"", &mut buf).expect("empty chunk"), 0);

  // 10-byte chunk -> lowercase hex 'a'.
  let n = client
    .send_body(b"0123456789", &mut buf)
    .expect("10-byte chunk");
  assert_eq!(&buf[..n], b"a\r\n0123456789\r\n");
  wire.extend_from_slice(&buf[..n]);

  // 31-byte chunk -> lowercase hex '1f'.
  let payload31 = [b'z'; 31];
  let n = client
    .send_body(&payload31, &mut buf)
    .expect("31-byte chunk");
  assert!(buf[..n].starts_with(b"1f\r\n"));
  assert!(buf[..n].ends_with(b"\r\n"));
  wire.extend_from_slice(&buf[..n]);

  // Repeated trailer field names emitted in order behind 0\r\n.
  let repeated_trailers: &[(&str, &[u8])] = &[("X-Sig", b"first"), ("X-Sig", b"second")];
  let n = client
    .finish_body(Some(&repeated_trailers), &mut buf)
    .expect("finish with repeated trailers");
  assert_eq!(&buf[..n], b"0\r\nX-Sig: first\r\nX-Sig: second\r\n\r\n");
  wire.extend_from_slice(&buf[..n]);

  // Round-trip through Connection<Server, General>.
  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(&wire);
  let mut got_body = Vec::new();
  let mut got_trailers = Vec::new();
  let mut done = false;
  while let Some(item) = items.next().expect("server decodes outbound chunked") {
    match item {
      Item::BodyChunk { data, .. } => got_body.extend_from_slice(data),
      Item::Trailer { name, value, .. } => got_trailers.push((name.to_owned(), value.to_vec())),
      Item::ExchangeComplete { .. } => done = true,
      _ => {}
    }
  }
  assert!(done);
  let mut expected_body = b"0123456789".to_vec();
  expected_body.extend_from_slice(&payload31);
  assert_eq!(got_body, expected_body);
  assert_eq!(
    got_trailers,
    vec![
      ("X-Sig".to_owned(), b"first".to_vec()),
      ("X-Sig".to_owned(), b"second".to_vec()),
    ]
  );
}

#[test]
fn outbound_counted_and_close_delimited_bodies_write_raw_bytes_and_reject_trailers() {
  let trailers: &[(&str, &[u8])] = &[("X-Check", b"1")];

  // Counted body (Content-Length).
  let mut client = Connection::<Client, General>::new();
  let cl_headers: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Content-Length", b"5")];
  let mut buf = [0u8; 256];
  client
    .open_request(
      "POST",
      &Target::Origin {
        path_and_query: "/raw",
      },
      &cl_headers,
      BodyPlan::ContentLength(5),
      &mut buf,
    )
    .expect("open counted POST");
  let n = client.send_body(b"hello", &mut buf).expect("send counted");
  assert_eq!(&buf[..n], b"hello");
  assert!(matches!(
    client.finish_body(Some(&trailers), &mut buf),
    Err(Error::InvalidState(_))
  ));
  assert_eq!(
    client
      .finish_body(NO_TRAILERS, &mut buf)
      .expect("finish without trailers"),
    0
  );

  // Close-delimited body (server response with no TE/CL).
  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n");
  while items.next().expect("request").is_some() {}
  drop(items);

  server
    .send_response(
      200,
      b"OK",
      &EMPTY_FIELDS,
      BodyPlan::CloseDelimited,
      &mut buf,
    )
    .expect("start close-delimited response");
  let n = server
    .send_body(b"raw-octets", &mut buf)
    .expect("send close-delimited");
  assert_eq!(&buf[..n], b"raw-octets");
  assert!(matches!(
    server.finish_body(Some(&trailers), &mut buf),
    Err(Error::InvalidState(_))
  ));
  assert_eq!(
    server
      .finish_body(NO_TRAILERS, &mut buf)
      .expect("finish close-delimited without trailers"),
    0
  );
  assert_eq!(server.transport(), Transport::Ending);
}

#[test]
fn connection_header_prefix_sharing_token_does_not_end_persistence() {
  for token in ["closefoo", "close-me", "xclose"] {
    let req = format!("GET /first HTTP/1.1\r\nHost: example.com\r\nConnection: {token}\r\n\r\n");
    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(req.as_bytes());
    while items.next().expect("first request").is_some() {}
    drop(items);

    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut out)
      .expect("first response");
    assert_eq!(server.transport(), Transport::Live);

    let mut next_items = server.handle(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert!(matches!(
      next_items.next().expect("second request succeeds"),
      Some(Item::Head { .. })
    ));

    // Mirror on response side.
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: {token}\r\n\r\n");
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client);
    let mut c_items = client.handle(resp.as_bytes());
    while c_items.next().expect("response").is_some() {}
    drop(c_items);
    assert_eq!(client.transport(), Transport::Live);
    open_client_get(&mut client);
  }
}

#[test]
fn whitespace_separated_connection_tokens_without_comma_fail_closed_on_both_roles() {
  for bad_conn in ["close foo", "close\tfoo", "keep-alive foo"] {
    // Server request side: persistence ends and pipelined request is never served.
    let wire = format!(
      "GET /one HTTP/1.1\r\nHost: example.com\r\nConnection: {bad_conn}\r\n\r\n\
       GET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
    );
    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(wire.as_bytes());
    assert!(matches!(
      items.next().expect("head 1"),
      Some(Item::Head { .. })
    ));
    assert!(matches!(
      items.next().expect("complete 1"),
      Some(Item::ExchangeComplete { .. })
    ));
    assert!(
      items
        .next()
        .expect("no second head before response")
        .is_none()
    );
    let consumed = items.consumed();
    drop(items);

    assert_eq!(server.transport(), Transport::Ending);
    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut out)
      .expect("answer first exchange");
    assert_eq!(server.transport(), Transport::Ending);
    assert!(!server.wants_read());

    let mut items2 = server.handle(&wire.as_bytes()[consumed..]);
    assert!(
      items2
        .next()
        .expect("drained server ignores pipelined bytes")
        .is_none()
    );

    // Client response side: persistence ends and refuses a second request.
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: {bad_conn}\r\n\r\n");
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client);
    let mut c_items = client.handle(resp.as_bytes());
    while c_items.next().expect("response").is_some() {}
    drop(c_items);
    assert_eq!(client.transport(), Transport::Ending);
    assert!(matches!(
      client.open_request(
        "GET",
        &Target::Origin {
          path_and_query: "/two"
        },
        &HOST_ONLY,
        BodyPlan::None,
        &mut out,
      ),
      Err(Error::InvalidState(_))
    ));
  }
}

#[test]
fn client_connection_close_request_emits_option_and_forbids_reuse_even_without_peer_close() {
  // 1. Bodiless GET with Connection: close.
  let close_headers: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Connection", b"close")];
  let mut client = Connection::<Client, General>::new();
  let mut buf = [0u8; 256];
  let n = client
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/once",
      },
      &close_headers,
      BodyPlan::None,
      &mut buf,
    )
    .expect("open GET with Connection: close");
  let sent = core::str::from_utf8(&buf[..n]).expect("ascii request");
  assert_eq!(sent.matches("Connection: close").count(), 1);
  assert_eq!(client.transport(), Transport::Ending);

  // Server answers HTTP/1.1 200 WITHOUT Connection: close.
  let mut items = client.handle(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  while items.next().expect("response").is_some() {}
  drop(items);
  assert_eq!(client.transport(), Transport::Ending);
  assert!(matches!(
    client.open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/reused"
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut buf,
    ),
    Err(Error::InvalidState(_))
  ));

  // 2. Chunked POST with Connection: close also ends connection after response.
  let chunked_close: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Transfer-Encoding", b"chunked"),
    ("Connection", b"close"),
  ];
  let mut client2 = Connection::<Client, General>::new();
  let n = client2
    .open_request(
      "POST",
      &Target::Origin {
        path_and_query: "/once",
      },
      &chunked_close,
      BodyPlan::Chunked,
      &mut buf,
    )
    .expect("open chunked POST with Connection: close");
  assert_eq!(
    core::str::from_utf8(&buf[..n])
      .expect("ascii")
      .matches("Connection: close")
      .count(),
    1
  );
  client2.send_body(b"hi", &mut buf).expect("send chunk");
  client2
    .finish_body(NO_TRAILERS, &mut buf)
    .expect("finish chunked body");
  let mut items2 = client2.handle(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  while items2.next().expect("response").is_some() {}
  drop(items2);
  assert_eq!(client2.transport(), Transport::Ending);
  assert!(matches!(
    client2.open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/reused"
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut buf,
    ),
    Err(Error::InvalidState(_))
  ));

  // 3. Persistent request omits Connection: close and allows reuse.
  let mut persistent = Connection::<Client, General>::new();
  let n = persistent
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/keep",
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut buf,
    )
    .expect("open persistent GET");
  assert!(
    !core::str::from_utf8(&buf[..n])
      .expect("ascii")
      .contains("Connection:")
  );
  let mut p_items = persistent.handle(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  while p_items.next().expect("response").is_some() {}
  drop(p_items);
  assert_eq!(persistent.transport(), Transport::Live);
  open_client_get(&mut persistent);
}

#[test]
fn server_and_client_refuse_unproposed_or_mismatched_connect_and_upgrade_switches() {
  // 1. General server with plain GET (no Upgrade proposal) refuses into_tunnel and 101.
  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(b"GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n");
  while items.next().expect("plain request").is_some() {}
  drop(items);

  let (mut server, refused) = server
    .into_tunnel()
    .expect_err("plain GET must not transition into tunnel");
  assert_eq!(refused, TransitionRefused::NO_UPGRADE_OFFERED);

  let upgrade_hdrs: &[(&str, &[u8])] = &[("Connection", b"Upgrade"), ("Upgrade", b"websocket")];
  let mut buf = [0u8; 256];
  assert!(matches!(
    server.send_response(
      101,
      b"Switching Protocols",
      &upgrade_hdrs,
      BodyPlan::None,
      &mut buf
    ),
    Err(Error::InvalidState(_))
  ));

  // 2. Tunnel server receiving a plain GET (neither CONNECT nor Upgrade) rejects and forbids accept.
  let mut tunnel_server = Connection::<Server, Tunnel>::new();
  let err = tunnel_server
    .handle_request(b"GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n")
    .expect_err("non-switch request must fail on Tunnel server");
  assert!(matches!(err, Error::Protocol(H1Error::Framing(_))));
  assert!(matches!(
    tunnel_server.accept(&EMPTY_FIELDS, &mut buf),
    Err(Error::InvalidState(_))
  ));

  // 3. Tunnel client that sent CONNECT strictly refuses a mismatched 101 Switching Protocols.
  let mut tunnel_client = Connection::<Client, Tunnel>::new();
  let host_hdrs: &[(&str, &[u8])] = &[("Host", b"target.example:443")];
  tunnel_client
    .open_connect("target.example:443", &host_hdrs, &mut buf)
    .expect("open CONNECT");
  let mismatch = tunnel_client
    .handle_response(
      b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .expect_err("101 response to CONNECT must fail");
  assert!(matches!(mismatch, Error::Protocol(H1Error::Framing(_))));
  assert_eq!(tunnel_client.transport(), Transport::Failed);
}

#[test]
fn peer_eof_while_switch_is_pending_preserves_buffered_acceptance_or_denial() {
  let upgrade_hdrs: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Connection", b"Upgrade"),
    ("Upgrade", b"proto/1"),
  ];
  let mut buf = [0u8; 256];

  // 1. Peer closes write side after sending 101 + raw trailing bytes -> Switched preserves leftover.
  let mut client_ok = Connection::<Client, Tunnel>::new();
  client_ok
    .open_upgrade(
      &Target::Origin {
        path_and_query: "/ws",
      },
      &upgrade_hdrs,
      &mut buf,
    )
    .expect("open upgrade");
  client_ok.handle_eof().expect("report peer EOF");
  let accepted =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: proto/1\r\n\r\nRAW_TAIL";
  match client_ok
    .handle_response(accepted)
    .expect("buffered 101 succeeds after EOF")
  {
    ClientTunnelOutcome::Switched { leftover, .. } => {
      assert_eq!(leftover, b"RAW_TAIL");
    }
    other => panic!("expected Switched, got {other:?}"),
  }
  assert_eq!(client_ok.transport(), Transport::HandedOver);

  // 2. Peer closes write side after sending 426 denial -> Refused closes cleanly without framing error.
  let mut client_deny = Connection::<Client, Tunnel>::new();
  client_deny
    .open_upgrade(
      &Target::Origin {
        path_and_query: "/ws",
      },
      &upgrade_hdrs,
      &mut buf,
    )
    .expect("open upgrade");
  client_deny.handle_eof().expect("report peer EOF");
  let denied = b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 4\r\n\r\nnope";
  match client_deny
    .handle_response(denied)
    .expect("buffered denial succeeds cleanly after EOF")
  {
    ClientTunnelOutcome::Refused {
      status, leftover, ..
    } => {
      assert_eq!(status.code, 426);
      assert_eq!(leftover, b"nope");
    }
    other => panic!("expected Refused, got {other:?}"),
  }
  assert_eq!(client_deny.transport(), Transport::Ending);

  // 3. Peer closes write side with no response buffered -> Framing error.
  let mut client_empty = Connection::<Client, Tunnel>::new();
  client_empty
    .open_upgrade(
      &Target::Origin {
        path_and_query: "/ws",
      },
      &upgrade_hdrs,
      &mut buf,
    )
    .expect("open upgrade");
  client_empty.handle_eof().expect("report peer EOF");
  let err = client_empty
    .handle_response(b"")
    .expect_err("EOF with empty response buffer must fail");
  assert!(matches!(err, Error::Protocol(H1Error::Framing(_))));
}

#[test]
fn connect_authority_form_accepts_underscore_in_reg_name_host() {
  let wire = b"CONNECT foo_bar:443 HTTP/1.1\r\nHost: foo_bar:443\r\n\r\n";

  // Server Tunnel path.
  let mut server = Connection::<Server, Tunnel>::new();
  match server
    .handle_request(wire)
    .expect("CONNECT with underscore host must parse")
  {
    ServerTunnelRequest::Connect { request, .. } => {
      assert_eq!(request.method, "CONNECT");
      assert_eq!(
        request.target,
        Target::Authority {
          host_port: "foo_bar:443"
        }
      );
    }
    other => panic!("expected Connect, got {other:?}"),
  }

  // Client Tunnel outbound path.
  let mut client = Connection::<Client, Tunnel>::new();
  let host_hdrs: &[(&str, &[u8])] = &[("Host", b"foo_bar:443")];
  let mut out = [0u8; 256];
  let n = client
    .open_connect("foo_bar:443", &host_hdrs, &mut out)
    .expect("outbound CONNECT accepts underscore reg-name");
  assert_eq!(&out[..n], wire);

  // Stateless path.
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_request_head_into(wire, &mut slots, ParseOptions::strict())
    .expect("stateless CONNECT accepts underscore host")
    .expect("complete head");
  assert_eq!(
    parsed.request_line().target,
    Target::Authority {
      host_port: "foo_bar:443"
    }
  );
}

#[test]
fn switching_protocols_101_ignores_content_length_and_preserves_trailing_bytes() {
  let resp = concat!(
    "HTTP/1.1 101 Switching Protocols\r\n",
    "Connection: Upgrade\r\n",
    "Upgrade: websocket\r\n",
    "Content-Length: 42\r\n",
    "\r\n",
    "RAW_FRAME_BYTES",
  );
  let upgrade_hdrs: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Connection", b"Upgrade"),
    ("Upgrade", b"websocket"),
  ];
  let mut buf = [0u8; 256];

  // 1. Tunnel client mode.
  let mut tunnel_client = Connection::<Client, Tunnel>::new();
  tunnel_client
    .open_upgrade(
      &Target::Origin {
        path_and_query: "/ws",
      },
      &upgrade_hdrs,
      &mut buf,
    )
    .expect("open upgrade");
  match tunnel_client
    .handle_response(resp.as_bytes())
    .expect("101 with Content-Length must switch")
  {
    ClientTunnelOutcome::Switched { head, leftover } => {
      assert_eq!(head.header("upgrade"), Some(b"websocket".as_slice()));
      assert_eq!(leftover, b"RAW_FRAME_BYTES");
    }
    other => panic!("expected Switched, got {other:?}"),
  }
  assert_eq!(tunnel_client.transport(), Transport::HandedOver);

  // 2. General client mode with opportunistic upgrade permitted.
  let limits = Connection::<Client, General>::default_limits().allow_opportunistic_upgrade(true);
  let mut gen_client = Connection::<Client, General>::with_limits(limits);
  gen_client
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/ws",
      },
      &upgrade_hdrs,
      BodyPlan::None,
      &mut buf,
    )
    .expect("open opportunistic upgrade");
  let mut items = gen_client.handle(resp.as_bytes());
  match items.next().expect("101 switches in General mode") {
    Some(Item::Switched { head, leftover }) => {
      assert_eq!(head.header("upgrade"), Some(b"websocket".as_slice()));
      assert_eq!(leftover, b"RAW_FRAME_BYTES");
    }
    other => panic!("expected Item::Switched, got {other:?}"),
  }
  drop(items);
  assert_eq!(gen_client.transport(), Transport::HandedOver);

  // 3. Stateless response parser reports BodyFraming::None.
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_response_head_into(resp.as_bytes(), &mut slots, ParseOptions::strict())
    .expect("stateless 101 with Content-Length parses")
    .expect("complete head");
  assert_eq!(parsed.framing(), BodyFraming::None);
}
