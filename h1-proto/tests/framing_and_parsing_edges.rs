//! Integration tests for HTTP/1.1 head parsing, message framing, connection
//! persistence, chunked decoding/encoding, and protocol-upgrade edge cases
//! across both stateful [`Connection`] and stateless parsers.

use h1_proto::{
  BodyFraming, BodyPlan, Client, ClientTunnelOutcome, Connection, Error, General, H1Error,
  HeaderSlots, Item, MAX_HEADERS, NO_TRAILERS, ParseOptions, ResponseContext, Server,
  ServerTunnelRequest, StartLine, SuggestedStatus, Target, Transport, Tunnel, Version,
  parse_chunk_size, parse_chunk_trailers_into, parse_request_head_into, parse_response_head_into,
  validate::parse_content_length,
};

const NO_HEADERS: &[(&str, &[u8])] = &[];
const LENGTH_0: &[(&str, &[u8])] = &[("Content-Length", b"0")];
const DECOY_BODY: &[u8] = b"GET /smuggled HTTP/1.1\r\nHost: h\r\n\r\nPADDING";
const FOLLOWER_GET: &[u8] = b"GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n";

fn assert_server_rejects_head(
  wire: &[u8],
  expected_err: &H1Error,
  expected_status: SuggestedStatus,
) {
  let mut conn = Connection::<Server, General>::new();
  let err = {
    let mut items = conn.handle(wire);
    items
      .next()
      .expect_err("server connection must reject invalid head")
  };
  assert_eq!(err, Error::Protocol(expected_err.clone()));
  assert_eq!(err.suggested_status(), Some(expected_status));
  assert_eq!(conn.transport(), Transport::Failed);
  assert!(!conn.wants_read());
  assert!(conn.is_awaiting_send());

  // The protocol failure latches: subsequent input yields InvalidState.
  let latched = {
    let mut items = conn.handle(b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n");
    items.next()
  };
  assert!(matches!(latched, Err(Error::InvalidState(_))));

  let mut out = [0u8; 256];
  let n = conn
    .send_error_response(expected_status.code(), b"Error", NO_HEADERS, &mut out)
    .expect("owed error response must encode");
  let written = std::str::from_utf8(&out[..n]).expect("ASCII error response");
  assert!(written.contains("Connection: close\r\n"));
  assert_eq!(conn.transport(), Transport::Ending);
  assert!(!conn.is_awaiting_send());

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let stateless = parse_request_head_into(wire, &mut slots, ParseOptions::strict());
  assert_eq!(stateless.unwrap_err(), *expected_err);
  assert!(slots.is_empty());
}

fn open_client_get(conn: &mut Connection<Client, General>, path: &str, headers: &[(&str, &[u8])]) {
  let mut out = [0u8; 512];
  let target = Target::Origin {
    path_and_query: path,
  };
  let n = conn
    .open_request("GET", &target, headers, BodyPlan::None, &mut out)
    .expect("open GET request");
  assert!(n > 0);
}

#[test]
fn http10_rejects_transfer_encoding_combined_with_content_length() {
  let expected = H1Error::Framing("HTTP/1.0 message carries Transfer-Encoding");

  let request_cases: &[&[u8]] = &[
    b"POST /submit HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
    b"POST /submit HTTP/1.0\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
    b"POST /submit HTTP/1.0\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello",
  ];
  for &wire in request_cases {
    assert_server_rejects_head(wire, &expected, SuggestedStatus::BadRequest);
  }

  let response_cases: &[(&[u8], ResponseContext)] = &[
    (
      b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
      ResponseContext::Ordinary,
    ),
    (
      b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
      ResponseContext::Ordinary,
    ),
    (
      b"HTTP/1.0 204 No Content\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
      ResponseContext::Ordinary,
    ),
    (
      b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
      ResponseContext::Head,
    ),
  ];

  let host: &[(&str, &[u8])] = &[("Host", b"example.com")];
  for &(wire, context) in response_cases {
    let mut client = Connection::<Client, General>::new();
    let method = if context == ResponseContext::Head {
      "HEAD"
    } else {
      "GET"
    };
    let mut out = [0u8; 256];
    let target = Target::Origin {
      path_and_query: "/",
    };
    client
      .open_request(method, &target, host, BodyPlan::None, &mut out)
      .expect("open request");

    let err = {
      let mut items = client.handle(wire);
      items
        .next()
        .expect_err("client must reject HTTP/1.0 TE + CL response")
    };
    assert_eq!(err, Error::Protocol(expected.clone()));
    assert_eq!(client.transport(), Transport::Failed);
    assert!(!client.wants_read());

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let opts = ParseOptions::strict().with_response_context(context);
    let stateless = parse_response_head_into(wire, &mut slots, opts);
    assert_eq!(stateless.unwrap_err(), expected);
    assert!(slots.is_empty());
  }
}

#[test]
fn head_request_frames_content_length_and_chunked_bodies_uniformly() {
  // 1. HEAD with Content-Length frames the decoy payload as body bytes and isolates the follower.
  {
    let mut wire = format!(
      "HEAD /probe HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
      DECOY_BODY.len()
    )
    .into_bytes();
    wire.extend_from_slice(DECOY_BODY);
    wire.extend_from_slice(FOLLOWER_GET);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(&wire, &mut slots, ParseOptions::strict())
      .expect("parse HEAD CL")
      .expect("complete HEAD CL");
    assert_eq!(parsed.request_line().method, "HEAD");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(42));

    let mut conn = Connection::<Server, General>::new();
    let (id1, consumed1) = {
      let mut items = conn.handle(&wire);
      let id1 = match items.next().expect("head 1").expect("item 1") {
        Item::Head {
          exchange,
          line: StartLine::Request(rl),
          ..
        } => {
          assert_eq!(rl.method, "HEAD");
          assert_eq!(
            rl.target,
            Target::Origin {
              path_and_query: "/probe"
            }
          );
          exchange
        }
        other => panic!("expected Head, got {other:?}"),
      };
      (id1, items.consumed())
    };
    assert_eq!(
      conn.body_progress().and_then(|p| p.announced),
      Some(DECOY_BODY.len() as u64)
    );

    // Responding before reading the HEAD body must NOT allow the decoy or follower to parse early.
    let mut out = [0u8; 256];
    let head_resp_headers: &[(&str, &[u8])] = &[("Content-Length", b"100")];
    conn
      .send_response(200, b"OK", head_resp_headers, BodyPlan::None, &mut out)
      .expect("bodiless response to HEAD");

    let mut body1 = Vec::new();
    let mut saw_complete1 = false;
    let mut id2 = None;
    let mut target2 = None;
    let rest = &wire[consumed1..];
    {
      let mut items = conn.handle(rest);
      while let Some(item) = items.next().expect("pump after response") {
        match item {
          Item::BodyChunk { exchange, data } => {
            assert_eq!(exchange, id1);
            body1.extend_from_slice(data);
          }
          Item::ExchangeComplete { exchange } => {
            if exchange == id1 {
              saw_complete1 = true;
            } else {
              assert_eq!(Some(exchange), id2);
            }
          }
          Item::Head {
            exchange,
            line: StartLine::Request(rl),
            ..
          } => {
            assert!(
              saw_complete1,
              "second head must not precede body completion"
            );
            id2 = Some(exchange);
            target2 = Some(rl.target);
          }
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(body1, DECOY_BODY);
    assert!(saw_complete1);
    assert!(id2.is_some_and(|next| next > id1));
    assert_eq!(
      target2,
      Some(Target::Origin {
        path_and_query: "/after"
      })
    );
  }

  // 2. HEAD with Transfer-Encoding: chunked frames chunks and isolates the follower.
  {
    let mut wire =
      b"HEAD /probe-chunked HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n2a\r\n"
        .to_vec();
    wire.extend_from_slice(DECOY_BODY);
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
    wire.extend_from_slice(FOLLOWER_GET);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(&wire, &mut slots, ParseOptions::strict())
      .expect("parse HEAD chunked")
      .expect("complete HEAD chunked");
    assert_eq!(parsed.request_line().method, "HEAD");
    assert_eq!(parsed.framing(), BodyFraming::Chunked);

    let mut conn = Connection::<Server, General>::new();
    let mut body1 = Vec::new();
    let (id1, consumed1) = {
      let mut items = conn.handle(&wire);
      let id1 = match items.next().expect("head").expect("item") {
        Item::Head {
          exchange,
          line: StartLine::Request(rl),
          ..
        } => {
          assert_eq!(rl.method, "HEAD");
          exchange
        }
        other => panic!("expected Head, got {other:?}"),
      };
      let mut done = false;
      while let Some(item) = items.next().expect("chunked body") {
        match item {
          Item::BodyChunk { exchange, data } => {
            assert_eq!(exchange, id1);
            body1.extend_from_slice(data);
          }
          Item::ExchangeComplete { exchange } => {
            assert_eq!(exchange, id1);
            done = true;
          }
          other => panic!("unexpected item before response: {other:?}"),
        }
      }
      assert!(done);
      (id1, items.consumed())
    };
    assert_eq!(body1, DECOY_BODY);

    let mut out = [0u8; 256];
    conn
      .send_response(200, b"OK", NO_HEADERS, BodyPlan::None, &mut out)
      .expect("HEAD response");

    let mut items = conn.handle(&wire[consumed1..]);
    match items.next().expect("follower head").expect("item") {
      Item::Head {
        exchange,
        line: StartLine::Request(rl),
        ..
      } => {
        assert!(exchange > id1);
        assert_eq!(
          rl.target,
          Target::Origin {
            path_and_query: "/after"
          }
        );
      }
      other => panic!("expected follower Head, got {other:?}"),
    }
  }

  // 3. Truncated Content-Length on HEAD fails as incomplete rather than bodiless.
  {
    let mut conn = Connection::<Server, General>::new();
    let wire = b"HEAD /short HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nabc";
    {
      let mut items = conn.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::BodyChunk { data: b"abc", .. }))
      ));
      assert!(matches!(items.next(), Ok(None)));
    }
    conn.handle_eof().expect("handle_eof");
    let mut items = conn.handle(b"");
    let err = items.next().expect_err("truncated HEAD body must fail");
    assert!(matches!(err, Error::Protocol(H1Error::Framing(_))));
    assert_eq!(conn.transport(), Transport::Failed);
  }
}

#[test]
fn leading_crlf_is_bounded_and_leading_control_bytes_are_rejected() {
  // Up to 4 leading CRLF lines are ignored before a request-line.
  let four_crlf = b"\r\n\r\n\r\n\r\nGET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n";
  {
    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(four_crlf);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        line: StartLine::Request(rl),
        ..
      })) if rl.method == "GET"
    ));

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(four_crlf, &mut slots, ParseOptions::strict())
      .expect("4 leading CRLFs")
      .expect("complete head");
    assert_eq!(parsed.consumed(), four_crlf.len());
  }

  // 5 leading CRLF lines exceed the bound and are rejected.
  let five_crlf = b"\r\n\r\n\r\n\r\n\r\nGET /too-many HTTP/1.1\r\nHost: example.com\r\n\r\n";
  {
    let mut conn = Connection::<Server, General>::new();
    let err = conn.handle(five_crlf).next().expect_err("5 leading CRLFs");
    assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
    assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
    assert_eq!(conn.transport(), Transport::Failed);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    assert!(matches!(
      parse_request_head_into(five_crlf, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(_))
    ));
    assert!(slots.is_empty());
  }

  // Non-CRLF leading control bytes (NUL, ISO controls, DEL, bare CR, bare LF) are rejected.
  let controls: &[u8] = &[0x00, 0x01, 0x08, 0x0b, 0x0c, 0x1b, 0x1f, 0x7f, b'\r', b'\n'];
  for &ctl in controls {
    let mut wire = Vec::with_capacity(64);
    wire.push(ctl);
    wire.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut conn = Connection::<Server, General>::new();
    let err = conn
      .handle(&wire)
      .next()
      .expect_err("leading control byte must fail");
    assert!(
      matches!(err, Error::Protocol(H1Error::Malformed(detail)) if detail.at() == 0),
      "control byte 0x{ctl:02x}: got {err:?}"
    );
    assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
    assert_eq!(conn.transport(), Transport::Failed);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let stateless = parse_request_head_into(&wire, &mut slots, ParseOptions::strict());
    assert!(
      matches!(stateless, Err(H1Error::Malformed(detail)) if detail.at() == 0),
      "stateless control byte 0x{ctl:02x}: got {stateless:?}"
    );
    assert!(slots.is_empty());
  }

  // Valid leading CRLF followed immediately by a leading NUL before the method is also rejected.
  let crlf_then_nul = b"\r\n\x00GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  {
    let mut conn = Connection::<Server, General>::new();
    let err = conn
      .handle(crlf_then_nul)
      .next()
      .expect_err("CRLF then NUL must fail");
    assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
    assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
    assert_eq!(conn.transport(), Transport::Failed);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let stateless = parse_request_head_into(crlf_then_nul, &mut slots, ParseOptions::strict());
    assert!(matches!(
      stateless,
      Err(H1Error::Malformed(detail)) if detail.at() == 2
    ));
    assert!(slots.is_empty());
  }
}

#[test]
fn client_outbound_connection_close_prevents_reuse_when_server_omits_close() {
  let close_headers: &[&[(&str, &[u8])]] = &[
    &[("Host", b"example.com"), ("Connection", b"close")],
    &[
      ("Host", b"example.com"),
      ("Connection", b"keep-alive, Close"),
    ],
  ];

  for &req_headers in close_headers {
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client, "/once", req_headers);
    assert_eq!(
      client.transport(),
      Transport::Ending,
      "outbound Connection: close must mark transport Ending immediately"
    );

    // Server omits Connection: close (or even advertises keep-alive).
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut body = Vec::new();
    let mut completed = false;
    {
      let mut items = client.handle(resp);
      while let Some(item) = items.next().expect("response item") {
        match item {
          Item::Head {
            line: StartLine::Status(sl),
            ..
          } => assert_eq!(sl.code, 200),
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { .. } => completed = true,
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(body, b"ok");
    assert!(completed);
    assert_eq!(client.transport(), Transport::Ending);
    assert!(!client.wants_read());

    let mut out = [0u8; 256];
    let second_headers: &[(&str, &[u8])] = &[("Host", b"example.com")];
    let target = Target::Origin {
      path_and_query: "/second",
    };
    let reuse = client.open_request("GET", &target, second_headers, BodyPlan::None, &mut out);
    assert!(
      matches!(reuse, Err(Error::InvalidState(_))),
      "client must refuse a second request after sending Connection: close"
    );
  }
}

#[test]
fn chunked_trailers_preserve_repeated_names_in_wire_order_on_decode_and_encode() {
  // 1. Decode repeated trailer field names through Connection<Server, General>.
  let wire = b"POST /tr HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
               4\r\ndata\r\n0\r\n\
               X-Trace: first\r\nX-Other: mid\r\nx-trace: second\r\nX-Trace: third\r\n\r\n";
  let mut server = Connection::<Server, General>::new();
  let mut body = Vec::new();
  let mut trailers = Vec::new();
  let mut completed = false;
  {
    let mut items = server.handle(wire);
    while let Some(item) = items.next().expect("chunked request") {
      match item {
        Item::Head { .. } => {}
        Item::BodyChunk { data, .. } => body.extend_from_slice(data),
        Item::Trailer { name, value, .. } => trailers.push((name.to_owned(), value.to_vec())),
        Item::ExchangeComplete { .. } => completed = true,
        other => panic!("unexpected item: {other:?}"),
      }
    }
  }
  assert_eq!(body, b"data");
  assert!(completed);
  assert_eq!(
    trailers,
    vec![
      ("X-Trace".to_owned(), b"first".to_vec()),
      ("X-Other".to_owned(), b"mid".to_vec()),
      ("x-trace".to_owned(), b"second".to_vec()),
      ("X-Trace".to_owned(), b"third".to_vec()),
    ]
  );

  // 2. Decode repeated trailer field names through stateless parse_chunk_trailers_into.
  let raw_trailers = b"X-Trace: first\r\nX-Other: mid\r\nx-trace: second\r\nX-Trace: third\r\n\r\n";
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_chunk_trailers_into(raw_trailers, &mut slots)
    .expect("stateless trailers")
    .expect("complete trailers");
  assert_eq!(parsed.header_count(), 4);
  let trace_values: Vec<&[u8]> = parsed.header_all("x-trace").collect();
  assert_eq!(
    trace_values,
    vec![
      b"first".as_slice(),
      b"second".as_slice(),
      b"third".as_slice()
    ]
  );

  // 3. Encode repeated trailers on outbound chunked request and round-trip into a server.
  let mut client = Connection::<Client, General>::new();
  let mut encoded = Vec::new();
  let mut buf = [0u8; 512];
  let req_headers: &[(&str, &[u8])] =
    &[("Host", b"example.com"), ("Transfer-Encoding", b"chunked")];
  let target = Target::Origin {
    path_and_query: "/upload",
  };
  let n = client
    .open_request("POST", &target, req_headers, BodyPlan::Chunked, &mut buf)
    .expect("open chunked request");
  encoded.extend_from_slice(&buf[..n]);

  let n = client
    .send_body(b"hi", &mut buf)
    .expect("encode chunk body");
  encoded.extend_from_slice(&buf[..n]);

  let out_trailers: &[(&str, &[u8])] = &[
    ("X-Trace", b"first"),
    ("X-Other", b"mid"),
    ("X-Trace", b"second"),
  ];
  let n = client
    .finish_body(Some(out_trailers), &mut buf)
    .expect("encode trailers");
  assert_eq!(
    &buf[..n],
    b"0\r\nX-Trace: first\r\nX-Other: mid\r\nX-Trace: second\r\n\r\n"
  );
  encoded.extend_from_slice(&buf[..n]);

  let mut rt_server = Connection::<Server, General>::new();
  let mut rt_trailers = Vec::new();
  {
    let mut items = rt_server.handle(&encoded);
    while let Some(item) = items.next().expect("round-trip decode") {
      if let Item::Trailer { name, value, .. } = item {
        rt_trailers.push((name.to_owned(), value.to_vec()));
      }
    }
  }
  assert_eq!(
    rt_trailers,
    vec![
      ("X-Trace".to_owned(), b"first".to_vec()),
      ("X-Other".to_owned(), b"mid".to_vec()),
      ("X-Trace".to_owned(), b"second".to_vec()),
    ]
  );

  // 4. Encode repeated trailers on outbound chunked server response.
  let mut resp_buf = [0u8; 512];
  let resp_headers: &[(&str, &[u8])] = &[("Transfer-Encoding", b"chunked")];
  rt_server
    .send_response(200, b"OK", resp_headers, BodyPlan::Chunked, &mut resp_buf)
    .expect("chunked response head");
  rt_server
    .send_body(b"ok", &mut resp_buf)
    .expect("chunked response body");
  let n = rt_server
    .finish_body(Some(out_trailers), &mut resp_buf)
    .expect("chunked response trailers");
  assert_eq!(
    &resp_buf[..n],
    b"0\r\nX-Trace: first\r\nX-Other: mid\r\nX-Trace: second\r\n\r\n"
  );
}

#[test]
fn connection_te_and_content_length_fold_with_htab_ows_and_sticky_close() {
  // 1. Connection: close overrides keep-alive in every order, split line, case, and HTAB OWS.
  let closing_requests: &[&[u8]] = &[
    b"GET /1 HTTP/1.1\r\nHost: example.com\r\nConnection: close, keep-alive\r\n\r\n",
    b"GET /2 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, close\r\n\r\n",
    b"GET /3 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
    b"GET /4 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nConnection: Close\r\n\r\n",
    b"GET /5 HTTP/1.1\r\nHost: example.com\r\nConnection:\t keep-alive ,\t Close \t\r\n\r\n",
    b"GET /6 HTTP/1.0\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
  ];
  for &wire in closing_requests {
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
    }
    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("respond");
    assert_eq!(
      server.transport(),
      Transport::Ending,
      "Connection: close must stay sticky for {}",
      String::from_utf8_lossy(wire)
    );
  }

  // 2. HTTP/1.0 with HTAB-padded mixed-case Connection: Keep-Alive persists.
  {
    let wire = b"GET /v10 HTTP/1.0\r\nConnection:\tKeep-Alive\t\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
    }
    let mut out = [0u8; 256];
    let resp_headers: &[(&str, &[u8])] = &[("Content-Length", b"0"), ("Connection", b"keep-alive")];
    server
      .send_response(200, b"OK", resp_headers, BodyPlan::None, &mut out)
      .expect("HTTP/1.0 keep-alive response");
    assert_eq!(server.transport(), Transport::Live);
  }

  // 3. Split Connection: keep-alive + HTAB-padded Connection: Upgrade folds both options.
  {
    let wire = b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\
                 Connection:\tUpgrade\t\r\nUpgrade: demo/1\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
    }
    assert!(
      server.into_tunnel().is_ok(),
      "split Connection lines with HTAB OWS must fold Upgrade and remain open"
    );
  }

  // 4. HTAB-padded mixed-case Transfer-Encoding and split lines fold across headers.
  {
    let wire = b"POST /te HTTP/1.1\r\nHost: example.com\r\n\
                 Transfer-Encoding:\t\tChUnKeD\t\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire, &mut slots, ParseOptions::strict())
      .expect("HTAB TE")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::Chunked);

    let mut server = Connection::<Server, General>::new();
    let mut got = Vec::new();
    {
      let mut items = server.handle(wire);
      while let Some(item) = items.next().expect("decode HTAB chunked") {
        if let Item::BodyChunk { data, .. } = item {
          got.extend_from_slice(data);
        }
      }
    }
    assert_eq!(got, b"abc");

    // Split TE: gzip then chunked -> 501 on request, Chunked on response.
    let split_req = b"POST /s1 HTTP/1.1\r\nHost: example.com\r\n\
                      Transfer-Encoding:\tgzip\t\r\nTransfer-Encoding:\tchunked\t\r\n\r\n";
    assert_server_rejects_head(
      split_req,
      &H1Error::UnsupportedCoding("this core decodes only chunked"),
      SuggestedStatus::NotImplemented,
    );

    let split_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\tgzip\t\r\n\
                       Transfer-Encoding:\tchunked\t\r\n\r\n";
    let parsed_resp = parse_response_head_into(split_resp, &mut slots, ParseOptions::strict())
      .expect("split response TE")
      .expect("complete");
    assert_eq!(parsed_resp.framing(), BodyFraming::Chunked);

    // Split TE: chunked then gzip -> 400 on request, ReadToClose on response.
    let bad_split_req = b"POST /s2 HTTP/1.1\r\nHost: example.com\r\n\
                          Transfer-Encoding:\tchunked\t\r\nTransfer-Encoding:\tgzip\t\r\n\r\n";
    assert_server_rejects_head(
      bad_split_req,
      &H1Error::Framing("chunked is not the final transfer coding"),
      SuggestedStatus::BadRequest,
    );

    let bad_split_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\tchunked\t\r\n\
                           Transfer-Encoding:\tgzip\t\r\n\r\n";
    let parsed_bad_resp =
      parse_response_head_into(bad_split_resp, &mut slots, ParseOptions::strict())
        .expect("split response chunked then gzip")
        .expect("complete");
    assert_eq!(parsed_bad_resp.framing(), BodyFraming::ReadToClose);
  }

  // 5. HTAB-padded Content-Length folds across comma-separated values and multiple lines.
  {
    let wire = b"POST /cl HTTP/1.1\r\nHost: example.com\r\n\
                 Content-Length:\t5\t,\t 5\t\r\nContent-Length:\t 5 \t\r\n\r\nhello";
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire, &mut slots, ParseOptions::strict())
      .expect("HTAB CL")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(5));

    let mut server = Connection::<Server, General>::new();
    let mut got = Vec::new();
    {
      let mut items = server.handle(wire);
      while let Some(item) = items.next().expect("decode HTAB CL") {
        if let Item::BodyChunk { data, .. } = item {
          got.extend_from_slice(data);
        }
      }
    }
    assert_eq!(got, b"hello");
  }
}

#[test]
fn expect_100_continue_case_insensitive_http10_ignore_and_response_ordering() {
  // 1. HTTP/1.0 request carrying Expect: 100-continue ignores the expectation and forbids 100.
  {
    let wire = b"POST /v10 HTTP/1.0\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(
        matches!(items.next(), Ok(None)),
        "HTTP/1.0 must not surface Item::ExpectContinue"
      );
    }
    let mut out = [0u8; 128];
    assert!(matches!(
      server.send_interim(100, NO_HEADERS, &mut out),
      Err(Error::InvalidState(_))
    ));
  }

  // 2. Mixed-case Expect values with OWS match 100-continue ASCII case-insensitively.
  for header_val in ["100-Continue", "100-CONTINUE", "\t100-CoNtInUe\t"] {
    let wire = format!(
      "POST /mixed HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nExpect: {header_val}\r\n\r\n"
    );
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire.as_bytes());
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExpectContinue { .. }))
      ));
      assert!(matches!(items.next(), Ok(None)));
    }
    let mut out = [0u8; 128];
    let n = server
      .send_interim(100, NO_HEADERS, &mut out)
      .expect("100 Continue for mixed-case Expect");
    assert_eq!(&out[..n], b"HTTP/1.1 100 \r\n\r\n");

    let mut body = Vec::new();
    let mut done = false;
    {
      let mut items = server.handle(b"body");
      while let Some(item) = items.next().expect("body after 100") {
        match item {
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { .. } => done = true,
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(body, b"body");
    assert!(done);
  }

  // 3. Answering a bodiless Expect: 100-continue request immediately discharges the expectation.
  {
    let wire = b"POST /zero HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\
                 Expect: 100-continue\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
    }
    let mut out = [0u8; 128];
    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("final response discharges pending expect");
    let mut items = server.handle(b"");
    assert!(matches!(
      items.next(),
      Ok(Some(Item::ExchangeComplete { .. }))
    ));
    assert!(matches!(items.next(), Ok(None)));
  }

  // 4. Outbound client refuses sending Expect: 100-continue on a bodiless request.
  {
    let mut client = Connection::<Client, General>::new();
    let mut out = [0u8; 256];
    let headers: &[(&str, &[u8])] = &[("Host", b"example.com"), ("Expect", b"100-continue")];
    let target = Target::Origin {
      path_and_query: "/empty",
    };
    assert!(matches!(
      client.open_request("POST", &target, headers, BodyPlan::None, &mut out),
      Err(Error::InvalidState(_))
    ));
  }

  // 5. Pipelined Expect: 100-Continue stays gated behind the prior exchange's response.
  {
    let pipelined = b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n\
                      POST /second HTTP/1.1\r\nHost: example.com\r\n\
                      Content-Length: 4\r\nExpect: 100-Continue\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    let (id1, consumed1) = {
      let mut items = server.handle(pipelined);
      let id1 = match items.next().expect("req 1").expect("head 1") {
        Item::Head { exchange, .. } => exchange,
        other => panic!("expected Head, got {other:?}"),
      };
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { exchange })) if exchange == id1
      ));
      // Exchange 2 cannot start until exchange 1's response is emitted.
      assert!(matches!(items.next(), Ok(None)));
      (id1, items.consumed())
    };
    assert!(server.is_awaiting_send());
    assert!(!server.wants_read());

    let mut out = [0u8; 256];
    let n1 = server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("response 1");
    assert!(n1 > 0);

    let id2 = {
      let mut items = server.handle(&pipelined[consumed1..]);
      let id2 = match items.next().expect("req 2").expect("head 2") {
        Item::Head { exchange, .. } => exchange,
        other => panic!("expected Head 2, got {other:?}"),
      };
      assert!(id2 > id1);
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExpectContinue { exchange })) if exchange == id2
      ));
      assert!(matches!(items.next(), Ok(None)));
      id2
    };
    let n100 = server
      .send_interim(100, NO_HEADERS, &mut out)
      .expect("100 Continue after response 1");
    assert_eq!(&out[..n100], b"HTTP/1.1 100 \r\n\r\n");

    let mut items = server.handle(b"abcd");
    assert!(matches!(
      items.next(),
      Ok(Some(Item::BodyChunk { exchange, data: b"abcd" })) if exchange == id2
    ));
    assert!(matches!(
      items.next(),
      Ok(Some(Item::ExchangeComplete { exchange })) if exchange == id2
    ));
  }
}

#[test]
fn content_length_and_chunk_size_at_u32_boundary_do_not_truncate_remaining() {
  const U32_OVERFLOW: u64 = 1u64 << 32; // 4_294_967_296
  const U32_OVERFLOW_PLUS_ONE: u64 = U32_OVERFLOW + 1; // 4_294_967_297

  // 1. Server Content-Length at 2^32 and 2^32 + 1 stays in body and claims all offered bytes.
  for expected_len in [U32_OVERFLOW, U32_OVERFLOW_PLUS_ONE] {
    let wire = format!(
      "POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {expected_len}\r\n\r\nabcdef"
    );
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire.as_bytes(), &mut slots, ParseOptions::strict())
      .expect("stateless parse u32 boundary CL")
      .expect("complete head");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(expected_len));

    let limits = Connection::<Server, General>::default_limits().with_max_body_bytes(u64::MAX);
    let mut server = Connection::<Server, General>::with_limits(limits);
    {
      let mut items = server.handle(wire.as_bytes());
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      match items.next().expect("body chunk").expect("chunk item") {
        Item::BodyChunk { data, .. } => assert_eq!(data, b"abcdef"),
        other => panic!("expected all 6 bytes in BodyChunk for {expected_len}, got {other:?}"),
      }
      assert!(
        matches!(items.next(), Ok(None)),
        "body of {expected_len} bytes must not finish after 6 bytes"
      );
    }
    let progress = server
      .body_progress()
      .expect("body must remain in progress");
    assert_eq!(progress.received, 6);
    assert_eq!(progress.announced, Some(expected_len - 6));
    assert!(server.wants_read());

    server.handle_eof().expect("handle_eof");
    let err = server
      .handle(b"")
      .next()
      .expect_err("EOF before 2^32 bytes must fail as incomplete");
    assert!(matches!(err, Error::Protocol(H1Error::Framing(_))));
  }

  // 2. Client response Content-Length at 2^32 and 2^32 + 1 behaves identically.
  for expected_len in [U32_OVERFLOW, U32_OVERFLOW_PLUS_ONE] {
    let limits = Connection::<Client, General>::default_limits().with_max_body_bytes(u64::MAX);
    let mut client = Connection::<Client, General>::with_limits(limits);
    open_client_get(&mut client, "/big", &[("Host", b"example.com")]);

    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {expected_len}\r\n\r\nabcdef");
    {
      let mut items = client.handle(resp.as_bytes());
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::BodyChunk {
          data: b"abcdef",
          ..
        }))
      ));
      assert!(matches!(items.next(), Ok(None)));
    }
    let progress = client.body_progress().expect("client body in progress");
    assert_eq!(progress.received, 6);
    assert_eq!(progress.announced, Some(expected_len - 6));
    assert!(client.wants_read());
  }

  // 3. Chunked chunk-size at 0x1_0000_0000 (2^32) and 0x1_0000_0001 (2^32 + 1) uses the same claim path.
  for (hex, expected_len) in [
    ("100000000", U32_OVERFLOW),
    ("100000001", U32_OVERFLOW_PLUS_ONE),
  ] {
    let limits = Connection::<Server, General>::default_limits().with_max_body_bytes(u64::MAX);
    let mut server = Connection::<Server, General>::with_limits(limits);
    let wire = format!(
      "POST /bigchunk HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n{hex}\r\nabcdef"
    );
    {
      let mut items = server.handle(wire.as_bytes());
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::BodyChunk {
          data: b"abcdef",
          ..
        }))
      ));
      assert!(matches!(items.next(), Ok(None)));
    }
    let progress = server
      .body_progress()
      .expect("chunk must remain in progress");
    assert_eq!(progress.received, 6);
    assert_eq!(progress.announced, Some(expected_len - 6));
    assert!(server.wants_read());
  }
}

#[test]
fn non_101_upgrade_advertisement_preserves_keep_alive_and_101_exits_framing() {
  let host: &[(&str, &[u8])] = &[("Host", b"example.com")];

  // 1. 200 OK advertising Upgrade on a keep-alive connection keeps normal framing and reuse.
  {
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client, "/first", host);

    let resp1 = b"HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok";
    let mut body1 = Vec::new();
    {
      let mut items = client.handle(resp1);
      match items.next().expect("head 1").expect("item") {
        Item::Head {
          view,
          line: StartLine::Status(sl),
          ..
        } => {
          assert_eq!(sl.code, 200);
          assert_eq!(view.header("upgrade"), Some(b"h2c".as_slice()));
        }
        other => panic!("expected 200 Head, got {other:?}"),
      }
      while let Some(item) = items.next().expect("body 1") {
        match item {
          Item::BodyChunk { data, .. } => body1.extend_from_slice(data),
          Item::ExchangeComplete { .. } => {}
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(body1, b"ok");
    assert_eq!(client.transport(), Transport::Live);

    open_client_get(&mut client, "/second", host);
    let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let mut body2 = Vec::new();
    {
      let mut items = client.handle(resp2);
      while let Some(item) = items.next().expect("resp 2") {
        if let Item::BodyChunk { data, .. } = item {
          body2.extend_from_slice(data);
        }
      }
    }
    assert_eq!(body2, b"done");
    assert_eq!(client.transport(), Transport::Live);
  }

  // 2. 426 Upgrade Required after an offered upgrade keeps keep-alive and does not leak offer state.
  {
    let limits = Connection::<Client, General>::default_limits().allow_opportunistic_upgrade(true);
    let mut client = Connection::<Client, General>::with_limits(limits);
    let offer: &[(&str, &[u8])] = &[
      ("Host", b"example.com"),
      ("Connection", b"Upgrade"),
      ("Upgrade", b"demo/1"),
    ];
    open_client_get(&mut client, "/offer", offer);

    let resp426 = b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: TLS/1.2, HTTP/1.1\r\n\
                    Connection: Upgrade\r\nContent-Length: 7\r\n\r\nupgrade";
    let mut body = Vec::new();
    {
      let mut items = client.handle(resp426);
      assert!(matches!(
        items.next(),
        Ok(Some(Item::Head {
          line: StartLine::Status(sl),
          ..
        })) if sl.code == 426
      ));
      while let Some(item) = items.next().expect("426 body") {
        match item {
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { .. } => {}
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(body, b"upgrade");
    assert_eq!(client.transport(), Transport::Live);

    // Exchange 2 makes NO upgrade offer; an unsolicited 101 must now be rejected.
    open_client_get(&mut client, "/plain", host);
    let unsolicited_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: demo/1\r\n\
                            Connection: Upgrade\r\n\r\n";
    let err = client
      .handle(unsolicited_101)
      .next()
      .expect_err("stale upgrade state must not permit unsolicited 101 on next exchange");
    assert!(matches!(err, Error::Protocol(H1Error::Framing(_))));
    assert_eq!(client.transport(), Transport::Failed);
  }

  // 3. 101 Switching Protocols permanently exits HTTP/1 framing and hands leftover bytes over.
  {
    let limits = Connection::<Client, General>::default_limits().allow_opportunistic_upgrade(true);
    let mut client = Connection::<Client, General>::with_limits(limits);
    let offer: &[(&str, &[u8])] = &[
      ("Host", b"example.com"),
      ("Connection", b"Upgrade"),
      ("Upgrade", b"demo/1"),
    ];
    open_client_get(&mut client, "/switch", offer);

    let resp101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: demo/1\r\n\
                    Connection: Upgrade\r\n\r\n\x01\x02raw-frame";
    {
      let mut items = client.handle(resp101);
      match items.next().expect("101 switch").expect("switched item") {
        Item::Switched { head, leftover } => {
          assert_eq!(head.header("upgrade"), Some(b"demo/1".as_slice()));
          assert_eq!(leftover, b"\x01\x02raw-frame");
        }
        other => panic!("expected Item::Switched, got {other:?}"),
      }
      assert!(matches!(items.next(), Err(Error::InvalidState(_))));
    }
    assert_eq!(client.transport(), Transport::HandedOver);
    assert!(!client.wants_read());
    assert!(!client.is_awaiting_send());
    assert!(client.body_progress().is_none());

    let mut out = [0u8; 256];
    let target = Target::Origin {
      path_and_query: "/after-switch",
    };
    assert!(matches!(
      client.open_request("GET", &target, host, BodyPlan::None, &mut out),
      Err(Error::InvalidState(_))
    ));
  }

  // 4. Server advertising Upgrade on 426 keeps keep-alive alive for the next request.
  {
    let wire = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n\
                 GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut server = Connection::<Server, General>::new();
    let consumed1 = {
      let mut items = server.handle(wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
      items.consumed()
    };
    let mut out = [0u8; 256];
    let adv_headers: &[(&str, &[u8])] = &[
      ("Upgrade", b"TLS/1.2"),
      ("Connection", b"Upgrade"),
      ("Content-Length", b"0"),
    ];
    server
      .send_response(
        426,
        b"Upgrade Required",
        adv_headers,
        BodyPlan::None,
        &mut out,
      )
      .expect("426 response");
    assert_eq!(server.transport(), Transport::Live);

    let mut items = server.handle(&wire[consumed1..]);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        line: StartLine::Request(rl),
        ..
      })) if rl.target == Target::Origin { path_and_query: "/b" }
    ));
  }
}

#[test]
fn methods_without_defined_body_semantics_frame_cl_and_chunked_uniformly() {
  let cases: &[(&str, &str)] = &[
    ("GET", "/get"),
    ("DELETE", "/del"),
    ("OPTIONS", "/opt"),
    ("OPTIONS", "*"),
    ("TRACE", "/trace"),
  ];

  for &(method, target_str) in cases {
    // 1. Non-zero Content-Length with decoy request payload + pipelined follower.
    let mut cl_wire = format!(
      "{method} {target_str} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
      DECOY_BODY.len()
    )
    .into_bytes();
    cl_wire.extend_from_slice(DECOY_BODY);
    cl_wire.extend_from_slice(FOLLOWER_GET);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(&cl_wire, &mut slots, ParseOptions::strict())
      .expect("stateless CL")
      .expect("complete CL");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(42));

    let mut server = Connection::<Server, General>::new();
    let (id1, consumed1) = {
      let mut items = server.handle(&cl_wire);
      let id1 = match items.next().expect("head 1").expect("item") {
        Item::Head {
          exchange,
          line: StartLine::Request(rl),
          ..
        } => {
          assert_eq!(rl.method, method);
          exchange
        }
        other => panic!("expected Head for {method}, got {other:?}"),
      };
      (id1, items.consumed())
    };
    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("early response before body read");

    let mut body = Vec::new();
    let mut next_target = None;
    {
      let mut items = server.handle(&cl_wire[consumed1..]);
      while let Some(item) = items.next().expect("drain CL body and parse follower") {
        match item {
          Item::BodyChunk { exchange, data } => {
            assert_eq!(exchange, id1);
            body.extend_from_slice(data);
          }
          Item::Head {
            exchange,
            line: StartLine::Request(rl),
            ..
          } => {
            assert!(exchange > id1);
            next_target = Some(rl.target);
          }
          Item::ExchangeComplete { .. } => {}
          other => panic!("unexpected item for {method}: {other:?}"),
        }
      }
    }
    assert_eq!(body, DECOY_BODY);
    assert_eq!(
      next_target,
      Some(Target::Origin {
        path_and_query: "/after"
      })
    );

    // 2. Transfer-Encoding: chunked with decoy payload + pipelined follower.
    let mut ch_wire = format!(
      "{method} {target_str} HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n2a\r\n"
    )
    .into_bytes();
    ch_wire.extend_from_slice(DECOY_BODY);
    ch_wire.extend_from_slice(b"\r\n0\r\n\r\n");
    ch_wire.extend_from_slice(FOLLOWER_GET);

    let parsed = parse_request_head_into(&ch_wire, &mut slots, ParseOptions::strict())
      .expect("stateless chunked")
      .expect("complete chunked");
    assert_eq!(parsed.framing(), BodyFraming::Chunked);

    let mut server = Connection::<Server, General>::new();
    let mut body = Vec::new();
    let (id1, consumed1) = {
      let mut items = server.handle(&ch_wire);
      let id1 = match items.next().expect("chunked head").expect("item") {
        Item::Head { exchange, .. } => exchange,
        other => panic!("expected Head, got {other:?}"),
      };
      while let Some(item) = items.next().expect("chunked body") {
        match item {
          Item::BodyChunk { exchange, data } => {
            assert_eq!(exchange, id1);
            body.extend_from_slice(data);
          }
          Item::ExchangeComplete { exchange } => assert_eq!(exchange, id1),
          other => panic!("unexpected item: {other:?}"),
        }
      }
      (id1, items.consumed())
    };
    assert_eq!(body, DECOY_BODY);

    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("response 1");
    let mut items = server.handle(&ch_wire[consumed1..]);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        exchange,
        line: StartLine::Request(rl),
        ..
      })) if exchange > id1 && rl.target == Target::Origin { path_and_query: "/after" }
    ));
  }
}

#[test]
fn underscore_header_names_never_alias_framing_or_control_headers() {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  // 1. Underscore variants alone yield BodyFraming::None and do not consume the follower request.
  for wire_head in [
    b"POST /u1 HTTP/1.1\r\nHost: example.com\r\nTransfer_Encoding: chunked\r\n\r\n".as_slice(),
    b"POST /u2 HTTP/1.1\r\nHost: example.com\r\nContent_Length: 5\r\n\r\n".as_slice(),
    b"GET /u10 HTTP/1.0\r\nTransfer_Encoding: chunked\r\n\r\n".as_slice(),
  ] {
    let parsed = parse_request_head_into(wire_head, &mut slots, ParseOptions::strict())
      .expect("underscore header must parse as ordinary header")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::None);
    assert!(parsed.header("transfer-encoding").is_none());
    assert!(parsed.header("content-length").is_none());
  }

  // Pipelined request behind Transfer_Encoding / Content_Length parses immediately as exchange 2.
  for head1 in [
    b"POST /u1 HTTP/1.1\r\nHost: example.com\r\nTransfer_Encoding: chunked\r\n\r\n".as_slice(),
    b"POST /u2 HTTP/1.1\r\nHost: example.com\r\nContent_Length: 42\r\n\r\n".as_slice(),
  ] {
    let mut wire = head1.to_vec();
    wire.extend_from_slice(FOLLOWER_GET);

    let mut server = Connection::<Server, General>::new();
    let (id1, consumed1) = {
      let mut items = server.handle(&wire);
      let id1 = match items.next().expect("head 1").expect("item") {
        Item::Head { exchange, view, .. } => {
          assert!(view.header("transfer-encoding").is_none());
          assert!(view.header("content-length").is_none());
          exchange
        }
        other => panic!("expected Head, got {other:?}"),
      };
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { exchange })) if exchange == id1
      ));
      (id1, items.consumed())
    };
    assert_eq!(consumed1, head1.len());

    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("respond 1");
    let mut items = server.handle(&wire[consumed1..]);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        exchange,
        line: StartLine::Request(rl),
        ..
      })) if exchange > id1 && rl.target == Target::Origin { path_and_query: "/after" }
    ));
  }

  // 2. Underscore headers beside canonical framing headers never trigger TE+CL or CL-conflict errors.
  let cl_with_us_te = b"POST /u3 HTTP/1.1\r\nHost: example.com\r\n\
                        Content-Length: 5\r\nTransfer_Encoding: chunked\r\n\r\nhello";
  let parsed = parse_request_head_into(cl_with_us_te, &mut slots, ParseOptions::strict())
    .expect("CL + Transfer_Encoding")
    .expect("complete");
  assert_eq!(parsed.framing(), BodyFraming::ContentLength(5));
  assert_eq!(
    parsed.header("transfer_encoding"),
    Some(b"chunked".as_slice())
  );

  let te_with_us_cl = b"POST /u4 HTTP/1.1\r\nHost: example.com\r\n\
                        Transfer-Encoding: chunked\r\nContent_Length: 99\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
  let parsed = parse_request_head_into(te_with_us_cl, &mut slots, ParseOptions::strict())
    .expect("TE + Content_Length")
    .expect("complete");
  assert_eq!(parsed.framing(), BodyFraming::Chunked);

  let cl_with_us_cl = b"POST /u5 HTTP/1.1\r\nHost: example.com\r\n\
                        Content-Length: 5\r\nContent_Length: 99\r\n\r\nhello";
  let parsed = parse_request_head_into(cl_with_us_cl, &mut slots, ParseOptions::strict())
    .expect("CL + Content_Length")
    .expect("complete");
  assert_eq!(parsed.framing(), BodyFraming::ContentLength(5));

  // 3. Responses treat underscore names identically (ReadToClose when no canonical framing exists).
  for resp in [
    b"HTTP/1.1 200 OK\r\nContent_Length: 5\r\n\r\n".as_slice(),
    b"HTTP/1.1 200 OK\r\nTransfer_Encoding: chunked\r\n\r\n".as_slice(),
  ] {
    let parsed = parse_response_head_into(resp, &mut slots, ParseOptions::strict())
      .expect("response underscore")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ReadToClose);
  }
}

#[test]
fn deprecated_identity_transfer_encoding_verdicts_on_requests_and_responses() {
  // 1. Requests: bare identity and chunked, identity -> 400 Bad Request; identity, chunked -> 501.
  let bad_request_cases: [(&[u8], H1Error); 5] = [
    (
      b"POST /i1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: identity\r\n\r\n",
      H1Error::Framing("chunked is not the final transfer coding"),
    ),
    (
      b"POST /i2 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: Identity\r\n\r\n",
      H1Error::Framing("chunked is not the final transfer coding"),
    ),
    (
      b"POST /i3 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
      H1Error::Framing("chunked is not the final transfer coding"),
    ),
    (
      b"POST /i4 HTTP/1.1\r\nHost: example.com\r\n\
        Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n",
      H1Error::Framing("chunked is not the final transfer coding"),
    ),
    (
      b"POST /i5 HTTP/1.1\r\nHost: example.com\r\n\
        Transfer-Encoding: identity\r\nContent-Length: 5\r\n\r\nhello",
      H1Error::Framing("both Transfer-Encoding and Content-Length"),
    ),
  ];
  for (wire, expected) in &bad_request_cases {
    assert_server_rejects_head(wire, expected, SuggestedStatus::BadRequest);
  }

  let not_implemented_cases: &[&[u8]] = &[
    b"POST /i6 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: identity, chunked\r\n\r\n",
    b"POST /i7 HTTP/1.1\r\nHost: example.com\r\n\
      Transfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n",
  ];
  let expected_501 = H1Error::UnsupportedCoding("this core decodes only chunked");
  for &wire in not_implemented_cases {
    assert_server_rejects_head(wire, &expected_501, SuggestedStatus::NotImplemented);
  }

  // 2. Responses: identity and chunked, identity -> ReadToClose; identity, chunked -> Chunked;
  //    identity + Content-Length -> Framing error (never strips identity to fall back to CL).
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let host: &[(&str, &[u8])] = &[("Host", b"example.com")];

  for resp in [
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\nhello".as_slice(),
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\nhello".as_slice(),
  ] {
    let parsed = parse_response_head_into(resp, &mut slots, ParseOptions::strict())
      .expect("response identity")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ReadToClose);

    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client, "/", host);
    {
      let mut items = client.handle(resp);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::BodyChunk { data: b"hello", .. }))
      ));
      assert!(
        matches!(items.next(), Ok(None)),
        "ReadToClose body must wait for EOF"
      );
    }
    assert_eq!(client.transport(), Transport::Ending);
    client.handle_eof().expect("handle_eof");
    let mut items = client.handle(b"");
    assert!(matches!(
      items.next(),
      Ok(Some(Item::ExchangeComplete { .. }))
    ));
  }

  let id_then_chunked =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
  let parsed = parse_response_head_into(id_then_chunked, &mut slots, ParseOptions::strict())
    .expect("identity, chunked response")
    .expect("complete");
  assert_eq!(parsed.framing(), BodyFraming::Chunked);

  let id_and_cl =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 5\r\n\r\nhello";
  assert_eq!(
    parse_response_head_into(id_and_cl, &mut slots, ParseOptions::strict()).unwrap_err(),
    H1Error::Framing("both Transfer-Encoding and Content-Length")
  );
  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client, "/", host);
  let err = client
    .handle(id_and_cl)
    .next()
    .expect_err("identity + CL response must fail");
  assert_eq!(
    err,
    Error::Protocol(H1Error::Framing(
      "both Transfer-Encoding and Content-Length"
    ))
  );
}

#[test]
fn leading_zero_content_length_decimal_and_zero_padded_chunk_size_lines() {
  const MAX_CHUNK_LINE_BYTES: usize = 272;

  // 1. Leading zeros in Content-Length parse strictly as base-10 decimal (never octal).
  assert_eq!(parse_content_length(b"010"), Ok(10));
  assert_eq!(parse_content_length(b"08"), Ok(8));
  assert_eq!(parse_content_length(b"09"), Ok(9));
  assert_eq!(parse_content_length(b"0000000000000000000000010"), Ok(10));

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  // Content-Length: 010 frames exactly 10 bytes (not octal 8), leaving FOLLOWER_GET aligned.
  {
    let mut wire =
      b"POST /dec10 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 010\r\n\r\n0123456789"
        .to_vec();
    wire.extend_from_slice(FOLLOWER_GET);

    let parsed = parse_request_head_into(&wire, &mut slots, ParseOptions::strict())
      .expect("010 CL")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(10));

    let mut server = Connection::<Server, General>::new();
    let mut body = Vec::new();
    let consumed1 = {
      let mut items = server.handle(&wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      while let Some(item) = items.next().expect("body 010") {
        match item {
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { .. } => {}
          other => panic!("unexpected item: {other:?}"),
        }
      }
      items.consumed()
    };
    assert_eq!(body, b"0123456789");

    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
      .expect("respond");
    let mut items = server.handle(&wire[consumed1..]);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        line: StartLine::Request(rl),
        ..
      })) if rl.target == Target::Origin { path_and_query: "/after" }
    ));
  }

  // Content-Length: 08 parses as decimal 8 (invalid in octal).
  {
    let wire = b"POST /dec8 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 08\r\n\r\n12345678";
    let parsed = parse_request_head_into(wire, &mut slots, ParseOptions::strict())
      .expect("08 CL")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(8));
  }

  // 2. Repeated numerically identical spellings (5 and 05; 10, 010, 0010) succeed; 010 vs 8 fails.
  {
    let same_lines = b"POST /same HTTP/1.1\r\nHost: example.com\r\n\
                       Content-Length: 5\r\nContent-Length: 05\r\n\r\nhello";
    let parsed = parse_request_head_into(same_lines, &mut slots, ParseOptions::strict())
      .expect("5 and 05")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(5));

    let same_comma = b"POST /same-comma HTTP/1.1\r\nHost: example.com\r\n\
                       Content-Length: 10, 010, 0010\r\n\r\n0123456789";
    let parsed = parse_request_head_into(same_comma, &mut slots, ParseOptions::strict())
      .expect("10, 010, 0010")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::ContentLength(10));

    let disagree = b"POST /diff HTTP/1.1\r\nHost: example.com\r\n\
                     Content-Length: 010\r\nContent-Length: 8\r\n\r\n01234567";
    assert_server_rejects_head(
      disagree,
      &H1Error::Framing("Content-Length values disagree"),
      SuggestedStatus::BadRequest,
    );
  }

  // 3. >16-digit zero-padded hex chunk-size lines succeed up to 272 bytes and fail at 273 bytes.
  {
    // 20 leading zeros + 'a' (21 hex digits -> 10 bytes).
    let line21 = format!("{}a\r\n", "0".repeat(20));
    let parsed = parse_chunk_size(line21.as_bytes())
      .expect("21-digit zero-padded chunk size")
      .expect("complete");
    assert_eq!(parsed.size(), 10);
    assert_eq!(parsed.consumed(), 23);

    // Exact cap: 271 zeros + '5' = 272 bytes before CRLF.
    let mut exact_line = vec![b'0'; MAX_CHUNK_LINE_BYTES - 1];
    exact_line.push(b'5');
    exact_line.extend_from_slice(b"\r\n");
    let parsed = parse_chunk_size(&exact_line)
      .expect("272-byte zero-padded chunk size must succeed")
      .expect("complete");
    assert_eq!(parsed.size(), 5);
    assert_eq!(parsed.consumed(), MAX_CHUNK_LINE_BYTES + 2);

    let mut wire =
      b"POST /pad HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&exact_line);
    wire.extend_from_slice(b"hello\r\n0\r\n\r\n");
    let mut server = Connection::<Server, General>::new();
    let mut got = Vec::new();
    let mut done = false;
    {
      let mut items = server.handle(&wire);
      while let Some(item) = items.next().expect("decode 272-byte size line") {
        match item {
          Item::Head { .. } => {}
          Item::BodyChunk { data, .. } => got.extend_from_slice(data),
          Item::ExchangeComplete { .. } => done = true,
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert_eq!(got, b"hello");
    assert!(done);

    // Over cap: 272 zeros + '5' = 273 bytes before CRLF -> rejected at byte 272.
    let mut over_line = vec![b'0'; MAX_CHUNK_LINE_BYTES];
    over_line.push(b'5');
    over_line.extend_from_slice(b"\r\n");
    assert!(matches!(
      parse_chunk_size(&over_line),
      Err(H1Error::Malformed(detail)) if detail.at() == MAX_CHUNK_LINE_BYTES
    ));

    let mut bad_wire =
      b"POST /pad-over HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
        .to_vec();
    bad_wire.extend_from_slice(&over_line);
    let mut server = Connection::<Server, General>::new();
    {
      let mut items = server.handle(&bad_wire);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      let err = items
        .next()
        .expect_err("273-byte chunk size line must fail");
      assert!(matches!(
        err,
        Error::Protocol(H1Error::Malformed(detail)) if detail.at() == MAX_CHUNK_LINE_BYTES
      ));
      assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
    }
    assert_eq!(server.transport(), Transport::Failed);
  }
}

#[test]
fn higher_http1_minor_versions_use_http11_semantics_and_other_majors_latch_505() {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  // 1. HTTP/1.2 through HTTP/1.9 enforce mandatory Host, persist by default, and allow chunked.
  for minor in b'2'..=b'9' {
    let minor_ch = char::from(minor);

    // Missing Host is rejected as an HTTP/1.1 request violation.
    let no_host = format!("GET /no-host HTTP/1.{minor_ch}\r\n\r\n");
    let mut server = Connection::<Server, General>::new();
    let err = server
      .handle(no_host.as_bytes())
      .next()
      .expect_err("HTTP/1.x (x>=2) must require Host");
    assert!(matches!(
      err,
      Error::Protocol(H1Error::Malformed(detail))
        if detail.what() == "HTTP/1.1 request has no Host field"
    ));
    assert!(matches!(
      parse_request_head_into(no_host.as_bytes(), &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.what() == "HTTP/1.1 request has no Host field"
    ));

    // Chunked request + chunked response + keep-alive reuse all follow HTTP/1.1 semantics.
    let pipelined = format!(
      "POST /c1 HTTP/1.{minor_ch}\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
       2\r\nok\r\n0\r\n\r\n\
       GET /c2 HTTP/1.{minor_ch}\r\nHost: example.com\r\n\r\n"
    );
    let mut server = Connection::<Server, General>::new();
    let mut body = Vec::new();
    let (id1, consumed1) = {
      let mut items = server.handle(pipelined.as_bytes());
      let id1 = match items.next().expect("req 1").expect("head 1") {
        Item::Head {
          exchange,
          line: StartLine::Request(rl),
          ..
        } => {
          assert_eq!(rl.version, Version::Http11);
          exchange
        }
        other => panic!("expected Head, got {other:?}"),
      };
      while let Some(item) = items.next().expect("body 1") {
        match item {
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { exchange } => assert_eq!(exchange, id1),
          other => panic!("unexpected item: {other:?}"),
        }
      }
      (id1, items.consumed())
    };
    assert_eq!(body, b"ok");
    assert_eq!(server.transport(), Transport::Live);

    // Chunked response is accepted because Exchange::version normalized to Http11.
    let mut out = [0u8; 256];
    let te_chunked: &[(&str, &[u8])] = &[("Transfer-Encoding", b"chunked")];
    server
      .send_response(200, b"OK", te_chunked, BodyPlan::Chunked, &mut out)
      .expect("chunked response to HTTP/1.2..1.9");
    server
      .finish_body(NO_TRAILERS, &mut out)
      .expect("finish chunked response");
    assert_eq!(server.transport(), Transport::Live);

    let mut items = server.handle(&pipelined.as_bytes()[consumed1..]);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head {
        exchange,
        line: StartLine::Request(rl),
        ..
      })) if exchange > id1
        && rl.version == Version::Http11
        && rl.target == Target::Origin { path_and_query: "/c2" }
    ));
  }

  // 2. HTTP/0.9, HTTP/2.0, HTTP/9.9, and HTTP/2 client connection preface latch 505.
  let unsupported_requests: &[&[u8]] = &[
    b"GET / HTTP/0.9\r\nHost: example.com\r\n\r\n",
    b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
    b"GET / HTTP/9.9\r\nHost: example.com\r\n\r\n",
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
  ];
  for &wire in unsupported_requests {
    assert_server_rejects_head(
      wire,
      &H1Error::VersionNotSupported,
      SuggestedStatus::VersionNotSupported,
    );
  }

  // 3. Unsupported versions on responses also fail with VersionNotSupported and latch.
  let host: &[(&str, &[u8])] = &[("Host", b"example.com")];
  for resp in [
    b"HTTP/0.9 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
    b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
  ] {
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client, "/", host);
    let err = client
      .handle(resp)
      .next()
      .expect_err("unsupported response version must fail");
    assert_eq!(err, Error::Protocol(H1Error::VersionNotSupported));
    assert_eq!(
      err.suggested_status(),
      Some(SuggestedStatus::VersionNotSupported)
    );
    assert_eq!(client.transport(), Transport::Failed);
  }
}

#[test]
fn host_requirements_delimiters_and_strict_target_method_pairing() {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  // 1. Absolute-form HTTP/1.1 requests still require a Host header.
  for wire in [
    b"GET http://example.com/ HTTP/1.1\r\n\r\n".as_slice(),
    b"GET https://example.com/path?q=1 HTTP/1.1\r\n\r\n".as_slice(),
  ] {
    let mut server = Connection::<Server, General>::new();
    let err = server
      .handle(wire)
      .next()
      .expect_err("absolute-form HTTP/1.1 without Host must fail");
    assert!(matches!(
      err,
      Error::Protocol(H1Error::Malformed(detail))
        if detail.what() == "HTTP/1.1 request has no Host field"
    ));
    assert!(matches!(
      parse_request_head_into(wire, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.what() == "HTTP/1.1 request has no Host field"
    ));
  }

  let valid_abs = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
  let parsed = parse_request_head_into(valid_abs, &mut slots, ParseOptions::strict())
    .expect("absolute-form with Host")
    .expect("complete");
  assert_eq!(
    parsed.request_line().target,
    Target::Absolute {
      uri: "http://example.com/"
    }
  );

  // 2. Host values containing '/', '?', or '#' are rejected on both HTTP/1.1 and HTTP/1.0.
  for wire in [
    b"GET / HTTP/1.1\r\nHost: example.com/path\r\n\r\n".as_slice(),
    b"GET / HTTP/1.1\r\nHost: example.com?query\r\n\r\n".as_slice(),
    b"GET / HTTP/1.1\r\nHost: example.com#frag\r\n\r\n".as_slice(),
    b"GET / HTTP/1.0\r\nHost: example.com/path\r\n\r\n".as_slice(),
  ] {
    let mut server = Connection::<Server, General>::new();
    let err = server
      .handle(wire)
      .next()
      .expect_err("Host with delimiter must fail");
    assert!(matches!(
      err,
      Error::Protocol(H1Error::Malformed(detail)) if detail.what() == "invalid Host field value"
    ));
    assert!(matches!(
      parse_request_head_into(wire, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.what() == "invalid Host field value"
    ));
  }

  // 3. Authority-form is exclusive to case-sensitive CONNECT; asterisk-form to OPTIONS.
  let pairing_rejects: &[(&[u8], &str)] = &[
    (
      b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
      "authority-form request-target from a method other than CONNECT",
    ),
    (
      b"connect example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
      "authority-form request-target from a method other than CONNECT",
    ),
    (
      b"CONNECT /tunnel HTTP/1.1\r\nHost: example.com\r\n\r\n",
      "CONNECT request-target is not in the authority-form",
    ),
    (
      b"CONNECT http://example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
      "CONNECT request-target is not in the authority-form",
    ),
    (
      b"CONNECT * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      "CONNECT request-target is not in the authority-form",
    ),
    (
      b"GET * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      "asterisk-form request-target from a method other than OPTIONS",
    ),
    (
      b"options * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      "asterisk-form request-target from a method other than OPTIONS",
    ),
  ];
  for &(wire, what) in pairing_rejects {
    assert!(matches!(
      parse_request_head_into(wire, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail)) if detail.what() == what
    ));
    let mut server = Connection::<Server, General>::new();
    let err = server.handle(wire).next().expect_err("pairing mismatch");
    assert!(matches!(
      err,
      Error::Protocol(H1Error::Malformed(detail)) if detail.what() == what
    ));
  }

  // 4. CONNECT requires a valid TCP port in 1..=65535.
  for bad_connect in [
    b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
    b"CONNECT example.com: HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
    b"CONNECT example.com:0 HTTP/1.1\r\nHost: example.com:0\r\n\r\n".as_slice(),
    b"CONNECT example.com:65536 HTTP/1.1\r\nHost: example.com:65536\r\n\r\n".as_slice(),
  ] {
    assert!(matches!(
      parse_request_head_into(bad_connect, &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(_))
    ));
    let mut tunnel = Connection::<Server, Tunnel>::new();
    assert!(matches!(
      tunnel.handle_request(bad_connect),
      Err(Error::Protocol(H1Error::Malformed(_)))
    ));
  }

  for valid_connect in [
    b"CONNECT example.com:1 HTTP/1.1\r\nHost: example.com:1\r\n\r\n".as_slice(),
    b"CONNECT example.com:65535 HTTP/1.1\r\nHost: example.com:65535\r\n\r\n".as_slice(),
  ] {
    assert!(
      parse_request_head_into(valid_connect, &mut slots, ParseOptions::strict())
        .expect("valid CONNECT port")
        .is_some()
    );
    let mut tunnel = Connection::<Server, Tunnel>::new();
    assert!(matches!(
      tunnel.handle_request(valid_connect),
      Ok(ServerTunnelRequest::Connect { .. })
    ));
  }
}

#[test]
fn bodiless_responses_ignore_framing_fields_and_reject_smuggled_trailing_response() {
  const SMUGGLED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let host: &[(&str, &[u8])] = &[("Host", b"example.com")];
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  // 1. 1xx interim carrying Content-Length is bodiless; the following 200 is the final response.
  {
    let wire = b"HTTP/1.1 103 Early Hints\r\nContent-Length: 38\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let parsed = parse_response_head_into(wire, &mut slots, ParseOptions::strict())
      .expect("103 head")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::None);

    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client, "/hints", host);
    let mut body = Vec::new();
    let mut saw_103 = false;
    let mut saw_200 = false;
    let mut completed = false;
    {
      let mut items = client.handle(wire);
      while let Some(item) = items.next().expect("103 + 200") {
        match item {
          Item::Head {
            line: StartLine::Status(sl),
            interim,
            ..
          } if sl.code == 103 && interim => saw_103 = true,
          Item::Head {
            line: StartLine::Status(sl),
            interim,
            ..
          } if sl.code == 200 && !interim => saw_200 = true,
          Item::BodyChunk { data, .. } => body.extend_from_slice(data),
          Item::ExchangeComplete { .. } => completed = true,
          other => panic!("unexpected item: {other:?}"),
        }
      }
    }
    assert!(saw_103 && saw_200 && completed);
    assert_eq!(body, b"ok");
    assert_eq!(client.transport(), Transport::Live);
  }

  // 2. 204, 304, and HEAD responses carrying CL or TE followed by a smuggled response immediately
  //    reject the trailing bytes and latch the client connection non-reusable.
  let bodiless_cases: &[(&str, ResponseContext, &[u8], u16)] = &[
    (
      "GET",
      ResponseContext::Ordinary,
      b"HTTP/1.1 204 No Content\r\nContent-Length: 38\r\n\r\n",
      204,
    ),
    (
      "GET",
      ResponseContext::Ordinary,
      b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
      204,
    ),
    (
      "GET",
      ResponseContext::Ordinary,
      b"HTTP/1.1 304 Not Modified\r\nContent-Length: 38\r\n\r\n",
      304,
    ),
    (
      "GET",
      ResponseContext::Ordinary,
      b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
      304,
    ),
    (
      "HEAD",
      ResponseContext::Head,
      b"HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n",
      200,
    ),
    (
      "HEAD",
      ResponseContext::Head,
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
      200,
    ),
  ];

  for &(method, context, head_bytes, expected_code) in bodiless_cases {
    let mut wire = head_bytes.to_vec();
    wire.extend_from_slice(SMUGGLED);

    let opts = ParseOptions::strict().with_response_context(context);
    let parsed = parse_response_head_into(&wire, &mut slots, opts)
      .expect("stateless bodiless response")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::None);
    assert_eq!(parsed.consumed(), head_bytes.len());

    let mut client = Connection::<Client, General>::new();
    let mut out = [0u8; 256];
    let target = Target::Origin {
      path_and_query: "/",
    };
    client
      .open_request(method, &target, host, BodyPlan::None, &mut out)
      .expect("open request");

    {
      let mut items = client.handle(&wire);
      match items.next().expect("head").expect("item") {
        Item::Head {
          line: StartLine::Status(sl),
          interim,
          ..
        } => {
          assert_eq!(sl.code, expected_code);
          assert!(!interim);
        }
        other => panic!("expected final Head, got {other:?}"),
      }
      assert!(
        matches!(items.next(), Ok(Some(Item::ExchangeComplete { .. }))),
        "bodiless response must complete with zero body chunks"
      );
      let err = items
        .next()
        .expect_err("smuggled second response behind bodiless head must be rejected");
      assert_eq!(
        err,
        Error::Protocol(H1Error::Framing(
          "response bytes with no outstanding request"
        ))
      );
    }
    assert_eq!(client.transport(), Transport::Failed);
    assert!(!client.wants_read());
    assert!(matches!(
      client.open_request("GET", &target, host, BodyPlan::None, &mut out),
      Err(Error::InvalidState(_))
    ));
  }

  // 3. 2xx to CONNECT ignores Content-Length / Transfer-Encoding and passes trailing bytes verbatim.
  for head_bytes in [
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 38\r\n\r\n".as_slice(),
    b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
  ] {
    let mut wire = head_bytes.to_vec();
    wire.extend_from_slice(b"tunnel-payload");

    let opts = ParseOptions::strict().with_response_context(ResponseContext::Connect);
    let parsed = parse_response_head_into(&wire, &mut slots, opts)
      .expect("CONNECT 200")
      .expect("complete");
    assert_eq!(parsed.framing(), BodyFraming::None);

    let mut client = Connection::<Client, Tunnel>::new();
    let mut out = [0u8; 256];
    let connect_headers: &[(&str, &[u8])] = &[("Host", b"example.com:443")];
    client
      .open_connect("example.com:443", connect_headers, &mut out)
      .expect("open CONNECT");
    match client.handle_response(&wire).expect("CONNECT 200 tunnel") {
      ClientTunnelOutcome::Tunneled { leftover, .. } => assert_eq!(leftover, b"tunnel-payload"),
      other => panic!("expected Tunneled, got {other:?}"),
    }
    assert_eq!(client.transport(), Transport::HandedOver);
  }
}

#[test]
fn authority_form_hostnames_over_64_bytes_parse_without_scheme_misclassification() {
  let single_label_70 = format!("{}:443", "a".repeat(70));
  let multi_label_112 = format!(
    "{}.{}.service.example.com:8443",
    "a".repeat(45),
    "b".repeat(45)
  );
  assert!(single_label_70.len() > 64);
  assert!(multi_label_112.len() > 64);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  for host_port in [single_label_70, multi_label_112] {
    let wire = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n\r\n");

    // 1. Stateless request-head parser classifies it as Target::Authority cleanly.
    let parsed = parse_request_head_into(wire.as_bytes(), &mut slots, ParseOptions::strict())
      .expect("long authority-form CONNECT must parse")
      .expect("complete");
    assert_eq!(parsed.request_line().method, "CONNECT");
    assert_eq!(
      parsed.request_line().target,
      Target::Authority {
        host_port: host_port.as_str()
      }
    );
    assert_eq!(parsed.framing(), BodyFraming::None);

    // 2. Tunnel server classifies it as ServerTunnelRequest::Connect with exact host_port.
    let mut srv = Connection::<Server, Tunnel>::new();
    match srv
      .handle_request(wire.as_bytes())
      .expect("tunnel server CONNECT")
    {
      ServerTunnelRequest::Connect { request, .. } => {
        assert_eq!(
          request.target,
          Target::Authority {
            host_port: host_port.as_str()
          }
        );
      }
      other => panic!("expected ServerTunnelRequest::Connect, got {other:?}"),
    }

    // 3. Tunnel client encodes it via open_connect and round-trips into a tunnel server.
    let mut cli = Connection::<Client, Tunnel>::new();
    let mut out = [0u8; 512];
    let headers: &[(&str, &str)] = &[("Host", host_port.as_str())];
    let n = cli
      .open_connect(&host_port, headers, &mut out)
      .expect("open_connect with >64-byte host");
    let mut rt_srv = Connection::<Server, Tunnel>::new();
    assert!(matches!(
      rt_srv.handle_request(&out[..n]),
      Ok(ServerTunnelRequest::Connect { request, .. })
        if request.target == Target::Authority { host_port: host_port.as_str() }
    ));

    // 4. Non-CONNECT with the same >64-byte authority fails for method pairing, not scheme length.
    let bad_method = format!("GET {host_port} HTTP/1.1\r\nHost: {host_port}\r\n\r\n");
    assert!(matches!(
      parse_request_head_into(bad_method.as_bytes(), &mut slots, ParseOptions::strict()),
      Err(H1Error::Malformed(detail))
        if detail.what() == "authority-form request-target from a method other than CONNECT"
    ));
  }
}
