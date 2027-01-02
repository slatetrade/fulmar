//! Integration tests for HTTP/1.1 start-line wire parsing and encoding edges
//! across `Connection` and stateless head parsing.

use h1_proto::{
  BodyFraming, BodyPlan, Client, Connection, Error, General, H1Error, HeaderSlots, Item,
  MAX_HEAD_BYTES, MAX_HEADERS, ParseOptions, Server, StartLine, SuggestedStatus, Target, Transport,
  Version, parse_request_head_into, parse_response_head_into,
};

const EMPTY_FIELDS: &[(&str, &[u8])] = &[];
const HOST_ONLY: &[(&str, &[u8])] = &[("Host", b"example.com")];
const CL_ZERO: &[(&str, &[u8])] = &[("Content-Length", b"0")];

fn open_client_get(conn: &mut Connection<Client, General>) {
  let mut out = [0u8; 256];
  let written = conn
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/",
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut out,
    )
    .expect("opening GET request must succeed");
  assert!(written > 0);
}

fn assert_server_rejects_malformed(wire: &[u8]) {
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(wire);
  let err = items
    .next()
    .expect_err("malformed request-line must fail on Connection<Server, General>");
  assert!(
    matches!(err, Error::Protocol(H1Error::Malformed(_))),
    "expected H1Error::Malformed, got {err:?} for {wire:?}"
  );
  assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
  assert_eq!(items.consumed(), 0);
  drop(items);
  assert_eq!(conn.transport(), Transport::Failed);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let stateless = parse_request_head_into(wire, &mut slots, ParseOptions::strict());
  assert!(
    matches!(stateless, Err(H1Error::Malformed(_))),
    "expected stateless H1Error::Malformed, got {stateless:?} for {wire:?}"
  );
  assert!(slots.is_empty());
}

fn assert_client_rejects_malformed(wire: &[u8]) {
  let mut conn = Connection::<Client, General>::new();
  open_client_get(&mut conn);
  let mut items = conn.handle(wire);
  let err = items
    .next()
    .expect_err("malformed status-line must fail on Connection<Client, General>");
  assert!(
    matches!(err, Error::Protocol(H1Error::Malformed(_))),
    "expected H1Error::Malformed, got {err:?} for {wire:?}"
  );
  assert_eq!(err.suggested_status(), Some(SuggestedStatus::BadRequest));
  assert_eq!(items.consumed(), 0);
  drop(items);
  assert_eq!(conn.transport(), Transport::Failed);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let stateless = parse_response_head_into(wire, &mut slots, ParseOptions::strict());
  assert!(
    matches!(stateless, Err(H1Error::Malformed(_))),
    "expected stateless H1Error::Malformed, got {stateless:?} for {wire:?}"
  );
  assert!(slots.is_empty());
}

#[test]
fn extension_methods_and_counted_patch_or_query_bodies_parse_on_the_wire() {
  for method in [
    "REPORT", "PURGE", "SEARCH", "LINK", "UNLINK", "SOURCE", "QUERY",
  ] {
    let wire = format!("{method} /resource HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(wire.as_bytes());
    match items.next().expect("extension method must parse") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, method);
        assert_eq!(
          req.target,
          Target::Origin {
            path_and_query: "/resource"
          }
        );
        assert_eq!(req.version, Version::Http11);
      }
      other => panic!("expected request head for {method}, got {other:?}"),
    }
    assert!(matches!(
      items.next().expect("completion"),
      Some(Item::ExchangeComplete { .. })
    ));
    assert_eq!(items.consumed(), wire.len());
    drop(items);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire.as_bytes(), &mut slots, ParseOptions::strict())
      .expect("stateless extension method must parse")
      .expect("head is complete");
    assert_eq!(parsed.request_line().method, method);
    assert_eq!(parsed.framing(), BodyFraming::None);
  }

  for method in ["PATCH", "QUERY"] {
    let body = b"{\"op\":\"replace\"}";
    let mut wire = format!(
      "{method} /items/1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    let first_len = wire.len();
    wire.extend_from_slice(b"GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(&wire);
    let first_exchange = match items.next().expect("first head") {
      Some(Item::Head {
        exchange,
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, method);
        exchange
      }
      other => panic!("expected head for {method}, got {other:?}"),
    };
    let mut received = Vec::new();
    let mut completed = false;
    while let Some(item) = items.next().expect("first body pump") {
      match item {
        Item::BodyChunk { exchange, data } => {
          assert_eq!(exchange, first_exchange);
          received.extend_from_slice(data);
        }
        Item::ExchangeComplete { exchange } => {
          assert_eq!(exchange, first_exchange);
          completed = true;
        }
        other => panic!("unexpected item for {method}: {other:?}"),
      }
    }
    assert!(completed);
    assert_eq!(received, body);
    assert_eq!(items.consumed(), first_len);
    drop(items);

    let mut resp = [0u8; 256];
    conn
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut resp)
      .expect("response re-arms keep-alive");

    let mut next_items = conn.handle(&wire[first_len..]);
    match next_items.next().expect("follow-up head") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, "GET");
        assert_eq!(
          req.target,
          Target::Origin {
            path_and_query: "/after"
          }
        );
      }
      other => panic!("expected follow-up GET after {method}, got {other:?}"),
    }
  }
}

#[test]
fn request_method_casing_is_preserved_verbatim_on_the_wire() {
  for method in ["get", "PoSt", "Head"] {
    let wire = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(wire.as_bytes());
    match items.next().expect("case-sensitive method must parse") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, method);
        assert_ne!(req.method, method.to_ascii_uppercase());
      }
      other => panic!("expected request head for {method:?}, got {other:?}"),
    }
    drop(items);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire.as_bytes(), &mut slots, ParseOptions::strict())
      .expect("stateless parse")
      .expect("complete head");
    assert_eq!(parsed.request_line().method, method);
  }
}

#[test]
fn request_line_rejects_lf_and_bare_cr_delimiters_and_leading_bare_lf() {
  let cases: &[&[u8]] = &[
    // LF used as request-line field delimiter.
    b"GET\n/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET /\nHTTP/1.1\r\nHost: example.com\r\n\r\n",
    // Leading bare-LF empty lines before request-line.
    b"\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"\n\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    // Bare CR used as request-line field delimiter or terminator.
    b"GET\r/\rHTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET\r/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET /\rHTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET / HTTP/1.1\rHost: example.com\r\n\r\n",
  ];
  for &wire in cases {
    assert_server_rejects_malformed(wire);
  }
}

#[test]
fn leading_empty_crlf_boundary_is_four_and_zero_when_strictly_capped() {
  let base = b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n";

  for count in 0..=4usize {
    let mut wire = Vec::with_capacity(count * 2 + base.len());
    for _ in 0..count {
      wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(base);

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(&wire);
    match items.next().expect("up to 4 leading CRLFs must parse") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => assert_eq!(req.method, "GET"),
      other => panic!("expected head for {count} leading CRLFs, got {other:?}"),
    }
    assert!(matches!(
      items.next().expect("complete"),
      Some(Item::ExchangeComplete { .. })
    ));
    assert_eq!(items.consumed(), wire.len());
    drop(items);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(&wire, &mut slots, ParseOptions::strict())
      .expect("stateless accepts up to 4 leading CRLFs")
      .expect("complete head");
    assert_eq!(parsed.consumed(), wire.len());
  }

  let mut five = b"\r\n\r\n\r\n\r\n\r\n".to_vec();
  five.extend_from_slice(base);
  assert_server_rejects_malformed(&five);

  let mut one = b"\r\n".to_vec();
  one.extend_from_slice(base);
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let err = parse_request_head_into(
    &one,
    &mut slots,
    ParseOptions::strict().with_leading_empty_lines(0),
  )
  .expect_err("leading_empty_lines(0) must reject a single leading CRLF");
  assert!(matches!(err, H1Error::Malformed(_)));
  assert!(slots.is_empty());
}

#[test]
fn leading_empty_crlfs_between_post_body_and_next_request_are_skipped_within_bound() {
  let post = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
  let next_req = b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";

  for count in [1usize, 4] {
    let mut wire = post.to_vec();
    for _ in 0..count {
      wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(next_req);

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(&wire);
    assert!(matches!(
      items.next().expect("head 1"),
      Some(Item::Head { .. })
    ));
    let mut body = Vec::new();
    while let Some(item) = items.next().expect("body 1") {
      match item {
        Item::BodyChunk { data, .. } => body.extend_from_slice(data),
        Item::ExchangeComplete { .. } => break,
        other => panic!("unexpected item in POST: {other:?}"),
      }
    }
    assert_eq!(body, b"hello");
    let first_consumed = items.consumed();
    assert_eq!(first_consumed, post.len());
    drop(items);

    let mut resp = [0u8; 256];
    conn
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut resp)
      .expect("send first response");

    let rem = &wire[first_consumed..];
    let mut items2 = conn.handle(rem);
    match items2.next().expect("second head after trailing CRLFs") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, "GET");
        assert_eq!(
          req.target,
          Target::Origin {
            path_and_query: "/second"
          }
        );
      }
      other => panic!("expected second GET after {count} CRLFs, got {other:?}"),
    }
    assert!(matches!(
      items2.next().expect("second complete"),
      Some(Item::ExchangeComplete { .. })
    ));
    assert_eq!(items2.consumed(), rem.len());
  }

  let mut too_many = post.to_vec();
  too_many.extend_from_slice(b"\r\n\r\n\r\n\r\n\r\n");
  too_many.extend_from_slice(next_req);

  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(&too_many);
  while items.next().expect("first exchange ok").is_some() {}
  let first_consumed = items.consumed();
  drop(items);

  let mut resp = [0u8; 256];
  conn
    .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut resp)
    .expect("send first response");

  let mut items2 = conn.handle(&too_many[first_consumed..]);
  let err = items2
    .next()
    .expect_err("5 leading CRLFs between exchanges must fail");
  assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
}

#[test]
fn origin_form_dot_segments_are_preserved_verbatim() {
  for path in ["/./", "/../", "/..a", "/./a/../b/."] {
    let wire = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(wire.as_bytes());
    match items.next().expect("dot-segment path must parse") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(
          req.target,
          Target::Origin {
            path_and_query: path
          }
        );
      }
      other => panic!("expected head for {path}, got {other:?}"),
    }
    drop(items);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_request_head_into(wire.as_bytes(), &mut slots, ParseOptions::strict())
      .expect("stateless dot-segment parse")
      .expect("complete head");
    assert_eq!(
      parsed.request_line().target,
      Target::Origin {
        path_and_query: path
      }
    );
  }
}

#[test]
fn request_target_rejects_double_at_authority_disallowed_delimiters_brackets_and_controls() {
  // Double '@' in absolute-form authority userinfo.
  assert_server_rejects_malformed(
    b"GET http://a:b@@hostname:443/ HTTP/1.1\r\nHost: hostname:443\r\n\r\n",
  );
  assert_server_rejects_malformed(
    b"GET http://user@@example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n",
  );

  // Disallowed printable ASCII delimiters in origin-form path and query.
  for bad in [b'"', b'{', b'}', b'`', b'^', b'|', b'[', b']'] {
    let mut in_path = b"GET /a".to_vec();
    in_path.push(bad);
    in_path.extend_from_slice(b"b HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_server_rejects_malformed(&in_path);

    let mut in_query = b"GET /?k=".to_vec();
    in_query.push(bad);
    in_query.extend_from_slice(b" HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_server_rejects_malformed(&in_query);
  }

  // NUL, HTAB, form-feed, all other CTLs (0x00..=0x1F), and DEL (0x7F) in target.
  for bad in (0x00u8..=0x1Fu8).chain(core::iter::once(0x7Fu8)) {
    let mut in_path = b"GET /a".to_vec();
    in_path.push(bad);
    in_path.extend_from_slice(b"b HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_server_rejects_malformed(&in_path);
  }

  for bad in [b'\t', 0x0Cu8] {
    let mut in_query = b"GET /?x=a".to_vec();
    in_query.push(bad);
    in_query.extend_from_slice(b"b HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_server_rejects_malformed(&in_query);
  }
}

#[test]
fn signed_digits_in_http_version_are_rejected_on_requests_and_responses() {
  for ver in ["HTTP/+1.1", "HTTP/1.-1", "HTTP/-1.1", "HTTP/1.+1"] {
    let req = format!("GET / {ver}\r\nHost: example.com\r\n\r\n");
    assert_server_rejects_malformed(req.as_bytes());

    let resp = format!("{ver} 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_client_rejects_malformed(resp.as_bytes());
  }
}

#[test]
fn partial_invalid_initial_request_and_response_bytes_defer_until_crlf_or_head_cap() {
  let req_prefixes: &[&[u8]] = &[b"\x00", b" GET /", b"\x16\x03\x01\x00\x05", b"GET / HTTX"];
  for &prefix in req_prefixes {
    // Without a CRLF and below MAX_HEAD_BYTES, framing awaits line end without consuming.
    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(prefix);
    assert!(items.next().expect("partial request waits").is_none());
    assert_eq!(items.consumed(), 0);
    drop(items);
    assert_eq!(conn.transport(), Transport::Live);

    // Once CRLFCRLF completes the head, validation immediately rejects without consuming.
    let mut terminated = prefix.to_vec();
    terminated.extend_from_slice(b"\r\n\r\n");
    let mut items2 = conn.handle(&terminated);
    let err = items2
      .next()
      .expect_err("completed invalid prefix must fail");
    assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
    assert_eq!(items2.consumed(), 0);

    // Reaching MAX_HEAD_BYTES without any CRLF fails with RequestLineTooLong (414).
    let mut capped = prefix.to_vec();
    capped.resize(MAX_HEAD_BYTES, b'x');
    let mut conn_cap = Connection::<Server, General>::new();
    let mut items_cap = conn_cap.handle(&capped);
    let cap_err = items_cap
      .next()
      .expect_err("unterminated garbage at MAX_HEAD_BYTES must fail");
    assert!(matches!(
      cap_err,
      Error::Protocol(H1Error::RequestLineTooLong(MAX_HEAD_BYTES))
    ));
    assert_eq!(
      cap_err.suggested_status(),
      Some(SuggestedStatus::UriTooLong)
    );
  }

  let resp_prefixes: &[&[u8]] = &[b"\x00", b" HTTP/1.1", b"\x16\x03\x03\x00\x05"];
  for &prefix in resp_prefixes {
    let mut conn = Connection::<Client, General>::new();
    open_client_get(&mut conn);
    let mut items = conn.handle(prefix);
    assert!(items.next().expect("partial response waits").is_none());
    assert_eq!(items.consumed(), 0);
    drop(items);
    assert_eq!(conn.transport(), Transport::Live);

    let mut terminated = prefix.to_vec();
    terminated.extend_from_slice(b"\r\n\r\n");
    let mut items2 = conn.handle(&terminated);
    let err = items2
      .next()
      .expect_err("completed invalid response prefix must fail");
    assert!(matches!(err, Error::Protocol(H1Error::Malformed(_))));
    assert_eq!(items2.consumed(), 0);

    let mut capped = prefix.to_vec();
    capped.resize(MAX_HEAD_BYTES, b'x');
    let mut conn_cap = Connection::<Client, General>::new();
    open_client_get(&mut conn_cap);
    let mut items_cap = conn_cap.handle(&capped);
    let cap_err = items_cap
      .next()
      .expect_err("unterminated response garbage at MAX_HEAD_BYTES must fail");
    assert!(matches!(
      cap_err,
      Error::Protocol(H1Error::RequestLineTooLong(MAX_HEAD_BYTES))
    ));
  }
}

#[test]
fn response_status_line_rejects_bad_prefixes_versions_codes_and_delimiters() {
  let cases: &[&[u8]] = &[
    // Invalid HTTP-name protocol prefixes and non-HTTP bytes.
    b"HEAT/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTPER/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"NOTHTTP 200 OK\r\nContent-Length: 0\r\n\r\n",
    // Malformed HTTP-version syntax.
    b"HTTP/11.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/01.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.01 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.-1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.x 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1. 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"http/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    // Missing or non-3DIGIT status-code.
    b"HTTP/1.1\r\n\r\n",
    b"HTTP/1.1 \r\n\r\n",
    b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 20a OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 -20 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 -200 OK\r\nContent-Length: 0\r\n\r\n",
    // HTAB between HTTP-version and status-code (including preceded by bare CR).
    b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n",
    b"\rHTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n",
    // Bare CR as status-line delimiter, terminator, or double-CR.
    b"HTTP/1.1\r200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200\rOK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\rContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\r\nContent-Length: 0\r\n\r\n",
    // Bare LF line terminators and leading bare-LF empty lines.
    b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
    b"\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n",
  ];
  for &wire in cases {
    assert_client_rejects_malformed(wire);
  }
}

#[test]
fn response_reason_phrase_preserves_sp_htab_vchar_and_obs_text_verbatim() {
  let reasons: &[&[u8]] = &[
    b"OK",
    b" OK",
    b"  leading and trailing  ",
    b"\tO\tK \t",
    b"caf\xe9 \x80\xff",
  ];
  for &reason in reasons {
    let mut wire = b"HTTP/1.1 200 ".to_vec();
    wire.extend_from_slice(reason);
    wire.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");

    let mut conn = Connection::<Client, General>::new();
    open_client_get(&mut conn);
    let mut items = conn.handle(&wire);
    match items.next().expect("valid reason-phrase must parse") {
      Some(Item::Head {
        line: StartLine::Status(sl),
        ..
      }) => {
        assert_eq!(sl.code, 200);
        assert_eq!(sl.reason, reason);
      }
      other => panic!("expected status head for {reason:?}, got {other:?}"),
    }
    drop(items);

    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let parsed = parse_response_head_into(&wire, &mut slots, ParseOptions::strict())
      .expect("stateless reason-phrase parse")
      .expect("complete response head");
    assert_eq!(parsed.status_line().reason, reason);
  }
}

#[test]
fn inbound_and_outbound_reason_phrases_reject_all_non_htab_control_octets() {
  let forbidden_ctls = (0x00u8..=0x1Fu8)
    .filter(|&b| b != b'\t')
    .chain(core::iter::once(0x7Fu8));

  for ctl in forbidden_ctls {
    // Inbound check on Connection<Client, General> and stateless parser.
    let mut wire = b"HTTP/1.1 200 Bad".to_vec();
    wire.push(ctl);
    wire.extend_from_slice(b"Reason\r\nContent-Length: 0\r\n\r\n");
    assert_client_rejects_malformed(&wire);

    // Outbound check on Connection<Server, General>::send_response.
    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    while items.next().expect("request").is_some() {}
    drop(items);

    let reason = [b'O', ctl, b'K'];
    let mut out = [0u8; 256];
    let err = server
      .send_response(200, &reason, &CL_ZERO, BodyPlan::None, &mut out)
      .expect_err("outbound reason-phrase with CTL must be rejected");
    assert!(
      matches!(err, Error::Protocol(H1Error::Malformed(_))),
      "expected Malformed for outbound reason byte 0x{ctl:02x}, got {err:?}"
    );

    // Rejection happened before committing: a clean response still succeeds.
    let written = server
      .send_response(204, b"No Content", &EMPTY_FIELDS, BodyPlan::None, &mut out)
      .expect("clean response succeeds after rejected reason-phrase");
    assert!(written > 0);
  }
}
