//! Integration tests for HTTP/1.1 header-section syntax, limits, TE delivery,
//! and message framing edges across requests and responses.

use h1_proto::{
  BodyFraming, BodyPlan, Client, Connection, Error, General, H1Error, HeaderSlots, Item,
  MAX_HEADERS, ParseOptions, Server, StartLine, SuggestedStatus, Target, Transport,
  parse_request_head_into, parse_response_head_into,
};
use http_semantics::{
  forwarding::{MessageSide, is_connection_specific},
  grammar::{list_elements, token_list_contains},
};

const HOST_ONLY: &[(&str, &[u8])] = &[("Host", b"example.com")];
const CL_ZERO: &[(&str, &[u8])] = &[("Content-Length", b"0")];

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

fn assert_server_rejects_protocol(wire: &[u8]) -> H1Error {
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(wire);
  let err = items.next().expect_err("expected server protocol error");
  let proto = match err {
    Error::Protocol(p) => p,
    other => panic!("expected Error::Protocol, got {other:?} for {wire:?}"),
  };
  drop(items);
  assert_eq!(conn.transport(), Transport::Failed);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let stateless = parse_request_head_into(wire, &mut slots, ParseOptions::strict());
  assert!(
    stateless.is_err(),
    "stateless request parser must also reject {wire:?}"
  );
  assert!(slots.is_empty());
  proto
}

fn assert_client_rejects_protocol(wire: &[u8]) -> H1Error {
  let mut conn = Connection::<Client, General>::new();
  open_client_get(&mut conn);
  let mut items = conn.handle(wire);
  let err = items.next().expect_err("expected client protocol error");
  let proto = match err {
    Error::Protocol(p) => p,
    other => panic!("expected Error::Protocol, got {other:?} for {wire:?}"),
  };
  drop(items);
  assert_eq!(conn.transport(), Transport::Failed);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let stateless = parse_response_head_into(wire, &mut slots, ParseOptions::strict());
  assert!(
    stateless.is_err(),
    "stateless response parser must also reject {wire:?}"
  );
  assert!(slots.is_empty());
  proto
}

#[test]
fn tchar_punctuation_header_names_are_preserved_and_not_confused_with_connection() {
  let req = concat!(
    "GET / HTTP/1.1\r\n",
    "Host: example.com\r\n",
    "$Custom: dollar\r\n",
    ".leading-dot: dot\r\n",
    "_leading_under: under\r\n",
    "_onnection: close\r\n",
    "!#$%&'*+-.^_`|~: all-tchar\r\n",
    "\r\n",
  );
  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(req.as_bytes());
  match items.next().expect("valid tchar header names must parse") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("$Custom"), Some(b"dollar".as_slice()));
      assert_eq!(view.header(".leading-dot"), Some(b"dot".as_slice()));
      assert_eq!(view.header("_leading_under"), Some(b"under".as_slice()));
      assert_eq!(view.header("_onnection"), Some(b"close".as_slice()));
      assert_eq!(
        view.header("!#$%&'*+-.^_`|~"),
        Some(b"all-tchar".as_slice())
      );
    }
    other => panic!("expected request head, got {other:?}"),
  }
  assert!(matches!(
    items.next().expect("complete"),
    Some(Item::ExchangeComplete { .. })
  ));
  drop(items);

  // `_onnection: close` must NOT end persistence.
  let mut resp_buf = [0u8; 256];
  server
    .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut resp_buf)
    .expect("first response");
  assert_eq!(server.transport(), Transport::Live);

  let mut second = server.handle(b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n");
  assert!(matches!(
    second.next().expect("second persistent request"),
    Some(Item::Head { .. })
  ));

  // Mirror on response side: `_onnection: close` leaves client connection persistent.
  let resp = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Length: 0\r\n",
    "$Custom: dollar\r\n",
    ".leading-dot: dot\r\n",
    "_onnection: close\r\n",
    "\r\n",
  );
  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut c_items = client.handle(resp.as_bytes());
  match c_items.next().expect("response head") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("$Custom"), Some(b"dollar".as_slice()));
      assert_eq!(view.header(".leading-dot"), Some(b"dot".as_slice()));
      assert_eq!(view.header("_onnection"), Some(b"close".as_slice()));
    }
    other => panic!("expected response head, got {other:?}"),
  }
  assert!(matches!(
    c_items.next().expect("response complete"),
    Some(Item::ExchangeComplete { .. })
  ));
  drop(c_items);
  assert_eq!(client.transport(), Transport::Live);
  open_client_get(&mut client);
}

#[test]
fn empty_header_names_missing_colons_fold_before_colon_and_ws_before_first_field_fail_on_both_roles()
 {
  let req_cases: &[&[u8]] = &[
    b"GET / HTTP/1.1\r\nHost: example.com\r\n: val\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nNoColon\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nMalformedLine\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Name\r\n : value\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Name\r\n\t: value\r\n\r\n",
    b"GET / HTTP/1.1\r\n Host: example.com\r\n\r\n",
    b"GET / HTTP/1.1\r\n\tHost: example.com\r\n\r\n",
  ];
  for &wire in req_cases {
    let err = assert_server_rejects_protocol(wire);
    assert!(matches!(err, H1Error::Malformed(_)), "got {err:?}");
  }

  let resp_cases: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\n: val\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nNoColon\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nMalformedLine\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nX-Name\r\n : value\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nX-Name\r\n\t: value\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\n Content-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\n\tContent-Length: 0\r\n\r\n",
  ];
  for &wire in resp_cases {
    let err = assert_client_rejects_protocol(wire);
    assert!(matches!(err, H1Error::Malformed(_)), "got {err:?}");
  }
}

#[test]
fn bare_cr_and_bare_lf_in_headers_fail_on_both_requests_and_responses() {
  let req_cases: &[&[u8]] = &[
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-\rFoo: bar\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-\ralive\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\rX-B: 2\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\rGET / HTTP/1.1\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\nX-B: 2\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\n",
  ];
  for &wire in req_cases {
    let err = assert_server_rejects_protocol(wire);
    assert!(matches!(err, H1Error::Malformed(_)), "got {err:?}");
  }

  let resp_cases: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\nX-\rFoo: bar\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nConnection: keep-\ralive\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nX-A: 1\rX-B: 2\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\rbody",
    b"HTTP/1.1 200 OK\r\nX-A: 1\nX-B: 2\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n",
  ];
  for &wire in resp_cases {
    let err = assert_client_rejects_protocol(wire);
    assert!(matches!(err, H1Error::Malformed(_)), "got {err:?}");
  }
}

#[test]
fn non_htab_control_octets_in_header_values_including_set_cookie_fail_on_both_roles() {
  let forbidden_ctls = (0x00u8..=0x1Fu8)
    .filter(|&b| b != b'\t')
    .chain(core::iter::once(0x7Fu8));

  for ctl in forbidden_ctls {
    let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: a".to_vec();
    req.push(ctl);
    req.extend_from_slice(b"b\r\n\r\n");
    assert!(matches!(
      assert_server_rejects_protocol(&req),
      H1Error::Malformed(_)
    ));

    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Test: a".to_vec();
    resp.push(ctl);
    resp.extend_from_slice(b"b\r\n\r\n");
    assert!(matches!(
      assert_client_rejects_protocol(&resp),
      H1Error::Malformed(_)
    ));
  }

  // Strictly reject CTLs even inside Set-Cookie on both requests and responses.
  for ctl in [0x01u8, 0x02, 0x7F] {
    let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nSet-Cookie: sid=a".to_vec();
    req.push(ctl);
    req.extend_from_slice(b"b\r\n\r\n");
    assert!(matches!(
      assert_server_rejects_protocol(&req),
      H1Error::Malformed(_)
    ));

    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: sid=a".to_vec();
    resp.push(ctl);
    resp.extend_from_slice(b"b\r\n\r\n");
    assert!(matches!(
      assert_client_rejects_protocol(&resp),
      H1Error::Malformed(_)
    ));
  }
}

#[test]
fn header_count_limits_are_enforced_at_exact_boundary_on_requests_and_responses() {
  fn build_request_with_headers(count: usize) -> Vec<u8> {
    assert!(count >= 1);
    let mut out = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
    for i in 1..count {
      out.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
  }

  fn build_response_with_headers(count: usize) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..count {
      if i == 0 {
        out.extend_from_slice(b"Content-Length: 0\r\n");
      } else {
        out.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
      }
    }
    out.extend_from_slice(b"\r\n");
    out
  }

  // Exact MAX_HEADERS accepted on both roles.
  let req_at_cap = build_request_with_headers(MAX_HEADERS);
  let mut server = Connection::<Server, General>::new();
  let mut s_items = server.handle(&req_at_cap);
  match s_items.next().expect("MAX_HEADERS request accepted") {
    Some(Item::Head { view, .. }) => assert_eq!(view.field_count(), MAX_HEADERS),
    other => panic!("expected head, got {other:?}"),
  }
  drop(s_items);

  let resp_at_cap = build_response_with_headers(MAX_HEADERS);
  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut c_items = client.handle(&resp_at_cap);
  match c_items.next().expect("MAX_HEADERS response accepted") {
    Some(Item::Head { view, .. }) => assert_eq!(view.field_count(), MAX_HEADERS),
    other => panic!("expected response head, got {other:?}"),
  }
  drop(c_items);

  // MAX_HEADERS + 1 rejected with TooManyHeaders(MAX_HEADERS) on both roles.
  let req_over = build_request_with_headers(MAX_HEADERS + 1);
  let err_req = assert_server_rejects_protocol(&req_over);
  assert_eq!(err_req, H1Error::TooManyHeaders(MAX_HEADERS));
  assert_eq!(err_req.suggested_status(), SuggestedStatus::FieldsTooLarge);

  let resp_over = build_response_with_headers(MAX_HEADERS + 1);
  let err_resp = assert_client_rejects_protocol(&resp_over);
  assert_eq!(err_resp, H1Error::TooManyHeaders(MAX_HEADERS));
  assert_eq!(err_resp.suggested_status(), SuggestedStatus::FieldsTooLarge);

  // Custom stateless max_headers boundary on responses (0, 1, 2) and requests (1, 2).
  for cap in [0usize, 1, 2] {
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let ok_resp = build_response_with_headers(cap);
    let parsed = parse_response_head_into(
      &ok_resp,
      &mut slots,
      ParseOptions::strict().with_max_headers(cap),
    )
    .expect("response at custom cap must parse")
    .expect("complete response head");
    assert_eq!(parsed.header_count(), cap);

    let over_resp = build_response_with_headers(cap + 1);
    let err = parse_response_head_into(
      &over_resp,
      &mut slots,
      ParseOptions::strict().with_max_headers(cap),
    )
    .expect_err("response over custom cap must fail");
    assert_eq!(err, H1Error::TooManyHeaders(cap));
    assert!(slots.is_empty());
  }

  for cap in [1usize, 2] {
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let ok_req = build_request_with_headers(cap);
    let parsed = parse_request_head_into(
      &ok_req,
      &mut slots,
      ParseOptions::strict().with_max_headers(cap),
    )
    .expect("request at custom cap must parse")
    .expect("complete request head");
    assert_eq!(parsed.header_count(), cap);

    let over_req = build_request_with_headers(cap + 1);
    let err = parse_request_head_into(
      &over_req,
      &mut slots,
      ParseOptions::strict().with_max_headers(cap),
    )
    .expect_err("request over custom cap must fail");
    assert_eq!(err, H1Error::TooManyHeaders(cap));
    assert!(slots.is_empty());
  }
}

#[test]
fn te_trailers_round_trips_and_is_recognized_across_comma_and_repeated_lines() {
  let req_headers: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Connection", b"TE"),
    ("TE", b"trailers"),
  ];
  let mut wire = [0u8; 256];
  let mut client = Connection::<Client, General>::new();
  let written = client
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/stream",
      },
      &req_headers,
      BodyPlan::None,
      &mut wire,
    )
    .expect("client may send TE: trailers with Connection: TE");

  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(&wire[..written]);
  match items.next().expect("server parses TE: trailers") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("te"), Some(b"trailers".as_slice()));
      assert_eq!(view.header("connection"), Some(b"TE".as_slice()));
      assert!(!is_connection_specific(
        MessageSide::Request,
        "TE",
        b"trailers",
        view.header_all("connection"),
      ));
    }
    other => panic!("expected request head, got {other:?}"),
  }
  drop(items);

  // Comma-separated and repeated TE lines with mixed case vs non-trailers values.
  let has_trailers = |raw_req: &[u8]| -> bool {
    let mut s = Connection::<Server, General>::new();
    let mut it = s.handle(raw_req);
    let found = match it.next().expect("request parses") {
      Some(Item::Head { view, .. }) => view.header_all("te").any(|line| {
        token_list_contains(line, "trailers")
          && list_elements(line).any(|el| el.eq_ignore_ascii_case(b"trailers"))
      }),
      other => panic!("expected head, got {other:?}"),
    };
    found
  };

  assert!(has_trailers(
    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: TE\r\nTE: deflate, Trailers\r\n\r\n"
  ));
  assert!(has_trailers(
    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: TE\r\nTE: gzip\r\nTE: TRAILERS\r\n\r\n"
  ));
  assert!(!has_trailers(
    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: TE\r\nTE: gzip, deflate\r\n\r\n"
  ));
  assert!(!has_trailers(
    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: TE\r\nTE: trailers-extra\r\n\r\n"
  ));
  assert!(is_connection_specific(
    MessageSide::Request,
    "TE",
    b"gzip",
    core::iter::empty(),
  ));
  assert!(!is_connection_specific(
    MessageSide::Request,
    "TE",
    b"TrAiLeRs",
    core::iter::empty(),
  ));
}

#[test]
fn duplicate_and_comma_separated_identical_content_length_with_ows_collapse_on_both_roles() {
  let cl_headers = [
    "Content-Length: 5 ,5\r\n",
    "Content-Length: 5,\t5\r\n",
    "Content-Length: 5 \t, \t 5\r\n",
    "Content-Length: 5 ,5\r\nContent-Length: 5\r\n",
  ];

  for cl in cl_headers {
    // Request side with pipelined follower.
    let mut req_wire =
      format!("POST / HTTP/1.1\r\nHost: example.com\r\n{cl}\r\nhello").into_bytes();
    let first_len = req_wire.len();
    req_wire.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(&req_wire);
    assert!(matches!(
      items.next().expect("req head"),
      Some(Item::Head { .. })
    ));
    let mut body = Vec::new();
    while let Some(item) = items.next().expect("req body") {
      match item {
        Item::BodyChunk { data, .. } => body.extend_from_slice(data),
        Item::ExchangeComplete { .. } => break,
        other => panic!("unexpected req item: {other:?}"),
      }
    }
    assert_eq!(body, b"hello");
    assert_eq!(items.consumed(), first_len);
    drop(items);

    let mut out = [0u8; 256];
    server
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut out)
      .expect("re-arm");
    let mut next_items = server.handle(&req_wire[first_len..]);
    assert!(matches!(
      next_items.next().expect("follower head"),
      Some(Item::Head { .. })
    ));

    // Response side.
    let resp_wire = format!("HTTP/1.1 200 OK\r\n{cl}\r\nworld");
    let mut client = Connection::<Client, General>::new();
    open_client_get(&mut client);
    let mut c_items = client.handle(resp_wire.as_bytes());
    assert!(matches!(
      c_items.next().expect("resp head"),
      Some(Item::Head { .. })
    ));
    let mut rbody = Vec::new();
    while let Some(item) = c_items.next().expect("resp body") {
      match item {
        Item::BodyChunk { data, .. } => rbody.extend_from_slice(data),
        Item::ExchangeComplete { .. } => break,
        other => panic!("unexpected resp item: {other:?}"),
      }
    }
    assert_eq!(rbody, b"world");
    assert_eq!(c_items.consumed(), resp_wire.len());
  }
}

#[test]
fn conflicting_content_length_headers_on_204_and_304_are_ignored() {
  for status in ["204 No Content", "304 Not Modified"] {
    for cl in [
      "Content-Length: 5\r\nContent-Length: 10\r\n",
      "Content-Length: 5, 10\r\n",
    ] {
      let resp1 = format!("HTTP/1.1 {status}\r\n{cl}\r\n");
      let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

      let mut client = Connection::<Client, General>::new();
      open_client_get(&mut client);
      let mut items = client.handle(resp1.as_bytes());
      match items.next().expect("204/304 must ignore conflicting CL") {
        Some(Item::Head {
          line: StartLine::Status(sl),
          ..
        }) => assert!(sl.code == 204 || sl.code == 304),
        other => panic!("expected status head, got {other:?}"),
      }
      assert!(matches!(
        items.next().expect("bodiless complete"),
        Some(Item::ExchangeComplete { .. })
      ));
      assert_eq!(items.consumed(), resp1.len());
      drop(items);

      // Persistent connection stays usable for the next exchange.
      assert_eq!(client.transport(), Transport::Live);
      open_client_get(&mut client);
      let mut items2 = client.handle(resp2);
      assert!(matches!(
        items2.next().expect("second response"),
        Some(Item::Head { .. })
      ));

      let mut slots = HeaderSlots::<MAX_HEADERS>::new();
      let parsed = parse_response_head_into(resp1.as_bytes(), &mut slots, ParseOptions::strict())
        .expect("stateless 204/304 ignores conflicting CL")
        .expect("complete head");
      assert_eq!(parsed.framing(), BodyFraming::None);
    }
  }
}

#[test]
fn transfer_encoding_with_content_length_in_any_order_or_variant_is_rejected_on_both_roles() {
  let te_variants = [
    "Transfer-Encoding: \r\n",
    "Transfer-Encoding:\r\nTransfer-Encoding: \r\n",
    "Transfer-Encoding: identity\r\n",
  ];
  let cl_variants = ["Content-Length: 5\r\n", "Content-Length: abc\r\n"];

  for te in te_variants {
    for cl in cl_variants {
      for (first, second) in [(te, cl), (cl, te)] {
        let req = format!("POST / HTTP/1.1\r\nHost: example.com\r\n{first}{second}\r\n");
        let req_err = assert_server_rejects_protocol(req.as_bytes());
        assert!(matches!(req_err, H1Error::Framing(_)), "got {req_err:?}");
        assert_eq!(req_err.suggested_status(), SuggestedStatus::BadRequest);

        let resp = format!("HTTP/1.1 200 OK\r\n{first}{second}\r\n");
        let resp_err = assert_client_rejects_protocol(resp.as_bytes());
        assert!(matches!(resp_err, H1Error::Framing(_)), "got {resp_err:?}");
        assert_eq!(resp_err.suggested_status(), SuggestedStatus::BadRequest);
      }
    }
  }
}

#[test]
fn server_rejects_requests_whose_final_transfer_coding_is_not_chunked() {
  let te_headers = [
    "Transfer-Encoding: \r\n",
    "Transfer-Encoding: identity\r\n",
    "Transfer-Encoding: chunked, deflate\r\n",
    "Transfer-Encoding: chunked, gzip\r\n",
    "Transfer-Encoding: chunked, identity\r\n",
    "Transfer-Encoding: chunked, smooth\r\n",
    "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n",
    "Transfer-Encoding: chunked, chunked\r\n",
    "Transfer-Encoding: chunkedchunked\r\n",
  ];
  for te in te_headers {
    let req = format!("POST / HTTP/1.1\r\nHost: example.com\r\n{te}\r\n");
    let err = assert_server_rejects_protocol(req.as_bytes());
    assert!(
      matches!(err, H1Error::Framing(_)),
      "expected Framing 400 for {te:?}, got {err:?}"
    );
    assert_eq!(err.suggested_status(), SuggestedStatus::BadRequest);
  }
}

#[test]
fn http_10_transfer_encoding_with_or_without_content_length_is_rejected_on_both_roles() {
  let req = concat!(
    "POST / HTTP/1.0\r\n",
    "Host: example.com\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Content-Length: 5\r\n",
    "\r\n",
  );
  let req_err = assert_server_rejects_protocol(req.as_bytes());
  assert!(matches!(req_err, H1Error::Framing(_)));

  for resp in [
    "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
  ] {
    let resp_err = assert_client_rejects_protocol(resp.as_bytes());
    assert!(matches!(resp_err, H1Error::Framing(_)));
  }
}

#[test]
fn responses_without_te_or_cl_frame_by_close_and_never_reuse_connection() {
  // HTTP/1.0 response carrying Connection: keep-alive but no TE/CL is still close-delimited.
  let wire_10 = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\nhello-eof";
  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut items = client.handle(wire_10);
  assert!(matches!(
    items.next().expect("head"),
    Some(Item::Head { .. })
  ));
  let mut body = Vec::new();
  while let Some(item) = items.next().expect("body before eof") {
    match item {
      Item::BodyChunk { data, .. } => body.extend_from_slice(data),
      other => panic!("must not complete before EOF, got {other:?}"),
    }
  }
  assert_eq!(body, b"hello-eof");
  assert_eq!(items.consumed(), wire_10.len());
  drop(items);

  client.handle_eof().expect("report EOF");
  let mut eof_items = client.handle(b"");
  assert!(matches!(
    eof_items.next().expect("close-delimited completes on EOF"),
    Some(Item::ExchangeComplete { .. })
  ));
  drop(eof_items);
  assert_eq!(client.transport(), Transport::Ending);

  let mut out = [0u8; 256];
  assert!(matches!(
    client.open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/again"
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut out,
    ),
    Err(Error::InvalidState(_))
  ));

  // HTTP/1.1 response with no TE/CL and 0 body bytes before EOF is non-reusable.
  let wire_11 = b"HTTP/1.1 200 OK\r\n\r\n";
  let mut client2 = Connection::<Client, General>::new();
  open_client_get(&mut client2);
  let mut items2 = client2.handle(wire_11);
  assert!(matches!(
    items2.next().expect("head"),
    Some(Item::Head { .. })
  ));
  assert!(items2.next().expect("waits for EOF").is_none());
  assert_eq!(items2.consumed(), wire_11.len());
  drop(items2);

  client2.handle_eof().expect("report EOF");
  let mut eof_items2 = client2.handle(b"");
  assert!(matches!(
    eof_items2.next().expect("0-byte close-delimited completes"),
    Some(Item::ExchangeComplete { .. })
  ));
  drop(eof_items2);
  assert_eq!(client2.transport(), Transport::Ending);
  assert!(matches!(
    client2.open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/again"
      },
      &HOST_ONLY,
      BodyPlan::None,
      &mut out,
    ),
    Err(Error::InvalidState(_))
  ));
}

#[test]
fn partial_content_206_multipart_byteranges_without_cl_or_te_is_close_delimited() {
  let head = concat!(
    "HTTP/1.1 206 Partial Content\r\n",
    "Content-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES\r\n",
    "\r\n",
  );
  let payload = concat!(
    "--THIS_STRING_SEPARATES\r\n",
    "Content-Range: bytes 0-3/10\r\n",
    "\r\n",
    "abcd\r\n",
    "--THIS_STRING_SEPARATES--\r\n",
    "trailing-after-boundary",
  );
  let mut wire = head.as_bytes().to_vec();
  wire.extend_from_slice(payload.as_bytes());

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_response_head_into(&wire, &mut slots, ParseOptions::strict())
    .expect("206 head parses")
    .expect("complete head");
  assert_eq!(parsed.framing(), BodyFraming::ReadToClose);

  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut items = client.handle(&wire);
  assert!(matches!(
    items.next().expect("head"),
    Some(Item::Head { .. })
  ));
  let mut body = Vec::new();
  while let Some(item) = items.next().expect("raw multipart body") {
    match item {
      Item::BodyChunk { data, .. } => body.extend_from_slice(data),
      other => panic!("must not terminate at multipart boundary before EOF: {other:?}"),
    }
  }
  assert_eq!(body, payload.as_bytes());
  drop(items);

  client.handle_eof().expect("report EOF");
  let mut end_items = client.handle(b"");
  assert!(matches!(
    end_items.next().expect("completes on EOF"),
    Some(Item::ExchangeComplete { .. })
  ));
}

#[test]
fn content_length_prefix_header_does_not_conflict_with_chunked_transfer_encoding() {
  let req = concat!(
    "POST / HTTP/1.1\r\n",
    "Host: example.com\r\n",
    "Content-Length-X: 999\r\n",
    "Transfer-Encoding: chunked\r\n",
    "\r\n",
    "5\r\nhello\r\n0\r\n\r\n",
  );
  let mut server = Connection::<Server, General>::new();
  let mut items = server.handle(req.as_bytes());
  match items.next().expect("head parses cleanly") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("content-length-x"), Some(b"999".as_slice()));
    }
    other => panic!("expected head, got {other:?}"),
  }
  let mut body = Vec::new();
  let mut done = false;
  while let Some(item) = items.next().expect("chunked body") {
    match item {
      Item::BodyChunk { data, .. } => body.extend_from_slice(data),
      Item::ExchangeComplete { .. } => done = true,
      other => panic!("unexpected item: {other:?}"),
    }
  }
  assert!(done);
  assert_eq!(body, b"hello");

  let resp = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Length-X: 999\r\n",
    "Transfer-Encoding: chunked\r\n",
    "\r\n",
    "2\r\nok\r\n0\r\n\r\n",
  );
  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut c_items = client.handle(resp.as_bytes());
  match c_items.next().expect("response head parses cleanly") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("content-length-x"), Some(b"999".as_slice()));
    }
    other => panic!("expected response head, got {other:?}"),
  }
  let mut rbody = Vec::new();
  let mut rdone = false;
  while let Some(item) = c_items.next().expect("response chunked body") {
    match item {
      Item::BodyChunk { data, .. } => rbody.extend_from_slice(data),
      Item::ExchangeComplete { .. } => rdone = true,
      other => panic!("unexpected response item: {other:?}"),
    }
  }
  assert!(rdone);
  assert_eq!(rbody, b"ok");
}

#[test]
fn non_ascii_kelvin_sign_in_transfer_encoding_never_matches_chunked() {
  // U+212A (KELVIN SIGN) is 0xE2 0x84 0xAA in UTF-8.
  let mut req = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chun".to_vec();
  req.extend_from_slice("\u{212A}".as_bytes());
  req.extend_from_slice(b"ed\r\n\r\n0\r\n\r\n");

  let err = assert_server_rejects_protocol(&req);
  assert!(matches!(err, H1Error::Framing(_)), "got {err:?}");
  assert_eq!(err.suggested_status(), SuggestedStatus::BadRequest);

  let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chun".to_vec();
  resp.extend_from_slice("\u{212A}".as_bytes());
  resp.extend_from_slice(b"ed\r\n\r\n5\r\nhello\r\n0\r\n\r\n");

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_response_head_into(&resp, &mut slots, ParseOptions::strict())
    .expect("response head parses as close-delimited")
    .expect("complete head");
  assert_eq!(parsed.framing(), BodyFraming::ReadToClose);

  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut items = client.handle(&resp);
  assert!(matches!(
    items.next().expect("head"),
    Some(Item::Head { .. })
  ));
  let mut body = Vec::new();
  while let Some(item) = items.next().expect("raw body") {
    match item {
      Item::BodyChunk { data, .. } => body.extend_from_slice(data),
      other => panic!("must not chunk-decode Kelvin TE, got {other:?}"),
    }
  }
  assert_eq!(body, b"5\r\nhello\r\n0\r\n\r\n");
}

#[test]
fn http_10_response_with_trailer_header_and_content_length_frames_by_content_length() {
  let resp = concat!(
    "HTTP/1.0 200 OK\r\n",
    "Trailer: X-Checksum\r\n",
    "Content-Length: 5\r\n",
    "\r\n",
    "hello",
  );
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let parsed = parse_response_head_into(resp.as_bytes(), &mut slots, ParseOptions::strict())
    .expect("stateless parse")
    .expect("complete head");
  assert_eq!(parsed.framing(), BodyFraming::ContentLength(5));

  let mut client = Connection::<Client, General>::new();
  open_client_get(&mut client);
  let mut items = client.handle(resp.as_bytes());
  match items.next().expect("head") {
    Some(Item::Head { view, .. }) => {
      assert_eq!(view.header("trailer"), Some(b"X-Checksum".as_slice()));
    }
    other => panic!("expected head, got {other:?}"),
  }
  let mut body = Vec::new();
  let mut done = false;
  while let Some(item) = items.next().expect("body") {
    match item {
      Item::BodyChunk { data, .. } => body.extend_from_slice(data),
      Item::ExchangeComplete { .. } => done = true,
      other => panic!("unexpected item: {other:?}"),
    }
  }
  assert!(done);
  assert_eq!(body, b"hello");
  assert_eq!(items.consumed(), resp.len());
}

#[test]
fn server_delivers_counted_and_chunked_bodies_on_get_and_head_and_preserves_keep_alive() {
  let cases: &[(&str, &str, &[u8])] = &[
    ("GET", "content-length: 5\r\n\r\nhello", b"hello"),
    ("HEAD", "Content-Length: 4\r\n\r\nbody", b"body"),
    ("GET", "Content-Length: 0\r\nContent-Length: 0\r\n\r\n", b""),
    (
      "GET",
      "Transfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\n\r\n",
      b"world",
    ),
    (
      "HEAD",
      "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
      b"abc",
    ),
  ];

  for &(method, tail, expected_body) in cases {
    let first = format!("{method} /with-body HTTP/1.1\r\nHost: example.com\r\n{tail}");
    let mut wire = first.as_bytes().to_vec();
    wire.extend_from_slice(b"GET /follow HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut server = Connection::<Server, General>::new();
    let mut items = server.handle(&wire);
    match items.next().expect("first head") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => assert_eq!(req.method, method),
      other => panic!("expected {method} head, got {other:?}"),
    }
    let mut body = Vec::new();
    let mut done = false;
    while let Some(item) = items.next().expect("first body") {
      match item {
        Item::BodyChunk { data, .. } => body.extend_from_slice(data),
        Item::ExchangeComplete { .. } => done = true,
        other => panic!("unexpected item for {method}: {other:?}"),
      }
    }
    assert!(done);
    assert_eq!(body, expected_body);
    assert_eq!(items.consumed(), first.len());
    drop(items);

    let mut resp = [0u8; 256];
    server
      .send_response(200, b"OK", &CL_ZERO, BodyPlan::None, &mut resp)
      .expect("response re-arms");

    let mut items2 = server.handle(&wire[first.len()..]);
    match items2.next().expect("follow-up head") {
      Some(Item::Head {
        line: StartLine::Request(req),
        ..
      }) => {
        assert_eq!(req.method, "GET");
        assert_eq!(
          req.target,
          Target::Origin {
            path_and_query: "/follow"
          }
        );
      }
      other => panic!("expected follow-up GET after {method}, got {other:?}"),
    }
  }
}
