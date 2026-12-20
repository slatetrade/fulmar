//! Integration and property tests for stateless `HeaderSlots` head parsing:
//! strict parity with `Connection`, relaxed parity, partial-buffer handling,
//! slot overflow, and slot reuse.

use h1_proto::{
  BodyPlan, Client, Connection, Error, General, H1Error, HeadValidation, HeaderSlots, Item,
  MAX_HEAD_BYTES, MAX_HEADERS, ParseOptions, Server, StartLine, Target, Version,
  parse_request_head_into, parse_response_head_into,
};
use proptest::prelude::*;

const ORIGIN_ROOT: Target<'static> = Target::Origin {
  path_and_query: "/",
};
const HOST_ONLY: &[(&str, &[u8])] = &[("Host", b"h")];

#[derive(Debug, Eq, PartialEq)]
enum RequestOutcome {
  Partial,
  Complete {
    consumed: usize,
    method: String,
    target: String,
    version: Version,
    headers: Vec<(String, Vec<u8>)>,
  },
  Err(H1Error),
}

#[derive(Debug, Eq, PartialEq)]
enum ResponseOutcome {
  Partial,
  Complete {
    consumed: usize,
    version: Version,
    code: u16,
    reason: Vec<u8>,
    headers: Vec<(String, Vec<u8>)>,
  },
  Err(H1Error),
}

fn target_text(target: Target<'_>) -> String {
  match target {
    Target::Origin { path_and_query } => format!("origin:{path_and_query}"),
    Target::Absolute { uri } => format!("abs:{uri}"),
    Target::Authority { host_port } => format!("auth:{host_port}"),
    Target::Asterisk => "asterisk:*".to_owned(),
  }
}

fn conn_parse_request(input: &[u8]) -> RequestOutcome {
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(input);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Request(req),
      ..
    })) => {
      let headers = view
        .headers()
        .map(|(n, v)| (n.to_owned(), v.to_vec()))
        .collect();
      let method = req.method.to_owned();
      let target = target_text(req.target);
      let version = req.version;
      let consumed = items.consumed();
      RequestOutcome::Complete {
        consumed,
        method,
        target,
        version,
        headers,
      }
    }
    Ok(None) => RequestOutcome::Partial,
    Err(Error::Protocol(err)) => RequestOutcome::Err(err),
    other => panic!("unexpected server connection outcome: {other:?}"),
  }
}

fn stateless_parse_request(input: &[u8], options: ParseOptions) -> RequestOutcome {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  // Pre-seed slots to prove transactional clearing on every Partial and Err.
  let _ = parse_request_head_into(
    b"GET /seed HTTP/1.1\r\nHost: seed\r\nX-Seed: 1\r\n\r\n",
    &mut slots,
    ParseOptions::strict(),
  )
  .expect("seed head is valid");
  assert_eq!(slots.len(), 2);

  match parse_request_head_into(input, &mut slots, options) {
    Ok(Some(head)) => {
      let headers: Vec<(String, Vec<u8>)> = head
        .headers()
        .map(|f| {
          (
            f.name().expect("valid UTF-8").to_owned(),
            f.value().to_vec(),
          )
        })
        .collect();
      assert_eq!(headers.len(), head.header_count());
      for (i, (name, value)) in headers.iter().enumerate() {
        let field = head.get(i).expect("index within header_count");
        assert_eq!(field.name_bytes(), name.as_bytes());
        assert_eq!(field.value(), value.as_slice());
      }
      assert_eq!(head.get(head.header_count()), None);
      let out = RequestOutcome::Complete {
        consumed: head.consumed(),
        method: head.request_line().method.to_owned(),
        target: target_text(head.request_line().target),
        version: head.request_line().version,
        headers,
      };
      assert_eq!(slots.len(), out_header_count(&out));
      out
    }
    Ok(None) => {
      assert!(slots.is_empty(), "slots must clear on Partial");
      RequestOutcome::Partial
    }
    Err(err) => {
      assert!(slots.is_empty(), "slots must clear on Err");
      RequestOutcome::Err(err)
    }
  }
}

fn out_header_count(out: &RequestOutcome) -> usize {
  match out {
    RequestOutcome::Complete { headers, .. } => headers.len(),
    RequestOutcome::Partial | RequestOutcome::Err(_) => 0,
  }
}

fn conn_parse_response(input: &[u8]) -> ResponseOutcome {
  let mut conn = Connection::<Client, General>::new();
  let mut scratch = [0u8; 64];
  conn
    .open_request("GET", &ORIGIN_ROOT, HOST_ONLY, BodyPlan::None, &mut scratch)
    .expect("opening GET succeeds");
  let mut items = conn.handle(input);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Status(status),
      ..
    })) => {
      let headers = view
        .headers()
        .map(|(n, v)| (n.to_owned(), v.to_vec()))
        .collect();
      let version = status.version;
      let code = status.code;
      let reason = status.reason.to_vec();
      let consumed = items.consumed();
      ResponseOutcome::Complete {
        consumed,
        version,
        code,
        reason,
        headers,
      }
    }
    Ok(None) => ResponseOutcome::Partial,
    Err(Error::Protocol(err)) => ResponseOutcome::Err(err),
    other => panic!("unexpected client connection outcome: {other:?}"),
  }
}

fn stateless_parse_response(input: &[u8], options: ParseOptions) -> ResponseOutcome {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let _ = parse_response_head_into(
    b"HTTP/1.1 200 OK\r\nX-Seed: 1\r\n\r\n",
    &mut slots,
    ParseOptions::strict(),
  )
  .expect("seed response is valid");
  assert_eq!(slots.len(), 1);

  match parse_response_head_into(input, &mut slots, options) {
    Ok(Some(head)) => {
      let headers: Vec<(String, Vec<u8>)> = head
        .headers()
        .map(|f| {
          (
            f.name().expect("valid UTF-8").to_owned(),
            f.value().to_vec(),
          )
        })
        .collect();
      assert_eq!(headers.len(), head.header_count());
      for (i, (name, value)) in headers.iter().enumerate() {
        let field = head.get(i).expect("index within header_count");
        assert_eq!(field.name_bytes(), name.as_bytes());
        assert_eq!(field.value(), value.as_slice());
      }
      assert_eq!(head.get(head.header_count()), None);
      ResponseOutcome::Complete {
        consumed: head.consumed(),
        version: head.status_line().version,
        code: head.status_line().code,
        reason: head.status_line().reason.to_vec(),
        headers,
      }
    }
    Ok(None) => {
      assert!(slots.is_empty(), "slots must clear on Partial");
      ResponseOutcome::Partial
    }
    Err(err) => {
      assert!(slots.is_empty(), "slots must clear on Err");
      ResponseOutcome::Err(err)
    }
  }
}

#[test]
fn strict_request_matches_connection_on_valid_malformed_and_smuggling_corpus() {
  let samples: &[&[u8]] = &[
    // Valid requests.
    b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
    b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\nhello world",
    b"POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 42, 42\r\n\r\n",
    b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 42\r\nContent-Length: 42\r\n\r\n",
    b"GET /a HTTP/1.0\r\n\r\n",
    b"GET /a HTTP/1.0\r\nHost: h\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET http://example.com/p?q HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost:\r\nX-Raw: caf\xC3\xA9\r\nX-Trim: \t v \t\r\n\r\n",
    b"\r\n\r\nGET /a HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET /a HTTP/1.7\r\nHost: h\r\n\r\n",
    // Partial buffers.
    b"",
    b"\r",
    b"\r\n",
    b"GET /a HTTP/1.1\r\nHost: h\r\n",
    b"GET /a HTTP/1.1\r\nHost: h\r\n\r",
    b"GET /a HTTP/1.1\r\nBad Name: x\r\n",
    // Malformed & anti-smuggling errors.
    b"\r\n\r\n\r\n\r\n\r\nGET /a HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET /a HTTP/1.1\nHost: h\r\n\r\n",
    b"GET /a HTTP/1.1\rHost: h\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost: h\nX: y\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",
    b"GET /a HTTP/1.1\r\n Host: h\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost : h\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost\t: h\r\n\r\n",
    b"GET /a HTTP/1.1\r\nBad{}Name: x\r\n\r\n",
    b"GET /a HTTP/1.1\r\n: x\r\n\r\n",
    b"GET /a HTTP/1.1\r\nNoColon\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
    b"GET /a HTTP/1.1\r\nBad Name: x\r\nFoo: bar\n\r\n",
    b"GET  /a HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET /a#f HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET /a HTTP/2.0\r\nHost: h\r\n\r\n",
    b"GET /a http/1.1\r\nHost: h\r\n\r\n",
    b"GET /a HTTP/1.1\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
    b"GET /a HTTP/1.1\r\nHost: a b\r\n\r\n",
    b"CONNECT /p HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET * HTTP/1.1\r\nHost: h\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 42\r\nContent-Length: 43\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 0x2A\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked;a=b\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
    b"POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    b"POST /u HTTP/1.0\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
  ];

  for &sample in samples {
    assert_eq!(
      stateless_parse_request(sample, ParseOptions::strict()),
      conn_parse_request(sample),
      "strict request mismatch on {sample:?}"
    );
  }

  // Stateless parser is mode-agnostic, so valid CONNECT authority-form succeeds.
  let connect = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
  let mut slots = HeaderSlots::<8>::new();
  let parsed = parse_request_head_into(connect, &mut slots, ParseOptions::strict())
    .expect("CONNECT head is valid")
    .expect("CONNECT head is complete");
  assert_eq!(parsed.request_line().method, "CONNECT");
  assert_eq!(
    parsed.request_line().target,
    Target::Authority {
      host_port: "example.com:443"
    }
  );
  assert_eq!(parsed.consumed(), connect.len());
}

#[test]
fn strict_response_matches_connection_on_valid_malformed_and_smuggling_corpus() {
  let samples: &[&[u8]] = &[
    // Valid responses.
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    b"HTTP/1.1 100 \r\n\r\n",
    b"HTTP/1.0 200 OK\r\n\r\n",
    b"HTTP/1.1 204 No Content\r\n\r\n",
    b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
    b"HTTP/1.1 999 \r\n\r\n",
    // Partial buffers.
    b"",
    b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r",
    // Malformed & framing errors.
    b"\r\nHTTP/1.1 200 OK\r\n\r\n",
    b"HTTP/1.1 200\r\n\r\n",
    b"HTTP/1.1 20 OK\r\n\r\n",
    b"HTTP/1.1 2000 OK\r\n\r\n",
    b"HTTP/1.1  200 OK\r\n\r\n",
    b"HTTP/1.1 200 Bad\x00Reason\r\n\r\n",
    b"HTTP/2.0 200 OK\r\n\r\n",
    b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
    b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: a\r\n b\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n",
  ];

  for &sample in samples {
    assert_eq!(
      stateless_parse_response(sample, ParseOptions::strict()),
      conn_parse_response(sample),
      "strict response mismatch on {sample:?}"
    );
  }
}

#[test]
fn byte_and_header_caps_match_connection_exactly() {
  // 414 RequestLineTooLong when no CRLF appears within MAX_HEAD_BYTES.
  let mut long_line = Vec::from(&b"GET /"[..]);
  long_line.resize(MAX_HEAD_BYTES, b'a');
  assert_eq!(
    stateless_parse_request(&long_line, ParseOptions::strict()),
    conn_parse_request(&long_line)
  );
  assert_eq!(
    stateless_parse_request(&long_line, ParseOptions::relaxed()),
    RequestOutcome::Err(H1Error::RequestLineTooLong(MAX_HEAD_BYTES))
  );

  // 431 HeadTooLarge when fields exceed MAX_HEAD_BYTES without terminating.
  let mut long_head = Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\nX-Pad: "[..]);
  long_head.resize(MAX_HEAD_BYTES, b'p');
  assert_eq!(
    stateless_parse_request(&long_head, ParseOptions::strict()),
    conn_parse_request(&long_head)
  );
  assert_eq!(
    stateless_parse_request(&long_head, ParseOptions::relaxed()),
    RequestOutcome::Err(H1Error::HeadTooLarge(MAX_HEAD_BYTES))
  );

  // Exact MAX_HEADERS vs MAX_HEADERS + 1.
  let build_headers = |n: usize| {
    let mut head = Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\n"[..]);
    for i in 1..n {
      head.extend_from_slice(format!("X-H{i}: v{i}\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    head
  };
  let at_cap = build_headers(MAX_HEADERS);
  let over_cap = build_headers(MAX_HEADERS + 1);
  assert_eq!(
    stateless_parse_request(&at_cap, ParseOptions::strict()),
    conn_parse_request(&at_cap)
  );
  assert_eq!(
    stateless_parse_request(&at_cap, ParseOptions::relaxed()),
    conn_parse_request(&at_cap)
  );
  assert_eq!(
    stateless_parse_request(&over_cap, ParseOptions::strict()),
    conn_parse_request(&over_cap)
  );
  assert_eq!(
    stateless_parse_request(&over_cap, ParseOptions::relaxed()),
    RequestOutcome::Err(H1Error::TooManyHeaders(MAX_HEADERS))
  );
}

#[test]
fn partial_prefix_resume_matches_one_shot_in_both_modes() {
  let req = b"\r\nGET /items?k=v HTTP/1.1\r\nHost: api.example\r\nX-One: alpha\r\nX-Two: beta\r\n\r\npipelined";
  let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody";

  for validation in [HeadValidation::Strict, HeadValidation::Relaxed] {
    let opts = ParseOptions::strict().with_validation(validation);
    let mut slots = HeaderSlots::<16>::new();

    let req_end = req.len() - b"pipelined".len();
    for cut in 0..req_end {
      assert!(
        parse_request_head_into(&req[..cut], &mut slots, opts)
          .expect("partial prefix must not fail")
          .is_none(),
        "request cut={cut} validation={validation:?}"
      );
      assert!(slots.is_empty());
    }
    let parsed = parse_request_head_into(req, &mut slots, opts)
      .unwrap()
      .unwrap();
    assert_eq!(parsed.consumed(), req_end);
    assert_eq!(parsed.header_count(), 3);

    let resp_end = resp.len() - b"body".len();
    for cut in 0..resp_end {
      assert!(
        parse_response_head_into(&resp[..cut], &mut slots, opts)
          .expect("partial prefix must not fail")
          .is_none(),
        "response cut={cut} validation={validation:?}"
      );
      assert!(slots.is_empty());
    }
    let parsed_resp = parse_response_head_into(resp, &mut slots, opts)
      .unwrap()
      .unwrap();
    assert_eq!(parsed_resp.consumed(), resp_end);
    assert_eq!(parsed_resp.header_count(), 2);
  }
}

fn token_name_strategy() -> impl Strategy<Value = String> {
  prop::collection::vec(
    prop_oneof![
      Just(b'a'),
      Just(b'z'),
      Just(b'A'),
      Just(b'Z'),
      Just(b'0'),
      Just(b'9'),
      Just(b'-'),
      Just(b'_'),
    ],
    1..=16,
  )
  .prop_map(|bytes| {
    let mut name = String::from("X-");
    name.push_str(core::str::from_utf8(&bytes).expect("ASCII token"));
    name
  })
}

fn field_value_strategy() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(
    prop_oneof![
      Just(b'a'),
      Just(b'Z'),
      Just(b'0'),
      Just(b' '),
      Just(b'\t'),
      Just(b';'),
      Just(b'='),
      Just(0xC3u8),
      Just(0xA9u8),
    ],
    0..=32,
  )
}

fn ows_strategy() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(prop_oneof![Just(b' '), Just(b'\t')], 0..=3)
}

proptest! {
  #[test]
  fn valid_requests_agree_across_strict_relaxed_and_connection(
    leading_empty in 0usize..=4,
    fields in prop::collection::vec((token_name_strategy(), ows_strategy(), field_value_strategy(), ows_strategy()), 0..=24),
    trailer_bytes in prop::collection::vec(any::<u8>(), 0..=16),
  ) {
    let mut raw = Vec::new();
    for _ in 0..leading_empty {
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"GET /prop?a=1 HTTP/1.1\r\nHost: prop.example\r\n");
    for (name, lead, val, trail) in &fields {
      raw.extend_from_slice(name.as_bytes());
      raw.push(b':');
      raw.extend_from_slice(lead);
      raw.extend_from_slice(val);
      raw.extend_from_slice(trail);
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let head_len = raw.len();
    raw.extend_from_slice(&trailer_bytes);

    let via_conn = conn_parse_request(&raw);
    let via_strict = stateless_parse_request(&raw, ParseOptions::strict());
    let via_relaxed = stateless_parse_request(&raw, ParseOptions::relaxed());

    prop_assert_eq!(&via_strict, &via_conn);
    prop_assert_eq!(&via_relaxed, &via_conn);
    let RequestOutcome::Complete {
      consumed, headers, ..
    } = via_strict
    else {
      return Err(TestCaseError::fail("expected Complete request"));
    };
    prop_assert_eq!(consumed, head_len);
    prop_assert_eq!(headers.len(), fields.len() + 1);
  }

  #[test]
  fn valid_responses_agree_across_strict_relaxed_and_connection(
    code in 200u16..=599,
    fields in prop::collection::vec((token_name_strategy(), ows_strategy(), field_value_strategy(), ows_strategy()), 0..=24),
    trailer_bytes in prop::collection::vec(any::<u8>(), 0..=16),
  ) {
    let mut raw = format!("HTTP/1.1 {code} OK\r\n").into_bytes();
    for (name, lead, val, trail) in &fields {
      raw.extend_from_slice(name.as_bytes());
      raw.push(b':');
      raw.extend_from_slice(lead);
      raw.extend_from_slice(val);
      raw.extend_from_slice(trail);
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let head_len = raw.len();
    raw.extend_from_slice(&trailer_bytes);

    let via_conn = conn_parse_response(&raw);
    let via_strict = stateless_parse_response(&raw, ParseOptions::strict());
    let via_relaxed = stateless_parse_response(&raw, ParseOptions::relaxed());

    prop_assert_eq!(&via_strict, &via_conn);
    prop_assert_eq!(&via_relaxed, &via_conn);
    let ResponseOutcome::Complete {
      consumed, headers, ..
    } = via_strict
    else {
      return Err(TestCaseError::fail("expected Complete response"));
    };
    prop_assert_eq!(consumed, head_len);
    prop_assert_eq!(headers.len(), fields.len());
  }

  #[test]
  fn random_cut_before_terminator_returns_none_and_clears_slots(
    fields in prop::collection::vec((token_name_strategy(), field_value_strategy()), 0..=12),
    cut_ratio in 0usize..=100,
  ) {
    let mut raw = Vec::from(&b"GET /cut HTTP/1.1\r\nHost: h\r\n"[..]);
    for (name, val) in &fields {
      raw.extend_from_slice(name.as_bytes());
      raw.extend_from_slice(b": ");
      raw.extend_from_slice(val);
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let cut = (raw.len() - 1) * cut_ratio / 100;

    let mut slots = HeaderSlots::<32>::new();
    for opts in [ParseOptions::strict(), ParseOptions::relaxed()] {
      let _ = parse_request_head_into(&raw, &mut slots, opts)
        .expect("complete head succeeds")
        .expect("complete head is Some");
      prop_assert_eq!(slots.len(), fields.len() + 1);

      let partial = parse_request_head_into(&raw[..cut], &mut slots, opts)
        .expect("partial prefix must not error");
      prop_assert!(partial.is_none());
      prop_assert!(slots.is_empty());
    }
  }
}
