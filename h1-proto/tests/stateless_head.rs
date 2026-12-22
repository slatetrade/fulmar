//! Integration and property tests for stateless `HeaderSlots` head parsing:
//! strict parity with `Connection`, relaxed parity, partial-buffer handling,
//! slot overflow, and slot reuse.

use h1_proto::{
  BodyFraming, BodyPlan, Client, ClientTunnelOutcome, Connection, Error, General, H1Error,
  HeadValidation, HeaderSlots, Item, Limits, MAX_HEAD_BYTES, MAX_HEADERS, ParseOptions,
  ResponseContext, Server, ServerTunnelRequest, StartLine, Target, Tunnel, Version,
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
      assert_eq!(head.validation(), options.validation());
      if options.validation() == HeadValidation::Strict {
        let framing = head.framing().expect("Strict request carries BodyFraming");
        if head.request_line().method == "CONNECT" {
          assert!(matches!(
            framing,
            BodyFraming::None | BodyFraming::ContentLength(0)
          ));
        } else {
          assert_request_framing_matches_connection(&input[..head.consumed()], framing);
        }
      } else {
        assert_eq!(head.framing(), None);
      }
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
      assert_eq!(head.validation(), options.validation());
      if options.validation() == HeadValidation::Strict {
        let framing = head.framing().expect("Strict response carries BodyFraming");
        assert_response_framing_matches_connection(
          &input[..head.consumed()],
          options.response_context(),
          head.status_line().code,
          framing,
        );
      } else {
        assert_eq!(head.framing(), None);
      }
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

fn assert_request_framing_matches_connection(head_only: &[u8], framing: BodyFraming) {
  let server_limits = Connection::<Server, General>::default_limits();
  match framing {
    BodyFraming::None | BodyFraming::ContentLength(0) => {
      let mut conn =
        Connection::<Server, General>::with_limits(server_limits.with_max_body_bytes(0));
      let mut items = conn.handle(head_only);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      let mut saw_complete = false;
      while let Some(item) = items
        .next()
        .expect("zero/none request body finishes cleanly")
      {
        if matches!(item, Item::ExchangeComplete { .. }) {
          saw_complete = true;
        }
      }
      assert!(
        saw_complete,
        "expected immediate ExchangeComplete for {framing:?}"
      );
    }
    BodyFraming::ContentLength(len) => {
      // Exact ceiling `len` accepts the head and requires `len` body octets
      // (EOF right after the head reports mid-body truncation), while ceiling
      // `len - 1` immediately refuses the head (`Error::Refused`), proving
      // `Connection` acted on `BodyFraming::ContentLength(len)` to the byte.
      let mut tight =
        Connection::<Server, General>::with_limits(server_limits.with_max_body_bytes(len - 1));
      let mut tight_items = tight.handle(head_only);
      assert!(matches!(tight_items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(tight_items.next(), Err(Error::Refused(_))));

      let mut exact =
        Connection::<Server, General>::with_limits(server_limits.with_max_body_bytes(len));
      {
        let mut exact_items = exact.handle(head_only);
        assert!(matches!(exact_items.next(), Ok(Some(Item::Head { .. }))));
        while let Some(item) = exact_items.next().expect("head accepted at exact ceiling") {
          assert!(!matches!(item, Item::ExchangeComplete { .. }));
        }
      }
      assert!(exact.handle_eof().is_ok());
      let mut eof_items = exact.handle(&[]);
      assert!(matches!(
        eof_items.next(),
        Err(Error::Protocol(H1Error::Framing(_)))
      ));
    }
    BodyFraming::Chunked => {
      let mut framed = head_only.to_vec();
      framed.extend_from_slice(b"0\r\n\r\n");
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(&framed);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      let mut saw_complete = false;
      while let Some(item) = items.next().expect("0-chunk finishes chunked request") {
        if matches!(item, Item::ExchangeComplete { .. }) {
          saw_complete = true;
        }
      }
      assert!(saw_complete);
      assert_eq!(items.consumed(), framed.len());
    }
    BodyFraming::ReadToClose => panic!("requests are never ReadToClose"),
  }
}

fn assert_response_framing_matches_connection(
  head_only: &[u8],
  ctx: ResponseContext,
  code: u16,
  framing: BodyFraming,
) {
  if code == 101 {
    assert_eq!(framing, BodyFraming::None);
    assert_eq!(
      tunnel_upgrade_parse_response(head_only),
      Ok(head_only.len())
    );
    return;
  }
  if ctx == ResponseContext::Connect {
    if matches!(code, 200..=299) {
      assert_eq!(framing, BodyFraming::None);
    }
    assert_eq!(
      tunnel_connect_parse_response(head_only),
      Ok(head_only.len())
    );
    return;
  }

  let method = if ctx == ResponseContext::Head {
    "HEAD"
  } else {
    "GET"
  };
  let client_limits = Connection::<Client, General>::default_limits();
  let open_client = |limits: Limits| {
    let mut conn = Connection::<Client, General>::with_limits(limits);
    let mut scratch = [0u8; 64];
    conn
      .open_request(
        method,
        &ORIGIN_ROOT,
        HOST_ONLY,
        BodyPlan::None,
        &mut scratch,
      )
      .expect("opening client request succeeds");
    conn
  };

  if matches!(code, 100..=199) {
    assert_eq!(framing, BodyFraming::None);
    let mut conn = open_client(client_limits);
    let mut buf = head_only.to_vec();
    buf.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    let mut items = conn.handle(&buf);
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head { interim: true, .. }))
    ));
    assert!(matches!(
      items.next(),
      Ok(Some(Item::Head { interim: false, .. }))
    ));
    assert!(matches!(
      items.next(),
      Ok(Some(Item::ExchangeComplete { .. }))
    ));
    return;
  }

  match framing {
    BodyFraming::None | BodyFraming::ContentLength(0) => {
      let mut conn = open_client(client_limits.with_max_body_bytes(0));
      let mut items = conn.handle(head_only);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
    }
    BodyFraming::ContentLength(len) => {
      let mut tight = open_client(client_limits.with_max_body_bytes(len - 1));
      let mut tight_items = tight.handle(head_only);
      assert!(matches!(tight_items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(tight_items.next(), Err(Error::Refused(_))));

      let mut exact = open_client(client_limits.with_max_body_bytes(len));
      {
        let mut exact_items = exact.handle(head_only);
        assert!(matches!(exact_items.next(), Ok(Some(Item::Head { .. }))));
        assert!(matches!(exact_items.next(), Ok(None)));
      }
      assert!(exact.handle_eof().is_ok());
      let mut eof_items = exact.handle(&[]);
      assert!(matches!(
        eof_items.next(),
        Err(Error::Protocol(H1Error::Framing(_)))
      ));
    }
    BodyFraming::Chunked => {
      let mut framed = head_only.to_vec();
      framed.extend_from_slice(b"0\r\n\r\n");
      let mut conn = open_client(client_limits);
      let mut items = conn.handle(&framed);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
      assert_eq!(items.consumed(), framed.len());
    }
    BodyFraming::ReadToClose => {
      let mut framed = head_only.to_vec();
      framed.extend_from_slice(b"xyz");
      let mut conn = open_client(client_limits);
      {
        let mut items = conn.handle(&framed);
        assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
        assert!(matches!(
          items.next(),
          Ok(Some(Item::BodyChunk { data: b"xyz", .. }))
        ));
        assert!(matches!(items.next(), Ok(None)));
      }
      assert!(conn.handle_eof().is_ok());
      let mut eof_items = conn.handle(&[]);
      assert!(matches!(
        eof_items.next(),
        Ok(Some(Item::ExchangeComplete { .. }))
      ));
    }
  }
}

#[test]
fn strict_framing_and_validation_accessors_cover_te_lists_cl_and_bodiless_rules() {
  let mut slots = HeaderSlots::<16>::new();

  // Request framing cases (RFC 9112 §6.3 + Relaxed -> None).
  let req_cases: &[(&[u8], BodyFraming)] = &[
    (b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", BodyFraming::None),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n",
      BodyFraming::ContentLength(0),
    ),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5, 5\r\n\r\n",
      BodyFraming::ContentLength(5),
    ),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
      BodyFraming::Chunked,
    ),
  ];
  for &(raw, expected) in req_cases {
    let head = parse_request_head_into(raw, &mut slots, ParseOptions::strict())
      .unwrap()
      .unwrap();
    assert_eq!(head.validation(), HeadValidation::Strict);
    assert_eq!(head.framing(), Some(expected), "request {raw:?}");
    assert_request_framing_matches_connection(&raw[..head.consumed()], expected);

    let relaxed = parse_request_head_into(raw, &mut slots, ParseOptions::relaxed())
      .unwrap()
      .unwrap();
    assert_eq!(relaxed.validation(), HeadValidation::Relaxed);
    assert_eq!(relaxed.framing(), None);
  }

  // Request `chunked, gzip` (400 Framing) and `gzip, chunked` (501 UnsupportedCoding)
  // are rejected in Strict, matching Connection.
  for bad_req in [
    b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n\r\n".as_slice(),
    b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".as_slice(),
  ] {
    assert_eq!(
      stateless_parse_request(bad_req, ParseOptions::strict()),
      conn_parse_request(bad_req)
    );
  }

  // Response framing cases: `chunked, gzip`, `gzip, chunked`, two-line
  // `Transfer-Encoding` lists with quoted commas across lines, malformed
  // `Transfer-Encoding`, `Content-Length: 5, 5`, `HEAD`, `1xx` (`100`, `101`,
  // `103`), `204`, `304`, and `2xx` to `CONNECT`.
  let resp_cases: &[(&[u8], ResponseContext, BodyFraming)] = &[
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::ReadToClose,
    ),
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::Chunked,
    ),
    // Two-line list whose quoted parameter spans the comma join: `"a, b"` is
    // inside `foo`'s quoted-string, followed by `, chunked` as final coding.
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: foo;p=\"a, b\"\r\nTransfer-Encoding: chunked\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::Chunked,
    ),
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: foo;p=\"a\r\nTransfer-Encoding: b\", chunked\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::Chunked,
    ),
    // Two-line list where `, chunked` sits INSIDE a quoted-string parameter
    // closed on the second line: `foo` is the sole coding, so NOT chunked!
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: foo;p=\"a, chunked\r\nTransfer-Encoding: b\"\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::ReadToClose,
    ),
    // Malformed `Transfer-Encoding` on a response falls back to ReadToClose
    // per RFC 9112 §6.3 item 4 ¶2, matching Connection.
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: @, chunked\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::ReadToClose,
    ),
    (
      b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::ContentLength(5),
    ),
    (
      b"HTTP/1.1 200 OK\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::ReadToClose,
    ),
    // HEAD, 1xx (100, 101, 103), 204, 304, and 2xx to CONNECT -> BodyFraming::None.
    (
      b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
      ResponseContext::Head,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
      ResponseContext::Head,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 100 Continue\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
      ResponseContext::Ordinary,
      BodyFraming::None,
    ),
    (
      b"HTTP/1.1 200 Connection Established\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n",
      ResponseContext::Connect,
      BodyFraming::None,
    ),
    // Non-2xx refusal to CONNECT still frames normally.
    (
      b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 5, 5\r\n\r\n",
      ResponseContext::Connect,
      BodyFraming::ContentLength(5),
    ),
  ];

  for &(raw, ctx, expected) in resp_cases {
    let opts = ParseOptions::strict().with_response_context(ctx);
    let head = parse_response_head_into(raw, &mut slots, opts)
      .unwrap_or_else(|e| panic!("unexpected error on {raw:?} ({ctx:?}): {e:?}"))
      .expect("complete response head");
    assert_eq!(head.validation(), HeadValidation::Strict);
    assert_eq!(head.framing(), Some(expected), "response {raw:?} ({ctx:?})");
    assert_response_framing_matches_connection(
      &raw[..head.consumed()],
      ctx,
      head.status_line().code,
      expected,
    );

    let relaxed = parse_response_head_into(
      raw,
      &mut slots,
      ParseOptions::relaxed().with_response_context(ctx),
    )
    .unwrap()
    .unwrap();
    assert_eq!(relaxed.validation(), HeadValidation::Relaxed);
    assert_eq!(relaxed.framing(), None);
  }
}

#[test]
fn request_error_offsets_count_skipped_leading_empty_lines() {
  // Exact ruling vector: 4 bytes of `\r\n\r\n`, 17 bytes of `GET /a HTTP/1.1\r\n`,
  // 4 bytes of `Host` -> space before colon sits at byte 25.
  let space_before_colon = b"\r\n\r\nGET /a HTTP/1.1\r\nHost : h\r\n\r\n";
  for opts in [ParseOptions::strict(), ParseOptions::relaxed()] {
    let mut slots = HeaderSlots::<8>::new();
    match parse_request_head_into(space_before_colon, &mut slots, opts) {
      Err(H1Error::Malformed(detail)) => assert_eq!(detail.at(), 25, "opts={opts:?}"),
      other => panic!("expected Malformed at 25 for {opts:?}, got {other:?}"),
    }
  }
  // Without the 4 skipped bytes, offset is 21 and matches Connection directly.
  assert_eq!(
    stateless_parse_request(&space_before_colon[4..], ParseOptions::strict()),
    conn_parse_request(&space_before_colon[4..]),
  );

  // Additional rebased error sites after `\r\n\r\n` (skip = 4): bare LF on
  // start-line, start-line syntax error, missing/bad Host, and bad CONNECT.
  let strict_cases: &[(&[u8], usize)] = &[
    (b"\r\n\r\nGET /a HTTP/1.1\nHost: h\r\n\r\n", 19),
    (b"\r\n\r\nGET  /a HTTP/1.1\r\nHost: h\r\n\r\n", 8),
    (b"\r\n\r\nGET /a HTTP/1.1\r\n\r\n", 21),
    (b"\r\n\r\nGET /a HTTP/1.1\r\nHost: bad host\r\n\r\n", 27),
  ];
  for &(raw, expected_at) in strict_cases {
    let got = stateless_parse_request(raw, ParseOptions::strict());
    match got {
      RequestOutcome::Err(H1Error::Malformed(detail)) => {
        assert_eq!(detail.at(), expected_at, "raw={raw:?}");
      }
      other => panic!("expected Malformed({expected_at}) on {raw:?}, got {other:?}"),
    }
    let unskipped = stateless_parse_request(&raw[4..], ParseOptions::strict());
    assert_eq!(
      unskipped,
      conn_parse_request(&raw[4..]),
      "unskipped conn parity on {raw:?}"
    );
    match unskipped {
      RequestOutcome::Err(H1Error::Malformed(detail)) => {
        assert_eq!(detail.at(), expected_at - 4, "unskipped raw={raw:?}");
      }
      other => panic!("expected unskipped Malformed on {raw:?}, got {other:?}"),
    }
  }

  let connect_no_port = b"\r\n\r\nCONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n";
  match stateless_parse_request(connect_no_port, ParseOptions::strict()) {
    RequestOutcome::Err(H1Error::Malformed(detail)) => assert_eq!(detail.at(), 12),
    other => panic!("expected Malformed(12) on CONNECT without port, got {other:?}"),
  }
}

#[test]
fn relaxed_target_classification_uses_split_scheme_and_refuses_empty_authority() {
  let mut slots = HeaderSlots::<8>::new();

  // Empty scheme before `://` and empty authority after `://` are refused.
  for rejected in ["://h/p", "http://", "http:///p", "http://?q"] {
    let raw = format!("GET {rejected} HTTP/1.1\r\nHost: h\r\n\r\n");
    let res = parse_request_head_into(raw.as_bytes(), &mut slots, ParseOptions::relaxed());
    assert!(
      matches!(res, Err(H1Error::Malformed(_))),
      "Relaxed must refuse malformed target {rejected:?}, got {res:?}"
    );
  }

  // A `/` before `://` makes `split_scheme` return `None` (unlike a raw `://`
  // substring search), so `Relaxed` classifies it as `Authority` rather than
  // producing a `Target::Absolute` whose accessors return `None`.
  let slash_before = b"GET foo/bar://baz HTTP/1.1\r\nHost: h\r\n\r\n";
  let slash_head = parse_request_head_into(slash_before, &mut slots, ParseOptions::relaxed())
    .expect("valid relaxed head")
    .expect("complete head");
  assert_eq!(
    slash_head.request_line().target,
    Target::Authority {
      host_port: "foo/bar://baz"
    }
  );

  // Every target `Relaxed` accepts as `Target::Absolute` answers `Some` on all
  // three `Target` accessors with non-empty scheme and authority, and
  // concatenates (and reconstructs via `target_uri`) back to the original URI.
  for accepted in [
    "http://example.com",
    "http://example.com/",
    "http://example.com/p?q",
    "http://example.com?q",
    "http://h/admin|x",
    "http://h/a^b",
    "http://h/%zz",
    "http+custom://[::1]:8080/a#frag-allowed-in-relaxed",
  ] {
    let raw = format!("GET {accepted} HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let head = parse_request_head_into(raw.as_bytes(), &mut slots, ParseOptions::relaxed())
      .unwrap_or_else(|e| panic!("Relaxed should accept {accepted:?}: {e:?}"))
      .expect("complete head");
    let target = head.request_line().target;
    assert!(
      matches!(target, Target::Absolute { .. }),
      "expected Target::Absolute for {accepted:?}, got {target:?}"
    );
    let scheme = target.scheme().expect("scheme is Some");
    let authority = target.authority().expect("authority is Some");
    let pq = target.path_and_query().expect("path_and_query is Some");
    assert!(!scheme.is_empty());
    assert!(!authority.is_empty());
    assert_eq!(format!("{scheme}://{authority}{pq}"), accepted);
    assert_eq!(
      h1_proto::target_uri(&target, Some("ignored.example"), "https").to_string(),
      accepted
    );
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

  // Stateless parser is mode-agnostic, so valid CONNECT authority-form succeeds
  // while portless, invalid-port, or content-carrying CONNECT heads match
  // `Connection<Server, Tunnel>` rejections.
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

fn tunnel_parse_connect_request(input: &[u8]) -> Result<usize, H1Error> {
  let mut conn = Connection::<Server, Tunnel>::new();
  match conn.handle_request(input) {
    Ok(ServerTunnelRequest::Connect { leftover, .. }) => Ok(input.len() - leftover.len()),
    Err(Error::Protocol(err)) => Err(err),
    other => panic!("unexpected server tunnel outcome: {other:?}"),
  }
}

#[test]
fn strict_connect_request_matches_tunnel_port_and_no_content_rules() {
  let valid_connects: &[&[u8]] = &[
    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.0\r\nHost: example.com:443\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.0\r\n\r\n",
    b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 0\r\n\r\n",
    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
  ];
  for &sample in valid_connects {
    let expected = tunnel_parse_connect_request(sample).expect("tunnel accepts valid CONNECT");
    let outcome = stateless_parse_request(sample, ParseOptions::strict());
    match outcome {
      RequestOutcome::Complete { consumed, .. } => assert_eq!(consumed, expected),
      other => panic!("expected Complete for {sample:?}, got {other:?}"),
    }
  }

  let invalid_connects: &[&[u8]] = &[
    b"CONNECT example.org HTTP/1.1\r\nHost: example.org\r\n\r\n",
    b"CONNECT example.org: HTTP/1.1\r\nHost: example.org\r\n\r\n",
    b"CONNECT example.org:0 HTTP/1.1\r\nHost: example.org:0\r\n\r\n",
    b"CONNECT example.org:65536 HTTP/1.1\r\nHost: example.org:65536\r\n\r\n",
    b"CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nContent-Length: 1\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nConnection: close\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.0\r\nHost: example.org:443\r\nConnection: close\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nConnection: @\r\n\r\n",
    // Validation errors and content-before-port-before-close precedence.
    b"CONNECT example.org HTTP/1.1\r\n\r\n",
    b"CONNECT example.org HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\n\r\n",
    b"CONNECT example.org HTTP/1.1\r\nHost: example.org\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
    b"CONNECT example.org HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n",
    b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nContent-Length: bogus\r\n\r\n",
  ];
  for &sample in invalid_connects {
    let expected =
      tunnel_parse_connect_request(sample).expect_err("tunnel rejects invalid CONNECT");
    assert_eq!(
      stateless_parse_request(sample, ParseOptions::strict()),
      RequestOutcome::Err(expected),
      "strict CONNECT error mismatch on {sample:?}"
    );
  }
}

#[test]
fn strict_repeated_framing_headers_match_connection() {
  let samples: &[&[u8]] = &[
    b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\nContent-Length: 12\r\n\r\n",
    b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\nContent-Length: 13\r\n\r\n",
    b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
    b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: \r\nTransfer-Encoding: chunked\r\n\r\n",
  ];
  for &sample in samples {
    assert_eq!(
      stateless_parse_request(sample, ParseOptions::strict()),
      conn_parse_request(sample),
      "repeated request framing mismatch on {sample:?}"
    );
  }

  let resp_samples: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Length: 12\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Length: 13\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 12, 12\r\nContent-Length: 12\r\n\r\n",
  ];
  for &sample in resp_samples {
    assert_eq!(
      stateless_parse_response(sample, ParseOptions::strict()),
      conn_parse_response(sample),
      "repeated response Content-Length mismatch on {sample:?}"
    );
  }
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

fn tunnel_upgrade_parse_response(input: &[u8]) -> Result<usize, H1Error> {
  let mut conn = Connection::<Client, Tunnel>::new();
  let mut scratch = [0u8; 128];
  let headers: &[(&str, &[u8])] = &[
    ("Host", b"example.com"),
    ("Connection", b"Upgrade"),
    ("Upgrade", b"websocket"),
  ];
  conn
    .open_upgrade(&ORIGIN_ROOT, headers, &mut scratch)
    .expect("opening upgrade succeeds");
  match conn.handle_response(input) {
    Ok(ClientTunnelOutcome::Switched { leftover, .. }) => Ok(input.len() - leftover.len()),
    Err(Error::Protocol(err)) => Err(err),
    other => panic!("unexpected upgrade tunnel response outcome: {other:?}"),
  }
}

fn tunnel_connect_parse_response(input: &[u8]) -> Result<usize, H1Error> {
  let mut conn = Connection::<Client, Tunnel>::new();
  let mut scratch = [0u8; 128];
  conn
    .open_connect("example.com:443", HOST_ONLY, &mut scratch)
    .expect("opening CONNECT succeeds");
  match conn.handle_response(input) {
    Ok(
      ClientTunnelOutcome::Tunneled { leftover, .. }
      | ClientTunnelOutcome::Interim { leftover, .. }
      | ClientTunnelOutcome::Refused { leftover, .. },
    ) => Ok(input.len() - leftover.len()),
    Err(Error::Protocol(err)) => Err(err),
    other => panic!("unexpected CONNECT tunnel response outcome: {other:?}"),
  }
}

fn conn_head_parse_response(input: &[u8]) -> ResponseOutcome {
  let mut conn = Connection::<Client, General>::new();
  let mut scratch = [0u8; 64];
  conn
    .open_request(
      "HEAD",
      &ORIGIN_ROOT,
      HOST_ONLY,
      BodyPlan::None,
      &mut scratch,
    )
    .expect("opening HEAD succeeds");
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
      ResponseOutcome::Complete {
        consumed: items.consumed(),
        version: status.version,
        code: status.code,
        reason: status.reason.to_vec(),
        headers,
      }
    }
    Ok(None) => ResponseOutcome::Partial,
    Err(Error::Protocol(err)) => ResponseOutcome::Err(err),
    other => panic!("unexpected client HEAD response outcome: {other:?}"),
  }
}

#[test]
fn strict_101_response_matches_connection_switch_requirements() {
  let valid_101: &[&[u8]] = &[
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, upgrade\r\nUpgrade: \r\nUpgrade: h2c/1\r\n\r\n",
    b"HTTP/1.0 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
  ];
  for &sample in valid_101 {
    let expected = tunnel_upgrade_parse_response(sample).expect("tunnel accepts valid 101");
    match stateless_parse_response(sample, ParseOptions::strict()) {
      ResponseOutcome::Complete { consumed, code, .. } => {
        assert_eq!(code, 101);
        assert_eq!(consumed, expected);
      }
      other => panic!("expected Complete for {sample:?}, got {other:?}"),
    }
  }

  let invalid_101: &[&[u8]] = &[
    b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: \r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: /bad\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade, close\r\nUpgrade: websocket\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade, @\r\nUpgrade: websocket\r\n\r\n",
    b"HTTP/1.0 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n",
  ];
  for &sample in invalid_101 {
    let expected = tunnel_upgrade_parse_response(sample).expect_err("tunnel rejects invalid 101");
    assert_eq!(
      stateless_parse_response(sample, ParseOptions::strict()),
      ResponseOutcome::Err(expected),
      "strict 101 error mismatch on {sample:?}"
    );
  }
}

#[test]
fn strict_response_context_enforces_head_and_connect_precedence() {
  // HEAD responses ignore Content-Length / Transfer-Encoding framing faults
  // (RFC 9112 §6.3 item 1), while HTTP/1.0 Transfer-Encoding (§6.1) still fails.
  let head_opts = ParseOptions::strict().with_response_context(ResponseContext::Head);
  let head_samples: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: bogus\r\n\r\n",
    b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
  ];
  for &sample in head_samples {
    assert_eq!(
      stateless_parse_response(sample, head_opts),
      conn_head_parse_response(sample),
      "HEAD response context mismatch on {sample:?}"
    );
  }

  // CONNECT 2xx responses ignore Content-Length / Transfer-Encoding (§6.3
  // item 2), accept HTTP/1.0 200 without Connection: close, reject Connection:
  // close on 2xx, reject 101 (no upgrade offered), and still validate framing
  // on non-2xx refusals and HTTP/1.0 Transfer-Encoding.
  let connect_opts = ParseOptions::strict().with_response_context(ResponseContext::Connect);
  let connect_valid: &[&[u8]] = &[
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: ignored\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.0 200 Connection Established\r\n\r\n",
    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
  ];
  for &sample in connect_valid {
    let expected = tunnel_connect_parse_response(sample).expect("CONNECT tunnel accepts response");
    match stateless_parse_response(sample, connect_opts) {
      ResponseOutcome::Complete { consumed, .. } => assert_eq!(consumed, expected),
      other => panic!("expected Complete for CONNECT response {sample:?}, got {other:?}"),
    }
  }

  let connect_invalid: &[&[u8]] = &[
    b"HTTP/1.1 200 Connection Established\r\nConnection: close\r\n\r\n",
    b"HTTP/1.1 200 Connection Established\r\nConnection: @\r\n\r\n",
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"HTTP/1.0 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
  ];
  for &sample in connect_invalid {
    let expected =
      tunnel_connect_parse_response(sample).expect_err("CONNECT tunnel rejects response");
    assert_eq!(
      stateless_parse_response(sample, connect_opts),
      ResponseOutcome::Err(expected),
      "CONNECT response context error mismatch on {sample:?}"
    );
  }
}

#[test]
fn byte_and_header_caps_match_connection_exactly() {
  // 414 RequestLineTooLong when no CRLF appears within MAX_HEAD_BYTES.
  let mut long_line = b"GET /".to_vec();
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
  let mut long_head = b"GET / HTTP/1.1\r\nHost: h\r\nX-Pad: ".to_vec();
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
    let mut head = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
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

// Under Miri, bound per-case header count and case count so `h1-proto` stays
// within the per-crate Miri time budget while still exercising both `< 64 B`
// baseline and `>= 64 B` tiered SIMD paths on multi-header heads.
const MAX_AGREE_FIELDS: usize = if cfg!(miri) { 4 } else { 24 };
const MAX_CUT_FIELDS: usize = if cfg!(miri) { 4 } else { 12 };

fn stateless_proptest_config() -> ProptestConfig {
  #[cfg(miri)]
  {
    ProptestConfig {
      cases: 4,
      ..ProptestConfig::default()
    }
  }
  #[cfg(not(miri))]
  {
    ProptestConfig::default()
  }
}

proptest! {
  #![proptest_config(stateless_proptest_config())]

  #[test]
  fn valid_requests_agree_across_strict_relaxed_and_connection(
    leading_empty in 0usize..=4,
    fields in prop::collection::vec((token_name_strategy(), ows_strategy(), field_value_strategy(), ows_strategy()), 0..=MAX_AGREE_FIELDS),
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
    fields in prop::collection::vec((token_name_strategy(), ows_strategy(), field_value_strategy(), ows_strategy()), 0..=MAX_AGREE_FIELDS),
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
    fields in prop::collection::vec((token_name_strategy(), field_value_strategy()), 0..=MAX_CUT_FIELDS),
    cut_ratio in 0usize..=100,
  ) {
    let mut raw = b"GET /cut HTTP/1.1\r\nHost: h\r\n".to_vec();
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

  #[test]
  fn relaxed_accepted_absolute_targets_always_yield_some_from_all_three_accessors(
    target_bytes in prop::collection::vec(
      prop_oneof![
        Just(b'a'),
        Just(b'1'),
        Just(b'+'),
        Just(b'-'),
        Just(b'.'),
        Just(b':'),
        Just(b'/'),
        Just(b'?'),
        Just(b'#'),
        Just(b'@'),
      ],
      1..=32,
    ),
  ) {
    let target_str = core::str::from_utf8(&target_bytes).expect("ASCII strategy");
    let raw = format!("GET {target_str} HTTP/1.1\r\nHost: h\r\n\r\n");
    let mut slots = HeaderSlots::<8>::new();
    if let Ok(Some(head)) = parse_request_head_into(raw.as_bytes(), &mut slots, ParseOptions::relaxed())
      && let Target::Absolute { uri } = head.request_line().target
    {
      prop_assert_eq!(uri, target_str);
      let scheme = head.request_line().target.scheme();
      let authority = head.request_line().target.authority();
      let pq = head.request_line().target.path_and_query();
      prop_assert!(scheme.is_some());
      prop_assert!(authority.is_some_and(|a| !a.is_empty()));
      prop_assert!(pq.is_some());
    }
  }
}
