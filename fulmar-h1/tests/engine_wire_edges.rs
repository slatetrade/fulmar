//! Sans-I/O HTTP/1.1 client and server engine contract tests covering wire
//! framing, status lines, header preservation, body limits, trailers,
//! persistence, `Expect: 100-continue`, upgrade handshakes, and server timers.

use fulmar_h1::{
  engine::{
    ClientConnection, ClientEvent, Close, FieldList, InputFor, OutError, RequestStart,
    ResponseStart, ServerConnection, ServerEvent, Target,
  },
  proto::{
    Client as ProtoClient, ClientTunnelOutcome, Connection as ProtoConnection, MAX_HEAD_BYTES,
    Server as ProtoServer, ServerTunnelRequest, Tunnel as ProtoTunnel,
  },
};
use fulmar_proto::{
  BodyLength, ErrorKind, InputEnd, Limit, Limits, Phase, StatusCode, Timeouts, Version,
};
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";

fn client_engine() -> ClientConnection {
  ClientConnection::new(&Limits::client(), &Timeouts::client())
}

fn server_engine(now: Instant) -> ServerConnection {
  ServerConnection::new(&Limits::server(), &Timeouts::server(), now)
}

fn origin_request<'a>(method: &'a str, path: &'a str) -> RequestStart<'a> {
  RequestStart::new(
    method,
    Target::Origin {
      path_and_query: path,
    },
  )
  .with_host("example.test")
}

type HeaderPairs = Vec<(String, Vec<u8>)>;

struct CollectedClientExchange {
  interims: Vec<(u16, HeaderPairs)>,
  status: u16,
  version: Version,
  reason: Vec<u8>,
  length: BodyLength,
  headers: HeaderPairs,
  body: Vec<u8>,
  consumed: usize,
}

fn drive_client_response(
  conn: &mut ClientConnection,
  now: Instant,
  wire: &[u8],
  eof: Option<InputEnd>,
) -> CollectedClientExchange {
  let mut interims = Vec::new();
  let mut head: Option<(u16, Version, Vec<u8>, BodyLength, HeaderPairs)> = None;
  let mut body = Vec::new();
  let mut consumed = 0usize;
  let mut eof_sent = false;

  loop {
    let step = conn
      .handle(now, &wire[consumed..])
      .expect("client handle must succeed");
    consumed += step.consumed();
    match step.into_event() {
      Some(ClientEvent::Interim(view)) => {
        let fields = view
          .fields()
          .map(|(k, v)| (k.to_ascii_lowercase(), v.to_vec()))
          .collect();
        interims.push((view.status().code(), fields));
      }
      Some(ClientEvent::Response(view)) => {
        let fields = view
          .fields()
          .map(|(k, v)| (k.to_ascii_lowercase(), v.to_vec()))
          .collect();
        head = Some((
          view.status().code(),
          view.version(),
          view.reason().to_vec(),
          view.length(),
          fields,
        ));
        conn.want_body(now);
      }
      Some(ClientEvent::Data(chunk)) => body.extend_from_slice(chunk),
      Some(ClientEvent::Trailer(_)) => {}
      Some(ClientEvent::End) => {
        let (status, version, reason, length, headers) =
          head.expect("final response head must precede End");
        return CollectedClientExchange {
          interims,
          status,
          version,
          reason,
          length,
          headers,
          body,
          consumed,
        };
      }
      Some(other) => panic!("unexpected client event: {other:?}"),
      None => {
        if let Some(end) = eof
          && !eof_sent
        {
          eof_sent = true;
          conn.handle_eof(now, end);
          continue;
        }
        panic!(
          "client stalled after consuming {consumed} of {} bytes",
          wire.len()
        );
      }
    }
  }
}

fn head_section_str(wire: &[u8]) -> String {
  let end = wire
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .map_or(wire.len(), |p| p + 4);
  String::from_utf8_lossy(&wire[..end]).to_ascii_lowercase()
}

fn has_header_name(wire: &[u8], name_lower: &str) -> bool {
  let head = head_section_str(wire);
  let mut lines = head.split("\r\n");
  let _start_line = lines.next();
  lines
    .filter(|line| !line.is_empty())
    .any(|line| line.split_once(':').is_some_and(|(n, _)| n == name_lower))
}

fn count_header_line(wire: &[u8], expected_lower: &str) -> usize {
  let head = head_section_str(wire);
  head
    .split("\r\n")
    .skip(1)
    .filter(|line| *line == expected_lower)
    .count()
}

/// RFC 9112 §4: client connection surfaces non-canonical and empty response
/// reason-phrases alongside headers and body while keeping the connection reusable.
#[test]
fn client_surfaces_non_canonical_and_empty_reason_phrases_with_headers_and_body() {
  let now = Instant::now();
  let mut conn = client_engine();
  let mut out = [0u8; 256];

  type ReasonCase<'a> = (&'a [u8], u16, &'a [u8], &'a [u8]);

  let cases: [ReasonCase<'_>; 3] = [
    (
      b"HTTP/1.1 200 Custom Kettle Ready\r\nX-Note: alpha\r\nContent-Length: 5\r\n\r\nhello",
      200,
      b"Custom Kettle Ready",
      b"hello",
    ),
    (
      b"HTTP/1.1 404 Missing Resource\r\nX-Note: beta\r\nContent-Length: 4\r\n\r\ngone",
      404,
      b"Missing Resource",
      b"gone",
    ),
    (
      b"HTTP/1.1 200 \r\nX-Note: gamma\r\nContent-Length: 2\r\n\r\nok",
      200,
      b"",
      b"ok",
    ),
  ];

  for (wire, expected_status, expected_reason, expected_body) in cases {
    let n = conn
      .send_request(now, origin_request("GET", "/status"), &mut out)
      .expect("send request");
    conn.handle_sent(now, n, 0, true);

    let got = drive_client_response(&mut conn, now, wire, None);
    assert_eq!(got.status, expected_status);
    assert_eq!(got.version, Version::Http11);
    assert_eq!(got.reason.as_slice(), expected_reason);
    assert_eq!(got.length, BodyLength::Exact(expected_body.len() as u64));
    assert_eq!(got.body.as_slice(), expected_body);
    assert!(got.headers.iter().any(|(k, _)| k == "x-note"));
    assert!(conn.is_reusable());
  }
}

/// RFC 8297 §2 & RFC 9110 §15.2: server emits multiple `103 Early Hints` interim
/// heads with their header fields followed by a final `200 OK` response.
#[test]
fn server_writes_multiple_103_early_hints_before_final_200() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let req = b"GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n";
  let step = srv.handle(now, req).expect("request head");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let mut wire = Vec::new();
  let mut out = [0u8; 512];

  let hint_one: &[(&str, &[u8])] = &[("link", b"</style.css>; rel=preload; as=style")];
  let n1 = srv
    .inform(
      now,
      StatusCode::EARLY_HINTS,
      FieldList::from(hint_one),
      &mut out,
    )
    .expect("first 103");
  assert_eq!(
    &out[..n1],
    b"HTTP/1.1 103 \r\nlink: </style.css>; rel=preload; as=style\r\n\r\n"
  );
  wire.extend_from_slice(&out[..n1]);
  srv.handle_sent(now, n1, 0);

  let hint_two: &[(&str, &[u8])] = &[
    ("link", b"</app.js>; rel=preload; as=script"),
    ("x-hint", b"second"),
  ];
  let n2 = srv
    .inform(
      now,
      StatusCode::EARLY_HINTS,
      FieldList::from(hint_two),
      &mut out,
    )
    .expect("second 103");
  assert_eq!(
    &out[..n2],
    b"HTTP/1.1 103 \r\nlink: </app.js>; rel=preload; as=script\r\nx-hint: second\r\n\r\n"
  );
  wire.extend_from_slice(&out[..n2]);
  srv.handle_sent(now, n2, 0);

  let n3 = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(4))
        .with_date(DATE),
      &mut out,
    )
    .expect("final 200 head");
  assert!(out[..n3].starts_with(b"HTTP/1.1 200 OK\r\n"));
  assert!(head_section_str(&out[..n3]).contains("content-length: 4\r\n"));
  wire.extend_from_slice(&out[..n3]);

  let framing = srv.frame_data(4, &mut out).expect("frame body");
  wire.extend_from_slice(&out[..framing.prefix]);
  wire.extend_from_slice(b"body");
  wire.extend_from_slice(framing.suffix);
  let n_end = srv
    .finish(now, FieldList::default(), &mut out)
    .expect("finish 200");
  wire.extend_from_slice(&out[..n_end]);
  srv.handle_sent(now, n3 + 4 + n_end, 0);
  assert_eq!(srv.input_for(), InputFor::Head);

  // Round-trip the emitted bytes through the client engine.
  let mut cli = client_engine();
  let req_n = cli
    .send_request(now, origin_request("GET", "/page"), &mut out)
    .expect("client request");
  cli.handle_sent(now, req_n, 0, true);
  let parsed = drive_client_response(&mut cli, now, &wire, None);
  assert_eq!(parsed.interims.len(), 2);
  assert_eq!(parsed.interims[0].0, 103);
  assert_eq!(
    parsed.interims[0].1,
    [(
      "link".to_owned(),
      b"</style.css>; rel=preload; as=style".to_vec()
    )]
  );
  assert_eq!(parsed.interims[1].0, 103);
  assert_eq!(
    parsed.interims[1].1,
    [
      (
        "link".to_owned(),
        b"</app.js>; rel=preload; as=script".to_vec()
      ),
      ("x-hint".to_owned(), b"second".to_vec()),
    ]
  );
  assert_eq!(parsed.status, 200);
  assert_eq!(parsed.body, b"body");
  assert!(cli.is_reusable());
}

/// RFC 2518 §10.1 & RFC 9110 §15.2: server emits a `102 Processing` interim
/// response followed by a final `200 OK` response.
#[test]
fn server_writes_102_processing_before_final_200() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let req = b"POST /job HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n";
  let step = srv.handle(now, req).expect("request head");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let mut wire = Vec::new();
  let mut out = [0u8; 512];
  let status_102 = StatusCode::new(102).expect("102 is valid");
  let fields_102: &[(&str, &[u8])] = &[("x-stage", b"running")];
  let n1 = srv
    .inform(now, status_102, FieldList::from(fields_102), &mut out)
    .expect("102 interim");
  assert_eq!(&out[..n1], b"HTTP/1.1 102 \r\nx-stage: running\r\n\r\n");
  wire.extend_from_slice(&out[..n1]);
  srv.handle_sent(now, n1, 0);

  let n2 = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(4))
        .with_date(DATE),
      &mut out,
    )
    .expect("final 200");
  wire.extend_from_slice(&out[..n2]);
  let framing = srv.frame_data(4, &mut out).expect("frame body");
  wire.extend_from_slice(&out[..framing.prefix]);
  wire.extend_from_slice(b"done");
  wire.extend_from_slice(framing.suffix);
  let n3 = srv
    .finish(now, FieldList::default(), &mut out)
    .expect("finish");
  wire.extend_from_slice(&out[..n3]);
  srv.handle_sent(now, n2 + 4 + n3, 0);

  let mut cli = client_engine();
  let req_n = cli
    .send_request(now, origin_request("POST", "/job"), &mut out)
    .expect("client request");
  cli.handle_sent(now, req_n, 0, true);
  let parsed = drive_client_response(&mut cli, now, &wire, None);
  assert_eq!(parsed.interims.len(), 1);
  assert_eq!(parsed.interims[0].0, 102);
  assert_eq!(
    parsed.interims[0].1,
    [("x-stage".to_owned(), b"running".to_vec())]
  );
  assert_eq!(parsed.status, 200);
  assert_eq!(parsed.body, b"done");
  assert!(cli.is_reusable());
}

/// RFC 9110 §5.4: HTTP/1.1 client enforces the 16 KiB head-size ceiling at its
/// exact byte boundary (accepting `MAX_HEAD_BYTES` and rejecting `MAX_HEAD_BYTES + 1`),
/// regardless of a smaller `Limits::max_head_bytes` override.
#[test]
fn client_enforces_fixed_16kib_head_limit_at_exact_boundary() {
  let now = Instant::now();

  let build_response_with_head_len = |target_head_len: usize| -> Vec<u8> {
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: ";
    let suffix = b"\r\n\r\n";
    let pad_len = target_head_len - prefix.len() - suffix.len();
    let mut wire = Vec::with_capacity(target_head_len + 2);
    wire.extend_from_slice(prefix);
    wire.resize(prefix.len() + pad_len, b'a');
    wire.extend_from_slice(suffix);
    assert_eq!(wire.len(), target_head_len);
    wire.extend_from_slice(b"ok");
    wire
  };

  for limits in [Limits::client(), Limits::client().with_max_head_bytes(512)] {
    // Exact 16 KiB head is accepted and leaves the connection reusable.
    let mut conn = ClientConnection::new(&limits, &Timeouts::client());
    let mut out = [0u8; 256];
    let n = conn
      .send_request(now, origin_request("GET", "/exact"), &mut out)
      .expect("send exact");
    conn.handle_sent(now, n, 0, true);
    let exact_wire = build_response_with_head_len(MAX_HEAD_BYTES);
    let parsed = drive_client_response(&mut conn, now, &exact_wire, None);
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body, b"ok");
    assert!(conn.is_reusable());

    // 16 KiB + 1 head is rejected with Limit::Head and cannot be reused.
    let n = conn
      .send_request(now, origin_request("GET", "/over"), &mut out)
      .expect("send over");
    conn.handle_sent(now, n, 0, true);
    let over_wire = build_response_with_head_len(MAX_HEAD_BYTES + 1);
    let fault = conn
      .handle(now, &over_wire)
      .expect_err("head exceeding 16 KiB must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    assert!(!conn.is_reusable());
  }
}

/// RFC 9112 §9.6: client omits `Connection` when persistent, emits a single
/// `Connection: close` when requested, and enforces non-reuse even if the server
/// replies without `Connection: close`.
#[test]
fn client_connection_close_header_omitted_when_persistent_and_single_when_closing() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // 1. Persistent request omits `Connection` and remains reusable.
  {
    let mut conn = client_engine();
    let n = conn
      .send_request(now, origin_request("GET", "/keep"), &mut out)
      .expect("persistent request");
    assert!(!has_header_name(&out[..n], "connection"));
    conn.handle_sent(now, n, 0, true);
    let resp = drive_client_response(
      &mut conn,
      now,
      b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert_eq!(resp.body, b"ok");
    assert!(conn.is_reusable());
  }

  // 2. Client requests `Connection: close` on a bodiless GET; server omits `Connection: close`.
  {
    let mut conn = client_engine();
    let fields: &[(&str, &[u8])] = &[("connection", b"close")];
    let n = conn
      .send_request(
        now,
        origin_request("GET", "/close-get").with_fields(FieldList::from(fields)),
        &mut out,
      )
      .expect("closing GET");
    assert_eq!(count_header_line(&out[..n], "connection: close"), 1);
    conn.handle_sent(now, n, 0, true);
    let resp = drive_client_response(
      &mut conn,
      now,
      b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert_eq!(resp.body, b"ok");
    assert!(
      !conn.is_reusable(),
      "client-stated Connection: close must prevent reuse even when server stays keep-alive"
    );
    assert!(matches!(
      conn.send_request(now, origin_request("GET", "/after"), &mut out),
      Err(OutError::Refused(_))
    ));
  }

  // 3. Client requests `Connection: close` with a chunked body; server omits `Connection: close`.
  {
    let mut conn = client_engine();
    let fields: &[(&str, &[u8])] = &[("connection", b"close")];
    let n = conn
      .send_request(
        now,
        origin_request("POST", "/close-chunked")
          .with_body(BodyLength::Unknown)
          .with_fields(FieldList::from(fields)),
        &mut out,
      )
      .expect("closing chunked POST");
    assert_eq!(count_header_line(&out[..n], "connection: close"), 1);
    assert!(head_section_str(&out[..n]).contains("transfer-encoding: chunked\r\n"));
    let framing = conn.frame_data(4, &mut out).expect("chunk frame");
    let end_n = conn
      .finish(now, FieldList::default(), &mut out)
      .expect("finish chunked");
    conn.handle_sent(
      now,
      n + framing.prefix + 4 + framing.suffix.len() + end_n,
      0,
      true,
    );

    let resp = drive_client_response(
      &mut conn,
      now,
      b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert_eq!(resp.body, b"ok");
    assert!(!conn.is_reusable());
  }
}

/// RFC 9110 §7.6.1: client preserves caller-supplied hop-by-hop connection options
/// and the named hop-by-hop header fields verbatim on outbound requests.
#[test]
fn client_preserves_connection_hop_by_hop_options_and_named_headers() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // With `close, x-hop`: both headers arrive intact and connection closes after response.
  {
    let mut conn = client_engine();
    let fields: &[(&str, &[u8])] = &[("connection", b"close, x-hop"), ("x-hop", b"opaque-val")];
    let n = conn
      .send_request(
        now,
        origin_request("GET", "/hop-close").with_fields(FieldList::from(fields)),
        &mut out,
      )
      .expect("send request");
    let head = head_section_str(&out[..n]);
    assert!(head.contains("connection: close, x-hop\r\n"), "{head}");
    assert!(head.contains("x-hop: opaque-val\r\n"), "{head}");
    conn.handle_sent(now, n, 0, true);
    let _ = drive_client_response(
      &mut conn,
      now,
      b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert!(!conn.is_reusable());
  }

  // With `x-hop` alone: both headers arrive intact and connection remains reusable.
  {
    let mut conn = client_engine();
    let fields: &[(&str, &[u8])] = &[("connection", b"x-hop"), ("x-hop", b"keep-val")];
    let n = conn
      .send_request(
        now,
        origin_request("GET", "/hop-keep").with_fields(FieldList::from(fields)),
        &mut out,
      )
      .expect("send request");
    let head = head_section_str(&out[..n]);
    assert!(head.contains("connection: x-hop\r\n"), "{head}");
    assert!(head.contains("x-hop: keep-val\r\n"), "{head}");
    conn.handle_sent(now, n, 0, true);
    let _ = drive_client_response(
      &mut conn,
      now,
      b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert!(conn.is_reusable());
  }
}

/// RFC 9112 §9.3: an HTTP/1.1 `200 OK` carrying a `Keep-Alive` header delivers
/// its full body cleanly and keeps the connection persistent.
#[test]
fn client_delivers_200_body_cleanly_with_keep_alive_header() {
  let now = Instant::now();
  let mut conn = client_engine();
  let mut out = [0u8; 256];

  let n = conn
    .send_request(now, origin_request("GET", "/ka-counted"), &mut out)
    .expect("request 1");
  conn.handle_sent(now, n, 0, true);
  let resp1 = drive_client_response(
    &mut conn,
    now,
    b"HTTP/1.1 200 OK\r\nKeep-Alive: timeout=15, max=200\r\nContent-Length: 11\r\n\r\nhello world",
    None,
  );
  assert_eq!(resp1.status, 200);
  assert_eq!(resp1.body, b"hello world");
  assert!(
    resp1
      .headers
      .iter()
      .any(|(k, v)| k == "keep-alive" && v == b"timeout=15, max=200")
  );
  assert!(conn.is_reusable());

  let n = conn
    .send_request(now, origin_request("GET", "/ka-chunked"), &mut out)
    .expect("request 2");
  conn.handle_sent(now, n, 0, true);
  let resp2 = drive_client_response(
    &mut conn,
    now,
    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=30\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nchunk\r\n0\r\n\r\n",
    None,
  );
  assert_eq!(resp2.status, 200);
  assert_eq!(resp2.body, b"chunk");
  assert!(conn.is_reusable());
}

/// RFC 9110 §7.8: an HTTP/1.1 `200 OK` carrying an `Upgrade` header delivers its
/// body normally as HTTP/1.1 without switching protocols.
#[test]
fn client_delivers_200_body_normally_when_upgrade_header_present() {
  let now = Instant::now();
  let mut out = [0u8; 256];

  for offer_upgrade in [false, true] {
    let mut conn = client_engine();
    let mut start = origin_request("GET", "/plain");
    if offer_upgrade {
      start = start.with_upgrade("h2c");
    }
    let n = conn.send_request(now, start, &mut out).expect("send");
    conn.handle_sent(now, n, 0, true);

    let wire = b"HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nContent-Length: 12\r\n\r\nplain-entity";
    let resp = drive_client_response(&mut conn, now, wire, None);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"plain-entity");
    assert!(
      resp
        .headers
        .iter()
        .any(|(k, v)| k == "upgrade" && v == b"h2c")
    );
    assert!(conn.is_reusable());
  }
}

/// RFC 9112 §6.3: client discards any response carrying signed, empty,
/// non-numeric, or conflicting `Content-Length`, latches a protocol fault,
/// and refuses reuse.
#[test]
fn client_rejects_malformed_empty_signed_and_conflicting_response_content_length() {
  let now = Instant::now();
  let mut out = [0u8; 256];
  let bad_responses: [&[u8]; 6] = [
    b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
    b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 7\r\n\r\n1234",
    b"HTTP/1.1 200 OK\r\nContent-Length: 4, 7\r\n\r\n1234",
    b"HTTP/1.1 200 OK\r\nContent-Length: 3abc\r\n\r\nabc",
  ];

  for wire in bad_responses {
    let mut conn = client_engine();
    let n = conn
      .send_request(now, origin_request("GET", "/bad-cl"), &mut out)
      .expect("send request");
    conn.handle_sent(now, n, 0, true);

    let fault = conn
      .handle(now, wire)
      .expect_err("malformed Content-Length must fail without delivering response");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    assert!(!conn.is_reusable());

    let sticky = conn
      .handle(now, b"")
      .expect_err("protocol fault must remain latched");
    assert_eq!(sticky.kind(), ErrorKind::Protocol);
    assert!(matches!(
      conn.send_request(now, origin_request("GET", "/retry"), &mut out),
      Err(OutError::Refused(_))
    ));
  }
}

/// RFC 9112 §6.3: unknown-length `GET` request bodies are framed directly with
/// `transfer-encoding: chunked` rather than dropped or synthesized as `content-length`.
#[test]
fn client_frames_unknown_length_get_with_chunked_encoding() {
  let now = Instant::now();
  let mut conn = client_engine();
  let mut out = [0u8; 512];

  let n = conn
    .send_request(
      now,
      origin_request("GET", "/stream-get").with_body(BodyLength::Unknown),
      &mut out,
    )
    .expect("chunked GET head");
  let head = head_section_str(&out[..n]);
  assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
  assert!(!has_header_name(&out[..n], "content-length"));
  assert!(conn.may_send_body());

  let mut body_wire = Vec::new();
  let framing = conn.frame_data(5, &mut out).expect("frame chunk");
  body_wire.extend_from_slice(&out[..framing.prefix]);
  body_wire.extend_from_slice(b"chunk");
  body_wire.extend_from_slice(framing.suffix);
  let fin = conn
    .finish(now, FieldList::default(), &mut out)
    .expect("finish chunked GET");
  body_wire.extend_from_slice(&out[..fin]);
  assert_eq!(body_wire, b"5\r\nchunk\r\n0\r\n\r\n");
  assert!(!conn.may_send_body());
}

/// RFC 9112 §6.3: a `GET` request with an explicit positive body length emits
/// `content-length` and frames the exact body octets.
#[test]
fn client_sends_content_length_and_payload_for_positive_length_get() {
  let now = Instant::now();
  let mut conn = client_engine();
  let mut out = [0u8; 512];

  let n = conn
    .send_request(
      now,
      origin_request("GET", "/query").with_body(BodyLength::Exact(11)),
      &mut out,
    )
    .expect("counted GET head");
  assert_eq!(
    &out[..n],
    b"GET /query HTTP/1.1\r\nhost: example.test\r\ncontent-length: 11\r\n\r\n"
  );
  assert!(conn.may_send_body());
  assert!(!conn.body_is_full());

  let framing = conn.frame_data(11, &mut out).expect("frame payload");
  assert_eq!(framing.prefix, 0);
  assert!(framing.suffix.is_empty());
  assert!(conn.body_is_full());

  let fin = conn
    .finish(now, FieldList::default(), &mut out)
    .expect("finish counted GET");
  assert_eq!(fin, 0);
  conn.handle_sent(now, n + 11, 0, true);
  let resp = drive_client_response(
    &mut conn,
    now,
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    None,
  );
  assert_eq!(resp.body, b"ok");
  assert!(conn.is_reusable());
}

/// RFC 9110 §9.3.2 & RFC 9112 §6.3: `HEAD` responses strip/omit
/// `Transfer-Encoding`, preserve explicit `Content-Length` without synthesizing
/// one from `BodyLength`, send zero body octets, and stay persistent.
#[test]
fn server_head_response_preserves_explicit_content_length_and_strips_transfer_encoding() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  // 1. Unknown body + trailers + caller Transfer-Encoding + explicit Content-Length.
  let step = srv
    .handle(now, b"HEAD /item HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("HEAD 1");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let caller_fields: &[(&str, &[u8])] = &[
    ("transfer-encoding", b"chunked"),
    ("content-length", b"9001"),
    ("x-tag", b"v1"),
  ];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Unknown)
        .with_trailers(true)
        .with_fields(FieldList::from(caller_fields))
        .with_date(DATE),
      &mut out,
    )
    .expect("HEAD 1 respond");
  let head = head_section_str(&out[..n]);
  assert!(head.starts_with("http/1.1 200 ok\r\n"), "{head}");
  assert!(!has_header_name(&out[..n], "transfer-encoding"), "{head}");
  assert!(head.contains("content-length: 9001\r\n"), "{head}");
  assert!(head.contains("x-tag: v1\r\n"), "{head}");
  assert!(!srv.takes_body());
  assert_eq!(srv.finish(now, FieldList::default(), &mut out), Ok(0));
  srv.handle_sent(now, n, 0);
  assert_eq!(srv.input_for(), InputFor::Head);

  // 2. HEAD with positive BodyLength and no explicit Content-Length must not synthesize one.
  let step = srv
    .handle(now, b"HEAD /no-cl HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("HEAD 2");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(123))
        .with_date(DATE),
      &mut out,
    )
    .expect("HEAD 2 respond");
  assert!(!has_header_name(&out[..n], "content-length"));
  assert!(!has_header_name(&out[..n], "transfer-encoding"));
  assert!(!srv.takes_body());
  srv.handle_sent(now, n, 0);

  // 3. Follow-up GET on the same connection succeeds cleanly.
  let step = srv
    .handle(now, b"GET /after HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("follow-up GET");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
}

/// RFC 9110 §8.6 & §15.3.5: a `204 No Content` response preserves an explicit
/// `Content-Type` header while stripping `Content-Length` and `Transfer-Encoding`.
#[test]
fn server_204_preserves_content_type_and_suppresses_framing() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  let step = srv
    .handle(now, b"DELETE /res HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("DELETE head");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let caller_fields: &[(&str, &[u8])] = &[
    ("content-type", b"application/json"),
    ("content-length", b"12"),
    ("transfer-encoding", b"chunked"),
  ];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::NO_CONTENT)
        .with_body(BodyLength::Exact(12))
        .with_fields(FieldList::from(caller_fields))
        .with_date(DATE),
      &mut out,
    )
    .expect("204 respond");
  let head = head_section_str(&out[..n]);
  assert!(head.starts_with("http/1.1 204 no content\r\n"), "{head}");
  assert!(
    head.contains("content-type: application/json\r\n"),
    "{head}"
  );
  assert!(!has_header_name(&out[..n], "content-length"), "{head}");
  assert!(!has_header_name(&out[..n], "transfer-encoding"), "{head}");
  assert!(!srv.takes_body());
  assert_eq!(srv.finish(now, FieldList::default(), &mut out), Ok(0));
}

/// RFC 9112 §6.1, §6.3 & RFC 9110 §15.4.5: `304 Not Modified` suppresses body
/// and `Transfer-Encoding`, does not synthesize `Content-Length` from `BodyLength`,
/// preserves explicit `Content-Length`, and keeps keep-alive connections synchronized.
#[test]
fn server_304_omits_transfer_encoding_and_does_not_synthesize_content_length() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  // 1. Unknown body + trailers + caller Transfer-Encoding -> TE omitted, no CL synthesized.
  let step = srv
    .handle(now, b"GET /cached-a HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("GET 1");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let te_fields: &[(&str, &[u8])] = &[("transfer-encoding", b"chunked"), ("etag", b"\"v1\"")];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::NOT_MODIFIED)
        .with_body(BodyLength::Unknown)
        .with_trailers(true)
        .with_fields(FieldList::from(te_fields))
        .with_date(DATE),
      &mut out,
    )
    .expect("304 unknown respond");
  let head = head_section_str(&out[..n]);
  assert!(head.starts_with("http/1.1 304 not modified\r\n"), "{head}");
  assert!(head.contains("etag: \"v1\"\r\n"), "{head}");
  assert!(!has_header_name(&out[..n], "transfer-encoding"), "{head}");
  assert!(!has_header_name(&out[..n], "content-length"), "{head}");
  assert!(!srv.takes_body());
  srv.handle_sent(now, n, 0);

  // 2. Positive BodyLength::Exact(256) without explicit CL -> must not synthesize CL.
  let step = srv
    .handle(now, b"GET /cached-b HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("GET 2");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let etag_only: &[(&str, &[u8])] = &[("etag", b"\"v2\"")];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::NOT_MODIFIED)
        .with_body(BodyLength::Exact(256))
        .with_fields(FieldList::from(etag_only))
        .with_date(DATE),
      &mut out,
    )
    .expect("304 exact respond");
  let head = head_section_str(&out[..n]);
  assert!(head.contains("etag: \"v2\"\r\n"), "{head}");
  assert!(!has_header_name(&out[..n], "content-length"), "{head}");
  assert!(!srv.takes_body());
  srv.handle_sent(now, n, 0);

  // 3. Explicit caller Content-Length on 304 is preserved.
  let step = srv
    .handle(now, b"GET /cached-c HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("GET 3");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let explicit_cl: &[(&str, &[u8])] = &[("content-length", b"512")];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::NOT_MODIFIED)
        .with_fields(FieldList::from(explicit_cl))
        .with_date(DATE),
      &mut out,
    )
    .expect("304 explicit CL");
  assert!(head_section_str(&out[..n]).contains("content-length: 512\r\n"));
  srv.handle_sent(now, n, 0);
  assert_eq!(srv.input_for(), InputFor::Head);
}

/// RFC 9112 §7.1.2: encoding 100,000 outbound chunked response trailers reports
/// exact buffer size on short output and encodes cleanly without panicking or hanging.
#[test]
fn server_emits_100000_chunked_response_trailers_without_panicking() {
  const TRAILER_COUNT: usize = 100_000;
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut head_buf = [0u8; 256];

  let step = srv
    .handle(
      now,
      b"GET /many-trailers HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .expect("GET head");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let n_head = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Unknown)
        .with_trailers(true)
        .with_date(DATE),
      &mut head_buf,
    )
    .expect("chunked head");
  assert!(head_section_str(&head_buf[..n_head]).contains("transfer-encoding: chunked\r\n"));

  let framing = srv.frame_data(2, &mut head_buf).expect("chunk frame");
  assert_eq!(&head_buf[..framing.prefix], b"2\r\n");

  let trailers: Vec<(&str, &[u8])> = vec![("x-t", b"1".as_slice()); TRAILER_COUNT];
  // Each line is `x-t: 1\r\n` (8 bytes), prefixed by `0\r\n` (3 bytes) and terminated by `\r\n` (2 bytes).
  let expected_len = 3 + TRAILER_COUNT * 8 + 2;

  let mut tiny = [0u8; 64];
  assert_eq!(
    srv.finish(now, FieldList::from(trailers.as_slice()), &mut tiny),
    Err(OutError::Full(expected_len))
  );

  let mut big = vec![0u8; expected_len];
  let written = srv
    .finish(now, FieldList::from(trailers.as_slice()), &mut big)
    .expect("100,000 trailers encode cleanly");
  assert_eq!(written, expected_len);
  assert!(big.starts_with(b"0\r\nx-t: 1\r\n"));
  assert!(big.ends_with(b"x-t: 1\r\n\r\n"));

  srv.handle_sent(
    now,
    n_head + framing.prefix + 2 + framing.suffix.len() + written,
    0,
  );
  assert_eq!(srv.input_for(), InputFor::Head);
  assert_eq!(srv.closing(), None);
}

/// RFC 9112 §7.1.2 & §9.6: abandoning a chunked request body on a
/// `Connection: close` request closes the connection without dispatching any
/// pipelined request behind it.
#[test]
fn server_abandoning_chunked_body_with_connection_close_skips_pipelined_follower() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  let pipelined = b"POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /second HTTP/1.1\r\nHost: example.test\r\n\r\n";
  let step = srv.handle(now, pipelined).expect("first head");
  let consumed = step.consumed();
  let Some(ServerEvent::Request(view)) = step.into_event() else {
    panic!("expected first request");
  };
  assert_eq!(view.length(), BodyLength::Unknown);
  let rest = &pipelined[consumed..];

  srv.abandon_body(now);
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond 200");
  assert!(head_section_str(&out[..n]).contains("connection: close\r\n"));
  srv.handle_sent(now, n, 0);

  assert_eq!(srv.input_for(), InputFor::Nobody);
  assert_eq!(srv.closing(), Some(Close::Staged));

  let after = srv.handle(now, rest).expect("ignored trailing pipeline");
  assert_eq!(after.consumed(), 0);
  assert!(after.into_event().is_none());
}

/// RFC 9112 §4: status lines always emit the mandatory SP between the 3-digit
/// status code and the reason-phrase, even when the reason-phrase is empty.
#[test]
fn server_emits_mandatory_sp_for_empty_reason_status_codes() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut cli = client_engine();
  let mut out = [0u8; 256];

  for (code, expected_prefix) in [
    (299u16, b"HTTP/1.1 299 \r\n".as_slice()),
    (599u16, b"HTTP/1.1 599 \r\n".as_slice()),
  ] {
    let step = srv
      .handle(now, b"GET /code HTTP/1.1\r\nHost: example.test\r\n\r\n")
      .expect("request");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let status = StatusCode::new(code).expect("valid status code");
    assert!(status.reason().is_empty());
    let n = srv
      .respond(now, ResponseStart::new(status).with_date(DATE), &mut out)
      .expect("respond");
    assert!(
      out[..n].starts_with(expected_prefix),
      "expected mandatory SP after {code}: {:?}",
      String::from_utf8_lossy(&out[..n])
    );
    srv.handle_sent(now, n, 0);

    let mut req_out = [0u8; 256];
    let rn = cli
      .send_request(now, origin_request("GET", "/code"), &mut req_out)
      .expect("client send");
    cli.handle_sent(now, rn, 0, true);
    let parsed = drive_client_response(&mut cli, now, &out[..n], None);
    assert_eq!(parsed.status, code);
    assert!(parsed.reason.is_empty());
    assert!(cli.is_reusable());
  }
}

/// RFC 9112 §9.3: HTTP/1.1 connections persist across varied sequential exchanges
/// (GET, `Content-Length: 0`, `204`, chunked, comma-listed keep-alive, and distinct
/// `Host` headers) without emitting an unnecessary `Connection` response header.
#[test]
fn server_http11_keep_alive_across_varied_exchanges_omits_connection_header() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  // 1. GET with Host: alpha.example -> counted 200 OK.
  let step = srv
    .handle(now, b"GET /one HTTP/1.1\r\nHost: alpha.example\r\n\r\n")
    .expect("req 1");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(3))
        .with_date(DATE),
      &mut out,
    )
    .expect("resp 1");
  assert!(!has_header_name(&out[..n], "connection"));
  let _ = srv.frame_data(3, &mut out).expect("frame 1");
  let _ = srv
    .finish(now, FieldList::default(), &mut out)
    .expect("fin 1");
  srv.handle_sent(now, n + 3, 0);

  // 2. POST Content-Length: 0 with Host: beta.example -> empty 200 OK.
  let step = srv
    .handle(
      now,
      b"POST /zero HTTP/1.1\r\nHost: beta.example\r\nContent-Length: 0\r\n\r\n",
    )
    .expect("req 2");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 2");
  assert!(!has_header_name(&out[..n], "connection"));
  srv.handle_sent(now, n, 0);

  // 3. DELETE with explicit Connection: keep-alive and Host: gamma.example -> 204.
  let step = srv
    .handle(
      now,
      b"DELETE /gone HTTP/1.1\r\nHost: gamma.example\r\nConnection: keep-alive\r\n\r\n",
    )
    .expect("req 3");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::NO_CONTENT).with_date(DATE),
      &mut out,
    )
    .expect("resp 3");
  assert!(!has_header_name(&out[..n], "connection"));
  srv.handle_sent(now, n, 0);

  // 4. Chunked POST with comma-listed Connection: x-opt, keep-alive and Host: delta.example.
  let req4 = b"POST /chunk HTTP/1.1\r\nHost: delta.example\r\nConnection: x-opt, keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
  let step = srv.handle(now, req4).expect("req 4");
  let mut pos = step.consumed();
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  srv.want_body(now);
  let step = srv.handle(now, &req4[pos..]).expect("req 4 data");
  pos += step.consumed();
  assert!(matches!(step.into_event(), Some(ServerEvent::Data(b"abc"))));
  let step = srv.handle(now, &req4[pos..]).expect("req 4 end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));

  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Unknown)
        .with_date(DATE),
      &mut out,
    )
    .expect("resp 4");
  assert!(!has_header_name(&out[..n], "connection"));
  let f4 = srv.frame_data(3, &mut out).expect("frame 4");
  let fin4 = srv
    .finish(now, FieldList::default(), &mut out)
    .expect("fin 4");
  srv.handle_sent(now, n + f4.prefix + 3 + f4.suffix.len() + fin4, 0);

  // 5. Follow-up GET with Host: epsilon.example succeeds on the same connection.
  let step = srv
    .handle(now, b"GET /five HTTP/1.1\r\nHost: epsilon.example\r\n\r\n")
    .expect("req 5");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 5");
  assert!(!has_header_name(&out[..n], "connection"));
  srv.handle_sent(now, n, 0);
  assert_eq!(srv.closing(), None);
  assert_eq!(srv.input_for(), InputFor::Head);
}

/// RFC 9112 §9.3: HTTP/1.0 `Connection: keep-alive` persists across server `204`
/// and `304` responses (echoing `connection: keep-alive`), and the client keeps
/// an HTTP/1.0 `Connection: keep-alive` + `Content-Length: 0` connection reusable.
#[test]
fn http10_keep_alive_persists_across_server_204_304_and_client_cl_zero() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // Server side: HTTP/1.0 keep-alive persists across 204, 304, and 200.
  {
    let mut srv = server_engine(now);
    for (path, status) in [
      ("/a", StatusCode::NO_CONTENT),
      ("/b", StatusCode::NOT_MODIFIED),
      ("/c", StatusCode::OK),
    ] {
      let req = format!("GET {path} HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
      let step = srv.handle(now, req.as_bytes()).expect("http/1.0 req");
      let Some(ServerEvent::Request(view)) = step.into_event() else {
        panic!("expected request");
      };
      assert_eq!(view.version(), Version::Http10);

      let n = srv
        .respond(now, ResponseStart::new(status).with_date(DATE), &mut out)
        .expect("http/1.0 resp");
      let head = head_section_str(&out[..n]);
      assert!(
        head.contains("connection: keep-alive\r\n"),
        "HTTP/1.0 keep-alive response for {status} must echo connection: keep-alive: {head}"
      );
      srv.handle_sent(now, n, 0);
      assert_eq!(srv.closing(), None);
      assert_eq!(srv.input_for(), InputFor::Head);
    }
  }

  // Client side: HTTP/1.0 Connection: keep-alive + Content-Length: 0 remains reusable.
  {
    let mut cli = client_engine();
    let n = cli
      .send_request(now, origin_request("GET", "/one"), &mut out)
      .expect("req 1");
    cli.handle_sent(now, n, 0, true);
    let r1 = drive_client_response(
      &mut cli,
      now,
      b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
      None,
    );
    assert_eq!(r1.version, Version::Http10);
    assert_eq!(r1.length, BodyLength::Exact(0));
    assert!(r1.body.is_empty());
    assert!(cli.is_reusable());

    let n = cli
      .send_request(now, origin_request("GET", "/two"), &mut out)
      .expect("req 2 on reused HTTP/1.0 conn");
    cli.handle_sent(now, n, 0, true);
    let r2 = drive_client_response(
      &mut cli,
      now,
      b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
      None,
    );
    assert_eq!(r2.body, b"ok");
    assert!(cli.is_reusable());
  }
}

/// RFC 9112 §9.6: `Connection: close` on a response overrides `keep-alive`
/// (whether on one line or split lines), closes behind `204` and large counted
/// bodies, stops reading before trailing bytes, and prevents connection reuse.
#[test]
fn client_response_connection_close_overrides_keep_alive_and_stops_at_boundary() {
  let now = Instant::now();
  let mut out = [0u8; 256];
  const TRAILING: &[u8] = b"TRAILING-BYTES-MUST-STAY-UNREAD";

  let large_body = vec![b'z'; 32 * 1024];
  let mut large_wire = format!(
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
    large_body.len()
  )
  .into_bytes();
  large_wire.extend_from_slice(&large_body);
  let large_boundary = large_wire.len();
  large_wire.extend_from_slice(TRAILING);

  let cases = [
    (
      [
        b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 3\r\n\r\nabc"
          .as_slice(),
        TRAILING,
      ]
      .concat(),
      b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 3\r\n\r\nabc".len(),
      200u16,
      b"abc".to_vec(),
    ),
    (
      [
        b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nConnection: close\r\nContent-Length: 3\r\n\r\nxyz"
          .as_slice(),
        TRAILING,
      ]
      .concat(),
      b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nConnection: close\r\nContent-Length: 3\r\n\r\nxyz"
        .len(),
      200,
      b"xyz".to_vec(),
    ),
    (
      [
        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".as_slice(),
        TRAILING,
      ]
      .concat(),
      b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".len(),
      204,
      Vec::new(),
    ),
    (large_wire, large_boundary, 200, large_body),
  ];

  for (wire, boundary, expected_status, expected_body) in cases {
    let mut conn = client_engine();
    let n = conn
      .send_request(now, origin_request("GET", "/close"), &mut out)
      .expect("send");
    conn.handle_sent(now, n, 0, true);

    let parsed = drive_client_response(&mut conn, now, &wire, None);
    assert_eq!(parsed.status, expected_status);
    assert_eq!(parsed.body, expected_body);
    assert_eq!(
      parsed.consumed, boundary,
      "trailing bytes behind Connection: close response must remain unconsumed"
    );
    assert_eq!(&wire[parsed.consumed..], TRAILING);
    assert!(!conn.is_reusable());
    assert!(matches!(
      conn.send_request(now, origin_request("GET", "/next"), &mut out),
      Err(OutError::Refused(_))
    ));
  }
}

/// RFC 9112 §9.3.2: a single buffer containing complete pipelined requests
/// followed by an oversized incomplete request serves the complete requests in
/// FIFO order and refuses only when advancing to the oversized head.
#[test]
fn server_pipelined_buffer_serves_complete_requests_before_oversized_next_head() {
  let now = Instant::now();
  let limits = Limits::server().with_max_head_bytes(256);
  let mut srv = ServerConnection::new(&limits, &Timeouts::server(), now);
  let mut out = [0u8; 512];

  let mut buf = Vec::new();
  buf.extend_from_slice(b"GET /first HTTP/1.1\r\nHost: h\r\n\r\n");
  buf.extend_from_slice(b"GET /second HTTP/1.1\r\nHost: h\r\n\r\n");
  buf.extend_from_slice(b"GET /third HTTP/1.1\r\nHost: h\r\nX-Big: ");
  buf.extend(std::iter::repeat_n(b'a', 400));
  assert!(buf.len() > 256);

  let mut pos = 0usize;
  for expected_path in ["/first", "/second"] {
    let step = srv.handle(now, &buf[pos..]).expect("complete request");
    pos += step.consumed();
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected {expected_path}");
    };
    assert_eq!(
      view.target(),
      Target::Origin {
        path_and_query: expected_path
      }
    );
    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond ok");
    srv.handle_sent(now, n, 0);
  }

  let fault = srv
    .handle(now, &buf[pos..])
    .expect_err("oversized incomplete third request must be refused");
  assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
  assert!(srv.owes_output());
  let n = srv.transmit(now, DATE, &mut out).expect("transmit 431");
  let head = head_section_str(&out[..n]);
  assert!(head.starts_with("http/1.1 431 "), "{head}");
  assert!(head.contains("connection: close\r\n"), "{head}");
}

/// RFC 9110 §10.1.1: server matches `Expect: 100-continue` case-insensitively on
/// both chunked and counted requests, defers `100 Continue` until body reads begin,
/// and reuses the connection afterwards.
#[test]
fn server_expect_100_continue_case_insensitive_chunked_and_reused() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let mut out = [0u8; 512];

  // 1. Chunked request with mixed-case `Expect: 100-CoNtInUe`.
  let head1 = b"POST /chunked-100 HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nExpect: 100-CoNtInUe\r\n\r\n";
  let step = srv.handle(now, head1).expect("head 1");
  let Some(ServerEvent::Request(view)) = step.into_event() else {
    panic!("expected request 1");
  };
  assert!(view.expects_continue());
  assert_eq!(view.length(), BodyLength::Unknown);
  assert!(
    !srv.owes_output(),
    "100 Continue must defer until want_body"
  );

  srv.want_body(now);
  let step = srv.handle(now, b"").expect("trigger 100");
  assert!(step.into_event().is_none());
  assert!(srv.owes_output());
  let n100 = srv.transmit(now, DATE, &mut out).expect("emit 100");
  assert_eq!(&out[..n100], b"HTTP/1.1 100 \r\n\r\n");
  srv.handle_sent(now, n100, 0);

  let body1 = b"5\r\nhello\r\n0\r\n\r\n";
  let step = srv.handle(now, body1).expect("chunk data");
  let used = step.consumed();
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"hello"))
  ));
  let step = srv.handle(now, &body1[used..]).expect("chunk end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));

  let n200 = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 1");
  srv.handle_sent(now, n200, 0);
  assert_eq!(srv.closing(), None);
  assert_eq!(srv.input_for(), InputFor::Head);

  // 2. Counted request with uppercase `EXPECT: 100-CONTINUE` on the same reused connection.
  let head2 = b"POST /counted-100 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\nEXPECT: 100-CONTINUE\r\n\r\n";
  let step = srv.handle(now, head2).expect("head 2");
  let Some(ServerEvent::Request(view)) = step.into_event() else {
    panic!("expected request 2");
  };
  assert!(view.expects_continue());
  assert_eq!(view.length(), BodyLength::Exact(4));
  assert!(!srv.owes_output());

  srv.want_body(now);
  let _ = srv.handle(now, b"").expect("trigger 100 #2");
  assert!(srv.owes_output());
  let n100 = srv.transmit(now, DATE, &mut out).expect("emit 100 #2");
  assert_eq!(&out[..n100], b"HTTP/1.1 100 \r\n\r\n");
  srv.handle_sent(now, n100, 0);

  let step = srv.handle(now, b"test").expect("counted data");
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"test"))
  ));
  let step = srv.handle(now, b"").expect("counted end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));

  let n200 = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 2");
  srv.handle_sent(now, n200, 0);

  // 3. Follow-up GET proves connection remains reusable.
  let step = srv
    .handle(now, b"GET /reused HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("reused GET");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
}

/// RFC 9110 §10.1.1: server suppresses `100 Continue` for bodiless requests,
/// `Content-Length: 0`, eagerly buffered body bytes, and requests without `Expect`.
#[test]
fn server_suppresses_100_continue_when_bodiless_cl_zero_eager_or_no_expect() {
  let now = Instant::now();
  let mut out = [0u8; 256];

  // 1. Bodiless GET with Expect: 100-continue.
  {
    let mut srv = server_engine(now);
    let step = srv
      .handle(
        now,
        b"GET /bodiless HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\n\r\n",
      )
      .expect("GET");
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected request");
    };
    assert!(!view.expects_continue());
    assert_eq!(srv.input_for(), InputFor::Nobody);
    assert!(!srv.owes_output());
    assert_eq!(srv.transmit(now, DATE, &mut out), Ok(0));
  }

  // 2. POST Content-Length: 0 with Expect: 100-continue.
  {
    let mut srv = server_engine(now);
    let step = srv
      .handle(
        now,
        b"POST /zero HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
      )
      .expect("POST CL=0");
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected request");
    };
    assert!(!view.expects_continue());
    assert_eq!(srv.input_for(), InputFor::Nobody);
    assert!(!srv.owes_output());
    assert_eq!(srv.transmit(now, DATE, &mut out), Ok(0));
  }

  // 3. POST with Expect: 100-continue where body bytes already arrived eagerly.
  {
    let mut srv = server_engine(now);
    let wire = b"POST /eager HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\neager";
    let step = srv.handle(now, wire).expect("POST eager");
    let head_len = step.consumed();
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected request");
    };
    assert!(view.expects_continue());
    srv.want_body(now);
    let step = srv.handle(now, &wire[head_len..]).expect("eager body");
    assert!(matches!(
      step.into_event(),
      Some(ServerEvent::Data(b"eager"))
    ));
    assert!(!srv.owes_output());
    assert_eq!(srv.transmit(now, DATE, &mut out), Ok(0));
  }

  // 4. POST with body and no Expect header.
  {
    let mut srv = server_engine(now);
    let step = srv
      .handle(
        now,
        b"POST /plain HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n",
      )
      .expect("POST plain");
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected request");
    };
    assert!(!view.expects_continue());
    srv.want_body(now);
    let _ = srv.handle(now, b"").expect("poll empty");
    assert!(!srv.owes_output());
    assert_eq!(srv.transmit(now, DATE, &mut out), Ok(0));
  }
}

/// RFC 9110 §7.8: server accepts `Connection: keep-alive, upgrade` and delivers
/// a counted request body completely before switching protocols, leaving trailing
/// upgraded bytes untouched.
#[test]
fn server_upgrade_multi_token_connection_and_counted_body_preserves_trailing_bytes() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // 1. Bodiless multi-token `Connection: keep-alive, upgrade` with trailing upgraded bytes.
  {
    let mut srv = server_engine(now);
    let wire = b"GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, upgrade\r\nUpgrade: proto/2\r\n\r\nRAW-FRAME";
    let step = srv.handle(now, wire).expect("upgrade head");
    let consumed = step.consumed();
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    assert_eq!(&wire[consumed..], b"RAW-FRAME");

    let accept_fields: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"proto/2")];
    let n = srv
      .upgrade(|mut tunnel| tunnel.accept(accept_fields, &mut out))
      .expect("101 switch");
    assert!(out[..n].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
  }

  // 2. Counted-body Upgrade request with trailing upgraded bytes immediately behind body.
  {
    let mut srv = server_engine(now);
    let wire = b"POST /up-body HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive, upgrade\r\nUpgrade: proto/2\r\nContent-Length: 9\r\n\r\nreq-body!TRAILING-UPGRADED";
    let step = srv.handle(now, wire).expect("upgrade POST head");
    let mut pos = step.consumed();
    let Some(ServerEvent::Request(view)) = step.into_event() else {
      panic!("expected POST upgrade request");
    };
    assert_eq!(view.length(), BodyLength::Exact(9));

    srv.want_body(now);
    let mut body = Vec::new();
    loop {
      let step = srv.handle(now, &wire[pos..]).expect("read counted body");
      pos += step.consumed();
      match step.into_event() {
        Some(ServerEvent::Data(chunk)) => body.extend_from_slice(chunk),
        Some(ServerEvent::End) => break,
        other => panic!("unexpected event: {other:?}"),
      }
    }
    assert_eq!(body, b"req-body!");
    assert_eq!(
      &wire[pos..],
      b"TRAILING-UPGRADED",
      "trailing upgraded bytes behind counted request body must remain untouched"
    );

    let accept_fields: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"proto/2")];
    let n = srv
      .upgrade(|mut tunnel| tunnel.accept(accept_fields, &mut out))
      .expect("101 switch after body");
    assert!(out[..n].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
  }
}

/// RFC 9110 §7.8 & §9.3.6: declining an Upgrade or CONNECT offer with a normal
/// final response (`401`/`404`/`407` with counted, chunked, or close-delimited body)
/// cancels the switch and preserves HTTP/1.1 framing and connection reuse.
#[test]
fn declining_upgrade_and_connect_continues_http11_framing_and_reuse() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // 1. Server declines Upgrade with 401 chunked and serves pipelined follow-up request.
  {
    let mut srv = server_engine(now);
    let wire = b"GET /up1 HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: custom/1\r\n\r\nGET /after HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let step = srv.handle(now, wire).expect("req 1");
    let pos = step.consumed();
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::UNAUTHORIZED)
          .with_body(BodyLength::Unknown)
          .with_date(DATE),
        &mut out,
      )
      .expect("401 chunked");
    let head = head_section_str(&out[..n]);
    assert!(head.starts_with("http/1.1 401 unauthorized\r\n"), "{head}");
    assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
    assert!(!has_header_name(&out[..n], "connection"), "{head}");
    let f = srv.frame_data(4, &mut out).expect("chunk frame");
    let fin = srv
      .finish(now, FieldList::default(), &mut out)
      .expect("finish");
    srv.handle_sent(now, n + f.prefix + 4 + f.suffix.len() + fin, 0);

    let step2 = srv.handle(now, &wire[pos..]).expect("pipelined req 2");
    let Some(ServerEvent::Request(view2)) = step2.into_event() else {
      panic!("expected pipelined follow-up request");
    };
    assert_eq!(
      view2.target(),
      Target::Origin {
        path_and_query: "/after"
      }
    );
  }

  // 2. Client offers Upgrade, server declines with 401 chunked -> reusable; then 404 close-delimited.
  {
    let mut cli = client_engine();
    let n = cli
      .send_request(
        now,
        origin_request("GET", "/ws").with_upgrade("custom/1"),
        &mut out,
      )
      .expect("offer upgrade");
    cli.handle_sent(now, n, 0, true);
    let r1 = drive_client_response(
      &mut cli,
      now,
      b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nlogin\r\n0\r\n\r\n",
      None,
    );
    assert_eq!(r1.status, 401);
    assert_eq!(r1.body, b"login");
    assert!(cli.is_reusable());

    let n = cli
      .send_request(
        now,
        origin_request("GET", "/ws2").with_upgrade("custom/1"),
        &mut out,
      )
      .expect("second request on reused conn");
    cli.handle_sent(now, n, 0, true);
    let r2 = drive_client_response(
      &mut cli,
      now,
      b"HTTP/1.1 404 Not Found\r\n\r\nmissing",
      Some(InputEnd::Clean),
    );
    assert_eq!(r2.status, 404);
    assert_eq!(r2.body, b"missing");
    assert!(!cli.is_reusable());
  }

  // 3. Tunnel-mode CONNECT refusal (`407 Proxy Authentication Required`).
  {
    let mut srv_tunnel = ProtoConnection::<ProtoServer, ProtoTunnel>::new();
    let req = b"CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n";
    let classified = srv_tunnel.handle_request(req).expect("classify CONNECT");
    assert!(matches!(classified, ServerTunnelRequest::Connect { .. }));
    let reject_fields: &[(&str, &[u8])] = &[
      ("proxy-authenticate", b"Basic realm=\"proxy\""),
      ("connection", b"close"),
    ];
    let n = srv_tunnel
      .reject(
        407,
        b"Proxy Authentication Required",
        reject_fields,
        &mut out,
      )
      .expect("407 reject");
    assert!(out[..n].starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"));

    let mut cli_tunnel = ProtoConnection::<ProtoClient, ProtoTunnel>::new();
    let host_fields: &[(&str, &[u8])] = &[("host", b"tunnel.example:443")];
    let _ = cli_tunnel
      .open_connect("tunnel.example:443", host_fields, &mut out)
      .expect("open CONNECT");
    let refusal = b"HTTP/1.1 407 Proxy Authentication Required\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndeny\r\n0\r\n\r\n";
    match cli_tunnel
      .handle_response(refusal)
      .expect("407 refusal parsed")
    {
      ClientTunnelOutcome::Refused {
        status, leftover, ..
      } => {
        assert_eq!(status.code, 407);
        assert_eq!(leftover, b"4\r\ndeny\r\n0\r\n\r\n");
      }
      other => panic!("expected ClientTunnelOutcome::Refused, got {other:?}"),
    }
  }
}

/// RFC 9110 §15.2: `ServerConnection::respond` rejects any `1xx` status code
/// before writing to `out`, leaving the exchange open for a real final response.
#[test]
fn server_rejects_1xx_final_responses_before_committing() {
  let now = Instant::now();
  let mut srv = server_engine(now);
  let step = srv
    .handle(now, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("request");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  for code in [100u16, 101, 102, 103] {
    let mut out = [0xAAu8; 256];
    let status = StatusCode::new(code).expect("valid 1xx");
    assert!(
      matches!(
        srv.respond(now, ResponseStart::new(status).with_date(DATE), &mut out),
        Err(OutError::Refused(_))
      ),
      "respond must refuse 1xx status {code}"
    );
    assert_eq!(
      out, [0xAAu8; 256],
      "buffer must remain untouched on refusal"
    );
  }

  let mut out = [0u8; 256];
  let n = srv
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("200 OK still succeeds after refused 1xx");
  assert!(out[..n].starts_with(b"HTTP/1.1 200 OK\r\n"));
}

/// RFC 9110 §15.5.14: server body limits allow exact-size and `u64::MAX` limits
/// without overflow, allow empty bodies and reject non-empty bodies on a zero
/// limit, and emit `413` with `connection: close` on keep-alive overflow.
#[test]
fn server_body_limit_exact_u64_max_zero_and_413_with_connection_close() {
  let now = Instant::now();
  let mut out = [0u8; 512];

  // 1. Exact-size body accepted.
  {
    let mut srv = server_engine(now);
    let wire = b"POST /exact HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\n12345";
    let step = srv.handle(now, wire).expect("head");
    let pos = step.consumed();
    srv.set_max_body(Some(5));
    srv.want_body(now);
    let step = srv.handle(now, &wire[pos..]).expect("exact body");
    assert!(matches!(
      step.into_event(),
      Some(ServerEvent::Data(b"12345"))
    ));
    let step = srv.handle(now, b"").expect("end");
    assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  }

  // 2. `Some(u64::MAX)` limit works without overflow.
  {
    let mut srv = server_engine(now);
    let wire = b"POST /max HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let step = srv.handle(now, wire).expect("head");
    let mut pos = step.consumed();
    srv.set_max_body(Some(u64::MAX));
    srv.want_body(now);
    let step = srv.handle(now, &wire[pos..]).expect("data");
    pos += step.consumed();
    assert!(matches!(
      step.into_event(),
      Some(ServerEvent::Data(b"hello"))
    ));
    let step = srv.handle(now, &wire[pos..]).expect("end");
    assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  }

  // 3. Zero limit allows empty counted and empty chunked bodies, rejects 1-byte bodies.
  {
    let mut srv = server_engine(now);
    let step = srv
      .handle(
        now,
        b"POST /z-cl HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n",
      )
      .expect("CL=0 head");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    srv.set_max_body(Some(0));
    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond CL=0");
    srv.handle_sent(now, n, 0);

    let chunked_empty =
      b"POST /z-chunk HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let step = srv.handle(now, chunked_empty).expect("chunked empty head");
    let pos = step.consumed();
    srv.set_max_body(Some(0));
    srv.want_body(now);
    let step = srv
      .handle(now, &chunked_empty[pos..])
      .expect("empty chunk end");
    assert!(matches!(step.into_event(), Some(ServerEvent::End)));
    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond empty chunk");
    srv.handle_sent(now, n, 0);

    let non_empty = b"POST /z-one HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1\r\n\r\nx";
    let step = srv.handle(now, non_empty).expect("1-byte head");
    let pos = step.consumed();
    srv.set_max_body(Some(0));
    srv.want_body(now);
    let fault = srv
      .handle(now, &non_empty[pos..])
      .expect_err("1-byte body must fail under zero limit");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
  }

  // 4. Keep-alive request exceeding max_body emits 413 WITH `connection: close` and closes.
  for give_up in [false, true] {
    let limits = Limits::server().with_max_body_bytes(Some(5));
    let mut srv = ServerConnection::new(&limits, &Timeouts::server(), now);
    let wire = b"POST /big HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\n0123456789";
    let step = srv.handle(now, wire).expect("big head");
    let pos = step.consumed();
    srv.want_body(now);
    let fault = srv
      .handle(now, &wire[pos..])
      .expect_err("oversized body must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));

    let n = if give_up {
      srv.give_up(now);
      assert!(srv.owes_output());
      srv.transmit(now, DATE, &mut out).expect("auto 413")
    } else {
      srv
        .respond(
          now,
          ResponseStart::new(StatusCode::CONTENT_TOO_LARGE).with_date(DATE),
          &mut out,
        )
        .expect("explicit 413")
    };
    let head = head_section_str(&out[..n]);
    assert!(
      head.starts_with("http/1.1 413 content too large\r\n"),
      "{head}"
    );
    assert!(head.contains("connection: close\r\n"), "{head}");
    srv.handle_sent(now, n, 0);
    assert_eq!(srv.closing(), Some(Close::Staged));
  }
}

/// RFC 9112 §9.3: server clears `request_head` once a request head completes so
/// long handlers and idle waits within `idle` timeout survive, while exceeding
/// `idle` closes the connection cleanly without emitting `408`.
#[test]
fn server_request_head_timeout_cleared_for_long_handler_and_idle_wait() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server()
    .with_request_head(Some(Duration::from_secs(5)))
    .with_idle(Some(Duration::from_secs(30)));
  let mut srv = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let mut out = [0u8; 256];

  assert_eq!(srv.deadline(), Some(t0 + Duration::from_secs(5)));

  let t1 = t0 + Duration::from_secs(1);
  let step = srv
    .handle(t1, b"GET /slow HTTP/1.1\r\nHost: example.test\r\n\r\n")
    .expect("req 1");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  assert_eq!(srv.deadline(), None);

  // Handler runs for 15 s (well past 5 s request_head) without tripping any timer.
  let t_handler = t0 + Duration::from_secs(16);
  assert_eq!(srv.handle_timeout(t_handler), None);
  let n = srv
    .respond(
      t_handler,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond 1");
  srv.handle_sent(t_handler, n, 0);

  // Between keep-alive requests, idle timer (30 s) governs rather than request_head (5 s).
  assert_eq!(srv.deadline(), Some(t_handler + Duration::from_secs(30)));
  let t_idle_ok = t_handler + Duration::from_secs(12);
  assert_eq!(srv.handle_timeout(t_idle_ok), None);

  let step = srv
    .handle(
      t_idle_ok,
      b"GET /second HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .expect("req 2");
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = srv
    .respond(
      t_idle_ok,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond 2");
  srv.handle_sent(t_idle_ok, n, 0);

  // Exceeding the 30 s idle timeout closes cleanly with Close::Now and no 408 refusal.
  let t_idle_expired = t_idle_ok + Duration::from_secs(30);
  assert_eq!(srv.handle_timeout(t_idle_expired), Some(Phase::Idle));
  assert!(!srv.owes_output());
  assert_eq!(srv.closing(), Some(Close::Now));
}

/// RFC 9112 §9.3: with `Timeouts::with_write(None)`, backpressured server writes
/// survive indefinitely past the default 30 s write timeout and reuse cleanly.
#[test]
fn server_write_timeout_disabled_survives_long_backpressure_and_reuse() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server().with_write(None);
  let mut srv = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let mut out = [0u8; 256];

  let mut now = t0;
  for path in ["/first", "/second"] {
    let req = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let step = srv.handle(now, req.as_bytes()).expect("request");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(4096))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    let _ = srv.frame_data(4096, &mut out).expect("frame");
    let _ = srv
      .finish(now, FieldList::default(), &mut out)
      .expect("finish");

    // Backpressure: zero bytes accepted yet, 4096+n left.
    srv.handle_sent(now, 0, n + 4096);
    assert_eq!(srv.deadline(), None);

    now += Duration::from_secs(120);
    assert_eq!(srv.handle_timeout(now), None);
    assert_eq!(srv.closing(), None);

    // Peer drains the buffered output; connection returns to Idle for reuse.
    srv.handle_sent(now, n + 4096, 0);
    assert_eq!(srv.closing(), None);
    assert_eq!(srv.input_for(), InputFor::Head);
  }
}
