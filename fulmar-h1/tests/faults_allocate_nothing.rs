//! Proves that `fulmar_h1::engine::ClientConnection` and `ServerConnection`
//! perform zero global heap allocations on every failure path: malformed heads,
//! framing conflicts, over-long lines and heads, oversized bodies, malformed
//! chunks, premature EOF, every timeout, write failures, refusals, and failed
//! upgrades.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use common::allocations;
use fulmar_h1::engine::{
  ClientConnection, ClientEvent, Close, FieldList, InputFor, OutError, RequestStart, ResponseStart,
  ServerConnection, ServerEvent, Target,
};
use fulmar_proto::{
  BodyLength, ErrorKind, InputEnd, Limit, Limits, Phase, RetryClass, StatusCode, Timeouts,
};
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";

#[test]
fn the_counter_counts() {
  let (blocks, mut kept) = allocations(|| vec![1u8; 64]);
  assert_eq!(blocks, 1);
  assert_eq!(allocations(|| kept.clear()).0, 0);
}

fn send_get(conn: &mut ClientConnection, now: Instant, out: &mut [u8]) {
  let start = RequestStart::new(
    "GET",
    Target::Origin {
      path_and_query: "/test",
    },
  )
  .with_host("example.com");
  let n = conn.send_request(now, start, out).expect("send GET");
  assert_eq!(conn.finish(now, FieldList::default(), out).expect("fin"), 0);
  conn.handle_sent(now, n, 0, true);
}

#[test]
fn client_faults_allocate_nothing() {
  let t0 = Instant::now();
  let limits = Limits::client();
  let timeouts = Timeouts::client();

  // Pre-build oversized head and too-many-headers buffers outside measurement.
  let mut over_head = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
  over_head.resize(17 * 1024, b'a');
  over_head.extend_from_slice(b"\r\n\r\n");

  let mut too_many_headers = b"HTTP/1.1 200 OK\r\n".to_vec();
  for i in 0..70 {
    too_many_headers.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
  }
  too_many_headers.extend_from_slice(b"\r\n");

  let mut out = [0u8; 512];

  // 1. Malformed status lines, bare CR/LF, bad field names, unsupported version,
  //    and framing conflicts.
  let bad_responses: &[&[u8]] = &[
    b"GARBAGE\r\n\r\n",
    b"HTTP/1.1 200 OK\rX-Bad: 1\r\n\r\n",
    b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
    b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
  ];
  let (blocks, ()) = allocations(|| {
    for &wire in bad_responses {
      let mut conn = ClientConnection::new(&limits, &timeouts);
      send_get(&mut conn, t0, &mut out);
      let fault = conn.handle(t0, wire).expect_err("broken response fails");
      assert!(matches!(
        fault.kind(),
        ErrorKind::Protocol | ErrorKind::OtherVersion
      ));
      assert!(!conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "malformed responses allocated {blocks} times");

  // 2. Over-large response head and too many response headers.
  let (blocks, ()) = allocations(|| {
    for wire in [&over_head[..], &too_many_headers[..]] {
      let mut conn = ClientConnection::new(&limits, &timeouts);
      send_get(&mut conn, t0, &mut out);
      let fault = conn.handle(t0, wire).expect_err("oversized head fails");
      assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
      assert!(!conn.is_reusable());
    }
  });
  assert_eq!(
    blocks, 0,
    "oversized response heads allocated {blocks} times"
  );

  // 3. Malformed chunked response body and oversized response body (counted and chunked).
  let (blocks, ()) = allocations(|| {
    // Malformed chunk size line.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n";
    let step = conn.handle(t0, wire).expect("chunked head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("bad chunk fails");
    assert_eq!(fault.kind(), ErrorKind::Protocol);

    // Oversized counted response body.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    conn.set_max_body(Some(4));
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
    let step = conn.handle(t0, wire).expect("counted head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("oversized counted body");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));

    // Oversized chunked response body.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    conn.set_max_body(Some(4));
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n0\r\n\r\n";
    let step = conn.handle(t0, wire).expect("chunked head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("oversized chunked body");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
  });
  assert_eq!(blocks, 0, "body faults allocated {blocks} times");

  // 4. Premature EOF (`Clean` and `Truncated`) while ready, mid-head, mid-counted-body,
  //    and mid-chunked-body.
  let (blocks, ()) = allocations(|| {
    for end in [InputEnd::Clean, InputEnd::Truncated] {
      // Ready (idle).
      let mut conn = ClientConnection::new(&limits, &timeouts);
      conn.handle_eof(t0, end);
      assert!(!conn.is_reusable());

      // Mid-response-head.
      let mut conn = ClientConnection::new(&limits, &timeouts);
      send_get(&mut conn, t0, &mut out);
      let step = conn.handle(t0, b"HTTP/1.1 200 ").expect("half head");
      assert!(step.into_event().is_none());
      conn.handle_eof(t0, end);
      let fault = conn.handle(t0, b"").expect_err("eof mid-head fails");
      assert_eq!(fault.kind(), ErrorKind::Closed);

      // Mid-counted-body.
      let mut conn = ClientConnection::new(&limits, &timeouts);
      send_get(&mut conn, t0, &mut out);
      let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
      let step = conn.handle(t0, wire).expect("head");
      let rest = &wire[step.consumed()..];
      assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
      conn.want_body(t0);
      let step = conn.handle(t0, rest).expect("partial body");
      assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"abc"))));
      conn.handle_eof(t0, end);
      let fault = conn
        .handle(t0, b"")
        .expect_err("eof mid-counted-body fails");
      assert_eq!(fault.kind(), ErrorKind::Closed);

      // Mid-chunked-body.
      let mut conn = ClientConnection::new(&limits, &timeouts);
      send_get(&mut conn, t0, &mut out);
      let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi";
      let step = conn.handle(t0, wire).expect("head");
      let rest = &wire[step.consumed()..];
      assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
      conn.want_body(t0);
      let step = conn.handle(t0, rest).expect("partial chunk");
      let _ = step.into_event();
      conn.handle_eof(t0, end);
      let fault = conn
        .handle(t0, b"")
        .expect_err("eof mid-chunked-body fails");
      assert_eq!(fault.kind(), ErrorKind::Closed);
    }
  });
  assert_eq!(blocks, 0, "premature EOF paths allocated {blocks} times");

  // 5. Every client timeout: Write, Continue, ResponseHead, Body.
  let (blocks, ()) = allocations(|| {
    // Write timeout.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/w",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(16));
    let n = conn.send_request(t0, start, &mut out).expect("send POST");
    conn.handle_sent(t0, 0, n, false);
    let due = conn.deadline().expect("write deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Write));
    assert!(!conn.is_reusable());

    // Continue timeout (non-fatal: releases body).
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/c",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(4))
    .with_expect_continue(true);
    let n = conn.send_request(t0, start, &mut out).expect("send POST");
    conn.handle_sent(t0, n, 0, true);
    let due = conn.deadline().expect("continue deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Continue));

    // ResponseHead timeout.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    let due = conn.deadline().expect("response_head deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::ResponseHead));
    assert!(!conn.is_reusable());

    // Body timeout.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let step = conn.handle(t0, wire).expect("head");
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    conn.want_body(t0);
    let due = conn.deadline().expect("body deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    assert!(!conn.is_reusable());
  });
  assert_eq!(blocks, 0, "client timeouts allocated {blocks} times");

  // 6. Transport write failures, OutError::Full, OutError::Refused, and refused upgrade.
  let (blocks, ()) = allocations(|| {
    // OutError::Full on tiny buffer.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let mut tiny = [0u8; 4];
    let start = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/tiny",
      },
    )
    .with_host("example.com");
    assert!(matches!(
      conn.send_request(t0, start, &mut tiny),
      Err(OutError::Full(_))
    ));

    // OutError::Refused when calling send_request twice on a busy connection.
    send_get(&mut conn, t0, &mut out);
    let second = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/busy",
      },
    )
    .with_host("example.com");
    assert!(matches!(
      conn.send_request(t0, second, &mut out),
      Err(OutError::Refused(_))
    ));

    // handle_failed unexposed vs exposed.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let start = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/fail",
      },
    )
    .with_host("example.com");
    let _ = conn.send_request(t0, start, &mut out).expect("send");
    conn.handle_failed(t0, false);
    assert_eq!(conn.retry_class(), RetryClass::Unprocessed);

    let mut conn = ClientConnection::new(&limits, &timeouts);
    send_get(&mut conn, t0, &mut out);
    conn.handle_failed(t0, true);
    assert_eq!(conn.retry_class(), RetryClass::Unknown);

    // Upgrade request refused with 403 or invalid 101.
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let start = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/ws",
      },
    )
    .with_host("example.com")
    .with_upgrade("websocket");
    let n = conn.send_request(t0, start, &mut out).expect("send ws");
    conn.handle_sent(t0, n, 0, true);
    let step = conn
      .handle(t0, b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
      .expect("403 response");
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));

    let mut conn = ClientConnection::new(&limits, &timeouts);
    let start = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/ws",
      },
    )
    .with_host("example.com")
    .with_upgrade("websocket");
    let n = conn.send_request(t0, start, &mut out).expect("send ws");
    conn.handle_sent(t0, n, 0, true);
    let _fault = conn
      .handle(t0, b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
      .expect_err("101 without Upgrade fails");
  });
  assert_eq!(blocks, 0, "write/refusal faults allocated {blocks} times");
}

#[test]
fn server_faults_allocate_nothing() {
  let t0 = Instant::now();
  let limits = Limits::server();
  let timeouts = Timeouts::server();

  // Pre-build oversized request line (414), oversized head (431), and too many headers (431).
  let mut over_line = b"GET /".to_vec();
  over_line.resize(17 * 1024, b'a');
  over_line.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");

  let mut over_head = b"GET / HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
  over_head.resize(17 * 1024, b'b');
  over_head.extend_from_slice(b"\r\n\r\n");

  let mut too_many = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
  for i in 0..70 {
    too_many.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
  }
  too_many.extend_from_slice(b"\r\n");

  let mut out = [0u8; 512];

  // 1. Malformed request heads, bare CR/LF, bad version, conflicting framing, unsupported coding.
  let bad_requests: &[(&[u8], &[u8])] = &[
    (b"GARBAGE\r\n\r\n", b"HTTP/1.1 400 "),
    (b"GET / HTTP/1.1\rHost: h\r\n\r\n", b"HTTP/1.1 400 "),
    (b"GET / HTTP/2.0\r\nHost: h\r\n\r\n", b"HTTP/1.1 505 "),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
      b"HTTP/1.1 400 ",
    ),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n",
      b"HTTP/1.1 400 ",
    ),
    (
      b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
      b"HTTP/1.1 501 ",
    ),
  ];
  let (blocks, ()) = allocations(|| {
    for &(wire, expected_prefix) in bad_requests {
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      let _fault = conn.handle(t0, wire).expect_err("broken request fails");
      let n = conn
        .transmit(t0, Some(DATE), &mut out)
        .expect("transmit error");
      assert!(out[..n].starts_with(expected_prefix));
      conn.handle_sent(t0, n, 0);
      assert!(conn.closing().is_some());
    }
  });
  assert_eq!(blocks, 0, "malformed requests allocated {blocks} times");

  // 2. Over-long request line (414), over-large head (431), too many headers (431).
  let (blocks, ()) = allocations(|| {
    for (wire, expected_prefix) in [
      (&over_line[..], &b"HTTP/1.1 414 "[..]),
      (&over_head[..], &b"HTTP/1.1 431 "[..]),
      (&too_many[..], &b"HTTP/1.1 431 "[..]),
    ] {
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      let fault = conn.handle(t0, wire).expect_err("oversized request fails");
      assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
      let n = conn
        .transmit(t0, Some(DATE), &mut out)
        .expect("transmit 414/431");
      assert!(out[..n].starts_with(expected_prefix));
      conn.handle_sent(t0, n, 0);
      assert!(conn.closing().is_some());
    }
  });
  assert_eq!(blocks, 0, "oversized requests allocated {blocks} times");

  // 3. Oversized request body (413), malformed chunked body (in Open and Settling),
  //    and abandon_body.
  let (blocks, ()) = allocations(|| {
    // Oversized counted request body.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let wire = b"POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n0123456789";
    let step = conn.handle(t0, wire).expect("head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    conn.set_max_body(Some(4));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("body too large");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
    conn.give_up(t0);
    let n = conn
      .transmit(t0, Some(DATE), &mut out)
      .expect("transmit 413");
    assert!(out[..n].starts_with(b"HTTP/1.1 413 "));
    conn.handle_sent(t0, n, 0);

    // Oversized chunked request body (app answers 413 explicitly).
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let wire =
      b"POST /bigc HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n0\r\n\r\n";
    let step = conn.handle(t0, wire).expect("head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    conn.set_max_body(Some(4));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("chunked body too large");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::CONTENT_TOO_LARGE).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond 413");
    assert!(out[..n].starts_with(b"HTTP/1.1 413 "));
    conn.handle_sent(t0, n, 0);

    // Malformed chunked request body.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let wire = b"POST /badc HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n";
    let step = conn.handle(t0, wire).expect("head");
    let rest = &wire[step.consumed()..];
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    conn.want_body(t0);
    let fault = conn.handle(t0, rest).expect_err("bad chunk");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    conn.give_up(t0);
    let n = conn
      .transmit(t0, Some(DATE), &mut out)
      .expect("transmit 400");
    assert!(out[..n].starts_with(b"HTTP/1.1 400 "));
    conn.handle_sent(t0, n, 0);

    // Unread chunked request body closes staged rather than draining.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let head = b"POST /drainbad HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));

    // Unread Content-Length exceeding max_drain_bytes closes staged rather than draining.
    let small_drain = limits.with_max_drain_bytes(4);
    let mut conn = ServerConnection::new(&small_drain, &timeouts, t0);
    let head = b"POST /overdrain HTTP/1.1\r\nHost: h\r\nContent-Length: 16\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));

    // abandon_body mid-body: small counted body enters Drain; over max_drain_bytes closes staged.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let head = b"POST /ab HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    conn.want_body(t0);
    conn.abandon_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::BAD_REQUEST).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.input_for(), InputFor::Drain);

    let mut conn = ServerConnection::new(&small_drain, &timeouts, t0);
    let head = b"POST /ab-big HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    conn.want_body(t0);
    conn.abandon_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::BAD_REQUEST).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
  });
  assert_eq!(blocks, 0, "server body faults allocated {blocks} times");

  // 4. Premature EOF (`Clean` and `Truncated`) across idle, mid-head, mid-body, and settling.
  let (blocks, ()) = allocations(|| {
    for end in [InputEnd::Clean, InputEnd::Truncated] {
      // Idle.
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      conn.handle_eof(t0, end);
      let _ = conn.handle(t0, b"");
      assert_eq!(conn.closing(), Some(Close::Now));

      // Mid-request-head.
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      let _ = conn.handle(t0, b"GET / HT").expect("half head");
      conn.handle_eof(t0, end);
      let _ = conn.handle(t0, b"");
      assert_eq!(conn.closing(), Some(Close::Now));

      // Mid-request-body.
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      let wire = b"POST /eof HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nhi";
      let step = conn.handle(t0, wire).expect("head");
      let rest = &wire[step.consumed()..];
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
      conn.want_body(t0);
      let _ = conn.handle(t0, rest).expect("partial");
      conn.handle_eof(t0, end);
      let fault = conn.handle(t0, b"").expect_err("eof mid-body");
      assert_eq!(fault.kind(), ErrorKind::Closed);

      // During Settling drain.
      let mut conn = ServerConnection::new(&limits, &timeouts, t0);
      let head = b"POST /deof HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
      let _ = conn.handle(t0, head).expect("head");
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
          &mut out,
        )
        .expect("respond");
      conn.handle_sent(t0, n, 0);
      assert_eq!(conn.input_for(), InputFor::Drain);
      conn.handle_eof(t0, end);
      let _ = conn.handle(t0, b"");
      assert_eq!(conn.closing(), Some(Close::Now));
    }
  });
  assert_eq!(blocks, 0, "server EOF faults allocated {blocks} times");

  // 5. Every server timeout: first-request RequestHead, half-head RequestHead (408),
  //    Body (Open 408 and Settling), Write, Idle (after 1st exchange), and Linger.
  let (blocks, ()) = allocations(|| {
    // First-request RequestHead timeout while idle.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let due = conn.deadline().expect("first request_head deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::RequestHead));
    assert_eq!(conn.closing(), Some(Close::Now));

    // Half-head RequestHead timeout -> 408 + Linger timeout -> Close::Now.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn.handle(t0, b"GET / HT").expect("half head");
    let due = conn.deadline().expect("half head deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::RequestHead));
    let n = conn.transmit(due, Some(DATE), &mut out).expect("408");
    assert!(out[..n].starts_with(b"HTTP/1.1 408 "));
    conn.handle_sent(due, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
    conn.handle_discarded(64);
    let linger_due = conn.deadline().expect("linger deadline");
    assert_eq!(conn.handle_timeout(linger_due), Some(Phase::Linger));
    assert_eq!(conn.closing(), Some(Close::Now));

    // Body timeout in Open -> 408.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let head = b"POST /bt HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    conn.want_body(t0);
    let due = conn.deadline().expect("body deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    conn.give_up(due);
    let n = conn.transmit(due, Some(DATE), &mut out).expect("408");
    assert!(out[..n].starts_with(b"HTTP/1.1 408 "));
    conn.handle_sent(due, n, 0);

    // Body timeout during Settling drain -> staged close.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let head = b"POST /st HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
    let _ = conn.handle(t0, head).expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.input_for(), InputFor::Drain);
    let due = conn.deadline().expect("settling deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    assert_eq!(conn.closing(), Some(Close::Staged));

    // Write timeout -> Close::Abort.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /wt HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(8))
          .with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, 0, n);
    let due = conn.deadline().expect("write deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Write));
    assert_eq!(conn.closing(), Some(Close::Abort));

    // Idle timeout after one clean exchange.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /idle HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    let due = conn.deadline().expect("idle deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Idle));
    assert_eq!(conn.closing(), Some(Close::Now));
  });
  assert_eq!(blocks, 0, "server timeouts allocated {blocks} times");

  // 6. give_up (500 and mid-body abort), handle_failed, begin_shutdown,
  //    OutError::Full, OutError::Refused, and refused upgrade.
  let (blocks, ()) = allocations(|| {
    // give_up before response -> 500.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /gu HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    conn.give_up(t0);
    let n = conn.transmit(t0, Some(DATE), &mut out).expect("500");
    assert!(out[..n].starts_with(b"HTTP/1.1 500 "));
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));

    // give_up mid-response-body -> Close::Abort.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /gumid HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(10))
          .with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    conn.give_up(t0);
    assert_eq!(conn.closing(), Some(Close::Abort));

    // handle_failed -> Close::Now.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /hf HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    conn.handle_failed(t0);
    assert_eq!(conn.closing(), Some(Close::Now));

    // begin_shutdown while idle and mid-exchange.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    conn.begin_shutdown(t0);
    assert_eq!(conn.closing(), Some(Close::Now));

    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET /sd HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    conn.begin_shutdown(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Now));

    // OutError::Full on tiny slice and OutError::Refused on idle respond.
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    assert!(matches!(
      conn.respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut out,
      ),
      Err(OutError::Refused(_))
    ));
    let _ = conn
      .handle(t0, b"GET /tiny HTTP/1.1\r\nHost: h\r\n\r\n")
      .expect("head");
    let mut tiny = [0u8; 4];
    assert!(matches!(
      conn.respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
        &mut tiny,
      ),
      Err(OutError::Full(_))
    ));

    // Refused upgrade (closure returns Err, leaving connection reusable for a normal response).
    let req_ws =
      b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\nUpgrade: ws\r\n\r\n";
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn.handle(t0, req_ws).expect("ws head");
    let err = conn.upgrade(|_tunnel| Err::<usize, u8>(7));
    assert!(err.is_err());

    // Ensure Duration import is exercised via set_limit_for.
    conn.set_limit_for(t0, fulmar_proto::Wait::Write, Some(Duration::from_secs(5)));
  });
  assert_eq!(blocks, 0, "server control faults allocated {blocks} times");
}
