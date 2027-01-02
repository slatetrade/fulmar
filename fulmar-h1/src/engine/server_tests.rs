use super::{
  Close, FieldList, InputFor, OutError, ResponseStart, ServerConnection, ServerEvent, Target,
  UpgradeRefused, server::TestStateSnapshot,
};
use fulmar_proto::{
  BodyLength, ErrorKind, Fields, InputEnd, Limit, Limits, Phase, RetryClass, StatusCode, Timeouts,
  Version, Wait,
};
use h1_proto::TransitionRefused;
use proptest::prelude::*;
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";

fn default_server(now: Instant) -> ServerConnection {
  ServerConnection::new(&Limits::server(), &Timeouts::server(), now)
}

fn assert_levels(
  conn: &ServerConnection,
  input_for: InputFor,
  wants_read: bool,
  deadline: Option<Instant>,
  closing: Option<Close>,
  owes_output: bool,
) {
  assert_eq!(conn.input_for(), input_for, "input_for mismatch");
  assert_eq!(conn.wants_read(), wants_read, "wants_read mismatch");
  assert_eq!(conn.deadline(), deadline, "deadline mismatch");
  assert_eq!(conn.closing(), closing, "closing mismatch");
  assert_eq!(conn.owes_output(), owes_output, "owes_output mismatch");
}

/// Independent oracle checking every row of the server levels table after any step.
fn assert_levels_match_table(
  conn: &ServerConnection,
  timeouts: &Timeouts,
  cur_body: Option<Duration>,
  cur_write: Option<Duration>,
) {
  let (snap, eof_noted, output_waiting, write_clock_running, owes_output) =
    conn.snapshot_for_test();
  let write_active = output_waiting && write_clock_running && cur_write.is_some();

  let (exp_input_for, exp_wants_read, exp_state_deadline, exp_closing) = match snap {
    TestStateSnapshot::Idle {
      first_request,
      idle_running,
    } => {
      let dl = if first_request {
        timeouts.request_head().is_some()
      } else {
        idle_running && timeouts.idle().is_some()
      };
      if !first_request && !output_waiting {
        assert!(idle_running, "idle clock must run once output is flushed");
      }
      (InputFor::Head, !eof_noted, dl, None)
    }
    TestStateSnapshot::Head => (
      InputFor::Head,
      !eof_noted,
      timeouts.request_head().is_some(),
      None,
    ),
    TestStateSnapshot::OpenBodyComes { reader_waiting } => (
      InputFor::Body,
      reader_waiting && !eof_noted,
      reader_waiting && cur_body.is_some(),
      None,
    ),
    TestStateSnapshot::OpenBodyEnded => (InputFor::Nobody, false, false, None),
    TestStateSnapshot::OpenBodyAbandoned { will_stay } => (
      if will_stay {
        InputFor::Drain
      } else {
        InputFor::Nobody
      },
      will_stay && !eof_noted,
      false,
      None,
    ),
    TestStateSnapshot::OpenBodyBrokenOrCut => (InputFor::Nobody, false, false, None),
    TestStateSnapshot::Settling => (InputFor::Drain, !eof_noted, cur_body.is_some(), None),
    TestStateSnapshot::Staged {
      discarded,
      linger_running,
    } => (
      InputFor::Nobody,
      !eof_noted && discarded < 256 * 1024,
      linger_running && timeouts.linger().is_some(),
      (!owes_output && !output_waiting).then_some(Close::Staged),
    ),
    TestStateSnapshot::OverNow => (
      InputFor::Nobody,
      false,
      false,
      (!output_waiting).then_some(Close::Now),
    ),
    TestStateSnapshot::OverAbort => (InputFor::Nobody, false, false, Some(Close::Abort)),
    TestStateSnapshot::HandedOver => (InputFor::Nobody, false, false, None),
  };

  assert_eq!(
    conn.input_for(),
    exp_input_for,
    "snap={snap:?} eof={eof_noted}"
  );
  assert_eq!(
    conn.wants_read(),
    exp_wants_read,
    "snap={snap:?} eof={eof_noted}"
  );
  assert_eq!(
    conn.closing(),
    exp_closing,
    "snap={snap:?} out={output_waiting} owes={owes_output}"
  );
  assert_eq!(
    conn.deadline().is_some(),
    exp_state_deadline || write_active,
    "snap={snap:?} write_active={write_active}"
  );
  if conn.readable_directly().is_some() {
    assert!(conn.wants_read());
    assert_eq!(conn.input_for(), InputFor::Body);
  }
}

fn assert_liveness(conn: &ServerConnection) {
  assert!(
    conn.wants_read()
      || conn.owes_output()
      || conn.waits_for_application_for_test()
      || conn.deadline().is_some()
      || conn.closing().is_some()
      || conn.is_handed_over_for_test(),
    "engine hung: {conn:?}"
  );
}

fn complete_get_exchange(conn: &mut ServerConnection, now: Instant) {
  let req = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let step = conn.handle(now, req).expect("get request");
  assert_eq!(step.consumed(), req.len());
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let mut out = [0u8; 256];
  let n = conn
    .respond(
      now,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("get respond");
  conn.handle_sent(now, n, 0);
}

fn build_chunked_with_non_payload(target_non_payload: usize) -> Vec<u8> {
  // Terminal chunk `0\r\n\r\n` uses 5 non-payload bytes.
  assert!(target_non_payload >= 5);
  let mut rem = target_non_payload - 5;
  let mut body = Vec::new();
  // Each 1-byte chunk `00...01\r\na\r\n` has 1 byte payload and (digits + 4) non-payload bytes.
  while rem >= 10 {
    let chunk_overhead = rem.min(100);
    let chunk_overhead = if rem - chunk_overhead > 0 && rem - chunk_overhead < 5 {
      rem - 5
    } else {
      chunk_overhead
    };
    let digits = chunk_overhead - 4;
    body.resize(body.len() + (digits - 1), b'0');
    body.extend_from_slice(b"1\r\na\r\n");
    rem -= chunk_overhead;
  }
  body.resize(body.len() + rem, b'0');
  body.extend_from_slice(b"0\r\n\r\n");
  body
}

// ============================================================================
// 28 state-machine row tests (S1..S25, S11a, S16a, S21a)
// ============================================================================

#[test]
fn row_s1() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");
  let idle = timeouts.idle().expect("idle");
  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);

  // Before S1 on a new connection: Idle with request_head running since t0.
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  // S1 on a new connection: first byte enters Head without extending request_head.
  let t1 = t0 + Duration::from_secs(5);
  let step = conn.handle(t1, b"GET ").expect("partial head");
  assert_eq!(step.consumed(), 0);
  assert!(step.into_event().is_none());
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  // Complete exchange 1 so Idle now runs the `idle` clock.
  let req = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let step = conn.handle(t1, req).expect("req 1");
  assert_eq!(step.consumed(), req.len());
  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t1,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 1");
  conn.handle_sent(t1, n, 0);
  assert_levels(&conn, InputFor::Head, true, Some(t1 + idle), None, false);

  // S1 after an exchange: first byte enters Head and starts request_head from t2.
  let t2 = t1 + Duration::from_secs(10);
  let step = conn.handle(t2, b"G").expect("partial head 2");
  assert_eq!(step.consumed(), 0);
  assert!(step.into_event().is_none());
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t2 + req_head),
    None,
    false,
  );
}

#[test]
fn row_s2() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");
  let idle = timeouts.idle().expect("idle");

  // (a) Peer EOF in Idle -> Over(Now), no fault, no 408.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    assert_levels(
      &conn,
      InputFor::Head,
      true,
      Some(t0 + req_head),
      None,
      false,
    );
    conn.handle_eof(t0, InputEnd::Clean);
    assert_levels(
      &conn,
      InputFor::Head,
      false,
      Some(t0 + req_head),
      None,
      false,
    );
    let step = conn.handle(t0, b"").expect("idle eof");
    assert_eq!(step.consumed(), 0);
    assert!(step.into_event().is_none());
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (b) Initial request_head deadline in Idle -> Over(Now), no 408.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    assert_levels(
      &conn,
      InputFor::Head,
      true,
      Some(t0 + req_head),
      None,
      false,
    );
    assert_eq!(conn.handle_timeout(t0 + req_head), Some(Phase::RequestHead));
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (c) Post-exchange idle deadline in Idle -> Over(Now).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    complete_get_exchange(&mut conn, t0);
    assert_levels(&conn, InputFor::Head, true, Some(t0 + idle), None, false);
    assert_eq!(conn.handle_timeout(t0 + idle), Some(Phase::Idle));
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (d) Shutdown in Idle -> Over(Now).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    assert_levels(
      &conn,
      InputFor::Head,
      true,
      Some(t0 + req_head),
      None,
      false,
    );
    conn.begin_shutdown(t0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }
}

#[test]
fn row_s3() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");

  // (a) Request with body: Head -> Open(Held, Owed).
  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let partial = b"POST /upload HTTP/1.1\r\n";
  let _ = conn.handle(t0, partial).expect("partial");
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  let full = b"POST /upload HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello";
  let step = conn.handle(t0, full).expect("full head");
  assert_eq!(step.consumed(), full.len() - 5);
  match step.into_event() {
    Some(ServerEvent::Request(req)) => {
      assert_eq!(req.method(), "POST");
      assert_eq!(
        req.target(),
        Target::Origin {
          path_and_query: "/upload"
        }
      );
      assert_eq!(req.version(), Version::Http11);
      assert_eq!(req.length(), BodyLength::Exact(5));
      assert!(!req.expects_continue());
    }
    other => panic!("expected Request, got {other:?}"),
  }
  assert_levels(&conn, InputFor::Body, false, None, None, false);

  // (b) Bodiless request: Head -> Open(Ended, Owed), no End event follows.
  let mut conn2 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let get = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let step = conn2.handle(t0, get).expect("get");
  assert_eq!(step.consumed(), get.len());
  match step.into_event() {
    Some(ServerEvent::Request(req)) => {
      assert_eq!(req.length(), BodyLength::Exact(0));
    }
    other => panic!("expected Request, got {other:?}"),
  }
  assert_levels(&conn2, InputFor::Nobody, false, None, None, false);
}

#[test]
fn row_s4() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");
  let linger = timeouts.linger().expect("linger");
  let write = timeouts.write().expect("write");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn.handle(t0, b"GET / ").expect("partial");
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  let fault = conn
    .handle(t0, b"GET / HTTP/2.0\r\nhost: h\r\n\r\n")
    .expect_err("bad version");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  // Staged with owed 505 refusal: closing() waits until output is with socket.
  assert_levels(&conn, InputFor::Nobody, true, None, None, true);

  let mut out = [0u8; 256];
  let n = conn.transmit(t0, DATE, &mut out).expect("transmit 505");
  assert_eq!(
    &out[..n],
    b"HTTP/1.1 505 HTTP Version Not Supported\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"
  );
  assert_levels(&conn, InputFor::Nobody, true, Some(t0 + write), None, false);

  let t1 = t0 + Duration::from_secs(1);
  conn.handle_sent(t1, n, 0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t1 + linger),
    Some(Close::Staged),
    false,
  );

  // Over-long request line -> Refused(Head) with 414.
  let mut conn414 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let mut long_line = b"GET /".to_vec();
  long_line.resize(20_000, b'a');
  let fault = conn414
    .handle(t0, &long_line)
    .expect_err("overlong request line");
  assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
  assert!(conn414.owes_output());
  let n = conn414.transmit(t0, DATE, &mut out).expect("transmit 414");
  assert!(out[..n].starts_with(b"HTTP/1.1 414 URI Too Long\r\n"));

  // Too many headers -> Refused(Head) with 431.
  let mut conn431 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let mut many = b"GET / HTTP/1.1\r\nhost: h\r\n".to_vec();
  for i in 0..70 {
    many.extend_from_slice(format!("x-h-{i}: 1\r\n").as_bytes());
  }
  many.extend_from_slice(b"\r\n");
  let fault = conn431.handle(t0, &many).expect_err("too many headers");
  assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
  assert!(conn431.owes_output());
  let n = conn431.transmit(t0, DATE, &mut out).expect("transmit 431");
  assert!(out[..n].starts_with(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"));
}

#[test]
fn row_s5() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");
  let linger = timeouts.linger().expect("linger");
  let write = timeouts.write().expect("write");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn.handle(t0, b"GET / HT").expect("half head");
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  let t1 = t0 + req_head;
  assert_eq!(conn.handle_timeout(t1), Some(Phase::RequestHead));
  assert_levels(&conn, InputFor::Nobody, true, None, None, true);

  let mut out = [0u8; 256];
  let n = conn.transmit(t1, DATE, &mut out).expect("transmit 408");
  assert_eq!(
    &out[..n],
    b"HTTP/1.1 408 Request Timeout\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
  );
  assert_levels(&conn, InputFor::Nobody, true, Some(t1 + write), None, false);

  let t2 = t1 + Duration::from_secs(1);
  conn.handle_sent(t2, n, 0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t2 + linger),
    Some(Close::Staged),
    false,
  );
}

#[test]
fn row_s6() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn.handle(t0, b"GET / HTTP/1.1\r\n").expect("partial");
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  conn.handle_eof(t0, InputEnd::Clean);
  assert_levels(
    &conn,
    InputFor::Head,
    false,
    Some(t0 + req_head),
    None,
    false,
  );

  let fault = conn
    .handle(t0, b"GET / HTTP/1.1\r\n")
    .expect_err("cut head");
  assert_eq!(fault.kind(), ErrorKind::Closed);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );
}

#[test]
fn row_s7() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn.handle(t0, b"GET /").expect("partial");
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  conn.begin_shutdown(t0);
  // Still in Head, levels unchanged, core was not closed.
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );

  let req = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let step = conn.handle(t0, req).expect("full head after shutdown");
  assert_eq!(step.consumed(), req.len());
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond after shutdown");
  assert!(
    std::str::from_utf8(&out[..n])
      .unwrap()
      .contains("connection: close\r\n")
  );
  conn.handle_sent(t0, n, 0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );
}

#[test]
fn row_s8() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\nexpect: 100-continue\r\n\r\n";
  let step = conn.handle(t0, req).expect("expect head");
  match step.into_event() {
    Some(ServerEvent::Request(v)) => assert!(v.expects_continue()),
    other => panic!("expected Request, got {other:?}"),
  }
  // Held before want_body.
  assert_levels(&conn, InputFor::Body, false, None, None, false);

  let t1 = t0 + Duration::from_secs(1);
  conn.want_body(t1);
  assert_levels(&conn, InputFor::Body, true, Some(t1 + body_to), None, false);

  // Next handle finds no body byte -> 100 falls due.
  let step = conn.handle(t1, b"").expect("probe 100");
  assert_eq!(step.consumed(), 0);
  assert!(step.into_event().is_none());
  assert_levels(&conn, InputFor::Body, true, Some(t1 + body_to), None, true);

  let mut out = [0u8; 64];
  let n = conn.transmit(t1, DATE, &mut out).expect("transmit 100");
  assert_eq!(&out[..n], b"HTTP/1.1 100 \r\n\r\n");
  conn.handle_sent(t1, n, 0);
  assert_levels(&conn, InputFor::Body, true, Some(t1 + body_to), None, false);
}

#[test]
fn row_s9() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n";
  let step = conn.handle(t0, req).expect("head");
  assert_eq!(step.consumed(), req.len());

  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let t1 = t0 + Duration::from_secs(2);
  let body = b"5\r\nhello\r\n0\r\nx-t: ok\r\n\r\n";
  let step = conn.handle(t1, body).expect("data");
  let consumed = step.consumed();
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"hello"))
  ));
  assert_levels(&conn, InputFor::Body, true, Some(t1 + body_to), None, false);

  let rest = &body[consumed..];
  let t2 = t1 + Duration::from_secs(2);
  let step = conn.handle(t2, rest).expect("trailer");
  let consumed = step.consumed();
  match step.into_event() {
    Some(ServerEvent::Trailer(tr)) => {
      assert_eq!(tr.name(), "x-t");
      assert_eq!(tr.value(), b"ok");
    }
    other => panic!("expected Trailer, got {other:?}"),
  }
  assert_levels(&conn, InputFor::Body, true, Some(t2 + body_to), None, false);

  let rest = &rest[consumed..];
  let step = conn.handle(t2, rest).expect("end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);
}

#[test]
fn row_s10() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let t1 = t0 + body_to;
  assert_eq!(conn.handle_timeout(t1), Some(Phase::Body));
  // Open, broken: input_for is Nobody, wants_read is false, no body deadline.
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  // Application may still answer (must say close).
  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t1,
      ResponseStart::new(StatusCode::REQUEST_TIMEOUT).with_date(DATE),
      &mut out,
    )
    .expect("respond 408");
  assert!(
    std::str::from_utf8(&out[..n])
      .unwrap()
      .contains("connection: close\r\n")
  );
  conn.handle_sent(t1, n, 0);
  assert_eq!(conn.closing(), Some(Close::Staged));
}

#[test]
fn row_s11() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  conn.handle_eof(t0, InputEnd::Clean);
  assert_levels(
    &conn,
    InputFor::Body,
    false,
    Some(t0 + body_to),
    None,
    false,
  );

  let fault = conn.handle(t0, b"").expect_err("cut body");
  assert_eq!(fault.kind(), ErrorKind::Closed);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );

  let mut out = [0u8; 256];
  assert!(matches!(
    conn.respond(t0, ResponseStart::new(StatusCode::BAD_REQUEST), &mut out),
    Err(OutError::Refused(_))
  ));
}

#[test]
fn row_s11a() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let fault = conn.handle(t0, b"ZZ\r\n").expect_err("malformed chunk");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  // Application may still answer: 2xx becomes 400 bare refusal, no body.
  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(5))
        .with_date(DATE),
      &mut out,
    )
    .expect("bare error response");
  assert!(!conn.takes_body());
  assert!(out[..n].starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
  assert!(
    std::str::from_utf8(&out[..n])
      .unwrap()
      .contains("Connection: close\r\n")
  );
  conn.handle_sent(t0, n, 0);
  assert_eq!(conn.closing(), Some(Close::Staged));
}

#[test]
fn row_s12() {
  let t0 = Instant::now();
  let limits = Limits::server().with_max_body_bytes(Some(10));
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  let mut conn = ServerConnection::new(&limits, &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 11\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let fault = conn.handle(t0, b"").expect_err("body too large");
  assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::CONTENT_TOO_LARGE).with_date(DATE),
      &mut out,
    )
    .expect("respond 413");
  assert!(out[..n].starts_with(b"HTTP/1.1 413 Content Too Large\r\n"));
  assert!(
    std::str::from_utf8(&out[..n])
      .unwrap()
      .contains("connection: close\r\n")
  );
  conn.handle_sent(t0, n, 0);
  assert_eq!(conn.closing(), Some(Close::Staged));
}

#[test]
fn row_s13() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let write_to = timeouts.write().expect("write");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(5))
        .with_date(DATE),
      &mut out,
    )
    .expect("respond sending");
  assert!(conn.takes_body());
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    Some(t0 + write_to),
    None,
    false,
  );
  conn.handle_sent(t0, n, 0);
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);
}

#[test]
fn row_s14() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let idle = timeouts.idle().expect("idle");
  let write_to = timeouts.write().expect("write");

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nhost: h\r\n\r\n";
  let step = conn.handle(t0, req).expect("req 1");
  let rest = &req[step.consumed()..];
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 1");
  // Already in Idle; write deadline is earlier than idle (30s < 75s).
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + write_to),
    None,
    false,
  );
  conn.handle_sent(t0, n, 0);
  assert_levels(&conn, InputFor::Head, true, Some(t0 + idle), None, false);

  let step2 = conn.handle(t0, rest).expect("pipelined req 2");
  assert_eq!(step2.consumed(), rest.len());
  assert!(matches!(step2.into_event(), Some(ServerEvent::Request(_))));
}

#[test]
fn row_s15() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");

  // (a) Unbegun body + keep response -> Settling directly.
  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  assert_levels(&conn, InputFor::Body, false, None, None, false);

  let mut out = [0u8; 256];
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond keep");
  conn.handle_sent(t0, n, 0);
  assert_levels(
    &conn,
    InputFor::Drain,
    true,
    Some(t0 + body_to),
    None,
    false,
  );

  // (b) Abandoned body + keep response -> Settling.
  let mut conn2 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn2.handle(t0, req).expect("head");
  conn2.abandon_body(t0);
  assert_levels(&conn2, InputFor::Drain, true, None, None, false);
  let n = conn2
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond keep");
  conn2.handle_sent(t0, n, 0);
  assert_levels(
    &conn2,
    InputFor::Drain,
    true,
    Some(t0 + body_to),
    None,
    false,
  );
}

#[test]
fn row_s16() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let linger = timeouts.linger().expect("linger");
  let write_to = timeouts.write().expect("write");
  let mut out = [0u8; 256];

  // (a) Request read whole + close -> Over(Now) once output is sent.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let req = b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n";
    let _ = conn.handle(t0, req).expect("head");
    assert_levels(&conn, InputFor::Nobody, false, None, None, false);

    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond close");
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      Some(t0 + write_to),
      None,
      false,
    );
    conn.handle_sent(t0, n, 0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (b) Unread body + close -> Staged.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let req = b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 10\r\n\r\n";
    let _ = conn.handle(t0, req).expect("head");
    assert_levels(&conn, InputFor::Body, false, None, None, false);

    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond close unread");
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t0 + write_to),
      None,
      false,
    );
    let t1 = t0 + Duration::from_secs(1);
    conn.handle_sent(t1, n, 0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t1 + linger),
      Some(Close::Staged),
      false,
    );
  }
}

#[test]
fn row_s16a() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");
  let mut out = [0u8; 256];

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond close while reading");
  conn.handle_sent(t0, n, 0);
  // S16a: reader that has begun keeps Open and its body until End or abandon_body.
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let step = conn.handle(t0, b"hello").expect("data");
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"hello"))
  ));
  assert_levels(&conn, InputFor::Body, true, Some(t0 + body_to), None, false);

  let step = conn.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  // Now S16 fires: whole body was read -> Over(Now).
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );
}

#[test]
fn row_s17() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let linger = timeouts.linger().expect("linger");
  let write_to = timeouts.write().expect("write");
  let mut out = [0u8; 256];

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let req = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  conn.give_up(t0);
  assert_levels(&conn, InputFor::Nobody, true, None, None, true);

  let n = conn.transmit(t0, DATE, &mut out).expect("transmit 500");
  assert_eq!(
    &out[..n],
    b"HTTP/1.1 500 Internal Server Error\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
  );
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t0 + write_to),
    None,
    false,
  );

  let t1 = t0 + Duration::from_secs(1);
  conn.handle_sent(t1, n, 0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t1 + linger),
    Some(Close::Staged),
    false,
  );
}

#[test]
fn row_s18() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let mut out = [0u8; 256];

  // (a) Dropped writer (give_up while Sending) -> Over(Abort).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(10))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_levels(&conn, InputFor::Nobody, false, None, None, false);

    conn.give_up(t0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Abort),
      false,
    );
  }

  // (b) S11 while Sending -> Over(Abort).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 10\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(10))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    conn.handle_eof(t0, InputEnd::Clean);
    let fault = conn.handle(t0, b"").expect_err("cut while sending");
    assert_eq!(fault.kind(), ErrorKind::Closed);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Abort),
      false,
    );
  }

  // (c) S11a while Sending -> Over(Abort).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(10))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    let fault = conn
      .handle(t0, b"ZZ\r\n")
      .expect_err("malformed while sending");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Abort),
      false,
    );
  }
}

#[test]
fn row_s19() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let write_to = timeouts.write().expect("write");
  let mut out = [0u8; 256];

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn
    .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
    .expect("head");
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond");
  conn.handle_sent(t0, 0, n);
  // Idle with write clock waiting (30s < 75s idle).
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + write_to),
    None,
    false,
  );

  assert_eq!(conn.handle_timeout(t0 + write_to), Some(Phase::Write));
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Abort),
    false,
  );
}

#[test]
fn row_s20() {
  let t0 = Instant::now();
  let mut conn = default_server(t0);
  let req = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
  let _ = conn.handle(t0, req).expect("upgrade req");
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);

  let mut out = [0u8; 256];
  let written = conn
    .upgrade(|mut tunnel| {
      let headers: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"websocket")];
      tunnel.accept(headers, &mut out)
    })
    .expect("upgrade 101");
  assert!(out[..written].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
  assert_levels(&conn, InputFor::Nobody, false, None, None, false);
}

#[test]
fn row_s21() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");
  let idle = timeouts.idle().expect("idle");
  let mut out = [0u8; 256];

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn
    .handle(
      t0,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
    )
    .expect("head");
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond");
  conn.handle_sent(t0, n, 0);
  assert_levels(
    &conn,
    InputFor::Drain,
    true,
    Some(t0 + body_to),
    None,
    false,
  );

  let t1 = t0 + Duration::from_secs(1);
  let step = conn.handle(t1, b"hello").expect("drain complete");
  assert_eq!(step.consumed(), 5);
  assert!(step.into_event().is_none());
  assert_levels(&conn, InputFor::Head, true, Some(t1 + idle), None, false);
}

#[test]
fn row_s21a() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");
  let linger = timeouts.linger().expect("linger");
  let mut out = [0u8; 256];

  // (a) Peer EOF while settling -> Over(Now), no fault.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_levels(
      &conn,
      InputFor::Drain,
      true,
      Some(t0 + body_to),
      None,
      false,
    );

    conn.handle_eof(t0, InputEnd::Clean);
    let step = conn.handle(t0, b"").expect("settling eof is no fault");
    assert_eq!(step.consumed(), 0);
    assert!(step.into_event().is_none());
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (b) Malformed chunked rest while settling -> Staged, no fault.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond keep");
    conn.handle_sent(t0, n, 0);
    conn.abandon_body(t0);
    assert_levels(
      &conn,
      InputFor::Drain,
      true,
      Some(t0 + body_to),
      None,
      false,
    );

    let t1 = t0 + Duration::from_secs(1);
    let step = conn
      .handle(t1, b"NOTHEX\r\n")
      .expect("settling malformed is no fault");
    assert!(step.into_event().is_none());
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t1 + linger),
      Some(Close::Staged),
      false,
    );
  }
}

#[test]
fn row_s22() {
  let t0 = Instant::now();
  let limits = Limits::server().with_max_drain_bytes(4);
  let timeouts = Timeouts::server();
  let body_to = timeouts.body().expect("body");
  let linger = timeouts.linger().expect("linger");
  let mut out = [0u8; 256];

  // (a) Exceeding max_drain_bytes in Settling -> Staged.
  {
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond keep");
    conn.handle_sent(t0, n, 0);
    conn.abandon_body(t0);
    assert_levels(
      &conn,
      InputFor::Drain,
      true,
      Some(t0 + body_to),
      None,
      false,
    );

    let t1 = t0 + Duration::from_secs(1);
    let step = conn
      .handle(t1, b"5\r\nhello\r\n0\r\n\r\n")
      .expect("drain cap");
    assert!(step.into_event().is_none());
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t1 + linger),
      Some(Close::Staged),
      false,
    );
  }

  // (b) Body deadline in Settling -> Staged.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_levels(
      &conn,
      InputFor::Drain,
      true,
      Some(t0 + body_to),
      None,
      false,
    );

    let t1 = t0 + body_to;
    assert_eq!(conn.handle_timeout(t1), Some(Phase::Body));
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t1 + linger),
      Some(Close::Staged),
      false,
    );
  }
}

#[test]
fn row_s23() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let linger = timeouts.linger().expect("linger");
  let mut out = [0u8; 256];

  // (a) Peer EOF in Staged -> Over(Now).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t0 + linger),
      Some(Close::Staged),
      false,
    );

    conn.handle_eof(t0, InputEnd::Clean);
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }

  // (b) Linger deadline in Staged -> Over(Now).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_levels(
      &conn,
      InputFor::Nobody,
      true,
      Some(t0 + linger),
      Some(Close::Staged),
      false,
    );

    assert_eq!(conn.handle_timeout(t0 + linger), Some(Phase::Linger));
    assert_levels(
      &conn,
      InputFor::Nobody,
      false,
      None,
      Some(Close::Now),
      false,
    );
  }
}

#[test]
fn row_s24() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let linger = timeouts.linger().expect("linger");
  let mut out = [0u8; 256];

  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn
    .handle(
      t0,
      b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n",
    )
    .expect("head");
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond");
  conn.handle_sent(t0, n, 0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t0 + linger),
    Some(Close::Staged),
    false,
  );

  conn.handle_discarded(256 * 1024 - 1);
  assert_levels(
    &conn,
    InputFor::Nobody,
    true,
    Some(t0 + linger),
    Some(Close::Staged),
    false,
  );

  conn.handle_discarded(1);
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    Some(t0 + linger),
    Some(Close::Staged),
    false,
  );
}

#[test]
fn row_s25() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let req_head = timeouts.request_head().expect("request_head");
  let mut out = [0u8; 256];

  // Idle -> handle_failed -> Over(Now).
  let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
  assert_levels(
    &conn,
    InputFor::Head,
    true,
    Some(t0 + req_head),
    None,
    false,
  );
  conn.handle_failed(t0);
  assert_levels(
    &conn,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );

  // Staged with owed output -> handle_failed drops output and moves to Over(Now).
  let mut conn2 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn2.handle(t0, b"GET / HTTP/2.0\r\nhost: h\r\n\r\n");
  assert!(conn2.owes_output());
  conn2.handle_failed(t0);
  assert_levels(
    &conn2,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );

  // Open with output waiting -> handle_failed drops output and moves to Over(Now).
  let mut conn3 = ServerConnection::new(&Limits::server(), &timeouts, t0);
  let _ = conn3
    .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
    .expect("head");
  let _ = conn3
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(5))
        .with_date(DATE),
      &mut out,
    )
    .expect("respond");
  conn3.handle_failed(t0);
  assert_levels(
    &conn3,
    InputFor::Nobody,
    false,
    None,
    Some(Close::Now),
    false,
  );
}

// ============================================================================
// Property tests (Section 5)
// ============================================================================

#[derive(Debug, Clone)]
enum PropOp {
  HandleCanned {
    idx: u8,
    cut: u8,
  },
  HandleRaw(Vec<u8>),
  HandleEof(bool),
  HandleSent {
    sent: u16,
    left: u16,
  },
  HandleFailed,
  HandleDiscarded(u32),
  HandleTimeout(u16),
  WantBody,
  BodyPaused,
  AbandonBody,
  SetLimit {
    wait: u8,
    ms: Option<u16>,
  },
  SetMaxBody(Option<u16>),
  Inform {
    status: u16,
  },
  Respond {
    status: u16,
    body: u8,
    trailers: bool,
    close: bool,
  },
  FrameData(u16),
  Finish(bool),
  GiveUp,
  Upgrade(bool),
  BeginShutdown,
  Transmit,
}

fn canned_request_bytes(idx: u8) -> &'static [u8] {
  match idx % 14 {
    0 => b"",
    1 => b"GET / HTTP/1.1\r\nhost: h\r\n\r\n",
    2 => b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
    3 => b"POST /c HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
    4 => b"POST /e HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\nping",
    5 => b"POST /k HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n",
    6 => b"GET /10 HTTP/1.0\r\n\r\n",
    7 => b"GET /10k HTTP/1.0\r\nconnection: keep-alive\r\n\r\n",
    8 => b"HEAD /h HTTP/1.1\r\nhost: h\r\n\r\n",
    9 => b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: ws\r\n\r\n",
    10 => b"GET / HTTP/2.0\r\nhost: h\r\n\r\n",
    11 => b"ZZ\r\n",
    12 => b"\r\n\r\n",
    _ => b"GET /partial",
  }
}

fn prop_op_strategy(allow_none_limits: bool) -> impl Strategy<Value = PropOp> {
  let limit_ms = if allow_none_limits {
    proptest::option::of(1u16..500).boxed()
  } else {
    (1u16..500).prop_map(Some).boxed()
  };
  prop_oneof![
    4 => (any::<u8>(), any::<u8>()).prop_map(|(idx, cut)| PropOp::HandleCanned { idx, cut }),
    2 => proptest::collection::vec(any::<u8>(), 0..32).prop_map(PropOp::HandleRaw),
    1 => any::<bool>().prop_map(PropOp::HandleEof),
    2 => (0u16..64, prop_oneof![Just(0u16), 1u16..64]).prop_map(|(sent, left)| PropOp::HandleSent { sent, left }),
    1 => Just(PropOp::HandleFailed),
    1 => (0u32..100_000).prop_map(PropOp::HandleDiscarded),
    2 => (0u16..2000).prop_map(PropOp::HandleTimeout),
    3 => Just(PropOp::WantBody),
    1 => Just(PropOp::BodyPaused),
    2 => Just(PropOp::AbandonBody),
    1 => (0u8..3, limit_ms).prop_map(|(wait, ms)| PropOp::SetLimit { wait, ms }),
    1 => proptest::option::of(0u16..256).prop_map(PropOp::SetMaxBody),
    1 => prop_oneof![Just(100u16), Just(101), Just(103), Just(200)].prop_map(|status| PropOp::Inform { status }),
    3 => (
      prop_oneof![Just(200u16), Just(204), Just(304), Just(400), Just(413), Just(500)],
      0u8..3,
      any::<bool>(),
      any::<bool>(),
    ).prop_map(|(status, body, trailers, close)| PropOp::Respond { status, body, trailers, close }),
    2 => (0u16..16).prop_map(PropOp::FrameData),
    2 => any::<bool>().prop_map(PropOp::Finish),
    1 => Just(PropOp::GiveUp),
    1 => any::<bool>().prop_map(PropOp::Upgrade),
    1 => Just(PropOp::BeginShutdown),
    3 => Just(PropOp::Transmit),
  ]
}

struct PropRunner {
  conn: ServerConnection,
  now: Instant,
  rx_buf: Vec<u8>,
  out: [u8; 512],
  cur_body: Option<Duration>,
  cur_write: Option<Duration>,
  default_body: Option<Duration>,
  default_write: Option<Duration>,
}

impl PropRunner {
  fn new(limits: &Limits, timeouts: &Timeouts) -> Self {
    let now = Instant::now();
    Self {
      conn: ServerConnection::new(limits, timeouts, now),
      now,
      rx_buf: Vec::new(),
      out: [0u8; 512],
      cur_body: timeouts.body(),
      cur_write: timeouts.write(),
      default_body: timeouts.body(),
      default_write: timeouts.write(),
    }
  }

  fn apply(&mut self, op: PropOp) {
    match op {
      PropOp::HandleCanned { idx, cut } => {
        let bytes = canned_request_bytes(idx);
        let take = usize::from(cut).min(bytes.len());
        self.rx_buf.extend_from_slice(&bytes[..take]);
        let offer = if self.rx_buf.is_empty() {
          0
        } else {
          (usize::from(cut) % self.rx_buf.len()) + 1
        };
        if let Ok(step) = self.conn.handle(self.now, &self.rx_buf[..offer]) {
          let consumed = step.consumed();
          assert!(consumed <= offer);
          if matches!(step.into_event(), Some(ServerEvent::Request(_))) {
            self.cur_body = self.default_body;
            self.cur_write = self.default_write;
          }
          self.rx_buf.drain(..consumed);
        }
      }
      PropOp::HandleRaw(raw) => {
        self.rx_buf.extend_from_slice(&raw);
        if let Ok(step) = self.conn.handle(self.now, &self.rx_buf) {
          let consumed = step.consumed();
          assert!(consumed <= self.rx_buf.len());
          if matches!(step.into_event(), Some(ServerEvent::Request(_))) {
            self.cur_body = self.default_body;
            self.cur_write = self.default_write;
          }
          self.rx_buf.drain(..consumed);
        }
      }
      PropOp::HandleEof(clean) => {
        self.conn.handle_eof(
          self.now,
          if clean {
            InputEnd::Clean
          } else {
            InputEnd::Truncated
          },
        );
      }
      PropOp::HandleSent { sent, left } => {
        self
          .conn
          .handle_sent(self.now, usize::from(sent), usize::from(left));
      }
      PropOp::HandleFailed => self.conn.handle_failed(self.now),
      PropOp::HandleDiscarded(n) => self.conn.handle_discarded(n as usize),
      PropOp::HandleTimeout(ms) => {
        self.now += Duration::from_millis(u64::from(ms));
        let _ = self.conn.handle_timeout(self.now);
      }
      PropOp::WantBody => self.conn.want_body(self.now),
      PropOp::BodyPaused => self.conn.body_paused(),
      PropOp::AbandonBody => self.conn.abandon_body(self.now),
      PropOp::SetLimit { wait, ms } => {
        let limit = ms.map(|v| Duration::from_millis(u64::from(v)));
        let w = match wait % 3 {
          0 => Wait::Body,
          1 => Wait::Write,
          _ => Wait::ResponseHead,
        };
        self.conn.set_limit_for(self.now, w, limit);
        match w {
          Wait::Body => self.cur_body = limit,
          Wait::Write => self.cur_write = limit,
          _ => {}
        }
      }
      PropOp::SetMaxBody(b) => self.conn.set_max_body(b.map(u64::from)),
      PropOp::Inform { status } => {
        if let Some(code) = StatusCode::new(status) {
          let _ = self
            .conn
            .inform(self.now, code, FieldList::default(), &mut self.out);
        }
      }
      PropOp::Respond {
        status,
        body,
        trailers,
        close,
      } => {
        if let Some(code) = StatusCode::new(status) {
          let len = match body % 3 {
            0 => BodyLength::Exact(0),
            1 => BodyLength::Exact(5),
            _ => BodyLength::Unknown,
          };
          let fields: &[(&str, &[u8])] = if close {
            &[("connection", b"close")]
          } else {
            &[]
          };
          let start = ResponseStart::new(code)
            .with_body(len)
            .with_trailers(trailers)
            .with_fields(FieldList::from(fields))
            .with_date(DATE);
          let _ = self.conn.respond(self.now, start, &mut self.out);
        }
      }
      PropOp::FrameData(n) => {
        let _ = self.conn.frame_data(u64::from(n), &mut self.out);
      }
      PropOp::Finish(with_tr) => {
        let tr: &[(&str, &[u8])] = if with_tr { &[("x-end", b"1")] } else { &[] };
        let _ = self
          .conn
          .finish(self.now, FieldList::from(tr), &mut self.out);
      }
      PropOp::GiveUp => self.conn.give_up(self.now),
      PropOp::Upgrade(succeed) => {
        let out = &mut self.out;
        let _ = self.conn.upgrade(|mut tunnel| {
          if succeed {
            let hdrs: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"ws")];
            tunnel.accept(hdrs, out).map_err(|_| ())
          } else {
            Err(())
          }
        });
      }
      PropOp::BeginShutdown => self.conn.begin_shutdown(self.now),
      PropOp::Transmit => {
        let _ = self.conn.transmit(self.now, DATE, &mut self.out);
      }
    }
  }
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(256))]

  #[test]
  fn the_levels_are_the_table(
    req_head_ms in proptest::option::of(10u64..500),
    idle_ms in proptest::option::of(10u64..500),
    body_ms in proptest::option::of(10u64..500),
    write_ms in proptest::option::of(10u64..500),
    linger_ms in proptest::option::of(10u64..500),
    max_body in proptest::option::of(0u64..128),
    max_drain in 0u64..64,
    ops in proptest::collection::vec(prop_op_strategy(true), 1..60),
  ) {
    let limits = Limits::server()
      .with_max_body_bytes(max_body)
      .with_max_drain_bytes(max_drain);
    let timeouts = Timeouts::server()
      .with_request_head(req_head_ms.map(Duration::from_millis))
      .with_idle(idle_ms.map(Duration::from_millis))
      .with_body(body_ms.map(Duration::from_millis))
      .with_write(write_ms.map(Duration::from_millis))
      .with_linger(linger_ms.map(Duration::from_millis));

    let mut runner = PropRunner::new(&limits, &timeouts);
    assert_levels_match_table(&runner.conn, &timeouts, runner.cur_body, runner.cur_write);
    for op in ops {
      runner.apply(op);
      assert_levels_match_table(&runner.conn, &timeouts, runner.cur_body, runner.cur_write);
    }
  }

  #[test]
  fn random_calls_never_hang(
    max_body in proptest::option::of(0u64..128),
    max_drain in 0u64..64,
    ops in proptest::collection::vec(prop_op_strategy(false), 1..80),
  ) {
    let limits = Limits::server()
      .with_max_body_bytes(max_body)
      .with_max_drain_bytes(max_drain);
    let timeouts = Timeouts::server();

    let mut runner = PropRunner::new(&limits, &timeouts);
    assert_liveness(&runner.conn);
    for op in ops {
      runner.apply(op);
      assert_liveness(&runner.conn);
    }
  }
}

// ============================================================================
// Named scenario and contract tests (Section 5 & Section 6)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedServerEvent {
  Request {
    method: String,
    target_debug: String,
    version: Version,
    length: BodyLength,
    expects_continue: bool,
    fields: Vec<(String, Vec<u8>)>,
  },
  Data(Vec<u8>),
  Trailer(String, Vec<u8>),
  End,
}

fn push_server_event(out: &mut Vec<RecordedServerEvent>, ev: ServerEvent<'_>) {
  match ev {
    ServerEvent::Request(req) => {
      let target_debug = match req.target() {
        Target::Origin { path_and_query } => format!("O:{path_and_query}"),
        Target::Absolute { uri } => format!("A:{uri}"),
        Target::Authority { host_port } => format!("H:{host_port}"),
        Target::Asterisk => "*".to_owned(),
      };
      let fields = req
        .fields()
        .map(|(k, v)| (k.to_owned(), v.to_vec()))
        .collect();
      out.push(RecordedServerEvent::Request {
        method: req.method().to_owned(),
        target_debug,
        version: req.version(),
        length: req.length(),
        expects_continue: req.expects_continue(),
        fields,
      });
    }
    ServerEvent::Data(bytes) => {
      if let Some(RecordedServerEvent::Data(prev)) = out.last_mut() {
        prev.extend_from_slice(bytes);
      } else {
        out.push(RecordedServerEvent::Data(bytes.to_vec()));
      }
    }
    ServerEvent::Trailer(tr) => {
      out.push(RecordedServerEvent::Trailer(
        tr.name().to_owned(),
        tr.value().to_vec(),
      ));
    }
    ServerEvent::End => out.push(RecordedServerEvent::End),
  }
}

fn drive_server_segments(segments: &[&[u8]]) -> Vec<RecordedServerEvent> {
  let t0 = Instant::now();
  let mut conn = default_server(t0);
  let mut buf = Vec::new();
  let mut out = [0u8; 256];
  let mut events = Vec::new();
  let mut in_exchange = false;

  for &seg in segments {
    buf.extend_from_slice(seg);
    loop {
      if conn.owes_output() {
        let n = conn.transmit(t0, DATE, &mut out).expect("transmit 100");
        conn.handle_sent(t0, n, 0);
      }
      if conn.input_for() == InputFor::Nobody {
        if in_exchange {
          let n = conn
            .respond(
              t0,
              ResponseStart::new(StatusCode::OK).with_date(DATE),
              &mut out,
            )
            .expect("respond");
          conn.handle_sent(t0, n, 0);
          in_exchange = false;
          continue;
        }
        break;
      }
      let step = conn.handle(t0, &buf).expect("handle");
      let consumed = step.consumed();
      let ev = step.into_event();
      let got_event = ev.is_some();
      if let Some(event) = ev {
        match event {
          ServerEvent::Request(req) => {
            let has_body = req.length() != BodyLength::Exact(0);
            push_server_event(&mut events, ServerEvent::Request(req));
            in_exchange = true;
            if has_body {
              conn.want_body(t0);
            }
          }
          other => {
            push_server_event(&mut events, other);
          }
        }
      }
      buf.drain(..consumed);
      if conn.owes_output() {
        continue;
      }
      if !got_event && consumed == 0 {
        if in_exchange && conn.input_for() == InputFor::Nobody {
          continue;
        }
        break;
      }
    }
  }
  assert!(buf.is_empty(), "leftover unconsumed bytes: {buf:?}");
  assert!(!in_exchange, "exchange never completed");
  events
}

#[test]
fn every_split_gives_the_same_events() {
  let streams: [&[u8]; 12] = [
    // 1. No body
    b"GET /plain HTTP/1.1\r\nhost: h\r\nx-a: 1\r\n\r\n",
    // 2. Counted body
    b"POST /counted HTTP/1.1\r\nhost: h\r\ncontent-length: 11\r\n\r\nhello world",
    // 3. Chunked with trailers and extensions
    b"POST /chunked HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6;a=\"b\"\r\n world\r\n0;fin\r\nx-tr: val\r\n\r\n",
    // 4. Expect: 100-continue
    b"POST /exp HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\nping",
    // 5. HTTP/1.0 without keep-alive
    b"GET /old HTTP/1.0\r\n\r\n",
    // 6. HTTP/1.0 with keep-alive
    b"GET /old-ka HTTP/1.0\r\nconnection: keep-alive\r\n\r\n",
    // 7. Absolute form
    b"GET http://example.com:8080/abs?q=1 HTTP/1.1\r\nhost: example.com:8080\r\n\r\n",
    // 8. OPTIONS *
    b"OPTIONS * HTTP/1.1\r\nhost: h\r\n\r\n",
    // 9. Empty lines in front
    b"\r\n\r\nGET /lead HTTP/1.1\r\nhost: h\r\n\r\n",
    // 10. HEAD
    b"HEAD /meta HTTP/1.1\r\nhost: h\r\n\r\n",
    // 11. Content-Length: 0
    b"POST /zero HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\n\r\n",
    // 12. Three in a row
    b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nPOST /2 HTTP/1.1\r\nhost: h\r\ncontent-length: 3\r\n\r\nabcPOST /3 HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nx-k: v\r\n\r\n",
  ];

  for (idx, wire) in streams.iter().enumerate() {
    let whole = drive_server_segments(&[wire]);
    assert!(!whole.is_empty(), "stream {idx} produced no events");

    // Every single 2-piece split.
    for cut in 0..=wire.len() {
      let split = drive_server_segments(&[&wire[..cut], &wire[cut..]]);
      assert_eq!(split, whole, "stream {idx} differed at cut {cut}");
    }

    // Byte by byte.
    let singles: Vec<&[u8]> = wire.chunks(1).collect();
    let by_byte = drive_server_segments(&singles);
    assert_eq!(by_byte, whole, "stream {idx} differed byte-by-byte");
  }
}

#[test]
fn pipelined_requests_with_a_fin_behind_them() {
  let t0 = Instant::now();
  let mut conn = default_server(t0);
  let mut out = [0u8; 256];

  let wire = b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\nGET /2 HTTP/1.1\r\nhost: h\r\n\r\nPOST /3 HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello";
  // Peer FIN is already known BEFORE the first handle call.
  conn.handle_eof(t0, InputEnd::Clean);
  assert!(!conn.wants_read());
  assert_eq!(conn.closing(), None);

  let mut rest = &wire[..];

  // Request 1
  let step = conn.handle(t0, rest).expect("req 1");
  rest = &rest[step.consumed()..];
  match step.into_event() {
    Some(ServerEvent::Request(r)) => assert_eq!(
      r.target(),
      Target::Origin {
        path_and_query: "/1"
      }
    ),
    other => panic!("expected req 1, got {other:?}"),
  }
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 1");
  conn.handle_sent(t0, n, 0);
  assert_eq!(conn.closing(), None);

  // Request 2
  let step = conn.handle(t0, rest).expect("req 2");
  rest = &rest[step.consumed()..];
  match step.into_event() {
    Some(ServerEvent::Request(r)) => assert_eq!(
      r.target(),
      Target::Origin {
        path_and_query: "/2"
      }
    ),
    other => panic!("expected req 2, got {other:?}"),
  }
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 2");
  conn.handle_sent(t0, n, 0);
  assert_eq!(conn.closing(), None);

  // Request 3 (with body)
  let step = conn.handle(t0, rest).expect("req 3");
  rest = &rest[step.consumed()..];
  match step.into_event() {
    Some(ServerEvent::Request(r)) => {
      assert_eq!(r.method(), "POST");
      assert_eq!(r.length(), BodyLength::Exact(5));
    }
    other => panic!("expected req 3, got {other:?}"),
  }
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("req 3 body");
  rest = &rest[step.consumed()..];
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"hello"))
  ));
  let step = conn.handle(t0, rest).expect("req 3 end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  assert!(rest.is_empty());

  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("resp 3");
  conn.handle_sent(t0, n, 0);
  assert_eq!(conn.closing(), None);

  // Now the buffer is empty: next handle forwards EOF and closes cleanly.
  let step = conn.handle(t0, b"").expect("clean close after 3 requests");
  assert_eq!(step.consumed(), 0);
  assert!(step.into_event().is_none());
  assert_eq!(conn.closing(), Some(Close::Now));
}

#[test]
fn a_request_that_is_cut_gets_no_answer() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let requests: [&[u8]; 2] = [
    b"POST /counted HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
    b"POST /chunked HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
  ];

  for wire in requests {
    for cut in 1..wire.len() {
      let mut conn = default_server(t0);
      let mut buf = wire[..cut].to_vec();
      conn.handle_eof(t0, InputEnd::Clean);

      loop {
        match conn.handle(t0, &buf) {
          Ok(step) => {
            let consumed = step.consumed();
            let wants_body = match step.into_event() {
              Some(ServerEvent::Request(_)) => true,
              Some(ServerEvent::Data(_)) | Some(ServerEvent::Trailer(_)) => false,
              Some(ServerEvent::End) => panic!("cut request at {cut} unexpectedly ended"),
              None => {
                assert!(consumed > 0, "stalled on cut {cut}");
                false
              }
            };
            buf.drain(..consumed);
            if wants_body {
              conn.want_body(t0);
            }
          }
          Err(fault) => {
            assert_eq!(fault.kind(), ErrorKind::Closed, "cut={cut}");
            assert_eq!(fault.retry_class(), RetryClass::Unknown, "cut={cut}");
            break;
          }
        }
      }
      assert!(
        !conn.owes_output(),
        "cut request at {cut} must owe no output"
      );
      assert_eq!(conn.closing(), Some(Close::Now), "cut={cut}");
      assert!(matches!(
        conn.respond(t0, ResponseStart::new(StatusCode::BAD_REQUEST), &mut out),
        Err(OutError::Refused(_))
      ));
    }
  }
}

#[test]
fn keep_or_close() {
  let t0 = Instant::now();

  // Helper: parse head, optionally start/read/abandon body, respond, return wire head & whether closed.
  let run = |limits: Limits,
             req: &[u8],
             body_action: &str,
             shutdown: bool,
             start: ResponseStart<'_>|
   -> (String, bool) {
    let mut out = [0u8; 512];
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let step = conn.handle(t0, req).expect("head");
    let mut rest = &req[step.consumed()..];
    match body_action {
      "read_all" => {
        conn.want_body(t0);
        loop {
          let step = conn.handle(t0, rest).expect("read");
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ServerEvent::End)) {
            break;
          }
        }
      }
      "reading" => {
        conn.want_body(t0);
      }
      "drop" => {
        conn.abandon_body(t0);
      }
      "break_timeout" => {
        conn.want_body(t0);
        let due = conn.deadline().expect("body deadline");
        assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
      }
      "break_large" => {
        conn.want_body(t0);
        let _ = conn.handle(t0, rest).expect_err("large");
      }
      "none" => {}
      other => panic!("unknown action {other}"),
    }
    if shutdown {
      conn.begin_shutdown(t0);
    }
    let n = conn.respond(t0, start, &mut out).expect("respond");
    let wire = std::str::from_utf8(&out[..n]).unwrap().to_owned();
    let has_close = wire.to_ascii_lowercase().contains("connection: close\r\n")
      || wire.to_ascii_lowercase().contains(", close\r\n");
    (wire, has_close)
  };

  let limits_small_drain = Limits::server().with_max_drain_bytes(4);

  // Condition 1a: request asked for close.
  let (_, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(closed, "cond 1a");

  // Condition 1b: HTTP/1.0 without keep-alive.
  let (_, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.0\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(closed, "cond 1b");

  // Condition 2: shutdown was called.
  let (_, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.1\r\nhost: h\r\n\r\n",
    "none",
    true,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(closed, "cond 2");

  // Condition 3: body broken (timeout) or refused (too large).
  let (_, closed) = run(
    Limits::server(),
    b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
    "break_timeout",
    false,
    ResponseStart::new(StatusCode::REQUEST_TIMEOUT).with_date(DATE),
  );
  assert!(closed, "cond 3 timeout");

  let (_, closed) = run(
    Limits::server().with_max_body_bytes(Some(3)),
    b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
    "break_large",
    false,
    ResponseStart::new(StatusCode::CONTENT_TOO_LARGE).with_date(DATE),
  );
  assert!(closed, "cond 3 refused");

  // Condition 4: 100 still owed (Expect: 100-continue, never read).
  let (_, closed) = run(
    Limits::server(),
    b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(closed, "cond 4");

  // Condition 5a: unread counted body > max_drain_bytes, not reading (none or drop).
  for action in ["none", "drop"] {
    let (_, closed) = run(
      limits_small_drain,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      action,
      false,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
    );
    assert!(closed, "cond 5a counted ({action})");
  }

  // Condition 5b: unread chunked body, not reading (none or drop).
  for action in ["none", "drop"] {
    let (_, closed) = run(
      Limits::server(),
      b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      action,
      false,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
    );
    assert!(closed, "cond 5b chunked ({action})");
  }

  // Condition 6: HTTP/1.0 keep-alive with unknown response length -> CloseDelimited -> close.
  let (_, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.0\r\nconnection: keep-alive\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK)
      .with_body(BodyLength::Unknown)
      .with_date(DATE),
  );
  assert!(closed, "cond 6");

  // Condition 7: caller's own connection header states close.
  let close_fields: &[(&str, &[u8])] = &[("connection", b"x, Close")];
  let (wire, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.1\r\nhost: h\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK)
      .with_fields(FieldList::from(close_fields))
      .with_date(DATE),
  );
  assert!(closed, "cond 7");
  assert_eq!(wire.to_ascii_lowercase().matches("connection:").count(), 1);

  // None of the 7: keeps alive across all body shapes & reader states.
  // - No body
  let (_, closed) = run(
    Limits::server(),
    b"GET / HTTP/1.1\r\nhost: h\r\n\r\n",
    "none",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(!closed, "keep: no body");

  // - Counted body read whole
  let (_, closed) = run(
    limits_small_drain,
    b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\nhello",
    "read_all",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(!closed, "keep: counted read");

  // - Counted body unread/dropped within max_drain_bytes
  for action in ["none", "drop"] {
    let (_, closed) = run(
      limits_small_drain,
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 4\r\n\r\n",
      action,
      false,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
    );
    assert!(!closed, "keep: counted <= max_drain ({action})");
  }

  // - Counted body > max_drain_bytes, actively being read (reading)
  let (_, closed) = run(
    limits_small_drain,
    b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 100\r\n\r\n",
    "reading",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(!closed, "keep: counted reading");

  // - Chunked body read whole, and chunked body actively being read
  let (_, closed) = run(
    Limits::server(),
    b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
    "read_all",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(!closed, "keep: chunked read");

  let (_, closed) = run(
    Limits::server(),
    b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
    "reading",
    false,
    ResponseStart::new(StatusCode::OK).with_date(DATE),
  );
  assert!(!closed, "keep: chunked reading");
}

#[test]
fn one_100_at_the_right_time() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let exp_req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\nexpect: 100-continue\r\n\r\n";

  // 1. Asked twice -> 100 goes out exactly once.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, exp_req).expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("probe 1");
    assert!(conn.owes_output());
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 100");
    assert_eq!(&out[..n], b"HTTP/1.1 100 \r\n\r\n");
    conn.handle_sent(t0, n, 0);
    assert!(!conn.owes_output());

    // Pause, ask again, probe again -> no second 100.
    conn.body_paused();
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("probe 2");
    assert!(!conn.owes_output());
    assert_eq!(conn.transmit(t0, DATE, &mut out).expect("no second 100"), 0);
  }

  // 2. Body bytes already here -> no 100.
  {
    let mut conn = default_server(t0);
    let mut both = exp_req.to_vec();
    both.extend_from_slice(b"hello");
    let step = conn.handle(t0, &both).expect("head");
    let rest = &both[step.consumed()..];
    conn.want_body(t0);
    let step = conn.handle(t0, rest).expect("body already here");
    assert!(matches!(
      step.into_event(),
      Some(ServerEvent::Data(b"hello"))
    ));
    assert!(!conn.owes_output());
  }

  // 3. Body announced too large -> limit_body refuses BEFORE any 100 falls due.
  {
    let limits = Limits::server().with_max_body_bytes(Some(4));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn.handle(t0, exp_req).expect("head");
    conn.want_body(t0);
    let fault = conn.handle(t0, b"").expect_err("too large before 100");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
    assert!(!conn.owes_output());
  }

  // 4. Answered before reading -> 100 falls away and response says close.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, exp_req).expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("queue 100");
    assert!(conn.owes_output());
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::UNAUTHORIZED).with_date(DATE),
        &mut out,
      )
      .expect("early 401");
    assert!(!conn.owes_output());
    assert!(
      std::str::from_utf8(&out[..n])
        .unwrap()
        .contains("connection: close\r\n")
    );
  }

  // 5. HTTP/1.0 with expect: 100-continue -> ignored, no 100.
  {
    let mut conn = default_server(t0);
    let req10 = b"POST / HTTP/1.0\r\ncontent-length: 5\r\nexpect: 100-continue\r\n\r\n";
    let step = conn.handle(t0, req10).expect("head 1.0");
    match step.into_event() {
      Some(ServerEvent::Request(v)) => assert!(!v.expects_continue()),
      other => panic!("expected Request, got {other:?}"),
    }
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("probe 1.0");
    assert!(!conn.owes_output());
  }

  // 6. Unknown expectation -> expects_continue is false, left to application.
  {
    let mut conn = default_server(t0);
    let req_other =
      b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\nexpect: something=1\r\n\r\n";
    let step = conn.handle(t0, req_other).expect("head other expect");
    match step.into_event() {
      Some(ServerEvent::Request(v)) => assert!(!v.expects_continue()),
      other => panic!("expected Request, got {other:?}"),
    }
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("probe other expect");
    assert!(!conn.owes_output());
  }
}

#[test]
fn a_reader_keeps_its_body() {
  let t0 = Instant::now();
  let mut conn = default_server(t0);
  let mut out = [0u8; 256];

  let req = b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 10\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);

  let step = conn.handle(t0, b"abcd").expect("first 4 bytes");
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"abcd"))
  ));

  // Answer completes with connection: close before the request body finishes.
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .expect("respond close");
  assert!(
    std::str::from_utf8(&out[..n])
      .unwrap()
      .contains("connection: close\r\n")
  );
  conn.handle_sent(t0, n, 0);

  // Reader still owns the body; closing() must stay None.
  assert_eq!(conn.closing(), None);
  assert_eq!(conn.input_for(), InputFor::Body);
  assert!(conn.wants_read());

  let step = conn.handle(t0, b"efghij").expect("remaining 6 bytes");
  assert!(matches!(
    step.into_event(),
    Some(ServerEvent::Data(b"efghij"))
  ));
  assert_eq!(conn.closing(), None);

  let step = conn.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ServerEvent::End)));
  assert_eq!(conn.closing(), Some(Close::Now));
}

#[test]
fn a_shutdown_in_the_middle_of_a_head() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let req = b"GET /hello HTTP/1.1\r\nhost: h\r\n\r\n";

  for cut in 1..req.len() {
    let mut conn = default_server(t0);
    let step = conn.handle(t0, &req[..cut]).expect("partial head");
    assert_eq!(step.consumed(), 0);
    assert!(step.into_event().is_none());

    conn.begin_shutdown(t0);
    assert_eq!(conn.input_for(), InputFor::Head);
    assert!(conn.wants_read());
    assert_eq!(conn.closing(), None);

    let step = conn.handle(t0, req).expect("head completes after shutdown");
    assert_eq!(step.consumed(), req.len());
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert!(
      std::str::from_utf8(&out[..n])
        .unwrap()
        .contains("connection: close\r\n"),
      "cut={cut}"
    );
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Now), "cut={cut}");
  }
}

#[test]
fn a_broken_request_can_be_answered() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. S10 (body timeout) before answer -> respond as given (with close), or give_up -> 408.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let due = conn.deadline().expect("body deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    conn.give_up(due);
    assert!(conn.owes_output());
    let n = conn.transmit(due, DATE, &mut out).expect("transmit 408");
    assert!(out[..n].starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
  }

  // 2. S12 (body too large) before answer -> give_up gives 413; non-payload gives 400.
  {
    let limits = Limits::server().with_max_body_bytes(Some(4));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect_err("too large");
    conn.give_up(t0);
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 413");
    assert!(out[..n].starts_with(b"HTTP/1.1 413 Content Too Large\r\n"));
  }

  // 3. S11a (malformed body) before answer -> 2xx becomes 400, non-2xx kept, caller Connection stripped, no body.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let fault = conn.handle(t0, b"NOTHEX\r\n").expect_err("malformed");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    let hdrs: &[(&str, &[u8])] = &[("connection", b"keep-alive"), ("x-why", b"bad")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::CREATED)
          .with_body(BodyLength::Exact(10))
          .with_fields(FieldList::from(hdrs))
          .with_date(DATE),
        &mut out,
      )
      .expect("bare 400");
    assert!(!conn.takes_body());
    assert_eq!(
      conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("noop finish"),
      0
    );
    let wire = std::str::from_utf8(&out[..n]).unwrap();
    assert!(wire.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire.contains("x-why: bad\r\n"));
    assert!(!wire.contains("keep-alive"));
    assert!(wire.contains("Connection: close\r\n"));
  }

  // 4. S11a with dropped responder -> 400 via send_error_response.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"ZZ\r\n").expect_err("malformed");
    conn.give_up(t0);
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 400");
    assert!(out[..n].starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
  }

  // 5. S10/S12 after answer has begun (Sending) -> answer can finish, then Staged.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(2))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond sending");
    conn.handle_sent(t0, n, 0);
    let due = conn.deadline().expect("body timeout");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    let framing = conn.frame_data(2, &mut out).expect("frame data");
    assert_eq!(framing.prefix, 0);
    let _ = conn
      .finish(due, FieldList::default(), &mut out)
      .expect("finish");
    conn.handle_sent(due, 2, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
  }
}

#[test]
fn what_goes_out() {
  let t0 = Instant::now();
  let mut out = [0u8; 512];

  let get11 = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n";

  // Row 1: GET / HTTP/1.1 -> 200, x-a: 1, x-b: 2, x-a: (empty), Exact(5)
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    let fields: &[(&str, &[u8])] = &[("x-a", b"1"), ("x-b", b"2"), ("x-a", b"")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_fields(FieldList::from(fields))
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 1");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 5\r\nx-a: 1\r\nx-b: 2\r\nx-a: \r\n\r\n"
    );
  }

  // Row 2: GET / HTTP/1.1 -> 200, date: x, Exact(0)
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    let fields: &[(&str, &[u8])] = &[("date", b"x")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_fields(FieldList::from(fields))
          .with_body(BodyLength::Exact(0))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 2");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\ndate: x\r\n\r\n"
    );
  }

  // Row 3: GET / HTTP/1.1 -> 200, Unknown, transfer-encoding: gzip, content-length: 9
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    let fields: &[(&str, &[u8])] = &[("transfer-encoding", b"gzip"), ("content-length", b"9")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_fields(FieldList::from(fields))
          .with_body(BodyLength::Unknown)
          .with_date(DATE),
        &mut out,
      )
      .expect("row 3");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ntransfer-encoding: chunked\r\n\r\n"
    );
  }

  // Row 4: GET / HTTP/1.1 -> 304, content-length: 9
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    let fields: &[(&str, &[u8])] = &[("content-length", b"9")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::NOT_MODIFIED)
          .with_fields(FieldList::from(fields))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 4");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 304 Not Modified\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 9\r\n\r\n"
    );
  }

  // Row 5: GET / HTTP/1.1 -> 204, content-length: 9
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    let fields: &[(&str, &[u8])] = &[("content-length", b"9")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::NO_CONTENT)
          .with_fields(FieldList::from(fields))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 5");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 204 No Content\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n"
    );
  }

  // Row 6: HEAD / HTTP/1.1 -> 200, Exact(5)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"HEAD / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("req");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 6");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n"
    );
  }

  // Row 7: GET with connection: close -> 200, Exact(5)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      )
      .expect("req");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 7");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 5\r\nconnection: close\r\n\r\n"
    );
  }

  // Row 8: GET with connection: close -> 200, connection: x, Close, Exact(5)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      )
      .expect("req");
    let fields: &[(&str, &[u8])] = &[("connection", b"x, Close")];
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_fields(FieldList::from(fields))
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 8");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 5\r\nconnection: x, Close\r\n\r\n"
    );
  }

  // Row 9: GET / HTTP/1.0 -> 200, Unknown
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, b"GET / HTTP/1.0\r\n\r\n").expect("req");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Unknown)
          .with_date(DATE),
        &mut out,
      )
      .expect("row 9");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\nconnection: close\r\n\r\n"
    );
  }

  // Row 10: GET / HTTP/1.0, connection: keep-alive -> 200, Exact(5)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.0\r\nconnection: keep-alive\r\n\r\n")
      .expect("req");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .expect("row 10");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 200 OK\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 5\r\nconnection: keep-alive\r\n\r\n"
    );
  }

  // Row 11: GET / HTTP/1.1 -> responder dropped
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, get11).expect("req");
    conn.give_up(t0);
    let n = conn.transmit(t0, DATE, &mut out).expect("row 11");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 500 Internal Server Error\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
  }

  // Row 12: GET / HT, then 30 s -> 408
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, b"GET / HT").expect("partial");
    assert_eq!(
      conn.handle_timeout(t0 + Duration::from_secs(30)),
      Some(Phase::RequestHead)
    );
    let n = conn
      .transmit(t0 + Duration::from_secs(30), DATE, &mut out)
      .expect("row 12");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 408 Request Timeout\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
  }

  // Row 13: GET / HTTP/2.0 -> 505
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/2.0\r\nhost: h\r\n\r\n")
      .expect_err("bad version");
    let n = conn.transmit(t0, DATE, &mut out).expect("row 13");
    assert_eq!(
      &out[..n],
      b"HTTP/1.1 505 HTTP Version Not Supported\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"
    );
  }
}

#[test]
fn head_204_and_304_take_no_body() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let mut conn = default_server(t0);

  type HeaderPair<'a> = (&'a str, &'a [u8]);
  type BodilessCase<'a> = (&'a [u8], StatusCode, BodyLength, &'a [HeaderPair<'a>]);

  let cases: [BodilessCase<'_>; 4] = [
    (
      b"HEAD /a HTTP/1.1\r\nhost: h\r\n\r\n",
      StatusCode::OK,
      BodyLength::Exact(12),
      &[("content-length", b"12")],
    ),
    (
      b"GET /b HTTP/1.1\r\nhost: h\r\n\r\n",
      StatusCode::NO_CONTENT,
      BodyLength::Exact(12),
      &[("content-length", b"12")],
    ),
    (
      b"GET /c HTTP/1.1\r\nhost: h\r\n\r\n",
      StatusCode::NOT_MODIFIED,
      BodyLength::Unknown,
      &[("content-length", b"12")],
    ),
    (
      b"GET /d HTTP/1.1\r\nhost: h\r\n\r\n",
      StatusCode::OK,
      BodyLength::Exact(0),
      &[],
    ),
  ];

  for (req, status, body, fields) in cases {
    let step = conn.handle(t0, req).expect("head");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    let n = conn
      .respond(
        t0,
        ResponseStart::new(status)
          .with_body(body)
          .with_fields(FieldList::from(fields))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert!(!conn.takes_body(), "status={status}");
    // finish behind a bodiless answer must return Ok(0) without asking core.
    assert_eq!(
      conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("finish noop"),
      0
    );
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.input_for(), InputFor::Head);
  }

  // Final ordinary GET confirms the core re-armed cleanly after every bodiless response.
  complete_get_exchange(&mut conn, t0);
  assert_eq!(conn.input_for(), InputFor::Head);
}

#[test]
fn http_10() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Unknown length -> CloseDelimited, no chunks, no 1xx.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, b"GET / HTTP/1.0\r\n\r\n").expect("head");
    assert_eq!(
      conn
        .inform(t0, StatusCode::EARLY_HINTS, FieldList::default(), &mut out)
        .expect("inform noop for 1.0"),
      0
    );
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Unknown)
          .with_date(DATE),
        &mut out,
      )
      .expect("respond 1.0 unknown");
    let head = std::str::from_utf8(&out[..n]).unwrap();
    assert!(!head.contains("transfer-encoding"));
    assert!(head.contains("connection: close\r\n"));
    assert!(conn.takes_body());
    let framing = conn.frame_data(4, &mut out).expect("raw framing");
    assert_eq!(framing.prefix, 0);
    assert!(framing.suffix.is_empty());
    assert_eq!(
      conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("finish 1.0"),
      0
    );
    conn.handle_sent(t0, n + 4, 0);
    assert_eq!(conn.closing(), Some(Close::Now));
  }

  // 2. Keep-alive with known length and trailers=true -> counted without trailers, stays open.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET /1 HTTP/1.0\r\nconnection: keep-alive\r\n\r\n")
      .expect("head 1");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(3))
          .with_trailers(true)
          .with_date(DATE),
        &mut out,
      )
      .expect("respond 1.0 ka");
    let head = std::str::from_utf8(&out[..n]).unwrap();
    assert!(head.contains("content-length: 3\r\n"));
    assert!(head.contains("connection: keep-alive\r\n"));
    assert!(!head.contains("transfer-encoding"));
    let framing = conn.frame_data(3, &mut out).expect("counted framing");
    assert_eq!(framing.prefix, 0);
    let tr: &[(&str, &[u8])] = &[("x-tr", b"drop-me")];
    assert_eq!(
      conn
        .finish(t0, FieldList::from(tr), &mut out)
        .expect("finish drops trailers"),
      0
    );
    conn.handle_sent(t0, n + 3, 0);
    assert_eq!(conn.closing(), None);
    assert_eq!(conn.input_for(), InputFor::Head);

    // Second HTTP/1.0 request on the kept connection works.
    let step = conn
      .handle(t0, b"GET /2 HTTP/1.0\r\n\r\n")
      .expect("second 1.0 req");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  }
}

#[test]
fn interim_answers() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let mut conn = default_server(t0);

  let req = b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n";
  let _ = conn.handle(t0, req).expect("head");
  conn.want_body(t0);
  let _ = conn.handle(t0, b"").expect("queue 100");
  // Engine's own 100 does not count toward max_interim (8).
  let n = conn.transmit(t0, DATE, &mut out).expect("auto 100");
  conn.handle_sent(t0, n, 0);

  // 101 is refused.
  assert!(matches!(
    conn.inform(
      t0,
      StatusCode::SWITCHING_PROTOCOLS,
      FieldList::default(),
      &mut out
    ),
    Err(OutError::Refused(_))
  ));

  // Eight 103 Early Hints succeed; the ninth is refused.
  let hint: &[(&str, &[u8])] = &[("link", b"</a.css>; rel=preload")];
  for i in 0..8 {
    let n = conn
      .inform(t0, StatusCode::EARLY_HINTS, FieldList::from(hint), &mut out)
      .unwrap_or_else(|e| panic!("interim {i} failed: {e}"));
    assert!(out[..n].starts_with(b"HTTP/1.1 103 \r\n"));
    conn.handle_sent(t0, n, 0);
  }
  assert!(matches!(
    conn.inform(t0, StatusCode::EARLY_HINTS, FieldList::from(hint), &mut out),
    Err(OutError::Refused(h1_proto::Error::InvalidState(_)))
  ));

  // Read body and send final head; interim after final head is refused.
  let _ = conn.handle(t0, b"ok").expect("body");
  let _ = conn.handle(t0, b"").expect("end");
  let n = conn
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK)
        .with_body(BodyLength::Exact(2))
        .with_date(DATE),
      &mut out,
    )
    .expect("final head");
  conn.handle_sent(t0, n, 0);
  assert!(matches!(
    conn.inform(t0, StatusCode::EARLY_HINTS, FieldList::default(), &mut out),
    Err(OutError::Refused(h1_proto::Error::InvalidState(_)))
  ));
}

#[test]
fn the_write_clock_runs_in_every_state() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server()
    .with_idle(Some(Duration::from_secs(75)))
    .with_body(Some(Duration::from_secs(60)))
    .with_linger(Some(Duration::from_secs(50)))
    .with_write(Some(Duration::from_secs(10)));
  let mut out = [0u8; 256];

  // 1. Stuck complete answer while waiting for next head in Idle.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert_eq!(conn.input_for(), InputFor::Head);
    assert_eq!(conn.deadline(), Some(t0 + Duration::from_secs(10)));

    // Partial write progress restarts the write clock.
    let t1 = t0 + Duration::from_secs(4);
    conn.handle_sent(t1, 1, n - 1);
    assert_eq!(conn.deadline(), Some(t1 + Duration::from_secs(10)));

    // set_limit_for moves the running write clock from t1; ResponseHead is a no-op.
    conn.set_limit_for(t1, Wait::ResponseHead, Some(Duration::from_secs(1)));
    conn.set_limit_for(t1, Wait::Write, Some(Duration::from_secs(5)));
    assert_eq!(conn.deadline(), Some(t1 + Duration::from_secs(5)));
    assert_eq!(
      conn.handle_timeout(t1 + Duration::from_secs(5)),
      Some(Phase::Write)
    );
    assert_eq!(conn.closing(), Some(Close::Abort));
  }

  // 2. Stuck complete answer while draining in Settling.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let _ = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert_eq!(conn.input_for(), InputFor::Drain);
    assert_eq!(conn.deadline(), Some(t0 + Duration::from_secs(10)));
    assert_eq!(
      conn.handle_timeout(t0 + Duration::from_secs(10)),
      Some(Phase::Write)
    );
    assert_eq!(conn.closing(), Some(Close::Abort));
  }

  // 3. Stuck complete answer while entering Staged.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let _ = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert_eq!(conn.closing(), None);
    assert_eq!(conn.deadline(), Some(t0 + Duration::from_secs(10)));
    assert_eq!(
      conn.handle_timeout(t0 + Duration::from_secs(10)),
      Some(Phase::Write)
    );
    assert_eq!(conn.closing(), Some(Close::Abort));
  }

  // 4. Slow tail drain in Idle: write=30s, idle=75s; 1 byte every 20s for 200s keeps
  //    the connection alive, and idle starts only once the last byte is out.
  {
    let slow_timeouts = Timeouts::server()
      .with_write(Some(Duration::from_secs(30)))
      .with_idle(Some(Duration::from_secs(75)));
    let mut conn = ServerConnection::new(&Limits::server(), &slow_timeouts, t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert_eq!(conn.input_for(), InputFor::Head);
    let mut remaining = n;
    let mut now = t0;
    for _ in 0..10 {
      now += Duration::from_secs(20);
      assert_eq!(conn.handle_timeout(now), None);
      remaining = remaining.saturating_sub(1);
      conn.handle_sent(now, 1, remaining.max(1));
      assert_eq!(conn.deadline(), Some(now + Duration::from_secs(30)));
      assert_eq!(conn.closing(), None);
    }
    // 200 s elapsed while slowly flushing: still alive; now flush the last bytes.
    conn.handle_sent(now, remaining.max(1), 0);
    assert_eq!(conn.closing(), None);
    assert_eq!(conn.deadline(), Some(now + Duration::from_secs(75)));
    assert_eq!(conn.handle_timeout(now + Duration::from_secs(74)), None);
    assert_eq!(
      conn.handle_timeout(now + Duration::from_secs(75)),
      Some(Phase::Idle)
    );
    assert_eq!(conn.closing(), Some(Close::Now));
  }
}

#[test]
fn draining() {
  let t0 = Instant::now();
  let limits = Limits::server().with_max_drain_bytes(8);
  let mut out = [0u8; 256];

  // 1. Counted unread body at n - 1 (7), n (8), n + 1 (9).
  for (len, stays) in [(7usize, true), (8, true), (9, false)] {
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let req = format!("POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {len}\r\n\r\n");
    let _ = conn.handle(t0, req.as_bytes()).expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);

    if stays {
      assert_eq!(conn.input_for(), InputFor::Drain, "len={len}");
      let mut rest = vec![b'x'; len];
      rest.extend_from_slice(b"GET /next HTTP/1.1\r\nhost: h\r\n\r\n");
      let step = conn.handle(t0, &rest).expect("drain");
      assert_eq!(step.consumed(), len);
      assert!(step.into_event().is_none());
      assert_eq!(conn.input_for(), InputFor::Head);

      // Next request behind the drained body works.
      let step2 = conn.handle(t0, &rest[len..]).expect("next req");
      match step2.into_event() {
        Some(ServerEvent::Request(r)) => assert_eq!(
          r.target(),
          Target::Origin {
            path_and_query: "/next"
          }
        ),
        other => panic!("expected /next, got {other:?}"),
      }
    } else {
      assert_eq!(conn.closing(), Some(Close::Staged), "len={len}");
    }
  }

  // 2. Chunked rest in Settling at n - 1 (7), n (8), n + 1 (9) and multi-chunk over limit.
  for (chunk_wire, stays) in [
    (b"000\r\n\r\n".as_slice(), true),          // 7 bytes <= 8
    (b"0000\r\n\r\n".as_slice(), true),         // 8 bytes <= 8
    (b"00000\r\n\r\n".as_slice(), false),       // 9 bytes > 8
    (b"1\r\na\r\n0\r\n\r\n".as_slice(), false), // 11 bytes > 8
  ] {
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond keep");
    conn.handle_sent(t0, n, 0);
    conn.abandon_body(t0);
    assert_eq!(conn.input_for(), InputFor::Drain);

    let step = conn.handle(t0, chunk_wire).expect("drain chunked");
    assert!(step.into_event().is_none());
    if stays {
      assert_eq!(conn.input_for(), InputFor::Head);
      assert_eq!(conn.closing(), None);
    } else {
      assert_eq!(conn.closing(), Some(Close::Staged));
    }
  }

  // 3. Clock expires in Settling -> Staged.
  {
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    let due = conn.deadline().expect("body deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
    assert_eq!(conn.closing(), Some(Close::Staged));
  }

  // 4. Peer EOF in Settling -> Over(Now), no fault.
  {
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    conn.handle_eof(t0, InputEnd::Clean);
    let step = conn.handle(t0, b"").expect("no fault on settling eof");
    assert!(step.into_event().is_none());
    assert_eq!(conn.closing(), Some(Close::Now));
  }

  // 5. Garbage in Settling -> Staged, no fault.
  {
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    conn.abandon_body(t0);
    let step = conn.handle(t0, b"BAD!\r\n").expect("no fault on garbage");
    assert!(step.into_event().is_none());
    assert_eq!(conn.closing(), Some(Close::Staged));
  }
}

#[test]
fn closing_now_or_staged() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();
  let linger = timeouts.linger().expect("linger");
  let mut out = [0u8; 256];

  // 1. Rule 9: Now after a last answer turns into Staged when trailing bytes are offered.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.closing(), Some(Close::Now));
    assert_eq!(conn.deadline(), None);

    // Empty offer keeps Now.
    let step = conn.handle(t0, b"").expect("empty offer");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Now));

    // Non-empty bytes switch Now -> Staged and start linger from t1.
    let t1 = t0 + Duration::from_secs(2);
    let step = conn.handle(t1, b"GET /extra").expect("trailing bytes");
    assert_eq!(step.consumed(), 0);
    assert!(step.into_event().is_none());
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));
    assert!(conn.wants_read());

    // S24: handle_discarded pauses reading at 256 KiB while staying Staged.
    conn.handle_discarded(256 * 1024);
    assert!(!conn.wants_read());
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));

    // S23: linger expiry ends Staged -> Now, and further bytes do not re-enter Staged.
    assert_eq!(conn.handle_timeout(t1 + linger), Some(Phase::Linger));
    assert_eq!(conn.closing(), Some(Close::Now));
    assert_eq!(conn.deadline(), None);
    let _ = conn
      .handle(t1 + linger, b"still-ignored")
      .expect("stay now");
    assert_eq!(conn.closing(), Some(Close::Now));
  }

  // 2. S16 + S23 via peer EOF: linger starts only once output is flushed.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\nconnection: close\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    assert_eq!(conn.closing(), None);

    let t1 = t0 + Duration::from_secs(3);
    conn.handle_sent(t1, n, 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));

    conn.handle_eof(t1, InputEnd::Clean);
    assert_eq!(conn.closing(), Some(Close::Now));
    assert_eq!(conn.deadline(), None);
  }

  // 3. begin_shutdown in Idle behind an exchange: Now -> Staged on offered bytes.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    complete_get_exchange(&mut conn, t0);
    conn.begin_shutdown(t0);
    assert_eq!(conn.closing(), Some(Close::Now));
    let t1 = t0 + Duration::from_secs(1);
    let step = conn
      .handle(t1, b"GET /late HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("bytes behind shutdown");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));
  }

  // 4. idle deadline in Idle behind an exchange: Now -> Staged on offered bytes.
  {
    let idle = timeouts.idle().expect("idle");
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    complete_get_exchange(&mut conn, t0);
    let t1 = t0 + idle;
    assert_eq!(conn.handle_timeout(t1), Some(Phase::Idle));
    assert_eq!(conn.closing(), Some(Close::Now));
    let step = conn
      .handle(t1, b"GET /late HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("bytes behind idle timeout");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));
  }

  // 5. Drained body on a connection closing via shutdown (Settling -> Over(Now) -> Staged).
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n",
      )
      .expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);
    assert_eq!(conn.input_for(), InputFor::Drain);

    conn.begin_shutdown(t0);
    assert_eq!(conn.input_for(), InputFor::Drain);
    let step = conn
      .handle(t0, b"helloGET /pipelined HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("drain body");
    assert_eq!(step.consumed(), 5);
    assert_eq!(conn.closing(), Some(Close::Now));

    // Offering the pipelined bytes behind the drained body switches Now -> Staged.
    let t1 = t0 + Duration::from_secs(1);
    let step = conn
      .handle(t1, b"GET /pipelined HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("bytes behind drained closing body");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Staged));
    assert_eq!(conn.deadline(), Some(t1 + linger));
  }

  // 6. Fresh connection (no exchange carried): begin_shutdown and request_head timeout stay Now.
  {
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    conn.begin_shutdown(t0);
    assert_eq!(conn.closing(), Some(Close::Now));
    let step = conn
      .handle(t0, b"GET /fresh HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("fresh shutdown ignores bytes");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Now));
    assert_eq!(conn.deadline(), None);
  }
  {
    let req_head = timeouts.request_head().expect("request_head");
    let mut conn = ServerConnection::new(&Limits::server(), &timeouts, t0);
    let t1 = t0 + req_head;
    assert_eq!(conn.handle_timeout(t1), Some(Phase::RequestHead));
    assert_eq!(conn.closing(), Some(Close::Now));
    let step = conn
      .handle(t1, b"GET /fresh HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("fresh timeout ignores bytes");
    assert_eq!(step.consumed(), 0);
    assert_eq!(conn.closing(), Some(Close::Now));
    assert_eq!(conn.deadline(), None);
  }
}

#[test]
fn a_short_buffer_changes_nothing() {
  let t0 = Instant::now();

  fn check_short_writes<F>(conn: &mut ServerConnection, mut call: F) -> usize
  where
    F: FnMut(&mut ServerConnection, &mut [u8]) -> Result<usize, OutError>,
  {
    let snap_before = conn.snapshot_for_test();
    let deadline_before = conn.deadline();
    let closing_before = conn.closing();
    let need = match call(conn, &mut []) {
      Err(OutError::Full(n)) => n,
      other => panic!("expected OutError::Full on empty slice, got {other:?}"),
    };
    assert!(need > 0);
    for len in 0..need {
      let mut buf = vec![0xAAu8; len];
      let err = call(conn, &mut buf).expect_err("short buffer must fail");
      assert_eq!(err, OutError::Full(need), "len={len}");
      assert!(
        buf.iter().all(|&b| b == 0xAA),
        "buffer touched at len={len}"
      );
      assert_eq!(
        conn.snapshot_for_test(),
        snap_before,
        "state changed at len={len}"
      );
      assert_eq!(
        conn.deadline(),
        deadline_before,
        "deadline changed at len={len}"
      );
      assert_eq!(
        conn.closing(),
        closing_before,
        "closing changed at len={len}"
      );
    }
    let mut exact = vec![0u8; need];
    let written = call(conn, &mut exact).expect("exact buffer must succeed");
    assert_eq!(written, need);
    written
  }

  // 1. transmit (100 Continue)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 2\r\nexpect: 100-continue\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"").expect("queue 100");
    let _ = check_short_writes(&mut conn, |c, b| c.transmit(t0, DATE, b));
  }

  // 2. inform (103 Early Hints)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    let fields: &[(&str, &[u8])] = &[("link", b"</a>")];
    let _ = check_short_writes(&mut conn, |c, b| {
      c.inform(t0, StatusCode::EARLY_HINTS, FieldList::from(fields), b)
    });
  }

  // 3. respond, frame_data (chunked), finish (chunked with trailers)
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    let _ = check_short_writes(&mut conn, |c, b| {
      c.respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Unknown)
          .with_trailers(true)
          .with_date(DATE),
        b,
      )
    });

    // frame_data short buffer
    let snap_before = conn.snapshot_for_test();
    let need = match conn.frame_data(16, &mut []) {
      Err(OutError::Full(n)) => n,
      other => panic!("expected Full for frame_data, got {other:?}"),
    };
    for len in 0..need {
      let mut buf = vec![0xAAu8; len];
      assert_eq!(conn.frame_data(16, &mut buf), Err(OutError::Full(need)));
      assert!(buf.iter().all(|&b| b == 0xAA));
      assert_eq!(conn.snapshot_for_test(), snap_before);
    }
    let mut exact = vec![0u8; need];
    let framing = conn.frame_data(16, &mut exact).expect("exact frame_data");
    assert_eq!(framing.prefix, need);

    // finish with trailers short buffer
    let trailers: &[(&str, &[u8])] = &[("x-digest", b"abc")];
    let _ = check_short_writes(&mut conn, |c, b| c.finish(t0, FieldList::from(trailers), b));
  }

  // 4. respond bare error after S11a
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(
        t0,
        b"POST / HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n",
      )
      .expect("head");
    conn.want_body(t0);
    let _ = conn.handle(t0, b"ZZ\r\n").expect_err("malformed");
    let _ = check_short_writes(&mut conn, |c, b| {
      c.respond(
        t0,
        ResponseStart::new(StatusCode::BAD_REQUEST).with_date(DATE),
        b,
      )
    });
  }

  // 5. transmit for S4 bad head, S5 half-head 408, S17 dropped responder
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/2.0\r\nhost: h\r\n\r\n")
      .expect_err("bad head");
    let _ = check_short_writes(&mut conn, |c, b| c.transmit(t0, DATE, b));
  }
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, b"GET / HT").expect("half head");
    let due = conn.deadline().expect("req head deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::RequestHead));
    let _ = check_short_writes(&mut conn, |c, b| c.transmit(due, DATE, b));
  }
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
      .expect("head");
    conn.give_up(t0);
    let _ = check_short_writes(&mut conn, |c, b| c.transmit(t0, DATE, b));
  }
}

#[test]
fn limits_are_exact() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Counted body at n - 1, n, n + 1 (n = 10).
  for (len, ok) in [(9u64, true), (10, true), (11, false)] {
    let limits = Limits::server().with_max_body_bytes(Some(10));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let mut wire =
      format!("POST /cl HTTP/1.1\r\nhost: h\r\ncontent-length: {len}\r\n\r\n").into_bytes();
    wire.resize(wire.len() + len as usize, b'x');
    let step = conn.handle(t0, &wire).expect("head");
    let rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let res = conn.handle(t0, rest);
    if ok {
      let step = res.expect("counted within limit");
      assert!(matches!(step.into_event(), Some(ServerEvent::Data(_))));
      let step = conn.handle(t0, &rest[step.consumed()..]).expect("end");
      assert!(matches!(step.into_event(), Some(ServerEvent::End)));
    } else {
      let fault = res.expect_err("counted over limit");
      assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
    }
  }

  // 2. Chunked body at n - 1, n, n + 1 via set_max_body (n = 8).
  for (len, ok) in [(7usize, true), (8, true), (9, false)] {
    let mut conn = default_server(t0);
    let mut wire = b"POST /chk HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(format!("{len:x}\r\n").as_bytes());
    wire.resize(wire.len() + len, b'y');
    wire.extend_from_slice(b"\r\n0\r\n\r\n");

    let step = conn.handle(t0, &wire).expect("head");
    let mut rest = &wire[step.consumed()..];
    conn.set_max_body(Some(8));
    conn.want_body(t0);
    let mut saw_end = false;
    let mut saw_refused = false;
    loop {
      match conn.handle(t0, rest) {
        Ok(step) => {
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ServerEvent::End)) {
            saw_end = true;
            break;
          }
        }
        Err(fault) => {
          assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
          saw_refused = true;
          break;
        }
      }
    }
    assert_eq!(saw_end, ok, "len={len}");
    assert_eq!(saw_refused, !ok, "len={len}");
  }

  // 3. Non-payload size lines at 64 KiB floor: 65_535, 65_536, 65_537.
  for (non_payload, ok) in [(65_535usize, true), (65_536, true), (65_537, false)] {
    let limits = Limits::server().with_max_body_bytes(Some(10_000));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let mut wire = b"POST /np HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&build_chunked_with_non_payload(non_payload));

    let step = conn.handle(t0, &wire).expect("head");
    let mut rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let mut saw_end = false;
    let mut saw_refused = false;
    loop {
      match conn.handle(t0, rest) {
        Ok(step) => {
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ServerEvent::End)) {
            saw_end = true;
            break;
          }
        }
        Err(fault) => {
          assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
          // Dropped responder emits 400 for non-payload refusal.
          conn.give_up(t0);
          let n = conn.transmit(t0, DATE, &mut out).expect("transmit 400");
          assert!(out[..n].starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
          saw_refused = true;
          break;
        }
      }
    }
    assert_eq!(saw_end, ok, "non_payload={non_payload}");
    assert_eq!(saw_refused, !ok, "non_payload={non_payload}");
  }

  // 4. Non-payload size lines at max_body / 16 (2 MiB -> 131_072).
  for (non_payload, ok) in [(131_071usize, true), (131_072, true), (131_073, false)] {
    let limits = Limits::server().with_max_body_bytes(Some(2 * 1024 * 1024));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let mut wire = b"POST /np2 HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&build_chunked_with_non_payload(non_payload));

    let step = conn.handle(t0, &wire).expect("head");
    let mut rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let mut saw_end = false;
    let mut saw_refused = false;
    loop {
      match conn.handle(t0, rest) {
        Ok(step) => {
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ServerEvent::End)) {
            saw_end = true;
            break;
          }
        }
        Err(fault) => {
          assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
          saw_refused = true;
          break;
        }
      }
    }
    assert_eq!(saw_end, ok, "non_payload={non_payload}");
    assert_eq!(saw_refused, !ok, "non_payload={non_payload}");
  }

  // 5. set_max_body(None) unbounds one exchange and resets on the next.
  {
    let limits = Limits::server().with_max_body_bytes(Some(4));
    let mut conn = ServerConnection::new(&limits, &Timeouts::server(), t0);
    let req1 = b"POST /1 HTTP/1.1\r\nhost: h\r\ncontent-length: 6\r\n\r\n123456";
    let step = conn.handle(t0, req1).expect("req 1");
    conn.set_max_body(None);
    conn.want_body(t0);
    let rest = &req1[step.consumed()..];
    let step = conn.handle(t0, rest).expect("unbounded data");
    assert!(matches!(
      step.into_event(),
      Some(ServerEvent::Data(b"123456"))
    ));
    let step = conn.handle(t0, &rest[step.consumed()..]).expect("end");
    assert!(matches!(step.into_event(), Some(ServerEvent::End)));
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .expect("resp 1");
    conn.handle_sent(t0, n, 0);

    // Next exchange reverts to default max_body = Some(4).
    let req2 = b"POST /2 HTTP/1.1\r\nhost: h\r\ncontent-length: 5\r\n\r\n12345";
    let step = conn.handle(t0, req2).expect("req 2");
    conn.want_body(t0);
    let fault = conn
      .handle(t0, &req2[step.consumed()..])
      .expect_err("reverted to default 4");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
  }
}

#[test]
fn upgrade_hands_over_or_changes_nothing() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let ws_req = b"GET /ws HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";

  // 1. S20 success -> HandedOver.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, ws_req).expect("head");
    let written = conn
      .upgrade(|mut tunnel| {
        let hdrs: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"websocket")];
        tunnel.accept(hdrs, &mut out)
      })
      .expect("upgrade ok");
    assert!(out[..written].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
    assert_levels(&conn, InputFor::Nobody, false, None, None, false);
    assert!(conn.is_handed_over_for_test());
  }

  // 2. Failing step restores core untouched, and an ordinary answer succeeds.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, ws_req).expect("head");
    let err = conn
      .upgrade(|_tunnel| -> Result<(), &'static str> { Err("bad-key") })
      .expect_err("step failed");
    assert_eq!(err, UpgradeRefused::Step("bad-key"));
    assert!(!conn.is_handed_over_for_test());

    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::UPGRADE_REQUIRED).with_date(DATE),
        &mut out,
      )
      .expect("ordinary response after failed upgrade");
    assert!(out[..n].starts_with(b"HTTP/1.1 426 Upgrade Required\r\n"));
    conn.handle_sent(t0, n, 0);
    // Keep-alive still works on the restored connection.
    complete_get_exchange(&mut conn, t0);
  }

  // 3. Body still arriving -> REQUEST_INCOMPLETE, connection restored and usable.
  {
    let mut conn = default_server(t0);
    let req_with_body = b"POST /ws HTTP/1.1\r\nhost: h\r\nconnection: upgrade\r\nupgrade: websocket\r\ncontent-length: 3\r\n\r\nabc";
    let step = conn.handle(t0, req_with_body).expect("head");
    let rest = &req_with_body[step.consumed()..];

    let err = conn
      .upgrade(|_tunnel| -> Result<(), ()> { Ok(()) })
      .expect_err("body still comes");
    assert_eq!(
      err,
      UpgradeRefused::Transition(TransitionRefused::REQUEST_INCOMPLETE)
    );

    // Finish reading the body, then upgrade succeeds.
    conn.want_body(t0);
    let step = conn.handle(t0, rest).expect("data");
    let rest = &rest[step.consumed()..];
    let _ = conn.handle(t0, rest).expect("end");
    let written = conn
      .upgrade(|mut tunnel| {
        let hdrs: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"websocket")];
        tunnel.accept(hdrs, &mut out)
      })
      .expect("upgrade after body end");
    assert!(out[..written].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
  }

  // 4. Answer already begun -> ANSWER_BEGUN, response finishes cleanly.
  {
    let mut conn = default_server(t0);
    let _ = conn.handle(t0, ws_req).expect("head");
    let n = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(2))
          .with_date(DATE),
        &mut out,
      )
      .expect("respond");
    conn.handle_sent(t0, n, 0);

    let err = conn
      .upgrade(|_tunnel| -> Result<(), ()> { Ok(()) })
      .expect_err("answer begun");
    assert_eq!(
      err,
      UpgradeRefused::Transition(TransitionRefused::ANSWER_BEGUN)
    );

    let _ = conn.frame_data(2, &mut out).expect("frame");
    let _ = conn
      .finish(t0, FieldList::default(), &mut out)
      .expect("finish");
    conn.handle_sent(t0, 2, 0);
    assert_eq!(conn.input_for(), InputFor::Head);
  }
}

#[test]
fn sizes() {
  assert!(
    core::mem::size_of::<ServerConnection>() <= 512,
    "ServerConnection is {} bytes, budget is 512",
    core::mem::size_of::<ServerConnection>()
  );
}

#[test]
fn debug_redacts_secrets() {
  let t0 = Instant::now();
  let mut conn = default_server(t0);
  let req = b"SECRETVERB /secret-path?tok=secret-q HTTP/1.1\r\nhost: secret-host\r\nauthorization: Bearer secret-tok\r\ntransfer-encoding: chunked\r\n\r\n10\r\nsecret-body-data\r\n0\r\nx-secret-tr: secret-tr-val\r\n\r\n";
  let step = conn.handle(t0, req).expect("head");
  let rest = &req[step.consumed()..];
  let ev_req = step.into_event().expect("Request");
  let req_dbg = format!("{ev_req:?} {ev_req:#?}");
  for secret in [
    "SECRETVERB",
    "secret-path",
    "secret-q",
    "secret-host",
    "secret-tok",
  ] {
    assert!(!req_dbg.contains(secret), "Request Debug leaked {secret}");
  }

  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("data");
  let rest = &rest[step.consumed()..];
  let ev_data = step.into_event().expect("Data");
  let data_dbg = format!("{ev_data:?} {ev_data:#?}");
  assert!(
    !data_dbg.contains("secret-body-data"),
    "Data Debug leaked body"
  );

  let step = conn.handle(t0, rest).expect("trailer");
  let ev_tr = step.into_event().expect("Trailer");
  let tr_dbg = format!("{ev_tr:?} {ev_tr:#?}");
  for secret in ["x-secret-tr", "secret-tr-val"] {
    assert!(!tr_dbg.contains(secret), "Trailer Debug leaked {secret}");
  }

  let mut fields = Fields::new();
  fields.append("set-cookie", b"sid=secret-cookie").unwrap();
  let start = ResponseStart::new(StatusCode::OK)
    .with_fields(FieldList::from(&fields))
    .with_date(DATE);
  let start_dbg = format!("{start:?} {start:#?}");
  for secret in ["set-cookie", "secret-cookie", "1994"] {
    assert!(
      !start_dbg.contains(secret),
      "ResponseStart Debug leaked {secret}"
    );
  }

  let conn_dbg = format!("{conn:?} {conn:#?}");
  for secret in [
    "SECRETVERB",
    "secret-path",
    "secret-tok",
    "secret-body-data",
  ] {
    assert!(
      !conn_dbg.contains(secret),
      "ServerConnection Debug leaked {secret}"
    );
  }
}

#[test]
fn small_max_head_bytes_refuses_immediately() {
  let t0 = Instant::now();
  let limits = Limits::server().with_max_head_bytes(1024);
  let timeouts = Timeouts::server();

  // 1. Oversized header field with small max_head_bytes -> 431 immediately.
  {
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let mut req = b"GET / HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
    req.extend_from_slice(&vec![b'a'; 1024]);
    let fault = conn
      .handle(t0, &req[..1024])
      .expect_err("head above 1024 must fail at once");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    assert!(conn.owes_output());
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 431");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 431 "),
      "expected 431, got {wire}"
    );
    assert!(wire.contains("connection: close\r\n"));
  }

  // 2. Oversized request line without newline -> 414 immediately.
  {
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let mut req = b"GET /".to_vec();
    req.extend_from_slice(&vec![b'p'; 1024]);
    let fault = conn
      .handle(t0, &req[..1024])
      .expect_err("request line above 1024 must fail at once");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    assert!(conn.owes_output());
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 414");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 414 "),
      "expected 414, got {wire}"
    );
    assert!(wire.contains("connection: close\r\n"));
  }

  // 3. Complete head arriving in one buffer above max_head_bytes -> 431 immediately.
  {
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let mut req = b"GET / HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
    req.extend_from_slice(&vec![b'b'; 1100]);
    req.extend_from_slice(b"\r\n\r\n");
    let fault = conn
      .handle(t0, &req)
      .expect_err("complete head above 1024 must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 431");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 431 "),
      "expected 431, got {wire}"
    );
  }

  // 4. Complete request arriving in one buffer whose request-line exceeds max_head_bytes -> 414.
  {
    let limits = Limits::server().with_max_head_bytes(64);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(80));
    let fault = conn
      .handle(t0, req.as_bytes())
      .expect_err("overlong request target in complete head must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 414");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 414 "),
      "complete head with overlong target must yield 414, got {wire}"
    );
  }

  // 5. Partial request whose request-line exceeds max_head_bytes and includes a later `\r\n` -> 414.
  {
    let limits = Limits::server().with_max_head_bytes(64);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = format!("GET /{} HTTP/1.1\r\nHost: h", "a".repeat(80));
    let fault = conn
      .handle(t0, req.as_bytes())
      .expect_err("overlong request target in partial head must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 414");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 414 "),
      "partial head with overlong target and later newline must yield 414, got {wire}"
    );
  }

  // 6. Partial overlong request target preceded by a leading empty CRLF (RFC 9112 §2.2) -> 414.
  {
    let limits = Limits::server().with_max_head_bytes(64);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = format!("\r\nGET /{}", "a".repeat(80));
    let fault = conn
      .handle(t0, req.as_bytes())
      .expect_err("overlong request target behind leading CRLF must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 414");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 414 "),
      "overlong target behind leading CRLF must yield 414, got {wire}"
    );
  }

  // 7. Short request line and too many header fields -> 431 as before (even behind a leading CRLF).
  {
    let limits = Limits::server().with_max_head_bytes(64);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = format!(
      "\r\nGET / HTTP/1.1\r\nHost: h\r\nX-Big: {}\r\n\r\n",
      "b".repeat(80)
    );
    let fault = conn
      .handle(t0, req.as_bytes())
      .expect_err("short request line with oversized fields must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 431");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 431 "),
      "short request line with oversized fields must stay 431, got {wire}"
    );
  }
}

#[test]
fn counted_response_body_is_full_at_last_byte() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Exact(5): body_is_full becomes true at the last framed byte; finish writes 0 bytes and
  //    returns the engine to InputFor::Head once flushed so the next request can be read.
  {
    let mut conn = default_server(t0);
    assert!(!conn.body_is_full());
    let step = conn
      .handle(t0, b"GET /1 HTTP/1.1\r\nhost: h\r\n\r\n")
      .unwrap();
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let head_len = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Exact(5))
          .with_date(DATE),
        &mut out,
      )
      .unwrap();
    assert!(!conn.body_is_full());

    let _ = conn.frame_data(2, &mut out).unwrap();
    assert!(!conn.body_is_full());

    let _ = conn.frame_data(3, &mut out).unwrap();
    assert!(conn.body_is_full());

    assert_eq!(conn.finish(t0, FieldList::default(), &mut out).unwrap(), 0);
    assert!(!conn.body_is_full());
    conn.handle_sent(t0, head_len + 5, 0);
    assert_eq!(conn.input_for(), InputFor::Head);

    let step2 = conn
      .handle(t0, b"GET /2 HTTP/1.1\r\nhost: h\r\n\r\n")
      .unwrap();
    assert!(matches!(step2.into_event(), Some(ServerEvent::Request(_))));
  }

  // 2. Chunked response never reports body_is_full.
  {
    let mut conn = default_server(t0);
    let _ = conn
      .handle(t0, b"GET /c HTTP/1.1\r\nhost: h\r\n\r\n")
      .unwrap();
    let _ = conn
      .respond(
        t0,
        ResponseStart::new(StatusCode::OK)
          .with_body(BodyLength::Unknown)
          .with_date(DATE),
        &mut out,
      )
      .unwrap();
    assert!(!conn.body_is_full());
    let _ = conn.frame_data(5, &mut out).unwrap();
    assert!(!conn.body_is_full());
  }
}

// RFC 9110 §6.6.1: an origin server without a clock MUST NOT generate a Date
// header field.
#[test]
fn response_without_date_omits_date_header() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  let mut conn = default_server(t0);
  let step = conn
    .handle(t0, b"GET /no-clock HTTP/1.1\r\nhost: h\r\n\r\n")
    .unwrap();
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = conn
    .respond(t0, ResponseStart::new(StatusCode::OK), &mut out)
    .unwrap();
  let head_no_date = std::str::from_utf8(&out[..n]).unwrap();
  assert!(
    !head_no_date.to_ascii_lowercase().contains("\r\ndate:"),
    "response without clock must not emit Date: {head_no_date:?}"
  );

  // Control: providing a Date emits it.
  let mut conn_with_date = default_server(t0);
  let _ = conn_with_date
    .handle(t0, b"GET /clock HTTP/1.1\r\nhost: h\r\n\r\n")
    .unwrap();
  let n2 = conn_with_date
    .respond(
      t0,
      ResponseStart::new(StatusCode::OK).with_date(DATE),
      &mut out,
    )
    .unwrap();
  let head_with_date = std::str::from_utf8(&out[..n2]).unwrap();
  assert!(
    head_with_date.to_ascii_lowercase().contains("\r\ndate:"),
    "response with clock must emit Date: {head_with_date:?}"
  );
}

#[test]
fn head_limit_status_is_invariant_across_input_splits() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();

  let drive = |limit: usize, head: &[u8], cuts: &[usize]| -> u16 {
    let limits = Limits::server().with_max_head_bytes(limit);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let mut fault = None;
    for &end in cuts {
      match conn.handle(t0, &head[..end]) {
        Ok(step) => {
          assert_eq!(step.consumed(), 0, "incomplete head must consume 0 bytes");
          assert!(step.into_event().is_none());
        }
        Err(err) => {
          fault = Some(err);
          break;
        }
      }
    }
    let fault = fault.expect("head above limit must be refused");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    assert!(conn.owes_output(), "head limit refusal must owe a response");
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit refusal");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.to_ascii_lowercase().contains("connection: close\r\n"),
      "wire: {wire}"
    );
    if wire.starts_with("HTTP/1.1 414 ") {
      414
    } else if wire.starts_with("HTTP/1.1 431 ") {
      431
    } else {
      panic!("unexpected head refusal wire: {wire}");
    }
  };

  let cases: [(&str, usize, Vec<u8>, u16); 6] = [
    (
      "long target",
      64,
      format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(80)).into_bytes(),
      414,
    ),
    (
      "short target and long fields",
      64,
      format!(
        "GET / HTTP/1.1\r\nHost: h\r\nX-Big: {}\r\n\r\n",
        "b".repeat(80)
      )
      .into_bytes(),
      431,
    ),
    (
      "empty line before long target",
      64,
      format!("\r\nGET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(80)).into_bytes(),
      414,
    ),
    (
      "empty line before short target and long fields",
      64,
      format!(
        "\r\nGET / HTTP/1.1\r\nHost: h\r\nX-Big: {}\r\n\r\n",
        "b".repeat(80)
      )
      .into_bytes(),
      431,
    ),
    (
      "empty line and short target at limit 16",
      16,
      b"\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
      414,
    ),
    (
      "80-octet target at limit 64 with 17 KiB fields",
      64,
      format!(
        "GET /{} HTTP/1.1\r\nHost: h\r\nX-Big: {}\r\n\r\n",
        "a".repeat(79),
        "b".repeat(17 * 1024)
      )
      .into_bytes(),
      414,
    ),
  ];

  for (name, limit, head, expected) in &cases {
    let whole = drive(*limit, head, &[head.len()]);
    assert_eq!(whole, *expected, "{name}: whole");

    let byte_by_byte: Vec<usize> = (1..=head.len()).collect();
    let streamed = drive(*limit, head, &byte_by_byte);
    assert_eq!(streamed, *expected, "{name}: octet by octet");

    let max_cut = (*limit + 1).min(head.len() - 1);
    for cut in 1..=max_cut {
      let split = drive(*limit, head, &[cut, head.len()]);
      assert_eq!(split, *expected, "{name}: cut at {cut}");
    }
  }

  // Core TooManyHeaders stays 431 and RequestLineTooLong stays 414.
  {
    let mut many = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
    for i in 0..64 {
      many.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    assert_eq!(
      drive(h1_proto::MAX_HEAD_BYTES, &many, &[many.len()]),
      431,
      "TooManyHeaders must stay 431"
    );
  }
  {
    let mut huge_line = b"GET /".to_vec();
    huge_line.resize(h1_proto::MAX_HEAD_BYTES + 128, b'p');
    assert_eq!(
      drive(h1_proto::MAX_HEAD_BYTES, &huge_line, &[huge_line.len()]),
      414,
      "RequestLineTooLong must stay 414"
    );
  }
}

// RFC 9112 §4: a server MUST send the SP separating status-code from
// reason-phrase even when the reason-phrase is empty.
#[test]
fn unrecognized_status_emits_space_before_crlf() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let status = StatusCode::new(299).unwrap();
  assert!(status.reason().is_empty());

  let mut conn = default_server(t0);
  let step = conn
    .handle(t0, b"GET /custom HTTP/1.1\r\nhost: h\r\n\r\n")
    .unwrap();
  assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  let n = conn
    .respond(t0, ResponseStart::new(status), &mut out)
    .unwrap();
  assert!(
    out[..n].starts_with(b"HTTP/1.1 299 \r\n"),
    "status line must keep SP before CRLF: {:?}",
    String::from_utf8_lossy(&out[..n])
  );
}

#[test]
fn server_enforces_max_fields_and_keeps_trailers_unchanged() {
  let t0 = Instant::now();
  let timeouts = Timeouts::server();

  let build_req = |extra_lines: usize| -> Vec<u8> {
    let mut wire = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
    for i in 0..extra_lines {
      wire.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    wire
  };

  // 1. max_fields = 4: 4 lines (Host + 3) accepted.
  {
    let limits = Limits::server().with_max_fields(4);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = build_req(3);
    let step = conn
      .handle(t0, &req)
      .expect("4 field lines within max_fields(4) must pass");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
  }

  // 2. max_fields = 4: 5 lines (Host + 4) refused with 431 and connection: close.
  {
    let limits = Limits::server().with_max_fields(4);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let req = build_req(4);
    let fault = conn
      .handle(t0, &req)
      .expect_err("5 field lines above max_fields(4) must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    assert!(conn.owes_output());
    let mut out = [0u8; 512];
    let n = conn.transmit(t0, DATE, &mut out).expect("transmit 431");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 431 "),
      "expected 431 refusal, got {wire}"
    );
    assert!(
      wire.to_ascii_lowercase().contains("connection: close\r\n"),
      "expected connection: close, got {wire}"
    );
  }

  // 3. max_fields = 4 does not restrict chunked trailers beyond the head limit.
  {
    let limits = Limits::server().with_max_fields(4);
    let mut conn = ServerConnection::new(&limits, &timeouts, t0);
    let mut wire =
      b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nX-1: a\r\nX-2: b\r\n\r\n"
        .to_vec();
    wire.extend_from_slice(b"2\r\nhi\r\n0\r\n");
    for i in 0..6 {
      wire.extend_from_slice(format!("X-T{i}: t\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");

    let step = conn
      .handle(t0, &wire)
      .expect("4-line head with 6 trailers must pass");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    let mut rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let mut trailer_count = 0usize;
    loop {
      let step = conn.handle(t0, rest).expect("chunked body and trailers");
      rest = &rest[step.consumed()..];
      match step.into_event() {
        Some(ServerEvent::Trailer(_)) => trailer_count += 1,
        Some(ServerEvent::End) => break,
        Some(ServerEvent::Data(_)) => {}
        other => panic!("unexpected event while reading trailers: {other:?}"),
      }
    }
    assert_eq!(trailer_count, 6);
  }

  // 4. Default (100, clamped to 64): 64 lines accepted, 65 lines refused with 431.
  {
    let mut conn = default_server(t0);
    let req64 = build_req(63);
    let step = conn
      .handle(t0, &req64)
      .expect("64 field lines under default limits must pass");
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

    let mut conn_over = default_server(t0);
    let req65 = build_req(64);
    let fault = conn_over
      .handle(t0, &req65)
      .expect_err("65 field lines under default limits must fail");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
    let mut out = [0u8; 512];
    let n = conn_over
      .transmit(t0, DATE, &mut out)
      .expect("transmit 431");
    let wire = std::str::from_utf8(&out[..n]).expect("utf8");
    assert!(
      wire.starts_with("HTTP/1.1 431 "),
      "expected 431 refusal for 65 fields, got {wire}"
    );
  }
}
