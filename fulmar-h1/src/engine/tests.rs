use super::*;
use fulmar_proto::{
  BodyLength, Error, ErrorKind, Fields, InputEnd, Limit, Limits, Phase, RetryClass, StatusCode,
  Timeouts, Version, Wait,
};
use proptest::prelude::*;
use std::time::{Duration, Instant};

fn default_engine() -> ClientConnection {
  ClientConnection::new(&Limits::client(), &Timeouts::client())
}

fn origin_get(path: &str) -> RequestStart<'_> {
  RequestStart::new(
    "GET",
    Target::Origin {
      path_and_query: path,
    },
  )
  .with_host("example.com")
}

/// Drives one complete keep-alive GET exchange so the engine returns to `Ready`
/// with `reused == true`.
fn complete_one_exchange(conn: &mut ClientConnection, t0: Instant) {
  let mut out = [0u8; 256];
  let n = conn
    .send_request(t0, origin_get("/seed"), &mut out)
    .expect("seed request");
  conn.handle_sent(t0, n, 0, true);
  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  let step = conn.handle(t0, resp).expect("seed head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &resp[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("seed data");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ok"))));
  let rest = &rest[step.consumed()..];
  let step = conn.handle(t0, rest).expect("seed end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(conn.is_reusable());
}

/// Independent representation of parsed events for split-invariance checks.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedEvent {
  Interim {
    status: u16,
    version: Version,
    reason: Vec<u8>,
    length: BodyLength,
    headers: Vec<(String, Vec<u8>)>,
  },
  Response {
    status: u16,
    version: Version,
    reason: Vec<u8>,
    length: BodyLength,
    headers: Vec<(String, Vec<u8>)>,
  },
  Data(Vec<u8>),
  Trailer(String, Vec<u8>),
  End,
}

type RecordedHeaders = Vec<(String, Vec<u8>)>;
type RecordedHead = (u16, Version, Vec<u8>, BodyLength, RecordedHeaders);

fn record_view(view: ResponseView<'_>) -> RecordedHead {
  let headers = view
    .fields()
    .map(|(k, v)| (k.to_owned(), v.to_vec()))
    .collect();
  (
    view.status().code(),
    view.version(),
    view.reason().to_vec(),
    view.length(),
    headers,
  )
}

fn push_event(out: &mut Vec<RecordedEvent>, event: ClientEvent<'_>) {
  match event {
    ClientEvent::Interim(view) => {
      let (status, version, reason, length, headers) = record_view(view);
      out.push(RecordedEvent::Interim {
        status,
        version,
        reason,
        length,
        headers,
      });
    }
    ClientEvent::Response(view) => {
      let (status, version, reason, length, headers) = record_view(view);
      out.push(RecordedEvent::Response {
        status,
        version,
        reason,
        length,
        headers,
      });
    }
    ClientEvent::Data(bytes) => {
      if let Some(RecordedEvent::Data(prev)) = out.last_mut() {
        prev.extend_from_slice(bytes);
      } else {
        out.push(RecordedEvent::Data(bytes.to_vec()));
      }
    }
    ClientEvent::Trailer(line) => {
      out.push(RecordedEvent::Trailer(
        line.name().to_owned(),
        line.value().to_vec(),
      ));
    }
    ClientEvent::End => out.push(RecordedEvent::End),
    ClientEvent::Switched(_) => panic!("unexpected Switched in record helper"),
  }
}

/// Feeds `segments` in order into `conn` for one exchange, optionally calling
/// `handle_eof` after the last segment, and returns the normalized events plus
/// whether `conn.is_reusable()` held after `End`.
fn drive_answer(
  method: &str,
  segments: &[&[u8]],
  eof_after: Option<InputEnd>,
) -> (Vec<RecordedEvent>, bool) {
  let t0 = Instant::now();
  let mut conn = default_engine();
  let mut out = [0u8; 256];
  let n = conn
    .send_request(
      t0,
      RequestStart::new(
        method,
        Target::Origin {
          path_and_query: "/",
        },
      )
      .with_host("example.com"),
      &mut out,
    )
    .expect("send request");
  conn.handle_sent(t0, n, 0, true);

  let mut events = Vec::new();
  let mut buf = Vec::new();
  for &seg in segments {
    buf.extend_from_slice(seg);
    loop {
      let step = conn.handle(t0, &buf).expect("handle segment");
      let consumed = step.consumed();
      let event = step.into_event();
      let got_event = event.is_some();
      if let Some(ev) = event {
        if let ClientEvent::Data(bytes) = ev {
          assert!(consumed >= bytes.len());
          let framing = consumed - bytes.len();
          assert_eq!(bytes, &buf[framing..consumed]);
          assert!(std::ptr::eq(bytes.as_ptr(), buf[framing..].as_ptr()));
        }
        let is_resp = matches!(ev, ClientEvent::Response(_));
        push_event(&mut events, ev);
        if is_resp {
          conn.want_body(t0);
        }
      }
      buf.drain(..consumed);
      if !got_event && consumed == 0 {
        break;
      }
      if matches!(events.last(), Some(RecordedEvent::End)) {
        return (events, conn.is_reusable());
      }
    }
  }

  if let Some(end) = eof_after {
    conn.handle_eof(t0, end);
    loop {
      let step = conn.handle(t0, &buf).expect("handle after eof");
      let consumed = step.consumed();
      let event = step.into_event();
      let got_event = event.is_some();
      if let Some(ev) = event {
        if let ClientEvent::Data(bytes) = ev {
          assert!(consumed >= bytes.len());
          let framing = consumed - bytes.len();
          assert_eq!(bytes, &buf[framing..consumed]);
          assert!(std::ptr::eq(bytes.as_ptr(), buf[framing..].as_ptr()));
        }
        let is_resp = matches!(ev, ClientEvent::Response(_));
        push_event(&mut events, ev);
        if is_resp {
          conn.want_body(t0);
        }
      }
      buf.drain(..consumed);
      if matches!(events.last(), Some(RecordedEvent::End)) {
        break;
      }
      if !got_event && consumed == 0 {
        panic!("did not finish after eof");
      }
    }
  }

  (events, conn.is_reusable())
}

// ---------------------------------------------------------------------------
// Client state-machine transitions (C1..C11)
// ---------------------------------------------------------------------------

#[test]
fn row_c1() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);

  // State before: Ready.
  assert!(conn.is_reusable());
  assert!(!conn.wants_read());
  assert!(!conn.may_send_body());
  assert_eq!(conn.deadline(), None);
  assert_eq!(conn.readable_directly(), None);

  // C1 with bodiless GET: Ready -> Sending (write clock running, no body to send).
  let mut out = [0u8; 256];
  let n = conn
    .send_request(t0, origin_get("/c1"), &mut out)
    .expect("C1 GET");
  assert!(n > 0);
  assert!(!conn.is_reusable());
  assert!(conn.wants_read());
  assert!(!conn.may_send_body());
  assert_eq!(conn.deadline(), Some(t0 + timeouts.write().unwrap()));

  // C1 with counted POST: Ready -> Sending (body open immediately).
  let mut conn_body = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/u",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10));
  let n = conn_body
    .send_request(t0, start, &mut out)
    .expect("C1 POST");
  assert!(n > 0);
  assert!(!conn_body.is_reusable());
  assert!(conn_body.may_send_body());
  assert_eq!(conn_body.deadline(), Some(t0 + timeouts.write().unwrap()));

  // C1 with Expect: 100-continue: Ready -> Sending (body held back).
  let mut conn_exp = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/e",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10))
  .with_expect_continue(true);
  let _ = conn_exp
    .send_request(t0, start, &mut out)
    .expect("C1 Expect");
  assert!(!conn_exp.is_reusable());
  assert!(!conn_exp.may_send_body());
  assert_eq!(conn_exp.deadline(), Some(t0 + timeouts.write().unwrap()));
}

#[test]
fn row_c2() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // C2a: unsolicited bytes in Ready -> Spent (Failed(Protocol)).
  let mut conn = default_engine();
  assert!(conn.is_reusable());
  let fault = conn
    .handle(t0, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    .expect_err("unsolicited response in Ready must fail");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
  assert!(!conn.is_reusable());
  assert!(!conn.wants_read());
  assert_eq!(conn.deadline(), None);
  assert!(matches!(
    conn.send_request(t0, origin_get("/"), &mut out),
    Err(OutError::Refused(_))
  ));

  // C2b: lone CR in Ready -> Spent (Failed(Protocol)).
  let mut conn_cr = default_engine();
  assert!(conn_cr.is_reusable());
  let fault = conn_cr
    .handle(t0, b"\r")
    .expect_err("lone CR in Ready must fail");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert!(!conn_cr.is_reusable());

  // C2c: end of input in Ready -> Spent (Failed(Closed)).
  let mut conn_eof = default_engine();
  assert!(conn_eof.is_reusable());
  conn_eof.handle_eof(t0, InputEnd::Clean);
  assert!(!conn_eof.is_reusable());
  assert!(!conn_eof.wants_read());
  assert_eq!(conn_eof.deadline(), None);
  let fault = conn_eof
    .handle(t0, b"")
    .expect_err("handle after Ready EOF must repeat Closed");
  assert_eq!(fault.kind(), ErrorKind::Closed);
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
  assert!(matches!(
    conn_eof.send_request(t0, origin_get("/"), &mut out),
    Err(OutError::Refused(_))
  ));

  // C2d: failure in Ready after a completed exchange still says Unprocessed.
  let mut conn_reused_eof = default_engine();
  complete_one_exchange(&mut conn_reused_eof, t0);
  conn_reused_eof.handle_eof(t0, InputEnd::Clean);
  assert!(!conn_reused_eof.is_reusable());
  assert_eq!(conn_reused_eof.retry_class(), RetryClass::Unprocessed);
  let fault = conn_reused_eof
    .handle(t0, b"")
    .expect_err("EOF in Ready after reuse must fault Closed/Unprocessed");
  assert_eq!(fault.kind(), ErrorKind::Closed);
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);

  let mut conn_reused_byte = default_engine();
  complete_one_exchange(&mut conn_reused_byte, t0);
  let fault = conn_reused_byte
    .handle(t0, b"x")
    .expect_err("unsolicited byte in Ready after reuse must fault Protocol/Unprocessed");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);

  let mut conn_reused_fail = default_engine();
  complete_one_exchange(&mut conn_reused_fail, t0);
  conn_reused_fail.handle_failed(t0, false);
  assert_eq!(conn_reused_fail.retry_class(), RetryClass::Unprocessed);
}

#[test]
fn row_c3() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // C3a: 100 Continue releases body, emits no event, stops continue_wait.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/c3",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(5))
  .with_expect_continue(true);
  let n = conn.send_request(t0, start, &mut out).expect("send");
  conn.handle_sent(t0, n, 0, true);
  // Before 100: Sending, body held back, continue_wait active.
  assert!(!conn.may_send_body());
  assert_eq!(
    conn.deadline(),
    Some(t0 + timeouts.continue_wait().unwrap())
  );

  let step = conn
    .handle(t0, b"HTTP/1.1 100 Continue\r\n\r\n")
    .expect("100");
  assert_eq!(step.consumed(), 25);
  assert!(step.into_event().is_none());
  // After 100: still Sending, body open, continue_wait cleared.
  assert!(conn.may_send_body());
  assert_eq!(conn.deadline(), None);

  // C3b: continue_wait expiry releases body without failing.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  let due = conn2.deadline().expect("continue_wait deadline");
  assert_eq!(conn2.handle_timeout(due), Some(Phase::Continue));
  assert!(conn2.may_send_body());
  assert_eq!(conn2.deadline(), None);
  assert_eq!(conn2.handle_timeout(due + Duration::from_secs(1)), None);

  // C3c: unsolicited 100 while nobody waits is counted and forgotten with no event.
  let mut conn3 = ClientConnection::new(&Limits::client().with_max_interim(1), &timeouts);
  let n = conn3
    .send_request(t0, origin_get("/"), &mut out)
    .expect("send");
  conn3.handle_sent(t0, n, 0, true);
  let step = conn3
    .handle(t0, b"HTTP/1.1 100 Continue\r\n\r\n")
    .expect("first unsolicited 100");
  assert_eq!(step.consumed(), 25);
  assert!(step.into_event().is_none());
  // Second 100 exceeds max_interim(1) -> proves the first was counted.
  let fault = conn3
    .handle(t0, b"HTTP/1.1 100 Continue\r\n\r\n")
    .expect_err("second 100 exceeds max_interim");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
}

#[test]
fn row_c4() {
  let t0 = Instant::now();
  let t1 = t0 + Duration::from_millis(50);
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // C4 for bodiless request: handle_sent(left == 0) moves Sending -> Waiting.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn
    .send_request(t0, origin_get("/c4"), &mut out)
    .expect("send");
  assert_eq!(conn.deadline(), Some(t0 + timeouts.write().unwrap()));
  conn.handle_sent(t1, n, 0, true);
  assert_eq!(
    conn.deadline(),
    Some(t1 + timeouts.response_head().unwrap())
  );
  assert!(conn.wants_read());

  // C4 for counted body: only moves to Waiting after finish AND left == 0.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/c4b",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(4));
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  // Head flushed, body still open -> no response_head clock yet.
  assert_eq!(conn2.deadline(), None);
  let framing = conn2.frame_data(4, &mut out).expect("frame");
  assert_eq!(framing.prefix, 0);
  assert!(framing.suffix.is_empty());
  let finished = conn2
    .finish(t0, FieldList::default(), &mut out)
    .expect("finish");
  assert_eq!(finished, 0);
  // Payload still waiting to be sent -> write clock running, not response_head.
  assert_eq!(conn2.deadline(), Some(t0 + timeouts.write().unwrap()));
  conn2.handle_sent(t1, 4, 0, true);
  // Now all out -> Waiting with response_head clock from t1.
  assert_eq!(
    conn2.deadline(),
    Some(t1 + timeouts.response_head().unwrap())
  );
}

#[test]
fn row_c5() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // C5 in Waiting: 103 Early Hints emits Interim, keeps Waiting and response_head clock.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn
    .send_request(t0, origin_get("/c5"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  let deadline_before = conn.deadline();
  let interim = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
  let step = conn.handle(t0, interim).expect("103");
  assert_eq!(step.consumed(), interim.len());
  let Some(ClientEvent::Interim(view)) = step.into_event() else {
    panic!("expected Interim");
  };
  assert_eq!(view.status(), StatusCode::EARLY_HINTS);
  assert_eq!(view.version(), Version::Http11);
  assert_eq!(view.reason(), b"Early Hints");
  assert_eq!(view.length(), BodyLength::Exact(0));
  assert_eq!(
    view.head().header("link"),
    Some(b"</a.css>; rel=preload".as_slice())
  );
  assert_eq!(conn.deadline(), deadline_before);
  assert!(conn.wants_read());

  // C5 in Sending: 103 emits Interim while request body remains open.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/c5s",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(5));
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  assert!(conn2.may_send_body());
  let step = conn2.handle(t0, interim).expect("103 in Sending");
  assert!(matches!(step.into_event(), Some(ClientEvent::Interim(_))));
  assert!(conn2.may_send_body());

  // A 1xx carrying Connection: close aborts the exchange with Closed.
  let mut conn3 = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn3
    .send_request(t0, origin_get("/c5close"), &mut out)
    .expect("send");
  conn3.handle_sent(t0, n, 0, true);
  let fault = conn3
    .handle(t0, b"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n")
    .expect_err("1xx with close must fail with Closed");
  assert_eq!(fault.kind(), ErrorKind::Closed);
}

#[test]
fn row_c6() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // C6 from Waiting -> Receiving: Response event, response_head stopped, backpressure on.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn
    .send_request(t0, origin_get("/c6"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  assert!(conn.deadline().is_some());
  let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Tag: v1\r\n\r\n";
  let step = conn.handle(t0, head).expect("final head");
  assert_eq!(step.consumed(), head.len());
  let Some(ClientEvent::Response(view)) = step.into_event() else {
    panic!("expected Response");
  };
  assert_eq!(view.status(), StatusCode::OK);
  assert_eq!(view.version(), Version::Http11);
  assert_eq!(view.reason(), b"OK");
  assert_eq!(view.length(), BodyLength::Exact(5));
  assert_eq!(view.head().header("x-tag"), Some(b"v1".as_slice()));
  assert!(!conn.wants_read());
  assert_eq!(conn.deadline(), None);
  assert!(!conn.is_reusable());

  // C6 from Sending (awaiting 100): body never sent and connection spent after End.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/c6e",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10))
  .with_expect_continue(true);
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  assert!(!conn2.may_send_body());
  let early = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";
  let step = conn2.handle(t0, early).expect("early final");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert!(!conn2.may_send_body());
  assert!(matches!(
    conn2.frame_data(1, &mut out),
    Err(OutError::Refused(_))
  ));
  let step = conn2.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn2.is_reusable());
}

#[test]
fn row_c7() {
  an_early_answer_with_close_stops_the_body();
}

#[test]
fn row_c8() {
  let t0 = Instant::now();
  let mut conn = default_engine();
  let mut out = [0u8; 256];

  let n = conn
    .send_request(t0, origin_get("/c8-1"), &mut out)
    .expect("first request");
  conn.handle_sent(t0, n, 0, true);
  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc\r\n";
  let step = conn.handle(t0, resp).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &resp[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("data");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"abc"))));
  let rest = &rest[step.consumed()..];
  // Trailing CRLF behind End is discarded in the same call -> Ready.
  let step = conn.handle(t0, rest).expect("end");
  assert_eq!(step.consumed(), 2);
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(conn.is_reusable());
  assert!(!conn.wants_read());
  assert_eq!(conn.deadline(), None);

  // Ready accepts a second request cleanly.
  let n2 = conn
    .send_request(t0, origin_get("/c8-2"), &mut out)
    .expect("second request after C8");
  assert!(n2 > 0);
}

#[test]
fn row_c9() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // C9a: peer stated Connection: close -> End then Spent.
  let mut conn = default_engine();
  let n = conn
    .send_request(t0, origin_get("/c9a"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  let resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
  let step = conn.handle(t0, resp).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let step = conn.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn.is_reusable());
  assert!(!conn.wants_read());
  assert_eq!(conn.deadline(), None);
  assert!(matches!(
    conn.send_request(t0, origin_get("/again"), &mut out),
    Err(OutError::Refused(_))
  ));

  // C9b: response ended while request body was still unsent -> End then Spent.
  let mut conn2 = default_engine();
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/c9b",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10));
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let step = conn2.handle(t0, resp).expect("early head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert!(conn2.may_send_body());
  let step = conn2.handle(t0, b"").expect("end before body finished");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn2.is_reusable());
  assert!(!conn2.may_send_body());
}

#[test]
fn row_c10() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // C10a: protocol violation -> Fault(Protocol), repeated on later handle calls (Rule 8).
  let mut conn = default_engine();
  let n = conn
    .send_request(t0, origin_get("/c10p"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  let fault = conn.handle(t0, b"NOT HTTP\r\n\r\n").expect_err("garbage");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert!(!conn.is_reusable());
  assert!(!conn.wants_read());
  assert_eq!(conn.deadline(), None);
  // After a terminal fault, handle repeats the same Fault kind and outbound calls are refused.
  let again = conn.handle(t0, b"").expect_err("repeat fault");
  assert_eq!(again.kind(), ErrorKind::Protocol);
  assert_eq!(again.retry_class(), RetryClass::Unknown);
  assert!(matches!(
    conn.send_request(t0, origin_get("/"), &mut out),
    Err(OutError::Refused(_))
  ));
  let err: Error = fault.into();
  assert_eq!(err.kind(), ErrorKind::Protocol);
  assert_eq!(err.retry_class(), RetryClass::Unknown);

  // C10b: status code outside 100..=999 is Protocol.
  let mut conn_status = default_engine();
  let n = conn_status
    .send_request(t0, origin_get("/c10s"), &mut out)
    .expect("send");
  conn_status.handle_sent(t0, n, 0, true);
  let fault = conn_status
    .handle(t0, b"HTTP/1.1 099 Bad\r\nContent-Length: 0\r\n\r\n")
    .expect_err("status 099 must fail with Protocol");
  assert_eq!(fault.kind(), ErrorKind::Protocol);

  // C10c: timeout -> Timeout(ResponseHead), repeated on handle, sends refused.
  let timeouts = Timeouts::client();
  let mut conn_to = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn_to
    .send_request(t0, origin_get("/c10t"), &mut out)
    .expect("send");
  conn_to.handle_sent(t0, n, 0, false);
  let due = conn_to.deadline().expect("response_head deadline");
  assert_eq!(conn_to.handle_timeout(due), Some(Phase::ResponseHead));
  assert!(!conn_to.wants_read());
  assert_eq!(conn_to.deadline(), None);
  let fault = conn_to.handle(due, b"").expect_err("timeout fault");
  assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::ResponseHead));
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);

  // C10d: head too large -> Refused(Limit::Head).
  let mut conn_head = default_engine();
  let n = conn_head
    .send_request(t0, origin_get("/c10h"), &mut out)
    .expect("send");
  conn_head.handle_sent(t0, n, 0, true);
  let mut huge = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
  huge.resize(20_000, b'a');
  huge.extend_from_slice(b"\r\n\r\n");
  let fault = conn_head
    .handle(t0, &huge)
    .expect_err("oversized head must fail");
  assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Head));
}

#[test]
fn row_c11() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let mut conn = default_engine();

  let start = RequestStart::new(
    "GET",
    Target::Origin {
      path_and_query: "/chat",
    },
  )
  .with_host("example.com")
  .with_upgrade("websocket");
  let n = conn.send_request(t0, start, &mut out).expect("upgrade req");
  conn.handle_sent(t0, n, 0, true);

  let wire = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x02hi";
  let head_len = wire.len() - 4;
  let step = conn.handle(t0, wire).expect("101 switch");
  assert_eq!(step.consumed(), head_len);
  assert_eq!(&wire[step.consumed()..], b"\x81\x02hi");
  let Some(ClientEvent::Switched(head)) = step.into_event() else {
    panic!("expected Switched");
  };
  assert_eq!(head.header("upgrade"), Some(b"websocket".as_slice()));

  // HandedOver state: no longer reusable, no reads, no deadline, sends refused.
  assert!(!conn.is_reusable());
  assert!(!conn.wants_read());
  assert!(!conn.may_send_body());
  assert_eq!(conn.deadline(), None);
  assert_eq!(conn.readable_directly(), None);
  assert!(matches!(
    conn.send_request(t0, origin_get("/after"), &mut out),
    Err(OutError::Refused(_))
  ));
  let after = conn.handle(t0, b"").expect_err("handle after Switched");
  assert_eq!(after.kind(), ErrorKind::Closed);

  // Unsolicited 101 without upgrade offer is a Protocol fault.
  let mut conn2 = default_engine();
  let n = conn2
    .send_request(t0, origin_get("/no-upgrade"), &mut out)
    .expect("plain GET");
  conn2.handle_sent(t0, n, 0, true);
  let fault = conn2
    .handle(t0, wire)
    .expect_err("unsolicited 101 must fail");
  assert_eq!(fault.kind(), ErrorKind::Protocol);
}

// ---------------------------------------------------------------------------
// Retry-class matrix and monotonicity
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum ExchangeKind {
  First,
  Reused,
}

#[derive(Clone, Copy, Debug)]
enum Exposure {
  None,
  Part,
  All,
}

#[derive(Clone, Copy, Debug)]
enum AnswerSeen {
  NoByte,
  LoneCr,
  HalfHead,
  Interim103,
  WholeHead,
}

#[derive(Clone, Copy, Debug)]
enum FailureMode {
  PeerEof,
  TransportFailed,
  WriteTimeout,
  ResponseHeadTimeout,
  BodyTimeout,
  Garbage,
}

/// Independent oracle for failure retry classification.
fn expected_retry_class(
  exchange: ExchangeKind,
  exposure: Exposure,
  answer: AnswerSeen,
  mode: FailureMode,
) -> RetryClass {
  let exposed = !matches!(exposure, Exposure::None);
  if !exposed {
    return RetryClass::Unprocessed;
  }
  let saw_answer_byte =
    !matches!(answer, AnswerSeen::NoByte) || matches!(mode, FailureMode::Garbage);
  let peer_closed_or_failed = matches!(mode, FailureMode::PeerEof | FailureMode::TransportFailed);
  if matches!(exchange, ExchangeKind::Reused) && !saw_answer_byte && peer_closed_or_failed {
    return RetryClass::IdleClosed;
  }
  RetryClass::Unknown
}

#[test]
fn the_class_of_every_failure() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let limits = Limits::client();

  // Track coverage of all 8 cells of the retry-class matrix (4 rows x 2 columns).
  let mut covered_cells = [[false; 2]; 4];

  for exchange in [ExchangeKind::First, ExchangeKind::Reused] {
    for exposure in [Exposure::None, Exposure::Part, Exposure::All] {
      for answer in [
        AnswerSeen::NoByte,
        AnswerSeen::LoneCr,
        AnswerSeen::HalfHead,
        AnswerSeen::Interim103,
        AnswerSeen::WholeHead,
      ] {
        for mode in [
          FailureMode::PeerEof,
          FailureMode::TransportFailed,
          FailureMode::WriteTimeout,
          FailureMode::ResponseHeadTimeout,
          FailureMode::BodyTimeout,
          FailureMode::Garbage,
        ] {
          // Skip physically contradictory phase/trigger pairs:
          // - WriteTimeout requires bytes still waiting (Exposure::Part or None with left > 0),
          //   whereas WholeHead cannot run alongside ResponseHeadTimeout.
          if matches!(mode, FailureMode::WriteTimeout) && matches!(exposure, Exposure::All) {
            continue;
          }
          if matches!(mode, FailureMode::ResponseHeadTimeout)
            && (matches!(exposure, Exposure::Part) || matches!(answer, AnswerSeen::WholeHead))
          {
            continue;
          }
          if matches!(mode, FailureMode::BodyTimeout) && !matches!(answer, AnswerSeen::WholeHead) {
            continue;
          }
          // LoneCr / HalfHead leave the scanner mid-head so feeding additional
          // garbage is tested on NoByte / Interim103 / WholeHead too; LoneCr + Garbage
          // and HalfHead + Garbage are also valid!

          let mut conn = ClientConnection::new(&limits, &timeouts);
          if matches!(exchange, ExchangeKind::Reused) {
            complete_one_exchange(&mut conn, t0);
          }

          let mut out = [0u8; 256];
          let n = conn
            .send_request(t0, origin_get("/matrix"), &mut out)
            .expect("send");

          match exposure {
            Exposure::None => {
              if matches!(mode, FailureMode::ResponseHeadTimeout) {
                conn.handle_sent(t0, n, 0, false);
              } else {
                conn.handle_sent(t0, 0, n, false);
              }
            }
            Exposure::Part => {
              conn.handle_sent(t0, 1, n - 1, true);
            }
            Exposure::All => {
              conn.handle_sent(t0, n, 0, true);
            }
          }

          // Feed answer prefix before the failure trigger.
          let mut unconsumed: &[u8] = b"";
          match answer {
            AnswerSeen::NoByte => {}
            AnswerSeen::LoneCr => {
              let step = conn.handle(t0, b"\r").expect("lone cr partial");
              assert!(step.into_event().is_none());
              unconsumed = b"\r";
            }
            AnswerSeen::HalfHead => {
              let step = conn.handle(t0, b"HTTP/1.1 200").expect("half head");
              assert!(step.into_event().is_none());
              unconsumed = b"HTTP/1.1 200";
            }
            AnswerSeen::Interim103 => {
              let step = conn
                .handle(t0, b"HTTP/1.1 103 Early Hints\r\n\r\n")
                .expect("103");
              assert!(matches!(step.into_event(), Some(ClientEvent::Interim(_))));
            }
            AnswerSeen::WholeHead => {
              let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
              let step = conn.handle(t0, head).expect("whole head");
              assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
              conn.want_body(t0);
            }
          }

          // Trigger the failure.
          let observed_class = match mode {
            FailureMode::PeerEof => {
              conn.handle_eof(t0, InputEnd::Clean);
              let fault = conn
                .handle(t0, unconsumed)
                .expect_err("EOF must fault incomplete exchange");
              assert_eq!(fault.kind(), ErrorKind::Closed);
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
            FailureMode::TransportFailed => {
              conn.handle_failed(t0, false);
              let fault = conn.handle(t0, b"").expect_err("failed transport");
              assert_eq!(fault.kind(), ErrorKind::Io);
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
            FailureMode::WriteTimeout => {
              // Ensure write clock is the earliest when also in Receiving.
              conn.set_limit_for(t0, Wait::Write, Some(Duration::from_secs(1)));
              conn.set_limit_for(t0, Wait::Body, Some(Duration::from_secs(60)));
              let due = conn.deadline().expect("write deadline");
              assert_eq!(conn.handle_timeout(due), Some(Phase::Write));
              let fault = conn.handle(due, b"").expect_err("write timeout");
              assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::Write));
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
            FailureMode::ResponseHeadTimeout => {
              let due = conn.deadline().expect("response_head deadline");
              assert_eq!(conn.handle_timeout(due), Some(Phase::ResponseHead));
              let fault = conn.handle(due, b"").expect_err("response_head timeout");
              assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::ResponseHead));
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
            FailureMode::BodyTimeout => {
              conn.set_limit_for(t0, Wait::Body, Some(Duration::from_secs(1)));
              conn.set_limit_for(t0, Wait::Write, Some(Duration::from_secs(60)));
              let due = conn.deadline().expect("body deadline");
              assert_eq!(conn.handle_timeout(due), Some(Phase::Body));
              let fault = conn.handle(due, b"").expect_err("body timeout");
              assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::Body));
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
            FailureMode::Garbage => {
              let garbage: &[u8] = match answer {
                AnswerSeen::LoneCr => b"\rGARBAGE\r\n\r\n",
                AnswerSeen::HalfHead => b"HTTP/1.1 200\nBAD\r\n\r\n",
                AnswerSeen::WholeHead => b"ZZZZ\r\n",
                AnswerSeen::NoByte | AnswerSeen::Interim103 => b"GARBAGE\r\n\r\n",
              };
              let fault = conn.handle(t0, garbage).expect_err("garbage must fault");
              assert_eq!(fault.kind(), ErrorKind::Protocol);
              assert_eq!(fault.retry_class(), conn.retry_class());
              fault.retry_class()
            }
          };

          let expected = expected_retry_class(exchange, exposure, answer, mode);
          assert_eq!(
            observed_class, expected,
            "mismatch for exchange={exchange:?} exposure={exposure:?} answer={answer:?} mode={mode:?}"
          );

          // Record which of the 8 cells of the retry-class matrix this case exercised.
          let col = usize::from(matches!(exchange, ExchangeKind::Reused));
          let row = if matches!(exposure, Exposure::None) {
            0
          } else if !matches!(answer, AnswerSeen::NoByte) || matches!(mode, FailureMode::Garbage) {
            3
          } else if matches!(mode, FailureMode::PeerEof | FailureMode::TransportFailed) {
            1
          } else {
            2
          };
          covered_cells[row][col] = true;
        }
      }
    }
  }

  // Also explicitly verify Exposure::None + ResponseHeadTimeout on both columns.
  for exchange in [ExchangeKind::First, ExchangeKind::Reused] {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    if matches!(exchange, ExchangeKind::Reused) {
      complete_one_exchange(&mut conn, t0);
    }
    let mut out = [0u8; 256];
    let n = conn
      .send_request(t0, origin_get("/unexposed-rh"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, false);
    let due = conn.deadline().expect("rh deadline");
    assert_eq!(conn.handle_timeout(due), Some(Phase::ResponseHead));
    assert_eq!(conn.retry_class(), RetryClass::Unprocessed);
  }

  // Every one of the 8 cells of the retry-class matrix must be hit.
  for (row, cols) in covered_cells.iter().enumerate() {
    for (col, &hit) in cols.iter().enumerate() {
      assert!(hit, "retry-class table cell ({row}, {col}) was not covered");
    }
  }
}

#[test]
fn a_class_never_gets_better() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // 1. After a clock (Write timeout): Unprocessed -> Unknown, never goes back.
  let mut conn_clock = ClientConnection::new(&Limits::client(), &timeouts);
  let _ = conn_clock
    .send_request(t0, origin_get("/clock"), &mut out)
    .expect("send");
  let due = conn_clock.deadline().expect("write deadline");
  assert_eq!(conn_clock.handle_timeout(due), Some(Phase::Write));
  assert_eq!(conn_clock.retry_class(), RetryClass::Unprocessed);
  conn_clock.handle_sent(due, 1, 0, true);
  assert_eq!(conn_clock.retry_class(), RetryClass::Unknown);
  assert_eq!(
    conn_clock.handle(due, b"").unwrap_err().retry_class(),
    RetryClass::Unknown
  );
  conn_clock.handle_sent(due, 0, 0, false);
  conn_clock.handle_failed(due, false);
  assert_eq!(conn_clock.retry_class(), RetryClass::Unknown);

  // 2. After a fault (protocol error): Unprocessed -> Unknown, never goes back.
  let mut conn_fault = ClientConnection::new(&Limits::client(), &timeouts);
  let _ = conn_fault
    .send_request(t0, origin_get("/fault"), &mut out)
    .expect("send");
  let fault = conn_fault.handle(t0, b"BAD\r\n\r\n").expect_err("fault");
  assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
  conn_fault.handle_sent(t0, 1, 0, true);
  assert_eq!(conn_fault.retry_class(), RetryClass::Unknown);
  assert_eq!(
    conn_fault.handle(t0, b"").unwrap_err().retry_class(),
    RetryClass::Unknown
  );
  conn_fault.handle_sent(t0, 0, 0, false);
  assert_eq!(conn_fault.retry_class(), RetryClass::Unknown);

  // 3. After a transport failure (first exchange): Unprocessed -> Unknown.
  let mut conn_fail = ClientConnection::new(&Limits::client(), &timeouts);
  let _ = conn_fail
    .send_request(t0, origin_get("/fail"), &mut out)
    .expect("send");
  conn_fail.handle_failed(t0, false);
  assert_eq!(conn_fail.retry_class(), RetryClass::Unprocessed);
  conn_fail.handle_sent(t0, 1, 0, true);
  assert_eq!(conn_fail.retry_class(), RetryClass::Unknown);
  assert_eq!(
    conn_fail.handle(t0, b"").unwrap_err().retry_class(),
    RetryClass::Unknown
  );
  conn_fail.handle_sent(t0, 0, 0, false);
  assert_eq!(conn_fail.retry_class(), RetryClass::Unknown);

  // 4. After a transport failure on a reused exchange (no answer bytes):
  //    Unprocessed -> IdleClosed, never returns to Unprocessed.
  let mut conn_reused = ClientConnection::new(&Limits::client(), &timeouts);
  complete_one_exchange(&mut conn_reused, t0);
  let _ = conn_reused
    .send_request(t0, origin_get("/reused-fail"), &mut out)
    .expect("send");
  conn_reused.handle_failed(t0, false);
  assert_eq!(conn_reused.retry_class(), RetryClass::Unprocessed);
  conn_reused.handle_sent(t0, 1, 0, true);
  assert_eq!(conn_reused.retry_class(), RetryClass::IdleClosed);
  conn_reused.handle_sent(t0, 0, 0, false);
  conn_reused.handle_failed(t0, false);
  assert_eq!(conn_reused.retry_class(), RetryClass::IdleClosed);

  // 5. After handle_failed on a reused exchange (IdleClosed), feeding even one
  //    byte to handle records response bytes and worsens IdleClosed -> Unknown.
  let mut conn_post_fail_byte = ClientConnection::new(&Limits::client(), &timeouts);
  complete_one_exchange(&mut conn_post_fail_byte, t0);
  let n = conn_post_fail_byte
    .send_request(t0, origin_get("/post-fail-byte"), &mut out)
    .expect("send");
  conn_post_fail_byte.handle_sent(t0, n, 0, true);
  conn_post_fail_byte.handle_failed(t0, false);
  assert_eq!(conn_post_fail_byte.retry_class(), RetryClass::IdleClosed);
  let fault = conn_post_fail_byte
    .handle(t0, b"H")
    .expect_err("handle after failure repeats Io with worsened class");
  assert_eq!(fault.kind(), ErrorKind::Io);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert_eq!(conn_post_fail_byte.retry_class(), RetryClass::Unknown);
  // Subsequent empty handle stays Unknown and never goes back.
  let again = conn_post_fail_byte
    .handle(t0, b"")
    .expect_err("repeats Io/Unknown");
  assert_eq!(again.kind(), ErrorKind::Io);
  assert_eq!(again.retry_class(), RetryClass::Unknown);
}

// ---------------------------------------------------------------------------
// Split invariance across 12 recorded answers
// ---------------------------------------------------------------------------

#[test]
fn every_split_gives_the_same_events() {
  struct AnswerCase {
    name: &'static str,
    method: &'static str,
    wire: &'static [u8],
    eof: Option<InputEnd>,
  }

  let single_cases: [AnswerCase; 11] = [
    AnswerCase {
      name: "counted",
      method: "GET",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nX-A: 1\r\n\r\nhello world",
      eof: None,
    },
    AnswerCase {
      name: "chunked_with_trailers_and_extensions",
      method: "GET",
      wire: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5;ext=1\r\nhello\r\n6;flag;k=\"v\"\r\n world\r\n0;last=yes\r\nX-Sum: 42\r\nX-Note: done\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "close_delimited_http11",
      method: "GET",
      wire: b"HTTP/1.1 200 OK\r\nX-Mode: raw\r\n\r\nstreamed until close",
      eof: Some(InputEnd::Clean),
    },
    AnswerCase {
      name: "close_delimited_http10",
      method: "GET",
      wire: b"HTTP/1.0 200 OK\r\nServer: old\r\n\r\nlegacy body",
      eof: Some(InputEnd::Clean),
    },
    AnswerCase {
      name: "head_response",
      method: "HEAD",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "status_204",
      method: "GET",
      wire: b"HTTP/1.1 204 No Content\r\nETag: \"v1\"\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "status_304",
      method: "GET",
      wire: b"HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "100_and_103_before_counted",
      method: "GET",
      wire: b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes",
      eof: None,
    },
    AnswerCase {
      name: "two_103_before_chunked",
      method: "GET",
      wire: b"HTTP/1.1 103 Early Hints\r\nLink: </1>\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </2>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "empty_counted",
      method: "GET",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
      eof: None,
    },
    AnswerCase {
      name: "close_and_chunked",
      method: "GET",
      wire: b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
      eof: None,
    },
  ];

  for case in single_cases {
    let whole = drive_answer(case.method, &[case.wire], case.eof);

    // Every single 1-cut split.
    for cut in 1..case.wire.len() {
      let (left, right) = case.wire.split_at(cut);
      let split = drive_answer(case.method, &[left, right], case.eof);
      assert_eq!(split, whole, "case {} diverged at cut {cut}", case.name);
    }

    // Byte by byte.
    let bytes: Vec<&[u8]> = case.wire.chunks(1).collect();
    let by_byte = drive_answer(case.method, &bytes, case.eof);
    assert_eq!(by_byte, whole, "case {} diverged byte-by-byte", case.name);
  }

  // Case 12: two responses in a row over one keep-alive connection,
  // whole vs every single cut of either response vs byte-by-byte.
  let resp1_wire: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nping";
  let resp2_wire: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n";

  let drive_two =
    |segs1: &[&[u8]], segs2: &[&[u8]]| -> (Vec<RecordedEvent>, Vec<RecordedEvent>, bool) {
      let t0 = Instant::now();
      let mut conn = default_engine();
      let mut out = [0u8; 256];

      let mut drive_one =
        |conn: &mut ClientConnection, path: &str, segs: &[&[u8]]| -> Vec<RecordedEvent> {
          let n = conn
            .send_request(t0, origin_get(path), &mut out)
            .expect("send request");
          conn.handle_sent(t0, n, 0, true);

          let mut events = Vec::new();
          let mut buf = Vec::new();
          for &seg in segs {
            buf.extend_from_slice(seg);
            loop {
              let step = conn.handle(t0, &buf).expect("two in a row");
              let consumed = step.consumed();
              let event = step.into_event();
              let got_event = event.is_some();
              if let Some(ev) = event {
                if let ClientEvent::Data(bytes) = ev {
                  assert!(consumed >= bytes.len());
                  let framing = consumed - bytes.len();
                  assert_eq!(bytes, &buf[framing..consumed]);
                  assert!(std::ptr::eq(bytes.as_ptr(), buf[framing..].as_ptr()));
                }
                let is_resp = matches!(ev, ClientEvent::Response(_));
                push_event(&mut events, ev);
                if is_resp {
                  conn.want_body(t0);
                }
              }
              buf.drain(..consumed);
              if !got_event && consumed == 0 {
                break;
              }
              if matches!(events.last(), Some(RecordedEvent::End)) {
                assert!(buf.is_empty());
                return events;
              }
            }
          }
          events
        };

      let ev1 = drive_one(&mut conn, "/1", segs1);
      assert!(
        conn.is_reusable(),
        "connection must stay reusable after response 1"
      );
      let ev2 = drive_one(&mut conn, "/2", segs2);
      (ev1, ev2, conn.is_reusable())
    };

  let whole_two = drive_two(&[resp1_wire], &[resp2_wire]);
  assert!(whole_two.2);
  for cut in 1..resp1_wire.len() {
    let (left, right) = resp1_wire.split_at(cut);
    assert_eq!(
      drive_two(&[left, right], &[resp2_wire]),
      whole_two,
      "two_in_a_row diverged at resp1 cut {cut}"
    );
  }
  for cut in 1..resp2_wire.len() {
    let (left, right) = resp2_wire.split_at(cut);
    assert_eq!(
      drive_two(&[resp1_wire], &[left, right]),
      whole_two,
      "two_in_a_row diverged at resp2 cut {cut}"
    );
  }
  let bytes1: Vec<&[u8]> = resp1_wire.chunks(1).collect();
  let bytes2: Vec<&[u8]> = resp2_wire.chunks(1).collect();
  assert_eq!(
    drive_two(&bytes1, &bytes2),
    whole_two,
    "two_in_a_row diverged byte-by-byte"
  );
}

// ---------------------------------------------------------------------------
// Outbound wire encoding, framing, and short-buffer atomicity
// ---------------------------------------------------------------------------

#[test]
fn what_goes_out_is_what_was_given() {
  let t0 = Instant::now();
  let mut out = [0u8; 1024];

  // Odd order, repeated names, empty value, obs-text > 0x7F, tricky target.
  let raw_fields: &[(&str, &[u8])] = &[
    ("Z-Last", b"z"),
    ("X-Rep", b"first"),
    ("X-Empty", b""),
    ("X-Raw", b"caf\xe9\xff"),
    ("X-Rep", b"second"),
    ("a-First", b"a"),
  ];
  let target = Target::Origin {
    path_and_query: "/a%2fb//c?k=v&x=%2f",
  };
  let start = RequestStart::new("POST", target)
    .with_host("example.com:8080")
    .with_body(BodyLength::Exact(12))
    .with_expect_continue(true)
    .with_fields(FieldList::from(raw_fields));

  let mut conn = default_engine();
  let n = conn.send_request(t0, start, &mut out).expect("send");
  let expected = b"POST /a%2fb//c?k=v&x=%2f HTTP/1.1\r\n\
host: example.com:8080\r\n\
content-length: 12\r\n\
expect: 100-continue\r\n\
Z-Last: z\r\n\
X-Rep: first\r\n\
X-Empty: \r\n\
X-Raw: caf\xe9\xff\r\n\
X-Rep: second\r\n\
a-First: a\r\n\r\n";
  assert_eq!(&out[..n], expected.as_slice());

  // FieldList from `fulmar_proto::Fields` preserves order, repeats, empty & obs-text.
  let mut proto_fields = Fields::new();
  proto_fields.append("z-last", b"z").unwrap();
  proto_fields.append("x-rep", b"1").unwrap();
  proto_fields.append("x-empty", b"").unwrap();
  proto_fields.append("x-raw", b"caf\xe9\xff").unwrap();
  proto_fields.append("x-rep", b"2").unwrap();
  let mut conn_f = default_engine();
  let start_f = RequestStart::new("GET", target)
    .with_host("example.com")
    .with_upgrade("h2c")
    .with_fields(FieldList::from(&proto_fields));
  let n = conn_f
    .send_request(t0, start_f, &mut out)
    .expect("send upgrade");
  let expected_f = b"GET /a%2fb//c?k=v&x=%2f HTTP/1.1\r\n\
host: example.com\r\n\
connection: upgrade\r\n\
upgrade: h2c\r\n\
z-last: z\r\n\
x-rep: 1\r\n\
x-empty: \r\n\
x-raw: caf\xe9\xff\r\n\
x-rep: 2\r\n\r\n";
  assert_eq!(&out[..n], expected_f.as_slice());

  // Framing rules for Exact(0): content-length: 0 ONLY for POST, PUT, PATCH.
  for method in ["POST", "PUT", "PATCH"] {
    let mut c = default_engine();
    let n = c
      .send_request(
        t0,
        RequestStart::new(
          method,
          Target::Origin {
            path_and_query: "/",
          },
        )
        .with_host("h"),
        &mut out,
      )
      .expect("empty POST/PUT/PATCH");
    let expected = format!("{method} / HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\n\r\n");
    assert_eq!(&out[..n], expected.as_bytes());
    assert!(!c.may_send_body());
  }
  for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
    let mut c = default_engine();
    let n = c
      .send_request(
        t0,
        RequestStart::new(
          method,
          Target::Origin {
            path_and_query: "/",
          },
        )
        .with_host("h"),
        &mut out,
      )
      .expect("empty GET/HEAD/DELETE/OPTIONS");
    let expected = format!("{method} / HTTP/1.1\r\nhost: h\r\n\r\n");
    assert_eq!(&out[..n], expected.as_bytes());
    assert!(!c.may_send_body());
  }

  // Known length with trailers -> chunked framing.
  let mut c_tr = default_engine();
  let n = c_tr
    .send_request(
      t0,
      RequestStart::new(
        "POST",
        Target::Origin {
          path_and_query: "/t",
        },
      )
      .with_host("h")
      .with_body(BodyLength::Exact(5))
      .with_trailers(true),
      &mut out,
    )
    .expect("chunked for trailers");
  assert_eq!(
    &out[..n],
    b"POST /t HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n"
  );

  // Unknown length -> chunked framing.
  let mut c_unk = default_engine();
  let n = c_unk
    .send_request(
      t0,
      RequestStart::new(
        "POST",
        Target::Origin {
          path_and_query: "/u",
        },
      )
      .with_host("h")
      .with_body(BodyLength::Unknown),
      &mut out,
    )
    .expect("chunked for unknown");
  assert_eq!(
    &out[..n],
    b"POST /u HTTP/1.1\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n"
  );

  // Without `with_host`, caller's FieldList supplies Host.
  let mut c_ch = default_engine();
  let caller_host: &[(&str, &[u8])] = &[("Host", b"caller.example")];
  let n = c_ch
    .send_request(
      t0,
      RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/",
        },
      )
      .with_fields(FieldList::from(caller_host)),
      &mut out,
    )
    .expect("caller host");
  assert_eq!(&out[..n], b"GET / HTTP/1.1\r\nHost: caller.example\r\n\r\n");
}

#[test]
fn a_short_buffer_changes_nothing() {
  let t0 = Instant::now();
  let mut conn = default_engine();

  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/short",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Unknown);
  let expected_head =
    b"POST /short HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: chunked\r\n\r\n";
  let need_head = expected_head.len();

  for len in 0..need_head {
    let mut buf = vec![0xAAu8; len];
    let err = conn
      .send_request(t0, start, &mut buf)
      .expect_err("short head buffer");
    assert_eq!(err, OutError::Full(need_head));
    assert!(buf.iter().all(|&b| b == 0xAA), "short buffer was modified");
    assert!(conn.is_reusable(), "state changed on Full");
  }
  let mut head_buf = vec![0u8; need_head];
  let n = conn
    .send_request(t0, start, &mut head_buf)
    .expect("exact head buffer");
  assert_eq!(n, need_head);
  assert_eq!(&head_buf[..n], expected_head.as_slice());
  conn.handle_sent(t0, n, 0, true);

  // `frame_data` for chunked payload of 0x10 bytes needs `10\r\n` (4 bytes).
  let expected_prefix = b"10\r\n";
  let need_prefix = expected_prefix.len();
  for len in 0..need_prefix {
    let mut buf = vec![0xBBu8; len];
    let err = conn
      .frame_data(0x10, &mut buf)
      .expect_err("short frame buffer");
    assert_eq!(err, OutError::Full(need_prefix));
    assert!(buf.iter().all(|&b| b == 0xBB));
    assert!(conn.may_send_body());
  }
  let mut prefix_buf = vec![0u8; need_prefix];
  let framing = conn
    .frame_data(0x10, &mut prefix_buf)
    .expect("exact prefix buffer");
  assert_eq!(framing.prefix, need_prefix);
  assert_eq!(&prefix_buf[..framing.prefix], expected_prefix.as_slice());
  assert_eq!(framing.suffix, b"\r\n");
  conn.handle_sent(t0, need_prefix + 0x10 + 2, 0, true);

  // `finish` with trailers: `0\r\nX-End: ok\r\n\r\n`.
  let trailers: &[(&str, &[u8])] = &[("X-End", b"ok")];
  let expected_end = b"0\r\nX-End: ok\r\n\r\n";
  let need_end = expected_end.len();
  for len in 0..need_end {
    let mut buf = vec![0xCCu8; len];
    let err = conn
      .finish(t0, FieldList::from(trailers), &mut buf)
      .expect_err("short finish buffer");
    assert_eq!(err, OutError::Full(need_end));
    assert!(buf.iter().all(|&b| b == 0xCC));
    assert!(conn.may_send_body());
  }
  let mut end_buf = vec![0u8; need_end];
  let n = conn
    .finish(t0, FieldList::from(trailers), &mut end_buf)
    .expect("exact finish buffer");
  assert_eq!(n, need_end);
  assert_eq!(&end_buf[..n], expected_end.as_slice());
  assert!(!conn.may_send_body());
}

// ---------------------------------------------------------------------------
// Expect: 100-continue and C7 early close
// ---------------------------------------------------------------------------

#[test]
fn the_body_waits_for_the_100() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // 1. Real 100 Continue releases body and completes cleanly into Ready.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/up",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(4))
  .with_expect_continue(true);
  let n = conn.send_request(t0, start, &mut out).expect("send");
  assert!(
    out[..n]
      .windows(b"expect: 100-continue\r\n".len())
      .any(|w| w == b"expect: 100-continue\r\n")
  );
  assert!(!conn.may_send_body());
  conn.handle_sent(t0, n, 0, true);
  assert!(!conn.may_send_body());
  assert!(matches!(
    conn.frame_data(4, &mut out),
    Err(OutError::Refused(_))
  ));

  let step = conn
    .handle(t0, b"HTTP/1.1 100 Continue\r\n\r\n")
    .expect("100");
  assert_eq!(step.consumed(), 25);
  assert!(step.into_event().is_none());
  assert!(conn.may_send_body());

  let _ = conn.frame_data(4, &mut out).expect("frame");
  let _ = conn
    .finish(t0, FieldList::default(), &mut out)
    .expect("finish");
  conn.handle_sent(t0, 4, 0, true);

  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let step = conn.handle(t0, resp).expect("200");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let step = conn.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(conn.is_reusable());

  // 2. continue_wait expiry releases body without failing.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn2.send_request(t0, start, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  let due = conn2.deadline().expect("continue_wait");
  assert_eq!(conn2.handle_timeout(due), Some(Phase::Continue));
  assert!(conn2.may_send_body());
  let _ = conn2.frame_data(4, &mut out).expect("frame");
  let _ = conn2
    .finish(due, FieldList::default(), &mut out)
    .expect("finish");
  conn2.handle_sent(due, 4, 0, true);
  let step = conn2.handle(due, resp).expect("200");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let step = conn2.handle(due, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(conn2.is_reusable());

  // 3. Final answer instead of 100: body is never sent and connection is spent.
  let mut conn3 = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn3.send_request(t0, start, &mut out).expect("send");
  conn3.handle_sent(t0, n, 0, true);
  let early = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno";
  let step = conn3.handle(t0, early).expect("401");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert!(!conn3.may_send_body());
  assert!(matches!(
    conn3.frame_data(4, &mut out),
    Err(OutError::Refused(_))
  ));
  assert!(matches!(
    conn3.finish(t0, FieldList::default(), &mut out),
    Err(OutError::Refused(_))
  ));
  let rest = &early[step.consumed()..];
  conn3.want_body(t0);
  let step = conn3.handle(t0, rest).expect("data");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"no"))));
  let step = conn3.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn3.is_reusable());

  // 4. Expect without a body: omitted from wire, no continue_wait clock.
  let mut conn4 = ClientConnection::new(&Limits::client(), &timeouts);
  let bodiless = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/empty",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(0))
  .with_expect_continue(true);
  let n = conn4.send_request(t0, bodiless, &mut out).expect("send");
  assert_eq!(
    &out[..n],
    b"POST /empty HTTP/1.1\r\nhost: example.com\r\ncontent-length: 0\r\n\r\n"
  );
  conn4.handle_sent(t0, n, 0, true);
  // Went straight to Waiting (response_head), never continue_wait.
  assert_eq!(
    conn4.deadline(),
    Some(t0 + timeouts.response_head().unwrap())
  );
}

#[test]
fn an_early_answer_with_close_stops_the_body() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // Case A: normal request (no client Connection: close), peer answers early with close.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/big",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(100));
  let n = conn.send_request(t0, start, &mut out).expect("send");
  conn.handle_sent(t0, n, 0, true);
  assert!(conn.may_send_body());
  let _ = conn.frame_data(10, &mut out).expect("first 10");
  // Simulate partial write still waiting so write clock is running before C7.
  conn.handle_sent(t0, 5, 5, true);
  assert!(conn.deadline().is_some());

  let early =
    b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 4\r\n\r\nstop";
  let step = conn.handle(t0, early).expect("early 413");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  // C7: body stopped immediately, write clock cleared.
  assert!(!conn.may_send_body());
  assert_eq!(conn.deadline(), None);
  assert!(matches!(
    conn.frame_data(10, &mut out),
    Err(OutError::Refused(_))
  ));
  assert!(matches!(
    conn.finish(t0, FieldList::default(), &mut out),
    Err(OutError::Refused(_))
  ));
  // Even a late handle_sent does not restart the write clock.
  conn.handle_sent(t0, 0, 5, true);
  assert_eq!(conn.deadline(), None);

  let rest = &early[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("body");
  assert!(matches!(
    step.into_event(),
    Some(ClientEvent::Data(b"stop"))
  ));
  let step = conn.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn.is_reusable());

  // Case B: client itself sent Connection: close, AND peer answers early with close.
  let close_hdr: &[(&str, &[u8])] = &[("connection", b"close")];
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let start2 = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/big2",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(100))
  .with_fields(FieldList::from(close_hdr));
  let n = conn2.send_request(t0, start2, &mut out).expect("send");
  conn2.handle_sent(t0, n, 0, true);
  assert!(conn2.may_send_body());
  let step = conn2
    .handle(t0, early)
    .expect("early 413 with client close");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert!(!conn2.may_send_body());

  // Case C: finished body with octets still waiting in transport, peer sends
  // 200 with Connection: close whose body takes longer than the write timeout:
  // write clock is stopped so the whole answer arrives cleanly and ends with End.
  let short_write = Timeouts::client()
    .with_write(Some(Duration::from_secs(5)))
    .with_body(Some(Duration::from_secs(10)));
  let mut conn3 = ClientConnection::new(&Limits::client(), &short_write);
  let start3 = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/slow-close-answer",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(16));
  let n = conn3.send_request(t0, start3, &mut out).expect("send");
  conn3.handle_sent(t0, n, 0, true);
  let _ = conn3.frame_data(16, &mut out).expect("frame");
  assert_eq!(
    conn3
      .finish(t0, FieldList::default(), &mut out)
      .expect("finish"),
    0
  );
  // Last 16 octets still wait; write clock is active at t0 + 5s.
  conn3.handle_sent(t0, 0, 16, true);
  assert_eq!(conn3.deadline(), Some(t0 + Duration::from_secs(5)));

  let resp_head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\n";
  let step = conn3.handle(t0, resp_head).expect("200 close head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  // Write clock stopped immediately; body clock starts only on want_body.
  assert_eq!(conn3.deadline(), None);

  // Driver keeps trying to write what waits while reading body over 8s (> 5s write timeout).
  let t1 = t0 + Duration::from_secs(1);
  conn3.want_body(t1);
  conn3.handle_sent(t1, 0, 16, true);
  assert_eq!(conn3.deadline(), Some(t1 + Duration::from_secs(10)));

  let t2 = t0 + Duration::from_secs(4);
  conn3.handle_sent(t2, 0, 16, true);
  assert_eq!(conn3.handle_timeout(t2), None);
  let step = conn3.handle(t2, b"abc").expect("first half");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"abc"))));

  // Past write timeout (t0 + 8s > t0 + 5s): no write timeout fires; body arrives whole.
  let t3 = t0 + Duration::from_secs(8);
  conn3.want_body(t3);
  conn3.handle_sent(t3, 0, 16, true);
  assert_eq!(conn3.handle_timeout(t3), None);
  let step = conn3.handle(t3, b"def").expect("second half");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"def"))));
  let step = conn3.handle(t3, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn3.is_reusable());
}

#[test]
fn finish_without_body_is_ok_zero() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  // GET in Sending (before handle_sent): finish returns Ok(0) and keeps write clock.
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn
    .send_request(t0, origin_get("/no-body-sending"), &mut out)
    .expect("send");
  assert!(!conn.may_send_body());
  assert_eq!(
    conn
      .finish(t0, FieldList::default(), &mut out)
      .expect("finish bodiless in Sending"),
    0
  );
  // Second finish on the same exchange is refused.
  assert!(matches!(
    conn.finish(t0, FieldList::default(), &mut out),
    Err(OutError::Refused(_))
  ));
  assert_eq!(conn.deadline(), Some(t0 + timeouts.write().unwrap()));
  conn.handle_sent(t0, n, 0, true);
  assert_eq!(
    conn.deadline(),
    Some(t0 + timeouts.response_head().unwrap())
  );

  // GET in Waiting (after handle_sent): finish returns Ok(0) and preserves response_head start.
  let mut conn2 = ClientConnection::new(&Limits::client(), &timeouts);
  let n = conn2
    .send_request(t0, origin_get("/no-body-waiting"), &mut out)
    .expect("send");
  let t1 = t0 + Duration::from_secs(1);
  conn2.handle_sent(t1, n, 0, true);
  // Non-empty trailers are refused on a bodiless request without consuming the NoBody state.
  let tr: &[(&str, &[u8])] = &[("X-Tr", b"1")];
  assert!(matches!(
    conn2.finish(t1, FieldList::from(tr), &mut out),
    Err(OutError::Refused(_))
  ));
  assert_eq!(
    conn2
      .finish(t1 + Duration::from_secs(2), FieldList::default(), &mut out)
      .expect("finish bodiless in Waiting"),
    0
  );
  assert_eq!(
    conn2.deadline(),
    Some(t1 + timeouts.response_head().unwrap())
  );

  // Bodiless POST (Content-Length: 0) completes cleanly and remains reusable.
  let mut conn3 = ClientConnection::new(&Limits::client(), &timeouts);
  let post0 = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/post0",
    },
  )
  .with_host("example.com");
  let n = conn3.send_request(t0, post0, &mut out).expect("send");
  assert_eq!(
    conn3
      .finish(t0, FieldList::default(), &mut out)
      .expect("finish bodiless POST"),
    0
  );
  conn3.handle_sent(t0, n, 0, true);
  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let step = conn3.handle(t0, resp).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let step = conn3.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(conn3.is_reusable());

  // After failure or in Ready, finish is refused.
  assert!(matches!(
    conn3.finish(t0, FieldList::default(), &mut out),
    Err(OutError::Refused(_))
  ));
}

#[test]
fn handle_after_eof_never_stalls() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // Helper: after handle_eof, every handle call with the remaining slice must
  // return an event, a fault, or consume > 0 bytes (never Ok(Step { 0, None })).
  let drain_after_eof = |conn: &mut ClientConnection, mut buf: &[u8]| -> Result<bool, Fault> {
    loop {
      let step = conn.handle(t0, buf)?;
      let consumed = step.consumed();
      let ev = step.into_event();
      assert!(
        ev.is_some() || consumed > 0,
        "handle stalled after handle_eof with consumed=0 and event=None"
      );
      buf = &buf[consumed..];
      if matches!(ev, Some(ClientEvent::Response(_))) {
        conn.want_body(t0);
      }
      if matches!(ev, Some(ClientEvent::End)) {
        return Ok(true);
      }
    }
  };

  // 1. Waiting with empty buffer -> Fault(Closed).
  let mut c1 = default_engine();
  let n = c1.send_request(t0, origin_get("/e1"), &mut out).unwrap();
  c1.handle_sent(t0, n, 0, true);
  c1.handle_eof(t0, InputEnd::Clean);
  assert_eq!(
    drain_after_eof(&mut c1, b"").unwrap_err().kind(),
    ErrorKind::Closed
  );

  // 2. Truncated chunked body with chunk size line left -> consumes 3 bytes then Fault(Closed).
  let mut c2 = default_engine();
  let n = c2.send_request(t0, origin_get("/e2"), &mut out).unwrap();
  c2.handle_sent(t0, n, 0, true);
  let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  let _ = c2.handle(t0, head).unwrap();
  c2.want_body(t0);
  c2.handle_eof(t0, InputEnd::Clean);
  assert_eq!(
    drain_after_eof(&mut c2, b"5\r\n").unwrap_err().kind(),
    ErrorKind::Closed
  );

  // 3. Close-delimited body with Clean EOF -> Data then End, never stalls.
  let mut c3 = default_engine();
  let n = c3.send_request(t0, origin_get("/e3"), &mut out).unwrap();
  c3.handle_sent(t0, n, 0, true);
  let _ = c3.handle(t0, b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
  c3.want_body(t0);
  c3.handle_eof(t0, InputEnd::Clean);
  assert!(drain_after_eof(&mut c3, b"tail").unwrap());

  // 4. Bodiless response with EOF before End -> End immediately, never stalls.
  let mut c4 = default_engine();
  let n = c4.send_request(t0, origin_get("/e4"), &mut out).unwrap();
  c4.handle_sent(t0, n, 0, true);
  let _ = c4
    .handle(t0, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    .unwrap();
  c4.handle_eof(t0, InputEnd::Clean);
  assert!(drain_after_eof(&mut c4, b"").unwrap());
}

// ---------------------------------------------------------------------------
// Deferred EOF, close-delimited clean end, and trailing bytes
// ---------------------------------------------------------------------------

#[test]
fn an_end_in_the_window_is_not_a_cut() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Counted response + EOF reported before handle sees the response.
  let mut conn = default_engine();
  let n = conn
    .send_request(t0, origin_get("/w1"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  conn.handle_eof(t0, InputEnd::Clean);
  assert!(!conn.wants_read());

  let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
  let step = conn.handle(t0, wire).expect("head despite eof");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &wire[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("data despite eof");
  assert!(matches!(
    step.into_event(),
    Some(ClientEvent::Data(b"hello"))
  ));
  let step = conn.handle(t0, b"").expect("end despite eof");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!conn.is_reusable());

  // 2. Chunked response with trailer + EOF reported before handle sees tail.
  let mut conn2 = default_engine();
  let n = conn2
    .send_request(t0, origin_get("/w2"), &mut out)
    .expect("send");
  conn2.handle_sent(t0, n, 0, true);
  conn2.handle_eof(t0, InputEnd::Clean);
  let wire2 =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n";
  let mut slice: &[u8] = wire2;
  let step = conn2.handle(t0, slice).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  slice = &slice[step.consumed()..];
  conn2.want_body(t0);
  let step = conn2.handle(t0, slice).expect("data");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"abc"))));
  slice = &slice[step.consumed()..];
  let step = conn2.handle(t0, slice).expect("trailer");
  assert!(matches!(step.into_event(), Some(ClientEvent::Trailer(_))));
  slice = &slice[step.consumed()..];
  let step = conn2.handle(t0, slice).expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));

  // 3. Close-delimited response + Clean EOF reported before handle sees last bytes.
  let mut conn3 = default_engine();
  let n = conn3
    .send_request(t0, origin_get("/w3"), &mut out)
    .expect("send");
  conn3.handle_sent(t0, n, 0, true);
  conn3.handle_eof(t0, InputEnd::Clean);
  let wire3 = b"HTTP/1.1 200 OK\r\n\r\nfinal-bytes";
  let step = conn3.handle(t0, wire3).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &wire3[step.consumed()..];
  conn3.want_body(t0);
  let step = conn3.handle(t0, rest).expect("data");
  assert!(matches!(
    step.into_event(),
    Some(ClientEvent::Data(b"final-bytes"))
  ));
  let step = conn3.handle(t0, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
}

#[test]
fn a_close_delimited_body_needs_a_clean_end() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  for wire in [
    b"HTTP/1.1 200 OK\r\n\r\npayload".as_slice(),
    b"HTTP/1.0 200 OK\r\n\r\npayload".as_slice(),
  ] {
    // Clean EOF completes the close-delimited body with End.
    let mut clean = default_engine();
    let n = clean
      .send_request(t0, origin_get("/cd-clean"), &mut out)
      .expect("send");
    clean.handle_sent(t0, n, 0, true);
    let step = clean.handle(t0, wire).expect("head");
    let Some(ClientEvent::Response(view)) = step.into_event() else {
      panic!("expected Response");
    };
    assert_eq!(view.length(), BodyLength::Unknown);
    let rest = &wire[step.consumed()..];
    clean.want_body(t0);
    assert_eq!(clean.readable_directly(), Some(u64::MAX));
    let step = clean.handle(t0, rest).expect("data");
    assert!(matches!(
      step.into_event(),
      Some(ClientEvent::Data(b"payload"))
    ));
    clean.handle_eof(t0, InputEnd::Clean);
    let step = clean.handle(t0, b"").expect("clean end");
    assert!(matches!(step.into_event(), Some(ClientEvent::End)));
    assert!(!clean.is_reusable());

    // Truncated EOF faults with Closed (RFC 9112 §9.8).
    let mut trunc = default_engine();
    let n = trunc
      .send_request(t0, origin_get("/cd-trunc"), &mut out)
      .expect("send");
    trunc.handle_sent(t0, n, 0, true);
    let step = trunc.handle(t0, wire).expect("head");
    let rest = &wire[step.consumed()..];
    trunc.want_body(t0);
    let step = trunc.handle(t0, rest).expect("data");
    assert!(matches!(
      step.into_event(),
      Some(ClientEvent::Data(b"payload"))
    ));
    trunc.handle_eof(t0, InputEnd::Truncated);
    let fault = trunc
      .handle(t0, b"")
      .expect_err("truncated close-delimited body must fail");
    assert_eq!(fault.kind(), ErrorKind::Closed);
    assert_eq!(fault.retry_class(), RetryClass::Unknown);
  }

  // Contrast: a self-delimited counted body that arrived whole is still complete
  // even if the transport later reports Truncated.
  let mut counted = default_engine();
  let n = counted
    .send_request(t0, origin_get("/cl-trunc"), &mut out)
    .expect("send");
  counted.handle_sent(t0, n, 0, true);
  let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
  let step = counted.handle(t0, wire).expect("head");
  let rest = &wire[step.consumed()..];
  counted.want_body(t0);
  let step = counted.handle(t0, rest).expect("data");
  assert!(matches!(
    step.into_event(),
    Some(ClientEvent::Data(b"done"))
  ));
  counted.handle_eof(t0, InputEnd::Truncated);
  let step = counted.handle(t0, b"").expect("counted end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(!counted.is_reusable());
}

#[test]
fn what_lies_behind_an_answer() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  let cases: [(&str, &[u8], bool, usize); 5] = [
    ("nothing", b"", true, 0),
    ("crlf", b"\r\n", true, 2),
    ("cr_alone", b"\r", false, 0),
    ("one_byte", b"x", false, 0),
    (
      "second_answer",
      b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
      false,
      0,
    ),
  ];

  for (name, tail, expect_reusable, expect_extra_consumed) in cases {
    let mut conn = default_engine();
    let n = conn
      .send_request(t0, origin_get("/tail"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);

    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    wire.extend_from_slice(tail);

    let step = conn.handle(t0, &wire).expect(name);
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    let rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let step = conn.handle(t0, rest).expect(name);
    assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ok"))));
    let rest = &rest[step.consumed()..];

    // Never a fault on the completed exchange itself.
    let step = conn.handle(t0, rest).expect(name);
    assert!(
      matches!(step.into_event(), Some(ClientEvent::End)),
      "{name}"
    );
    assert_eq!(step.consumed(), expect_extra_consumed, "{name}");
    assert_eq!(conn.is_reusable(), expect_reusable, "{name}");

    if expect_reusable {
      assert!(conn.send_request(t0, origin_get("/next"), &mut out).is_ok());
    } else {
      assert!(matches!(
        conn.send_request(t0, origin_get("/next"), &mut out),
        Err(OutError::Refused(_))
      ));
    }
  }
}

// ---------------------------------------------------------------------------
// Exact limits, backpressure, clocks, sizes, Debug redaction
// ---------------------------------------------------------------------------

/// Builds a chunked body with `payload_len` payload bytes and EXACTLY
/// `target_non_payload` non-payload framing bytes (`>= 5` for empty or `>= 10`
/// for non-empty), keeping every chunk-size line well under `h1-proto`'s single-line cap.
fn build_chunked_with_non_payload(target_non_payload: usize) -> Vec<u8> {
  // Terminal chunk `0\r\n\r\n` uses 5 non-payload bytes.
  assert!(target_non_payload >= 5);
  let mut rem = target_non_payload - 5;
  let mut body = Vec::new();
  // Each 1-byte chunk `00...01\r\na\r\n` has 1 byte payload and (digits + 4) non-payload bytes.
  // Keep each size line <= 100 bytes (digits <= 98, so non-payload per chunk <= 102, min 5).
  while rem >= 10 {
    let chunk_overhead = rem.min(100);
    let chunk_overhead = if rem - chunk_overhead > 0 && rem - chunk_overhead < 5 {
      rem - 5
    } else {
      chunk_overhead
    };
    let digits = chunk_overhead - 4;
    body.extend(std::iter::repeat_n(b'0', digits - 1));
    body.extend_from_slice(b"1\r\na\r\n");
    rem -= chunk_overhead;
  }
  // Remaining 0..=9 bytes go as leading zeros on the final `0\r\n\r\n`.
  body.extend(std::iter::repeat_n(b'0', rem));
  body.extend_from_slice(b"0\r\n\r\n");
  body
}

#[test]
fn limits_are_exact() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Counted body at n - 1, n, n + 1 (n = 10).
  for (len, ok) in [(9u64, true), (10, true), (11, false)] {
    let limits = Limits::client().with_max_body_bytes(Some(10));
    let mut conn = ClientConnection::new(&limits, &Timeouts::client());
    let n = conn
      .send_request(t0, origin_get("/cl"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
    wire.resize(wire.len() + len as usize, b'x');

    let step = conn.handle(t0, &wire).expect("head");
    let rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let res = conn.handle(t0, rest);
    if ok {
      let step = res.expect("counted body within limit");
      assert!(matches!(step.into_event(), Some(ClientEvent::Data(_))));
      let step = conn.handle(t0, &rest[step.consumed()..]).expect("end");
      assert!(matches!(step.into_event(), Some(ClientEvent::End)));
    } else {
      let fault = res.expect_err("counted body over limit");
      assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
    }
  }

  // 2. Chunked body at n - 1, n, n + 1 via `set_max_body` (n = 8).
  for (len, ok) in [(7usize, true), (8, true), (9, false)] {
    let mut conn = default_engine();
    let n = conn
      .send_request(t0, origin_get("/chk"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    conn.set_max_body(Some(8));
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(format!("{len:x}\r\n").as_bytes());
    wire.resize(wire.len() + len, b'y');
    wire.extend_from_slice(b"\r\n0\r\n\r\n");

    let step = conn.handle(t0, &wire).expect("head");
    let mut rest = &wire[step.consumed()..];
    conn.want_body(t0);
    let mut saw_end = false;
    let mut saw_refused = false;
    loop {
      match conn.handle(t0, rest) {
        Ok(step) => {
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ClientEvent::End)) {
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
    assert_eq!(saw_end, ok);
    assert_eq!(saw_refused, !ok);
  }

  // 3. Non-payload size lines at 64 KiB floor: 65_535, 65_536, 65_537.
  for (non_payload, ok) in [(65_535usize, true), (65_536, true), (65_537, false)] {
    let limits = Limits::client().with_max_body_bytes(Some(10_000));
    let mut conn = ClientConnection::new(&limits, &Timeouts::client());
    let n = conn
      .send_request(t0, origin_get("/np64"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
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
          if matches!(step.into_event(), Some(ClientEvent::End)) {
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

  // 4. Non-payload size lines at max_body / 16 (max_body = 2 MiB -> 131_072).
  for (non_payload, ok) in [(131_071usize, true), (131_072, true), (131_073, false)] {
    let limits = Limits::client().with_max_body_bytes(Some(2 * 1024 * 1024));
    let mut conn = ClientConnection::new(&limits, &Timeouts::client());
    let n = conn
      .send_request(t0, origin_get("/np128"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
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
          if matches!(step.into_event(), Some(ClientEvent::End)) {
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
    assert_eq!(saw_end, ok, "scaled non_payload={non_payload}");
    assert_eq!(saw_refused, !ok, "scaled non_payload={non_payload}");
  }

  // 5. Unlimited body (max_body = None) permits > 64 KiB non-payload framing.
  {
    let mut conn = default_engine();
    let n = conn
      .send_request(t0, origin_get("/np-none"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    wire.extend_from_slice(&build_chunked_with_non_payload(70_000));
    let step = conn.handle(t0, &wire).expect("head");
    let mut rest = &wire[step.consumed()..];
    conn.want_body(t0);
    loop {
      let step = conn.handle(t0, rest).expect("unbounded non-payload");
      rest = &rest[step.consumed()..];
      if matches!(step.into_event(), Some(ClientEvent::End)) {
        break;
      }
    }
  }

  // 6. max_interim at n - 1, n, n + 1 (n = 3, mixing 100 and 103).
  for (count, ok) in [(2usize, true), (3, true), (4, false)] {
    let limits = Limits::client().with_max_interim(3);
    let mut conn = ClientConnection::new(&limits, &Timeouts::client());
    let n = conn
      .send_request(t0, origin_get("/int"), &mut out)
      .expect("send");
    conn.handle_sent(t0, n, 0, true);
    let mut wire = Vec::new();
    for i in 0..count {
      if i % 2 == 0 {
        wire.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
      } else {
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
      }
    }
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

    let mut rest = wire.as_slice();
    let mut saw_final = false;
    let mut saw_proto = false;
    loop {
      match conn.handle(t0, rest) {
        Ok(step) => {
          rest = &rest[step.consumed()..];
          if matches!(step.into_event(), Some(ClientEvent::Response(_))) {
            saw_final = true;
            break;
          }
        }
        Err(fault) => {
          assert_eq!(fault.kind(), ErrorKind::Protocol);
          saw_proto = true;
          break;
        }
      }
    }
    assert_eq!(saw_final, ok, "interim count={count}");
    assert_eq!(saw_proto, !ok, "interim count={count}");
  }

  // 7. Per-exchange set_max_body resets on the next exchange.
  {
    let mut conn = ClientConnection::new(
      &Limits::client().with_max_body_bytes(Some(10)),
      &Timeouts::client(),
    );
    let n = conn
      .send_request(t0, origin_get("/ex1"), &mut out)
      .expect("ex1");
    conn.handle_sent(t0, n, 0, true);
    conn.set_max_body(Some(20));
    let wire1 = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n123456789012345";
    let step = conn.handle(t0, wire1).expect("ex1 head");
    conn.want_body(t0);
    let step2 = conn
      .handle(t0, &wire1[step.consumed()..])
      .expect("ex1 data");
    assert!(matches!(step2.into_event(), Some(ClientEvent::Data(_))));
    let step3 = conn.handle(t0, b"").expect("ex1 end");
    assert!(matches!(step3.into_event(), Some(ClientEvent::End)));
    assert!(conn.is_reusable());

    // Exchange 2 reverts to default limit of 10 -> 15 bytes refused!
    let n = conn
      .send_request(t0, origin_get("/ex2"), &mut out)
      .expect("ex2");
    conn.handle_sent(t0, n, 0, true);
    let step = conn.handle(t0, wire1).expect("ex2 head");
    conn.want_body(t0);
    let fault = conn
      .handle(t0, &wire1[step.consumed()..])
      .expect_err("ex2 must revert to 10-byte limit");
    assert_eq!(fault.kind(), ErrorKind::Refused(Limit::Body));
  }
}

#[test]
fn backpressure() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // Counted body: wants_read false until want_body, false again on body_paused.
  let mut conn = default_engine();
  let n = conn
    .send_request(t0, origin_get("/bp-cl"), &mut out)
    .expect("send");
  conn.handle_sent(t0, n, 0, true);
  assert!(conn.wants_read());

  let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
  let step = conn.handle(t0, head).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));

  // Nobody waits: wants_read false, readable_directly None, deadline None even hours later.
  assert!(!conn.wants_read());
  assert_eq!(conn.readable_directly(), None);
  assert_eq!(conn.deadline(), None);
  assert_eq!(conn.handle_timeout(t0 + Duration::from_secs(3600)), None);

  // Reader starts waiting.
  let t1 = t0 + Duration::from_secs(10);
  conn.want_body(t1);
  assert!(conn.wants_read());
  assert_eq!(conn.readable_directly(), Some(100));
  assert!(conn.deadline().is_some());

  // Reader pauses: backpressure returns, clock stops.
  conn.body_paused();
  assert!(!conn.wants_read());
  assert_eq!(conn.readable_directly(), None);
  assert_eq!(conn.deadline(), None);
  assert_eq!(conn.handle_timeout(t1 + Duration::from_secs(3600)), None);

  // Chunked body: readable_directly None between chunks, Some(rem) inside a chunk.
  let mut conn_chk = default_engine();
  let n = conn_chk
    .send_request(t0, origin_get("/bp-chk"), &mut out)
    .expect("send");
  conn_chk.handle_sent(t0, n, 0, true);
  let head_chk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  let _ = conn_chk.handle(t0, head_chk).expect("head");
  assert!(!conn_chk.wants_read());
  assert_eq!(conn_chk.readable_directly(), None);
  conn_chk.want_body(t0);
  assert!(conn_chk.wants_read());
  assert_eq!(conn_chk.readable_directly(), None);
  let step = conn_chk.handle(t0, b"10\r\nab").expect("partial chunk");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ab"))));
  assert_eq!(conn_chk.readable_directly(), Some(14));
  conn_chk.body_paused();
  assert!(!conn_chk.wants_read());
  assert_eq!(conn_chk.readable_directly(), None);
}

#[test]
fn clocks_run_only_when_they_should() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client()
    .with_write(Some(Duration::from_secs(10)))
    .with_continue_wait(Some(Duration::from_secs(2)))
    .with_response_head(Some(Duration::from_secs(20)))
    .with_body(Some(Duration::from_secs(30)));
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let mut out = [0u8; 256];

  // Ready: no clock.
  assert_eq!(conn.deadline(), None);

  // send_request starts write clock at t0.
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/clk",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10))
  .with_expect_continue(true);
  let n = conn.send_request(t0, start, &mut out).expect("send");
  assert_eq!(conn.deadline(), Some(t0 + Duration::from_secs(10)));

  // Stalled write (sent == 0, left > 0) does NOT restart write clock.
  let t1 = t0 + Duration::from_secs(3);
  conn.handle_sent(t1, 0, n, false);
  assert_eq!(conn.deadline(), Some(t0 + Duration::from_secs(10)));

  // Progressing write (sent > 0, left > 0) restarts write clock to t2.
  let t2 = t0 + Duration::from_secs(5);
  conn.handle_sent(t2, 1, n - 1, true);
  assert_eq!(conn.deadline(), Some(t2 + Duration::from_secs(10)));

  // set_limit_for moves running write clock relative to its start (t2).
  conn.set_limit_for(
    t2 + Duration::from_secs(1),
    Wait::Write,
    Some(Duration::from_secs(4)),
  );
  assert_eq!(conn.deadline(), Some(t2 + Duration::from_secs(4)));
  // Setting limit to None hides deadline but preserves start t2.
  conn.set_limit_for(t2 + Duration::from_secs(2), Wait::Write, None);
  assert_eq!(conn.deadline(), None);
  conn.set_limit_for(
    t2 + Duration::from_secs(2),
    Wait::Write,
    Some(Duration::from_secs(7)),
  );
  assert_eq!(conn.deadline(), Some(t2 + Duration::from_secs(7)));

  // Head flushed -> write stops, continue_wait starts at t3.
  let t3 = t2 + Duration::from_secs(3);
  conn.handle_sent(t3, n - 1, 0, true);
  assert_eq!(conn.deadline(), Some(t3 + Duration::from_secs(2)));
  assert_eq!(conn.handle_timeout(t3 + Duration::from_secs(1)), None);
  assert_eq!(
    conn.handle_timeout(t3 + Duration::from_secs(2)),
    Some(Phase::Continue)
  );
  // After Continue: body open, no clock running while caller prepares data.
  assert_eq!(conn.deadline(), None);

  // First handle_sent with sent == 0 and left > 0 starts write clock; a second
  // sent == 0 keeps that start; sent > 0 restarts it; left == 0 stops it.
  let tw0 = t3 + Duration::from_secs(3);
  let _ = conn.frame_data(10, &mut out).expect("frame");
  assert_eq!(conn.deadline(), None);
  conn.handle_sent(tw0, 0, 10, false);
  assert_eq!(conn.deadline(), Some(tw0 + Duration::from_secs(7)));
  conn.handle_sent(tw0 + Duration::from_secs(1), 0, 10, false);
  assert_eq!(conn.deadline(), Some(tw0 + Duration::from_secs(7)));
  let tw1 = tw0 + Duration::from_secs(2);
  conn.handle_sent(tw1, 4, 6, true);
  assert_eq!(conn.deadline(), Some(tw1 + Duration::from_secs(7)));
  let t4 = tw1 + Duration::from_secs(1);
  let _ = conn
    .finish(t4, FieldList::default(), &mut out)
    .expect("finish");
  assert_eq!(conn.deadline(), Some(tw1 + Duration::from_secs(7)));
  let t5 = t4 + Duration::from_secs(1);
  conn.handle_sent(t5, 6, 0, true);
  assert_eq!(conn.deadline(), Some(t5 + Duration::from_secs(20)));

  // set_limit_for moves running response_head clock relative to t5.
  conn.set_limit_for(
    t5 + Duration::from_secs(5),
    Wait::ResponseHead,
    Some(Duration::from_secs(12)),
  );
  assert_eq!(conn.deadline(), Some(t5 + Duration::from_secs(12)));

  // Final head stops response_head; body clock stays off until want_body.
  let t6 = t5 + Duration::from_secs(6);
  let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
  let step = conn.handle(t6, head).expect("head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert_eq!(conn.deadline(), None);

  // want_body starts body clock at t7; repeated want_body while waiting keeps t7;
  // Data stops it; empty handle restarts it at t9.
  let t7 = t6 + Duration::from_secs(1);
  conn.want_body(t7);
  assert_eq!(conn.deadline(), Some(t7 + Duration::from_secs(30)));
  // Repeated want_body polls while waiting do not move the start instant.
  conn.want_body(t7 + Duration::from_secs(2));
  assert_eq!(conn.deadline(), Some(t7 + Duration::from_secs(30)));
  // Changing body limit while running moves deadline from t7.
  conn.set_limit_for(
    t7 + Duration::from_secs(2),
    Wait::Body,
    Some(Duration::from_secs(5)),
  );
  assert_eq!(conn.deadline(), Some(t7 + Duration::from_secs(5)));

  let t8 = t7 + Duration::from_secs(3);
  let step = conn.handle(t8, b"ab").expect("data 1");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ab"))));
  // Data arrived -> body clock stopped until next empty read or want_body.
  assert_eq!(conn.deadline(), None);

  let t9 = t8 + Duration::from_secs(1);
  let step = conn.handle(t9, b"").expect("need more");
  assert!(step.into_event().is_none());
  assert_eq!(conn.deadline(), Some(t9 + Duration::from_secs(5)));
  // Another want_body poll while waiting keeps t9.
  conn.want_body(t9 + Duration::from_secs(2));
  assert_eq!(conn.deadline(), Some(t9 + Duration::from_secs(5)));

  // Finish exchange cleanly -> next exchange resets limits to Timeouts defaults.
  let step = conn.handle(t9, b"cd").expect("data 2");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"cd"))));
  let step = conn.handle(t9, b"").expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert_eq!(conn.deadline(), None);
  assert!(conn.is_reusable());

  let t10 = t9 + Duration::from_secs(1);
  let n = conn
    .send_request(t10, origin_get("/reset"), &mut out)
    .expect("second");
  // Default write timeout (10 s) restored, not the earlier 7 s override.
  assert_eq!(conn.deadline(), Some(t10 + Duration::from_secs(10)));
  conn.handle_sent(t10, n, 0, true);
  // Default response_head timeout (20 s) restored, not the earlier 12 s override.
  assert_eq!(conn.deadline(), Some(t10 + Duration::from_secs(20)));

  // Earliest deadline wins when write and body run simultaneously.
  let mut both = ClientConnection::new(&Limits::client(), &timeouts);
  let upload = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/both",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(10));
  let n = both.send_request(t0, upload, &mut out).expect("send");
  both.handle_sent(t0, n, 0, true);
  let _ = both.frame_data(10, &mut out).expect("frame");
  both.handle_sent(t0, 1, 9, true); // write deadline = t0 + 10s
  let _ = both.handle(t0, head).expect("early final head");
  let tb = t0 + Duration::from_secs(1);
  both.want_body(tb);
  both.set_limit_for(tb, Wait::Body, Some(Duration::from_secs(3))); // body deadline = t0 + 4s
  assert_eq!(both.deadline(), Some(t0 + Duration::from_secs(4)));
  both.set_limit_for(tb, Wait::Body, Some(Duration::from_secs(50))); // write (t0 + 10s) now earlier
  assert_eq!(both.deadline(), Some(t0 + Duration::from_secs(10)));

  // Clocks configured as None never set a deadline, yet keep their start for set_limit_for.
  let no_timeouts = Timeouts::client()
    .with_write(None)
    .with_continue_wait(None)
    .with_response_head(None)
    .with_body(None);
  let mut none_conn = ClientConnection::new(&Limits::client(), &no_timeouts);
  let n = none_conn
    .send_request(t0, origin_get("/none"), &mut out)
    .expect("send");
  assert_eq!(none_conn.deadline(), None);
  none_conn.set_limit_for(
    t0 + Duration::from_secs(2),
    Wait::Write,
    Some(Duration::from_secs(5)),
  );
  assert_eq!(none_conn.deadline(), Some(t0 + Duration::from_secs(5)));
  none_conn.handle_sent(t0 + Duration::from_secs(3), n, 0, true);
  assert_eq!(none_conn.deadline(), None);
  none_conn.set_limit_for(
    t0 + Duration::from_secs(4),
    Wait::ResponseHead,
    Some(Duration::from_secs(8)),
  );
  assert_eq!(none_conn.deadline(), Some(t0 + Duration::from_secs(11)));
}

#[test]
fn sizes() {
  assert!(
    std::mem::size_of::<ClientConnection>() <= 512,
    "ClientConnection is {} bytes, exceeds 512",
    std::mem::size_of::<ClientConnection>()
  );
}

#[test]
fn debug_redacts_secrets() {
  let t0 = Instant::now();
  let secret_pairs: &[(&str, &[u8])] = &[("Authorization", b"Bearer TOP-SECRET-TOKEN")];
  let fields = FieldList::from(secret_pairs);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/SECRET-PATH?key=SECRET-QUERY",
    },
  )
  .with_host("SECRET-HOST.example")
  .with_fields(fields)
  .with_upgrade("SECRET-PROTO");

  let mut conn = default_engine();
  let mut out = [0u8; 512];
  let n = conn
    .send_request(
      t0,
      RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/SECRET-PATH",
        },
      )
      .with_host("SECRET-HOST.example")
      .with_fields(fields),
      &mut out,
    )
    .expect("send");
  conn.handle_sent(t0, n, 0, true);

  let resp_wire =
    b"HTTP/1.1 200 SECRET-REASON\r\nTransfer-Encoding: chunked\r\nSet-Cookie: SECRET-COOKIE\r\n\r\n10\r\nSECRET-BODY-DATA\r\n0\r\nX-Secret-Trailer: SECRET-TVAL\r\n\r\n";
  let step = conn.handle(t0, resp_wire).expect("head");
  let Some(ev_resp @ ClientEvent::Response(view)) = step.into_event() else {
    panic!("expected Response");
  };
  let rest = &resp_wire[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("data");
  let ev_data = step.into_event().expect("Data");
  let rest = &rest[step.consumed()..];
  let step = conn.handle(t0, rest).expect("trailer");
  let Some(ev_tr @ ClientEvent::Trailer(trailer)) = step.into_event() else {
    panic!("expected Trailer");
  };

  let formatted = format!(
    "{fields:?} {fields:#?} {start:?} {start:#?} {view:?} {view:#?} {ev_resp:?} {ev_data:?} {ev_tr:?} {trailer:?} {conn:?} {conn:#?}"
  );
  for marker in [
    "TOP-SECRET-TOKEN",
    "Authorization",
    "SECRET-PATH",
    "SECRET-QUERY",
    "SECRET-HOST",
    "SECRET-PROTO",
    "SECRET-REASON",
    "SECRET-COOKIE",
    "SECRET-BODY-DATA",
    "X-Secret-Trailer",
    "SECRET-TVAL",
  ] {
    assert!(
      !formatted.contains(marker),
      "Debug leaked {marker}: {formatted}"
    );
  }
}

// ---------------------------------------------------------------------------
// Property test: random_calls_never_hang
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
  SendRequest {
    method_idx: u8,
    body_mode: u8,
    trailers: bool,
    expect_continue: bool,
    upgrade: bool,
    buf_len: usize,
  },
  FrameData {
    len: u64,
    buf_len: usize,
  },
  Finish {
    with_trailer: bool,
    buf_len: usize,
  },
  Handle(Vec<u8>),
  HandleEof(bool),
  HandleSent {
    sent: usize,
    left: usize,
    exposed: bool,
  },
  HandleFailed(bool),
  HandleTimeout(u64),
  WantBody,
  BodyPaused,
  SetLimit {
    wait_idx: u8,
    ms: Option<u64>,
  },
  SetMaxBody(Option<u64>),
}

fn arb_op() -> impl Strategy<Value = Op> {
  let canned_bytes = prop_oneof![
    Just(b"".to_vec()),
    Just(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
    Just(b"HTTP/1.1 103 Early Hints\r\n\r\n".to_vec()),
    Just(b"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n".to_vec()),
    Just(
      b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ws\r\n\r\nleft"
        .to_vec()
    ),
    Just(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".to_vec()),
    Just(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
    Just(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi".to_vec()),
    Just(
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-T: 1\r\n\r\n"
        .to_vec()
    ),
    Just(b"HTTP/1.1 200 OK\r\n\r\nraw".to_vec()),
    Just(b"\r\n".to_vec()),
    Just(b"\r".to_vec()),
    proptest::collection::vec(any::<u8>(), 0..64),
  ];

  prop_oneof![
    (
      0u8..5,
      0u8..3,
      any::<bool>(),
      any::<bool>(),
      any::<bool>(),
      0usize..256
    )
      .prop_map(
        |(method_idx, body_mode, trailers, expect_continue, upgrade, buf_len)| Op::SendRequest {
          method_idx,
          body_mode,
          trailers,
          expect_continue,
          upgrade,
          buf_len,
        }
      ),
    (0u64..16, 0usize..32).prop_map(|(len, buf_len)| Op::FrameData { len, buf_len }),
    (any::<bool>(), 0usize..64).prop_map(|(with_trailer, buf_len)| Op::Finish {
      with_trailer,
      buf_len,
    }),
    canned_bytes.prop_map(Op::Handle),
    any::<bool>().prop_map(Op::HandleEof),
    (0usize..128, 0usize..128, any::<bool>()).prop_map(|(sent, left, exposed)| Op::HandleSent {
      sent,
      left,
      exposed,
    }),
    any::<bool>().prop_map(Op::HandleFailed),
    (0u64..120_000).prop_map(Op::HandleTimeout),
    Just(Op::WantBody),
    Just(Op::BodyPaused),
    (0u8..3, proptest::option::of(0u64..5_000))
      .prop_map(|(wait_idx, ms)| Op::SetLimit { wait_idx, ms }),
    proptest::option::of(0u64..128).prop_map(Op::SetMaxBody),
  ]
}

fn class_rank(class: RetryClass) -> u8 {
  match class {
    RetryClass::Unprocessed => 0,
    RetryClass::IdleClosed => 1,
    RetryClass::Unknown => 2,
  }
}

/// Checks the progress and consistency invariants that must hold after every call.
fn assert_engine_invariants(conn: &ClientConnection, last_failed_rank: &mut Option<u8>) {
  let is_over = conn.is_over_for_test();
  if is_over {
    assert!(!conn.wants_read());
    assert_eq!(conn.deadline(), None);
    assert!(!conn.is_reusable());
    assert!(!conn.may_send_body());
    assert_eq!(conn.readable_directly(), None);
  }
  if conn.readable_directly().is_some() {
    assert!(conn.wants_read());
  }

  // Once Failed, retry_class may only worsen and never improve.
  if conn.is_failed_for_test() {
    let rank = class_rank(conn.retry_class());
    if let Some(prev) = *last_failed_rank {
      assert!(rank >= prev, "retry_class improved from {prev} to {rank}");
    }
    *last_failed_rank = Some(rank);
  }

  // Progress property: after every call the engine either wants to read, has
  // work/output due from its caller (unsent output, open request body, paused
  // body reader, pending EOF/End pump), has a deadline, is reusable, or is over.
  let caller_has_action = conn.caller_has_pending_action_for_test();
  assert!(
    conn.wants_read()
      || caller_has_action
      || conn.deadline().is_some()
      || conn.is_reusable()
      || is_over,
    "engine hung in state {conn:?}"
  );
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(256))]

  #[test]
  fn random_calls_never_hang(
    max_body in proptest::option::of(0u64..64),
    max_interim in 0u32..4,
    write_ms in proptest::option::of(1u64..5_000),
    cont_ms in proptest::option::of(1u64..5_000),
    rh_ms in proptest::option::of(1u64..5_000),
    body_ms in proptest::option::of(1u64..5_000),
    ops in proptest::collection::vec(arb_op(), 1..40),
  ) {
    let limits = Limits::client()
      .with_max_body_bytes(max_body)
      .with_max_interim(max_interim);
    let timeouts = Timeouts::client()
      .with_write(write_ms.map(Duration::from_millis))
      .with_continue_wait(cont_ms.map(Duration::from_millis))
      .with_response_head(rh_ms.map(Duration::from_millis))
      .with_body(body_ms.map(Duration::from_millis));

    let mut conn = ClientConnection::new(&limits, &timeouts);
    let mut now = Instant::now();
    let mut last_failed_rank = None;
    assert_engine_invariants(&conn, &mut last_failed_rank);

    for op in ops {
      match op {
        Op::SendRequest {
          method_idx,
          body_mode,
          trailers,
          expect_continue,
          upgrade,
          buf_len,
        } => {
          let method = match method_idx {
            0 => "GET",
            1 => "HEAD",
            2 => "POST",
            3 => "PUT",
            _ => "DELETE",
          };
          let body = match body_mode {
            0 => BodyLength::Exact(0),
            1 => BodyLength::Exact(8),
            _ => BodyLength::Unknown,
          };
          let mut start = RequestStart::new(method, Target::Origin { path_and_query: "/p" })
            .with_host("example.com")
            .with_body(body)
            .with_trailers(trailers)
            .with_expect_continue(expect_continue);
          if upgrade {
            start = start.with_upgrade("ws");
          }
          let mut out = vec![0u8; buf_len];
          let _ = conn.send_request(now, start, &mut out);
        }
        Op::FrameData { len, buf_len } => {
          let mut out = vec![0u8; buf_len];
          let _ = conn.frame_data(len, &mut out);
        }
        Op::Finish { with_trailer, buf_len } => {
          let mut out = vec![0u8; buf_len];
          let tr: &[(&str, &[u8])] = if with_trailer {
            &[("X-End", b"1")]
          } else {
            &[]
          };
          let _ = conn.finish(now, FieldList::from(tr), &mut out);
        }
        Op::Handle(bytes) => {
          let _ = conn.handle(now, &bytes);
        }
        Op::HandleEof(clean) => {
          let end = if clean { InputEnd::Clean } else { InputEnd::Truncated };
          conn.handle_eof(now, end);
        }
        Op::HandleSent { sent, left, exposed } => {
          conn.handle_sent(now, sent, left, exposed);
        }
        Op::HandleFailed(exposed) => {
          conn.handle_failed(now, exposed);
        }
        Op::HandleTimeout(delta_ms) => {
          now += Duration::from_millis(delta_ms);
          let _ = conn.handle_timeout(now);
        }
        Op::WantBody => conn.want_body(now),
        Op::BodyPaused => conn.body_paused(),
        Op::SetLimit { wait_idx, ms } => {
          let wait = match wait_idx {
            0 => Wait::ResponseHead,
            1 => Wait::Body,
            _ => Wait::Write,
          };
          conn.set_limit_for(now, wait, ms.map(Duration::from_millis));
        }
        Op::SetMaxBody(limit) => conn.set_max_body(limit),
      }
      assert_engine_invariants(&conn, &mut last_failed_rank);
    }
  }
}

#[test]
fn proxy_authorization_is_last_line_and_redacted() {
  let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
  let fields: &[(&str, &[u8])] = &[("x-a", b"1"), ("x-b", b"2")];
  let start = RequestStart::new(
    "GET",
    Target::Absolute {
      uri: "http://h/a%2fb?q",
    },
  )
  .with_host("h")
  .with_fields(FieldList::from(fields))
  .with_proxy_authorization(b"Basic s3cret");

  let dbg = format!("{start:?} {start:#?}");
  assert!(!dbg.contains("s3cret"));

  let mut out = [0u8; 256];
  let n = conn.send_request(Instant::now(), start, &mut out).unwrap();
  assert_eq!(
    &out[..n],
    b"GET http://h/a%2fb?q HTTP/1.1\r\nhost: h\r\nx-a: 1\r\nx-b: 2\r\nproxy-authorization: Basic s3cret\r\n\r\n"
  );
}

#[test]
fn counted_body_finishes_at_last_byte_and_reuses_connection() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Exact(5): body_is_full flips at the last framed byte; finish writes 0 bytes; after flushing
  //    and receiving the answer while the source stays silent, the next request reuses the engine.
  {
    let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
    assert!(!conn.body_is_full());

    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/1",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(5));
    let head_len = conn.send_request(t0, start, &mut out).unwrap();
    assert!(!conn.body_is_full());

    let f1 = conn.frame_data(2, &mut out).unwrap();
    assert_eq!(f1.prefix, 0);
    assert!(!conn.body_is_full());

    let f2 = conn.frame_data(3, &mut out).unwrap();
    assert_eq!(f2.prefix, 0);
    assert!(conn.body_is_full());

    // Finish immediately before flushing: writes nothing on the wire for a counted body.
    assert_eq!(conn.finish(t0, FieldList::default(), &mut out).unwrap(), 0);
    assert!(!conn.may_send_body());

    // Flush the head and body bytes, then receive a complete answer.
    conn.handle_sent(t0, head_len + 5, 0, true);
    let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let step1 = conn.handle(t0, reply).unwrap();
    let c1 = step1.consumed();
    assert!(matches!(step1.into_event(), Some(ClientEvent::Response(_))));
    conn.want_body(t0);
    let step2 = conn.handle(t0, &reply[c1..]).unwrap();
    let c2 = step2.consumed();
    assert!(matches!(step2.into_event(), Some(ClientEvent::Data(b"ok"))));
    let step3 = conn.handle(t0, &reply[c1 + c2..]).unwrap();
    assert!(matches!(step3.into_event(), Some(ClientEvent::End)));

    assert!(conn.is_reusable());
    assert!(!conn.body_is_full());

    // Second request goes out on the same engine.
    let start2 = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/2",
      },
    )
    .with_host("example.com");
    let head2 = conn.send_request(t0, start2, &mut out).unwrap();
    assert!(head2 > 0);
    assert!(conn.body_is_full());
  }

  // 2. Chunked bodies (Unknown or trailers=true) never report body_is_full.
  for (body, trailers) in [(BodyLength::Unknown, false), (BodyLength::Exact(5), true)] {
    let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/c",
      },
    )
    .with_host("example.com")
    .with_body(body)
    .with_trailers(trailers);
    let _ = conn.send_request(t0, start, &mut out).unwrap();
    assert!(!conn.body_is_full());
    let _ = conn.frame_data(5, &mut out).unwrap();
    assert!(!conn.body_is_full());
  }

  // 3. Transport death after last byte framed + finish and before flush keeps retry_class intact.
  for (reused, exposed, expected) in [
    (false, false, RetryClass::Unprocessed),
    (true, false, RetryClass::Unprocessed),
    (false, true, RetryClass::Unknown),
    (true, true, RetryClass::IdleClosed),
  ] {
    let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
    if reused {
      conn.mark_reused();
    }
    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/die",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(5));
    let head_len = conn.send_request(t0, start, &mut out).unwrap();
    if exposed {
      conn.handle_sent(t0, head_len, 0, true);
    }
    let _ = conn.frame_data(5, &mut out).unwrap();
    assert!(conn.body_is_full());
    assert_eq!(conn.finish(t0, FieldList::default(), &mut out).unwrap(), 0);
    conn.handle_failed(t0, exposed);
    assert_eq!(conn.retry_class(), expected);
  }
}

#[test]
fn note_exposed_worsens_retry_class_and_never_improves() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. Fresh connection: `note_exposed(false)` leaves `Unprocessed`; `note_exposed(true)` worsens
  //    to `Unknown`; a subsequent `note_exposed(false)` never improves it back.
  {
    let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
    let start = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/fresh",
      },
    )
    .with_host("example.com");
    let _ = conn.send_request(t0, start, &mut out).unwrap();
    conn.note_exposed(false);
    assert_eq!(conn.retry_class(), RetryClass::Unprocessed);

    conn.handle_failed(t0, false);
    assert_eq!(conn.retry_class(), RetryClass::Unprocessed);

    conn.note_exposed(true);
    assert_eq!(conn.retry_class(), RetryClass::Unknown);

    conn.note_exposed(false);
    assert_eq!(conn.retry_class(), RetryClass::Unknown);
  }

  // 2. Reused connection before any response byte: `note_exposed(true)` worsens to `IdleClosed`,
  //    `note_exposed(false)` keeps `IdleClosed`, and observing a response byte worsens to `Unknown`.
  {
    let mut conn = ClientConnection::new(&Limits::client(), &Timeouts::client());
    conn.mark_reused();
    let start = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/reused",
      },
    )
    .with_host("example.com");
    let _ = conn.send_request(t0, start, &mut out).unwrap();
    conn.handle_failed(t0, false);
    assert_eq!(conn.retry_class(), RetryClass::Unprocessed);

    conn.note_exposed(true);
    assert_eq!(conn.retry_class(), RetryClass::IdleClosed);

    conn.note_exposed(false);
    assert_eq!(conn.retry_class(), RetryClass::IdleClosed);

    let _ = conn.handle(t0, b"H");
    assert_eq!(conn.retry_class(), RetryClass::Unknown);
  }
}

#[test]
fn trailers_only_request_omits_expect_continue() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client();
  let mut out = [0u8; 256];

  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let start = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/trailers-only",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(0))
  .with_trailers(true)
  .with_expect_continue(true);
  let n = conn.send_request(t0, start, &mut out).expect("send");
  assert_eq!(
    &out[..n],
    b"POST /trailers-only HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: chunked\r\n\r\n",
    "trailers alone are not content and must go out without Expect"
  );
  assert!(
    conn.may_send_body(),
    "trailers-only request must not wait for 100 Continue"
  );
  conn.handle_sent(t0, n, 0, true);

  let mut tr = Fields::new();
  tr.append("x-digest", "ok").unwrap();
  let tn = conn
    .finish(t0, FieldList::from(&tr), &mut out)
    .expect("finish trailers");
  assert_eq!(&out[..tn], b"0\r\nx-digest: ok\r\n\r\n");
}

// RFC 9110 §15.1: a client MUST understand the class of any unrecognized status
// code (1xx interim, 2xx..=5xx final) and treat it as equivalent to the x00
// status code of that class.
#[test]
fn client_handles_unrecognized_status_codes_by_class() {
  // 199 (unrecognized 1xx) is delivered as an interim head before the final 200.
  let (events, reusable) = drive_answer(
    "GET",
    &[b"HTTP/1.1 199 Experimental\r\nX-Note: hi\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"],
    None,
  );
  assert!(reusable);
  assert_eq!(events.len(), 4);
  assert!(matches!(
    &events[0],
    RecordedEvent::Interim { status: 199, .. }
  ));
  assert!(matches!(
    &events[1],
    RecordedEvent::Response {
      status: 200,
      length: BodyLength::Exact(2),
      ..
    }
  ));
  assert_eq!(events[2], RecordedEvent::Data(b"ok".to_vec()));
  assert_eq!(events[3], RecordedEvent::End);

  // Unrecognized 2xx, 3xx, 4xx, and 5xx codes complete as final responses with
  // their bodies intact and preserve keep-alive reuse.
  for (wire, expected_code, expected_body, expect_location) in [
    (
      b"HTTP/1.1 299 Custom\r\nContent-Length: 3\r\n\r\n299".as_slice(),
      299u16,
      b"299".as_slice(),
      false,
    ),
    (
      b"HTTP/1.1 399 Custom\r\nLocation: /next\r\nContent-Length: 3\r\n\r\n399".as_slice(),
      399u16,
      b"399".as_slice(),
      true,
    ),
    (
      b"HTTP/1.1 471 Custom\r\nContent-Length: 3\r\n\r\n471".as_slice(),
      471u16,
      b"471".as_slice(),
      false,
    ),
    (
      b"HTTP/1.1 599 Custom\r\nContent-Length: 3\r\n\r\n599".as_slice(),
      599u16,
      b"599".as_slice(),
      false,
    ),
  ] {
    let (events, reusable) = drive_answer("GET", &[wire], None);
    assert!(reusable, "status {expected_code} must preserve keep-alive");
    assert_eq!(events.len(), 3, "status {expected_code} events: {events:?}");
    let RecordedEvent::Response {
      status,
      length,
      headers,
      ..
    } = &events[0]
    else {
      panic!("expected Response for {expected_code}, got {:?}", events[0]);
    };
    assert_eq!(*status, expected_code);
    assert_eq!(*length, BodyLength::Exact(expected_body.len() as u64));
    if expect_location {
      assert!(
        headers
          .iter()
          .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == b"/next"),
        "399 must preserve Location header: {headers:?}"
      );
    }
    assert_eq!(events[1], RecordedEvent::Data(expected_body.to_vec()));
    assert_eq!(events[2], RecordedEvent::End);
  }
}

#[test]
fn http_10_keep_alive_response_marks_engine_not_reusable() {
  let t0 = Instant::now();
  let mut conn = default_engine();
  let mut out = [0u8; 256];

  let n = conn
    .send_request(t0, origin_get("/one"), &mut out)
    .expect("send first request");
  conn.handle_sent(t0, n, 0, true);

  let resp = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok";
  let step = conn.handle(t0, resp).expect("handle 1.0 response head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &resp[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("handle 1.0 response body");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ok"))));
  let rest = &rest[step.consumed()..];
  let step = conn.handle(t0, rest).expect("handle 1.0 response end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));

  assert!(
    !conn.is_reusable(),
    "HTTP/1.0 response with Connection: keep-alive must not remain reusable"
  );
  let next = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/up",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Unknown);
  assert!(
    conn.send_request(t0, next, &mut out).is_err(),
    "chunked request cannot be sent on a spent HTTP/1.0 connection"
  );
}

#[test]
fn http_10_interim_then_http_11_final_is_not_reusable() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];

  // 1. HTTP/1.0 103 followed by HTTP/1.1 200 with Content-Length: 0 -> not reusable.
  {
    let mut conn = default_engine();
    let n = conn
      .send_request(t0, origin_get("/interim-103"), &mut out)
      .expect("send request");
    conn.handle_sent(t0, n, 0, true);

    let wire = b"HTTP/1.0 103 Early Hints\r\nConnection: keep-alive\r\nLink: </a.css>\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let step = conn.handle(t0, wire).expect("handle 1.0 103");
    match step.into_event() {
      Some(ClientEvent::Interim(rv)) => {
        assert_eq!(rv.status(), StatusCode::EARLY_HINTS);
        assert_eq!(rv.version(), Version::Http10);
      }
      other => panic!("expected Interim 103, got {other:?}"),
    }
    let rest = &wire[step.consumed()..];
    let step = conn.handle(t0, rest).expect("handle 1.1 200");
    match step.into_event() {
      Some(ClientEvent::Response(rv)) => {
        assert_eq!(rv.status(), StatusCode::OK);
        assert_eq!(rv.version(), Version::Http11);
      }
      other => panic!("expected Response 200, got {other:?}"),
    }
    let rest = &rest[step.consumed()..];
    let step = conn.handle(t0, rest).expect("handle end");
    assert!(matches!(step.into_event(), Some(ClientEvent::End)));
    assert!(
      !conn.is_reusable(),
      "HTTP/1.0 103 followed by HTTP/1.1 200 must retire the connection"
    );
    assert!(
      conn
        .send_request(t0, origin_get("/second"), &mut out)
        .is_err(),
      "retired connection must refuse a second request"
    );
  }

  // 2. HTTP/1.0 100 Continue followed by HTTP/1.1 200 -> also not reusable.
  {
    let mut conn = default_engine();
    let req = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/interim-100",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(2))
    .with_expect_continue(true);
    let n = conn.send_request(t0, req, &mut out).expect("send POST");
    conn.handle_sent(t0, n, 0, true);

    let wire = b"HTTP/1.0 100 Continue\r\nConnection: keep-alive\r\n\r\n";
    let step = conn.handle(t0, wire).expect("handle 1.0 100");
    assert_eq!(step.consumed(), wire.len());
    assert!(step.into_event().is_none());
    assert!(conn.may_send_body());

    let _ = conn.frame_data(2, &mut out).expect("frame body");
    let _ = conn
      .finish(t0, FieldList::default(), &mut out)
      .expect("finish body");
    conn.handle_sent(t0, 2, 0, true);

    let final_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let step = conn.handle(t0, final_wire).expect("handle final 200");
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    let step = conn
      .handle(t0, &final_wire[step.consumed()..])
      .expect("handle end");
    assert!(matches!(step.into_event(), Some(ClientEvent::End)));
    assert!(
      !conn.is_reusable(),
      "HTTP/1.0 100 Continue followed by HTTP/1.1 200 must retire the connection"
    );
  }

  // 3. Control: ordinary HTTP/1.1 interim + final answer stays reusable.
  {
    let mut conn = default_engine();
    let n = conn
      .send_request(t0, origin_get("/http11-ok"), &mut out)
      .expect("send request");
    conn.handle_sent(t0, n, 0, true);

    let wire = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let step = conn.handle(t0, wire).expect("handle 1.1 103");
    assert!(matches!(step.into_event(), Some(ClientEvent::Interim(_))));
    let rest = &wire[step.consumed()..];
    let step = conn.handle(t0, rest).expect("handle 1.1 200");
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    let rest = &rest[step.consumed()..];
    let step = conn.handle(t0, rest).expect("handle end");
    assert!(matches!(step.into_event(), Some(ClientEvent::End)));
    assert!(
      conn.is_reusable(),
      "ordinary HTTP/1.1 response must stay reusable"
    );
    let n2 = conn
      .send_request(t0, origin_get("/second-ok"), &mut out)
      .expect("reused HTTP/1.1 connection accepts second request");
    assert!(n2 > 0);
  }
}

#[test]
fn early_http_10_keep_alive_response_does_not_cancel_upload_or_fire_write_timeout() {
  let t0 = Instant::now();
  let timeouts = Timeouts::client()
    .with_write(Some(Duration::from_millis(500)))
    .with_body(Some(Duration::from_secs(10)));
  let mut conn = ClientConnection::new(&Limits::client(), &timeouts);
  let mut out = [0u8; 256];

  const UPLOAD_LEN: u64 = 1024 * 1024;
  let req = RequestStart::new(
    "POST",
    Target::Origin {
      path_and_query: "/early-10",
    },
  )
  .with_host("example.com")
  .with_body(BodyLength::Exact(UPLOAD_LEN));
  let n = conn.send_request(t0, req, &mut out).expect("send POST");
  // Simulate bytes queued in output so the write clock is active when the early head arrives.
  conn.handle_sent(t0, n, 65_536, true);

  let resp_head = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\n";
  let step = conn
    .handle(t0, resp_head)
    .expect("early HTTP/1.0 200 keep-alive head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  assert!(
    !conn.upload_cancelled(),
    "early HTTP/1.0 keep-alive response must not cancel an active counted upload"
  );
  assert!(
    conn.may_send_body(),
    "client must remain allowed to finish sending its counted upload"
  );

  // Finish uploading across multiple progress steps past the 500 ms write timeout.
  let t1 = t0 + Duration::from_millis(300);
  let _ = conn
    .frame_data(512 * 1024, &mut out)
    .expect("frame first half");
  conn.handle_sent(t1, 512 * 1024, 512 * 1024, true);

  let t2 = t0 + Duration::from_millis(600);
  let _ = conn
    .frame_data(512 * 1024, &mut out)
    .expect("frame second half");
  let _ = conn
    .finish(t2, FieldList::default(), &mut out)
    .expect("finish upload");
  conn.handle_sent(t2, 512 * 1024, 0, true);

  // Once the upload is flushed, waiting past the write timeout must not fire Phase::Write.
  let t3 = t0 + Duration::from_secs(2);
  conn.want_body(t2);
  assert_eq!(
    conn.handle_timeout(t3),
    None,
    "completed upload must not leave a stale write timeout running"
  );

  let step = conn.handle(t3, b"!").expect("read 1-byte answer body");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"!"))));
  let step = conn.handle(t3, b"").expect("finish exchange");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));
  assert!(
    !conn.is_reusable(),
    "HTTP/1.0 connection must still be retired once the exchange completes"
  );
}

// RFC 9112 §9.6: sending `Connection: close` marks the engine non-reusable
// after reading a keep-alive response and refuses any further request.
#[test]
fn client_sending_connection_close_marks_engine_not_reusable() {
  let t0 = Instant::now();
  let mut out = [0u8; 256];
  let mut conn = default_engine();
  let close_hdr: &[(&str, &[u8])] = &[("connection", b"close")];
  let n = conn
    .send_request(
      t0,
      origin_get("/close").with_fields(FieldList::from(close_hdr)),
      &mut out,
    )
    .expect("send request");
  conn.handle_sent(t0, n, 0, true);

  let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  let step = conn.handle(t0, wire).expect("response head");
  assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
  let rest = &wire[step.consumed()..];
  conn.want_body(t0);
  let step = conn.handle(t0, rest).expect("body");
  assert!(matches!(step.into_event(), Some(ClientEvent::Data(b"ok"))));
  let rest = &rest[step.consumed()..];
  let step = conn.handle(t0, rest).expect("end");
  assert!(matches!(step.into_event(), Some(ClientEvent::End)));

  assert!(!conn.is_reusable());
  assert!(
    conn
      .send_request(t0, origin_get("/second"), &mut out)
      .is_err()
  );
}
