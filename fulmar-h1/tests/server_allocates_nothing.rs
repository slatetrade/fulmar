//! Proves that `fulmar_h1::engine::ServerConnection` performs zero heap
//! allocations across 100 exchanges of every HTTP/1.1 server exchange shape.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use common::allocations;
use fulmar_h1::engine::{Close, FieldList, InputFor, ResponseStart, ServerConnection, ServerEvent};
use fulmar_proto::{BodyLength, Fields, InputEnd, Limits, Phase, StatusCode, Timeouts};
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";

#[test]
fn the_counter_counts() {
  let (blocks, mut kept) = allocations(|| vec![1u8; 64]);
  assert_eq!(blocks, 1);
  assert_eq!(allocations(|| kept.clear()).0, 0);
}

fn read_request_body(conn: &mut ServerConnection, now: Instant, mut rest: &[u8]) {
  conn.want_body(now);
  loop {
    let step = conn.handle(now, rest).expect("zero-alloc body handle");
    let consumed = step.consumed();
    let ev = step.into_event();
    rest = &rest[consumed..];
    match ev {
      Some(ServerEvent::Data(_)) | Some(ServerEvent::Trailer(_)) => {}
      Some(ServerEvent::End) => return,
      Some(_) => panic!("unexpected event while reading body"),
      None => panic!("stalled reading body"),
    }
  }
}

fn run_all_kinds(
  limits: &Limits,
  timeouts: &Timeouts,
  prebuilt_fields: &Fields,
  prebuilt_trailers: &Fields,
  rounds: usize,
) {
  let t0 = Instant::now();
  let mut out = [0u8; 512];

  // 1. Plain keep-alive GET exchanges with FieldList::from(&Fields) and bodiless finish.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req = b"GET /get HTTP/1.1\r\nhost: example.com\r\nx-id: 1\r\n\r\n";
    for _ in 0..rounds {
      let step = conn.handle(t0, req).expect("get head");
      assert_eq!(step.consumed(), req.len());
      match step.into_event() {
        Some(ServerEvent::Request(view)) => {
          let _ = view.fields().count();
        }
        other => panic!("expected Request, got {other:?}"),
      }
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK)
            .with_fields(FieldList::from(prebuilt_fields))
            .with_date(Some(DATE)),
          &mut out,
        )
        .expect("get respond");
      assert_eq!(conn.finish(t0, FieldList::default(), &mut out).unwrap(), 0);
      conn.handle_sent(t0, n, 0);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 2. Counted POST request body and counted response body.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req = b"POST /counted HTTP/1.1\r\nhost: example.com\r\ncontent-length: 5\r\n\r\nhello";
    for _ in 0..rounds {
      let step = conn.handle(t0, req).expect("counted head");
      let rest = &req[step.consumed()..];
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
      read_request_body(&mut conn, t0, rest);
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::CREATED)
            .with_body(BodyLength::Exact(4))
            .with_date(Some(DATE)),
          &mut out,
        )
        .expect("counted respond");
      conn.handle_sent(t0, n, 0);
      let framing = conn.frame_data(4, &mut out).expect("counted frame");
      assert_eq!(framing.prefix, 0);
      let fin = conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("counted finish");
      assert_eq!(fin, 0);
      conn.handle_sent(t0, 4, 0);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 3. Chunked POST with trailers and chunked response with trailers.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req = b"POST /chunked HTTP/1.1\r\nhost: example.com\r\ntransfer-encoding: chunked\r\n\r\n4\r\nping\r\n0\r\nx-in: 1\r\n\r\n";
    for _ in 0..rounds {
      let step = conn.handle(t0, req).expect("chunked head");
      let rest = &req[step.consumed()..];
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
      read_request_body(&mut conn, t0, rest);
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK)
            .with_body(BodyLength::Unknown)
            .with_trailers(true)
            .with_date(Some(DATE)),
          &mut out,
        )
        .expect("chunked respond");
      conn.handle_sent(t0, n, 0);
      let framing = conn.frame_data(4, &mut out).expect("chunked frame");
      conn.handle_sent(t0, framing.prefix + 4 + framing.suffix.len(), 0);
      let fin = conn
        .finish(t0, FieldList::from(prebuilt_trailers), &mut out)
        .expect("chunked finish");
      conn.handle_sent(t0, fin, 0);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 4. Expect: 100-continue with automatic 100 transmission.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let head = b"POST /exp HTTP/1.1\r\nhost: example.com\r\ncontent-length: 4\r\nexpect: 100-continue\r\n\r\n";
    for _ in 0..rounds {
      let step = conn.handle(t0, head).expect("exp head");
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
      conn.want_body(t0);
      let _ = conn.handle(t0, b"").expect("probe 100");
      assert!(conn.owes_output());
      let n100 = conn
        .transmit(t0, Some(DATE), &mut out)
        .expect("transmit 100");
      conn.handle_sent(t0, n100, 0);
      read_request_body(&mut conn, t0, b"data");
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
          &mut out,
        )
        .expect("exp respond");
      conn.handle_sent(t0, n, 0);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 5. 103 Early Hints interim before 200 OK.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req = b"GET /hints HTTP/1.1\r\nhost: example.com\r\n\r\n";
    let hint: &[(&str, &[u8])] = &[("link", b"</a.css>; rel=preload")];
    for _ in 0..rounds {
      let _ = conn.handle(t0, req).expect("hints head");
      let ni = conn
        .inform(t0, StatusCode::EARLY_HINTS, FieldList::from(hint), &mut out)
        .expect("inform");
      conn.handle_sent(t0, ni, 0);
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
          &mut out,
        )
        .expect("hints respond");
      conn.handle_sent(t0, n, 0);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 6. Unread body drained in Settling back to Idle.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req = b"POST /drain HTTP/1.1\r\nhost: example.com\r\ncontent-length: 5\r\n\r\n";
    for _ in 0..rounds {
      let _ = conn.handle(t0, req).expect("drain head");
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK).with_date(Some(DATE)),
          &mut out,
        )
        .expect("drain respond");
      conn.handle_sent(t0, n, 0);
      assert_eq!(conn.input_for(), InputFor::Drain);
      let step = conn.handle(t0, b"12345").expect("drain body");
      assert_eq!(step.consumed(), 5);
      assert_eq!(conn.input_for(), InputFor::Head);
    }
  }

  // 7. HTTP/1.0 keep-alive and HTTP/1.0 close-delimited.
  {
    let mut conn = ServerConnection::new(limits, timeouts, t0);
    let req_ka = b"GET /10 HTTP/1.0\r\nconnection: keep-alive\r\n\r\n";
    for _ in 0..rounds {
      let _ = conn.handle(t0, req_ka).expect("1.0 ka head");
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK)
            .with_body(BodyLength::Exact(2))
            .with_date(Some(DATE)),
          &mut out,
        )
        .expect("1.0 ka respond");
      conn.handle_sent(t0, n, 0);
      let _ = conn.frame_data(2, &mut out).expect("frame");
      let _ = conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("finish");
      conn.handle_sent(t0, 2, 0);
    }
  }
  {
    let req_cd = b"GET /10cd HTTP/1.0\r\n\r\n";
    for _ in 0..rounds {
      let mut conn = ServerConnection::new(limits, timeouts, t0);
      let _ = conn.handle(t0, req_cd).expect("1.0 cd head");
      let n = conn
        .respond(
          t0,
          ResponseStart::new(StatusCode::OK)
            .with_body(BodyLength::Unknown)
            .with_date(Some(DATE)),
          &mut out,
        )
        .expect("1.0 cd respond");
      conn.handle_sent(t0, n, 0);
      let _ = conn.frame_data(3, &mut out).expect("frame");
      let _ = conn
        .finish(t0, FieldList::default(), &mut out)
        .expect("finish");
      conn.handle_sent(t0, 3, 0);
      assert_eq!(conn.closing(), Some(Close::Now));
    }
  }

  // 8. Automatic refusals (bad head 505, half-head 408, dropped responder 500) + staged close.
  {
    for _ in 0..rounds {
      let mut conn = ServerConnection::new(limits, timeouts, t0);
      let _ = conn.handle(t0, b"GET / HTTP/2.0\r\nhost: h\r\n\r\n");
      let n = conn.transmit(t0, Some(DATE), &mut out).expect("505");
      conn.handle_sent(t0, n, 0);
      conn.handle_eof(t0, InputEnd::Clean);
      assert_eq!(conn.closing(), Some(Close::Now));

      let mut conn408 = ServerConnection::new(limits, timeouts, t0);
      let _ = conn408.handle(t0, b"GET / HT").expect("half");
      assert_eq!(
        conn408.handle_timeout(t0 + Duration::from_secs(30)),
        Some(Phase::RequestHead)
      );
      let n = conn408
        .transmit(t0 + Duration::from_secs(30), Some(DATE), &mut out)
        .expect("408");
      conn408.handle_sent(t0 + Duration::from_secs(30), n, 0);
      assert_eq!(conn408.closing(), Some(Close::Staged));

      let mut conn500 = ServerConnection::new(limits, timeouts, t0);
      let _ = conn500
        .handle(t0, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
        .expect("head");
      conn500.give_up(t0);
      let n = conn500.transmit(t0, Some(DATE), &mut out).expect("500");
      conn500.handle_sent(t0, n, 0);
      assert_eq!(conn500.closing(), Some(Close::Staged));
    }
  }

  // 9. Upgrade handover (101 Switching Protocols).
  {
    let req_ws =
      b"GET /ws HTTP/1.1\r\nhost: example.com\r\nconnection: upgrade\r\nupgrade: ws\r\n\r\n";
    let hdrs: &[(&str, &[u8])] = &[("connection", b"upgrade"), ("upgrade", b"ws")];
    for _ in 0..rounds {
      let mut conn = ServerConnection::new(limits, timeouts, t0);
      let _ = conn.handle(t0, req_ws).expect("ws head");
      let written = conn
        .upgrade(|mut tunnel| tunnel.accept(hdrs, &mut out))
        .expect("101");
      assert!(written > 0);
    }
  }
}

#[test]
fn a_server_allocates_nothing() {
  let limits = Limits::server();
  let timeouts = Timeouts::server();

  let mut prebuilt_fields = Fields::new();
  prebuilt_fields.append("x-server", b"fulmar").unwrap();
  prebuilt_fields
    .append("cache-control", b"no-store")
    .unwrap();
  let mut prebuilt_trailers = Fields::new();
  prebuilt_trailers.append("x-digest", b"deadbeef").unwrap();

  // Warm up once before measuring.
  run_all_kinds(&limits, &timeouts, &prebuilt_fields, &prebuilt_trailers, 1);

  let (blocks, ()) = allocations(|| {
    run_all_kinds(
      &limits,
      &timeouts,
      &prebuilt_fields,
      &prebuilt_trailers,
      100,
    );
  });
  assert_eq!(blocks, 0, "server engine allocated {blocks} times");
}
