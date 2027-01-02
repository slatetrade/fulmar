//! Integration tests for HTTP/1.1 engine and driver framing, trailer isolation,
//! connection persistence, Expect: 100-continue ordering, forward-proxy target
//! formatting, overflow-safe deadlines, and bounded WebSocket upgrade buffering.

use fulmar_h1::engine::{
  ClientConnection as EngineClient, ClientEvent, Close, FieldList, InputFor, OutError,
  RequestStart, ResponseStart, ServerConnection as EngineServer, ServerEvent, Target,
};
use fulmar_proto::{BodyLength, ErrorKind, Fields, InputEnd, Limits, StatusCode, Timeouts, Wait};
use std::time::{Duration, Instant};

const DATE: &[u8; 29] = b"Sun, 06 Nov 1994 08:49:37 GMT";
const DECOY_BODY: &[u8] = b"GET /smuggled HTTP/1.1\r\nHost: h\r\n\r\nPADDING";
const FOLLOWER_GET: &[u8] = b"GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n";

fn max_timeouts(base: Timeouts) -> Timeouts {
  base
    .with_request_head(Some(Duration::MAX))
    .with_continue_wait(Some(Duration::MAX))
    .with_response_head(Some(Duration::MAX))
    .with_body(Some(Duration::MAX))
    .with_write(Some(Duration::MAX))
    .with_idle(Some(Duration::MAX))
    .with_linger(Some(Duration::MAX))
    .with_drain(Some(Duration::MAX))
    .with_total(Some(Duration::MAX))
}

#[test]
fn engine_clock_deadlines_tolerate_duration_max_without_overflow_panic() {
  let now = Instant::now();

  // 1. Server engine: every phase clock saturates to None on Duration::MAX without panicking.
  {
    let timeouts = max_timeouts(Timeouts::server());
    let mut srv = EngineServer::new(&Limits::server(), &timeouts, now);
    assert_eq!(srv.deadline(), None);
    assert_eq!(srv.handle_timeout(now), None);

    // Head state (partial request head).
    let step = srv
      .handle(now, b"POST /big HTTP/1.1\r\nHost: h\r\n")
      .unwrap();
    assert_eq!(step.consumed(), 0);
    assert_eq!(srv.deadline(), None);

    // Complete request head with Content-Length body -> Open + want_body (Body clock).
    let req = b"POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n";
    let step = srv.handle(now, req).unwrap();
    assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));
    srv.want_body(now);
    assert_eq!(srv.deadline(), None);

    // Setting a finite Body deadline alongside Duration::MAX Write still reports the finite clock.
    srv.set_limit_for(now, Wait::Body, Some(Duration::from_secs(5)));
    assert_eq!(srv.deadline(), now.checked_add(Duration::from_secs(5)));
    srv.set_limit_for(now, Wait::Body, Some(Duration::MAX));
    srv.set_limit_for(now, Wait::Write, Some(Duration::MAX));
    assert_eq!(srv.deadline(), None);

    // Respond while body unread (small counted body enters Settling / Drain + Write waiting).
    let mut out = [0u8; 256];
    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .unwrap();
    srv.handle_sent(now, 0, n);
    assert_eq!(srv.deadline(), None);

    // Flush response and consume remaining request body -> Idle clock with Duration::MAX.
    srv.handle_sent(now, n, 0);
    let body_step = srv.handle(now, b"body").unwrap();
    assert!(matches!(
      body_step.into_event(),
      Some(ServerEvent::Data(b"body"))
    ));
    srv.want_body(now);
    let end_step = srv.handle(now, b"").unwrap();
    assert!(matches!(end_step.into_event(), Some(ServerEvent::End)));
    assert_eq!(srv.input_for(), InputFor::Head);
    assert_eq!(srv.deadline(), None);

    // Trigger staged close (unread body over max_drain_bytes) -> Linger clock with Duration::MAX.
    let small_drain = Limits::server().with_max_drain_bytes(2);
    let mut staged_srv = EngineServer::new(&small_drain, &timeouts, now);
    let req2 = b"POST /close HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
    let _ = staged_srv.handle(now, req2).unwrap();
    let n2 = staged_srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK).with_date(DATE),
        &mut out,
      )
      .unwrap();
    staged_srv.handle_sent(now, n2, 0);
    assert_eq!(staged_srv.closing(), Some(Close::Staged));
    assert_eq!(staged_srv.deadline(), None);
  }

  // 2. Client engine: Continue, Write, ResponseHead, and Body clocks tolerate Duration::MAX.
  {
    let timeouts = max_timeouts(Timeouts::client());
    let mut cli = EngineClient::new(&Limits::client(), &timeouts);
    let mut out = [0u8; 256];
    let req = RequestStart::new(
      "POST",
      Target::Origin {
        path_and_query: "/up",
      },
    )
    .with_host("example.com")
    .with_body(BodyLength::Exact(4))
    .with_expect_continue(true);
    let n = cli.send_request(now, req, &mut out).unwrap();
    // Write clock armed while left > 0.
    cli.handle_sent(now, 0, n, false);
    assert_eq!(cli.deadline(), None);

    // Continue wait clock armed once request head is sent.
    cli.handle_sent(now, n, 0, true);
    assert_eq!(cli.deadline(), None);

    // Finite ResponseHead limit beside Duration::MAX works after switching to Waiting.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    let step = cli.handle(now, resp).unwrap();
    assert!(matches!(step.into_event(), Some(ClientEvent::Response(_))));
    cli.want_body(now);
    assert_eq!(cli.deadline(), None);

    cli.set_limit_for(now, Wait::Body, Some(Duration::from_secs(7)));
    assert_eq!(cli.deadline(), now.checked_add(Duration::from_secs(7)));
    cli.set_limit_for(now, Wait::Body, Some(Duration::MAX));
    cli.set_limit_for(now, Wait::ResponseHead, Some(Duration::MAX));
    cli.set_limit_for(now, Wait::Write, Some(Duration::MAX));
    assert_eq!(cli.deadline(), None);
    assert_eq!(cli.handle_timeout(now), None);
  }
}

#[test]
fn server_engine_preserves_custom_connection_tokens_when_appending_close_or_keep_alive() {
  let now = Instant::now();

  // Exercise all three encoder tiers: <=5 fields, 6..=61 fields, and >61 fields fallback.
  for extra_count in [0usize, 10, 65] {
    let mut fields = Fields::new();
    fields.append("connection", b"x-hop").unwrap();
    for i in 0..extra_count {
      fields
        .append(&format!("x-extra-{i}"), b"v")
        .expect("extra header");
    }

    // 1. Closing HTTP/1.1 request: preserves caller's `connection: x-hop` and appends `connection: close`.
    {
      let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
      let req = b"GET /close HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
      let step = srv.handle(now, req).unwrap();
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

      let mut out = vec![0u8; 8192];
      let n = srv
        .respond(
          now,
          ResponseStart::new(StatusCode::OK)
            .with_date(DATE)
            .with_fields(FieldList::from(&fields)),
          &mut out,
        )
        .unwrap();
      let head = std::str::from_utf8(&out[..n]).unwrap().to_ascii_lowercase();
      assert!(
        head.contains("\r\nconnection: x-hop\r\n"),
        "tier {extra_count}: custom connection token must be preserved:\n{head}"
      );
      assert!(
        head.contains("\r\nconnection: close\r\n"),
        "tier {extra_count}: close must be appended:\n{head}"
      );
    }

    // 2. Persistent HTTP/1.0 request: preserves `connection: x-hop` and appends `connection: keep-alive`.
    {
      let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
      let req = b"GET /v10 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
      let step = srv.handle(now, req).unwrap();
      assert!(matches!(step.into_event(), Some(ServerEvent::Request(_))));

      let mut out = vec![0u8; 8192];
      let n = srv
        .respond(
          now,
          ResponseStart::new(StatusCode::OK)
            .with_date(DATE)
            .with_fields(FieldList::from(&fields)),
          &mut out,
        )
        .unwrap();
      let head = std::str::from_utf8(&out[..n]).unwrap().to_ascii_lowercase();
      assert!(
        head.contains("\r\nconnection: x-hop\r\n"),
        "tier {extra_count}: custom connection token must be preserved on 1.0:\n{head}"
      );
      assert!(
        head.contains("\r\nconnection: keep-alive\r\n"),
        "tier {extra_count}: keep-alive must be appended on 1.0:\n{head}"
      );
    }
  }

  // 3. When caller already states `connection: x-hop, close`, no duplicate `connection: close` is added.
  {
    let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
    let req = b"GET /already HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    let _ = srv.handle(now, req).unwrap();
    let pairs: &[(&str, &[u8])] = &[("connection", b"x-hop, close")];
    let mut out = [0u8; 512];
    let n = srv
      .respond(
        now,
        ResponseStart::new(StatusCode::OK)
          .with_date(DATE)
          .with_fields(FieldList::from(pairs)),
        &mut out,
      )
      .unwrap();
    let head = std::str::from_utf8(&out[..n]).unwrap().to_ascii_lowercase();
    assert_eq!(head.matches("\r\nconnection:").count(), 1);
    assert!(head.contains("\r\nconnection: x-hop, close\r\n"));
  }
}

#[test]
fn client_engine_marks_connection_non_reusable_after_outbound_connection_close() {
  let now = Instant::now();
  let mut cli = EngineClient::new(&Limits::client(), &Timeouts::client());
  let close_fields: &[(&str, &[u8])] = &[("connection", b"close")];
  let req = RequestStart::new(
    "GET",
    Target::Origin {
      path_and_query: "/once",
    },
  )
  .with_host("example.com")
  .with_fields(FieldList::from(close_fields));

  let mut out = [0u8; 256];
  let n = cli.send_request(now, req, &mut out).unwrap();
  cli.handle_sent(now, n, 0, true);

  // Server omits Connection: close.
  let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let step1 = cli.handle(now, resp).unwrap();
  assert!(matches!(step1.into_event(), Some(ClientEvent::Response(_))));
  let step2 = cli.handle(now, &resp[step1.consumed()..]).unwrap();
  assert!(matches!(step2.into_event(), Some(ClientEvent::End)));

  assert!(
    !cli.is_reusable(),
    "outbound Connection: close must prevent reuse even when server omits Connection: close"
  );
  let next_req = RequestStart::new(
    "GET",
    Target::Origin {
      path_and_query: "/second",
    },
  )
  .with_host("example.com");
  assert!(matches!(
    cli.send_request(now, next_req, &mut out),
    Err(OutError::Refused(_))
  ));
}

#[test]
fn client_engine_marks_connection_non_reusable_on_smuggled_bytes_after_bodiless_response() {
  const SMUGGLED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  let now = Instant::now();

  let cases: &[(&str, &[u8])] = &[
    (
      "GET",
      b"HTTP/1.1 204 No Content\r\nContent-Length: 38\r\n\r\n",
    ),
    (
      "GET",
      b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
    ),
    (
      "GET",
      b"HTTP/1.1 304 Not Modified\r\nContent-Length: 38\r\n\r\n",
    ),
    ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n"),
    (
      "HEAD",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    ),
  ];

  for &(method, head) in cases {
    let mut cli = EngineClient::new(&Limits::client(), &Timeouts::client());
    let mut out = [0u8; 256];
    let req = RequestStart::new(
      method,
      Target::Origin {
        path_and_query: "/",
      },
    )
    .with_host("example.com");
    let n = cli.send_request(now, req, &mut out).unwrap();
    cli.handle_sent(now, n, 0, true);

    let mut wire = head.to_vec();
    wire.extend_from_slice(SMUGGLED);

    let step1 = cli.handle(now, &wire).unwrap();
    match step1.into_event() {
      Some(ClientEvent::Response(view)) => assert_eq!(view.length(), BodyLength::Exact(0)),
      other => panic!("expected Response, got {other:?}"),
    }
    let step2 = cli.handle(now, &wire[step1.consumed()..]).unwrap();
    assert!(matches!(step2.into_event(), Some(ClientEvent::End)));
    assert!(
      !cli.is_reusable(),
      "smuggled trailing response behind bodiless {method} answer must prevent reuse"
    );
  }

  // Smuggled bytes arriving in a later read after a clean bodiless exchange fault the idle engine.
  {
    let mut cli = EngineClient::new(&Limits::client(), &Timeouts::client());
    let mut out = [0u8; 256];
    let req = RequestStart::new(
      "GET",
      Target::Origin {
        path_and_query: "/204",
      },
    )
    .with_host("example.com");
    let n = cli.send_request(now, req, &mut out).unwrap();
    cli.handle_sent(now, n, 0, true);

    let head = b"HTTP/1.1 204 No Content\r\nContent-Length: 38\r\n\r\n";
    let s1 = cli.handle(now, head).unwrap();
    assert!(matches!(s1.into_event(), Some(ClientEvent::Response(_))));
    let s2 = cli.handle(now, &head[s1.consumed()..]).unwrap();
    assert!(matches!(s2.into_event(), Some(ClientEvent::End)));
    assert!(cli.is_reusable());

    let fault = cli
      .handle(now, SMUGGLED)
      .expect_err("unsolicited trailing response on idle connection must fault");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    assert!(!cli.is_reusable());
  }
}

#[test]
fn server_engine_expect_continue_http10_bodiless_and_mixed_case() {
  let now = Instant::now();

  // 1. HTTP/1.0 Expect: 100-continue is ignored.
  {
    let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
    let req = b"POST /v10 HTTP/1.0\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
    let step = srv.handle(now, req).unwrap();
    match step.into_event() {
      Some(ServerEvent::Request(view)) => assert!(!view.expects_continue()),
      other => panic!("expected Request, got {other:?}"),
    }
    srv.want_body(now);
    let _ = srv.handle(now, b"").unwrap();
    assert!(!srv.owes_output());
  }

  // 2. Bodiless HTTP/1.1 requests suppress Expect: 100-continue.
  for req in [
    b"POST /zero HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n"
      .as_slice(),
    b"GET /get HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n\r\n".as_slice(),
  ] {
    let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
    let step = srv.handle(now, req).unwrap();
    match step.into_event() {
      Some(ServerEvent::Request(view)) => {
        assert!(!view.expects_continue());
        assert_eq!(view.length(), BodyLength::Exact(0));
      }
      other => panic!("expected Request, got {other:?}"),
    }
    assert_eq!(srv.input_for(), InputFor::Nobody);
    assert!(!srv.owes_output());
  }

  // 3. Mixed-case Expect: 100-Continue on a bodied HTTP/1.1 request triggers automatic 100 Continue.
  {
    let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
    let req = b"POST /mixed HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\
                Expect: 100-Continue\r\n\r\n";
    let step = srv.handle(now, req).unwrap();
    match step.into_event() {
      Some(ServerEvent::Request(view)) => assert!(view.expects_continue()),
      other => panic!("expected Request, got {other:?}"),
    }
    srv.want_body(now);
    let _ = srv.handle(now, b"").unwrap();
    assert!(srv.owes_output());
    let mut out = [0u8; 64];
    let n = srv.transmit(now, DATE, &mut out).unwrap();
    assert_eq!(&out[..n], b"HTTP/1.1 100 \r\n\r\n");
  }
}

#[test]
fn server_engine_frames_and_drains_or_closes_unread_bodies_for_head_and_non_body_methods() {
  let now = Instant::now();

  for method in ["HEAD", "GET", "DELETE", "OPTIONS", "TRACE"] {
    // 1. Small unread Content-Length body within max_drain_bytes drains cleanly before follower.
    {
      let mut wire = format!(
        "{method} /m HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
        DECOY_BODY.len()
      )
      .into_bytes();
      wire.extend_from_slice(DECOY_BODY);
      wire.extend_from_slice(FOLLOWER_GET);

      let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
      let step1 = srv.handle(now, &wire).unwrap();
      match step1.into_event() {
        Some(ServerEvent::Request(view)) => {
          assert_eq!(view.method(), method);
          assert_eq!(view.length(), BodyLength::Exact(DECOY_BODY.len() as u64));
        }
        other => panic!("expected Request for {method}, got {other:?}"),
      }
      let mut at = step1.consumed();

      // Respond without reading the body: engine transitions to Drain (`Settling`).
      let mut out = [0u8; 256];
      let n = srv
        .respond(
          now,
          ResponseStart::new(StatusCode::OK).with_date(DATE),
          &mut out,
        )
        .unwrap();
      srv.handle_sent(now, n, 0);
      assert_eq!(srv.input_for(), InputFor::Drain);

      // Drain consumes the decoy without emitting a request, then parses `/after`.
      let drain_step = srv.handle(now, &wire[at..]).unwrap();
      assert!(drain_step.into_event().is_none());
      at += drain_step.consumed();
      assert_eq!(srv.input_for(), InputFor::Head);

      let next_step = srv.handle(now, &wire[at..]).unwrap();
      match next_step.into_event() {
        Some(ServerEvent::Request(view)) => {
          assert_eq!(
            view.target(),
            Target::Origin {
              path_and_query: "/after"
            }
          );
        }
        other => panic!("expected /after behind {method}, got {other:?}"),
      }
    }

    // 2. Unread Content-Length exceeding max_drain_bytes closes staged with `connection: close`.
    {
      let small_drain = Limits::server().with_max_drain_bytes(16);
      let mut srv = EngineServer::new(&small_drain, &Timeouts::server(), now);
      let req = format!(
        "{method} /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
        DECOY_BODY.len()
      );
      let _ = srv.handle(now, req.as_bytes()).unwrap();
      let mut out = [0u8; 256];
      let n = srv
        .respond(
          now,
          ResponseStart::new(StatusCode::OK).with_date(DATE),
          &mut out,
        )
        .unwrap();
      let head = std::str::from_utf8(&out[..n]).unwrap().to_ascii_lowercase();
      assert!(head.contains("\r\nconnection: close\r\n"));
      srv.handle_sent(now, n, 0);
      assert_eq!(srv.closing(), Some(Close::Staged));
      srv.handle_eof(now, InputEnd::Clean);
      assert_eq!(srv.closing(), Some(Close::Now));
    }

    // 3. Unread Transfer-Encoding: chunked body closes staged instead of reusing connection.
    {
      let mut srv = EngineServer::new(&Limits::server(), &Timeouts::server(), now);
      let req =
        format!("{method} /ch HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n");
      let _ = srv.handle(now, req.as_bytes()).unwrap();
      let mut out = [0u8; 256];
      let n = srv
        .respond(
          now,
          ResponseStart::new(StatusCode::OK).with_date(DATE),
          &mut out,
        )
        .unwrap();
      let head = std::str::from_utf8(&out[..n]).unwrap().to_ascii_lowercase();
      assert!(head.contains("\r\nconnection: close\r\n"));
      srv.handle_sent(now, n, 0);
      assert_eq!(srv.closing(), Some(Close::Staged));
    }
  }
}

#[cfg(feature = "tokio")]
mod tokio_driver {
  use super::{DECOY_BODY, FOLLOWER_GET, max_timeouts};
  use fulmar_h1::{
    ClientConnection, ClientOptions, ConnectInfo, NetStream, ServerConnection, ServerOptions,
  };
  use fulmar_proto::{
    Body, BodyLength, Bytes, ErrorKind, Fields, HeadBuilder, Limits, Method, Request,
    RequestOptions, Response, RetryClass, StatusCode, Timeouts, Version, Wait,
  };
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use http_sim::{Caller, End, Plan, link};
  use std::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;

  fn boxed_client(end: End, options: &ClientOptions) -> ClientConnection<TokioNet> {
    ClientConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
  }

  fn boxed_server(end: End, options: &ServerOptions) -> ServerConnection<TokioNet> {
    ServerConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
  }

  async fn read_http_head<R: futures_util::AsyncRead + Unpin>(io: &mut R) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
      let n = io.read(&mut byte).await.expect("read head byte");
      assert!(n > 0, "unexpected EOF while reading HTTP head");
      buf.push(byte[0]);
      if buf.ends_with(b"\r\n\r\n") {
        return buf;
      }
    }
  }

  async fn poll_n_times<F: Future + Unpin>(mut fut: F, n: usize) -> Result<F::Output, F> {
    let mut remaining = n;
    let mut ready_out = None;
    poll_fn(|cx| {
      if remaining == 0 {
        return Poll::Ready(());
      }
      remaining -= 1;
      match Pin::new(&mut fut).poll(cx) {
        Poll::Ready(out) => {
          ready_out = Some(out);
          Poll::Ready(())
        }
        Poll::Pending => {
          if remaining == 0 {
            Poll::Ready(())
          } else {
            cx.waker().wake_by_ref();
            Poll::Pending
          }
        }
      }
    })
    .await;
    ready_out.ok_or(fut)
  }

  #[tokio::test(start_paused = true)]
  async fn driver_head_request_with_content_length_or_chunked_isolates_unread_body() {
    // 1. HEAD with Content-Length within max_drain_bytes: unread decoy is drained before follower.
    {
      let (client, server) = link(70_001, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let mut wire = format!(
        "HEAD /probe HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
        DECOY_BODY.len()
      )
      .into_bytes();
      wire.extend_from_slice(DECOY_BODY);
      wire.extend_from_slice(FOLLOWER_GET);
      caller.send(&wire).await.unwrap();
      caller.finish().await.unwrap();

      let ex1 = conn.next_request().await.unwrap().expect("HEAD exchange");
      assert_eq!(ex1.request().head().method(), &Method::HEAD);
      let (_req1, resp1) = ex1.into_parts();
      resp1.respond(Response::new(StatusCode::OK)).await.unwrap();

      let ex2 = conn.next_request().await.unwrap().expect("follower");
      assert_eq!(ex2.request().head().path(), "/after");
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("real"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());

      let ans1 = caller.answer(true).await.expect("HEAD answer");
      assert_eq!(ans1.status(), 200);
      let ans2 = caller.answer(false).await.expect("follower answer");
      assert_eq!(ans2.status(), 200);
      assert_eq!(ans2.body(), b"real");
    }

    // 2. HEAD with Content-Length exceeding max_drain_bytes closes connection rather than reusing.
    {
      let (client, server) = link(70_002, Plan::new());
      let mut caller = Caller::new(client);
      let opts = ServerOptions::new().with_limits(Limits::server().with_max_drain_bytes(16));
      let mut conn = boxed_server(server, &opts);

      let mut wire = format!(
        "HEAD /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
        DECOY_BODY.len()
      )
      .into_bytes();
      wire.extend_from_slice(DECOY_BODY);
      wire.extend_from_slice(FOLLOWER_GET);
      caller.send(&wire).await.unwrap();
      caller.finish().await.unwrap();

      let ex1 = conn.next_request().await.unwrap().expect("HEAD exchange");
      let (_req1, resp1) = ex1.into_parts();
      resp1.respond(Response::new(StatusCode::OK)).await.unwrap();
      assert!(
        conn.next_request().await.unwrap().is_none(),
        "unread HEAD body past max_drain_bytes must close connection"
      );

      let ans1 = caller.answer(true).await.expect("HEAD answer");
      assert!(
        std::str::from_utf8(ans1.head())
          .unwrap()
          .to_ascii_lowercase()
          .contains("connection: close\r\n")
      );
      assert!(caller.answer(false).await.is_none());
    }

    // 3. HEAD with unread Transfer-Encoding: chunked closes connection; read chunked stays reusable.
    {
      let (client, server) = link(70_003, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let mut wire =
        b"HEAD /ch HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n2a\r\n"
          .to_vec();
      wire.extend_from_slice(DECOY_BODY);
      wire.extend_from_slice(b"\r\n0\r\n\r\n");
      wire.extend_from_slice(FOLLOWER_GET);
      caller.send(&wire).await.unwrap();
      caller.finish().await.unwrap();

      let ex1 = conn.next_request().await.unwrap().expect("chunked HEAD");
      let (_req1, resp1) = ex1.into_parts();
      resp1.respond(Response::new(StatusCode::OK)).await.unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
      let ans1 = caller.answer(true).await.expect("HEAD answer");
      assert!(
        std::str::from_utf8(ans1.head())
          .unwrap()
          .to_ascii_lowercase()
          .contains("connection: close\r\n")
      );
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_server_keeps_chunked_trailers_separate_from_request_head() {
    let (client, server) = link(70_010, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let wire = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nX-Original: head-value\r\n\
                 Transfer-Encoding: chunked\r\n\r\n\
                 4\r\ndata\r\n0\r\n\
                 Host: evil.example\r\nContent-Length: 999\r\n\
                 X-Original: trailer-value\r\nX-Checksum: sha256=abc\r\n\r\n";
    caller.send(wire).await.unwrap();
    caller.finish().await.unwrap();

    let mut ex = conn.next_request().await.unwrap().expect("exchange");
    let mut body_bytes = Vec::new();
    while let Some(chunk) = ex.request_mut().body_mut().data().await {
      body_bytes.extend_from_slice(chunk.unwrap().as_ref());
    }
    assert_eq!(body_bytes, b"data");

    // RequestHead must remain untouched after chunked trailers have been decoded.
    assert_eq!(ex.request().head().authority(), "example.com");
    let head_fields = ex.request().head().fields();
    assert_eq!(
      head_fields.get_all("host").collect::<Vec<_>>(),
      vec![b"example.com".as_slice()]
    );
    assert_eq!(
      head_fields.get_all("x-original").collect::<Vec<_>>(),
      vec![b"head-value".as_slice()]
    );
    assert!(head_fields.get("content-length").is_none());
    assert!(head_fields.get("x-checksum").is_none());

    // Trailers live exclusively in the body's trailer slot.
    let trailers = ex
      .request_mut()
      .body_mut()
      .trailers()
      .expect("trailers present on body");
    assert_eq!(trailers.get("host"), Some(b"evil.example".as_slice()));
    assert_eq!(trailers.get("content-length"), Some(b"999".as_slice()));
    assert_eq!(
      trailers.get("x-original"),
      Some(b"trailer-value".as_slice())
    );
    assert_eq!(trailers.get("x-checksum"), Some(b"sha256=abc".as_slice()));

    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    assert_eq!(caller.answer(false).await.unwrap().body(), b"ok");
  }

  #[tokio::test(start_paused = true)]
  async fn driver_unconsumed_trailers_never_leak_across_keep_alive_exchanges() {
    // 1. Server side: exchange 1 arrives with trailers that the handler never calls `trailers()` on;
    //    exchange 2 on the same connection has no trailers and must observe `None`.
    {
      let (client, server) = link(70_011, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let wire = b"POST /t1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
                   3\r\none\r\n0\r\nX-Leak: stale-server\r\n\r\n\
                   POST /t2 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
                   3\r\ntwo\r\n0\r\n\r\n";
      caller.send(wire).await.unwrap();
      caller.finish().await.unwrap();

      let ex1 = conn.next_request().await.unwrap().expect("ex 1");
      let (req1, resp1) = ex1.into_parts();
      let mut body1 = req1.into_body();
      let mut b1 = Vec::new();
      while let Some(chunk) = body1.data().await {
        b1.extend_from_slice(chunk.unwrap().as_ref());
      }
      assert_eq!(b1, b"one");
      // Intentionally drop body1 without reading trailers().
      drop(body1);
      resp1
        .respond(Response::new(StatusCode::OK).with_body("1"))
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().expect("ex 2");
      let (req2, resp2) = ex2.into_parts();
      let mut body2 = req2.into_body();
      let mut b2 = Vec::new();
      while let Some(chunk) = body2.data().await {
        b2.extend_from_slice(chunk.unwrap().as_ref());
      }
      assert_eq!(b2, b"two");
      assert!(
        body2.trailers().is_none(),
        "unconsumed trailers from exchange 1 must not leak into exchange 2"
      );
      resp2
        .respond(Response::new(StatusCode::OK).with_body("2"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
      assert_eq!(caller.answer(false).await.unwrap().body(), b"1");
      assert_eq!(caller.answer(false).await.unwrap().body(), b"2");
    }

    // 2. Client side: trailer parsed into Conn before body1 is dropped and drained via abandon;
    //    reused connection on exchange 2 must clear `self.trailers` and report `None`.
    {
      let (client_end, mut peer_end) = link(70_012, Plan::new());
      let mut client = boxed_client(client_end, &ClientOptions::new());

      let peer_ex1 = async {
        let _ = read_http_head(&mut peer_end).await;
        // Send chunk + trailer line, withholding only the closing CRLF so `pump` stores the
        // trailer before returning Pending.
        peer_end
          .write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\none\r\n0\r\nX-Leak: stale-client\r\n",
          )
          .await
          .unwrap();
        peer_end.flush().await.unwrap();
      };
      let ((), resp1) = tokio::join!(
        peer_ex1,
        client.send_request(Request::get("http://example.com/1").unwrap())
      );
      let mut body1 = resp1.unwrap().into_body();
      assert_eq!(body1.data().await.unwrap().unwrap().as_ref(), b"one");

      // One poll reads `0\r\nX-Leak: stale-client\r\n` into `Conn::trailers` and parks Pending.
      assert!(
        poll_n_times(pin!(body1.data()), 1).await.is_err(),
        "data() must park waiting for final trailer CRLF"
      );

      // Deliver the final CRLF, then drop body1 so `Conn::abandon` drains End and parks the conn.
      peer_end.write_all(b"\r\n").await.unwrap();
      peer_end.flush().await.unwrap();
      drop(body1);

      let peer_ex2 = async {
        let head2 = read_http_head(&mut peer_end).await;
        assert!(head2.starts_with(b"GET /2 HTTP/1.1\r\n"));
        peer_end
          .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n")
          .await
          .unwrap();
        peer_end.flush().await.unwrap();
      };
      let ((), resp2) = tokio::join!(
        peer_ex2,
        client.send_request(Request::get("http://example.com/2").unwrap())
      );
      let mut body2 = resp2
        .expect("reused connection must serve exchange 2")
        .into_body();
      assert_eq!(body2.data().await.unwrap().unwrap().as_ref(), b"two");
      assert!(body2.data().await.is_none());
      assert!(
        body2.trailers().is_none(),
        "stale client trailers from abandoned exchange 1 must not leak into exchange 2"
      );
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_client_request_with_connection_close_marks_connection_non_reusable() {
    let (client_end, mut peer_end) = link(70_014, Plan::new());
    let mut client = boxed_client(client_end, &ClientOptions::new());

    let peer_ex1 = async {
      let head = read_http_head(&mut peer_end).await;
      let text = std::str::from_utf8(&head).unwrap().to_ascii_lowercase();
      assert!(text.contains("\r\nconnection: close\r\n"));
      // Peer omits Connection: close and keeps the transport open.
      peer_end
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
      peer_end.flush().await.unwrap();
    };
    let req1 = Request::get("http://example.com/once")
      .unwrap()
      .with_field("connection", "close")
      .unwrap();
    let ((), resp1) = tokio::join!(peer_ex1, client.send_request(req1));
    let body1 = resp1.unwrap().into_body().collect(64).await.unwrap();
    assert_eq!(body1, b"ok");

    let send_err = client
      .send_request(Request::get("http://example.com/second").unwrap())
      .await
      .expect_err("connection must not be reused after client sent Connection: close");
    assert_eq!(send_err.error().kind(), ErrorKind::Closed);
    assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
    let (_, recovered) = send_err.into_parts();
    assert!(recovered.is_some());
  }

  #[tokio::test(start_paused = true)]
  async fn driver_chunked_trailers_preserve_repeated_values_in_order_both_ways() {
    let (client_end, server_end) = link(70_015, Plan::new());
    let mut client = boxed_client(client_end, &ClientOptions::new());
    let mut server = boxed_server(server_end, &ServerOptions::new());

    let srv_task = tokio::spawn(async move {
      let ex = server.next_request().await.unwrap().expect("request");
      let (req, resp) = ex.into_parts();
      let mut body = req.into_body();
      let mut got = Vec::new();
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(chunk.unwrap().as_ref());
      }
      assert_eq!(got, b"req-body");

      let tr = body.trailers().expect("request trailers");
      assert_eq!(
        tr.get_all("x-trace").collect::<Vec<_>>(),
        vec![
          b"first".as_slice(),
          b"second".as_slice(),
          b"third".as_slice()
        ]
      );
      assert_eq!(tr.get("x-mid"), Some(b"m".as_slice()));

      let mut resp_trailers = Fields::new();
      resp_trailers.append("x-trace", b"alpha").unwrap();
      resp_trailers.append("x-mid", b"r").unwrap();
      resp_trailers.append("x-trace", b"beta").unwrap();
      resp_trailers.append("x-trace", b"gamma").unwrap();

      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      writer
        .send(Bytes::copy_from_slice(b"resp-body"))
        .await
        .unwrap();
      writer.finish(Some(&resp_trailers)).await.unwrap();
      let _ = server.next_request().await;
    });

    let mut req_trailers = Fields::new();
    req_trailers.append("x-trace", b"first").unwrap();
    req_trailers.append("x-mid", b"m").unwrap();
    req_trailers.append("x-trace", b"second").unwrap();
    req_trailers.append("x-trace", b"third").unwrap();

    let req = Request::post("http://example.com/tr")
      .unwrap()
      .with_body(Body::full_with_trailers(
        Bytes::copy_from_slice(b"req-body"),
        req_trailers,
      ));
    let resp = client.send_request(req).await.expect("chunked exchange");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut resp_body = resp.into_body();
    let mut got_resp = Vec::new();
    while let Some(chunk) = resp_body.data().await {
      got_resp.extend_from_slice(chunk.unwrap().as_ref());
    }
    assert_eq!(got_resp, b"resp-body");

    let got_tr = resp_body.trailers().expect("response trailers");
    assert_eq!(
      got_tr.get_all("x-trace").collect::<Vec<_>>(),
      vec![b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()]
    );
    assert_eq!(got_tr.get("x-mid"), Some(b"r".as_slice()));
    drop(client);
    srv_task.await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn driver_server_preserves_custom_connection_token_alongside_close_and_keep_alive() {
    // 1. Closing HTTP/1.1 request: `connection: x-hop` preserved beside appended `connection: close`.
    {
      let (client, server) = link(70_016, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(b"GET /bye HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
      caller.finish().await.unwrap();

      let ex = conn.next_request().await.unwrap().expect("exchange");
      let (_req, resp) = ex.into_parts();
      resp
        .respond(
          Response::new(StatusCode::OK)
            .with_field("connection", "x-hop")
            .unwrap()
            .with_body("bye"),
        )
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());

      let ans = caller.answer(false).await.unwrap();
      let head = std::str::from_utf8(ans.head())
        .unwrap()
        .to_ascii_lowercase();
      assert!(head.contains("\r\nconnection: x-hop\r\n"));
      assert!(head.contains("\r\nconnection: close\r\n"));
      assert_eq!(ans.body(), b"bye");
    }

    // 2. Persistent HTTP/1.0 request: `connection: x-hop` preserved beside `connection: keep-alive`.
    {
      let (client, server) = link(70_017, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"GET /v10-1 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n\
            GET /v10-2 HTTP/1.0\r\n\r\n",
        )
        .await
        .unwrap();
      caller.finish().await.unwrap();

      let ex1 = conn.next_request().await.unwrap().expect("1.0 ex 1");
      let (_req1, resp1) = ex1.into_parts();
      resp1
        .respond(
          Response::new(StatusCode::OK)
            .with_field("connection", "x-hop")
            .unwrap()
            .with_body("stay"),
        )
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().expect("1.0 ex 2");
      assert_eq!(ex2.request().head().path(), "/v10-2");
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("done"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());

      let ans1 = caller.answer(false).await.unwrap();
      let head1 = std::str::from_utf8(ans1.head())
        .unwrap()
        .to_ascii_lowercase();
      assert!(head1.contains("\r\nconnection: x-hop\r\n"));
      assert!(head1.contains("\r\nconnection: keep-alive\r\n"));
      assert_eq!(ans1.body(), b"stay");

      let ans2 = caller.answer(false).await.unwrap();
      assert_eq!(ans2.body(), b"done");
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_server_expect_continue_http10_bodiless_mixed_case_and_pipelined_serialization() {
    // 1. HTTP/1.0 Expect: 100-continue emits no 100 Continue.
    {
      let (client, server) = link(70_018, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(b"POST /v10 HTTP/1.0\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
        .await
        .unwrap();
      let ex = conn.next_request().await.unwrap().expect("1.0 exchange");
      let (req, resp) = ex.into_parts();
      let read_task = tokio::spawn(async move {
        let data = req.into_body().collect(64).await.unwrap();
        assert_eq!(data, b"data");
        resp
          .respond(Response::new(StatusCode::OK).with_body("ok10"))
          .await
          .unwrap();
      });
      tokio::task::yield_now().await;
      caller.send(b"data").await.unwrap();
      caller.finish().await.unwrap();
      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 200, "HTTP/1.0 must not receive 100 Continue");
      assert_eq!(ans.body(), b"ok10");
      read_task.await.unwrap();
    }

    // 2. Bodiless HTTP/1.1 request (Content-Length: 0) with Expect: 100-continue emits no 100.
    {
      let (client, server) = link(70_019, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"POST /zero HTTP/1.1\r\nHost: example.com\r\n\
            Content-Length: 0\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
      caller.finish().await.unwrap();

      let ex = conn.next_request().await.unwrap().expect("zero CL");
      let (req, resp) = ex.into_parts();
      assert!(req.into_body().collect(64).await.unwrap().is_empty());
      resp
        .respond(Response::new(StatusCode::OK).with_body("empty"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());

      let ans = caller.answer(false).await.unwrap();
      assert_eq!(
        ans.status(),
        200,
        "bodiless request must not receive 100 Continue"
      );
      assert_eq!(ans.body(), b"empty");
    }

    // 3. Pipelined mixed-case Expect: 100-Continue behind a large buffered response serializes
    //    strictly behind the entire prior response even over a constrained 256-byte link buffer.
    {
      let (client, server) = link(70_020, Plan::new().with_buffer(256));
      let mut caller = Caller::new(client);
      let first_payload = vec![b'A'; 4096];
      let first_payload_srv = first_payload.clone();

      let srv_task = tokio::spawn(async move {
        let mut conn = boxed_server(server, &ServerOptions::new());

        let ex1 = conn.next_request().await.unwrap().expect("req 1");
        assert_eq!(ex1.request().head().path(), "/first");
        let (_req1, resp1) = ex1.into_parts();
        resp1
          .respond(Response::new(StatusCode::OK).with_body(first_payload_srv))
          .await
          .unwrap();

        let ex2 = conn.next_request().await.unwrap().expect("req 2");
        assert_eq!(ex2.request().head().path(), "/second");
        let (req2, resp2) = ex2.into_parts();
        let body2 = req2.into_body().collect(64).await.unwrap();
        assert_eq!(body2, b"world");
        resp2
          .respond(Response::new(StatusCode::OK).with_body("done"))
          .await
          .unwrap();

        assert!(conn.next_request().await.unwrap().is_none());
      });

      // Both heads fit in the 256-byte buffer while the 4 KiB first response forces backpressure.
      caller
        .send(
          b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n\
            POST /second HTTP/1.1\r\nHost: example.com\r\n\
            Content-Length: 5\r\nExpect: 100-Continue\r\n\r\n",
        )
        .await
        .unwrap();

      let ans1 = caller.answer(false).await.expect("first response");
      assert_eq!(ans1.status(), 200);
      assert_eq!(ans1.body(), first_payload.as_slice());

      let interim = caller.answer(false).await.expect("serialized 100 Continue");
      assert_eq!(interim.status(), 100);

      caller.send(b"world").await.unwrap();
      caller.finish().await.unwrap();

      let ans2 = caller.answer(false).await.expect("second response");
      assert_eq!(ans2.status(), 200);
      assert_eq!(ans2.body(), b"done");

      srv_task.await.unwrap();
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_non_body_methods_frame_and_isolate_unread_cl_and_chunked_bodies() {
    for (idx, method) in ["GET", "DELETE", "OPTIONS", "TRACE"].iter().enumerate() {
      let seed_base = 70_100 + (idx as u64) * 10;

      // 1. Within max_drain_bytes: unread decoy body is drained before follower parses.
      {
        let (client, server) = link(seed_base, Plan::new());
        let mut caller = Caller::new(client);
        let mut conn = boxed_server(server, &ServerOptions::new());

        let mut wire = format!(
          "{method} /m HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
          DECOY_BODY.len()
        )
        .into_bytes();
        wire.extend_from_slice(DECOY_BODY);
        wire.extend_from_slice(FOLLOWER_GET);
        caller.send(&wire).await.unwrap();
        caller.finish().await.unwrap();

        let ex1 = conn.next_request().await.unwrap().expect("ex 1");
        assert_eq!(ex1.request().head().method().as_str(), *method);
        let (_req1, resp1) = ex1.into_parts();
        resp1
          .respond(Response::new(StatusCode::OK).with_body("first"))
          .await
          .unwrap();

        let ex2 = conn.next_request().await.unwrap().expect("follower");
        assert_eq!(ex2.request().head().path(), "/after");
        let (_req2, resp2) = ex2.into_parts();
        resp2
          .respond(Response::new(StatusCode::OK).with_body("second"))
          .await
          .unwrap();
        assert!(conn.next_request().await.unwrap().is_none());

        assert_eq!(caller.answer(false).await.unwrap().body(), b"first");
        assert_eq!(caller.answer(false).await.unwrap().body(), b"second");
      }

      // 2. Exceeding max_drain_bytes: closes connection instead of parsing unread body bytes.
      {
        let (client, server) = link(seed_base + 1, Plan::new());
        let mut caller = Caller::new(client);
        let opts = ServerOptions::new().with_limits(Limits::server().with_max_drain_bytes(16));
        let mut conn = boxed_server(server, &opts);

        let mut wire = format!(
          "{method} /big HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
          DECOY_BODY.len()
        )
        .into_bytes();
        wire.extend_from_slice(DECOY_BODY);
        wire.extend_from_slice(FOLLOWER_GET);
        caller.send(&wire).await.unwrap();
        caller.finish().await.unwrap();

        let ex1 = conn.next_request().await.unwrap().expect("ex 1");
        let (_req1, resp1) = ex1.into_parts();
        resp1
          .respond(Response::new(StatusCode::OK).with_body("closed"))
          .await
          .unwrap();
        assert!(conn.next_request().await.unwrap().is_none());

        let ans1 = caller.answer(false).await.unwrap();
        assert!(
          std::str::from_utf8(ans1.head())
            .unwrap()
            .to_ascii_lowercase()
            .contains("connection: close\r\n")
        );
        assert!(caller.answer(false).await.is_none());
      }

      // 3. Unread chunked body: closes connection rather than exposing decoy or follower.
      {
        let (client, server) = link(seed_base + 2, Plan::new());
        let mut caller = Caller::new(client);
        let mut conn = boxed_server(server, &ServerOptions::new());

        let mut wire = format!(
          "{method} /ch HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n2a\r\n"
        )
        .into_bytes();
        wire.extend_from_slice(DECOY_BODY);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        wire.extend_from_slice(FOLLOWER_GET);
        caller.send(&wire).await.unwrap();
        caller.finish().await.unwrap();

        let ex1 = conn.next_request().await.unwrap().expect("ex 1");
        let (_req1, resp1) = ex1.into_parts();
        resp1
          .respond(Response::new(StatusCode::OK).with_body("closed-ch"))
          .await
          .unwrap();
        assert!(conn.next_request().await.unwrap().is_none());

        let ans1 = caller.answer(false).await.unwrap();
        assert!(
          std::str::from_utf8(ans1.head())
            .unwrap()
            .to_ascii_lowercase()
            .contains("connection: close\r\n")
        );
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_client_rejects_smuggled_second_response_after_bodiless_response() {
    const SMUGGLED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    let cases: [(Method, StatusCode, &[u8]); 5] = [
      (
        Method::GET,
        StatusCode::NO_CONTENT,
        b"HTTP/1.1 204 No Content\r\nContent-Length: 38\r\n\r\n",
      ),
      (
        Method::GET,
        StatusCode::NO_CONTENT,
        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
      ),
      (
        Method::GET,
        StatusCode::NOT_MODIFIED,
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 38\r\n\r\n",
      ),
      (
        Method::HEAD,
        StatusCode::OK,
        b"HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n",
      ),
      (
        Method::HEAD,
        StatusCode::OK,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
      ),
    ];

    for (idx, (method, expected_status, head_bytes)) in cases.iter().enumerate() {
      let (client_end, mut peer_end) = link(70_200 + idx as u64, Plan::new());
      let mut client = boxed_client(client_end, &ClientOptions::new());

      let mut wire = head_bytes.to_vec();
      wire.extend_from_slice(SMUGGLED);

      let peer = async {
        let _ = read_http_head(&mut peer_end).await;
        peer_end.write_all(&wire).await.unwrap();
        peer_end.flush().await.unwrap();
      };
      let req = Request::new(method.clone(), "http://example.com/probe").unwrap();
      let ((), resp_res) = tokio::join!(peer, client.send_request(req));
      let resp = resp_res.expect("first bodiless response");
      assert_eq!(resp.status(), *expected_status);
      assert!(resp.into_body().collect(64).await.unwrap().is_empty());

      // A second request must NOT adopt the smuggled 200 OK; the connection is spent.
      let err = client
        .send_request(Request::get("http://example.com/second").unwrap())
        .await
        .expect_err("smuggled trailing response must render connection non-reusable");
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_forward_proxy_options_asterisk_omits_star_from_absolute_form() {
    let make_options_star = |authority: &[u8]| {
      let mut builder = HeadBuilder::new(Version::Http11);
      builder.method(b"OPTIONS");
      builder.scheme(b"http");
      builder.authority(authority);
      builder.path(b"*");
      let head = builder.take_request().expect("valid OPTIONS * head");
      Request::from_parts(head, Body::empty(), RequestOptions::default())
    };

    // 1. Forward-proxy mode omits `*` rather than gluing it onto the authority.
    let proxy_cases: &[(&[u8], &[u8])] = &[
      (
        b"example.com",
        b"OPTIONS http://example.com HTTP/1.1\r\nhost: example.com\r\n\r\n",
      ),
      (
        b"example.com:8080",
        b"OPTIONS http://example.com:8080 HTTP/1.1\r\nhost: example.com:8080\r\n\r\n",
      ),
    ];
    let proxy_opts = ClientOptions::new().with_forward_proxy(None);
    for (idx, &(authority, expected_wire)) in proxy_cases.iter().enumerate() {
      let (client_end, mut peer_end) = link(70_300 + idx as u64, Plan::new());
      let mut client = boxed_client(client_end, &proxy_opts);

      let peer = async {
        let got = read_http_head(&mut peer_end).await;
        peer_end
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
          .await
          .unwrap();
        peer_end.flush().await.unwrap();
        got
      };
      let (wire, resp_res) = tokio::join!(peer, client.send_request(make_options_star(authority)));
      assert_eq!(wire, expected_wire);
      assert_eq!(resp_res.unwrap().status(), StatusCode::OK);
    }

    // 2. Direct (non-proxy) mode keeps asterisk-form `OPTIONS * HTTP/1.1`.
    {
      let (client_end, mut peer_end) = link(70_310, Plan::new());
      let mut client = boxed_client(client_end, &ClientOptions::new());

      let peer = async {
        let got = read_http_head(&mut peer_end).await;
        peer_end
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
          .await
          .unwrap();
        peer_end.flush().await.unwrap();
        got
      };
      let (wire, resp_res) =
        tokio::join!(peer, client.send_request(make_options_star(b"example.com")));
      assert_eq!(
        wire,
        b"OPTIONS * HTTP/1.1\r\nhost: example.com\r\n\r\n".as_slice()
      );
      assert_eq!(resp_res.unwrap().status(), StatusCode::OK);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn driver_client_and_server_tolerate_duration_max_timeouts_without_panic() {
    let (client_end, server_end) = link(70_400, Plan::new());
    let client_opts = ClientOptions::new().with_timeouts(max_timeouts(Timeouts::client()));
    let server_opts = ServerOptions::new().with_timeouts(max_timeouts(Timeouts::server()));

    let mut client = boxed_client(client_end, &client_opts);
    let mut server = boxed_server(server_end, &server_opts);

    let srv_task = tokio::spawn(async move {
      let mut ex = server.next_request().await.unwrap().expect("request");
      ex.set_limit_for(Wait::Body, Some(Duration::MAX));
      ex.set_limit_for(Wait::Write, Some(Duration::MAX));
      let (req, resp) = ex.into_parts();
      let body = req.into_body().collect(64).await.unwrap();
      assert_eq!(body, b"ping");
      resp
        .respond(Response::new(StatusCode::OK).with_body("pong"))
        .await
        .unwrap();
      server.shutdown();
      assert!(server.next_request().await.unwrap().is_none());
    });

    let req = Request::post("http://example.com/max")
      .unwrap()
      .with_total_timeout(Duration::MAX)
      .with_limit_for(Wait::ResponseHead, Some(Duration::MAX))
      .with_limit_for(Wait::Body, Some(Duration::MAX))
      .with_limit_for(Wait::Write, Some(Duration::MAX))
      .with_body("ping");
    let resp = client.send_request(req).await.expect("exchange succeeds");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"pong");
    drop(client);
    srv_task.await.unwrap();
  }
}

#[cfg(all(feature = "tokio", feature = "websocket"))]
mod websocket_driver {
  use fulmar_h1::{ConnectInfo, NetStream, ServerConnection, ServerOptions};
  use fulmar_proto::{Limits, Response, StatusCode};
  use fulmar_reactor::{AcceptOptions, Message};
  use futures_util::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
  use http_sim::{End, Plan, link};
  use std::{
    future::{Future, poll_fn},
    io::{self, IoSlice},
    pin::{Pin, pin},
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
  };

  type TokioNet = agnostic_net::tokio::Net;

  struct CountingReadEnd {
    inner: End,
    bytes_read: Arc<AtomicUsize>,
  }

  impl CountingReadEnd {
    fn new(inner: End, bytes_read: Arc<AtomicUsize>) -> Self {
      Self { inner, bytes_read }
    }
  }

  impl AsyncRead for CountingReadEnd {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      match Pin::new(&mut this.inner).poll_read(cx, buf) {
        Poll::Ready(Ok(n)) => {
          this.bytes_read.fetch_add(n, Ordering::SeqCst);
          Poll::Ready(Ok(n))
        }
        other => other,
      }
    }
  }

  impl AsyncWrite for CountingReadEnd {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
  }

  async fn poll_n_times<F: Future + Unpin>(mut fut: F, n: usize) -> Result<F::Output, F> {
    let mut remaining = n;
    let mut ready_out = None;
    poll_fn(|cx| {
      if remaining == 0 {
        return Poll::Ready(());
      }
      remaining -= 1;
      match Pin::new(&mut fut).poll(cx) {
        Poll::Ready(out) => {
          ready_out = Some(out);
          Poll::Ready(())
        }
        Poll::Pending => {
          if remaining == 0 {
            Poll::Ready(())
          } else {
            cx.waker().wake_by_ref();
            Poll::Pending
          }
        }
      }
    })
    .await;
    ready_out.ok_or(fut)
  }

  fn encode_masked_binary_frame(payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x82); // FIN=1, opcode=Binary
    if payload.len() <= 125 {
      frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
      frame.push(0x80 | 126);
      frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
      frame.push(0x80 | 127);
      frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
      frame.push(b ^ mask[idx & 3]);
    }
    frame
  }

  #[tokio::test(start_paused = true)]
  async fn websocket_upgrade_bounds_inbound_buffering_before_handler_accepts_or_rejects() {
    const MAX_HEAD: usize = 4096;
    const UPGRADE_HEAD: &[u8] = b"GET /ws HTTP/1.1\r\nHost: example.com\r\n\
      Upgrade: websocket\r\nConnection: Upgrade\r\n\
      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    // 1. Client streams 256 KiB immediately behind the upgrade head while the server stalls and
    //    polls both `drive_with` and `peer_closed` before rejecting with 403.
    {
      let bytes_read = Arc::new(AtomicUsize::new(0));
      let (mut client, server) = link(70_501, Plan::new().with_buffer(512 * 1024));
      let opts = ServerOptions::new().with_limits(Limits::server().with_max_head_bytes(MAX_HEAD));
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(
          CountingReadEnd::new(server, Arc::clone(&bytes_read)),
          ConnectInfo::new(None),
        ),
        &opts,
      );

      let mut flood = Vec::with_capacity(UPGRADE_HEAD.len() + 256 * 1024);
      flood.extend_from_slice(UPGRADE_HEAD);
      flood.resize(UPGRADE_HEAD.len() + 256 * 1024, b'Z');
      client.write_all(&flood).await.unwrap();
      client.flush().await.unwrap();

      let ex = conn.next_request().await.unwrap().expect("upgrade offer");
      let (_req, mut resp) = ex.into_parts();

      conn.drive_with(tokio::task::yield_now()).await;
      assert!(
        poll_n_times(pin!(resp.peer_closed()), 16).await.is_err(),
        "peer_closed must remain pending while peer stays open"
      );

      let read_before_decision = bytes_read.load(Ordering::SeqCst);
      assert!(
        read_before_decision >= UPGRADE_HEAD.len(),
        "counting transport must record upgrade head bytes"
      );
      assert!(
        read_before_decision <= UPGRADE_HEAD.len() + MAX_HEAD,
        "inbound read before accept/reject must stay bounded by head + max_head_bytes, read {read_before_decision}"
      );

      resp
        .respond(
          Response::new(StatusCode::FORBIDDEN)
            .with_field("connection", "close")
            .unwrap()
            .with_body("denied"),
        )
        .await
        .unwrap();

      let mut resp_head = Vec::new();
      let mut b = [0u8; 1];
      while !resp_head.ends_with(b"\r\n\r\n") {
        let n = client.read(&mut b).await.unwrap();
        assert!(n > 0);
        resp_head.push(b[0]);
      }
      assert!(resp_head.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    }

    // 2. Client streams a 128 KiB masked WebSocket binary frame immediately behind the upgrade head:
    //    buffering stays bounded while the handler stalls, and `into_websocket` delivers all bytes intact.
    {
      let bytes_read = Arc::new(AtomicUsize::new(0));
      let (mut client, server) = link(70_502, Plan::new().with_buffer(512 * 1024));
      let opts = ServerOptions::new().with_limits(Limits::server().with_max_head_bytes(MAX_HEAD));
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(
          CountingReadEnd::new(server, Arc::clone(&bytes_read)),
          ConnectInfo::new(None),
        ),
        &opts,
      );

      let payload = vec![0x5au8; 128 * 1024];
      let frame = encode_masked_binary_frame(&payload);
      let mut wire = Vec::with_capacity(UPGRADE_HEAD.len() + frame.len());
      wire.extend_from_slice(UPGRADE_HEAD);
      wire.extend_from_slice(&frame);
      client.write_all(&wire).await.unwrap();
      client.flush().await.unwrap();

      let ex = conn.next_request().await.unwrap().expect("upgrade offer");
      let (_req, mut resp) = ex.into_parts();

      assert!(poll_n_times(pin!(resp.peer_closed()), 16).await.is_err());
      let read_before_accept = bytes_read.load(Ordering::SeqCst);
      assert!(
        read_before_accept >= UPGRADE_HEAD.len(),
        "counting transport must record upgrade head bytes"
      );
      assert!(
        read_before_accept <= UPGRADE_HEAD.len() + MAX_HEAD,
        "inbound read before accept must stay bounded by head + max_head_bytes, read {read_before_accept}"
      );

      let mut ws = resp
        .into_websocket(AcceptOptions::new())
        .await
        .expect("accept websocket");
      assert!(conn.next_request().await.unwrap().is_none());

      let mut resp_head = Vec::new();
      let mut b = [0u8; 1];
      while !resp_head.ends_with(b"\r\n\r\n") {
        let n = client.read(&mut b).await.unwrap();
        assert!(n > 0);
        resp_head.push(b[0]);
      }
      assert!(resp_head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

      match ws.next().await {
        Some(Ok(Message::Binary(got))) => assert_eq!(got.as_ref(), payload.as_slice()),
        other => panic!("expected full 128 KiB Binary message, got {other:?}"),
      }
    }
  }
}
