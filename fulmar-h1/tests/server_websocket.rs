#![cfg(all(feature = "tokio", feature = "websocket"))]

//! Integration and property tests for `fulmar_h1::Responder::into_websocket` and
//! `UpgradeError::suggested_response`.

use fulmar_h1::{ConnectInfo, ErrorKind, Net, NetStream, ServerConnection, ServerOptions};
use fulmar_proto::{Response, StatusCode};
use fulmar_reactor::{
  AcceptOptions, ClientOptions, ClientRole, CloseCode, Error as WsError, Message, Negotiated,
  WebSocket, accept as reactor_accept, client as reactor_client,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http_sim::{Caller, End, Ending, Plan, Side, link};
use proptest::prelude::*;
use std::{
  future::{Future, poll_fn},
  io::{self, IoSlice},
  pin::{Pin, pin},
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  task::{Context, Poll},
};
use websocket_proto::{
  connection::EncodeError,
  handshake::h1::ServerHandshakeError,
  negotiation::{DeflateOffer, ServerDeflateConfig},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioRt = <TokioNet as Net>::Runtime;

fn boxed_server(end: End, options: &ServerOptions) -> ServerConnection<TokioNet> {
  ServerConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
}

/// Polls `fut` at most `n` times, returning `Ok(output)` if it finishes or `Err(fut)` if still
/// pending after `n` polls.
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
          Poll::Pending
        }
      }
    }
  })
  .await;
  ready_out.ok_or(fut)
}

/// Reads bytes from `io` until `\r\n\r\n` terminates one HTTP head, returning the exact head bytes.
async fn read_http_head<R: AsyncRead + Unpin>(io: &mut R) -> Vec<u8> {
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

type RecordedWrites = Arc<Mutex<Vec<Vec<u8>>>>;

/// Wraps an `End` and records every individual write call emitted by the server so tests can verify
/// that `100 Continue` and `101 Switching Protocols` leave in a single write.
struct RecordingWriteEnd {
  inner: End,
  writes: RecordedWrites,
}

impl RecordingWriteEnd {
  fn new(inner: End, writes: RecordedWrites) -> Self {
    Self { inner, writes }
  }
}

impl AsyncRead for RecordingWriteEnd {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for RecordingWriteEnd {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    match Pin::new(&mut this.inner).poll_write(cx, buf) {
      Poll::Ready(Ok(n)) => {
        this.writes.lock().unwrap().push(buf[..n].to_vec());
        Poll::Ready(Ok(n))
      }
      other => other,
    }
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
      Poll::Ready(Ok(n)) => {
        let mut combined = Vec::with_capacity(n);
        let mut left = n;
        for slice in bufs {
          let take = left.min(slice.len());
          combined.extend_from_slice(&slice[..take]);
          left -= take;
          if left == 0 {
            break;
          }
        }
        this.writes.lock().unwrap().push(combined);
        Poll::Ready(Ok(n))
      }
      other => other,
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_flush(cx)
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_close(cx)
  }
}

#[derive(Clone, Debug)]
struct OfferCase {
  path: &'static str,
  client_subs: Vec<&'static str>,
  server_subs: Vec<&'static str>,
  extras: Vec<(&'static str, &'static str)>,
  client_deflate: Option<DeflateOffer>,
  server_deflate: Option<ServerDeflateConfig>,
}

fn arb_deflate_offer() -> impl Strategy<Value = Option<DeflateOffer>> {
  prop::option::of((
    any::<bool>(),
    any::<bool>(),
    prop::option::of(8u8..=15u8),
    prop::option::of(prop::option::of(8u8..=15u8)),
  ))
  .prop_map(|opt| {
    opt.map(|(srv_nct, cli_nct, srv_bits, cli_bits)| {
      let mut offer = DeflateOffer::new()
        .with_server_no_context_takeover(srv_nct)
        .with_client_no_context_takeover(cli_nct)
        .with_server_max_window_bits(srv_bits);
      offer = match cli_bits {
        None => offer.without_client_max_window_bits(),
        Some(bits) => offer.with_client_max_window_bits(bits),
      };
      offer
    })
  })
}

fn arb_server_deflate() -> impl Strategy<Value = Option<ServerDeflateConfig>> {
  prop::option::of((any::<bool>(), any::<bool>())).prop_map(|opt| {
    opt.map(|(req_cli_nct, srv_nct)| {
      ServerDeflateConfig::new()
        .with_require_client_no_context_takeover(req_cli_nct)
        .with_server_no_context_takeover(srv_nct)
    })
  })
}

fn arb_offer_case() -> impl Strategy<Value = OfferCase> {
  let paths = prop::sample::select(["/", "/ws", "/chat?room=42", "/a/b/c?x=1&y=2"].as_slice());
  let sub_pool = vec!["chat", "superchat", "v1.json", "graphql-ws"];
  let client_subs = prop::sample::subsequence(sub_pool.clone(), 0..=4);
  let server_subs = prop::sample::subsequence(sub_pool, 0..=4);
  let extra_pool = vec![
    ("x-server", "fulmar"),
    ("x-trace", "abc-123"),
    ("x-region", "ap-1"),
    ("set-cookie", "sid=42; Path=/"),
  ];
  let extras = prop::sample::subsequence(extra_pool, 0..=4);
  (
    paths,
    client_subs,
    server_subs,
    extras,
    arb_deflate_offer(),
    arb_server_deflate(),
  )
    .prop_map(
      |(path, client_subs, server_subs, extras, client_deflate, server_deflate)| OfferCase {
        path,
        client_subs,
        server_subs,
        extras,
        client_deflate,
        server_deflate,
      },
    )
}

#[test]
fn both_paths_answer_the_same() {
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_time()
    .build()
    .expect("build tokio runtime");

  let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
    cases: 64,
    ..proptest::test_runner::Config::default()
  });

  let case_seed = AtomicU64::new(40_000);
  runner
    .run(&arb_offer_case(), |case| {
      let seed = case_seed.fetch_add(3, Ordering::Relaxed) + 3;
      rt.block_on(async move {
        let mut client_opts = ClientOptions::new().with_subprotocols(case.client_subs.clone());
        if let Some(offer) = case.client_deflate {
          client_opts = client_opts.with_deflate(offer);
        }

        let mut accept_opts =
          AcceptOptions::new().with_supported_subprotocols(case.server_subs.clone());
        for &(name, value) in &case.extras {
          accept_opts = accept_opts.with_extra_header(name, value);
        }
        if let Some(cfg) = case.server_deflate {
          accept_opts = accept_opts.with_deflate(cfg);
        }

        // 1. Let `fulmar_reactor::client` emit the exact wire upgrade request.
        let (client_end, mut tap_end) = link(seed, Plan::new());
        let path = case.path;
        let client_task = tokio::spawn(async move {
          reactor_client::<TokioRt, _>(client_end, "example.com", path, client_opts)
            .await
            .expect("reactor client handshake")
        });
        let req_bytes = read_http_head(&mut tap_end).await;

        // 2. Feed those identical request bytes to both `fulmar_reactor::accept` and `into_websocket`.
        let (mut cli_a, srv_a) = link(seed + 1, Plan::new());
        let (mut cli_b, srv_b) = link(seed + 2, Plan::new());

        let opts_a = accept_opts.clone();
        let task_a = tokio::spawn(async move {
          let (ws, _summary) = reactor_accept::<TokioRt, _>(srv_a, opts_a)
            .await
            .expect("reactor accept");
          ws
        });

        let opts_b = accept_opts;
        let task_b = tokio::spawn(async move {
          let mut conn = boxed_server(srv_b, &ServerOptions::new());
          let ex = conn
            .next_request()
            .await
            .expect("next_request")
            .expect("exchange");
          let (_req, resp) = ex.into_parts();
          let ws = resp.into_websocket(opts_b).await.expect("into_websocket");
          assert!(conn.next_request().await.expect("after switch").is_none());
          ws
        });

        cli_a.write_all(&req_bytes).await.unwrap();
        cli_a.flush().await.unwrap();
        cli_b.write_all(&req_bytes).await.unwrap();
        cli_b.flush().await.unwrap();

        let wire_a = read_http_head(&mut cli_a).await;
        let wire_b = read_http_head(&mut cli_b).await;
        assert_eq!(
          wire_a,
          wire_b,
          "101 response differed between fulmar_reactor::accept and into_websocket\n\
           reactor: {}\n\
           h1:      {}",
          String::from_utf8_lossy(&wire_a),
          String::from_utf8_lossy(&wire_b),
        );

        // 3. Complete the client handshake using the identical 101 to read `Negotiated`.
        tap_end.write_all(&wire_a).await.unwrap();
        tap_end.flush().await.unwrap();
        let (mut client_ws, connect_resp) = client_task.await.unwrap();
        let mut ws_a = task_a.await.unwrap();
        let mut ws_b = task_b.await.unwrap();

        // 4. Verify live `Negotiated` parity (including deflate state) on both servers.
        let client_can_compress = connect_resp
          .deflate()
          .is_some_and(|params| params.client_max_window_bits() == 15);
        let server_can_compress = connect_resp
          .deflate()
          .is_some_and(|params| params.server_max_window_bits() == 15);
        if client_can_compress {
          client_ws
            .send_text_compressed("hello-both-paths")
            .await
            .expect("client compressed send");
        } else {
          client_ws
            .send_text("hello-both-paths")
            .await
            .expect("client plain send");
        }

        let mut frame_buf = vec![0u8; 4096];
        let n = tap_end.read(&mut frame_buf).await.expect("read frame");
        assert!(n > 0);
        let frame_wire = &frame_buf[..n];

        cli_a.write_all(frame_wire).await.unwrap();
        cli_a.flush().await.unwrap();
        cli_b.write_all(frame_wire).await.unwrap();
        cli_b.flush().await.unwrap();

        match ws_a.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "hello-both-paths"),
          other => panic!("unexpected ws_a message: {other:?}"),
        }
        match ws_b.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "hello-both-paths"),
          other => panic!("unexpected ws_b message: {other:?}"),
        }

        if server_can_compress {
          ws_a
            .send_text_compressed("reply-deflate")
            .await
            .expect("ws_a compressed reply");
          ws_b
            .send_text_compressed("reply-deflate")
            .await
            .expect("ws_b compressed reply");
        } else {
          assert!(matches!(
            ws_a.send_text_compressed("no-deflate").await,
            Err(WsError::Encode(EncodeError::CompressionUnavailable))
          ));
          assert!(matches!(
            ws_b.send_text_compressed("no-deflate").await,
            Err(WsError::Encode(EncodeError::CompressionUnavailable))
          ));
        }
      });
      Ok(())
    })
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_answer_of_the_rfc() {
  // RFC 6455 §1.3 opening handshake vector.
  let (client, server) = link(41_001, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  caller
    .send(
      b"GET /chat HTTP/1.1\r\n\
        Host: server.example.com\r\n\
        Upgrade: websocket\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Origin: http://example.com\r\n\
        Sec-WebSocket-Protocol: chat, superchat\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();

  let ex = conn.next_request().await.unwrap().expect("exchange");
  let (_req, resp) = ex.into_parts();
  let mut server_ws = resp
    .into_websocket(AcceptOptions::new().with_supported_subprotocols(["chat"]))
    .await
    .expect("into_websocket");

  assert!(conn.next_request().await.unwrap().is_none());

  let ans = caller.answer(false).await.expect("101");
  assert_eq!(ans.status(), 101);
  let head_str = std::str::from_utf8(ans.head()).expect("ASCII 101 head");
  assert!(
    head_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
    "expected RFC 6455 §1.3 accept key in:\n{head_str}"
  );
  assert!(head_str.contains("Upgrade: websocket\r\n"));
  assert!(head_str.contains("Connection: Upgrade\r\n"));
  assert!(head_str.contains("Sec-WebSocket-Protocol: chat\r\n"));

  // Exchange one frame over the upgraded connection.
  let (client_end, leftover) = caller.into_parts();
  assert!(leftover.is_empty());
  let negotiated = Negotiated::with_subprotocol("chat").unwrap();
  let mut client_ws = WebSocket::<TokioRt, ClientRole, _>::after_handshake(
    client_end,
    &negotiated,
    &ClientOptions::new(),
  );
  let echo_task = tokio::spawn(async move {
    match server_ws.next().await {
      Some(Ok(Message::Text(t))) => {
        assert_eq!(t.as_str(), "rfc6455");
        server_ws.send_text("ok").await.unwrap();
      }
      other => panic!("unexpected server message: {other:?}"),
    }
    assert!(server_ws.next().await.is_none());
  });
  client_ws.send_text("rfc6455").await.unwrap();
  match client_ws.next().await {
    Some(Ok(Message::Text(t))) => assert_eq!(t.as_str(), "ok"),
    other => panic!("unexpected client message: {other:?}"),
  }
  client_ws.close(CloseCode::Normal, "bye").await.unwrap();
  echo_task.await.unwrap();

  // Also verify > 16 KiB extra response headers grow the encoding buffer on the second attempt.
  let (mut cli_big, srv_big) = link(41_002, Plan::new());
  let big_val = "x".repeat(5_000);
  let opts_big = AcceptOptions::new()
    .with_extra_header("x-pad-1", big_val.as_str())
    .with_extra_header("x-pad-2", big_val.as_str())
    .with_extra_header("x-pad-3", big_val.as_str())
    .with_extra_header("x-pad-4", big_val.as_str());
  let srv_task = tokio::spawn(async move {
    let mut conn = boxed_server(srv_big, &ServerOptions::new());
    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let _ws = resp.into_websocket(opts_big).await.expect(">16KiB 101");
    assert!(conn.next_request().await.unwrap().is_none());
  });
  cli_big
    .write_all(
      b"GET /big HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
  cli_big.flush().await.unwrap();
  let big_head = read_http_head(&mut cli_big).await;
  assert!(big_head.len() > 20_000);
  assert!(big_head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
  srv_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_refused_offer_can_be_answered() {
  struct RefusalCase {
    label: &'static str,
    raw: &'static [u8],
    expected_status: u16,
    expect_426_headers: bool,
    expect_hs_source: bool,
  }

  let cases = [
    RefusalCase {
      label: "version 8",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 8\r\n\r\n",
      expected_status: 426,
      expect_426_headers: true,
      expect_hs_source: true,
    },
    RefusalCase {
      label: "key of 23 letters",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
      expected_status: 400,
      expect_426_headers: false,
      expect_hs_source: true,
    },
    RefusalCase {
      label: "two keys",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
      expected_status: 400,
      expect_426_headers: false,
      expect_hs_source: true,
    },
    RefusalCase {
      label: "POST method",
      raw: b"POST /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
      expected_status: 400,
      expect_426_headers: false,
      expect_hs_source: true,
    },
    RefusalCase {
      label: "upgrade h2c",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
      expected_status: 400,
      expect_426_headers: false,
      expect_hs_source: true,
    },
    RefusalCase {
      label: "no offer at all",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected_status: 400,
      expect_426_headers: false,
      expect_hs_source: false,
    },
  ];

  for (idx, case) in cases.iter().enumerate() {
    let (client, server) = link(42_000 + idx as u64, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.send(case.raw).await.unwrap();

    let ex = conn.next_request().await.unwrap().expect("first exchange");
    let (_req, resp) = ex.into_parts();
    let err = resp
      .into_websocket(AcceptOptions::new())
      .await
      .expect_err(case.label);
    assert_eq!(
      err.error().kind(),
      ErrorKind::InvalidMessage,
      "{}",
      case.label
    );
    if case.expect_hs_source {
      let src = std::error::Error::source(&err)
        .expect("ServerHandshakeError source")
        .downcast_ref::<ServerHandshakeError>()
        .expect("downcast ServerHandshakeError");
      if case.expect_426_headers {
        assert_eq!(*src, ServerHandshakeError::UnsupportedVersion);
      }
    }

    let suggested = err.suggested_response();
    assert_eq!(
      suggested.status().code(),
      case.expected_status,
      "{}",
      case.label
    );
    if case.expect_426_headers {
      assert_eq!(
        suggested.fields().get("sec-websocket-version"),
        Some(b"13".as_slice())
      );
      assert_eq!(
        suggested.fields().get("upgrade"),
        Some(b"websocket".as_slice())
      );
      assert_eq!(
        suggested.fields().get("connection"),
        Some(b"upgrade".as_slice())
      );
    }

    let resp = err.into_responder().expect("responder returned");
    resp
      .respond(suggested)
      .await
      .expect("send suggested response");

    let first_ans = caller.answer(false).await.expect("first answer");
    assert_eq!(first_ans.status(), case.expected_status, "{}", case.label);
    let head_lower = String::from_utf8_lossy(first_ans.head()).to_ascii_lowercase();
    assert!(
      !head_lower.contains("connection: close"),
      "{}: refusal must keep connection open, got:\n{}",
      case.label,
      head_lower
    );
    if case.expect_426_headers {
      assert!(head_lower.contains("sec-websocket-version: 13\r\n"));
      assert!(head_lower.contains("upgrade: websocket\r\n"));
      assert!(head_lower.contains("connection: upgrade\r\n"));
    }

    // Same persistent connection serves the next HTTP request cleanly.
    caller
      .send(b"GET /after HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    let ex2 = conn
      .next_request()
      .await
      .unwrap()
      .expect("second exchange on same connection");
    assert_eq!(ex2.request().head().path(), "/after");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body("still-alive"))
      .await
      .unwrap();

    let second_ans = caller.answer(false).await.expect("second answer");
    assert_eq!(second_ans.status(), 200, "{}", case.label);
    assert_eq!(second_ans.body(), b"still-alive", "{}", case.label);
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // Unread GET body: core refuses and returns responder; after reading body, switch succeeds.
  {
    let (client, server) = link(42_100, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\nContent-Length: 4\r\n\r\nbody",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (req, resp) = ex.into_parts();
    let err = resp
      .into_websocket(AcceptOptions::new())
      .await
      .expect_err("unread body must be refused");
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err
      .into_responder()
      .expect("responder returned on unread body");

    let body = req.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"body");

    let _ws = resp
      .into_websocket(AcceptOptions::new())
      .await
      .expect("switch succeeds once body is read");
    assert_eq!(caller.answer(false).await.expect("101").status(), 101);
    assert!(conn.next_request().await.unwrap().is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn the_application_says_no() {
  let (client, server) = link(43_001, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  caller
    .send(
      b"GET /ws HTTP/1.1\r\nHost: example.com\r\nOrigin: https://untrusted.example\r\n\
        Upgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();

  let ex = conn.next_request().await.unwrap().expect("offer exchange");
  assert_eq!(
    ex.request().head().fields().get("origin"),
    Some(b"https://untrusted.example".as_slice())
  );
  let (_req, resp) = ex.into_parts();
  resp
    .respond(Response::new(StatusCode::FORBIDDEN).with_body("origin denied"))
    .await
    .unwrap();

  let denied = caller.answer(false).await.expect("403");
  assert_eq!(denied.status(), 403);
  assert_eq!(denied.body(), b"origin denied");

  // Same connection keeps going for ordinary HTTP requests.
  caller
    .send(b"GET /health HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  let ex2 = conn.next_request().await.unwrap().expect("second exchange");
  assert_eq!(ex2.request().head().path(), "/health");
  let (_req2, resp2) = ex2.into_parts();
  resp2
    .respond(Response::new(StatusCode::OK).with_body("healthy"))
    .await
    .unwrap();

  let ok = caller.answer(false).await.expect("200");
  assert_eq!(ok.status(), 200);
  assert_eq!(ok.body(), b"healthy");
  assert!(conn.next_request().await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn options_that_do_not_fit() {
  // 1. Managed collision (`sec-websocket-accept`): nothing goes out, suggested_response is 500.
  {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let (client, server) = link(44_001, Plan::new());
    let mut caller = Caller::new(client);
    let stream = NetStream::boxed(
      RecordingWriteEnd::new(server, Arc::clone(&writes)),
      ConnectInfo::new(None),
    );
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());

    caller
      .send(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let bad_opts = AcceptOptions::new().with_extra_header("sec-websocket-accept", "forged");
    let err = resp
      .into_websocket(bad_opts)
      .await
      .expect_err("colliding extra header must fail");

    assert!(
      writes.lock().unwrap().is_empty(),
      "nothing may be written on a failed handshake step"
    );
    let suggested = err.suggested_response();
    assert_eq!(suggested.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let resp = err.into_responder().expect("responder returned");
    resp.respond(suggested).await.unwrap();
    let ans = caller.answer(false).await.expect("500");
    assert_eq!(ans.status(), 500);
  }

  // 2. Owed `100-continue` + forbidden `content-length` on 101: even though `encode_response`
  //    writes the 100 into its scratch buffer before `h1-proto` rejects `content-length`, zero
  //    bytes leave the server and the request can still be answered 500 cleanly.
  {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let (client, server) = link(44_002, Plan::new());
    let mut caller = Caller::new(client);
    let stream = NetStream::boxed(
      RecordingWriteEnd::new(server, Arc::clone(&writes)),
      ConnectInfo::new(None),
    );
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());

    caller
      .send(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nExpect: 100-continue\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let bad_opts = AcceptOptions::new().with_extra_header("content-length", "0");
    let err = resp
      .into_websocket(bad_opts)
      .await
      .expect_err("content-length on 101 must fail");

    assert!(
      writes.lock().unwrap().is_empty(),
      "owed 100 written into scratch must not go out when 101 fails"
    );
    let suggested = err.suggested_response();
    assert_eq!(suggested.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let resp = err.into_responder().expect("responder returned");
    resp.respond(suggested).await.unwrap();
    let ans = caller.answer(false).await.expect("500 without prior 100");
    assert_eq!(ans.status(), 500);
  }
}

#[tokio::test(start_paused = true)]
async fn a_100_is_owed() {
  let writes = Arc::new(Mutex::new(Vec::new()));
  let (client, server) = link(45_001, Plan::new());
  let mut caller = Caller::new(client);
  let stream = NetStream::boxed(
    RecordingWriteEnd::new(server, Arc::clone(&writes)),
    ConnectInfo::new(None),
  );
  let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());

  caller
    .send(
      b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nExpect: 100-continue\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();

  let ex = conn.next_request().await.unwrap().expect("exchange");
  let (_req, resp) = ex.into_parts();
  let mut server_ws = resp
    .into_websocket(AcceptOptions::new())
    .await
    .expect("100 + 101 switch");
  assert!(conn.next_request().await.unwrap().is_none());

  {
    let recorded = writes.lock().unwrap();
    assert_eq!(
      recorded.len(),
      1,
      "100 Continue and 101 Switching Protocols must leave in one write, got {} writes",
      recorded.len()
    );
    let wire = std::str::from_utf8(&recorded[0]).expect("ASCII 100+101");
    assert!(
      wire.starts_with("HTTP/1.1 100 \r\n\r\nHTTP/1.1 101 Switching Protocols\r\n"),
      "expected 100 followed immediately by 101 in one write, got:\n{wire}"
    );
  }

  let a100 = caller.answer(false).await.expect("100");
  assert_eq!(a100.status(), 100);
  let a101 = caller.answer(false).await.expect("101");
  assert_eq!(a101.status(), 101);

  let (client_end, leftover) = caller.into_parts();
  assert!(leftover.is_empty());
  let mut client_ws = WebSocket::<TokioRt, ClientRole, _>::after_handshake(
    client_end,
    &Negotiated::none(),
    &ClientOptions::new(),
  );
  let srv_task = tokio::spawn(async move {
    match server_ws.next().await {
      Some(Ok(Message::Text(t))) => {
        assert_eq!(t.as_str(), "after-100");
        server_ws.send_text("ack").await.unwrap();
      }
      other => panic!("unexpected server message: {other:?}"),
    }
    assert!(server_ws.next().await.is_none());
  });
  client_ws.send_text("after-100").await.unwrap();
  match client_ws.next().await {
    Some(Ok(Message::Text(t))) => assert_eq!(t.as_str(), "ack"),
    other => panic!("unexpected client message: {other:?}"),
  }
  client_ws.close(CloseCode::Normal, "done").await.unwrap();
  srv_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn dropped_at_every_pending() {
  let valid_req = b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";

  // 1. Dropped before the 101 is queued (0 polls) -> 500 + clean close.
  {
    let (client, server) = link(46_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller.send(valid_req).await.unwrap();

    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    {
      let fut = resp.into_websocket(AcceptOptions::new());
      drop(fut);
    }

    let loop_task = tokio::spawn(async move {
      assert!(conn.next_request().await.unwrap().is_none());
    });
    assert_eq!(caller.answer(false).await.expect("500").status(), 500);
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    loop_task.await.unwrap();
  }

  // 2. Dropped after the 101 is queued (pending on tiny 8-byte buffer) -> socket closes.
  {
    let (client, server) = link(46_002, Plan::new().with_buffer(8));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let (send_res, req_res) = tokio::join!(caller.send(valid_req), conn.next_request());
    send_res.unwrap();
    let ex = req_res.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    {
      let fut = pin!(resp.into_websocket(AcceptOptions::new()));
      assert!(
        poll_n_times(fut, 1).await.is_err(),
        "into_websocket must park while 101 waits on 8-byte buffer"
      );
    }
    assert!(conn.next_request().await.unwrap().is_none());
    assert!(caller.answer(false).await.is_none());
  }

  // 3. Transport resets after 101 is queued -> error has no responder (`into_responder().is_none()`).
  {
    let (client, server) = link(
      46_003,
      Plan::new().with_buffer(8).with_reset(Side::Right, 10),
    );
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let (send_res, req_res) = tokio::join!(caller.send(valid_req), conn.next_request());
    send_res.unwrap();
    let ex = req_res.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let srv_task = tokio::spawn(async move {
      let err = resp
        .into_websocket(AcceptOptions::new())
        .await
        .expect_err("reset mid-101 must fail");
      assert!(
        err.into_responder().is_none(),
        "no responder may come back once the connection failed after switching"
      );
    });
    let _ = caller.answer(false).await;
    srv_task.await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
  }
}

/// RFC 6455 §4.2.1 & §4.2.2: `Responder::into_websocket` refuses malformed
/// extension lists, duplicate subprotocol offers, duplicate `Origin`, and
/// non-`websocket` `Upgrade` tokens while keeping the HTTP/1.1 connection
/// usable, and omits `Sec-WebSocket-Protocol` from `101` when no offered
/// subprotocol is selected.
#[tokio::test(start_paused = true)]
async fn rfc6455_s4_2_into_websocket_refusals_and_subprotocol_omission() {
  struct Case {
    label: &'static str,
    raw: &'static [u8],
    expected_err: ServerHandshakeError,
  }

  let cases = [
    Case {
      label: "malformed Sec-WebSocket-Extensions",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate;;x\r\n\r\n",
      expected_err: ServerHandshakeError::MalformedExtensions,
    },
    Case {
      label: "duplicate Sec-WebSocket-Protocol offer",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, chat\r\n\r\n",
      expected_err: ServerHandshakeError::MalformedSubprotocols,
    },
    Case {
      label: "duplicate Origin",
      raw: concat!(
        "GET /ws HTTP/1.1\r\n",
        "Host: example.com\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
        "Origin: https://a.example\r\n",
        "Origin: https://b.example\r\n\r\n",
      )
      .as_bytes(),
      expected_err: ServerHandshakeError::DuplicateHeader,
    },
    Case {
      label: "non-websocket Upgrade token",
      raw: b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket/13\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
      expected_err: ServerHandshakeError::NotAnUpgrade,
    },
  ];

  for (idx, case) in cases.iter().enumerate() {
    let (client, server) = link(47_000 + idx as u64, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.send(case.raw).await.unwrap();
    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let err = resp
      .into_websocket(AcceptOptions::new())
      .await
      .expect_err(case.label);
    assert_eq!(
      err.error().kind(),
      ErrorKind::InvalidMessage,
      "{}",
      case.label
    );
    let src = std::error::Error::source(&err)
      .expect("ServerHandshakeError source")
      .downcast_ref::<ServerHandshakeError>()
      .expect("downcast ServerHandshakeError");
    assert_eq!(*src, case.expected_err, "{}", case.label);

    let suggested = err.suggested_response();
    assert_eq!(suggested.status().code(), 400, "{}", case.label);
    let resp = err.into_responder().expect("responder returned");
    resp.respond(suggested).await.expect("send 400");
    let ans = caller.answer(false).await.expect("400 answer");
    assert_eq!(ans.status(), 400, "{}", case.label);

    // Persistent HTTP/1.1 connection continues serving requests.
    caller
      .send(b"GET /ok HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    let ex2 = conn.next_request().await.unwrap().expect("second exchange");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    let ans2 = caller.answer(false).await.expect("200 answer");
    assert_eq!(ans2.status(), 200, "{}", case.label);
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // RFC 6455 §4.2.2 item 5: when the server supports none of the client's
  // offered subprotocols, 101 omits Sec-WebSocket-Protocol.
  {
    let (mut client, server) = link(47_100, Plan::new());
    let mut conn = boxed_server(server, &ServerOptions::new());
    let req = b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
      Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
      Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: alpha, beta\r\n\r\n";

    let srv_task = tokio::spawn(async move {
      let ex = conn.next_request().await.unwrap().expect("exchange");
      let (_req, resp) = ex.into_parts();
      let opts = AcceptOptions::new().with_supported_subprotocols(["gamma"]);
      let ws = resp
        .into_websocket(opts)
        .await
        .expect("upgrade without matching subprotocol must succeed");
      drop(ws);
    });

    client.write_all(req).await.unwrap();
    client.flush().await.unwrap();
    let head = read_http_head(&mut client).await;
    let head_lower = String::from_utf8(head).unwrap().to_ascii_lowercase();
    assert!(
      head_lower.starts_with("http/1.1 101 switching protocols\r\n"),
      "expected 101 response, got:\n{head_lower}"
    );
    assert!(
      !head_lower.contains("sec-websocket-protocol"),
      "101 must omit Sec-WebSocket-Protocol when none is selected:\n{head_lower}"
    );
    srv_task.await.unwrap();
  }
}
