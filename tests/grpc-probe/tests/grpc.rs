//! Integration and property tests proving `fulmar-h2` supports every gRPC workload over
//! `http-sim` on `tokio`'s paused clock.

#![forbid(unsafe_code)]

use fulmar_h2::{
  ClientConnection, H2, KeepAlive, Never, Options, Reason, ServerConnection, tcp_options,
};
use fulmar_net::{
  ClientPool, ConnectInfo, DialOptions, Dialer, Established, Lease, NetStream, Protocol,
};
use fulmar_proto::{
  Body, BodyLength, BodyParts, Closed, Error, ErrorKind, Fields, Origin, Phase, Request, Response,
  RetryClass, StatusCode, Timeouts, Version, Wait,
  pool::{PoolLimits, Shared, Want},
};
use futures_util::{AsyncRead, AsyncWrite};
use grpc_probe::{
  base64,
  framing::{FrameDecoder, MessageReader, ReadError, encode_message, encode_message_bytes},
  proto::{
    EchoStatus, Payload, ResponseParameters, SimpleRequest, SimpleResponse,
    StreamingOutputCallRequest, StreamingOutputCallResponse,
  },
  server::{handle_exchange, serve_connection},
  status::{GrpcStatus, OK, PERMISSION_DENIED, UNKNOWN, append_status, extract_status},
};
use http_sim::{End, Plan, link};
use proptest::prelude::*;
use std::{
  future::{Future, poll_fn},
  io,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context, Poll},
  time::Duration,
};
use tokio::{sync::Notify, time::Instant as TokioInstant};

type TokioNet = agnostic_net::tokio::Net;
type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;
type TokioTcp = agnostic_net::tokio::TcpStream;

// =========================================================================
// Helpers
// =========================================================================

fn grpc_req(uri: &str, body: Body) -> Request {
  Request::post(uri)
    .expect("valid uri")
    .with_field("content-type", "application/grpc")
    .expect("content-type")
    .with_field("te", "trailers")
    .expect("te")
    .with_max_body(None)
    .with_body(body)
}

fn grpc_head() -> Response<()> {
  Response::new(StatusCode::OK)
    .with_field("content-type", "application/grpc")
    .expect("content-type")
    .map_body(|_| ())
}

fn status_trailers(status: &GrpcStatus) -> Fields {
  let mut fields = Fields::new();
  append_status(&mut fields, status).expect("append status");
  fields
}

/// Raw HTTP/2 frame header parsed from a wire trace.
#[derive(Debug, Clone, Copy)]
struct WireFrame {
  frame_type: u8,
  flags: u8,
  stream_id: u32,
  payload_len: usize,
}

fn parse_server_wire_frames(bytes: &[u8]) -> Vec<WireFrame> {
  let mut frames = Vec::new();
  let mut pos = 0usize;
  while pos + 9 <= bytes.len() {
    let payload_len =
      ((bytes[pos] as usize) << 16) | ((bytes[pos + 1] as usize) << 8) | (bytes[pos + 2] as usize);
    let frame_type = bytes[pos + 3];
    let flags = bytes[pos + 4];
    let stream_id = u32::from_be_bytes([
      bytes[pos + 5] & 0x7F,
      bytes[pos + 6],
      bytes[pos + 7],
      bytes[pos + 8],
    ]);
    pos += 9;
    if pos + payload_len > bytes.len() {
      break;
    }
    frames.push(WireFrame {
      frame_type,
      flags,
      stream_id,
      payload_len,
    });
    pos += payload_len;
  }
  frames
}

/// Wraps an `http_sim::End` so flipping `blackhole` silently drops outbound writes and stalls
/// inbound reads forever, modeling a silently severed network link.
struct BlackHoleEnd {
  inner: End,
  blackhole: Arc<AtomicBool>,
}

impl AsyncRead for BlackHoleEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    if self.blackhole.load(Ordering::SeqCst) {
      return Poll::Pending;
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for BlackHoleEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if self.blackhole.load(Ordering::SeqCst) {
      return Poll::Ready(Ok(buf.len()));
    }
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if self.blackhole.load(Ordering::SeqCst) {
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if self.blackhole.load(Ordering::SeqCst) {
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

fn spawn_pair(
  seed: u64,
  client_opts: &Options,
  server_opts: &Options,
) -> (
  ClientConnection,
  tokio::task::JoinHandle<Result<(), Error>>,
  ServerConnection<TokioNet>,
) {
  let (c_end, s_end) = link(seed, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, client_opts).expect("client");
  let srv = ServerConnection::<TokioNet>::new(s_stream, server_opts).expect("server");
  let drv_task = tokio::spawn(driver);
  (conn, drv_task, srv)
}

// =========================================================================
// 1. a_reader_that_pauses_for_forty_seconds
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_reader_that_pauses_for_forty_seconds() {
  const MSG_SIZE: usize = 64 * 1024;
  const MSG_COUNT: usize = 320; // 20 MiB > every window
  let chunk_frame = encode_message_bytes(&vec![0x42u8; MSG_SIZE]).expect("frame");

  // Half 1: server sends 20 MiB, client reads 1 message, pauses 40 s, reads on.
  for write_limit_off in [true, false] {
    let (conn, drv_task, mut srv) = spawn_pair(101, &Options::client(), &Options::server());
    let frame = chunk_frame.clone();
    let srv_task = tokio::spawn(async move {
      if let Ok(Some(mut ex)) = srv.next_request().await {
        if write_limit_off {
          ex.set_limit_for(Wait::Write, None);
        }
        ex.set_limit_for(Wait::Body, None);
        ex.set_max_body(None);
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let mut req_body = req.into_body();
          while req_body.data().await.is_some() {}
          let Ok(mut writer) = responder.start(grpc_head(), BodyLength::Unknown).await else {
            return;
          };
          for _ in 0..MSG_COUNT {
            if writer.send(frame.clone()).await.is_err() {
              return;
            }
          }
          let trailers = status_trailers(&GrpcStatus::ok());
          let _ = writer.finish(Some(&trailers)).await;
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/StreamingOutputCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    )
    .with_limit_for(Wait::Body, None);
    let resp = conn.send_request(req).await.expect("response head");
    let (head, mut body, _) = resp.into_parts();
    let mut reader = MessageReader::new(&mut body);

    // Read the first message, then pause for 40 s (longer than the 30 s Wait::Write default).
    let first = reader
      .next_message()
      .await
      .expect("first message")
      .expect("some first");
    assert_eq!(first.len(), MSG_SIZE);

    tokio::time::sleep(Duration::from_secs(40)).await;

    if write_limit_off {
      let mut received = 1usize;
      while let Some(msg) = reader.next_message().await.expect("next message") {
        assert_eq!(msg.len(), MSG_SIZE);
        received += 1;
      }
      assert_eq!(received, MSG_COUNT);
      let trailers = body.trailers();
      let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
      assert_eq!(st.code, OK);
    } else {
      let mut saw_cancel = false;
      loop {
        match reader.next_message().await {
          Ok(Some(_)) => {}
          Ok(None) => panic!("expected CANCEL reset after 30 s with a shut window"),
          Err(ReadError::Transport(err)) => {
            assert_eq!(err.kind(), ErrorKind::Reset);
            assert_eq!(err.code(), Some(u64::from(Reason::Cancel.code())));
            saw_cancel = true;
            break;
          }
          Err(ReadError::Frame(msg)) => panic!("unexpected frame error: {msg}"),
        }
      }
      assert!(saw_cancel);
    }

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    let _ = srv_task.await;
  }

  // Half 2: client sends 20 MiB, server reads 1 message, pauses 40 s, reads on.
  for write_limit_off in [true, false] {
    let (conn, drv_task, mut srv) = spawn_pair(102, &Options::client(), &Options::server());
    let server_res = Arc::new(Mutex::new(None::<Result<usize, Error>>));
    let server_res_bg = Arc::clone(&server_res);
    let server_done = Arc::new(Notify::new());
    let server_done_bg = Arc::clone(&server_done);
    let srv_task = tokio::spawn(async move {
      if let Ok(Some(mut ex)) = srv.next_request().await {
        ex.set_max_body(None);
        ex.set_limit_for(Wait::Body, None);
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let mut req_body = req.into_body();
          let mut reader = MessageReader::new(&mut req_body);
          let first = reader
            .next_message()
            .await
            .expect("first upload msg")
            .expect("some upload msg");
          assert_eq!(first.len(), MSG_SIZE);

          tokio::time::sleep(Duration::from_secs(40)).await;

          let mut count = 1usize;
          loop {
            match reader.next_message().await {
              Ok(Some(msg)) => {
                assert_eq!(msg.len(), MSG_SIZE);
                count += 1;
              }
              Ok(None) => {
                *server_res_bg.lock().unwrap() = Some(Ok(count));
                server_done_bg.notify_one();
                let resp = Response::new(StatusCode::OK)
                  .with_field("content-type", "application/grpc")
                  .expect("ct")
                  .with_body(Body::full_with_trailers(
                    encode_message_bytes(&[]).expect("empty"),
                    status_trailers(&GrpcStatus::ok()),
                  ));
                let _ = responder.respond(resp).await;
                break;
              }
              Err(ReadError::Transport(err)) => {
                *server_res_bg.lock().unwrap() = Some(Err(err));
                server_done_bg.notify_one();
                break;
              }
              Err(ReadError::Frame(msg)) => panic!("unexpected upload frame error: {msg}"),
            }
          }
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let (mut tx, req_body) = Body::channel(64 * 1024);
    let mut req = grpc_req(
      "http://sim.test/grpc.testing.TestService/StreamingInputCall",
      req_body,
    )
    .with_limit_for(Wait::ResponseHead, None)
    .with_limit_for(Wait::Body, None);
    if write_limit_off {
      req = req.with_limit_for(Wait::Write, None);
    }

    let frame = chunk_frame.clone();
    let send_task = tokio::spawn(async move {
      for _ in 0..MSG_COUNT {
        if tx.send(frame.clone()).await.is_err() {
          return false;
        }
      }
      tx.finish(None);
      true
    });

    let resp_res = conn.send_request(req).await;
    let sent_all = send_task.await.expect("send task");

    if write_limit_off {
      assert!(sent_all);
      let resp = resp_res.expect("upload response");
      let (head, mut body, _) = resp.into_parts();
      let mut reader = MessageReader::new(&mut body);
      let _ = reader.next_message().await.expect("resp msg");
      let _ = reader.next_message().await.expect("resp eof");
      let trailers = body.trailers();
      let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
      assert_eq!(st.code, OK);
      let srv_count = server_res
        .lock()
        .unwrap()
        .take()
        .expect("server result")
        .expect("server ok");
      assert_eq!(srv_count, MSG_COUNT);
    } else {
      let err = resp_res.expect_err("client write timeout");
      assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
      // Wait for server handler to finish its 40 s pause and observe the CANCEL reset.
      tokio::time::timeout(Duration::from_secs(60), server_done.notified())
        .await
        .expect("server handler must finish");
      let srv_err = server_res
        .lock()
        .unwrap()
        .take()
        .expect("server result")
        .expect_err("server must see CANCEL reset");
      assert_eq!(srv_err.kind(), ErrorKind::Reset);
      assert_eq!(srv_err.code(), Some(u64::from(Reason::Cancel.code())));
    }

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    let _ = srv_task.await;
  }
}

// =========================================================================
// 2. two_hours_of_silence
// =========================================================================

#[tokio::test(start_paused = true)]
async fn two_hours_of_silence() {
  let ka = Some(KeepAlive::new(Duration::from_secs(60)).with_timeout(Duration::from_secs(20)));
  let combos = [
    ("none", None, None),
    ("client_only", ka, None),
    ("server_only", None, ka),
    ("both", ka, ka),
  ];

  // Live link: 2 hours of silence with Wait::Body off survives under all 4 keepalive modes.
  for (label, client_ka, server_ka) in combos {
    let client_opts = Options::client().with_keep_alive(client_ka);
    let server_opts = Options::server().with_keep_alive(server_ka);
    let (conn, drv_task, mut srv) = spawn_pair(201, &client_opts, &server_opts);

    let srv_task = tokio::spawn(async move {
      if let Ok(Some(mut ex)) = srv.next_request().await {
        ex.set_limit_for(Wait::Body, None);
        ex.set_limit_for(Wait::Write, None);
        ex.set_max_body(None);
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let mut writer = responder
            .start(grpc_head(), BodyLength::Unknown)
            .await
            .expect("start");
          let mut req_body = req.into_body();
          let mut reader = MessageReader::new(&mut req_body);
          while let Some(msg) = reader.next_message().await.expect("server read") {
            let framed = encode_message_bytes(&msg).expect("frame");
            writer.send(framed).await.expect("server send");
          }
          let trailers = status_trailers(&GrpcStatus::ok());
          writer.finish(Some(&trailers)).await.expect("finish");
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let (mut tx, req_body) = Body::channel(64 * 1024);
    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/FullDuplexCall",
      req_body,
    )
    .with_limit_for(Wait::Body, None)
    .with_limit_for(Wait::Write, None)
    .with_limit_for(Wait::ResponseHead, None);

    let resp = conn.send_request(req).await.expect("bidi head");
    let (head, mut body, _) = resp.into_parts();
    let mut reader = MessageReader::new(&mut body);

    tokio::time::sleep(Duration::from_secs(2 * 3600)).await;

    let payload = b"still alive after two hours";
    tx.send(encode_message_bytes(payload).expect("frame"))
      .await
      .unwrap_or_else(|_| panic!("{label}: sender closed after 2 h"));
    let echoed = reader
      .next_message()
      .await
      .unwrap_or_else(|err| panic!("{label}: read failed after 2 h: {err}"))
      .expect("echoed message");
    assert_eq!(echoed, payload, "{label}");
    tx.finish(None);
    assert!(reader.next_message().await.expect("eof").is_none());
    let trailers = body.trailers();
    let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
    assert_eq!(st.code, OK, "{label}");

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    let _ = srv_task.await;
  }

  // Dead link in between: keepalive finds out; without keepalive nobody does.
  for with_ka in [true, false] {
    let mode_ka = if with_ka { ka } else { None };
    let client_opts = Options::client().with_keep_alive(mode_ka);
    let server_opts = Options::server().with_keep_alive(mode_ka);
    let (c_raw, s_raw) = link(202, Plan::new());
    let dead = Arc::new(AtomicBool::new(false));
    let c_end = BlackHoleEnd {
      inner: c_raw,
      blackhole: Arc::clone(&dead),
    };
    let s_end = BlackHoleEnd {
      inner: s_raw,
      blackhole: Arc::clone(&dead),
    };
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &client_opts).expect("client");
    let mut srv = ServerConnection::<TokioNet>::new(s_stream, &server_opts).expect("server");
    let drv_task = tokio::spawn(driver);

    let srv_handler_err = Arc::new(Mutex::new(None::<ErrorKind>));
    let srv_handler_err_bg = Arc::clone(&srv_handler_err);
    let srv_task = tokio::spawn(async move {
      if let Ok(Some(mut ex)) = srv.next_request().await {
        ex.set_limit_for(Wait::Body, None);
        ex.set_limit_for(Wait::Write, None);
        ex.set_max_body(None);
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let Ok(_writer) = responder.start(grpc_head(), BodyLength::Unknown).await else {
            return;
          };
          let mut req_body = req.into_body();
          let mut reader = MessageReader::new(&mut req_body);
          if let Err(ReadError::Transport(err)) = reader.next_message().await {
            *srv_handler_err_bg.lock().unwrap() = Some(err.kind());
          }
        });
      }
      let _ = srv.next_request().await;
    });

    let (_tx, req_body) = Body::channel(64 * 1024);
    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/FullDuplexCall",
      req_body,
    )
    .with_limit_for(Wait::Body, None)
    .with_limit_for(Wait::Write, None)
    .with_limit_for(Wait::ResponseHead, None);
    let resp = conn.send_request(req).await.expect("dead-link head");
    let (_head, mut body, _) = resp.into_parts();
    let mut reader = MessageReader::new(&mut body);

    // Cut the link silently.
    dead.store(true, Ordering::SeqCst);

    if with_ka {
      let res = tokio::time::timeout(Duration::from_secs(300), reader.next_message())
        .await
        .expect("keepalive must detect dead link well within 300 s");
      match res {
        Err(ReadError::Transport(err)) => {
          assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
        }
        other => panic!("expected Timeout(KeepAlive), got {other:?}"),
      }
      // Give the server side a moment to hit its matching keepalive timeout too.
      tokio::time::sleep(Duration::from_secs(10)).await;
      assert_eq!(
        *srv_handler_err.lock().unwrap(),
        Some(ErrorKind::Timeout(Phase::KeepAlive))
      );
    } else {
      let res = tokio::time::timeout(Duration::from_secs(2 * 3600), reader.next_message()).await;
      assert!(
        res.is_err(),
        "without keepalive nobody should notice a silently dead link"
      );
      assert!(srv_handler_err.lock().unwrap().is_none());
    }

    drv_task.abort();
    srv_task.abort();
  }
}

// =========================================================================
// 3. a_call_without_an_end
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_call_without_an_end() {
  const MSG_SIZE: usize = 16 * 1024;
  const MSG_COUNT: usize = 16_384; // 16,384 * 16 KiB = 256 MiB
  let client_opts = Options::client();
  let server_opts = Options::server();
  let client_conn_win = u64::from(client_opts.connection_window());
  let server_conn_win = u64::from(server_opts.connection_window());

  let (conn, drv_task, mut srv) = spawn_pair(301, &client_opts, &server_opts);
  let server_unread_max = Arc::new(AtomicU64::new(0));
  let server_unread_max_bg = Arc::clone(&server_unread_max);
  let frame = encode_message_bytes(&vec![0x5Au8; MSG_SIZE]).expect("16 KiB frame");
  let frame_srv = frame.clone();

  let srv_task = tokio::spawn(async move {
    let mut handler_task = None;
    loop {
      let next = poll_fn(|cx| {
        let poll = srv.poll_next_request(cx);
        let unread = srv.stats().unread();
        server_unread_max_bg.fetch_max(unread, Ordering::Relaxed);
        poll
      })
      .await;
      match next {
        Ok(Some(mut ex)) => {
          ex.set_max_body(None);
          ex.set_limit_for(Wait::Body, None);
          ex.set_limit_for(Wait::Write, None);
          let f = frame_srv.clone();
          let unread_ref = Arc::clone(&server_unread_max_bg);
          handler_task = Some(tokio::spawn(async move {
            let (req, responder) = ex.into_parts();
            let mut writer = responder
              .start(grpc_head(), BodyLength::Unknown)
              .await
              .expect("start");
            let mut req_body = req.into_body();
            let mut reader = MessageReader::new(&mut req_body);
            let mut got_up = 0usize;
            while let Some(msg) = reader.next_message().await.expect("server read") {
              assert_eq!(msg.len(), MSG_SIZE);
              let seen = unread_ref.load(Ordering::Relaxed);
              assert!(
                seen <= server_conn_win,
                "server unread {seen} exceeded connection_window {server_conn_win}"
              );
              got_up += 1;
            }
            assert_eq!(got_up, MSG_COUNT);
            for _ in 0..MSG_COUNT {
              writer.send(f.clone()).await.expect("server send");
            }
            let trailers = status_trailers(&GrpcStatus::ok());
            writer.finish(Some(&trailers)).await.expect("server finish");
          }));
        }
        Ok(None) | Err(_) => break,
      }
    }
    if let Some(h) = handler_task {
      h.await.expect("handler join");
    }
  });

  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_req(
    "http://sim.test/grpc.testing.TestService/FullDuplexCall",
    req_body,
  )
  .with_limit_for(Wait::Body, None)
  .with_limit_for(Wait::Write, None)
  .with_limit_for(Wait::ResponseHead, None);

  let resp = conn.send_request(req).await.expect("head");
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);

  for _ in 0..MSG_COUNT {
    tx.send(frame.clone()).await.expect("client send");
  }
  tx.finish(None);

  let mut got_down = 0usize;
  while let Some(msg) = reader.next_message().await.expect("client read") {
    assert_eq!(msg.len(), MSG_SIZE);
    let unread = conn.stats().unread();
    assert!(
      unread <= client_conn_win,
      "client unread {unread} exceeded connection_window {client_conn_win}"
    );
    got_down += 1;
  }
  assert_eq!(got_down, MSG_COUNT);
  let trailers = body.trailers();
  let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
  assert_eq!(st.code, OK);

  assert!(
    server_unread_max.load(Ordering::Relaxed) <= server_conn_win,
    "server peak unread exceeded connection_window"
  );

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 4. a_client_that_sends_and_never_reads
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_and_never_reads() {
  const COUNT: u32 = 100_000;
  let (conn, drv_task, mut srv) = spawn_pair(401, &Options::client(), &Options::server());
  let received_count = Arc::new(AtomicUsize::new(0));
  let received_bg = Arc::clone(&received_count);

  let srv_task = tokio::spawn(async move {
    if let Ok(Some(mut ex)) = srv.next_request().await {
      ex.set_max_body(None);
      ex.set_limit_for(Wait::Body, None);
      ex.set_limit_for(Wait::Write, None);
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        // Send response head + an unread body chunk right away so the response body lies unread
        // on the client while the client streams 100,000 messages.
        let mut writer = responder
          .start(grpc_head(), BodyLength::Unknown)
          .await
          .expect("start");
        let answer_msg = encode_message_bytes(&vec![0x77u8; 1024]).expect("answer");
        writer.send(answer_msg).await.expect("send unread answer");

        let mut req_body = req.into_body();
        let mut reader = MessageReader::new(&mut req_body);
        let mut expected = 0u32;
        while let Some(msg) = reader.next_message().await.expect("server read") {
          assert_eq!(msg.as_slice(), &expected.to_be_bytes());
          expected += 1;
        }
        received_bg.store(expected as usize, Ordering::SeqCst);
        let trailers = status_trailers(&GrpcStatus::ok());
        writer.finish(Some(&trailers)).await.expect("finish");
      });
    }
    while let Ok(Some(_)) = srv.next_request().await {}
  });

  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_req(
    "http://sim.test/grpc.testing.TestService/FullDuplexCall",
    req_body,
  )
  .with_limit_for(Wait::Body, None)
  .with_limit_for(Wait::Write, None)
  .with_limit_for(Wait::ResponseHead, None);

  let resp = conn.send_request(req).await.expect("response head");

  // Do NOT touch `resp`'s body while pushing all 100,000 messages through `Body::channel`.
  for seq in 0..COUNT {
    let framed = encode_message_bytes(&seq.to_be_bytes()).expect("frame");
    tx.send(framed).await.expect("send message");
  }
  tx.finish(None);

  // Now drain the response that lay there the whole time.
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let answer = reader
    .next_message()
    .await
    .expect("read answer")
    .expect("answer message");
  assert_eq!(answer.len(), 1024);
  assert!(reader.next_message().await.expect("eof").is_none());
  let trailers = body.trailers();
  let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
  assert_eq!(st.code, OK);
  assert_eq!(received_count.load(Ordering::SeqCst), COUNT as usize);

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 5. a_message_larger_than_every_window
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_message_larger_than_every_window() {
  const BIG: usize = 32 * 1024 * 1024; // 32 MiB > every window
  let mut payload = vec![0x3Cu8; BIG];
  payload[0] = 0xAA;
  payload[BIG / 2] = 0x55;
  payload[BIG - 1] = 0xEE;
  let framed = encode_message_bytes(&payload).expect("32 MiB frame");

  let (conn, drv_task, mut srv) = spawn_pair(501, &Options::client(), &Options::server());
  let srv_task = tokio::spawn(async move {
    if let Ok(Some(mut ex)) = srv.next_request().await {
      ex.set_max_body(None);
      ex.set_limit_for(Wait::Body, None);
      ex.set_limit_for(Wait::Write, None);
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let mut req_body = req.into_body();
        let mut reader = MessageReader::with_limit(&mut req_body, BIG + 1024);
        let msg = reader
          .next_message()
          .await
          .expect("server read 32 MiB")
          .expect("some 32 MiB");
        assert_eq!(msg.len(), BIG);
        assert_eq!(msg[0], 0xAA);
        assert_eq!(msg[BIG / 2], 0x55);
        assert_eq!(msg[BIG - 1], 0xEE);
        assert!(reader.next_message().await.expect("req eof").is_none());

        let resp_framed = encode_message_bytes(&msg).expect("echo 32 MiB");
        let resp = Response::new(StatusCode::OK)
          .with_field("content-type", "application/grpc")
          .expect("ct")
          .with_body(Body::full_with_trailers(
            resp_framed,
            status_trailers(&GrpcStatus::ok()),
          ));
        responder.respond(resp).await.expect("respond 32 MiB");
      });
    }
    while let Ok(Some(_)) = srv.next_request().await {}
  });

  let req = grpc_req(
    "http://sim.test/grpc.testing.TestService/UnaryCall",
    Body::full(framed),
  )
  .with_limit_for(Wait::Body, None)
  .with_limit_for(Wait::Write, None)
  .with_limit_for(Wait::ResponseHead, None);

  let resp = conn.send_request(req).await.expect("32 MiB response");
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::with_limit(&mut body, BIG + 1024);
  let echoed = reader
    .next_message()
    .await
    .expect("client read 32 MiB")
    .expect("some echoed 32 MiB");
  assert_eq!(echoed.len(), BIG);
  assert_eq!(echoed.as_slice(), payload.as_slice());
  assert!(reader.next_message().await.expect("eof").is_none());
  let trailers = body.trailers();
  let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
  assert_eq!(st.code, OK);

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 6. trailers_only
// =========================================================================

#[tokio::test(start_paused = true)]
async fn trailers_only() {
  let (c_end, s_end) = link(601, Plan::new());
  let s_trace = s_end.trace();
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).expect("c");
  let srv = ServerConnection::<TokioNet>::new(s_stream, &Options::server()).expect("s");
  let drv_task = tokio::spawn(driver);
  let srv_task = tokio::spawn(serve_connection(srv));

  let req_msg = SimpleRequest {
    response_size: 0,
    payload: None,
    response_status: Some(EchoStatus {
      code: UNKNOWN as i32,
      message: "trailers only status".to_owned(),
    }),
  };
  let req = grpc_req(
    "http://sim.test/grpc.testing.TestService/UnaryCall",
    Body::full(encode_message_bytes(&req_msg.encode()).expect("frame")),
  );
  let resp = conn.send_request(req).await.expect("trailers-only head");
  assert_eq!(resp.status(), StatusCode::OK);
  let (head, mut body, _) = resp.into_parts();
  assert!(body.data().await.is_none());
  assert!(
    body.trailers().is_none(),
    "Trailers-Only response must have Body::trailers() == None"
  );
  let st = extract_status(head.fields(), None).expect("status in head");
  assert_eq!(st, GrpcStatus::new(UNKNOWN, "trailers only status"));

  // Verify wire frames for stream 1: exactly one HEADERS frame with END_STREAM.
  let wire = s_trace.sent();
  let stream_frames: Vec<WireFrame> = parse_server_wire_frames(&wire)
    .into_iter()
    .filter(|f| f.stream_id == 1)
    .collect();
  assert_eq!(
    stream_frames.len(),
    1,
    "Trailers-Only must emit exactly one frame on stream 1, got {stream_frames:?}"
  );
  assert_eq!(stream_frames[0].frame_type, 0x01, "expected HEADERS frame");
  assert_ne!(
    stream_frames[0].flags & 0x01,
    0,
    "expected END_STREAM flag on HEADERS frame"
  );

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 7. a_unary_answer_is_one_write
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_unary_answer_is_one_write() {
  let (c_end, s_end) = link(701, Plan::new());
  let s_trace = s_end.trace();
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).expect("c");
  let mut srv = ServerConnection::<TokioNet>::new(s_stream, &Options::server()).expect("s");
  let drv_task = tokio::spawn(driver);

  // Answer directly on the server task via `ServerConnection::respond` with `Body::full_with_trailers`.
  let srv_task = tokio::spawn(async move {
    while let Ok(Some(ex)) = srv.next_request().await {
      let (req, responder) = ex.into_parts();
      let mut body = req.into_body();
      while body.data().await.is_some() {}
      let msg = SimpleResponse {
        payload: Some(Payload {
          body: vec![0xABu8; 128],
        }),
      };
      let framed = encode_message_bytes(&msg.encode()).expect("frame");
      let resp = Response::new(StatusCode::OK)
        .with_field("content-type", "application/grpc")
        .expect("ct")
        .with_body(Body::full_with_trailers(
          framed,
          status_trailers(&GrpcStatus::ok()),
        ));
      srv.respond(responder, resp).expect("on-task respond");
    }
  });

  // Warmup exchange so SETTINGS / SETTINGS ACK are completely flushed.
  let warm = conn
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/UnaryCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("warm");
  let _ = warm.into_body().collect(4096).await.expect("warm body");

  let writes_before = s_trace.writes().len();
  let sent_before = s_trace.sent().len();

  let resp = conn
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/UnaryCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("unary resp");
  let (head, body, _) = resp.into_parts();

  // Prove the client received an inline known body with no InboundCell.
  let BodyParts::Known { data, trailers } = body.into_parts() else {
    panic!("unary response <= 16 KiB must travel inline without an InboundCell");
  };
  let mut decoder = FrameDecoder::new(4096);
  decoder.push(&data);
  let raw_msg = decoder
    .next_message()
    .expect("decode frame")
    .expect("one msg");
  decoder.finish().expect("no trailing bytes");
  let decoded = SimpleResponse::decode(&raw_msg).expect("proto");
  assert_eq!(decoded.payload.expect("payload").body, vec![0xABu8; 128]);
  let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
  assert_eq!(st.code, OK);

  // Prove head, message, and trailers went out in a single transport write.
  let new_writes = &s_trace.writes()[writes_before..];
  assert_eq!(
    new_writes.len(),
    1,
    "head, DATA, and trailers must coalesce into one write; writes = {new_writes:?}"
  );
  let new_bytes = &s_trace.sent()[sent_before..];
  let frames: Vec<WireFrame> = parse_server_wire_frames(new_bytes)
    .into_iter()
    .filter(|f| f.stream_id == 3)
    .collect();
  assert_eq!(
    frames.len(),
    3,
    "expected HEADERS + DATA + trailers HEADERS"
  );
  assert_eq!(frames[0].frame_type, 0x01);
  assert_eq!(frames[0].flags & 0x01, 0);
  assert_eq!(frames[1].frame_type, 0x00);
  assert_eq!(frames[1].flags & 0x01, 0);
  assert_eq!(frames[1].payload_len, data.len());
  assert_eq!(frames[2].frame_type, 0x01);
  assert_ne!(frames[2].flags & 0x01, 0);

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 8. the_server_ends_the_call_early
// =========================================================================

#[tokio::test(start_paused = true)]
async fn the_server_ends_the_call_early() {
  for read_one_first in [false, true] {
    let (conn, drv_task, mut srv) = spawn_pair(801, &Options::client(), &Options::server());
    let srv_task = tokio::spawn(async move {
      if let Ok(Some(ex)) = srv.next_request().await {
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let mut req_body = req.into_body();
          if read_one_first {
            let mut reader = MessageReader::new(&mut req_body);
            let _ = reader.next_message().await.expect("read one");
          }
          drop(req_body);

          let reply_bytes = encode_message_bytes(b"early answer payload").expect("frame");
          let trailers = status_trailers(&GrpcStatus::new(PERMISSION_DENIED, "stopped early"));
          let resp = Response::new(StatusCode::OK)
            .with_field("content-type", "application/grpc")
            .expect("ct")
            .with_body(Body::full_with_trailers(reply_bytes, trailers));
          responder.respond(resp).await.expect("respond early");
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let (mut tx, req_body) = Body::channel(64 * 1024);
    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/FullDuplexCall",
      req_body,
    )
    .with_limit_for(Wait::Body, None)
    .with_limit_for(Wait::Write, None);

    let conn_bg = conn.clone();
    let resp_task = tokio::spawn(async move { conn_bg.send_request(req).await });
    tx.send(encode_message_bytes(b"client still sending").expect("frame"))
      .await
      .expect("send first");

    // Client never finishes `tx`; server answers with trailers and resets with NO_ERROR.
    tokio::time::timeout(Duration::from_secs(5), tx.closed())
      .await
      .expect("BodySender::closed must resolve when server ends early");
    assert_eq!(
      tx.send(encode_message_bytes(b"after stop").expect("frame"))
        .await,
      Err(Closed),
      "send after early server end must return Closed"
    );

    let resp = resp_task
      .await
      .expect("resp join")
      .expect("client must still receive the whole answer");
    let (head, mut body, _) = resp.into_parts();
    let mut reader = MessageReader::new(&mut body);
    let msg = reader
      .next_message()
      .await
      .expect("read answer")
      .expect("answer payload");
    assert_eq!(msg, b"early answer payload");
    assert!(reader.next_message().await.expect("eof").is_none());
    let trailers = body.trailers();
    let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
    assert_eq!(st, GrpcStatus::new(PERMISSION_DENIED, "stopped early"));

    conn.shutdown();
    drop(conn);
    drv_task.await.expect("drv join").expect("drv ok");
    srv_task.await.expect("srv join");
  }
}

// =========================================================================
// 9. cancellation_reaches_the_handler
// =========================================================================

#[tokio::test(start_paused = true)]
async fn cancellation_reaches_the_handler() {
  let cancel_code = u64::from(Reason::Cancel.code());

  // Subcase A: client drops `send_request` future -> `peer_closed` resolves, request body fails
  // with `Reset` and `code() == Some(CANCEL)`.
  {
    let (conn, drv_task, mut srv) = spawn_pair(901, &Options::client(), &Options::server());
    let arrived = Arc::new(Notify::new());
    let arrived_bg = Arc::clone(&arrived);
    let saw_peer_closed = Arc::new(AtomicBool::new(false));
    let saw_peer_closed_bg = Arc::clone(&saw_peer_closed);
    let body_err = Arc::new(Mutex::new(None::<Error>));
    let body_err_bg = Arc::clone(&body_err);

    let srv_task = tokio::spawn(async move {
      if let Ok(Some(ex)) = srv.next_request().await {
        arrived_bg.notify_one();
        tokio::spawn(async move {
          let (req, mut responder) = ex.into_parts();
          let mut req_body = req.into_body();
          // Start reading so `Begin` runs and the handler observes stream errors.
          let read_task = tokio::spawn(async move {
            loop {
              match req_body.data().await {
                Some(Ok(_)) => {}
                Some(Err(err)) => return Some(err),
                None => return None,
              }
            }
          });
          responder.peer_closed().await;
          saw_peer_closed_bg.store(true, Ordering::SeqCst);
          if let Ok(Some(err)) = read_task.await {
            *body_err_bg.lock().unwrap() = Some(err);
          }
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let (tx, req_body) = Body::channel(64 * 1024);
    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/StreamingInputCall",
      req_body,
    );
    {
      let mut send_fut = std::pin::pin!(conn.send_request(req));
      tokio::select! {
        res = &mut send_fut => panic!("unexpected completion: {res:?}"),
        () = arrived.notified() => {}
      }
      // Dropping `send_fut` cancels the opened stream with RST_STREAM(CANCEL).
    }
    drop(tx);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(saw_peer_closed.load(Ordering::SeqCst));
    let err = body_err
      .lock()
      .unwrap()
      .take()
      .expect("server request body must fail");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(cancel_code));

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    let _ = srv_task.await;
  }

  // Subcase B: client drops response body -> server request body fails with `code() == CANCEL`,
  // and `BodyWriter::send` fails.
  {
    let (conn, drv_task, mut srv) = spawn_pair(902, &Options::client(), &Options::server());
    let body_err = Arc::new(Mutex::new(None::<Error>));
    let body_err_bg = Arc::clone(&body_err);
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_failed_bg = Arc::clone(&writer_failed);
    let dropped_signal = Arc::new(Notify::new());
    let dropped_bg = Arc::clone(&dropped_signal);

    let srv_task = tokio::spawn(async move {
      if let Ok(Some(mut ex)) = srv.next_request().await {
        ex.set_limit_for(Wait::Body, None);
        ex.set_limit_for(Wait::Write, None);
        tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let mut writer = responder
            .start(grpc_head(), BodyLength::Unknown)
            .await
            .expect("start");
          writer
            .send(encode_message_bytes(b"first").expect("frame"))
            .await
            .expect("send first");

          let mut req_body = req.into_body();
          let err = loop {
            match req_body.data().await {
              Some(Ok(_)) => {}
              Some(Err(err)) => break err,
              None => panic!("expected request body error on cancel"),
            }
          };
          *body_err_bg.lock().unwrap() = Some(err);

          dropped_bg.notified().await;
          let res = writer
            .send(encode_message_bytes(b"after cancel").expect("frame"))
            .await;
          if res.is_err() {
            writer_failed_bg.store(true, Ordering::SeqCst);
          }
        });
      }
      while let Ok(Some(_)) = srv.next_request().await {}
    });

    let (_tx, req_body) = Body::channel(64 * 1024);
    let req = grpc_req(
      "http://sim.test/grpc.testing.TestService/FullDuplexCall",
      req_body,
    );
    let resp = conn.send_request(req).await.expect("head");
    {
      let mut body = resp.into_body();
      let mut reader = MessageReader::new(&mut body);
      let first = reader
        .next_message()
        .await
        .expect("first")
        .expect("some first");
      assert_eq!(first, b"first");
      // Dropping `body` sends RST_STREAM(CANCEL).
    }
    dropped_signal.notify_one();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let err = body_err
      .lock()
      .unwrap()
      .take()
      .expect("body must fail with CANCEL");
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(cancel_code));
    assert!(writer_failed.load(Ordering::SeqCst));

    conn.shutdown();
    drop(conn);
    let _ = drv_task.await;
    let _ = srv_task.await;
  }

  // Subcase C: client drops its connection -> `peer_closed` resolves, body fails, writer fails.
  {
    let (conn, drv_task, mut srv) = spawn_pair(903, &Options::client(), &Options::server());
    let call1_ready = Arc::new(Notify::new());
    let call1_ready_bg = Arc::clone(&call1_ready);
    let call2_ready = Arc::new(Notify::new());
    let call2_ready_bg = Arc::clone(&call2_ready);
    let dropped_conn = Arc::new(Notify::new());
    let dropped_conn_bg = Arc::clone(&dropped_conn);
    let peer_closed_ok = Arc::new(AtomicBool::new(false));
    let peer_closed_bg = Arc::clone(&peer_closed_ok);
    let body_failed_ok = Arc::new(AtomicBool::new(false));
    let body_failed_bg = Arc::clone(&body_failed_ok);
    let writer_failed_ok = Arc::new(AtomicBool::new(false));
    let writer_failed_bg = Arc::clone(&writer_failed_ok);

    let srv_task = tokio::spawn(async move {
      let mut count = 0usize;
      while let Ok(Some(ex)) = srv.next_request().await {
        count += 1;
        if count == 1 {
          let pc = Arc::clone(&peer_closed_bg);
          let bf = Arc::clone(&body_failed_bg);
          let ready1 = Arc::clone(&call1_ready_bg);
          tokio::spawn(async move {
            let (req, mut responder) = ex.into_parts();
            let mut req_body = req.into_body();
            let read_task = tokio::spawn(async move {
              while let Some(item) = req_body.data().await {
                if item.is_err() {
                  return true;
                }
              }
              false
            });
            ready1.notify_one();
            responder.peer_closed().await;
            pc.store(true, Ordering::SeqCst);
            if read_task.await.unwrap_or(false) {
              bf.store(true, Ordering::SeqCst);
            }
          });
        } else if count == 2 {
          let wf = Arc::clone(&writer_failed_bg);
          let dc = Arc::clone(&dropped_conn_bg);
          let ready2 = Arc::clone(&call2_ready_bg);
          tokio::spawn(async move {
            let (_req, responder) = ex.into_parts();
            let mut writer = responder
              .start(grpc_head(), BodyLength::Unknown)
              .await
              .expect("start call 2");
            ready2.notify_one();
            dc.notified().await;
            if writer
              .send(encode_message_bytes(b"after conn drop").expect("frame"))
              .await
              .is_err()
            {
              wf.store(true, Ordering::SeqCst);
            }
          });
        }
      }
    });

    let (_tx1, b1) = Body::channel(64 * 1024);
    let (_tx2, b2) = Body::channel(64 * 1024);
    let c1 = conn.clone();
    let c2 = conn.clone();
    let t1 = tokio::spawn(async move {
      let _ = c1
        .send_request(grpc_req(
          "http://sim.test/grpc.testing.TestService/FullDuplexCall",
          b1,
        ))
        .await;
    });
    let t2 = tokio::spawn(async move {
      let _ = c2
        .send_request(grpc_req(
          "http://sim.test/grpc.testing.TestService/FullDuplexCall",
          b2,
        ))
        .await;
    });

    call1_ready.notified().await;
    call2_ready.notified().await;

    // Drop the client connection and its driver abruptly.
    t1.abort();
    t2.abort();
    drv_task.abort();
    drop(conn);
    tokio::time::sleep(Duration::from_millis(50)).await;
    dropped_conn.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(peer_closed_ok.load(Ordering::SeqCst));
    assert!(body_failed_ok.load(Ordering::SeqCst));
    assert!(writer_failed_ok.load(Ordering::SeqCst));
    let _ = srv_task.await;
  }
}

// =========================================================================
// 10. a_deadline_for_each_call
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_deadline_for_each_call() {
  const CALLS: usize = 100;
  let (conn, drv_task, mut srv) = spawn_pair(1001, &Options::client(), &Options::server());

  let srv_task = tokio::spawn(async move {
    while let Ok(Some(mut ex)) = srv.next_request().await {
      ex.set_limit_for(Wait::Body, None);
      ex.set_limit_for(Wait::Write, None);
      let path = ex.request().head().path().to_owned();
      tokio::spawn(async move {
        if path == "/grpc.testing.TestService/EmptyCall" {
          handle_exchange(ex).await;
          return;
        }
        let (req, mut responder) = ex.into_parts();
        if path.ends_with("/wait-body") {
          let Ok(writer) = responder.start(grpc_head(), BodyLength::Unknown).await else {
            return;
          };
          // Keep the stream open until the client's deadline cancels it.
          let mut body = req.into_body();
          while let Some(Ok(_)) = body.data().await {}
          drop(writer);
        } else {
          responder.peer_closed().await;
        }
      });
    }
  });

  // Warmup handshake first so elapsed times measure call deadlines cleanly.
  let warm = conn
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/EmptyCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("warm");
  let _ = warm.into_body().collect(1024).await.expect("warm body");

  let start = TokioInstant::now();
  let mut handles = Vec::with_capacity(CALLS);
  for i in 0..CALLS {
    let c = conn.clone();
    let deadline = Duration::from_millis(50 + (i as u64) * 20);
    let uri = if i.is_multiple_of(2) {
      format!("http://sim.test/grpc.testing.TestService/sleep/{i}/wait-head")
    } else {
      format!("http://sim.test/grpc.testing.TestService/sleep/{i}/wait-body")
    };
    handles.push(tokio::spawn(async move {
      let (_tx, req_body) = Body::channel(4096);
      let req = grpc_req(&uri, req_body)
        .with_limit_for(Wait::Body, None)
        .with_limit_for(Wait::ResponseHead, None)
        .with_total_timeout(deadline);
      let kind = match c.send_request(req).await {
        Err(se) => se.error().kind(),
        Ok(resp) => {
          let mut body = resp.into_body();
          match body.data().await {
            Some(Err(err)) => err.kind(),
            other => panic!("call {i} expected timeout while reading body, got {other:?}"),
          }
        }
      };
      (i, deadline, start.elapsed(), kind)
    }));
  }

  for handle in handles {
    let (i, deadline, elapsed, kind) = handle.await.expect("join call");
    assert_eq!(
      kind,
      ErrorKind::Timeout(Phase::Total),
      "call {i} must end with Timeout(Total)"
    );
    assert!(
      elapsed >= deadline && elapsed <= deadline + Duration::from_millis(5),
      "call {i} ended at {elapsed:?}, expected ~{deadline:?}"
    );
  }

  // Connection must continue cleanly after all 100 timeouts.
  let after = conn
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/EmptyCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("call after 100 timeouts");
  let (head, mut body, _) = after.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let _ = reader.next_message().await.expect("msg");
  let _ = reader.next_message().await.expect("eof");
  let trailers = body.trailers();
  let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
  assert_eq!(st.code, OK);

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 11. metadata_is_kept
// =========================================================================

#[tokio::test(start_paused = true)]
async fn metadata_is_kept() {
  let (conn, drv_task, mut srv) = spawn_pair(1101, &Options::client(), &Options::server());
  let req_bin_vals: [&[u8]; 3] = [
    &[0x00, 0x01, 0x02],
    &[0xAB, 0xAB, 0xAB],
    &[0xDE, 0xAD, 0xBE, 0xEF],
  ];
  let tr_bin_vals: [&[u8]; 3] = [&[0x10], &[0x20, 0x21], &[0x30, 0x31, 0x32]];

  let srv_task = tokio::spawn(async move {
    if let Ok(Some(ex)) = srv.next_request().await {
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let got_text: Vec<&[u8]> = req.head().fields().get_all("x-repeat").collect();
        assert_eq!(got_text, vec![b"first".as_slice(), b"second", b"third"]);
        let got_bin: Vec<Vec<u8>> = req
          .head()
          .fields()
          .get_all("x-meta-bin")
          .map(|v| base64::decode(v).expect("decode req -bin"))
          .collect();
        assert_eq!(
          got_bin,
          vec![
            vec![0x00, 0x01, 0x02],
            vec![0xAB, 0xAB, 0xAB],
            vec![0xDE, 0xAD, 0xBE, 0xEF],
          ]
        );

        let mut body = req.into_body();
        while body.data().await.is_some() {}

        let mut resp = Response::new(StatusCode::OK)
          .with_field("content-type", "application/grpc")
          .expect("ct");
        for v in ["first", "second", "third"] {
          resp = resp.with_field("x-repeat", v).expect("resp x-repeat");
        }
        for raw in [
          &[0x00u8, 0x01, 0x02][..],
          &[0xAB, 0xAB, 0xAB],
          &[0xDE, 0xAD, 0xBE, 0xEF],
        ] {
          resp = resp
            .with_field("x-meta-bin", base64::encode_no_pad(raw))
            .expect("resp -bin");
        }

        let mut trailers = status_trailers(&GrpcStatus::ok());
        for v in ["t-one", "t-two", "t-three"] {
          trailers.append("x-trailer-repeat", v).expect("tr repeat");
        }
        for raw in [&[0x10u8][..], &[0x20, 0x21], &[0x30, 0x31, 0x32]] {
          trailers
            .append("x-trailer-bin", base64::encode_no_pad(raw))
            .expect("tr -bin");
        }
        let resp = resp.with_body(Body::full_with_trailers(
          encode_message_bytes(&[]).expect("empty"),
          trailers,
        ));
        responder.respond(resp).await.expect("respond");
      });
    }
    while let Ok(Some(_)) = srv.next_request().await {}
  });

  let mut req = grpc_req(
    "http://sim.test/grpc.testing.TestService/UnaryCall",
    Body::full(encode_message_bytes(&[]).expect("empty")),
  );
  for v in ["first", "second", "third"] {
    req = req.with_field("x-repeat", v).expect("req x-repeat");
  }
  for raw in req_bin_vals {
    req = req
      .with_field("x-meta-bin", base64::encode_no_pad(raw))
      .expect("req -bin");
  }

  let resp = conn.send_request(req).await.expect("resp");
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let _ = reader.next_message().await.expect("msg");
  assert!(reader.next_message().await.expect("eof").is_none());

  let head_text: Vec<&[u8]> = head.fields().get_all("x-repeat").collect();
  assert_eq!(head_text, vec![b"first".as_slice(), b"second", b"third"]);
  let head_bin: Vec<Vec<u8>> = head
    .fields()
    .get_all("x-meta-bin")
    .map(|v| base64::decode(v).expect("decode resp head -bin"))
    .collect();
  assert_eq!(
    head_bin,
    req_bin_vals.iter().map(|s| s.to_vec()).collect::<Vec<_>>()
  );

  let trailers = body.trailers().expect("trailers");
  let tr_text: Vec<&[u8]> = trailers.get_all("x-trailer-repeat").collect();
  assert_eq!(tr_text, vec![b"t-one".as_slice(), b"t-two", b"t-three"]);
  let tr_bin: Vec<Vec<u8>> = trailers
    .get_all("x-trailer-bin")
    .map(|v| base64::decode(v).expect("decode resp trailer -bin"))
    .collect();
  assert_eq!(
    tr_bin,
    tr_bin_vals.iter().map(|s| s.to_vec()).collect::<Vec<_>>()
  );
  let st = extract_status(head.fields(), Some(&trailers)).expect("status");
  assert_eq!(st.code, OK);

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 12. a_connection_grows_old
// =========================================================================

#[derive(Clone)]
struct SimServerProtocol {
  h2: H2<TokioNet>,
  server_opts: Options,
  dials: Arc<AtomicUsize>,
  clean_ends: Arc<AtomicUsize>,
  shutdown_signals: Arc<Mutex<Vec<Arc<Notify>>>>,
}

impl Protocol for SimServerProtocol {
  type Exclusive = Never;
  type Shared = ClientConnection;

  fn connect(
    &self,
    _to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    if at_most < Version::H2 {
      return Box::pin(std::future::ready(Err(Error::new(
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
      ))));
    }
    let idx = self.dials.fetch_add(1, Ordering::SeqCst);
    let h2 = self.h2.clone();
    let srv_opts = self.server_opts.clone();
    let clean_ends = Arc::clone(&self.clean_ends);
    let shutdown_notify = Arc::new(Notify::new());
    self
      .shutdown_signals
      .lock()
      .unwrap()
      .push(Arc::clone(&shutdown_notify));

    Box::pin(async move {
      let (c_end, s_end) = link(1200 + idx as u64, Plan::new());
      let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
      let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
      let mut srv = ServerConnection::<TokioNet>::new(s_stream, &srv_opts).expect("srv");
      tokio::spawn(async move {
        let mut shutdown_done = false;
        loop {
          let next = if shutdown_done {
            srv.next_request().await
          } else {
            tokio::select! {
              res = srv.next_request() => res,
              () = shutdown_notify.notified() => {
                srv.shutdown();
                shutdown_done = true;
                continue;
              }
            }
          };
          match next {
            Ok(Some(ex)) => {
              tokio::spawn(handle_exchange(ex));
            }
            Ok(None) => {
              clean_ends.fetch_add(1, Ordering::SeqCst);
              break;
            }
            Err(_) => break,
          }
        }
      });
      Ok(Established::Shared(h2.adopt(c_stream)))
    })
  }
}

#[tokio::test(start_paused = true)]
async fn a_connection_grows_old() {
  let no_idle_client = Timeouts::client().with_idle(None);
  let client_opts = Options::client().with_timeouts(no_idle_client);
  let server_opts = Options::server()
    .with_max_age(Some(Duration::from_secs(20)))
    .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));

  let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_tcp(tcp_options())).expect("dialer");
  let h2 = H2::new(dialer, client_opts).expect("H2");
  let dials = Arc::new(AtomicUsize::new(0));
  let clean_ends = Arc::new(AtomicUsize::new(0));
  let shutdown_signals = Arc::new(Mutex::new(Vec::new()));
  let proto = SimServerProtocol {
    h2,
    server_opts,
    dials: Arc::clone(&dials),
    clean_ends: Arc::clone(&clean_ends),
    shutdown_signals: Arc::clone(&shutdown_signals),
  };
  let pool = ClientPool::<TokioRuntime, SimServerProtocol>::new(
    proto,
    PoolLimits::default(),
    &no_idle_client,
  );
  let origin = Origin::parse("http://sim.test").expect("origin");

  // 1. Check out connection #1 and start an in-flight streaming call that spans `max_age`.
  let Lease::Shared {
    connection: conn1,
    reused,
  } = pool.checkout(&origin, Want::new()).await.expect("conn1")
  else {
    panic!("expected shared");
  };
  assert!(!reused);
  assert_eq!(dials.load(Ordering::SeqCst), 1);

  let (mut tx1, b1) = Body::channel(64 * 1024);
  let req1 = grpc_req(
    "http://sim.test/grpc.testing.TestService/FullDuplexCall",
    b1,
  )
  .with_limit_for(Wait::Body, None)
  .with_limit_for(Wait::Write, None);
  let c1_bg = conn1.clone();
  let resp1_task = tokio::spawn(async move { c1_bg.send_request(req1).await });
  let round_req = StreamingOutputCallRequest {
    response_parameters: vec![ResponseParameters {
      size: 64,
      interval_us: 0,
    }],
    payload: Some(Payload { body: vec![1; 32] }),
    response_status: None,
  };
  tx1
    .send(encode_message_bytes(&round_req.encode()).expect("frame"))
    .await
    .expect("tx1 round 1");
  let resp1 = resp1_task.await.expect("join1").expect("head1");
  let (head1, mut body1, _) = resp1.into_parts();
  let mut reader1 = MessageReader::new(&mut body1);
  let r1 = reader1.next_message().await.expect("read1").expect("msg1");
  assert_eq!(
    StreamingOutputCallResponse::decode(&r1)
      .expect("decode1")
      .payload
      .expect("p1")
      .body
      .len(),
    64
  );

  // 2. Advance past `max_age` (20 s, with up to 10% jitter -> fires at 18..=20 s).
  tokio::time::sleep(Duration::from_secs(22)).await;
  assert!(
    !conn1.is_open(),
    "conn1 must stop accepting new calls after server max_age"
  );

  // 3. New call through the pool dials a new connection (#2) and succeeds.
  let Lease::Shared {
    connection: conn2,
    reused: reused2,
  } = pool.checkout(&origin, Want::new()).await.expect("conn2")
  else {
    panic!("expected shared");
  };
  assert!(!reused2);
  assert_eq!(dials.load(Ordering::SeqCst), 2);
  let new_resp = conn2
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/EmptyCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("new call on conn2");
  let (new_head, mut new_body, _) = new_resp.into_parts();
  let mut new_reader = MessageReader::new(&mut new_body);
  let _ = new_reader.next_message().await.expect("msg");
  let _ = new_reader.next_message().await.expect("eof");
  let new_tr = new_body.trailers();
  assert_eq!(
    extract_status(new_head.fields(), new_tr.as_ref())
      .expect("status")
      .code,
    OK
  );

  // 4. The in-flight call on conn1 still finishes cleanly inside `drain`.
  tx1
    .send(encode_message_bytes(&round_req.encode()).expect("frame"))
    .await
    .expect("tx1 round 2");
  let r2 = reader1.next_message().await.expect("read2").expect("msg2");
  assert_eq!(
    StreamingOutputCallResponse::decode(&r2)
      .expect("decode2")
      .payload
      .expect("p2")
      .body
      .len(),
    64
  );
  tx1.finish(None);
  assert!(reader1.next_message().await.expect("eof1").is_none());
  let tr1 = body1.trailers();
  assert_eq!(
    extract_status(head1.fields(), tr1.as_ref())
      .expect("status1")
      .code,
    OK
  );
  drop(conn1);

  // 5. Explicit `shutdown()` drain on conn2: in-flight call ends well, next checkout dials #3.
  let (mut tx2, b2) = Body::channel(64 * 1024);
  let req2 = grpc_req(
    "http://sim.test/grpc.testing.TestService/FullDuplexCall",
    b2,
  )
  .with_limit_for(Wait::Body, None)
  .with_limit_for(Wait::Write, None);
  let c2_bg = conn2.clone();
  let resp2_task = tokio::spawn(async move { c2_bg.send_request(req2).await });
  tx2
    .send(encode_message_bytes(&round_req.encode()).expect("frame"))
    .await
    .expect("tx2 round 1");
  let resp2 = resp2_task.await.expect("join2").expect("head2");
  let (head2, mut body2, _) = resp2.into_parts();
  let mut reader2 = MessageReader::new(&mut body2);
  let _ = reader2.next_message().await.expect("r2").expect("m2");

  // Trigger graceful server shutdown on conn2.
  let sig2 = Arc::clone(&shutdown_signals.lock().unwrap()[1]);
  sig2.notify_one();
  tokio::time::sleep(Duration::from_millis(50)).await;
  assert!(!conn2.is_open(), "conn2 must drain after server shutdown");

  let Lease::Shared {
    connection: conn3,
    reused: reused3,
  } = pool.checkout(&origin, Want::new()).await.expect("conn3")
  else {
    panic!("expected shared");
  };
  assert!(!reused3);
  assert_eq!(dials.load(Ordering::SeqCst), 3);
  let r3 = conn3
    .send_request(grpc_req(
      "http://sim.test/grpc.testing.TestService/EmptyCall",
      Body::full(encode_message_bytes(&[]).expect("empty")),
    ))
    .await
    .expect("call on conn3");
  let _ = r3.into_body().collect(1024).await.expect("body3");

  tx2.finish(None);
  assert!(reader2.next_message().await.expect("eof2").is_none());
  let tr2 = body2.trailers();
  assert_eq!(
    extract_status(head2.fields(), tr2.as_ref())
      .expect("status2")
      .code,
    OK
  );
  drop(conn2);

  tokio::time::sleep(Duration::from_secs(1)).await;
  assert!(
    clean_ends.load(Ordering::SeqCst) >= 2,
    "aged and drained server connections must end cleanly"
  );
  conn3.shutdown();
  drop(conn3);
  drop(pool);
}

// =========================================================================
// 13. a_thousand_calls_wait_their_turn
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_thousand_calls_wait_their_turn() {
  const TOTAL: usize = 1_000;
  const MAX_STREAMS: u32 = 100;
  let server_opts = Options::server().with_max_concurrent_streams(MAX_STREAMS);
  let client_opts = Options::client().with_max_queued(1_024);
  let (conn, drv_task, mut srv) = spawn_pair(1301, &client_opts, &server_opts);

  let active = Arc::new(AtomicUsize::new(0));
  let peak_active = Arc::new(AtomicUsize::new(0));
  let active_bg = Arc::clone(&active);
  let peak_bg = Arc::clone(&peak_active);

  let srv_task = tokio::spawn(async move {
    while let Ok(Some(ex)) = srv.next_request().await {
      let cur = active_bg.fetch_add(1, Ordering::SeqCst) + 1;
      peak_bg.fetch_max(cur, Ordering::SeqCst);
      let active_done = Arc::clone(&active_bg);
      let path = ex.request().head().path().to_owned();
      tokio::spawn(async move {
        let delay = if path.contains("/slow") {
          Duration::from_millis(200)
        } else {
          Duration::from_millis(10)
        };
        tokio::time::sleep(delay).await;
        let (req, responder) = ex.into_parts();
        let mut body = req.into_body();
        let mut reader = MessageReader::new(&mut body);
        let raw = reader
          .next_message()
          .await
          .expect("read")
          .unwrap_or_default();
        let resp = Response::new(StatusCode::OK)
          .with_field("content-type", "application/grpc")
          .expect("ct")
          .with_body(Body::full_with_trailers(
            encode_message_bytes(&raw).expect("frame"),
            status_trailers(&GrpcStatus::ok()),
          ));
        active_done.fetch_sub(1, Ordering::SeqCst);
        let _ = responder.respond(resp).await;
      });
    }
  });

  // Phase 1: 1,000 calls, each with its own deadline, wait behind the 100-stream limit and all
  // succeed.
  let mut tasks = Vec::with_capacity(TOTAL);
  for i in 0..TOTAL {
    let c = conn.clone();
    let deadline = Duration::from_millis(2_000 + i as u64);
    tasks.push(tokio::spawn(async move {
      let payload = (i as u32).to_be_bytes();
      let req = grpc_req(
        "http://sim.test/grpc.testing.TestService/UnaryCall",
        Body::full(encode_message_bytes(&payload).expect("frame")),
      )
      .with_total_timeout(deadline);
      let resp = c.send_request(req).await.expect("call must succeed");
      let (head, mut body, _) = resp.into_parts();
      let mut reader = MessageReader::new(&mut body);
      let got = reader.next_message().await.expect("msg").expect("some");
      assert_eq!(got.as_slice(), &payload);
      assert!(reader.next_message().await.expect("eof").is_none());
      let trailers = body.trailers();
      let st = extract_status(head.fields(), trailers.as_ref()).expect("status");
      assert_eq!(st.code, OK);
    }));
  }
  for t in tasks {
    t.await.expect("call task");
  }
  assert_eq!(peak_active.load(Ordering::SeqCst), MAX_STREAMS as usize);
  assert_eq!(conn.stats().opened(), TOTAL as u64);

  // Phase 2: 100 slow calls fill the server while 50 queued calls carry a 50 ms deadline and fail
  // as Unprocessed Timeout(Total) before ever being encoded.
  let mut slow_tasks = Vec::with_capacity(MAX_STREAMS as usize);
  for _ in 0..MAX_STREAMS {
    let c = conn.clone();
    slow_tasks.push(tokio::spawn(async move {
      let req = grpc_req(
        "http://sim.test/grpc.testing.TestService/slow",
        Body::full(encode_message_bytes(&[]).expect("empty")),
      )
      .with_total_timeout(Duration::from_secs(5));
      let resp = c.send_request(req).await.expect("slow ok");
      let _ = resp.into_body().collect(1024).await.expect("slow body");
    }));
  }
  // Let the 100 slow calls occupy all 100 stream slots first.
  tokio::time::sleep(Duration::from_millis(1)).await;

  let mut short_tasks = Vec::with_capacity(50);
  for _ in 0..50 {
    let c = conn.clone();
    short_tasks.push(tokio::spawn(async move {
      let req = grpc_req(
        "http://sim.test/grpc.testing.TestService/slow",
        Body::full(encode_message_bytes(&[]).expect("empty")),
      )
      .with_total_timeout(Duration::from_millis(50));
      let err = c
        .send_request(req)
        .await
        .expect_err("queued call must expire");
      assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    }));
  }

  for t in short_tasks {
    t.await.expect("short task");
  }
  for t in slow_tasks {
    t.await.expect("slow task");
  }

  conn.shutdown();
  drop(conn);
  drv_task.await.expect("drv join").expect("drv ok");
  srv_task.await.expect("srv join");
}

// =========================================================================
// 14. messages_cut_anywhere (property)
// =========================================================================

fn message_lengths_strategy() -> impl Strategy<Value = Vec<usize>> {
  let one_len = prop_oneof![
    2 => Just(0usize),
    3 => 1usize..=64,
    3 => 65usize..=4_096,
    2 => 4_097usize..=100_000,
  ];
  prop::collection::vec(one_len, 1..=8)
}

fn fill_pattern(seed: u8, len: usize) -> Vec<u8> {
  let mut out = vec![0u8; len];
  for (i, byte) in out.iter_mut().enumerate() {
    *byte = seed.wrapping_add((i % 251) as u8);
  }
  out
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn messages_cut_anywhere(
    lengths in message_lengths_strategy(),
    raw_cuts in prop::collection::vec(0usize..=400_000, 0..=48),
  ) {
    let messages: Vec<Vec<u8>> = lengths
      .iter()
      .enumerate()
      .map(|(idx, &len)| fill_pattern((idx as u8).wrapping_mul(37).wrapping_add(1), len))
      .collect();

    let mut wire = Vec::new();
    for msg in &messages {
      wire.extend_from_slice(&encode_message(msg).expect("encode"));
    }

    let mut cuts: Vec<usize> = raw_cuts.into_iter().map(|c| c % (wire.len() + 1)).collect();
    cuts.sort_unstable();
    cuts.push(wire.len());

    let mut decoder = FrameDecoder::new(100_000);
    let mut decoded = Vec::new();
    let mut prev = 0usize;
    for cut in cuts {
      decoder.push(&wire[prev..cut]);
      prev = cut;
      while let Some(msg) = decoder.next_message().expect("decode valid frame") {
        decoded.push(msg);
      }
    }
    decoder.finish().expect("clean EOF");
    prop_assert_eq!(decoded, messages);

    // Truncating by one octet must always be rejected at EOF.
    let mut trunc = FrameDecoder::new(100_000);
    trunc.push(&wire[..wire.len() - 1]);
    while trunc.next_message().expect("prefix decode").is_some() {}
    prop_assert!(trunc.finish().is_err());
  }
}
