//! ws:// integration over a real compio TCP loopback.

use std::time::Duration;

use fulmar_compio::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, HeadView, Message, OwnedHead, accept,
  accept_pending, connect,
};

#[compio::test]
async fn ws_loopback_echo() {
  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = compio_runtime::spawn(async move {
    let (stream, _peer) = listener.accept().await.unwrap();
    let (mut ws, summary) = accept(
      stream,
      AcceptOptions::new().with_supported_subprotocols(["echo.v1"]),
    )
    .await
    .unwrap();
    assert_eq!(summary.path(), "/echo");
    assert_eq!(summary.query(), Some("room=1"));
    while let Some(msg) = ws.next().await {
      let msg = msg.unwrap();
      ws.send(msg).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
  });

  let url = format!("ws://{addr}/echo?room=1");
  let (mut ws, resp) = connect(
    &url,
    ClientOptions::new().with_subprotocols(["echo.v1", "echo.v0"]),
  )
  .await
  .unwrap();
  assert_eq!(resp.subprotocol(), Some("echo.v1"));

  ws.send_text("ping").await.unwrap();
  let m = ws.next().await.unwrap().unwrap();
  assert_eq!(m, Message::Text("ping".into()));

  ws.send_binary(&[1, 2, 3]).await.unwrap();
  let m = ws.next().await.unwrap().unwrap();
  assert_eq!(m, Message::Binary(vec![1, 2, 3].into()));

  let closed = ws.close(CloseCode::Normal, "done").await.unwrap();
  assert!(closed.clean());
  server.await.unwrap();
}

#[compio::test]
async fn head_rejection_and_liveness_across_handles_over_tcp() {
  // 1. Rejection surfaces `ConnectError::Rejected { status, head, .. }`.
  let reject_listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let reject_addr = reject_listener.local_addr().unwrap();
  let reject_server = compio_runtime::spawn(async move {
    let (stream, _) = reject_listener.accept().await.unwrap();
    let pending = accept_pending(stream, AcceptOptions::new()).await.unwrap();
    pending.reject(403, "Forbidden").await.unwrap();
  });
  compio::time::timeout(Duration::from_secs(5), async {
    let err = connect(&format!("ws://{reject_addr}/denied"), ClientOptions::new())
      .await
      .unwrap_err();
    match err {
      ConnectError::Rejected { status, head, .. } => {
        assert_eq!(status, 403);
        let head_ref: &OwnedHead = &head;
        let view: HeadView<'_> = head_ref.view();
        assert_eq!(view.header("connection"), Some(b"close".as_slice()));
      }
      other => panic!("expected Rejected, got {other:?}"),
    }
    reject_server.await.unwrap();
  })
  .await
  .unwrap();

  // 2. 101 `resp.head()`, and `last_received` / `last_pong` on `WebSocket`,
  //    `ReadHalf`, and `WriteHalf`.
  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = compio_runtime::spawn(async move {
    let (stream, _) = listener.accept().await.unwrap();
    let opts = AcceptOptions::new().with_extra_header("X-Server", "fulmar");
    let (mut ws, _) = accept(stream, opts).await.unwrap();
    while let Some(Ok(msg)) = ws.next().await {
      ws.send(msg).await.unwrap();
    }
  });

  compio::time::timeout(Duration::from_secs(5), async {
    let (mut ws, resp) = connect(&format!("ws://{addr}/live"), ClientOptions::new())
      .await
      .unwrap();
    let head: &OwnedHead = resp.head();
    let view: HeadView<'_> = head.view();
    assert_eq!(view.header("x-server"), Some(b"fulmar".as_slice()));

    let t0 = ws.last_received();
    assert_eq!(ws.last_pong(), None);
    ws.ping(b"hb").await.unwrap();
    ws.send_text("echo").await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text("echo".into())
    );
    let recv_at = ws.last_received();
    let pong_at = ws.last_pong();
    assert!(recv_at >= t0);
    assert!(pong_at.is_some());

    let (mut rhalf, mut whalf) = ws.split();
    assert_eq!(rhalf.last_received(), recv_at);
    assert_eq!(rhalf.last_pong(), pong_at);
    assert_eq!(whalf.last_received(), recv_at);
    assert_eq!(whalf.last_pong(), pong_at);

    // WriteHalf::close parks on the read pump to flush the marker frame, so it
    // must run concurrently with ReadHalf::next.
    let closer = compio_runtime::spawn(async move {
      whalf.close(CloseCode::Normal, "").await.unwrap();
    });
    while let Some(res) = rhalf.next().await {
      res.unwrap();
    }
    assert!(rhalf.closed().unwrap().clean());
    closer.await.unwrap();
    server.await.unwrap();
  })
  .await
  .unwrap();
}

#[cfg(feature = "deflate")]
#[compio::test]
async fn deflate_negotiates_and_round_trips() {
  use websocket_proto::negotiation::{DeflateOffer, ServerDeflateConfig};

  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = compio_runtime::spawn(async move {
    let (stream, _peer) = listener.accept().await.unwrap();
    let (mut ws, _summary) = accept(
      stream,
      AcceptOptions::new().with_deflate(ServerDeflateConfig::new()),
    )
    .await
    .unwrap();
    while let Some(msg) = ws.next().await {
      let msg = msg.unwrap();
      ws.send(msg).await.unwrap();
    }
  });

  let url = format!("ws://{addr}/");
  let (mut ws, resp) = connect(&url, ClientOptions::new().with_deflate(DeflateOffer::new()))
    .await
    .unwrap();
  assert!(resp.deflate().is_some(), "deflate negotiated");

  // Compressible payload, sent compressed; the echo comes back through the
  // pump's transparent inflate.
  let text = "fulmar ".repeat(9_500); // ~65 KiB
  ws.send_text_compressed(&text).await.unwrap();
  let m = ws.next().await.unwrap().unwrap();
  assert_eq!(m, Message::Text(text.into()));

  let closed = ws.close(CloseCode::Normal, "").await.unwrap();
  assert!(closed.clean());
  server.await.unwrap();
}

#[cfg(feature = "deflate")]
#[compio::test]
async fn split_write_half_compressed_sends_over_tcp() {
  use websocket_proto::negotiation::{DeflateOffer, ServerDeflateConfig};

  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = compio_runtime::spawn(async move {
    let (stream, _) = listener.accept().await.unwrap();
    let (mut ws, _) = accept(
      stream,
      AcceptOptions::new().with_deflate(ServerDeflateConfig::new()),
    )
    .await
    .unwrap();
    while let Some(msg) = ws.next().await {
      ws.send(msg.unwrap()).await.unwrap();
    }
  });

  compio::time::timeout(Duration::from_secs(5), async {
    let (ws, resp) = connect(
      &format!("ws://{addr}/"),
      ClientOptions::new().with_deflate(DeflateOffer::new()),
    )
    .await
    .unwrap();
    assert!(resp.deflate().is_some());

    let (mut rhalf, whalf) = ws.split();
    let big = "fulmar ".repeat(9_500);
    let expect_big = big.clone();
    let send_big = big.clone();
    let sender = compio_runtime::spawn(async move {
      let mut whalf = whalf;
      whalf.send_text_compressed("").await.unwrap();
      whalf.send_text_compressed("a").await.unwrap();
      whalf.send_text_compressed(&send_big).await.unwrap();
      whalf.send_binary_compressed(b"").await.unwrap();
      whalf.send_binary_compressed(b"a").await.unwrap();
      whalf
        .send_binary_compressed(send_big.as_bytes())
        .await
        .unwrap();
      whalf
    });

    // Wait for all echoes before initiating Close so TCP coalescing cannot
    // deliver Close into the unsplit server ahead of its data echoes.
    let mut got = Vec::with_capacity(6);
    while got.len() < 6 {
      got.push(rhalf.next().await.unwrap().unwrap());
    }
    assert_eq!(
      got,
      vec![
        Message::Text("".into()),
        Message::Text("a".into()),
        Message::Text(expect_big.as_str().into()),
        Message::Binary(Vec::new().into()),
        Message::Binary(vec![b'a'].into()),
        Message::Binary(expect_big.into_bytes().into()),
      ]
    );

    let mut whalf = sender.await.unwrap();
    let closer = compio_runtime::spawn(async move {
      whalf.close(CloseCode::Normal, "").await.unwrap();
    });
    while let Some(res) = rhalf.next().await {
      res.unwrap();
    }
    assert!(rhalf.closed().unwrap().clean());
    closer.await.unwrap();
    server.await.unwrap();
  })
  .await
  .unwrap();
}
