//! ws:// integration over real TCP loopbacks, exercised on both runtimes.

use std::time::Duration;

use agnostic_net::{Net, TcpListener as _};
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, HeadView, Message, OwnedHead, accept,
  accept_pending, connect,
};

async fn echo_suite<N: Net>() {
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();

  let server = async {
    let (tcp, _peer) = listener.accept().await.unwrap();
    let opts = AcceptOptions::new().with_supported_subprotocols(["echo.v1"]);
    let (mut ws, summary) = accept::<N::Runtime, _>(tcp, opts).await.unwrap();
    assert_eq!(summary.path(), "/chat");
    assert_eq!(summary.query(), Some("room=1"));
    while let Some(msg) = ws.next().await {
      let m = msg.unwrap();
      ws.send(m).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
  };

  let client = async {
    let url = format!("ws://127.0.0.1:{port}/chat?room=1");
    let opts = ClientOptions::new().with_subprotocols(["echo.v1"]);
    let (mut ws, resp) = connect::<N>(&url, opts).await.unwrap();
    assert_eq!(resp.subprotocol(), Some("echo.v1"));
    ws.send_text("hello").await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text("hello".into())
    );
    ws.send_binary(&[1, 2, 3]).await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Binary(vec![1, 2, 3].into())
    );
    let closed = ws.close(CloseCode::Normal, "bye").await.unwrap();
    assert!(closed.clean());
  };

  futures_util::join!(server, client);
}

#[tokio::test]
async fn ws_loopback_tokio() {
  echo_suite::<agnostic_net::tokio::Net>().await;
}

#[test]
fn ws_loopback_smol() {
  smol::block_on(echo_suite::<agnostic_net::smol::Net>());
}

#[cfg(feature = "deflate")]
#[tokio::test]
async fn deflate_round_trip() {
  use fulmar_reactor::proto::negotiation::{DeflateOffer, ServerDeflateConfig};
  type N = agnostic_net::tokio::Net;

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let text = "fulmar ".repeat(9_500); // ~65 KiB, compressible
  let expect = text.clone();

  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let opts = AcceptOptions::new().with_deflate(ServerDeflateConfig::new());
    let (mut ws, _) = accept::<<N as Net>::Runtime, _>(tcp, opts).await.unwrap();
    while let Some(msg) = ws.next().await {
      let m = msg.unwrap();
      ws.send(m).await.unwrap();
    }
  };
  let client = async {
    let url = format!("ws://127.0.0.1:{port}/");
    let (mut ws, resp) = connect::<N>(&url, ClientOptions::new().with_deflate(DeflateOffer::new()))
      .await
      .unwrap();
    assert!(resp.deflate().is_some(), "deflate negotiated");
    // Tiny payloads exercise the compressed worst-case buffer sizing: the
    // deflate frame for 0..4 bytes can exceed a naive payload-based guess.
    ws.send_text_compressed("").await.unwrap();
    ws.send_text_compressed("a").await.unwrap();
    ws.send_text_compressed(&text).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::Text("".into()));
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::Text("a".into()));
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text(expect.into())
    );
    assert!(ws.close(CloseCode::Normal, "").await.unwrap().clean());
  };
  futures_util::join!(server, client);
}

#[tokio::test]
async fn head_rejection_and_liveness_across_handles_over_tcp() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  // 1. Rejection surfaces `ConnectError::Rejected { status, head, .. }`.
  let reject_listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let reject_url = format!("ws://{}/denied", reject_listener.local_addr().unwrap());
  let reject_server = async {
    let (tcp, _) = reject_listener.accept().await.unwrap();
    let pending = accept_pending::<Rt, _>(tcp, AcceptOptions::new())
      .await
      .unwrap();
    pending.reject(403, "Forbidden").await.unwrap();
  };
  let reject_client = async {
    let err = connect::<N>(&reject_url, ClientOptions::new())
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
  };
  tokio::time::timeout(Duration::from_secs(5), async {
    futures_util::join!(reject_server, reject_client);
  })
  .await
  .unwrap();

  // 2. 101 `resp.head()`, and `last_received` / `last_pong` on `WebSocket`,
  //    `ReadHalf`, and `WriteHalf`.
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("ws://{}/live", listener.local_addr().unwrap());
  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let opts = AcceptOptions::new().with_extra_header("X-Server", "fulmar");
    let (mut ws, _) = accept::<Rt, _>(tcp, opts).await.unwrap();
    while let Some(Ok(msg)) = ws.next().await {
      ws.send(msg).await.unwrap();
    }
  };
  let client = async {
    let (mut ws, resp) = connect::<N>(&url, ClientOptions::new()).await.unwrap();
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

    whalf.close(CloseCode::Normal, "").await.unwrap();
    while let Some(res) = rhalf.next().await {
      res.unwrap();
    }
    assert!(rhalf.closed().unwrap().clean());
  };
  tokio::time::timeout(Duration::from_secs(5), async {
    futures_util::join!(server, client);
  })
  .await
  .unwrap();
}
