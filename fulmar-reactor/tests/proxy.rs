//! Integration tests verifying `ws://` and `wss://` WebSocket connections through an HTTP
//! `CONNECT` proxy via `ClientOptions::with_dial`, on both `tokio` and `smol`.

use agnostic_net::{Net, TcpListener as _, TcpStream as _};
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, DialOptions, Message, accept, connect, net::ProxyOptions,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::{future::poll_fn, pin::Pin, task::Poll};

async fn relay_bidirectional<S>(mut a: S, mut b: S)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let mut a_to_b = vec![0u8; 16 * 1024];
  let (mut ab_pos, mut ab_len, mut a_eof, mut b_closed) = (0usize, 0usize, false, false);
  let mut b_to_a = vec![0u8; 16 * 1024];
  let (mut ba_pos, mut ba_len, mut b_eof, mut a_closed) = (0usize, 0usize, false, false);

  poll_fn(|cx| {
    loop {
      let mut moved = false;

      if ab_pos == ab_len && !a_eof {
        ab_pos = 0;
        ab_len = 0;
        match Pin::new(&mut a).poll_read(cx, &mut a_to_b) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            a_eof = true;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ab_len = n;
            moved = true;
          }
          Poll::Pending => {}
        }
      }
      if ab_pos < ab_len && !b_closed {
        match Pin::new(&mut b).poll_write(cx, &a_to_b[ab_pos..ab_len]) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            b_closed = true;
            a_eof = true;
            ab_pos = ab_len;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ab_pos += n;
            moved = true;
          }
          Poll::Pending => {}
        }
      } else if a_eof && ab_pos == ab_len && !b_closed {
        match Pin::new(&mut b).poll_close(cx) {
          Poll::Ready(_) => {
            b_closed = true;
            moved = true;
          }
          Poll::Pending => {}
        }
      }

      if ba_pos == ba_len && !b_eof {
        ba_pos = 0;
        ba_len = 0;
        match Pin::new(&mut b).poll_read(cx, &mut b_to_a) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            b_eof = true;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ba_len = n;
            moved = true;
          }
          Poll::Pending => {}
        }
      }
      if ba_pos < ba_len && !a_closed {
        match Pin::new(&mut a).poll_write(cx, &b_to_a[ba_pos..ba_len]) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            a_closed = true;
            b_eof = true;
            ba_pos = ba_len;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ba_pos += n;
            moved = true;
          }
          Poll::Pending => {}
        }
      } else if b_eof && ba_pos == ba_len && !a_closed {
        match Pin::new(&mut a).poll_close(cx) {
          Poll::Ready(_) => {
            a_closed = true;
            moved = true;
          }
          Poll::Pending => {}
        }
      }

      if a_closed && b_closed {
        return Poll::Ready(());
      }
      if !moved {
        return Poll::Pending;
      }
    }
  })
  .await;
}

async fn run_connect_proxy<N: Net>(
  proxy_listener: &N::TcpListener,
  origin_addr: std::net::SocketAddr,
  expected_target: &str,
) {
  let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
  let mut buf = Vec::new();
  let mut tmp = [0u8; 256];
  while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
    let n = client_sock.read(&mut tmp).await.unwrap();
    assert!(n > 0);
    buf.extend_from_slice(&tmp[..n]);
  }
  let head = String::from_utf8_lossy(&buf);
  assert!(
    head.starts_with(&format!("CONNECT {expected_target} HTTP/1.1\r\n")),
    "unexpected CONNECT line: {head}"
  );
  assert!(
    head.contains("proxy-authorization: Basic dXNlcjpwYXNz\r\n"),
    "missing proxy-authorization in CONNECT: {head}"
  );

  let origin_sock = N::TcpStream::connect(origin_addr).await.unwrap();
  client_sock
    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    .await
    .unwrap();
  client_sock.flush().await.unwrap();
  relay_bidirectional(client_sock, origin_sock).await;
}

async fn ws_and_wss_through_proxy<N: Net>() {
  // 1. Plain `ws://` through CONNECT tunnel.
  let origin_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let origin_addr = origin_listener.local_addr().unwrap();
  let proxy_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();

  let expected_ws_target = format!("ws-origin.example:{}", origin_addr.port());
  let proxy_task = run_connect_proxy::<N>(&proxy_listener, origin_addr, &expected_ws_target);

  let origin_task = async {
    let (tcp, _) = origin_listener.accept().await.unwrap();
    let (mut ws, summary) = accept::<N::Runtime, _>(tcp, AcceptOptions::new())
      .await
      .unwrap();
    assert_eq!(summary.path(), "/chat");
    while let Some(msg) = ws.next().await {
      let msg = msg.unwrap();
      ws.send(msg).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
    drop(ws);
  };

  let client_task = async {
    let url = format!("ws://ws-origin.example:{}/chat", origin_addr.port());
    let proxy = ProxyOptions::new(&format!("http://user:pass@{proxy_addr}")).unwrap();
    let opts = ClientOptions::new().with_dial(DialOptions::new().with_proxy(proxy));
    let (mut ws, _resp) = connect::<N>(&url, opts).await.unwrap();
    assert_eq!(ws.get_ref().info().peer(), Some(proxy_addr));
    assert!(ws.get_ref().info().tls().is_none());
    ws.send_text("hello ws through proxy").await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text("hello ws through proxy".into())
    );
    assert!(ws.close(CloseCode::Normal, "done").await.unwrap().clean());
    drop(ws);
  };

  futures_util::future::join3(proxy_task, origin_task, client_task).await;

  // 2. TLS `wss://` through CONNECT tunnel.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    use fulmar_reactor::net::{Acceptor, AcceptorOptions, TlsClient, TlsServer};
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig, crypto::Identity, pki_types::PrivateKeyDer,
      },
    };
    use std::sync::Arc;

    let certified =
      rcgen::generate_simple_self_signed(vec!["wss-origin.example".to_owned()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let provider = fulmar_tls::default_provider();

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let identity = Identity::from_cert_chain(vec![cert_der]).unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(Arc::new(identity), key_der)
      .unwrap();
    let acceptor = Acceptor::<N>::new(
      AcceptorOptions::new().with_tls(TlsServer::from_config(server_cfg, &[]).unwrap()),
    )
    .unwrap();

    let origin_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let proxy_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let expected_wss_target = format!("wss-origin.example:{}", origin_addr.port());
    let proxy_task = run_connect_proxy::<N>(&proxy_listener, origin_addr, &expected_wss_target);

    let origin_task = async {
      let (tcp, _) = origin_listener.accept().await.unwrap();
      let tls = acceptor.accept(tcp).await.unwrap();
      let (mut ws, summary) = accept::<N::Runtime, _>(tls, AcceptOptions::new())
        .await
        .unwrap();
      assert_eq!(summary.path(), "/secure");
      while let Some(msg) = ws.next().await {
        let msg = msg.unwrap();
        ws.send(msg).await.unwrap();
      }
      assert!(ws.closed().unwrap().clean());
      drop(ws);
    };

    let client_task = async {
      let url = format!("wss://wss-origin.example:{}/secure", origin_addr.port());
      let proxy = ProxyOptions::new(&format!("http://user:pass@{proxy_addr}")).unwrap();
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(proxy)
          .with_tls(TlsClient::from_config(Arc::new(client_cfg))),
      );
      let (mut ws, _resp) = connect::<N>(&url, opts).await.unwrap();
      assert_eq!(ws.get_ref().info().peer(), Some(proxy_addr));
      assert_eq!(
        ws.get_ref().info().tls().unwrap().server_name(),
        Some("wss-origin.example")
      );
      ws.send_text("hello wss through proxy").await.unwrap();
      assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("hello wss through proxy".into())
      );
      assert!(ws.close(CloseCode::Normal, "done").await.unwrap().clean());
      drop(ws);
    };

    futures_util::future::join3(proxy_task, origin_task, client_task).await;
  }
}

mod tokio {
  #[::tokio::test]
  async fn websocket_through_a_proxy() {
    ::tokio::time::timeout(
      std::time::Duration::from_secs(20),
      super::ws_and_wss_through_proxy::<agnostic_net::tokio::Net>(),
    )
    .await
    .expect("websocket_through_a_proxy (tokio) timed out");
  }
}

mod smol {
  #[test]
  fn websocket_through_a_proxy() {
    ::smol::block_on(super::ws_and_wss_through_proxy::<agnostic_net::smol::Net>());
  }
}
