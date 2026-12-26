#![cfg(feature = "websocket")]

//! End-to-end HTTP + WebSocket tests for `fulmar-http`: `one_port_for_both` (tokio and smol,
//! plaintext and TLS) and `early_frames` (plaintext single-packet and TLS unopened record).

#[cfg(any(feature = "tokio", feature = "smol"))]
mod shared {
  use agnostic_net::{Net, TcpListener as _, TcpStream as _};
  use fulmar_http::{
    AcceptOptions, AcceptorOptions, ConnectInfo, Exchange, Response, ServeOptions, ServerOptions,
    StatusCode, serve,
  };
  use fulmar_net::NetStream;
  use fulmar_reactor::{ClientOptions, CloseCode, Message, client as reactor_client};
  use futures_util::{AsyncRead, AsyncReadExt, AsyncWriteExt};
  use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Poll, Waker},
  };

  type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

  /// Simple runtime-agnostic one-shot stop signal for `serve` tests across `tokio` and `smol`.
  #[derive(Clone)]
  pub struct StopSignal {
    inner: Arc<Mutex<(bool, Option<Waker>)>>,
  }

  impl StopSignal {
    pub fn new() -> Self {
      Self {
        inner: Arc::new(Mutex::new((false, None))),
      }
    }

    pub fn trigger(&self) {
      let waker = {
        let mut guard = self.inner.lock().unwrap();
        guard.0 = true;
        guard.1.take()
      };
      if let Some(waker) = waker {
        waker.wake();
      }
    }

    pub async fn wait(&self) {
      std::future::poll_fn(|cx| {
        let mut guard = self.inner.lock().unwrap();
        if guard.0 {
          return Poll::Ready(());
        }
        guard.1 = Some(cx.waker().clone());
        Poll::Pending
      })
      .await;
    }
  }

  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub fn build_tls_pair(
    provider: fulmar_tls::rustls::crypto::CryptoProvider,
  ) -> (fulmar_http::TlsClient, fulmar_http::TlsServer) {
    use fulmar_http::{TlsClient, TlsServer, Version};
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::Identity,
        pki_types::{CertificateDer, PrivateKeyDer},
      },
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar-http-ws-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let leaf_params =
      CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert: CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();

    let provider = Arc::new(provider);
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap(),
    )
  }

  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  // Each push is independently feature-gated per enabled TLS provider.
  #[allow(clippy::vec_init_then_push)]
  pub fn enabled_providers() -> Vec<fulmar_tls::rustls::crypto::CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    providers
  }

  /// Reads exactly one HTTP head terminated by `\r\n\r\n` without over-reading behind it.
  pub async fn read_http_head<R: AsyncRead + Unpin>(io: &mut R) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
      let n = io.read(&mut byte).await.expect("read HTTP head byte");
      assert!(n > 0, "unexpected EOF while reading HTTP head");
      head.push(byte[0]);
      if head.ends_with(b"\r\n\r\n") {
        return head;
      }
    }
  }

  /// Reads one counted HTTP/1.1 response (status code + body) without over-reading any later bytes.
  async fn read_http_response<R: AsyncRead + Unpin>(io: &mut R) -> (u16, Vec<u8>) {
    let head = read_http_head(io).await;
    let head_str = std::str::from_utf8(&head).expect("ASCII HTTP head");
    let status: u16 = head_str
      .lines()
      .next()
      .expect("status line")
      .split_whitespace()
      .nth(1)
      .expect("status code")
      .parse()
      .expect("numeric status code");
    let content_len: usize = head_str
      .lines()
      .skip(1)
      .find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name
          .trim()
          .eq_ignore_ascii_case("content-length")
          .then(|| value.trim().parse().expect("numeric content-length"))
      })
      .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
      io.read_exact(&mut body).await.expect("read HTTP body");
    }
    (status, body)
  }

  async fn run_one_port_round<N, Spawn>(
    server_options: ServerOptions<N>,
    expect_tls: bool,
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))] tls_client: Option<
      fulmar_http::TlsClient,
    >,
    spawn_detached: Spawn,
  ) where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .expect("bind listener");
    let addr = listener.local_addr().expect("local_addr");
    let stop = StopSignal::new();
    let stop_for_serve = stop.clone();
    let serve_done = StopSignal::new();
    let serve_done_flag = serve_done.clone();
    let open_count = Arc::new(Mutex::new(None));
    let open_count_out = Arc::clone(&open_count);

    let handler = move |exchange: Exchange<N>| async move {
      let (request, responder) = exchange.into_parts();
      if request.head().path() == "/ws" {
        if request.head().fields().get("origin") != Some(b"https://example.com".as_slice()) {
          let _ = responder
            .respond(Response::new(StatusCode::FORBIDDEN).with_body("bad origin"))
            .await;
          return;
        }
        let opts = AcceptOptions::new().with_supported_subprotocols(["chat"]);
        let mut ws = match responder.into_websocket(opts).await {
          Ok(ws) => ws,
          Err(err) => {
            let answer = err.suggested_response();
            if let Some(responder) = err.into_responder() {
              let _ = responder.respond(answer).await;
            }
            return;
          }
        };
        assert_eq!(ws.get_ref().info().tls().is_some(), expect_tls);
        while let Some(res) = ws.next().await {
          match res {
            Ok(Message::Text(text)) => {
              let reply = format!("echo:{}", text.as_str());
              if ws.send_text(&reply).await.is_err() {
                break;
              }
            }
            Ok(Message::Binary(data)) => {
              let mut reply = Vec::with_capacity(1 + data.len());
              reply.push(0xEE);
              reply.extend_from_slice(&data);
              if ws.send_binary(&reply).await.is_err() {
                break;
              }
            }
            Err(_) => break,
          }
        }
        return;
      }

      let body = request.head().path().as_bytes().to_vec();
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
    };

    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(
        listener,
        ServeOptions::new(server_options),
        handler,
        stop_for_serve.wait(),
      )
      .await;
      *open_count_out.lock().unwrap() = Some(open);
      serve_done_flag.trigger();
    }));

    // One single connection: GET /first, GET /second, then WebSocket upgrade + frames both ways.
    let tcp = N::TcpStream::connect(addr).await.expect("connect");
    let mut stream = NetStream::<N::TcpStream>::plain(tcp, ConnectInfo::new(Some(addr)));
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    if let Some(tls) = tls_client {
      stream = tls
        .connect(stream, "localhost", &[fulmar_http::Version::Http11])
        .await
        .expect("TLS client handshake");
    }

    stream
      .write_all(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
      .await
      .unwrap();
    stream.flush().await.unwrap();
    let (status1, body1) = read_http_response(&mut stream).await;
    assert_eq!(status1, 200);
    assert_eq!(body1, b"/first");

    stream
      .write_all(b"GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n")
      .await
      .unwrap();
    stream.flush().await.unwrap();
    let (status2, body2) = read_http_response(&mut stream).await;
    assert_eq!(status2, 200);
    assert_eq!(body2, b"/second");

    let client_opts = ClientOptions::new()
      .with_extra_header("origin", "https://example.com")
      .with_subprotocols(["chat", "other"]);
    let (mut client_ws, connect_resp) =
      reactor_client::<N::Runtime, _>(stream, "localhost", "/ws", client_opts)
        .await
        .expect("WebSocket upgrade on keep-alive connection");
    assert_eq!(connect_resp.subprotocol(), Some("chat"));

    client_ws.send_text("hello-both").await.unwrap();
    match client_ws.next().await {
      Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "echo:hello-both"),
      other => panic!("unexpected text reply: {other:?}"),
    }

    client_ws.send_binary(&[1, 2, 3, 4]).await.unwrap();
    match client_ws.next().await {
      Some(Ok(Message::Binary(data))) => assert_eq!(&data[..], [0xEEu8, 1, 2, 3, 4].as_slice()),
      other => panic!("unexpected binary reply: {other:?}"),
    }

    client_ws.close(CloseCode::Normal, "done").await.unwrap();

    stop.trigger();
    serve_done.wait().await;
    assert_eq!(*open_count.lock().unwrap(), Some(0));
  }

  /// Exercises `one_port_for_both` for plaintext and for every enabled TLS provider.
  pub async fn run_one_port_for_both<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let plain_opts = ServerOptions::<N>::new(AcceptorOptions::new()).unwrap();
    run_one_port_round::<N, _>(
      plain_opts,
      false,
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      None,
      spawn_detached.clone(),
    )
    .await;

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    for provider in enabled_providers() {
      let (tls_client, tls_server) = build_tls_pair(provider);
      let tls_opts = ServerOptions::<N>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
      run_one_port_round::<N, _>(tls_opts, true, Some(tls_client), spawn_detached.clone()).await;
    }
  }

  /// Encodes one RFC 6455 §5.2 masked client text frame with payload length < 126.
  #[cfg(feature = "tokio")]
  fn masked_text_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    assert!(payload.len() < 126);
    let mut frame = Vec::with_capacity(6 + payload.len());
    frame.push(0x81);
    frame.push(0x80 | (payload.len() as u8));
    frame.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
      frame.push(b ^ mask[idx % 4]);
    }
    frame
  }

  /// Exercises `early_frames` over plaintext and (when TLS is compiled) over TLS with an unopened
  /// TLS record waiting in the stream's window when the stream changes hands.
  #[cfg(feature = "tokio")]
  pub async fn run_early_frames_tokio() {
    use fulmar_http::ServerConnection;
    use fulmar_reactor::{ClientRole, Negotiated, WebSocket};

    type TokioNet = agnostic_net::tokio::Net;
    type TokioRt = <TokioNet as Net>::Runtime;
    type TokioTcp = <TokioNet as Net>::TcpStream;

    let upgrade_req = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
      Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
      Sec-WebSocket-Version: 13\r\n\r\n";

    // 1. Plaintext: HTTP upgrade request and first masked WebSocket frame in one single write.
    {
      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .expect("bind");
      let addr = listener.local_addr().unwrap();
      let server_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

      let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
      let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
          .await
          .unwrap();
        ready_rx.await.unwrap();

        let ex = conn.next_request().await.unwrap().expect("exchange");
        let (_req, resp) = ex.into_parts();
        let mut ws = resp
          .into_websocket(AcceptOptions::new())
          .await
          .expect("into_websocket");

        match ws.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "early-plain"),
          other => panic!("expected early-plain once, got {other:?}"),
        }
        ws.send_text("ack-plain").await.unwrap();

        // Next message must be `second-plain`, proving `early-plain` was not duplicated.
        match ws.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "second-plain"),
          other => panic!("expected second-plain, got {other:?}"),
        }
        assert!(ws.next().await.is_none());
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let tcp = <TokioNet as Net>::TcpStream::connect(addr).await.unwrap();
      let mut client = NetStream::<TokioTcp>::plain(tcp, ConnectInfo::new(Some(addr)));
      let mut combined = upgrade_req.to_vec();
      combined.extend_from_slice(&masked_text_frame(b"early-plain", [0x12, 0x34, 0x56, 0x78]));
      client.write_all(&combined).await.unwrap();
      client.flush().await.unwrap();
      let _ = ready_tx.send(());

      let head = read_http_head(&mut client).await;
      assert!(head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

      let mut client_ws = WebSocket::<TokioRt, ClientRole, _>::after_handshake(
        client,
        &Negotiated::none(),
        &ClientOptions::new(),
      );
      match client_ws.next().await {
        Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "ack-plain"),
        other => panic!("unexpected client reply: {other:?}"),
      }
      client_ws.send_text("second-plain").await.unwrap();
      client_ws.close(CloseCode::Normal, "bye").await.unwrap();
      server_task.await.unwrap();
    }

    // 2. TLS with an unopened TLS record sitting in the stream's window at handover (deterministic
    //    `http-sim` link proving `filled: 0` at handover) AND end-to-end through `fulmar-http`.
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    for (idx, provider) in enabled_providers().into_iter().enumerate() {
      use fulmar_http::Version;

      let (tls_client, tls_server) = build_tls_pair(provider);

      // 2a. Deterministic `http-sim` link: TLS Record 1 (HTTP head) and TLS Record 2 (early frame)
      //     are both buffered before `next_request` runs, so Record 2 stays sealed at handover.
      {
        let (client_sim, server_sim) = http_sim::link(50_000 + idx as u64, http_sim::Plan::new());
        let client_plain = NetStream::<TokioTcp>::boxed(client_sim, ConnectInfo::new(None));
        let server_plain = NetStream::<TokioTcp>::boxed(server_sim, ConnectInfo::new(None));

        let (client_tls_res, server_tls_res) = tokio::join!(
          tls_client.connect(client_plain, "localhost", &[Version::Http11]),
          tls_server.accept(server_plain),
        );
        let mut client_tls = client_tls_res.expect("client TLS handshake");
        let server_tls = server_tls_res.expect("server TLS handshake");

        client_tls.write_all(upgrade_req).await.unwrap();
        client_tls.flush().await.unwrap();
        let early_frame = masked_text_frame(b"early-tls", [0xAA, 0xBB, 0xCC, 0xDD]);
        client_tls.write_all(&early_frame).await.unwrap();
        client_tls.flush().await.unwrap();

        let (client_closed_tx, client_closed_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
          let mut conn = fulmar_h1::ServerConnection::<TokioNet>::new(
            server_tls,
            &fulmar_h1::ServerOptions::new(),
          );
          let ex = conn.next_request().await.unwrap().expect("TLS exchange");
          let (_req, resp) = ex.into_parts();
          let mut ws = resp
            .into_websocket(AcceptOptions::new())
            .await
            .expect("TLS into_websocket");

          let stream_dbg = format!("{:?}", ws.get_ref());
          assert!(
            stream_dbg.contains("filled: 0"),
            "second TLS record should still be sealed (unopened) at handover, got: {stream_dbg}"
          );

          match ws.next().await {
            Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "early-tls"),
            other => panic!("expected early-tls once, got {other:?}"),
          }
          ws.send_text("ack-tls").await.unwrap();

          match ws.next().await {
            Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "second-tls"),
            other => panic!("expected second-tls, got {other:?}"),
          }
          assert!(ws.next().await.is_none());
          assert!(conn.next_request().await.unwrap().is_none());
          // Keep the simulated TLS end alive until the client finishes sending its close_notify.
          let _ = client_closed_rx.await;
        });

        let head = read_http_head(&mut client_tls).await;
        assert!(head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

        let mut client_ws = WebSocket::<TokioRt, ClientRole, _>::after_handshake(
          client_tls,
          &Negotiated::none(),
          &ClientOptions::new(),
        );
        match client_ws.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "ack-tls"),
          other => panic!("unexpected TLS client reply: {other:?}"),
        }
        client_ws.send_text("second-tls").await.unwrap();
        client_ws.close(CloseCode::Normal, "bye").await.unwrap();
        let _ = client_closed_tx.send(());
        server_task.await.unwrap();
      }

      // 2b. Live loopback TCP through `fulmar_http::ServerConnection::accept` and `Upgraded`.
      {
        let listener =
          <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind");
        let addr = listener.local_addr().unwrap();
        let server_opts =
          ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (client_closed_tx, client_closed_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
          let (tcp, _) = listener.accept().await.unwrap();
          let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
            .await
            .unwrap();
          ready_rx.await.unwrap();

          let ex = conn.next_request().await.unwrap().expect("TLS exchange");
          let (_req, resp) = ex.into_parts();
          let mut ws = resp
            .into_websocket(AcceptOptions::new())
            .await
            .expect("fulmar-http TLS into_websocket");
          assert!(ws.get_ref().info().tls().is_some());

          match ws.next().await {
            Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "early-tls-http"),
            other => panic!("expected early-tls-http once, got {other:?}"),
          }
          ws.send_text("ack-tls-http").await.unwrap();

          match ws.next().await {
            Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "second-tls-http"),
            other => panic!("expected second-tls-http, got {other:?}"),
          }
          assert!(ws.next().await.is_none());
          assert!(conn.next_request().await.unwrap().is_none());
          // Keep the accepted TLS socket alive until the client finishes sending its close_notify.
          let _ = client_closed_rx.await;
        });

        let tcp = <TokioNet as Net>::TcpStream::connect(addr).await.unwrap();
        let plain = NetStream::<TokioTcp>::plain(tcp, ConnectInfo::new(Some(addr)));
        let mut client_tls = tls_client
          .connect(plain, "localhost", &[Version::Http11])
          .await
          .expect("client TLS handshake");

        client_tls.write_all(upgrade_req).await.unwrap();
        client_tls.flush().await.unwrap();
        let early_frame = masked_text_frame(b"early-tls-http", [0x55, 0x66, 0x77, 0x88]);
        client_tls.write_all(&early_frame).await.unwrap();
        client_tls.flush().await.unwrap();
        let _ = ready_tx.send(());

        let head = read_http_head(&mut client_tls).await;
        assert!(head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

        let mut client_ws = WebSocket::<TokioRt, ClientRole, _>::after_handshake(
          client_tls,
          &Negotiated::none(),
          &ClientOptions::new(),
        );
        match client_ws.next().await {
          Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), "ack-tls-http"),
          other => panic!("unexpected client reply: {other:?}"),
        }
        client_ws.send_text("second-tls-http").await.unwrap();
        client_ws.close(CloseCode::Normal, "bye").await.unwrap();
        let _ = client_closed_tx.send(());
        server_task.await.unwrap();
      }
    }
  }
}

#[cfg(feature = "tokio")]
mod tokio_tests {
  use super::shared;

  type TokioNet = agnostic_net::tokio::Net;

  #[tokio::test]
  async fn one_port_for_both() {
    shared::run_one_port_for_both::<TokioNet, _>(|fut| {
      tokio::spawn(fut);
    })
    .await;
  }

  #[tokio::test]
  async fn early_frames() {
    shared::run_early_frames_tokio().await;
  }
}

#[cfg(feature = "smol")]
mod smol_tests {
  use super::shared;

  type SmolNet = agnostic_net::smol::Net;

  #[test]
  fn one_port_for_both() {
    smol::block_on(shared::run_one_port_for_both::<SmolNet, _>(|fut| {
      smol::spawn(fut).detach();
    }));
  }
}
