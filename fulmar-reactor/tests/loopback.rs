//! ws:// integration over real TCP loopbacks, exercised on both runtimes.

use std::{
  future::Future,
  io,
  net::SocketAddr,
  pin::Pin,
  sync::{Arc, Mutex},
  time::Duration,
};

use agnostic_net::{Net, TcpListener as _, TcpStream as _};
use fulmar_proto::ErrorKind;
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, DialOptions, HeadView, Message, OwnedHead,
  accept, accept_pending, client, connect, net::Resolve,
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

struct RecordingResolver {
  addr: SocketAddr,
  seen: Arc<Mutex<Vec<(String, u16)>>>,
}

impl Resolve for RecordingResolver {
  fn resolve(
    &self,
    host: &str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    self.seen.lock().unwrap().push((host.to_owned(), port));
    let addr = self.addr;
    Box::pin(async move { Ok(vec![addr]) })
  }
}

async fn dial_error_suite<N: Net>() {
  // 1. Unresolvable host -> `Dial(Resolve)`.
  let err = connect::<N>("ws://no-such-host.invalid/", ClientOptions::new())
    .await
    .unwrap_err();
  match err {
    ConnectError::Dial(dial) => assert_eq!(dial.kind(), ErrorKind::Resolve),
    other => panic!("expected Dial(Resolve), got {other:?}"),
  }

  // 2. Port nobody listens on -> `Dial(Connect)`.
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let closed_port = listener.local_addr().unwrap().port();
  drop(listener);
  let url = format!("ws://127.0.0.1:{closed_port}/");
  let err = connect::<N>(&url, ClientOptions::new()).await.unwrap_err();
  match err {
    ConnectError::Dial(dial) => {
      assert_eq!(dial.kind(), ErrorKind::Connect);
      assert!(std::error::Error::source(&dial).is_some());
    }
    other => panic!("expected Dial(Connect), got {other:?}"),
  }

  // 3. Invalid dial options -> `InvalidOptions`.
  let bad_opts =
    ClientOptions::new().with_dial(DialOptions::new().with_attempt_delay(Duration::ZERO));
  let err = connect::<N>("ws://127.0.0.1:80/", bad_opts)
    .await
    .unwrap_err();
  match err {
    ConnectError::InvalidOptions(opt) => assert_eq!(opt.option(), "attempt_delay"),
    other => panic!("expected InvalidOptions, got {other:?}"),
  }

  // 4 & 5. TLS failures: wrong certificate name (`Tls`) and silent peer (`Timeout(Tls)`).
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  {
    use fulmar_proto::{Phase, Timeouts};
    use fulmar_reactor::net::{Acceptor, AcceptorOptions, TlsClient, TlsServer};
    use fulmar_tls::{
      RecordIoError, SystemClock,
      rustls::{
        self, ClientConfig, RootCertStore, ServerConfig, crypto::Identity, error::CertificateError,
        pki_types::PrivateKeyDer,
      },
    };

    // 4. Certificate for `other.example`, dialed as `localhost`: `Dial(Tls)`.
    let certified = rcgen::generate_simple_self_signed(vec!["other.example".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let provider = fulmar_tls::default_provider();
    let identity = Identity::from_cert_chain(vec![cert_der.clone()]).unwrap();
    let server_config =
      ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_no_client_auth()
        .with_single_cert(Arc::new(identity), key_der)
        .unwrap();
    let acceptor = Acceptor::<N>::new(
      AcceptorOptions::new().with_tls(TlsServer::from_config(server_config, &[]).unwrap()),
    )
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_config = ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();

    let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let resolver = Arc::new(RecordingResolver { addr, seen });
    let url = format!("wss://localhost:{}/", addr.port());

    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let _ = acceptor.accept(tcp).await;
    };
    let dial_client = async {
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_resolver(resolver)
          .with_tls(TlsClient::from_config(Arc::new(client_config))),
      );
      connect::<N>(&url, opts).await
    };
    let ((), result) = futures_util::join!(server, dial_client);
    let dial = match result {
      Err(ConnectError::Dial(dial)) => dial,
      Err(other) => panic!("expected Dial(Tls), got {other:?}"),
      Ok(_) => panic!("certificate for another name was accepted"),
    };
    assert_eq!(dial.kind(), ErrorKind::Tls);
    let source =
      std::error::Error::source(&dial).and_then(|inner| inner.downcast_ref::<RecordIoError>());
    assert!(
      matches!(
        source,
        Some(RecordIoError::Tls(rustls::Error::InvalidCertificate(
          CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        )))
      ),
      "expected name mismatch certificate error, got {dial:?} ({source:?})"
    );

    // 5. Server accepts and stays silent -> `Dial(Timeout(Tls))`.
    let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = futures_channel::oneshot::channel::<()>();
    let silent_server = async {
      let (_tcp, _) = listener.accept().await.unwrap();
      let _ = done_rx.await;
    };
    let timeout_client = async {
      let url = format!("wss://127.0.0.1:{port}/");
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_timeouts(Timeouts::client().with_tls(Some(Duration::from_millis(100)))),
      );
      let res = connect::<N>(&url, opts).await;
      let _ = done_tx.send(());
      res
    };
    let ((), result) = futures_util::join!(silent_server, timeout_client);
    match result {
      Err(ConnectError::Dial(dial)) => assert_eq!(dial.kind(), ErrorKind::Timeout(Phase::Tls)),
      Err(other) => panic!("expected Dial(Timeout(Tls)), got {other:?}"),
      Ok(_) => panic!("silent TLS server unexpectedly connected"),
    }
  }
}

mod tokio_dial {
  use super::dial_error_suite;

  #[tokio::test]
  async fn a_dial_says_where_it_failed() {
    dial_error_suite::<agnostic_net::tokio::Net>().await;
  }
}

mod smol_dial {
  use super::dial_error_suite;

  #[test]
  fn a_dial_says_where_it_failed() {
    smol::block_on(dial_error_suite::<agnostic_net::smol::Net>());
  }
}

// `client` and `accept` still work over a caller-provided TLS stream from
// `futures-rustls` and rustls 0.23, independent of `fulmar-net`'s rustls 0.24.
#[tokio::test]
async fn a_tls_stream_of_your_own() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
  let cert_der = certified.cert.der().clone();
  let key_der =
    rustls_0_23::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
  let provider = Arc::new(rustls_0_23::crypto::aws_lc_rs::default_provider());

  let server_config = rustls_0_23::ServerConfig::builder_with_provider(Arc::clone(&provider))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .unwrap();
  let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(server_config));

  let mut roots = rustls_0_23::RootCertStore::empty();
  roots.add(cert_der).unwrap();
  let client_config = rustls_0_23::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  let connector = futures_rustls::TlsConnector::from(Arc::new(client_config));

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let (mut ws, summary) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
    assert_eq!(summary.path(), "/custom");
    while let Some(msg) = ws.next().await {
      ws.send(msg.unwrap()).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
  };

  let client_task = async {
    let tcp = <N as Net>::TcpStream::connect(addr).await.unwrap();
    let domain = rustls_0_23::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(domain, tcp).await.unwrap();
    let (mut ws, _) = client::<Rt, _>(tls, "localhost", "/custom", ClientOptions::new())
      .await
      .unwrap();
    ws.send_text("rustls 0.23 stream").await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text("rustls 0.23 stream".into())
    );
    assert!(ws.close(CloseCode::Normal, "bye").await.unwrap().clean());
  };

  tokio::time::timeout(Duration::from_secs(20), async {
    futures_util::join!(server, client_task);
  })
  .await
  .expect("custom futures-rustls stream timed out");
}

// `Origin` lowercases the host for resolution/SNI, while the HTTP `Host` field
// and request target go out verbatim as given in the URL.
#[tokio::test]
async fn the_host_goes_out_as_given() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let port = addr.port();
  let expected_host = format!("LocalHost:{port}");

  let seen = Arc::new(Mutex::new(Vec::new()));
  let resolver = Arc::new(RecordingResolver {
    addr,
    seen: Arc::clone(&seen),
  });

  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let (mut ws, summary) = accept::<Rt, _>(tcp, AcceptOptions::new()).await.unwrap();
    let view = summary.head().view();
    assert_eq!(view.header("host"), Some(expected_host.as_bytes()));
    assert_eq!(
      view.request_line().unwrap().target.path_and_query(),
      Some("/a%2Fb?q=%20")
    );
    assert_eq!(summary.host(), expected_host);
    assert_eq!(summary.path(), "/a%2Fb");
    assert_eq!(summary.query(), Some("q=%20"));
    while let Some(msg) = ws.next().await {
      ws.send(msg.unwrap()).await.unwrap();
    }
  };

  let client_task = async {
    let url = format!("ws://LocalHost:{port}/a%2Fb?q=%20");
    let opts = ClientOptions::new().with_dial(DialOptions::new().with_resolver(resolver));
    let (mut ws, _) = connect::<N>(&url, opts).await.unwrap();
    assert!(ws.close(CloseCode::Normal, "").await.unwrap().clean());
  };

  tokio::time::timeout(Duration::from_secs(10), async {
    futures_util::join!(server, client_task);
  })
  .await
  .expect("host-case check timed out");

  assert_eq!(*seen.lock().unwrap(), vec![("localhost".to_owned(), port)]);
}
