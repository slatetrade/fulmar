//! wss:// integration over real TCP loopbacks with rcgen certs, both runtimes,
//! over rustls 0.24 via `fulmar-net` and `fulmar-tls`.

#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use std::{
  borrow::Cow,
  future::Future,
  io,
  net::SocketAddr,
  pin::Pin,
  sync::{Arc, Mutex},
  time::Duration,
};

use agnostic_net::{Net, TcpListener as _};
use fulmar_proto::ErrorKind;
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, DialOptions, Message, accept, connect,
  net::{Acceptor, AcceptorOptions, Resolve, TlsClient, TlsServer},
};
use fulmar_tls::{
  RecordIoError, SystemClock,
  rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    crypto::{
      Credentials, CryptoProvider, Identity, SelectedCredential, SingleCredential, kx::NamedGroup,
    },
    enums::ApplicationProtocol,
    error::CertificateError,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{ClientHello, ServerCredentialResolver},
  },
};

struct FixedResolver(SocketAddr);

impl Resolve for FixedResolver {
  fn resolve(
    &self,
    _host: &str,
    _port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    let addr = self.0;
    Box::pin(async move { Ok(vec![addr]) })
  }
}

/// A self-signed certificate for `localhost` and its private key.
fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
  let cert_der = certified.cert.der().clone();
  let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
  (cert_der, key_der)
}

/// A rustls 0.24 client configuration trusting `cert_der` over `provider`.
fn client_config_trusting(
  provider: Arc<CryptoProvider>,
  cert_der: CertificateDer<'static>,
) -> ClientConfig {
  let mut roots = RootCertStore::empty();
  roots.add(cert_der).unwrap();
  ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap()
}

/// A `fulmar-net` server acceptor presenting `cert_der` over `provider`.
fn tls_acceptor<N: Net>(
  provider: Arc<CryptoProvider>,
  cert_der: CertificateDer<'static>,
  key_der: PrivateKeyDer<'static>,
) -> Acceptor<N> {
  let identity = Identity::from_cert_chain(vec![cert_der]).unwrap();
  let server_config = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), key_der)
    .unwrap();
  let tls = TlsServer::from_config(server_config, &[]).unwrap();
  Acceptor::new(AcceptorOptions::new().with_tls(tls)).unwrap()
}

async fn wss_suite<N: Net>() {
  let (cert_der, key_der) = self_signed();
  let provider = fulmar_tls::default_provider();
  let acceptor = tls_acceptor::<N>(Arc::clone(&provider), cert_der.clone(), key_der);
  let client_config = client_config_trusting(provider, cert_der);

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let port = addr.port();

  let server = async {
    let (tcp, _peer) = listener.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let (mut ws, summary) = accept::<<N as Net>::Runtime, _>(tls, AcceptOptions::new())
      .await
      .unwrap();
    assert_eq!(summary.path(), "/secure");
    while let Some(msg) = ws.next().await {
      let m = msg.unwrap();
      ws.send(m).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
  };

  let client = async {
    let url = format!("wss://localhost:{port}/secure");
    let opts = ClientOptions::new().with_dial(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(addr)))
        .with_tls(TlsClient::from_config(Arc::new(client_config))),
    );
    let (mut ws, _resp) = connect::<N>(&url, opts).await.unwrap();
    assert!(ws.get_ref().info().tls().is_some());
    ws.send_text("over tls").await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("over tls"));
    assert!(ws.close(CloseCode::Normal, "bye").await.unwrap().clean());
  };

  futures_util::join!(server, client);
}

#[tokio::test]
async fn wss_loopback_tokio() {
  tokio::time::timeout(
    Duration::from_secs(20),
    wss_suite::<agnostic_net::tokio::Net>(),
  )
  .await
  .expect("wss loopback timed out");
}

#[test]
fn wss_loopback_smol() {
  smol::block_on(wss_suite::<agnostic_net::smol::Net>());
}

/// The default TLS configuration against a server whose certificate no webpki
/// root vouches for.
async fn default_connector_against_an_unknown_certificate<N: Net>() {
  let (cert_der, key_der) = self_signed();
  let acceptor = tls_acceptor::<N>(fulmar_tls::default_provider(), cert_der, key_der);
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!(
    "wss://127.0.0.1:{}/secure",
    listener.local_addr().unwrap().port()
  );

  let server = async {
    let (tcp, _peer) = listener.accept().await.unwrap();
    // The client refuses the certificate, so this handshake fails too.
    let _ = acceptor.accept(tcp).await;
  };
  let ((), result) = futures_util::join!(server, connect::<N>(&url, ClientOptions::new()));

  let dial = match result {
    Err(ConnectError::Dial(dial)) => dial,
    Err(other) => panic!("expected the TLS handshake to fail as Dial, got {other:?}"),
    Ok(_) => panic!("a certificate no webpki root vouches for was accepted"),
  };
  assert_eq!(dial.kind(), ErrorKind::Tls);
  let verdict =
    std::error::Error::source(&dial).and_then(|inner| inner.downcast_ref::<RecordIoError>());
  assert!(
    matches!(
      verdict,
      Some(RecordIoError::Tls(rustls::Error::InvalidCertificate(
        CertificateError::UnknownIssuer
      )))
    ),
    "expected the webpki roots to refuse the issuer, got {dial:?} ({verdict:?})"
  );
}

// With both provider features on (`--all-features`), `fulmar-tls` chooses
// aws-lc-rs cleanly without panicking and gets as far as verifying the
// server's certificate against the webpki roots.
#[tokio::test]
async fn the_default_connector_answers_an_unknown_certificate_without_panicking() {
  tokio::time::timeout(
    Duration::from_secs(20),
    default_connector_against_an_unknown_certificate::<agnostic_net::tokio::Net>(),
  )
  .await
  .expect("the refused wss:// connection timed out");
}

/// aws-lc-rs offering one key-exchange group, X25519MLKEM768, which ring does
/// not implement.
#[cfg(feature = "tls-aws-lc-rs")]
fn mlkem_only_provider() -> CryptoProvider {
  CryptoProvider {
    kx_groups: Cow::Owned(vec![fulmar_tls::rustls_aws_lc_rs::kx_group::X25519MLKEM768]),
    ..fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
  }
}

// An X25519MLKEM768-only server against the default configuration: under
// `tls-aws-lc-rs`, aws-lc-rs wins even with `tls-ring` also enabled, so key
// exchange succeeds and the handshake reaches certificate verification, where
// webpki roots refuse the self-signed issuer.
#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn an_mlkem_only_server_reaches_certificate_verification_by_default() {
  type N = agnostic_net::tokio::Net;

  let (cert_der, key_der) = self_signed();
  let acceptor = tls_acceptor::<N>(Arc::new(mlkem_only_provider()), cert_der, key_der);
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("wss://127.0.0.1:{}/", listener.local_addr().unwrap().port());

  let server = async {
    let (tcp, _peer) = listener.accept().await.unwrap();
    let _ = acceptor.accept(tcp).await;
  };
  let ((), result) = tokio::time::timeout(Duration::from_secs(20), async {
    futures_util::join!(server, connect::<N>(&url, ClientOptions::new()))
  })
  .await
  .expect("the refused wss:// connection timed out");

  let dial = match result {
    Err(ConnectError::Dial(dial)) => dial,
    Err(other) => panic!("expected the TLS handshake to fail as Dial, got {other:?}"),
    Ok(_) => panic!("a certificate no webpki root vouches for was accepted"),
  };
  assert_eq!(dial.kind(), ErrorKind::Tls);
  let verdict =
    std::error::Error::source(&dial).and_then(|inner| inner.downcast_ref::<RecordIoError>());
  assert!(
    matches!(
      verdict,
      Some(RecordIoError::Tls(rustls::Error::InvalidCertificate(
        CertificateError::UnknownIssuer
      )))
    ),
    "expected key exchange to pass and the webpki roots to refuse the issuer, got {dial:?} ({verdict:?})"
  );
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ObservedAlpn {
  Uncalled,
  None,
  Some(Vec<Vec<u8>>),
}

type ObservedGroups = Arc<Mutex<Option<Vec<NamedGroup>>>>;

#[derive(Debug)]
struct RecordingResolver {
  inner: SingleCredential,
  alpn: Arc<Mutex<ObservedAlpn>>,
  named_groups: ObservedGroups,
}

impl ServerCredentialResolver for RecordingResolver {
  fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, rustls::Error> {
    let alpn = match client_hello.alpn() {
      None => ObservedAlpn::None,
      Some(protocols) => ObservedAlpn::Some(protocols.map(<[u8]>::to_vec).collect()),
    };
    *self.alpn.lock().unwrap() = alpn;
    *self.named_groups.lock().unwrap() = client_hello.named_groups().map(<[NamedGroup]>::to_vec);
    self.inner.resolve(client_hello)
  }
}

fn recording_acceptor<N: Net>(
  cert_der: CertificateDer<'static>,
  key_der: PrivateKeyDer<'static>,
) -> (Acceptor<N>, Arc<Mutex<ObservedAlpn>>, ObservedGroups) {
  let provider = fulmar_tls::default_provider();
  let identity = Arc::new(Identity::from_cert_chain(vec![cert_der]).unwrap());
  let credentials = Credentials::from_der(identity, key_der, &provider).unwrap();
  let alpn = Arc::new(Mutex::new(ObservedAlpn::Uncalled));
  let named_groups = Arc::new(Mutex::new(None));
  let resolver = RecordingResolver {
    inner: SingleCredential::from(credentials),
    alpn: Arc::clone(&alpn),
    named_groups: Arc::clone(&named_groups),
  };
  let server_config = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_server_credential_resolver(Arc::new(resolver))
    .unwrap();
  let tls = TlsServer::from_config(server_config, &[]).unwrap();
  (
    Acceptor::new(AcceptorOptions::new().with_tls(tls)).unwrap(),
    alpn,
    named_groups,
  )
}

/// A provider restricted to a single key-exchange group (`secp384r1`), which is
/// supported by both aws-lc-rs and ring and is distinct from either's default
/// list.
fn secp384r1_only_provider() -> CryptoProvider {
  #[cfg(feature = "tls-aws-lc-rs")]
  {
    CryptoProvider {
      kx_groups: Cow::Owned(vec![fulmar_tls::rustls_aws_lc_rs::kx_group::SECP384R1]),
      ..fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
    }
  }
  #[cfg(not(feature = "tls-aws-lc-rs"))]
  {
    CryptoProvider {
      kx_groups: Cow::Owned(vec![fulmar_tls::rustls_ring::kx_group::SECP384R1]),
      ..fulmar_tls::rustls_ring::DEFAULT_PROVIDER
    }
  }
}

#[tokio::test]
async fn a_configuration_of_your_own_is_used() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let (cert_der, key_der) = self_signed();
  let (acceptor, _alpn, named_groups) = recording_acceptor::<N>(cert_der.clone(), key_der);
  let client_config = client_config_trusting(Arc::new(secp384r1_only_provider()), cert_der);

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let url = format!("wss://localhost:{}/custom-kx", addr.port());

  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let (mut ws, _) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
    while let Some(msg) = ws.next().await {
      ws.send(msg.unwrap()).await.unwrap();
    }
  };
  let client = async {
    let opts = ClientOptions::new().with_dial(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(addr)))
        .with_tls(TlsClient::from_config(Arc::new(client_config))),
    );
    let (mut ws, _) = connect::<N>(&url, opts).await.unwrap();
    ws.send_text("p384").await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("p384"));
    assert!(ws.close(CloseCode::Normal, "").await.unwrap().clean());
  };

  tokio::time::timeout(Duration::from_secs(20), async {
    futures_util::join!(server, client);
  })
  .await
  .expect("custom-configuration handshake timed out");

  assert_eq!(
    *named_groups.lock().unwrap(),
    Some(vec![NamedGroup::secp384r1]),
    "server must see only the caller's single key-exchange group"
  );
}

#[tokio::test]
async fn no_alpn_goes_out() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let (cert_der, key_der) = self_signed();
  let (acceptor, alpn, _named_groups) = recording_acceptor::<N>(cert_der.clone(), key_der);
  // Populate `alpn_protocols` on the caller's config to prove `connect` passes
  // an empty per-connection ALPN offer and sends no ALPN extension at all.
  let mut client_config = client_config_trusting(fulmar_tls::default_provider(), cert_der);
  client_config.alpn_protocols = vec![ApplicationProtocol::Http2, ApplicationProtocol::Http11];

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let url = format!("wss://localhost:{}/no-alpn", addr.port());

  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let (mut ws, _) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
    while let Some(msg) = ws.next().await {
      ws.send(msg.unwrap()).await.unwrap();
    }
  };
  let client = async {
    let opts = ClientOptions::new().with_dial(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(addr)))
        .with_tls(TlsClient::from_config(Arc::new(client_config))),
    );
    let (mut ws, _) = connect::<N>(&url, opts).await.unwrap();
    assert_eq!(ws.get_ref().info().version(), None);
    ws.send_text("no alpn").await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("no alpn"));
    assert!(ws.close(CloseCode::Normal, "").await.unwrap().clean());
  };

  tokio::time::timeout(Duration::from_secs(20), async {
    futures_util::join!(server, client);
  })
  .await
  .expect("no-alpn handshake timed out");

  assert_eq!(
    *alpn.lock().unwrap(),
    ObservedAlpn::None,
    "ClientHello must carry no ALPN extension"
  );
}

#[tokio::test]
async fn sessions_are_shared() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let (cert_der, key_der) = self_signed();
  let provider = fulmar_tls::default_provider();
  let acceptor = tls_acceptor::<N>(Arc::clone(&provider), cert_der.clone(), key_der);
  let client_config = client_config_trusting(provider, cert_der);

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let url = format!("wss://localhost:{}/resume", addr.port());

  let opts = ClientOptions::new().with_dial(
    DialOptions::new()
      .with_resolver(Arc::new(FixedResolver(addr)))
      .with_tls(TlsClient::from_config(Arc::new(client_config))),
  );

  let first_opts = opts.clone();
  let second_opts = opts;

  let server = async {
    for _ in 0..2 {
      let (tcp, _) = listener.accept().await.unwrap();
      let tls = acceptor.accept(tcp).await.unwrap();
      let (mut ws, _) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
      while let Some(msg) = ws.next().await {
        ws.send(msg.unwrap()).await.unwrap();
      }
      assert!(ws.closed().unwrap().clean());
    }
  };

  let client = async {
    // First connection establishes a full TLS session and receives session tickets.
    let (mut ws1, _) = connect::<N>(&url, first_opts).await.unwrap();
    let tls1 = ws1.get_ref().info().tls().expect("first connection is TLS");
    assert!(
      !tls1.is_resumed(),
      "first connection must be a full handshake"
    );
    ws1.send_text("first").await.unwrap();
    assert_eq!(ws1.next().await.unwrap().unwrap(), Message::text("first"));
    assert!(ws1.close(CloseCode::Normal, "1").await.unwrap().clean());

    // Second connection uses another clone of the same `ClientOptions` and resumes.
    let (mut ws2, _) = connect::<N>(&url, second_opts).await.unwrap();
    let tls2 = ws2
      .get_ref()
      .info()
      .tls()
      .expect("second connection is TLS");
    assert!(
      tls2.is_resumed(),
      "second connection with cloned ClientOptions must resume the TLS session"
    );
    ws2.send_text("second").await.unwrap();
    assert_eq!(ws2.next().await.unwrap().unwrap(), Message::text("second"));
    assert!(ws2.close(CloseCode::Normal, "2").await.unwrap().clean());
  };

  tokio::time::timeout(Duration::from_secs(20), async {
    futures_util::join!(server, client);
  })
  .await
  .expect("session resumption timed out");
}

#[tokio::test]
async fn wss_upgrade_settles_tls_receive_window_and_preserves_pipelined_frames() {
  use fulmar_reactor::{
    ServerRole, WebSocket,
    proto::{
      Connection, ConnectionConfig,
      connection::role,
      handshake::{
        ExtraHeaders,
        h1::{Accept, ServerHandshake, ServerProgress},
      },
    },
  };
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use std::time::Instant;

  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  tokio::time::timeout(Duration::from_secs(20), async {
    let (cert_der, key_der) = self_signed();
    let provider = fulmar_tls::default_provider();
    let acceptor = tls_acceptor::<N>(Arc::clone(&provider), cert_der.clone(), key_der);
    let client_config = Arc::new(client_config_trusting(provider, cert_der));

    let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("wss://localhost:{}/settle", addr.port());

    let make_opts = || {
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_resolver(Arc::new(FixedResolver(addr)))
          .with_tls(TlsClient::from_config(Arc::clone(&client_config))),
      )
    };

    // Part 1: an idle WSS connection releases its empty 68 KiB thread-lent TLS
    // receive window immediately on return from `connect`.
    {
      let (checked_tx, checked_rx) = futures_channel::oneshot::channel::<()>();
      let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let (mut ws, _) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
        let _ = checked_rx.await;
        while let Some(msg) = ws.next().await {
          ws.send(msg.unwrap()).await.unwrap();
        }
        assert!(ws.closed().unwrap().clean());
      };

      let client = async {
        let (mut ws, _) = connect::<N>(&url, make_opts()).await.unwrap();
        let dbg = format!("{:?}", ws.get_ref());
        assert!(
          dbg.contains("Window { len: 0, capacity: 0 }"),
          "idle WSS connection must release its empty TLS receive window after upgrade, got: {dbg}"
        );
        let _ = checked_tx.send(());
        ws.send_text("after-settle").await.unwrap();
        assert_eq!(
          ws.next().await.unwrap().unwrap(),
          Message::text("after-settle")
        );
        assert!(ws.close(CloseCode::Normal, "bye").await.unwrap().clean());
      };

      futures_util::join!(server, client);
    }

    // Part 2: a >4 KiB frame pipelined behind the 101 in the same TLS record
    // survives `stream.settle()` while still returning the 68 KiB lent buffer.
    {
      let expected = "p".repeat(10 * 1024);
      let server_payload = expected.clone();

      let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut hs = ServerHandshake::new();
        let mut acc = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
          let got = tls.read(&mut chunk).await.unwrap();
          assert!(got > 0, "client upgrade request reached server");
          acc.extend_from_slice(&chunk[..got]);
          match hs.handle(&acc).unwrap() {
            ServerProgress::NeedMore => continue,
            ServerProgress::Upgrade(mut pending) => {
              pending.validate_accept(&Accept::new()).unwrap();
              break;
            }
            other => panic!("expected Upgrade request, got {other:?}"),
          }
        }

        let mut resp_buf = vec![0u8; 4096];
        let (resp_len, negotiated) = hs
          .encode_response(&ExtraHeaders::from(&[][..]), &mut resp_buf)
          .unwrap();

        let mut conn = Connection::new(
          &negotiated,
          ConnectionConfig::new(),
          role::Server::new(),
          Instant::now(),
        );
        let mut frame_buf = vec![0u8; server_payload.len() + 64];
        let frame_len = conn.encode_text(&server_payload, &mut frame_buf).unwrap();

        let mut combined = Vec::with_capacity(resp_len + frame_len);
        combined.extend_from_slice(&resp_buf[..resp_len]);
        combined.extend_from_slice(&frame_buf[..frame_len]);
        tls.write_all(&combined).await.unwrap();
        tls.flush().await.unwrap();

        let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
          tls,
          &negotiated,
          &AcceptOptions::new(),
        );
        while let Some(msg) = ws.next().await {
          ws.send(msg.unwrap()).await.unwrap();
        }
        assert!(ws.closed().unwrap().clean());
      };

      let client = async {
        let (mut ws, _) = connect::<N>(&url, make_opts()).await.unwrap();
        let dbg = format!("{:?}", ws.get_ref());
        assert!(
          !dbg.contains("capacity: 69632"),
          "pipelined WSS connection must release the 68 KiB thread-lent buffer on settle, got: {dbg}"
        );
        assert_eq!(
          ws.next().await.unwrap().unwrap(),
          Message::text(&expected)
        );
        assert!(ws.close(CloseCode::Normal, "bye").await.unwrap().clean());
      };

      futures_util::join!(server, client);
    }
  })
  .await
  .expect("wss settle test timed out");
}

#[derive(Debug)]
struct SniRecordingResolver {
  inner: SingleCredential,
  server_name: Arc<Mutex<Option<String>>>,
}

impl ServerCredentialResolver for SniRecordingResolver {
  fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, rustls::Error> {
    *self.server_name.lock().unwrap() = client_hello
      .server_name()
      .map(|name| name.as_ref().to_owned());
    self.inner.resolve(client_hello)
  }
}

/// RFC 6455 §4.1 step 5: `wss://` sends TLS SNI and fails the handshake when
/// the server certificate does not match the target host.
#[tokio::test]
async fn rfc6455_s4_1_wss_sends_sni_and_rejects_hostname_mismatch() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  // Part 1: wss://LocalHost:<port>/sni sends lowercased DNS SNI "localhost".
  {
    let (cert_der, key_der) = self_signed();
    let provider = fulmar_tls::default_provider();
    let identity = Arc::new(Identity::from_cert_chain(vec![cert_der.clone()]).unwrap());
    let credentials = Credentials::from_der(identity, key_der, &provider).unwrap();
    let observed_sni = Arc::new(Mutex::new(None));
    let resolver = SniRecordingResolver {
      inner: SingleCredential::from(credentials),
      server_name: Arc::clone(&observed_sni),
    };
    let server_config = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_server_credential_resolver(Arc::new(resolver))
      .unwrap();
    let tls = TlsServer::from_config(server_config, &[]).unwrap();
    let acceptor = Acceptor::<N>::new(AcceptorOptions::new().with_tls(tls)).unwrap();

    let client_config = client_config_trusting(fulmar_tls::default_provider(), cert_der);
    let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("wss://LocalHost:{}/sni", addr.port());

    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let tls_stream = acceptor.accept(tcp).await.unwrap();
      assert_eq!(
        tls_stream.info().tls().unwrap().server_name(),
        Some("localhost")
      );
      let (mut ws, _) = accept::<Rt, _>(tls_stream, AcceptOptions::new())
        .await
        .unwrap();
      while let Some(msg) = ws.next().await {
        ws.send(msg.unwrap()).await.unwrap();
      }
    };
    let client = async {
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_resolver(Arc::new(FixedResolver(addr)))
          .with_tls(TlsClient::from_config(Arc::new(client_config))),
      );
      let (mut ws, _) = connect::<N>(&url, opts).await.unwrap();
      ws.send_text("sni-ok").await.unwrap();
      assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("sni-ok"));
      assert!(ws.close(CloseCode::Normal, "").await.unwrap().clean());
    };

    tokio::time::timeout(Duration::from_secs(20), async {
      futures_util::join!(server, client);
    })
    .await
    .expect("wss SNI handshake timed out");

    assert_eq!(
      *observed_sni.lock().unwrap(),
      Some("localhost".to_owned()),
      "ClientHello must carry SNI for wss:// host"
    );
  }

  // Part 2: certificate valid only for `other.example` fails TLS verification
  // when dialing `wss://localhost:<port>/mismatch` before any HTTP bytes fly.
  {
    let certified = rcgen::generate_simple_self_signed(vec!["other.example".to_owned()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let acceptor = tls_acceptor::<N>(fulmar_tls::default_provider(), cert_der.clone(), key_der);
    let client_config = client_config_trusting(fulmar_tls::default_provider(), cert_der);

    let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("wss://localhost:{}/mismatch", addr.port());

    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let res = acceptor.accept(tcp).await;
      assert!(
        res.is_err(),
        "server TLS accept must fail when client rejects hostname mismatch"
      );
    };
    let client = async {
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_resolver(Arc::new(FixedResolver(addr)))
          .with_tls(TlsClient::from_config(Arc::new(client_config))),
      );
      let err = connect::<N>(&url, opts)
        .await
        .expect_err("hostname mismatch must fail wss:// connect");
      let ConnectError::Dial(dial) = err else {
        panic!("expected ConnectError::Dial on hostname mismatch, got {err:?}");
      };
      assert_eq!(dial.kind(), ErrorKind::Tls);
      let verdict =
        std::error::Error::source(&dial).and_then(|inner| inner.downcast_ref::<RecordIoError>());
      assert!(
        matches!(
          verdict,
          Some(RecordIoError::Tls(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
          )))
        ),
        "expected NotValidForName TLS refusal, got {dial:?} ({verdict:?})"
      );
    };

    tokio::time::timeout(Duration::from_secs(20), async {
      futures_util::join!(server, client);
    })
    .await
    .expect("wss hostname mismatch test timed out");
  }
}
