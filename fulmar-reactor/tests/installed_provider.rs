//! A crypto provider installed as the rustls 0.23 process default is no longer
//! used by `fulmar-reactor`: `fulmar-net` and `fulmar-tls` run on rustls 0.24,
//! which has no process default, so crate features select the provider unless
//! the caller passes a `ClientConfig` through `DialOptions::with_tls`.
//!
//! A file of its own, so a test binary and a process of its own: installing a
//! rustls 0.23 process default cannot be undone, and no other test may run
//! beside it.

#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use std::{borrow::Cow, future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use agnostic_net::{Net, TcpListener as _, TcpStream as _};
use fulmar_proto::ErrorKind;
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, DialOptions, Message, accept, connect,
  net::{Acceptor, AcceptorOptions, Resolve, TlsClient, TlsServer},
};
use fulmar_tls::{
  RecordIoError, SystemClock,
  rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    client::WebPkiServerVerifier,
    crypto::{CryptoProvider, Identity},
    error::CertificateError,
    pki_types::{CertificateDer, PrivateKeyDer},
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

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
  let cert_der = certified.cert.der().clone();
  let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
  (cert_der, key_der)
}

/// A rustls 0.24 provider that knows X25519 alone.
fn x25519_only_provider() -> CryptoProvider {
  #[cfg(feature = "tls-aws-lc-rs")]
  {
    CryptoProvider {
      kx_groups: Cow::Owned(vec![fulmar_tls::rustls_aws_lc_rs::kx_group::X25519]),
      ..fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
    }
  }
  #[cfg(not(feature = "tls-aws-lc-rs"))]
  {
    CryptoProvider {
      kx_groups: Cow::Owned(vec![fulmar_tls::rustls_ring::kx_group::X25519]),
      ..fulmar_tls::rustls_ring::DEFAULT_PROVIDER
    }
  }
}

fn x25519_acceptor(
  cert_der: CertificateDer<'static>,
  key_der: PrivateKeyDer<'static>,
) -> Acceptor<agnostic_net::tokio::Net> {
  let identity = Identity::from_cert_chain(vec![cert_der]).unwrap();
  let config =
    ServerConfig::builder_with_details(Arc::new(x25519_only_provider()), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(Arc::new(identity), key_der)
      .unwrap();
  let tls = TlsServer::from_config(config, &[]).unwrap();
  Acceptor::new(AcceptorOptions::new().with_tls(tls)).unwrap()
}

// rustls 0.23 has a process default with X25519MLKEM768 alone, the server knows
// X25519 alone, and the handshake through `fulmar-reactor` succeeds (and the
// unconfigured default reaches certificate verification rather than failing key
// exchange), while a rustls 0.23 client using the installed process default
// fails with a handshake_failure alert.
#[tokio::test]
async fn an_installed_provider_is_not_used() {
  type N = agnostic_net::tokio::Net;
  type Rt = <N as Net>::Runtime;

  let mut installed = rustls_0_23::crypto::aws_lc_rs::default_provider();
  installed.kx_groups = vec![rustls_0_23::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
  installed
    .install_default()
    .expect("this binary's only test installs the rustls 0.23 process default");

  let (cert_der, key_der) = self_signed();
  let acceptor = x25519_acceptor(cert_der.clone(), key_der);
  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let url = format!("wss://localhost:{}/secure", addr.port());

  // 1. Control: a rustls 0.23 client picking up the installed process default
  //    shares no key-exchange group with the X25519-only server and fails.
  {
    let mut roots_23 = rustls_0_23::RootCertStore::empty();
    roots_23.add(cert_der.clone()).unwrap();
    #[allow(deprecated)] // Intentionally exercises the rustls 0.23 process-default provider.
    let config_23 = rustls_0_23::ClientConfig::builder()
      .with_root_certificates(roots_23)
      .with_no_client_auth();
    let connector_23 = futures_rustls::TlsConnector::from(Arc::new(config_23));

    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let err = acceptor.accept(tcp).await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Tls);
    };
    let client = async {
      let tcp = <N as Net>::TcpStream::connect(addr).await.unwrap();
      let domain = rustls_0_23::pki_types::ServerName::try_from("localhost").unwrap();
      let Err(err) = connector_23.connect(domain, tcp).await else {
        panic!("expected rustls 0.23 handshake failure");
      };
      let verdict = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls_0_23::Error>());
      assert!(
        matches!(
          verdict,
          Some(rustls_0_23::Error::AlertReceived(
            rustls_0_23::AlertDescription::HandshakeFailure
          ))
        ),
        "expected handshake_failure from installed rustls 0.23 default, got {err:?}"
      );
    };
    tokio::time::timeout(Duration::from_secs(20), async {
      futures_util::join!(server, client);
    })
    .await
    .expect("control handshake timed out");
  }

  // 2. `TlsClient::default_roots()` uses rustls 0.24's compiled provider, which
  //    includes X25519. Swapping only the verifier to trust our self-signed
  //    cert (keeping the default configuration's provider unchanged) lets the
  //    full WebSocket handshake succeed against the X25519-only server.
  {
    let default_tls = TlsClient::default_roots().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let verifier = WebPkiServerVerifier::builder(Arc::new(roots), default_tls.config().provider())
      .build()
      .unwrap();
    let mut client_config = ClientConfig::clone(default_tls.config());
    client_config
      .dangerous()
      .set_certificate_verifier(Arc::new(verifier));

    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let tls = acceptor.accept(tcp).await.unwrap();
      let (mut ws, summary) = accept::<Rt, _>(tls, AcceptOptions::new()).await.unwrap();
      assert_eq!(summary.path(), "/secure");
      while let Some(msg) = ws.next().await {
        ws.send(msg.unwrap()).await.unwrap();
      }
      assert!(ws.closed().unwrap().clean());
    };
    let client = async {
      let opts = ClientOptions::new().with_dial(
        DialOptions::new()
          .with_resolver(Arc::new(FixedResolver(addr)))
          .with_tls(TlsClient::from_config(Arc::new(client_config))),
      );
      let (mut ws, _) = connect::<N>(&url, opts).await.unwrap();
      ws.send_text("x25519 ok").await.unwrap();
      assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("x25519 ok".into())
      );
      assert!(ws.close(CloseCode::Normal, "bye").await.unwrap().clean());
    };
    tokio::time::timeout(Duration::from_secs(20), async {
      futures_util::join!(server, client);
    })
    .await
    .expect("default-provider handshake timed out");
  }

  // 3. Bare `ClientOptions::new()` (with no custom `TlsClient`) also ignores
  //    the installed rustls 0.23 default: key exchange succeeds over X25519 and
  //    fails only at certificate verification against webpki roots.
  {
    let server = async {
      let (tcp, _) = listener.accept().await.unwrap();
      let _ = acceptor.accept(tcp).await;
    };
    let client = async {
      let opts = ClientOptions::new()
        .with_dial(DialOptions::new().with_resolver(Arc::new(FixedResolver(addr))));
      connect::<N>(&url, opts).await
    };
    let ((), result) = tokio::time::timeout(Duration::from_secs(20), async {
      futures_util::join!(server, client)
    })
    .await
    .expect("default roots check timed out");

    let dial = match result {
      Err(ConnectError::Dial(dial)) => dial,
      Err(other) => panic!("expected Dial error, got {other:?}"),
      Ok(_) => panic!("untrusted self-signed certificate was accepted"),
    };
    assert_eq!(dial.kind(), ErrorKind::Tls);
    let source =
      std::error::Error::source(&dial).and_then(|err| err.downcast_ref::<RecordIoError>());
    assert!(
      matches!(
        source,
        Some(RecordIoError::Tls(rustls::Error::InvalidCertificate(
          CertificateError::UnknownIssuer
        )))
      ),
      "expected key exchange to succeed and webpki roots to reject issuer, got {dial:?} ({source:?})"
    );
  }
}
