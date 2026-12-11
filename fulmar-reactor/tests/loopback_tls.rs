//! wss:// integration over real TCP loopbacks with rcgen certs, both runtimes.

#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use std::{sync::Arc, time::Duration};

use agnostic_net::{Net, TcpListener as _};
use fulmar_reactor::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, Message, accept, connect,
};
use futures_rustls::TlsAcceptor;
use rustls::{
  crypto::CryptoProvider,
  pki_types::{CertificateDer, PrivateKeyDer},
};

/// The provider these tests build their own configurations over, in the order
/// the driver's default takes when no process default is installed:
/// aws-lc-rs under `tls-aws-lc-rs`, ring otherwise. Never
/// `ServerConfig::builder()` or `ClientConfig::builder()`: with both provider
/// features on (`--all-features`) they panic, unable to choose. These tests
/// install no process default.
#[cfg(feature = "tls-aws-lc-rs")]
fn provider() -> Arc<CryptoProvider> {
  Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// See the other `provider`. rustls 0.23.48 deprecates ring's constructor
/// (ring offers no post-quantum key exchange); `tls-ring` asks for ring.
#[cfg(not(feature = "tls-aws-lc-rs"))]
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
  Arc::new(rustls::crypto::ring::default_provider())
}

/// A self-signed certificate for `localhost` and its private key.
fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
  let cert_der = certified.cert.der().clone();
  let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
  (cert_der, key_der)
}

/// A server presenting `cert_der`.
fn tls_acceptor(cert_der: CertificateDer<'static>, key_der: PrivateKeyDer<'static>) -> TlsAcceptor {
  let server_config = rustls::ServerConfig::builder_with_provider(provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
  TlsAcceptor::from(Arc::new(server_config))
}

async fn wss_suite<N: Net>() {
  // Self-signed cert for localhost; the client trusts exactly this cert.
  let (cert_der, key_der) = self_signed();
  let acceptor = tls_acceptor(cert_der.clone(), key_der);

  let mut roots = rustls::RootCertStore::empty();
  roots.add(cert_der).unwrap();
  let client_config = rustls::ClientConfig::builder_with_provider(provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  let connector = futures_rustls::TlsConnector::from(Arc::new(client_config));

  let listener = <N as Net>::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();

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
    let (mut ws, _resp) = connect::<N>(&url, ClientOptions::new().with_tls_connector(connector))
      .await
      .unwrap();
    ws.send_text("over tls").await.unwrap();
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::Text("over tls".into())
    );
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

/// The default connector, with no process default installed, against a
/// server whose certificate no webpki root vouches for.
async fn default_connector_against_an_unknown_certificate<N: Net>() {
  let (cert_der, key_der) = self_signed();
  let acceptor = tls_acceptor(cert_der, key_der);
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

  let error = match result {
    Err(ConnectError::Io(error)) => error,
    Err(other) => panic!("expected the TLS handshake to fail, got {other:?}"),
    Ok(_) => panic!("a certificate no webpki root vouches for was accepted"),
  };
  let verdict = error
    .get_ref()
    .and_then(|inner| inner.downcast_ref::<rustls::Error>());
  assert!(
    matches!(
      verdict,
      Some(rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnknownIssuer
      ))
    ),
    "expected the webpki roots to refuse the issuer, got {error:?}"
  );
}

// With both provider features on (`--all-features`) and no process default,
// building the default configuration through `ClientConfig::builder()`
// panicked: rustls cannot choose between ring and aws-lc-rs. The default
// connector now builds one and gets as far as verifying the server's
// certificate. Success is out of reach here, since it needs a publicly trusted
// certificate; what the test holds is that `connect` returns the webpki roots'
// verdict instead of panicking before the handshake.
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
fn mlkem_only() -> CryptoProvider {
  let mut provider = rustls::crypto::aws_lc_rs::default_provider();
  provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
  provider
}

/// One TLS handshake served over `provider` on a thread, with blocking rustls:
/// the port it listens on, and the handshake's outcome. The same server as in
/// `process_default_provider.rs`, blocking for the same reason: `complete_io`
/// puts a refusal's fatal alert on the wire before it returns.
#[cfg(feature = "tls-aws-lc-rs")]
fn serve_one_handshake(
  provider: CryptoProvider,
) -> (
  u16,
  std::thread::JoinHandle<std::io::Result<(usize, usize)>>,
) {
  let (cert_der, key_der) = self_signed();
  let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
  let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let port = listener.local_addr().unwrap().port();
  let handshake = std::thread::spawn(move || {
    let (mut tcp, _peer) = listener.accept()?;
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut tls = rustls::ServerConnection::new(Arc::new(config)).map_err(std::io::Error::other)?;
    tls.complete_io(&mut tcp)
  });
  (port, handshake)
}

// The control for `process_default_provider.rs`: the same X25519MLKEM768-only
// server, against the default connector with no process default installed.
// That connector runs aws-lc-rs, which offers X25519MLKEM768, so the handshake
// gets past key exchange to certificate verification, where the webpki roots
// refuse the self-signed issuer. There, ring installed as the process default
// fails the same handshake on key exchange instead.
#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn an_mlkem_only_server_reaches_certificate_verification_by_default() {
  assert!(
    CryptoProvider::get_default().is_none(),
    "the precondition: no test in this binary installs a process default"
  );
  // Never joined: the client's refusal ends the handshake thread, and the
  // client's side is what this test holds.
  let (port, _handshake) = serve_one_handshake(mlkem_only());
  let url = format!("wss://127.0.0.1:{port}/");
  let result = tokio::time::timeout(
    Duration::from_secs(20),
    connect::<agnostic_net::tokio::Net>(&url, ClientOptions::new()),
  )
  .await
  .expect("the refused wss:// connection timed out");

  let error = match result {
    Err(ConnectError::Io(error)) => error,
    Err(other) => panic!("expected the TLS handshake to fail, got {other:?}"),
    Ok(_) => panic!("a certificate no webpki root vouches for was accepted"),
  };
  let verdict = error
    .get_ref()
    .and_then(|inner| inner.downcast_ref::<rustls::Error>());
  assert!(
    matches!(
      verdict,
      Some(rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnknownIssuer
      ))
    ),
    "expected key exchange to pass and the webpki roots to refuse the issuer, got {error:?}"
  );
}
