//! wss:// integration over a real compio TCP loopback with rcgen certs.

#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use std::{sync::Arc, time::Duration};

use fulmar_compio::{
  AcceptOptions, ClientOptions, CloseCode, ConnectError, Message, accept, connect,
};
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
fn tls_acceptor(
  cert_der: CertificateDer<'static>,
  key_der: PrivateKeyDer<'static>,
) -> compio_tls::TlsAcceptor {
  let server_config = rustls::ServerConfig::builder_with_provider(provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
  compio_tls::TlsAcceptor::from(Arc::new(server_config))
}

#[compio::test]
async fn wss_loopback_echo() {
  // One guard over the WHOLE flow: any TLS/WS deadlock (e.g. a missing
  // flush leaving records buffered) fails loudly instead of hanging CI.
  compio::time::timeout(Duration::from_secs(20), wss_loopback_echo_body())
    .await
    .expect("wss loopback timed out");
}

async fn wss_loopback_echo_body() {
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
  let connector = compio_tls::TlsConnector::from(Arc::new(client_config));

  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();

  let server = compio_runtime::spawn(async move {
    let (tcp, _peer) = listener.accept().await.unwrap();
    let tls = acceptor.accept(tcp).await.unwrap();
    let (mut ws, summary) = accept(tls, AcceptOptions::new()).await.unwrap();
    assert_eq!(summary.path(), "/secure");
    while let Some(msg) = ws.next().await {
      let msg = msg.unwrap();
      ws.send(msg).await.unwrap();
    }
    assert!(ws.closed().unwrap().clean());
  });

  let url = format!("wss://localhost:{port}/secure");
  let (mut ws, _resp) = connect(&url, ClientOptions::new().with_tls_connector(connector))
    .await
    .unwrap();

  ws.send_text("over tls").await.unwrap();
  let m = ws.next().await.unwrap().unwrap();
  assert_eq!(m, Message::text("over tls"));

  let closed = ws.close(CloseCode::Normal, "bye").await.unwrap();
  assert!(closed.clean());
  server.await.unwrap();
}

// With both provider features on (`--all-features`) and no process default,
// building the default configuration through `ClientConfig::builder()`
// panicked: rustls cannot choose between ring and aws-lc-rs. The default
// connector now builds one and gets as far as verifying the server's
// certificate. Success is out of reach here, since it needs a publicly trusted
// certificate; what the test holds is that `connect` returns the webpki roots'
// verdict instead of panicking before the handshake.
#[compio::test]
async fn the_default_connector_answers_an_unknown_certificate_without_panicking() {
  compio::time::timeout(
    Duration::from_secs(20),
    default_connector_against_an_unknown_certificate(),
  )
  .await
  .expect("the refused wss:// connection timed out");
}

/// The default connector, with no process default installed, against a
/// server whose certificate no webpki root vouches for.
async fn default_connector_against_an_unknown_certificate() {
  let (cert_der, key_der) = self_signed();
  let acceptor = tls_acceptor(cert_der, key_der);
  let listener = compio_net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!(
    "wss://127.0.0.1:{}/secure",
    listener.local_addr().unwrap().port()
  );

  let server = compio_runtime::spawn(async move {
    let (tcp, _peer) = listener.accept().await.unwrap();
    // The client refuses the certificate, so this handshake fails too.
    let _ = acceptor.accept(tcp).await;
  });
  let result = connect(&url, ClientOptions::new()).await;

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
  server.await.unwrap();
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
#[compio::test]
async fn an_mlkem_only_server_reaches_certificate_verification_by_default() {
  assert!(
    CryptoProvider::get_default().is_none(),
    "the precondition: no test in this binary installs a process default"
  );
  // Never joined: the client's refusal ends the handshake thread, and the
  // client's side is what this test holds.
  let (port, _handshake) = serve_one_handshake(mlkem_only());
  let url = format!("wss://127.0.0.1:{port}/");
  let result = compio::time::timeout(Duration::from_secs(20), connect(&url, ClientOptions::new()))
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

/// RFC 6455 §4.1 step 5: `wss://` sends TLS SNI and rejects a certificate
/// issued for a different host before transmitting any HTTP request bytes.
#[compio::test]
async fn rfc6455_s4_1_wss_sends_sni_and_rejects_hostname_mismatch() {
  compio::time::timeout(
    Duration::from_secs(20),
    wss_sni_and_hostname_mismatch_body(),
  )
  .await
  .expect("wss SNI / hostname mismatch test timed out");
}

async fn wss_sni_and_hostname_mismatch_body() {
  use std::io::Read as _;

  // Part 1: wss://LocalHost:<port>/sni sends lowercased DNS SNI "localhost".
  {
    let (cert_der, key_der) = self_signed();
    let server_config = rustls::ServerConfig::builder_with_provider(provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(vec![cert_der.clone()], key_der)
      .unwrap();
    let server_config = Arc::new(server_config);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots)
      .with_no_client_auth();
    let connector = compio_tls::TlsConnector::from(Arc::new(client_config));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sni_tx, sni_rx) = std::sync::mpsc::channel();

    let srv_thread = std::thread::spawn(move || -> std::io::Result<()> {
      let (mut tcp, _peer) = listener.accept()?;
      tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
      tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
      let mut tls = rustls::ServerConnection::new(server_config).map_err(std::io::Error::other)?;
      while tls.is_handshaking() {
        tls.complete_io(&mut tcp)?;
      }
      let _ = sni_tx.send(tls.server_name().map(str::to_owned));
      Ok(())
    });

    let url = format!("wss://LocalHost:{port}/sni");
    let _ = connect(&url, ClientOptions::new().with_tls_connector(connector)).await;
    srv_thread.join().unwrap().unwrap();
    assert_eq!(
      sni_rx.recv().unwrap().as_deref(),
      Some("localhost"),
      "wss:// ClientHello must send SNI for the target host"
    );
  }

  // Part 2: certificate valid only for `other.example` fails TLS verification
  // when dialing `wss://localhost:<port>/mismatch`, and zero HTTP bytes arrive.
  {
    let certified = rcgen::generate_simple_self_signed(vec!["other.example".to_owned()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let server_config = rustls::ServerConfig::builder_with_provider(provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(vec![cert_der.clone()], key_der)
      .unwrap();
    let server_config = Arc::new(server_config);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots)
      .with_no_client_auth();
    let connector = compio_tls::TlsConnector::from(Arc::new(client_config));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (plain_tx, plain_rx) = std::sync::mpsc::channel();

    let srv_thread = std::thread::spawn(move || {
      let (mut tcp, _peer) = listener.accept().unwrap();
      let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
      let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
      let mut tls = rustls::ServerConnection::new(server_config).unwrap();
      let mut got_bytes = 0usize;
      while tls.complete_io(&mut tcp).is_ok() {
        let mut buf = [0u8; 64];
        match tls.reader().read(&mut buf) {
          Ok(0) => break,
          Ok(n) => {
            got_bytes += n;
            break;
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
          Err(_) => break,
        }
      }
      let _ = plain_tx.send(got_bytes);
    });

    let url = format!("wss://localhost:{port}/mismatch");
    let err = connect(&url, ClientOptions::new().with_tls_connector(connector))
      .await
      .expect_err("hostname mismatch must fail wss:// connect");
    let ConnectError::Io(io_err) = err else {
      panic!("expected ConnectError::Io on TLS hostname mismatch, got {err:?}");
    };
    let verdict = io_err
      .get_ref()
      .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    assert!(
      matches!(
        verdict,
        Some(rustls::Error::InvalidCertificate(
          rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. }
        ))
      ),
      "expected NotValidForName TLS refusal, got {io_err:?}"
    );
    srv_thread.join().unwrap();
    assert_eq!(
      plain_rx.recv().unwrap(),
      0,
      "no HTTP upgrade bytes may be sent after TLS hostname mismatch"
    );
  }
}
