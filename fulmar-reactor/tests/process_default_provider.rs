//! The first rule of the default connector's provider order: a process default
//! the application installed wins over the providers this crate compiles in.
//!
//! A file of its own, so a test binary and a process of its own: installing a
//! process default cannot be undone, and no other test may run beside it. One
//! test, for the same reason.

#![cfg(all(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use std::{sync::Arc, time::Duration};

use fulmar_reactor::{ClientOptions, ConnectError, connect};
use rustls::{
  crypto::CryptoProvider,
  pki_types::{CertificateDer, PrivateKeyDer},
};

/// A self-signed certificate for `localhost` and its private key.
fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
  let cert_der = certified.cert.der().clone();
  let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
  (cert_der, key_der)
}

/// aws-lc-rs offering one key-exchange group, X25519MLKEM768, which ring does
/// not implement.
fn mlkem_only() -> CryptoProvider {
  let mut provider = rustls::crypto::aws_lc_rs::default_provider();
  provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
  provider
}

/// One TLS handshake served over `provider` on a thread, with blocking rustls:
/// the port it listens on, and the handshake's outcome.
///
/// Blocking on purpose: `complete_io` writes and flushes the fatal alert a
/// refused handshake owes the client before it returns. An async server can
/// buffer that alert and drop it with the stream, and the client then reads an
/// EOF where the server's verdict should be.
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

// ring, installed as the process default, decides the default connector's
// provider although `tls-aws-lc-rs` is on. The server offers only
// X25519MLKEM768, which aws-lc-rs implements and ring does not, so a ring
// client shares no key-exchange group with it: the server refuses the
// ClientHello with a `handshake_failure` alert, before it sends a certificate.
// `loopback_tls.rs` runs the same server against the default connector with no
// process default, and that handshake reaches certificate verification. So the
// installed default, not the server's group list, is what fails this one.
#[tokio::test]
async fn an_installed_process_default_decides_the_default_provider() {
  #[allow(deprecated)]
  let ring = rustls::crypto::ring::default_provider();
  ring
    .install_default()
    .expect("this binary's only test installs the process default");

  let (port, handshake) = serve_one_handshake(mlkem_only());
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
    Ok(_) => panic!("a ring client and an X25519MLKEM768-only server agreed on a group"),
  };
  let verdict = error
    .get_ref()
    .and_then(|inner| inner.downcast_ref::<rustls::Error>());
  assert!(
    matches!(
      verdict,
      Some(rustls::Error::AlertReceived(
        rustls::AlertDescription::HandshakeFailure
      ))
    ),
    "expected the server's handshake_failure alert, got {error:?}"
  );

  // The server's side of the same refusal: no key-exchange group in common.
  // Joined only now, once the client's verdict shows the server read the
  // ClientHello, so the join cannot wait on a client that never connected.
  let refusal = handshake
    .join()
    .expect("the handshake thread")
    .expect_err("the server refuses the handshake");
  let reason = refusal
    .get_ref()
    .and_then(|inner| inner.downcast_ref::<rustls::Error>());
  assert!(
    matches!(
      reason,
      Some(rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::NoKxGroupsInCommon
      ))
    ),
    "expected no key-exchange group in common, got {refusal:?}"
  );
}
