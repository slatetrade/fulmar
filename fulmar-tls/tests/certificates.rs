//! A client that verifies real certificates.
//!
//! These tests need neither the harness nor `std`, so they run in every build
//! that has a provider.
#![cfg(all(
  any(feature = "std", feature = "alloc"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

use fulmar_tls::{
  RecordIo, RecordIoError, RxEvent, VecRx,
  rustls::{
    ClientConfig, Connection, Error, RootCertStore, ServerConfig, ServerSide, SliceInput, Tcp,
    crypto::{CryptoProvider, Identity},
    enums::ProtocolVersion,
    error::AlertDescription,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    time_provider::TimeProvider,
  },
};
use rcgen::{CertificateParams, DnType, KeyPair};
use std::{
  sync::Arc,
  time::{SystemTime, UNIX_EPOCH},
};

/// Every provider of this build, with one version of TLS at a time.
fn providers() -> Vec<(ProtocolVersion, CryptoProvider)> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-ring")]
  providers.extend([
    (
      ProtocolVersion::TLSv1_3,
      fulmar_tls::rustls_ring::DEFAULT_TLS13_PROVIDER,
    ),
    (
      ProtocolVersion::TLSv1_2,
      fulmar_tls::rustls_ring::DEFAULT_TLS12_PROVIDER,
    ),
  ]);
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.extend([
    (
      ProtocolVersion::TLSv1_3,
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER,
    ),
    (
      ProtocolVersion::TLSv1_2,
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS12_PROVIDER,
    ),
  ]);
  providers
}

#[derive(Debug)]
struct Clock;

impl TimeProvider for Clock {
  fn current_time(&self) -> Option<UnixTime> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(UnixTime::since_unix_epoch(now))
  }
}

/// A certificate for `name` that its own key has signed. `issuer` is who it says
/// has issued it.
fn certificate(name: &str, issuer: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let mut params = CertificateParams::new([name.to_owned()]).unwrap();
  params.distinguished_name.push(DnType::CommonName, issuer);
  let key = KeyPair::generate().unwrap();
  let certificate = params.self_signed(&key).unwrap();
  (certificate.der().clone(), PrivateKeyDer::from(key))
}

/// A client that trusts `root` alone.
fn client(provider: &CryptoProvider, root: &CertificateDer<'static>) -> Arc<ClientConfig> {
  let mut roots = RootCertStore::empty();
  roots.add(root.clone()).unwrap();
  let config = ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  Arc::new(config)
}

fn server(
  provider: &CryptoProvider,
  certificate: CertificateDer<'static>,
  key: PrivateKeyDer<'static>,
) -> Connection<ServerSide, Tcp> {
  let identity = Identity::from_cert_chain(vec![certificate]).unwrap();
  let config = ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), key)
    .unwrap();
  Connection::<ServerSide, Tcp>::new(Arc::new(config)).unwrap()
}

/// Lets the server read `bytes`, and returns its answer and the plaintext.
fn read(
  server: &mut Connection<ServerSide, Tcp>,
  bytes: &mut [u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
  let mut answer = Vec::new();
  let mut plaintext = Vec::new();
  let mut input = SliceInput::new(bytes);
  server
    .read_tls(&mut input, &mut answer)
    .handle_all(&mut plaintext)?;
  Ok((answer, plaintext))
}

#[test]
fn the_right_certificate_is_accepted() {
  for (version, provider) in providers() {
    let (certificate, key) = certificate("fulmar.example", "us");
    let config = client(&provider, &certificate);
    let mut server = server(&provider, certificate, key);
    let name = ServerName::try_from("fulmar.example").unwrap();

    let mut out = Vec::new();
    let mut rx = VecRx::new();
    let mut io = RecordIo::client(&config, name, None, &mut out).unwrap();
    let mut established = 0;
    for _ in 0..2 {
      let (answer, _) = read(&mut server, &mut out).unwrap();
      out.clear();
      rx.extend_from_slice(&answer);
      loop {
        match io.process(&mut rx, &mut out).unwrap() {
          RxEvent::Established => established += 1,
          RxEvent::NeedInput(_) => break,
          event => panic!("{event:?}"),
        }
      }
    }
    assert_eq!(established, 1);
    assert!(!io.is_handshaking());

    let outputs = io.as_tls().unwrap().outputs();
    assert_eq!(outputs.protocol_version(), Some(version));
    assert!(outputs.peer_identity().is_some());
    let asked = server.side().server_name().unwrap();
    assert_eq!(asked.as_ref(), "fulmar.example");

    out.clear();
    let _ = io
      .seal(&[b"GET / ", b"HTTP/1.1\r\n\r\n"], &mut out)
      .unwrap();
    let (_, plaintext) = read(&mut server, &mut out).unwrap();
    assert_eq!(plaintext, b"GET / HTTP/1.1\r\n\r\n");
  }
}

/// Runs a handshake that the client has to refuse, and checks that the server is
/// told `alert`.
fn refused(
  config: Arc<ClientConfig>,
  mut server: Connection<ServerSide, Tcp>,
  name: &'static str,
  alert: AlertDescription,
) -> RecordIoError {
  let name = ServerName::try_from(name).unwrap();
  let mut out = Vec::new();
  let mut rx = VecRx::new();
  let mut io = RecordIo::client(&config, name, None, &mut out).unwrap();
  let (answer, _) = read(&mut server, &mut out).unwrap();
  out.clear();
  rx.extend_from_slice(&answer);
  let error = io.process(&mut rx, &mut out).unwrap_err();
  assert!(io.is_handshaking());
  assert_eq!(io.alpn(), None);
  assert_eq!(io.plaintext_len(), 0);
  assert_eq!(
    read(&mut server, &mut out),
    Err(Error::AlertReceived(alert))
  );
  error
}

#[test]
fn a_certificate_for_another_name_is_refused() {
  for (_, provider) in providers() {
    let (certificate, key) = certificate("secret.example", "us");
    let config = client(&provider, &certificate);
    let server = server(&provider, certificate, key);
    let error = refused(
      config,
      server,
      "fulmar.example",
      AlertDescription::BadCertificate,
    );
    assert!(matches!(
      error,
      RecordIoError::Tls(Error::InvalidCertificate(_))
    ));
    // rustls knows the names in the certificate, and we do not print them.
    let RecordIoError::Tls(inner) = &error else {
      unreachable!();
    };
    assert!(format!("{inner} {inner:?}").contains("secret.example"));
    assert_eq!(format!("{error}"), "tls: invalid certificate");
    assert_eq!(format!("{error:?}"), "Tls(invalid certificate)");
  }
}

#[test]
fn an_unknown_issuer_is_refused() {
  for (_, provider) in providers() {
    let (trusted, _) = certificate("fulmar.example", "us");
    let (certificate, key) = certificate("fulmar.example", "somebody else");
    let error = refused(
      client(&provider, &trusted),
      server(&provider, certificate, key),
      "fulmar.example",
      AlertDescription::UnknownCa,
    );
    assert!(matches!(
      error,
      RecordIoError::Tls(Error::InvalidCertificate(_))
    ));
  }
}
