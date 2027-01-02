//! A client and a server that verify real certificates.
//!
//! These tests need neither the harness nor `std`, so they run in every build
//! that has a provider.
#![cfg(all(
  any(feature = "std", feature = "alloc"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

#[path = "common/authority.rs"]
mod authority;

use authority::{Authority, Certified};
use fulmar_tls::{
  RecordIo, RecordIoError, RxEvent, VecRx,
  rustls::{
    ClientConfig, Connection, Error, RootCertStore, ServerConfig, ServerSide, SideData, SliceInput,
    Tcp,
    crypto::{Credentials, CryptoProvider, Identity, SingleCredential, VerifiedIdentity},
    enums::ProtocolVersion,
    error::{AlertDescription, PeerMisbehaved},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::WebPkiClientVerifier,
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

/// Lets a side of plain rustls read `bytes`, and returns its answer and the
/// plaintext.
fn read<S: SideData>(
  peer: &mut Connection<S, Tcp>,
  bytes: &mut [u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
  let mut answer = Vec::new();
  let mut plaintext = Vec::new();
  let mut input = SliceInput::new(bytes);
  peer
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

/// A server that demands a certificate from `clients`.
fn demanding(
  provider: &CryptoProvider,
  (identity, key): Certified,
  clients: &Authority,
) -> Arc<ServerConfig> {
  let roots = Arc::new(clients.roots());
  let verifier = WebPkiClientVerifier::builder(roots, provider)
    .build()
    .unwrap();
  let config = ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
    .with_client_cert_verifier(Arc::new(verifier))
    .with_single_cert(identity, key)
    .unwrap();
  Arc::new(config)
}

/// A client that trusts `servers`, and shows `shown` when it is asked.
fn visitor(
  provider: &CryptoProvider,
  servers: &Authority,
  shown: Option<Certified>,
) -> Arc<ClientConfig> {
  let builder = ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
    .with_root_certificates(servers.roots());
  let config = match shown {
    None => builder.with_no_client_auth(),
    Some((identity, key)) => {
      // The usual way refuses a key that does not belong to the certificate.
      let key = provider.key_provider.load_private_key(key).unwrap();
      let credentials = SingleCredential::from(Credentials::new_unchecked(identity, key));
      builder.with_client_credential_resolver(Arc::new(credentials))
    }
  };
  Arc::new(config.unwrap())
}

/// Lets `client` come to `server`. Returns whom the server takes it for, or why it
/// refuses, together with what the client hears of that.
fn visit(
  server: &Arc<ServerConfig>,
  client: &Arc<ClientConfig>,
) -> Result<VerifiedIdentity<'static>, Box<(RecordIoError, Error)>> {
  let name = ServerName::try_from("fulmar.example").unwrap();
  let mut said = Vec::new();
  let mut client = client.connect(name).build(&mut said).unwrap();
  let mut io = RecordIo::server(server).unwrap();
  let mut rx = VecRx::new();
  for _ in 0..2 {
    rx.extend_from_slice(&said);
    let mut out = Vec::new();
    loop {
      match io.process(&mut rx, &mut out) {
        Ok(RxEvent::Established) => {}
        Ok(RxEvent::NeedInput(_)) => break,
        Ok(event) => panic!("{event:?}"),
        Err(error) => {
          assert!(io.is_handshaking());
          assert!(io.as_tls().unwrap().outputs().peer_identity().is_none());
          let heard = read(&mut client, &mut out).unwrap_err();
          return Err(Box::new((error, heard)));
        }
      }
    }
    said = read(&mut client, &mut out).unwrap().0;
  }
  assert!(!io.is_handshaking());
  let outputs = io.as_tls().unwrap().outputs();
  Ok(outputs.peer_identity().unwrap().clone())
}

#[test]
fn a_server_lets_in_the_clients_of_its_authority_alone() {
  let ours = Authority::new("ours");
  let others = Authority::new("somebody else");
  for (_, provider) in providers() {
    let server = demanding(&provider, ours.issue("fulmar.example"), &ours);
    let come = |shown: Option<Certified>| visit(&server, &visitor(&provider, &ours, shown));
    let refused = |shown: Option<Certified>| {
      let (error, heard) = *come(shown).unwrap_err();
      let RecordIoError::Tls(error) = error else {
        panic!("{error}");
      };
      (error, heard)
    };

    // A good one, and the server knows whose it is.
    let good = ours.issue("client.example");
    let identity = good.0.clone();
    assert_eq!(come(Some(good)).unwrap().identity, *identity);

    // One that has ended, one from a wrong issuer, and one that is good and is
    // shown by somebody who does not have its key.
    let ended = ours.issue_until("client.example", 2_000);
    let foreign = others.issue("client.example");
    let stolen = (identity, ours.issue("thief.example").1);
    for (shown, alert) in [
      (ended, AlertDescription::CertificateExpired),
      (foreign, AlertDescription::UnknownCa),
      (stolen, AlertDescription::DecryptError),
    ] {
      let (error, heard) = refused(Some(shown));
      assert!(matches!(error, Error::InvalidCertificate(_)), "{error:?}");
      assert_eq!(heard, Error::AlertReceived(alert));
    }

    // None at all.
    let (error, heard) = refused(None);
    let missing = Error::PeerMisbehaved(PeerMisbehaved::NoCertificatesPresented);
    assert_eq!(error, missing);
    let alert = AlertDescription::CertificateRequired;
    assert_eq!(heard, Error::AlertReceived(alert));
  }
}

// RFC 9110 §4.3.4: HTTPS server identity verification MUST NOT fall back to the
// X.509 subject CommonName (CN-ID) when SubjectAlternativeName is absent.
#[test]
fn a_certificate_with_common_name_alone_and_no_san_is_refused() {
  let ours = Authority::new("ours");
  let mut cn_only_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  cn_only_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  cn_only_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar.example");
  let cn_only_key = KeyPair::generate().unwrap();
  let cn_only_der: CertificateDer<'static> = cn_only_params
    .signed_by(&cn_only_key, ours.issuer())
    .unwrap()
    .into();
  let cn_only_pk = PrivateKeyDer::from(cn_only_key);

  for (_, provider) in providers() {
    // Control: a leaf signed by the same CA carrying a matching SAN is accepted.
    let (good_id, good_key) = ours.issue("fulmar.example");
    let srv_cfg = ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
      .with_no_client_auth()
      .with_single_cert(good_id, good_key)
      .unwrap();
    let mut good_server = Connection::<ServerSide, Tcp>::new(Arc::new(srv_cfg)).unwrap();
    let cli_cfg = Arc::new(
      ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(Clock))
        .with_root_certificates(ours.roots())
        .with_no_client_auth()
        .unwrap(),
    );
    let name = ServerName::try_from("fulmar.example").unwrap();
    let mut out = Vec::new();
    let mut rx = VecRx::new();
    let mut io = RecordIo::client(&cli_cfg, name, None, &mut out).unwrap();
    let mut established = 0;
    for _ in 0..2 {
      let (answer, _) = read(&mut good_server, &mut out).unwrap();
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

    // A leaf signed by the same CA with matching CommonName alone and no SAN
    // MUST be refused.
    let bad_server = server(&provider, cn_only_der.clone(), cn_only_pk.clone_key());
    let error = refused(
      cli_cfg,
      bad_server,
      "fulmar.example",
      AlertDescription::BadCertificate,
    );
    assert!(
      matches!(error, RecordIoError::Tls(Error::InvalidCertificate(_))),
      "CN-only leaf without SAN must fail certificate verification, got {error:?}"
    );
  }
}
