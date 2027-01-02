//! Integration tests for normative HTTP/2 over TLS and URI requirements in `fulmar-http`
//! (RFC 9113 §§3.2, 3.3, 8.3.1, 9.2, 9.2.1, 9.2.2, 9.2.3).
#![cfg(all(feature = "h2", feature = "tokio"))]

use fulmar_http::Request;

// =========================================================================
// RFC 9113 §8.3.1: URI userinfo MUST NOT be included in :authority
// =========================================================================

#[test]
fn rfc9113_s8_3_1_request_rejects_userinfo_in_http_and_https_uris() {
  assert!(
    Request::get("https://user:pass@example.com/").is_err(),
    "https URI with userinfo must be rejected"
  );
  assert!(
    Request::get("http://user@example.com/path").is_err(),
    "http URI with userinfo must be rejected"
  );
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod tls_musts {
  use agnostic_net::{Net, TcpListener as _, TcpStream as _};
  use fulmar_http::{
    AcceptorOptions, ClientHandle, ClientOptions, ConnectInfo, DialOptions, ErrorKind, Fields,
    Request, Response, ServerConnection, ServerOptions, StatusCode, TlsClient, TlsServer,
    TlsVersion, Version,
  };
  use fulmar_net::{NetStream, Resolve};
  use fulmar_tls::{
    SystemClock,
    rustls::{
      CipherSuiteCommon, ClientConfig, ConnectionTrafficSecrets, Error as TlsError, RootCertStore,
      ServerConfig, Tls12CipherSuite, Tls13CipherSuite,
      client::danger::{
        HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
      },
      crypto::{
        CipherSuite, Credentials, CryptoProvider, Identity, SignatureScheme, Signer, SigningKey,
        SingleCredential, VerifiedIdentity,
        cipher::{
          AeadKey, Iv, KeyBlockShape, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
          Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError,
        },
        kx::NamedGroup,
      },
      enums::ContentType,
      pki_types::{CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer},
    },
  };
  use futures_util::io::AsyncReadExt as _;
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::{
    borrow::Cow,
    future::{Future, ready},
    hash::Hasher,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;

  fn default_crypto_provider() -> CryptoProvider {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
    }
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    {
      fulmar_tls::rustls_ring::DEFAULT_PROVIDER
    }
  }

  fn build_tls_pair_with_providers(
    client_provider: Arc<CryptoProvider>,
    server_provider: Arc<CryptoProvider>,
    server_versions: &[Version],
  ) -> (TlsClient, TlsServer) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar-http-h2-musts-ca");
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

    let client_cfg = ClientConfig::builder_with_details(client_provider, Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let server_cfg = ServerConfig::builder_with_details(server_provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, server_versions).unwrap(),
    )
  }

  fn build_tls_pair(server_versions: &[Version]) -> (TlsClient, TlsServer) {
    let provider = Arc::new(default_crypto_provider());
    build_tls_pair_with_providers(Arc::clone(&provider), provider, server_versions)
  }

  // =========================================================================
  // RFC 9113 §3.3: H2 over TLS MUST use ALPN, never prior knowledge
  // =========================================================================

  #[tokio::test]
  async fn rfc9113_s3_3_https_ignores_h2_prior_knowledge_when_server_lacks_alpn_h2() {
    let (tls_client, tls_server) = build_tls_pair(&[]);
    let listener = <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut tls = tls_server
        .accept(NetStream::plain(tcp, ConnectInfo::new(None)))
        .await
        .expect("raw TLS accept with no ALPN");
      let mut buf = [0u8; 64];
      tls.read(&mut buf).await.unwrap_or(0)
    });

    let client = ClientHandle::<TokioNet>::new(
      ClientOptions::new()
        .with_h2_prior_knowledge(true)
        .with_versions(&[Version::H2])
        .with_dial(DialOptions::new().with_tls(tls_client)),
    )
    .unwrap();

    let url = format!("https://127.0.0.1:{}/no-alpn", addr.port());
    let err = client
      .send_request(Request::get(&url).unwrap())
      .await
      .expect_err("https without ALPN h2 must fail even with h2_prior_knowledge(true)");
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);

    drop(client);
    let server_bytes_read = srv.await.unwrap();
    assert_eq!(
      server_bytes_read, 0,
      "client must not transmit HTTP/2 preface over TLS when ALPN h2 was not negotiated"
    );
  }

  // =========================================================================
  // RFC 9113 §3.2: ALPN "h2c" MUST NOT be selected over TLS
  // =========================================================================

  #[tokio::test]
  async fn rfc9113_s3_2_tls_server_refuses_h2c_alpn_offer() {
    let (tls_client, tls_server) = build_tls_pair(&[Version::H2]);
    let listener = <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    let server_opts =
      ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      ServerConnection::<TokioNet>::accept(tcp, &server_opts).await
    });

    let tcp = <TokioNet as Net>::TcpStream::connect(addr).await.unwrap();
    let client_res = tls_client
      .connect_names(
        NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
        "localhost",
        &[b"h2c"],
      )
      .await;
    assert!(
      client_res.is_err(),
      "TLS server offering h2 must refuse client offering only ALPN h2c"
    );
    let server_res = srv.await.unwrap();
    assert!(
      server_res.is_err(),
      "server accept must fail when client offers only ALPN h2c"
    );
  }

  // =========================================================================
  // RFC 9113 §§9.2, 9.2.1, 9.2.2: H2 over TLS 1.2 mandatory cipher suite + P-256 + SNI
  // =========================================================================

  struct LoopbackV4Resolver;

  impl Resolve for LoopbackV4Resolver {
    fn resolve(
      &self,
      _host: &str,
      port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(ready(Ok(vec![SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        port,
      ))])))
    }
  }

  #[derive(Debug)]
  struct TestRsaKey;

  impl SigningKey for TestRsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
      let scheme = offered.iter().copied().find(|&s| {
        matches!(
          s,
          SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PKCS1_SHA256
        )
      })?;
      Some(Box::new(TestRsaSigner(scheme)))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
      None
    }
  }

  #[derive(Debug)]
  struct TestRsaSigner(SignatureScheme);

  impl Signer for TestRsaSigner {
    fn sign(self: Box<Self>, _: &[u8]) -> Result<Vec<u8>, TlsError> {
      Ok(vec![0x5a; 64])
    }

    fn scheme(&self) -> SignatureScheme {
      self.0
    }
  }

  #[derive(Debug)]
  struct ExpectLocalhostVerifier {
    saw_localhost_sni: Arc<AtomicBool>,
  }

  impl ServerVerifier for ExpectLocalhostVerifier {
    fn verify_identity<'a>(
      &self,
      identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, TlsError> {
      if identity.server_name == &ServerName::try_from("localhost").unwrap() {
        self.saw_localhost_sni.store(true, Ordering::SeqCst);
      }
      Ok(VerifiedIdentity::assertion(identity.identity.clone(), None))
    }

    fn verify_tls12_signature(
      &self,
      _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, TlsError> {
      Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
      &self,
      _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, TlsError> {
      Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
      vec![
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
      ]
    }

    fn request_ocsp_response(&self) -> bool {
      false
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
  }

  #[tokio::test]
  async fn rfc9113_s9_2_h2_over_tls12_mandatory_cipher_suite_p256_and_sni() {
    let base = default_crypto_provider();
    let mandatory_suite = base
      .tls12_cipher_suites
      .iter()
      .copied()
      .find(|s| s.common.suite == CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
      .expect("provider must support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    let p256_group = base
      .kx_groups
      .iter()
      .copied()
      .find(|g| g.name() == NamedGroup::secp256r1)
      .expect("provider must support secp256r1 (P-256)");

    let provider = Arc::new(CryptoProvider {
      tls12_cipher_suites: Cow::Owned(vec![mandatory_suite]),
      tls13_cipher_suites: Cow::Owned(Vec::new()),
      kx_groups: Cow::Owned(vec![p256_group]),
      ..base
    });

    let cert = CertificateDer::from(vec![0x30; 64]);
    let identity = Arc::new(Identity::from_cert_chain(vec![cert]).unwrap());
    let cred = Credentials::new_unchecked(identity, Box::new(TestRsaKey));

    let server_cfg =
      ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(SingleCredential::from(cred)))
        .unwrap();
    let tls_server = TlsServer::from_config(server_cfg, &[Version::H2]).unwrap();

    let saw_sni = Arc::new(AtomicBool::new(false));
    let client_cfg = ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
      .dangerous()
      .with_custom_certificate_verifier(Arc::new(ExpectLocalhostVerifier {
        saw_localhost_sni: Arc::clone(&saw_sni),
      }))
      .with_no_client_auth()
      .unwrap();
    let tls_client = TlsClient::from_config(Arc::new(client_cfg));

    let listener = <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_suite_id = u16::from(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);

    let server_opts =
      ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
        .await
        .expect("H2 over TLS 1.2 accept must succeed");
      assert_eq!(conn.version(), Version::H2);
      let tls = conn.info().tls().expect("server TLS info");
      assert_eq!(tls.version(), TlsVersion::Tls12);
      assert_eq!(tls.suite(), expected_suite_id);
      assert_eq!(tls.server_name(), Some("localhost"));
      assert_eq!(tls.protocol(), Some(b"h2".as_slice()));

      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.info().tls().unwrap().server_name(), Some("localhost"));
      let (_req, resp) = ex.into_parts();
      resp
        .respond(Response::new(StatusCode::OK).with_body("tls12-h2-ok"))
        .await
        .unwrap();
      while conn.next_request().await.unwrap().is_some() {}
    });

    let client = ClientHandle::<TokioNet>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_dial(
          DialOptions::new()
            .with_tls(tls_client)
            .with_resolver(Arc::new(LoopbackV4Resolver)),
        ),
    )
    .unwrap();

    let url = format!("https://localhost:{}/tls12-h2", addr.port());
    let resp = client
      .send_request(Request::get(&url).unwrap())
      .await
      .expect("H2 over TLS 1.2 mandatory suite must succeed");
    assert_eq!(resp.status(), StatusCode::OK);
    let info = resp.info().expect("client response info");
    assert_eq!(info.version(), Some(Version::H2));
    let tls = info.tls().expect("client TLS info");
    assert_eq!(tls.version(), TlsVersion::Tls12);
    assert_eq!(tls.suite(), expected_suite_id);
    assert_eq!(tls.protocol(), Some(b"h2".as_slice()));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"tls12-h2-ok");
    assert!(saw_sni.load(Ordering::SeqCst));

    drop(client);
    srv.await.unwrap();
  }

  // =========================================================================
  // Post-handshake TLS record injection helpers for RFC 9113 §9.2.1 & §9.2.3
  // =========================================================================

  struct InjectEncrypter {
    inner: Box<dyn RecordEncrypter>,
    seq: u64,
    pending: Arc<AtomicUsize>,
    payload: &'static [u8],
  }

  impl InjectEncrypter {
    fn seal(
      &mut self,
      record: Record<OutboundPlain<'_>>,
      out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
      let seq = self.seq;
      self.seq = seq.wrapping_add(1);
      self.inner.encrypt(record, seq, out)
    }
  }

  fn take_pending(pending: &AtomicUsize) -> bool {
    let mut cur = pending.load(Ordering::SeqCst);
    while cur > 0 {
      match pending.compare_exchange_weak(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => return true,
        Err(actual) => cur = actual,
      }
    }
    false
  }

  impl RecordEncrypter for InjectEncrypter {
    fn encrypt(
      &mut self,
      record: Record<OutboundPlain<'_>>,
      _: u64,
      out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
      if record.typ == ContentType::ApplicationData && take_pending(&self.pending) {
        let injected = Record::new(
          ContentType::Handshake,
          record.version,
          OutboundPlain::from(self.payload),
        );
        self.seal(injected, out)?;
      }
      self.seal(record, out)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
      self.inner.encrypted_payload_len(payload_len)
    }
  }

  struct InjectAead12 {
    inner: &'static dyn Tls12AeadAlgorithm,
    pending: Arc<AtomicUsize>,
    payload: &'static [u8],
  }

  impl Tls12AeadAlgorithm for InjectAead12 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn RecordEncrypter> {
      Box::new(InjectEncrypter {
        inner: self.inner.encrypter(key, iv, extra),
        seq: 0,
        pending: Arc::clone(&self.pending),
        payload: self.payload,
      })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn RecordDecrypter> {
      self.inner.decrypter(key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
      self.inner.key_block_shape()
    }

    fn extract_keys(
      &self,
      key: AeadKey,
      iv: &[u8],
      explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
      self.inner.extract_keys(key, iv, explicit)
    }
  }

  struct InjectAead13 {
    inner: &'static dyn Tls13AeadAlgorithm,
    pending: Arc<AtomicUsize>,
    payload: &'static [u8],
  }

  impl Tls13AeadAlgorithm for InjectAead13 {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
      Box::new(InjectEncrypter {
        inner: self.inner.encrypter(key, iv),
        seq: 0,
        pending: Arc::clone(&self.pending),
        payload: self.payload,
      })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
      self.inner.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
      self.inner.key_len()
    }

    fn iv_len(&self) -> usize {
      self.inner.iv_len()
    }

    fn extract_keys(
      &self,
      key: AeadKey,
      iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
      self.inner.extract_keys(key, iv)
    }
  }

  fn tls12_provider_with_injector(
    base: &CryptoProvider,
    pending: Arc<AtomicUsize>,
    payload: &'static [u8],
  ) -> CryptoProvider {
    let tls12: Vec<&'static Tls12CipherSuite> = base
      .tls12_cipher_suites
      .iter()
      .map(|suite| {
        let aead_alg: &'static InjectAead12 = Box::leak(Box::new(InjectAead12 {
          inner: suite.aead_alg,
          pending: Arc::clone(&pending),
          payload,
        }));
        let leaked: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
          common: CipherSuiteCommon {
            suite: suite.common.suite,
            hash_provider: suite.common.hash_provider,
            confidentiality_limit: suite.common.confidentiality_limit,
          },
          protocol_version: suite.protocol_version,
          prf_provider: suite.prf_provider,
          kx: suite.kx,
          sign: suite.sign,
          aead_alg,
        }));
        leaked
      })
      .collect();
    CryptoProvider {
      tls12_cipher_suites: Cow::Owned(tls12),
      tls13_cipher_suites: Cow::Owned(Vec::new()),
      ..base.clone()
    }
  }

  fn tls13_provider_with_injector(
    base: &CryptoProvider,
    pending: Arc<AtomicUsize>,
    payload: &'static [u8],
  ) -> CryptoProvider {
    let tls13: Vec<&'static Tls13CipherSuite> = base
      .tls13_cipher_suites
      .iter()
      .map(|suite| {
        let aead_alg: &'static InjectAead13 = Box::leak(Box::new(InjectAead13 {
          inner: suite.aead_alg,
          pending: Arc::clone(&pending),
          payload,
        }));
        let leaked: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
          common: CipherSuiteCommon {
            suite: suite.common.suite,
            hash_provider: suite.common.hash_provider,
            confidentiality_limit: suite.common.confidentiality_limit,
          },
          protocol_version: suite.protocol_version,
          hkdf_provider: suite.hkdf_provider,
          aead_alg,
          quic: None,
        }));
        leaked
      })
      .collect();
    CryptoProvider {
      tls12_cipher_suites: Cow::Owned(Vec::new()),
      tls13_cipher_suites: Cow::Owned(tls13),
      ..base.clone()
    }
  }

  /// TLS 1.2 HelloRequest handshake message (RFC 5246 §7.4.1.1).
  const TLS12_HELLO_REQUEST: &[u8] = &[0x00, 0x00, 0x00, 0x00];

  /// Minimal valid TLS 1.2 ClientHello handshake message (RFC 5246 §7.4.1.2).
  const TLS12_CLIENT_HELLO: &[u8] = &[
    0x01, 0x00, 0x00, 0x29, // HandshakeType::ClientHello, length 41
    0x03, 0x03, // ProtocolVersion::TLSv1_2
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // random[0..8]
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // random[8..16]
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // random[16..24]
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, // random[24..32]
    0x00, // session_id len = 0
    0x00, 0x02, 0xc0, 0x2f, // cipher_suites: [TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
    0x01, 0x00, // compression_methods: [Null]
  ];

  /// Minimal valid TLS 1.3 post-handshake CertificateRequest message (RFC 8446 §4.3.2 / §4.6.2).
  const TLS13_CERT_REQUEST: &[u8] = &[
    0x0d, 0x00, 0x00, 0x0c, // HandshakeType::CertificateRequest (13), length 12
    0x01, 0xaa, // non-empty certificate_request_context (1 byte)
    0x00, 0x06, // extensions length = 6
    0x00, 0x0d, 0x00, 0x04, // ExtensionType::SignatureAlgorithms, len 4
    0x00, 0x02, 0x04, 0x03, // [SignatureScheme::ECDSA_NISTP256_SHA256]
  ];

  // =========================================================================
  // RFC 9113 §9.2.1: TLS 1.2 renegotiation refused on client (1st warns, 2nd ends)
  // =========================================================================

  #[tokio::test]
  async fn rfc9113_s9_2_1_tls12_client_survives_first_hello_request_and_closes_on_second() {
    tokio::time::timeout(Duration::from_secs(15), async {
      let base = default_crypto_provider();
      let client_provider = Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::Owned(Vec::new()),
        ..base.clone()
      });
      let pending = Arc::new(AtomicUsize::new(0));
      let server_provider = Arc::new(tls12_provider_with_injector(
        &base,
        Arc::clone(&pending),
        TLS12_HELLO_REQUEST,
      ));
      let (tls_client, tls_server) =
        build_tls_pair_with_providers(client_provider, server_provider, &[Version::H2]);

      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let server_opts =
        ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

      let pending_srv = Arc::clone(&pending);
      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
          .await
          .expect("TLS 1.2 H2 accept");
        assert_eq!(conn.version(), Version::H2);
        assert_eq!(conn.info().tls().unwrap().version(), TlsVersion::Tls12);

        let mut held = Vec::new();
        while let Ok(Some(ex)) = conn.next_request().await {
          let path = ex.request().head().path().to_owned();
          let (_req, resp) = ex.into_parts();
          match path.as_str() {
            "/warmup" => {
              resp
                .respond(Response::new(StatusCode::OK).with_body("warmup"))
                .await
                .unwrap();
            }
            "/first-reneg" => {
              // Inject the 1st HelloRequest right before the response record.
              pending_srv.store(1, Ordering::SeqCst);
              resp
                .respond(Response::new(StatusCode::OK).with_body("survived"))
                .await
                .unwrap();
            }
            "/waiting-1" | "/waiting-2" => {
              held.push(resp);
              if held.len() == 2 {
                // Inject the 2nd HelloRequest while both streams are open and waiting.
                pending_srv.store(1, Ordering::SeqCst);
                let first = held.remove(0);
                let _ = first
                  .respond(Response::new(StatusCode::OK).with_body("never"))
                  .await;
              }
            }
            other => panic!("unexpected path {other}"),
          }
        }
        drop(held);
      });

      let client = ClientHandle::<TokioNet>::new(
        ClientOptions::new()
          .with_versions(&[Version::H2])
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();

      // 1. Warm up pooled H2 over TLS 1.2 connection.
      let r0 = client
        .send_request(Request::post(&format!("https://127.0.0.1:{}/warmup", addr.port())).unwrap())
        .await
        .expect("warmup must succeed");
      assert_eq!(r0.into_body().collect(64).await.unwrap(), b"warmup");

      // 2. Behind the 1st HelloRequest, the connection goes on working.
      let r1 = client
        .send_request(
          Request::post(&format!("https://127.0.0.1:{}/first-reneg", addr.port())).unwrap(),
        )
        .await
        .expect("connection must survive first refused HelloRequest");
      assert_eq!(r1.status(), StatusCode::OK);
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"survived");

      // 3. Behind the 2nd HelloRequest, the connection is over and every waiting request fails.
      let (w1, w2) = tokio::join!(
        client.send_request(
          Request::post(&format!("https://127.0.0.1:{}/waiting-1", addr.port())).unwrap()
        ),
        client.send_request(
          Request::post(&format!("https://127.0.0.1:{}/waiting-2", addr.port())).unwrap()
        ),
      );
      assert!(
        w1.is_err(),
        "waiting request 1 must hear an error on 2nd HelloRequest"
      );
      assert!(
        w2.is_err(),
        "waiting request 2 must hear an error on 2nd HelloRequest"
      );

      drop(client);
      srv.await.unwrap();
    })
    .await
    .expect("TLS 1.2 client renegotiation test timed out");
  }

  // =========================================================================
  // RFC 9113 §9.2.1: TLS 1.2 server rejects post-handshake ClientHello
  // =========================================================================

  #[tokio::test]
  async fn rfc9113_s9_2_1_tls12_server_ends_connection_on_renegotiation_client_hello() {
    tokio::time::timeout(Duration::from_secs(15), async {
      let base = default_crypto_provider();
      let pending = Arc::new(AtomicUsize::new(0));
      let client_provider = Arc::new(tls12_provider_with_injector(
        &base,
        Arc::clone(&pending),
        TLS12_CLIENT_HELLO,
      ));
      let server_provider = Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::Owned(Vec::new()),
        ..base.clone()
      });
      let (tls_client, tls_server) =
        build_tls_pair_with_providers(client_provider, server_provider, &[Version::H2]);

      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let server_opts =
        ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

      let (inflight_arrived_tx, inflight_arrived_rx) = tokio::sync::oneshot::channel();
      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
          .await
          .expect("TLS 1.2 H2 accept");
        assert_eq!(conn.version(), Version::H2);
        assert_eq!(conn.info().tls().unwrap().version(), TlsVersion::Tls12);
        let mut seen_paths = Vec::new();
        let mut held = Vec::new();
        let mut arrived_tx = Some(inflight_arrived_tx);
        let srv_err = loop {
          match conn.next_request().await {
            Ok(Some(ex)) => {
              let path = ex.request().head().path().to_owned();
              seen_paths.push(path.clone());
              let (_req, resp) = ex.into_parts();
              if path == "/inflight" {
                held.push(resp);
                if let Some(tx) = arrived_tx.take() {
                  let _ = tx.send(());
                }
              } else {
                resp
                  .respond(Response::new(StatusCode::OK).with_body("ok"))
                  .await
                  .unwrap();
              }
            }
            Ok(None) => break None,
            Err(err) => break Some(err.kind()),
          }
        };
        drop(held);
        (seen_paths, srv_err)
      });

      let client = ClientHandle::<TokioNet>::new(
        ClientOptions::new()
          .with_versions(&[Version::H2])
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();

      // 1. Warm up pooled TLS 1.2 H2 connection.
      let r0 = client
        .send_request(Request::post(&format!("https://127.0.0.1:{}/warmup", addr.port())).unwrap())
        .await
        .expect("warmup");
      assert_eq!(r0.into_body().collect(64).await.unwrap(), b"ok");

      // 2. First post-handshake ClientHello is refused with a no_renegotiation warning alert.
      pending.store(1, Ordering::SeqCst);
      let r1 = client
        .send_request(Request::post(&format!("https://127.0.0.1:{}/reneg-1", addr.port())).unwrap())
        .await
        .expect("server sends warning alert on first ClientHello");
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"ok");

      // 3. While a stream is open, a second post-handshake ClientHello terminates the server
      //    connection with a TLS error before the following request is delivered.
      let inflight_fut = client.send_request(
        Request::post(&format!("https://127.0.0.1:{}/inflight", addr.port())).unwrap(),
      );
      let reneg2_fut = async {
        inflight_arrived_rx.await.unwrap();
        pending.store(1, Ordering::SeqCst);
        client
          .send_request(
            Request::post(&format!("https://127.0.0.1:{}/reneg-2", addr.port())).unwrap(),
          )
          .await
      };
      let (r_inflight, r2) = tokio::join!(inflight_fut, reneg2_fut);
      assert!(
        r_inflight.is_err(),
        "open request must fail when second post-handshake ClientHello ends the connection"
      );
      assert!(
        r2.is_err(),
        "request behind second post-handshake ClientHello must fail"
      );

      // Server ends on its own from the TLS error before the client handle is dropped.
      let (seen_paths, srv_err) = srv.await.unwrap();
      assert_eq!(
        seen_paths,
        vec![
          "/warmup".to_owned(),
          "/reneg-1".to_owned(),
          "/inflight".to_owned()
        ]
      );
      assert_eq!(
        srv_err,
        Some(ErrorKind::Tls),
        "server connection must end with TLS error on second post-handshake ClientHello"
      );
      drop(client);
    })
    .await
    .expect("TLS 1.2 server renegotiation test timed out");
  }

  // =========================================================================
  // RFC 9113 §9.2.3: TLS 1.3 client ends connection on post-handshake CertificateRequest
  // =========================================================================

  #[tokio::test]
  async fn rfc9113_s9_2_3_tls13_client_ends_connection_on_post_handshake_certificate_request() {
    tokio::time::timeout(Duration::from_secs(15), async {
      let base = default_crypto_provider();
      let client_provider = Arc::new(CryptoProvider {
        tls12_cipher_suites: Cow::Owned(Vec::new()),
        ..base.clone()
      });
      let pending = Arc::new(AtomicUsize::new(0));
      let server_provider = Arc::new(tls13_provider_with_injector(
        &base,
        Arc::clone(&pending),
        TLS13_CERT_REQUEST,
      ));
      let (tls_client, tls_server) =
        build_tls_pair_with_providers(client_provider, server_provider, &[Version::H2]);

      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let server_opts =
        ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

      let pending_srv = Arc::clone(&pending);
      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
          .await
          .expect("TLS 1.3 H2 accept");
        assert_eq!(conn.version(), Version::H2);
        assert_eq!(conn.info().tls().unwrap().version(), TlsVersion::Tls13);

        let mut held = Vec::new();
        while let Ok(Some(ex)) = conn.next_request().await {
          let path = ex.request().head().path().to_owned();
          let (_req, resp) = ex.into_parts();
          match path.as_str() {
            "/warmup" => {
              resp
                .respond(Response::new(StatusCode::OK).with_body("warmup"))
                .await
                .unwrap();
            }
            "/waiting-1" | "/waiting-2" => {
              held.push(resp);
              if held.len() == 2 {
                // Inject post-handshake CertificateRequest while both requests wait.
                pending_srv.store(1, Ordering::SeqCst);
                let first = held.remove(0);
                let _ = first
                  .respond(Response::new(StatusCode::OK).with_body("never"))
                  .await;
              }
            }
            other => panic!("unexpected path {other}"),
          }
        }
        drop(held);
      });

      let client = ClientHandle::<TokioNet>::new(
        ClientOptions::new()
          .with_versions(&[Version::H2])
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();

      // 1. Warm up pooled H2 over TLS 1.3 connection.
      let r0 = client
        .send_request(Request::post(&format!("https://127.0.0.1:{}/warmup", addr.port())).unwrap())
        .await
        .expect("TLS 1.3 warmup must succeed");
      assert_eq!(
        r0.info().unwrap().tls().unwrap().version(),
        TlsVersion::Tls13
      );
      assert_eq!(r0.into_body().collect(64).await.unwrap(), b"warmup");

      // 2. Post-handshake CertificateRequest ends the connection and fails every waiting request.
      let (w1, w2) = tokio::join!(
        client.send_request(
          Request::post(&format!("https://127.0.0.1:{}/waiting-1", addr.port())).unwrap()
        ),
        client.send_request(
          Request::post(&format!("https://127.0.0.1:{}/waiting-2", addr.port())).unwrap()
        ),
      );
      assert!(
        w1.is_err(),
        "waiting request 1 must hear an error on post-handshake CertificateRequest"
      );
      assert!(
        w2.is_err(),
        "waiting request 2 must hear an error on post-handshake CertificateRequest"
      );

      drop(client);
      srv.await.unwrap();
    })
    .await
    .expect("TLS 1.3 post-handshake CertificateRequest test timed out");
  }

  // RFC 9110 §15.1 & §15.4: an HTTP/2 client MUST understand the class of any
  // unrecognized status code (1xx interim skipped to final, 2xx..=5xx returned
  // as final, and unrecognized 3xx treated like 300 rather than auto-followed).
  #[tokio::test]
  async fn h2_client_handles_unrecognized_status_codes_by_class_and_does_not_follow_399() {
    tokio::time::timeout(Duration::from_secs(15), async {
      let (tls_client, tls_server) = build_tls_pair(&[Version::H2]);
      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let server_opts =
        ServerOptions::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::<TokioNet>::accept(tcp, &server_opts)
          .await
          .expect("H2 accept");
        assert_eq!(conn.version(), Version::H2);
        let mut seen = Vec::new();
        while let Ok(Some(ex)) = conn.next_request().await {
          let path = ex.request().head().path().to_owned();
          seen.push(path.clone());
          let (_req, mut resp) = ex.into_parts();
          match path.as_str() {
            "/199" => {
              let mut fields = Fields::new();
              fields.append("x-note", "hi").unwrap();
              resp
                .inform(StatusCode::new(199).unwrap(), &fields)
                .await
                .unwrap();
              resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await
                .unwrap();
            }
            "/299" => {
              resp
                .respond(Response::new(StatusCode::new(299).unwrap()).with_body("299"))
                .await
                .unwrap();
            }
            "/399" => {
              resp
                .respond(
                  Response::new(StatusCode::new(399).unwrap())
                    .with_field("location", "/should-not-follow")
                    .unwrap()
                    .with_body("399"),
                )
                .await
                .unwrap();
            }
            "/471" => {
              resp
                .respond(Response::new(StatusCode::new(471).unwrap()).with_body("471"))
                .await
                .unwrap();
            }
            "/599" => {
              resp
                .respond(Response::new(StatusCode::new(599).unwrap()).with_body("599"))
                .await
                .unwrap();
            }
            other => panic!("unexpected path {other}"),
          }
        }
        seen
      });

      let client = ClientHandle::<TokioNet>::new(
        ClientOptions::new()
          .with_versions(&[Version::H2])
          .with_redirects(5)
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();

      for (path, expected_code, expected_body) in [
        ("/199", 200u16, b"ok".as_slice()),
        ("/299", 299u16, b"299".as_slice()),
        ("/399", 399u16, b"399".as_slice()),
        ("/471", 471u16, b"471".as_slice()),
        ("/599", 599u16, b"599".as_slice()),
      ] {
        let resp = client
          .send_request(Request::get(&format!("https://127.0.0.1:{}{path}", addr.port())).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::new(expected_code).unwrap());
        assert_eq!(resp.redirected_to(), None);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), expected_body);
      }

      drop(client);
      let seen = srv.await.unwrap();
      assert_eq!(
        seen,
        vec![
          "/199".to_owned(),
          "/299".to_owned(),
          "/399".to_owned(),
          "/471".to_owned(),
          "/599".to_owned(),
        ]
      );
    })
    .await
    .expect("H2 unrecognized status code test timed out");
  }
}
