//! Clean-room edge-case integration tests for `fulmar-net`:
//! - TLS server identity verification accepts only dNSName and iPAddress SANs (never URI SAN or
//!   CommonName fallback, RFC 9110 §4.3.4 / RFC 6125);
//! - `Duration::MAX` resolve, connect, proxy, TLS, and pool deadlines never panic.

#![forbid(unsafe_code)]

#[cfg(all(
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
mod tls_identity_and_deadlines {
  use agnostic_net::{Net, TcpListener as _, TcpStream as _, tokio::Net as TokioNet};
  use fulmar_net::{
    Acceptor, AcceptorOptions, ConnectInfo, DialOptions, Dialer, Error, ErrorKind, NetStream,
    Origin, Resolve, Timeouts, TlsClient, TlsServer, Version,
    rustls::{
      ClientConfig, Error as RustlsError, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use fulmar_proto::RetryClass;
  use fulmar_tls::{RecordIoError, SystemClock};
  use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SanType,
    string::Ia5String,
  };
  use std::{
    error::Error as _,
    future::{Future, ready},
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
  };

  struct FixedResolver(SocketAddr);

  impl Resolve for FixedResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(ready(Ok(vec![self.0])))
    }
  }

  #[allow(clippy::vec_init_then_push)]
  fn enabled_providers() -> Vec<CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    providers
  }

  struct TestCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
  }

  impl TestCa {
    fn new() -> Self {
      let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
      params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
      params
        .distinguished_name
        .push(DnType::CommonName, "fulmar-net-identity-test-ca");
      let key = KeyPair::generate().unwrap();
      Self {
        issuer: CertifiedIssuer::self_signed(params, key).unwrap(),
      }
    }

    fn roots(&self) -> RootCertStore {
      let mut roots = RootCertStore::empty();
      roots.add(self.issuer.der().clone()).unwrap();
      roots
    }

    fn sign_leaf(
      &self,
      mut params: CertificateParams,
    ) -> (Arc<Identity<'static>>, PrivateKeyDer<'static>) {
      params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
      let key = KeyPair::generate().unwrap();
      let cert: CertificateDer<'static> = params.signed_by(&key, &self.issuer).unwrap().into();
      let identity = Arc::new(Identity::from_cert_chain(vec![cert]).unwrap());
      (identity, PrivateKeyDer::from(key))
    }
  }

  fn build_client(provider: &CryptoProvider, ca: &TestCa) -> TlsClient {
    let cfg = ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
      .with_root_certificates(ca.roots())
      .with_no_client_auth()
      .unwrap();
    TlsClient::from_config(Arc::new(cfg))
  }

  fn build_server(
    provider: &CryptoProvider,
    cert: (Arc<Identity<'static>>, PrivateKeyDer<'static>),
  ) -> TlsServer {
    let cfg = ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(cert.0, cert.1)
      .unwrap();
    TlsServer::from_config(cfg, &[Version::Http11]).unwrap()
  }

  async fn run_handshake(
    tls_client: TlsClient,
    tls_server: TlsServer,
    host: &str,
    timeouts: Timeouts,
    server_tls_timeout: Option<Duration>,
  ) -> Result<NetStream<<TokioNet as Net>::TcpStream>, Error> {
    let listener = <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    let acceptor = Acceptor::<TokioNet>::new(
      AcceptorOptions::new()
        .with_tls(tls_server)
        .with_tls_timeout(server_tls_timeout),
    )
    .unwrap();
    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      acceptor.accept(tcp).await
    });

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_tls(tls_client)
        .with_resolver(Arc::new(FixedResolver(addr)))
        .with_timeouts(timeouts),
    )
    .unwrap();
    let origin = Origin::parse(&format!("https://{host}:{}", addr.port())).unwrap();
    let result = dialer.dial(&origin, &[Version::Http11]).await;
    let _ = srv.await;
    result
  }

  fn assert_invalid_certificate(err: &Error, label: &str) {
    assert_eq!(err.kind(), ErrorKind::Tls, "{label}: {err:?}");
    assert_eq!(
      err.retry_class(),
      RetryClass::Unprocessed,
      "{label}: {err:?}"
    );
    let source = err
      .source()
      .and_then(|s| s.downcast_ref::<RecordIoError>())
      .unwrap_or_else(|| panic!("{label}: expected RecordIoError source, got {err:?}"));
    assert!(
      matches!(
        source,
        RecordIoError::Tls(RustlsError::InvalidCertificate(_))
      ),
      "{label}: expected InvalidCertificate, got {source:?}"
    );
  }

  #[tokio::test]
  async fn tls_identity_accepts_dns_and_ip_sans_and_rejects_uri_san_and_cn_fallback() {
    let ca = TestCa::new();

    // Controls: valid dNSName SAN and valid iPAddress SAN.
    let dns_ok = ca.sign_leaf(CertificateParams::new(["fulmar.example".to_owned()]).unwrap());
    let ip_ok = ca.sign_leaf(CertificateParams::new(["127.0.0.1".to_owned()]).unwrap());

    // CN-only DNS cert (no SAN extension at all).
    let mut cn_dns_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cn_dns_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar.example");
    let cn_only_dns = ca.sign_leaf(cn_dns_params);

    // URI-SAN-only DNS cert (no dNSName SAN).
    let mut uri_dns_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    uri_dns_params.subject_alt_names = vec![SanType::URI(
      Ia5String::try_from("https://fulmar.example").unwrap(),
    )];
    let uri_only_dns = ca.sign_leaf(uri_dns_params);

    // URI SAN + matching CommonName, still without dNSName SAN.
    let mut uri_and_cn_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    uri_and_cn_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar.example");
    uri_and_cn_params.subject_alt_names = vec![
      SanType::URI(Ia5String::try_from("https://fulmar.example").unwrap()),
      SanType::URI(Ia5String::try_from("spiffe://fulmar.example/workload").unwrap()),
    ];
    let uri_and_cn_dns = ca.sign_leaf(uri_and_cn_params);

    // CN-only IP cert (no iPAddress SAN).
    let mut cn_ip_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cn_ip_params
      .distinguished_name
      .push(DnType::CommonName, "127.0.0.1");
    let cn_only_ip = ca.sign_leaf(cn_ip_params);

    // URI-SAN-only IP cert (no iPAddress SAN).
    let mut uri_ip_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    uri_ip_params.subject_alt_names = vec![SanType::URI(
      Ia5String::try_from("https://127.0.0.1").unwrap(),
    )];
    let uri_only_ip = ca.sign_leaf(uri_ip_params);

    for provider in enabled_providers() {
      let tls_client = build_client(&provider, &ca);
      let default_to = Timeouts::client();

      // Controls succeed.
      let dns_stream = run_handshake(
        tls_client.clone(),
        build_server(&provider, (Arc::clone(&dns_ok.0), dns_ok.1.clone_key())),
        "fulmar.example",
        default_to,
        Some(Duration::from_secs(10)),
      )
      .await
      .expect("dNSName SAN must be accepted");
      assert_eq!(
        dns_stream.info().tls().and_then(|t| t.server_name()),
        Some("fulmar.example")
      );

      let _ip_stream = run_handshake(
        tls_client.clone(),
        build_server(&provider, (Arc::clone(&ip_ok.0), ip_ok.1.clone_key())),
        "127.0.0.1",
        default_to,
        Some(Duration::from_secs(10)),
      )
      .await
      .expect("iPAddress SAN must be accepted");

      // Non-DNS/IP identity forms must be rejected.
      let rejected: [(
        &str,
        &str,
        &(Arc<Identity<'static>>, PrivateKeyDer<'static>),
      ); 5] = [
        ("cn-only-dns", "fulmar.example", &cn_only_dns),
        ("uri-only-dns", "fulmar.example", &uri_only_dns),
        ("uri-and-cn-dns", "fulmar.example", &uri_and_cn_dns),
        ("cn-only-ip", "127.0.0.1", &cn_only_ip),
        ("uri-only-ip", "127.0.0.1", &uri_only_ip),
      ];
      for (label, host, cert) in rejected {
        let err = match run_handshake(
          tls_client.clone(),
          build_server(&provider, (Arc::clone(&cert.0), cert.1.clone_key())),
          host,
          default_to,
          Some(Duration::from_secs(10)),
        )
        .await
        {
          Err(err) => err,
          Ok(_) => panic!("{label} must be rejected"),
        };
        assert_invalid_certificate(&err, label);
      }

      // A raw URI passed directly to `TlsClient::connect` is rejected as an invalid ServerName
      // before sending any handshake bytes.
      let listener =
        <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let tcp = <TokioNet as Net>::TcpStream::connect(addr).await.unwrap();
      let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
      let err = tls_client
        .connect(stream, "https://fulmar.example", &[Version::Http11])
        .await
        .expect_err("URI string is not a valid TLS ServerName");
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    }
  }

  #[tokio::test]
  async fn tls_dial_and_accept_with_duration_max_timeouts_do_not_panic() {
    let ca = TestCa::new();
    let leaf = ca.sign_leaf(CertificateParams::new(["fulmar.example".to_owned()]).unwrap());
    let max_timeouts = Timeouts::client()
      .with_resolve(Some(Duration::MAX))
      .with_connect(Some(Duration::MAX))
      .with_proxy(Some(Duration::MAX))
      .with_tls(Some(Duration::MAX));

    for provider in enabled_providers() {
      let tls_client = build_client(&provider, &ca);
      let tls_server = build_server(&provider, (Arc::clone(&leaf.0), leaf.1.clone_key()));
      let stream = run_handshake(
        tls_client,
        tls_server,
        "fulmar.example",
        max_timeouts,
        Some(Duration::MAX),
      )
      .await
      .expect("TLS handshake with Duration::MAX timeouts must succeed without panicking");
      assert_eq!(stream.info().version(), Some(Version::Http11));
    }
  }
}

#[cfg(feature = "tokio")]
mod async_dial_deadlines {
  use agnostic_net::{Net, TcpListener as _, tokio::Net as TokioNet};
  use fulmar_net::{DialOptions, Dialer, Origin, ProxyOptions, Resolve, Timeouts, Version};
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use std::{
    future::{Future, ready},
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
  };

  struct FixedResolver(SocketAddr);

  impl Resolve for FixedResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(ready(Ok(vec![self.0])))
    }
  }

  #[tokio::test]
  async fn plain_dial_and_proxy_tunnel_with_duration_max_timeouts_do_not_panic() {
    let max_timeouts = Timeouts::client()
      .with_resolve(Some(Duration::MAX))
      .with_connect(Some(Duration::MAX))
      .with_proxy(Some(Duration::MAX));

    // Direct dial with custom resolver (`resolve` + `connect` = Duration::MAX).
    let listener = <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(addr)))
        .with_timeouts(max_timeouts),
    )
    .unwrap();
    let origin = Origin::parse(&format!("http://target.example:{}", addr.port())).unwrap();
    let stream = dialer.dial(&origin, &[Version::Http11]).await.unwrap();
    assert_eq!(stream.info().peer(), Some(addr));
    drop(stream);
    let _ = accept_task.await.unwrap();

    // CONNECT proxy tunnel (`proxy` = Duration::MAX).
    let proxy_listener =
      <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
      let (mut sock, _) = proxy_listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 512];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      sock.flush().await.unwrap();
    });

    let proxy = ProxyOptions::new(&format!("http://127.0.0.1:{}", proxy_addr.port())).unwrap();
    let proxied_dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_proxy(proxy)
        .with_timeouts(max_timeouts),
    )
    .unwrap();
    let target = Origin::parse("http://upstream.example:8080").unwrap();
    let tunneled = proxied_dialer
      .dial(&target, &[Version::Http11])
      .await
      .unwrap();
    assert_eq!(tunneled.info().peer(), Some(proxy_addr));
    drop(tunneled);
    proxy_task.await.unwrap();
  }
}

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
mod async_pool_deadlines {
  use agnostic_lite::tokio::TokioRuntime;
  use fulmar_net::{
    Change, ClientPool, Established, Exclusive, Lease, Origin, Parking, Protocol, SharedConnection,
    Timeouts, Version,
  };
  use fulmar_proto::{
    Error,
    pool::{PoolLimits, Shared, Want},
  };
  use std::{
    future::{Future, ready},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
  };

  struct DummyConn;

  impl Exclusive for DummyConn {
    fn poll_spoiled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
      Poll::Pending
    }
  }

  #[derive(Clone)]
  enum NoShared {}

  impl Shared for NoShared {
    fn version(&self) -> Version {
      match *self {}
    }

    fn is_open(&self) -> bool {
      match *self {}
    }

    fn free_streams(&self) -> usize {
      match *self {}
    }

    fn queued(&self) -> usize {
      match *self {}
    }
  }

  impl SharedConnection for NoShared {
    fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
      match *self {}
    }
  }

  struct DummyProto;

  impl Protocol for DummyProto {
    type Exclusive = DummyConn;
    type Shared = NoShared;

    fn connect(
      &self,
      _to: &Origin,
      _at_most: Version,
    ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
      Box::pin(ready(Ok(Established::Exclusive(DummyConn))))
    }

    fn only_exclusive(&self, _to: &Origin) -> bool {
      true
    }
  }

  #[tokio::test]
  async fn pool_idle_and_wait_with_duration_max_do_not_panic() {
    let timeouts = Timeouts::client()
      .with_idle(Some(Duration::MAX))
      .with_pool_wait(Some(Duration::MAX));
    let pool =
      ClientPool::<TokioRuntime, DummyProto>::new(DummyProto, PoolLimits::default(), &timeouts);
    let target = Origin::parse("http://pool-max.example").unwrap();

    let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap();
    home.park(connection, None);

    let Lease::Exclusive { connection, home } = pool.checkout(&target, Want::new()).await.unwrap();
    assert!(home.is_reused());
    home.park(connection, None);
    drop(pool);
  }
}

#[cfg(feature = "blocking")]
mod blocking_dial_deadlines {
  use fulmar_net::{DialOptions, Origin, ProxyOptions, Timeouts, Version, blocking::Dialer};
  use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    thread,
    time::Duration,
  };

  #[test]
  fn blocking_dial_and_proxy_with_duration_max_timeouts_do_not_panic() {
    let max_timeouts = Timeouts::client()
      .with_resolve(Some(Duration::MAX))
      .with_connect(Some(Duration::MAX))
      .with_proxy(Some(Duration::MAX))
      .with_tls(Some(Duration::MAX));

    // Direct loopback connect (`connect` = Duration::MAX).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_thread = thread::spawn(move || listener.accept().unwrap());

    let dialer = Dialer::new(DialOptions::new().with_timeouts(max_timeouts)).unwrap();
    let origin = Origin::parse(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
    let stream = dialer.dial(&origin, &[Version::Http11], None).unwrap();
    assert_eq!(stream.info().peer(), Some(addr));
    drop(stream);
    let _ = accept_thread.join().unwrap();

    // Blocking CONNECT proxy tunnel (`proxy` = Duration::MAX).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_thread = thread::spawn(move || {
      let (mut sock, _) = proxy_listener.accept().unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 512];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .unwrap();
      sock.flush().unwrap();
    });

    let proxy = ProxyOptions::new(&format!("http://127.0.0.1:{}", proxy_addr.port())).unwrap();
    let proxied = Dialer::new(
      DialOptions::new()
        .with_proxy(proxy)
        .with_timeouts(max_timeouts),
    )
    .unwrap();
    let target = Origin::parse("http://upstream.example:8080").unwrap();
    let tunneled = proxied.dial(&target, &[Version::Http11], None).unwrap();
    assert_eq!(tunneled.info().peer(), Some(proxy_addr));
    drop(tunneled);
    proxy_thread.join().unwrap();
  }
}
