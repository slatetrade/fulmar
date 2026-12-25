//! Shared hyper HTTP/2 server, certificate authority, and socket workload helpers for
//! `pooled_tokio`, `pooled_smol`, and `tls_records`.
#![allow(dead_code)]

use bytes::Bytes as HyperBytes;
use fulmar_h2::{H2, Options, tcp_options};
use fulmar_net::{ClientPool, DialOptions, Dialer, Lease};
use fulmar_proto::{
  Body, Bytes, Origin, Request, StatusCode, Timeouts, TlsVersion, Version,
  pool::{PoolLimits, Want},
};
use futures_util::future::try_join_all;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use hyper::{
  HeaderMap, Request as HyperRequest, Response as HyperResponse, StatusCode as HyperStatus,
  body::Incoming, server::conn::http2, service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
  collections::VecDeque,
  convert::Infallible,
  net::{SocketAddr, TcpStream as StdTcpStream},
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
  },
  task::{Context, Poll},
  thread,
  time::Duration,
};

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_net::{ConnectInfo, NetStream, TlsClient, TlsServer};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, Identity},
    pki_types::{CertificateDer, PrivateKeyDer},
    server::Tls13Tickets,
  },
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use rcgen::{
  BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, PKCS_ED25519,
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Deterministic payload generator so every byte of every exchange can be verified.
pub fn pattern(seed: usize, len: usize) -> Vec<u8> {
  let mut out = Vec::with_capacity(len);
  let mut x = (seed as u64)
    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
    .wrapping_add(1);
  for _ in 0..len {
    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    out.push((x >> 56) as u8);
  }
  out
}

/// Guard for a background hyper HTTP/2 server thread; signals shutdown and joins on drop.
pub struct ServerGuard {
  addr: SocketAddr,
  stop: Arc<AtomicBool>,
  handle: Option<thread::JoinHandle<()>>,
}

impl ServerGuard {
  pub fn addr(&self) -> SocketAddr {
    self.addr
  }
}

impl Drop for ServerGuard {
  fn drop(&mut self) {
    self.stop.store(true, Ordering::SeqCst);
    // Wake the accept loop so it sees `stop` promptly without needing `tokio::sync`.
    let _ = StdTcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    if let Some(handle) = self.handle.take() {
      let _ = handle.join();
    }
  }
}

struct FramesBody {
  frames: VecDeque<Frame<HyperBytes>>,
}

impl FramesBody {
  fn from_chunks(chunks: Vec<HyperBytes>, trailers: Option<HeaderMap>) -> Self {
    let mut frames: VecDeque<_> = chunks.into_iter().map(Frame::data).collect();
    if let Some(map) = trailers {
      frames.push_back(Frame::trailers(map));
    }
    Self { frames }
  }
}

impl HttpBody for FramesBody {
  type Data = HyperBytes;
  type Error = Infallible;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
    Poll::Ready(self.frames.pop_front().map(Ok))
  }
}

async fn handle_hyper_h2(
  req: HyperRequest<Incoming>,
) -> Result<HyperResponse<FramesBody>, Infallible> {
  let method = req.method().clone();
  let path = req.uri().path().to_owned();
  let seed: usize = req
    .headers()
    .get("x-seed")
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);

  if method == hyper::Method::GET {
    if path == "/" || path.starts_with("/batch/") {
      return Ok(
        HyperResponse::builder()
          .status(HyperStatus::OK)
          .body(FramesBody::from_chunks(Vec::new(), None))
          .unwrap(),
      );
    }
    if let Some(len_str) = path.strip_prefix("/get/") {
      let len: usize = len_str.parse().unwrap_or(0);
      let data = pattern(seed, len);
      let chunks = if data.is_empty() {
        Vec::new()
      } else {
        vec![HyperBytes::from(data)]
      };
      return Ok(
        HyperResponse::builder()
          .status(HyperStatus::OK)
          .body(FramesBody::from_chunks(chunks, None))
          .unwrap(),
      );
    }
  }

  if method == hyper::Method::POST && path.starts_with("/echo") {
    let collected = req.into_body().collect().await.expect("collect req body");
    let bytes = collected.to_bytes();
    let chunks = if bytes.is_empty() {
      Vec::new()
    } else {
      vec![bytes]
    };
    return Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .body(FramesBody::from_chunks(chunks, None))
        .unwrap(),
    );
  }

  Ok(
    HyperResponse::builder()
      .status(HyperStatus::NOT_FOUND)
      .body(FramesBody::from_chunks(Vec::new(), None))
      .unwrap(),
  )
}

fn h2_builder() -> http2::Builder<TokioExecutor> {
  let mut builder = http2::Builder::new(TokioExecutor::new());
  builder
    .max_concurrent_streams(200)
    .initial_connection_window_size(8 * 1024 * 1024)
    .initial_stream_window_size(2 * 1024 * 1024);
  builder
}

/// Starts a plain HTTP/2 (prior-knowledge) hyper server on its own tokio runtime thread.
pub fn start_plain_hyper_server() -> ServerGuard {
  let (addr_tx, addr_rx) = mpsc::sync_channel::<SocketAddr>(1);
  let stop = Arc::new(AtomicBool::new(false));
  let stop_bg = Arc::clone(&stop);

  let handle = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("hyper plain tokio runtime");
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain hyper h2");
      addr_tx.send(listener.local_addr().unwrap()).unwrap();
      while let Ok((stream, _)) = listener.accept().await {
        if stop_bg.load(Ordering::SeqCst) {
          break;
        }
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
          let _ = h2_builder()
            .serve_connection(TokioIo::new(stream), service_fn(handle_hyper_h2))
            .await;
        });
      }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
  });

  let addr = addr_rx.recv().unwrap();
  ServerGuard {
    addr,
    stop,
    handle: Some(handle),
  }
}

/// Certificate authority using Ed25519 keys so TLS 1.3 handshake signatures have a fixed length.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub struct Authority(CertifiedIssuer<'static, KeyPair>);

/// Leaf certificate identity and matching private key.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub type Certified = (Arc<Identity<'static>>, PrivateKeyDer<'static>);

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
impl Authority {
  pub fn new(name: &str) -> Self {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    Self(CertifiedIssuer::self_signed(params, key).unwrap())
  }

  pub fn issue(&self, name: &str) -> Certified {
    let mut params = CertificateParams::new([name.to_owned()]).unwrap();
    params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let certificate: CertificateDer<'static> = params.signed_by(&key, &self.0).unwrap().into();
    let identity = Identity::from_cert_chain(vec![certificate]).unwrap();
    (Arc::new(identity), PrivateKeyDer::from(key))
  }

  pub fn roots(&self) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(self.0.der().clone()).unwrap();
    roots
  }
}

/// Every crypto provider enabled in this build.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[allow(clippy::vec_init_then_push)]
pub fn tls_providers() -> Vec<(&'static str, CryptoProvider)> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.push(("aws-lc-rs", fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER));
  #[cfg(feature = "tls-ring")]
  providers.push(("ring", fulmar_tls::rustls_ring::DEFAULT_PROVIDER));
  providers
}

/// One TLS 1.3-only crypto provider for deterministic TLS 1.3 record-size tests (`16,367`).
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub fn tls13_provider() -> CryptoProvider {
  #[cfg(feature = "tls-aws-lc-rs")]
  let base = fulmar_tls::rustls_aws_lc_rs::DEFAULT_TLS13_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let base = fulmar_tls::rustls_ring::DEFAULT_TLS13_PROVIDER;
  // Pin to one TLS 1.3 cipher suite (AES-128-GCM) and one key-exchange group so handshake and
  // record sizes never vary across connections.
  let suite = base.tls13_cipher_suites[0];
  let kx_group = base.kx_groups[0];
  CryptoProvider {
    tls13_cipher_suites: vec![suite].into(),
    tls12_cipher_suites: vec![].into(),
    kx_groups: vec![kx_group].into(),
    ..base
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub fn client_config(provider: &CryptoProvider, authority: &Authority) -> ClientConfig {
  ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
    .with_root_certificates(authority.roots())
    .with_no_client_auth()
    .unwrap()
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub fn server_config(
  provider: &CryptoProvider,
  (identity, key): Certified,
  tickets: Tls13Tickets,
) -> ServerConfig {
  let mut cfg =
    ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .unwrap();
  cfg.send_tls13_tickets = tickets;
  cfg
}

/// Starts a TLS hyper HTTP/2 server over `TlsServer::accept` and `tokio_util::compat` on its own
/// tokio runtime thread. Generic over `N` so `smol` tests compile even without `fulmar-h2/tokio`.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub fn start_tls_hyper_server<N: agnostic_net::Net>(tls_server: TlsServer) -> ServerGuard {
  let (addr_tx, addr_rx) = mpsc::sync_channel::<SocketAddr>(1);
  let stop = Arc::new(AtomicBool::new(false));
  let stop_bg = Arc::clone(&stop);

  let handle = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("hyper tls tokio runtime");
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls hyper h2");
      addr_tx.send(listener.local_addr().unwrap()).unwrap();
      while let Ok((stream, peer_addr)) = listener.accept().await {
        if stop_bg.load(Ordering::SeqCst) {
          break;
        }
        let _ = stream.set_nodelay(true);
        let tls = tls_server.clone();
        tokio::spawn(async move {
          let wrapped =
            NetStream::<N::TcpStream>::boxed(stream.compat(), ConnectInfo::new(Some(peer_addr)));
          let Ok(accepted) = tls.accept(wrapped).await else {
            return;
          };
          let _ = h2_builder()
            .serve_connection(TokioIo::new(accepted.compat()), service_fn(handle_hyper_h2))
            .await;
        });
      }
    });
    rt.shutdown_timeout(Duration::from_secs(2));
  });

  let addr = addr_rx.recv().unwrap();
  ServerGuard {
    addr,
    stop,
    handle: Some(handle),
  }
}

/// Runs 100 concurrent requests (including 1 MB up and down) against `origin` on one pooled
/// `H2<N>` connection, returning the checked-out connection for metadata assertions.
async fn run_hundred_and_one_mb<N: agnostic_net::Net>(
  pool: &ClientPool<N::Runtime, H2<N>>,
  origin: &Origin,
  expect_tls: bool,
) {
  let conn = match pool.checkout(origin, Want::new()).await.expect("checkout") {
    Lease::Shared { connection, reused } => {
      assert!(!reused, "first checkout must dial a fresh connection");
      connection
    }
    Lease::Exclusive { connection, .. } => match connection {},
  };

  assert_eq!(conn.info().version(), Some(Version::H2));
  if expect_tls {
    let tls = conn
      .info()
      .tls()
      .expect("https connection must carry TlsInfo");
    assert!(matches!(
      tls.version(),
      TlsVersion::Tls13 | TlsVersion::Tls12
    ));
    assert_ne!(tls.suite(), 0);
  } else {
    assert!(conn.info().tls().is_none());
  }

  let mut futs = Vec::with_capacity(100);
  for idx in 0..100usize {
    let pool = pool.clone();
    let origin = origin.clone();
    futs.push(async move {
      let c = match pool
        .checkout(&origin, Want::new())
        .await
        .expect("pool checkout")
      {
        Lease::Shared { connection, .. } => connection,
        Lease::Exclusive { connection, .. } => match connection {},
      };
      // Include multiple full 1 MB (1_048_576 bytes) up-and-down POST echoes alongside
      // concurrent GETs and POSTs, totaling 100 simultaneous in-flight streams.
      if idx == 0 || idx == 50 {
        let len = 1024 * 1024;
        let payload = pattern(idx + 1, len);
        let req = Request::post(&format!("{origin}/echo"))
          .unwrap()
          .with_body(Body::full(Bytes::from(payload.clone())));
        let resp = c.send_request(req).await.expect("1MB echo");
        assert_eq!(resp.status(), StatusCode::OK);
        let info = resp.info().expect("response info");
        assert_eq!(info.version(), Some(Version::H2));
        assert_eq!(info.tls().is_some(), expect_tls);
        let got = resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
        assert_eq!(got, payload);
      } else if idx % 3 == 0 {
        let len = (idx * 257) % 16_384;
        let req = Request::get(&format!("{origin}/get/{len}"))
          .unwrap()
          .with_field("x-seed", idx.to_string())
          .unwrap();
        let resp = c.send_request(req).await.expect("GET");
        assert_eq!(resp.status(), StatusCode::OK);
        let got = resp.into_body().collect(64 * 1024).await.unwrap();
        assert_eq!(got, pattern(idx, len));
      } else {
        let len = (idx * 193) % 8_192;
        let payload = pattern(idx + 100, len);
        let req = Request::post(&format!("{origin}/echo"))
          .unwrap()
          .with_body(Body::full(Bytes::from(payload.clone())));
        let resp = c.send_request(req).await.expect("POST echo");
        assert_eq!(resp.status(), StatusCode::OK);
        let got = resp.into_body().collect(64 * 1024).await.unwrap();
        assert_eq!(got, payload);
      }
      Ok::<(), ()>(())
    });
  }
  try_join_all(futs).await.unwrap();
  assert_eq!(pool.stats().shared(), 1);
}

/// Runs the `https` socket test for every enabled TLS provider (`aws-lc-rs`, `ring`) on runtime `N`.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub async fn run_https_socket_test<N: agnostic_net::Net>() {
  let authority = Authority::new("fulmar-h2-p4-test-ca");
  let providers = tls_providers();
  assert!(
    !providers.is_empty(),
    "at least one TLS provider must be enabled"
  );

  for (name, provider) in providers {
    let srv_cfg = server_config(
      &provider,
      authority.issue("127.0.0.1"),
      Tls13Tickets::default(),
    );
    let tls_server = TlsServer::from_config(srv_cfg, &[Version::H2]).expect("TlsServer");
    let server = start_tls_hyper_server::<N>(tls_server);

    let cli_cfg = client_config(&provider, &authority);
    let dial_opts = DialOptions::new()
      .with_tcp(tcp_options())
      .with_tls(TlsClient::from_config(Arc::new(cli_cfg)));
    let dialer = Dialer::<N>::new(dial_opts).expect("Dialer");
    let h2 = H2::new(dialer, Options::client()).expect("H2");
    let pool = ClientPool::<N::Runtime, H2<N>>::new(h2, PoolLimits::default(), &Timeouts::client());

    let origin = Origin::parse(&format!("https://{}", server.addr())).unwrap();
    run_hundred_and_one_mb(&pool, &origin, true).await;

    // Verify a second checkout reuses the same connection and carries the same TLS metadata.
    let reused_conn = match pool.checkout(&origin, Want::new()).await.unwrap() {
      Lease::Shared { connection, reused } => {
        assert!(
          reused,
          "{name}: second checkout must reuse the open H2 connection"
        );
        connection
      }
      Lease::Exclusive { connection, .. } => match connection {},
    };
    assert_eq!(reused_conn.info().version(), Some(Version::H2));
    assert!(reused_conn.info().tls().is_some());
  }
}

/// Runs the `prior_knowledge` socket test (without TLS) on runtime `N`.
pub async fn run_prior_knowledge_socket_test<N: agnostic_net::Net>() {
  let server = start_plain_hyper_server();
  let dialer = Dialer::<N>::new(DialOptions::new().with_tcp(tcp_options())).expect("Dialer");
  let h2 = H2::new(dialer, Options::client()).expect("H2");
  let pool = ClientPool::<N::Runtime, H2<N>>::new(h2, PoolLimits::default(), &Timeouts::client());

  let origin = Origin::parse(&format!("http://{}", server.addr())).unwrap();
  run_hundred_and_one_mb(&pool, &origin, false).await;

  let reused_conn = match pool.checkout(&origin, Want::new()).await.unwrap() {
    Lease::Shared { connection, reused } => {
      assert!(reused, "second checkout must reuse the open H2 connection");
      connection
    }
    Lease::Exclusive { connection, .. } => match connection {},
  };
  assert_eq!(reused_conn.info().version(), Some(Version::H2));
  assert!(reused_conn.info().tls().is_none());
}
