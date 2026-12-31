//! QUIC and HTTP/3 interoperability endpoint for `quic-interop-runner`.
//!
//! Selected by `ROLE=client` or `ROLE=server` and `TESTCASE`. Unsupported test cases exit with
//! status code `127`.
#![forbid(unsafe_code)]

use core::{
  future::Future,
  hash::Hasher,
  pin::Pin,
  sync::atomic::{AtomicBool, Ordering},
  task::{Context, Poll},
  time::Duration,
};
use fulmar_h3::{
  Admit, Attempt, ClientOptions, Connecting, EarlyData, EndpointHandle, Exchange, Limits,
  ServerEndpoint, ServerOptions, Udp, engine::ClientConfig, smol::SmolUdp, tokio::TokioUdp,
};
use fulmar_proto::{BodyLength, Bytes, Fields, Method, Request, Response, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, DistinguishedName, KeyLog, RootCertStore,
  ServerConfig as RustlsServerConfig,
  client::{
    WebPkiServerVerifier,
    danger::{HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput},
  },
  crypto::{CryptoProvider, Identity, SignatureScheme, VerifiedIdentity},
  enums::{ApplicationProtocol, CertificateType},
  error::{CertificateError, Error as RustlsError},
  pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
  borrow::Cow,
  env,
  fs::OpenOptions,
  io::Write as _,
  net::SocketAddr,
  path::{Component, Path, PathBuf},
  process::ExitCode,
  sync::{Arc, Mutex},
  time::Instant,
};

const EXIT_UNSUPPORTED: u8 = 127;
const FILE_CHUNK_BYTES: usize = 64 * 1024;
const TRANSFER_STREAM_WINDOW: u64 = 64 * 1024;
const TRANSFER_CONN_WINDOW: u64 = 128 * 1024;
const KEY_UPDATE_AFTER_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 256;
const MAX_CONCURRENT_MULTICONNECT: usize = 4;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const MULTICONNECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(58);
const MULTICONNECT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(280);
const RESUMPTION_TICKET_GRACE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
  Client,
  Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeKind {
  Tokio,
  Smol,
}

impl RuntimeKind {
  fn parse(raw: &str) -> Result<Self, String> {
    match raw {
      "tokio" => Ok(Self::Tokio),
      "smol" => Ok(Self::Smol),
      other => Err(format!(
        "unknown runtime {other:?} (expected tokio or smol)"
      )),
    }
  }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

enum ReadFile {
  Tokio(tokio::fs::File),
  Smol(smol::fs::File),
}

impl ReadFile {
  async fn len(&self) -> std::io::Result<u64> {
    match self {
      Self::Tokio(f) => Ok(f.metadata().await?.len()),
      Self::Smol(f) => Ok(f.metadata().await?.len()),
    }
  }

  async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
    match self {
      Self::Tokio(f) => tokio::io::AsyncReadExt::read(f, buf).await,
      Self::Smol(f) => smol::io::AsyncReadExt::read(f, buf).await,
    }
  }
}

enum WriteFile {
  Tokio(tokio::fs::File),
  Smol(smol::fs::File),
}

impl WriteFile {
  async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
    match self {
      Self::Tokio(f) => tokio::io::AsyncWriteExt::write_all(f, buf).await,
      Self::Smol(f) => smol::io::AsyncWriteExt::write_all(f, buf).await,
    }
  }

  async fn flush(&mut self) -> std::io::Result<()> {
    match self {
      Self::Tokio(f) => tokio::io::AsyncWriteExt::flush(f).await,
      Self::Smol(f) => smol::io::AsyncWriteExt::flush(f).await,
    }
  }
}

trait InteropRuntime: Send + Sync + 'static {
  const NAME: &'static str;
  type Udp: Udp;
  type Join<T: Send + 'static>: Future<Output = Result<T, String>> + Send + 'static;

  fn block_on<F: Future>(fut: F) -> F::Output;
  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static;
  fn sleep(dur: Duration) -> BoxFuture<()>;
  fn timeout<F>(dur: Duration, fut: F) -> BoxFuture<Option<F::Output>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn resolve_host(host: String, port: u16) -> BoxFuture<Result<SocketAddr, String>>;
  fn resolve_addr(addr: String) -> BoxFuture<Result<SocketAddr, String>>;
  fn open_read_file(path: PathBuf) -> BoxFuture<std::io::Result<ReadFile>>;
  fn create_dir_all(path: PathBuf) -> BoxFuture<std::io::Result<()>>;
  fn create_write_file(path: PathBuf) -> BoxFuture<std::io::Result<WriteFile>>;
  fn run_until_stop<F>(fut: F, handle: EndpointHandle) -> BoxFuture<()>
  where
    F: Future<Output = ()> + Send + 'static;
}

struct TokioJoin<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for TokioJoin<T> {
  fn drop(&mut self) {
    self.0.abort();
  }
}

impl<T> Future for TokioJoin<T> {
  type Output = Result<T, String>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0)
      .poll(cx)
      .map(|res| res.map_err(|err| format!("task panicked: {err}")))
  }
}

enum TokioRt {}

impl InteropRuntime for TokioRt {
  const NAME: &'static str = "tokio";
  type Udp = TokioUdp;
  type Join<T: Send + 'static> = TokioJoin<T>;

  fn block_on<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
      .enable_all()
      .build()
      .expect("build tokio runtime")
      .block_on(fut)
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    TokioJoin(tokio::spawn(fut))
  }

  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static,
  {
    drop(tokio::spawn(fut));
  }

  fn sleep(dur: Duration) -> BoxFuture<()> {
    Box::pin(tokio::time::sleep(dur))
  }

  fn timeout<F>(dur: Duration, fut: F) -> BoxFuture<Option<F::Output>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    Box::pin(async move { tokio::time::timeout(dur, fut).await.ok() })
  }

  fn resolve_host(host: String, port: u16) -> BoxFuture<Result<SocketAddr, String>> {
    Box::pin(async move {
      tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no addresses for {host}:{port}"))
    })
  }

  fn resolve_addr(addr: String) -> BoxFuture<Result<SocketAddr, String>> {
    Box::pin(async move {
      tokio::net::lookup_host(addr.as_str())
        .await
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("no addresses for {addr}"))
    })
  }

  fn open_read_file(path: PathBuf) -> BoxFuture<std::io::Result<ReadFile>> {
    Box::pin(async move { tokio::fs::File::open(path).await.map(ReadFile::Tokio) })
  }

  fn create_dir_all(path: PathBuf) -> BoxFuture<std::io::Result<()>> {
    Box::pin(tokio::fs::create_dir_all(path))
  }

  fn create_write_file(path: PathBuf) -> BoxFuture<std::io::Result<WriteFile>> {
    Box::pin(async move { tokio::fs::File::create(path).await.map(WriteFile::Tokio) })
  }

  fn run_until_stop<F>(fut: F, handle: EndpointHandle) -> BoxFuture<()>
  where
    F: Future<Output = ()> + Send + 'static,
  {
    Box::pin(async move {
      tokio::select! {
        () = fut => {}
        _ = tokio::signal::ctrl_c() => {
          let _ = handle.shutdown(Some(Duration::from_secs(2))).await;
        }
      }
    })
  }
}

struct SmolJoin<T>(smol::Task<T>);

impl<T> Future for SmolJoin<T> {
  type Output = Result<T, String>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx).map(Ok)
  }
}

enum SmolRt {}

impl InteropRuntime for SmolRt {
  const NAME: &'static str = "smol";
  type Udp = SmolUdp;
  type Join<T: Send + 'static> = SmolJoin<T>;

  fn block_on<F: Future>(fut: F) -> F::Output {
    smol::block_on(fut)
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    SmolJoin(smol::spawn(fut))
  }

  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static,
  {
    smol::spawn(fut).detach();
  }

  fn sleep(dur: Duration) -> BoxFuture<()> {
    Box::pin(async move {
      let _ = smol::Timer::after(dur).await;
    })
  }

  fn timeout<F>(dur: Duration, fut: F) -> BoxFuture<Option<F::Output>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    Box::pin(async move {
      smol::future::or(async move { Some(fut.await) }, async move {
        smol::Timer::after(dur).await;
        None
      })
      .await
    })
  }

  fn resolve_host(host: String, port: u16) -> BoxFuture<Result<SocketAddr, String>> {
    Box::pin(async move {
      smol::net::resolve((host.as_str(), port))
        .await
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("no addresses for {host}:{port}"))
    })
  }

  fn resolve_addr(addr: String) -> BoxFuture<Result<SocketAddr, String>> {
    Box::pin(async move {
      smol::net::resolve(addr.as_str())
        .await
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("no addresses for {addr}"))
    })
  }

  fn open_read_file(path: PathBuf) -> BoxFuture<std::io::Result<ReadFile>> {
    Box::pin(async move { smol::fs::File::open(path).await.map(ReadFile::Smol) })
  }

  fn create_dir_all(path: PathBuf) -> BoxFuture<std::io::Result<()>> {
    Box::pin(smol::fs::create_dir_all(path))
  }

  fn create_write_file(path: PathBuf) -> BoxFuture<std::io::Result<WriteFile>> {
    Box::pin(async move { smol::fs::File::create(path).await.map(WriteFile::Smol) })
  }

  fn run_until_stop<F>(fut: F, _handle: EndpointHandle) -> BoxFuture<()>
  where
    F: Future<Output = ()> + Send + 'static,
  {
    Box::pin(fut)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestCase {
  Handshake,
  Transfer,
  Retry,
  Resumption,
  ZeroRtt,
  ChaCha20,
  KeyUpdate,
  Http3,
  Multiconnect,
  Ecn,
}

impl TestCase {
  fn parse(name: &str) -> Option<Self> {
    match name {
      "handshake" => Some(Self::Handshake),
      "transfer" => Some(Self::Transfer),
      "retry" => Some(Self::Retry),
      "resumption" => Some(Self::Resumption),
      "zerortt" => Some(Self::ZeroRtt),
      "chacha20" => Some(Self::ChaCha20),
      "keyupdate" => Some(Self::KeyUpdate),
      "http3" => Some(Self::Http3),
      "multiconnect" => Some(Self::Multiconnect),
      "ecn" => Some(Self::Ecn),
      _ => None,
    }
  }

  fn alpn(self) -> ApplicationProtocol<'static> {
    match self {
      Self::Http3 => ApplicationProtocol::Http3,
      Self::Handshake
      | Self::Transfer
      | Self::Retry
      | Self::Resumption
      | Self::ZeroRtt
      | Self::ChaCha20
      | Self::KeyUpdate
      | Self::Multiconnect
      | Self::Ecn => ApplicationProtocol::from(b"hq-interop".as_slice()),
    }
  }

  const fn connect_timeout(self) -> Duration {
    match self {
      Self::Multiconnect => MULTICONNECT_CONNECT_TIMEOUT,
      _ => DEFAULT_CONNECT_TIMEOUT,
    }
  }

  const fn transfer_timeout(self) -> Duration {
    match self {
      Self::Multiconnect => MULTICONNECT_TRANSFER_TIMEOUT,
      _ => DEFAULT_TRANSFER_TIMEOUT,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
  host: String,
  port: u16,
  path: String,
  raw: String,
}

fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
  let rest = raw
    .strip_prefix("https://")
    .ok_or_else(|| format!("expected https:// URL, got {raw:?}"))?;
  let (authority, path) = match rest.find('/') {
    Some(idx) => (&rest[..idx], &rest[idx..]),
    None => (rest, "/"),
  };
  let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
    let close = after_open
      .find(']')
      .ok_or_else(|| format!("unclosed IPv6 literal in {raw:?}"))?;
    let host = &after_open[..close];
    let tail = &after_open[close + 1..];
    let port = if tail.is_empty() {
      443
    } else if let Some(p) = tail.strip_prefix(':') {
      p.parse::<u16>()
        .map_err(|e| format!("invalid port in {raw:?}: {e}"))?
    } else {
      return Err(format!("invalid authority in {raw:?}"));
    };
    (host.to_owned(), port)
  } else if let Some((h, p)) = authority.rsplit_once(':') {
    let port = p
      .parse::<u16>()
      .map_err(|e| format!("invalid port in {raw:?}: {e}"))?;
    (h.to_owned(), port)
  } else {
    (authority.to_owned(), 443)
  };
  if host.is_empty() {
    return Err(format!("empty host in {raw:?}"));
  }
  Ok(ParsedUrl {
    host,
    port,
    path: path.to_owned(),
    raw: raw.to_owned(),
  })
}

fn sanitize_rel_path(url_path: &str) -> Result<PathBuf, String> {
  let without_query = url_path.split('?').next().unwrap_or(url_path);
  let trimmed = without_query.trim_start_matches('/');
  if trimmed.is_empty() {
    return Err(String::from("empty request path"));
  }
  let mut rel = PathBuf::new();
  for comp in Path::new(trimmed).components() {
    match comp {
      Component::Normal(seg) => rel.push(seg),
      _ => return Err(format!("invalid path component in {url_path:?}")),
    }
  }
  if rel.as_os_str().is_empty() {
    return Err(format!("empty relative path in {url_path:?}"));
  }
  Ok(rel)
}

#[derive(Debug)]
struct SslKeyLogFile {
  file: Option<Mutex<std::fs::File>>,
}

impl SslKeyLogFile {
  fn from_env() -> Self {
    let file = env::var_os("SSLKEYLOGFILE").and_then(|path| {
      if path.is_empty() {
        return None;
      }
      match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => Some(Mutex::new(f)),
        Err(err) => {
          eprintln!(
            "failed to open SSLKEYLOGFILE {}: {err}",
            Path::new(&path).display()
          );
          None
        }
      }
    });
    Self { file }
  }
}

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  for &b in bytes {
    out.push(HEX[usize::from(b >> 4)]);
    out.push(HEX[usize::from(b & 0x0f)]);
  }
}

fn format_keylog_line(label: &str, client_random: &[u8], secret: &[u8]) -> Vec<u8> {
  let mut line =
    Vec::with_capacity(label.len() + 2 + client_random.len() * 2 + secret.len() * 2 + 1);
  line.extend_from_slice(label.as_bytes());
  line.push(b' ');
  push_hex(&mut line, client_random);
  line.push(b' ');
  push_hex(&mut line, secret);
  line.push(b'\n');
  line
}

impl KeyLog for SslKeyLogFile {
  fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
    let Some(mutex) = self.file.as_ref() else {
      return;
    };
    let line = format_keylog_line(label, client_random, secret);
    if let Ok(mut guard) = mutex.lock() {
      let _ = guard.write_all(&line);
      let _ = guard.flush();
    }
  }

  fn will_log(&self, _label: &str) -> bool {
    self.file.is_some()
  }
}

/// Selects the TLS crypto provider for `case`.
///
/// For `chacha20`, ChaCha20-Poly1305 is placed first while keeping AES-128-GCM present because
/// rustls 0.24 requires `TLS13_AES_128_GCM_SHA256` in `tls13_cipher_suites` to derive RFC 9001
/// Initial packet protection keys.
fn tls_provider(case: TestCase) -> Arc<CryptoProvider> {
  if case != TestCase::ChaCha20 {
    return fulmar_tls::default_provider();
  }
  let mut provider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  provider.tls12_cipher_suites = Cow::Borrowed(&[]);
  provider.tls13_cipher_suites = Cow::Owned(vec![
    fulmar_tls::rustls_aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    fulmar_tls::rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
  ]);
  Arc::new(provider)
}

fn load_server_tls(
  cert_path: &Path,
  key_path: &Path,
  case: TestCase,
) -> Result<Arc<RustlsServerConfig>, String> {
  let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
    .map_err(|e| format!("open {}: {e}", cert_path.display()))?
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("parse {}: {e}", cert_path.display()))?;
  let key = PrivateKeyDer::from_pem_file(key_path)
    .map_err(|e| format!("parse {}: {e}", key_path.display()))?;
  let identity =
    Arc::new(Identity::from_cert_chain(certs).map_err(|e| format!("invalid cert chain: {e}"))?);
  let base =
    RustlsServerConfig::builder_with_details(tls_provider(case), Arc::new(fulmar_tls::SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .map_err(|e| format!("build server TLS config: {e}"))?;
  let mut cfg = fulmar_tls::quic_server_config(&base);
  cfg.alpn_protocols = vec![case.alpn()];
  cfg.key_log = Arc::new(SslKeyLogFile::from_env());
  Ok(Arc::new(cfg))
}

/// `rustls-webpki` hardcodes `MAX_SUB_CA_COUNT = 6`, while `TestCaseAmplificationLimit` generates
/// a 9-certificate chain (8 intermediate CAs). Delegate all normal chains (`<= 6` intermediates)
/// and all TLS handshake signature checks to [`WebPkiServerVerifier`], accepting only the exact
/// `MaximumPathDepthExceeded` depth error on deeper chains.
#[derive(Debug)]
struct InteropServerVerifier {
  inner: WebPkiServerVerifier,
}

impl ServerVerifier for InteropServerVerifier {
  fn verify_identity<'a>(
    &self,
    identity: &ServerIdentity<'a, '_>,
  ) -> Result<VerifiedIdentity<'a>, RustlsError> {
    match self.inner.verify_identity(identity) {
      Ok(verified) => Ok(verified),
      Err(err) => {
        if let Identity::X509(chain) = identity.identity
          && chain.intermediates.len() > 6
          && matches!(
            err,
            RustlsError::InvalidCertificate(CertificateError::Other(_))
          )
          && format!("{err:?}").contains("MaximumPathDepthExceeded")
        {
          return Ok(VerifiedIdentity::assertion(identity.identity.clone(), None));
        }
        Err(err)
      }
    }
  }

  fn verify_tls12_signature(
    &self,
    input: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, RustlsError> {
    self.inner.verify_tls12_signature(input)
  }

  fn verify_tls13_signature(
    &self,
    input: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, RustlsError> {
    self.inner.verify_tls13_signature(input)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.inner.supported_verify_schemes()
  }

  fn request_ocsp_response(&self) -> bool {
    self.inner.request_ocsp_response()
  }

  fn supported_certificate_types(&self) -> &'static [CertificateType] {
    self.inner.supported_certificate_types()
  }

  fn root_hint_subjects(&self) -> Option<Arc<[DistinguishedName]>> {
    self.inner.root_hint_subjects()
  }

  fn hash_config(&self, h: &mut dyn Hasher) {
    self.inner.hash_config(h);
  }
}

fn load_client_tls(ca_path: &Path, case: TestCase) -> Result<Arc<RustlsClientConfig>, String> {
  let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
    .map_err(|e| format!("open {}: {e}", ca_path.display()))?
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("parse {}: {e}", ca_path.display()))?;
  let mut roots = RootCertStore::empty();
  for cert in certs {
    roots
      .add(cert)
      .map_err(|e| format!("add root cert from {}: {e}", ca_path.display()))?;
  }
  let provider = tls_provider(case);
  let inner = WebPkiServerVerifier::builder(Arc::new(roots), &provider)
    .build()
    .map_err(|e| format!("build client cert verifier: {e}"))?;
  let verifier = Arc::new(InteropServerVerifier { inner });
  let base = RustlsClientConfig::builder_with_details(provider, Arc::new(fulmar_tls::SystemClock))
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth()
    .map_err(|e| format!("build client TLS config: {e}"))?;
  let mut cfg = fulmar_tls::quic_client_config(&base);
  cfg.alpn_protocols = vec![case.alpn()];
  cfg.key_log = Arc::new(SslKeyLogFile::from_env());
  Ok(Arc::new(cfg))
}

fn bind_server_socket() -> Result<std::net::UdpSocket, String> {
  match std::net::UdpSocket::bind("[::]:443") {
    Ok(sock) => Ok(sock),
    Err(v6_err) => std::net::UdpSocket::bind("0.0.0.0:443")
      .map_err(|v4_err| format!("bind [::]:443 ({v6_err}) and 0.0.0.0:443 ({v4_err}) failed")),
  }
}

async fn serve_exchange<R: InteropRuntime>(exchange: Exchange, www_dir: Arc<PathBuf>) {
  let started = Instant::now();
  let (req, responder) = exchange.into_parts();
  let path = req.head().path().to_owned();
  let mut req_body = req.into_body();
  while let Some(item) = req_body.data().await {
    if item.is_err() {
      return;
    }
  }

  let Ok(rel) = sanitize_rel_path(&path) else {
    let _ = responder
      .respond(Response::new(StatusCode::NOT_FOUND))
      .await;
    return;
  };
  let full_path = www_dir.join(rel);
  let mut file = match R::open_read_file(full_path.clone()).await {
    Ok(f) => f,
    Err(err) => {
      eprintln!("server: open {} failed: {err}", full_path.display());
      let _ = responder
        .respond(Response::new(StatusCode::NOT_FOUND))
        .await;
      return;
    }
  };
  let len = match file.len().await {
    Ok(len) => len,
    Err(err) => {
      eprintln!("server: stat {} failed: {err}", full_path.display());
      let _ = responder
        .respond(Response::new(StatusCode::INTERNAL_SERVER_ERROR))
        .await;
      return;
    }
  };

  if len == 0 {
    let _ = responder.respond(Response::new(StatusCode::OK)).await;
    return;
  }

  let head = Response::new(StatusCode::OK).map_body(|_| ());
  let Ok(mut writer) = responder.start(head, BodyLength::Exact(len)).await else {
    return;
  };

  let mut buf = vec![0u8; FILE_CHUNK_BYTES];
  loop {
    match file.read(&mut buf).await {
      Ok(0) => break,
      Ok(n) => {
        if writer
          .send(Bytes::copy_from_slice(&buf[..n]))
          .await
          .is_err()
        {
          return;
        }
      }
      Err(err) => {
        eprintln!("server: read {} failed: {err}", full_path.display());
        return;
      }
    }
  }
  let _ = writer.finish(None).await;
  if len >= 1024 * 1024 {
    eprintln!(
      "server: sent {len} bytes (runtime={}) in {} ms",
      R::NAME,
      started.elapsed().as_millis()
    );
  }
}

async fn run_server<R: InteropRuntime>(case: TestCase) -> Result<(), String> {
  let cert_dir = PathBuf::from(env::var("CERTS_DIR").unwrap_or_else(|_| String::from("/certs")));
  let www_dir = Arc::new(PathBuf::from(
    env::var("WWW_DIR").unwrap_or_else(|_| String::from("/www")),
  ));
  let tls = load_server_tls(&cert_dir.join("cert.pem"), &cert_dir.join("priv.key"), case)?;
  let socket = bind_server_socket()?;
  let timeouts = Timeouts::server().with_connect(Some(case.connect_timeout()));
  let mut options = ServerOptions::new(tls)
    .with_limits(Limits::server())
    .with_timeouts(timeouts);
  if case == TestCase::ZeroRtt {
    options = options.with_early_data(EarlyData::SafeOnly);
  }
  if case == TestCase::Retry {
    options = options.with_admission(|attempt: &Attempt<'_>| {
      if attempt.is_validated() {
        Admit::Accept
      } else {
        Admit::Retry
      }
    });
  }
  let (mut endpoint, drivers) = ServerEndpoint::new::<R::Udp>(vec![socket], options)
    .map_err(|e| format!("create ServerEndpoint: {e}"))?;
  let local_addr = endpoint.local_addr();
  let handle = endpoint.handle();
  eprintln!(
    "server: listening on {local_addr} for testcase {case:?} (runtime={})",
    R::NAME
  );

  let mut driver_tasks = Vec::with_capacity(drivers.len());
  for driver in drivers {
    driver_tasks.push(R::spawn(driver));
  }

  let accept_loop = async move {
    while let Some(mut conn) = endpoint.accept().await {
      let www = Arc::clone(&www_dir);
      R::spawn_detached(async move {
        while let Ok(Some(exchange)) = conn.next_request().await {
          let www = Arc::clone(&www);
          R::spawn_detached(serve_exchange::<R>(exchange, www));
        }
      });
    }
  };

  R::run_until_stop(accept_loop, handle).await;

  for task in driver_tasks {
    let _ = R::timeout(Duration::from_secs(2), task).await;
  }
  Ok(())
}

async fn download_one<R: InteropRuntime>(
  conn: fulmar_h3::ClientConnection,
  url: ParsedUrl,
  downloads_dir: Arc<PathBuf>,
  key_update: Option<Arc<AtomicBool>>,
  is_early: bool,
) -> Result<(), String> {
  let rel = sanitize_rel_path(&url.path)?;
  let req = Request::new(Method::GET, &url.raw)
    .map_err(|e| format!("build request for {}: {e}", url.raw))?
    .with_early_data(is_early);
  let resp = conn
    .send_request(req)
    .await
    .map_err(|e| format!("request {} failed: {e}", url.raw))?;
  let status = resp.head().status();
  if status != StatusCode::OK {
    return Err(format!("request {} returned status {status}", url.raw));
  }

  let dest = downloads_dir.join(rel);
  if let Some(parent) = dest.parent() {
    R::create_dir_all(parent.to_path_buf())
      .await
      .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
  }
  let mut file = R::create_write_file(dest.clone())
    .await
    .map_err(|e| format!("create {}: {e}", dest.display()))?;
  let mut body = resp.into_body();
  let mut written = 0usize;
  while let Some(item) = body.data().await {
    let chunk = item.map_err(|e| format!("read body for {}: {e}", url.raw))?;
    file
      .write_all(&chunk)
      .await
      .map_err(|e| format!("write {}: {e}", dest.display()))?;
    written = written.saturating_add(chunk.len());
    if let Some(flag) = key_update.as_ref()
      && written >= KEY_UPDATE_AFTER_BYTES
      && !flag.swap(true, Ordering::AcqRel)
    {
      conn.force_key_update();
      eprintln!("client: initiated key update after {written} bytes");
    }
  }
  if let Some(flag) = key_update.as_ref()
    && !flag.swap(true, Ordering::AcqRel)
  {
    conn.force_key_update();
    eprintln!("client: initiated key update after {written} bytes (end of stream)");
  }
  file
    .flush()
    .await
    .map_err(|e| format!("flush {}: {e}", dest.display()))?;
  Ok(())
}

async fn resolve_url<R: InteropRuntime>(url: &ParsedUrl) -> Result<SocketAddr, String> {
  R::resolve_host(url.host.clone(), url.port).await
}

async fn download_batch<R: InteropRuntime>(
  conn: fulmar_h3::ClientConnection,
  urls: Vec<ParsedUrl>,
  downloads_dir: Arc<PathBuf>,
  transfer_timeout: Duration,
  key_update: Option<Arc<AtomicBool>>,
  is_early: bool,
) -> Result<(), String> {
  let sem = Arc::new(smol::lock::Semaphore::new(MAX_CONCURRENT_REQUESTS));
  let mut handles = Vec::with_capacity(urls.len());
  for url in urls {
    let conn = conn.clone();
    let dir = Arc::clone(&downloads_dir);
    let sem = Arc::clone(&sem);
    let ku = key_update.clone();
    handles.push(R::spawn(async move {
      let _permit = sem.acquire_arc().await;
      download_one::<R>(conn, url, dir, ku, is_early).await
    }));
  }

  let drain_result = R::timeout(transfer_timeout, async move {
    let mut first_err: Option<String> = None;
    for handle in handles {
      match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
          if first_err.is_none() {
            first_err = Some(err);
          }
        }
        Err(err) => {
          if first_err.is_none() {
            first_err = Some(format!("download {err}"));
          }
        }
      }
    }
    first_err
  })
  .await;
  match drain_result {
    Some(Some(err)) => Err(err),
    Some(None) => Ok(()),
    None => Err(format!("transfers timed out after {transfer_timeout:?}")),
  }
}

async fn run_client_single_conn<R: InteropRuntime>(
  addr: SocketAddr,
  server_name: &str,
  client_cfg: Arc<ClientConfig>,
  urls: Vec<ParsedUrl>,
  downloads_dir: Arc<PathBuf>,
  case: TestCase,
  post_download_grace: Option<Duration>,
) -> Result<(), String> {
  let connect_timeout = case.connect_timeout();
  let (conn, driver) = R::timeout(
    connect_timeout,
    Connecting::<R::Udp>::new(addr, server_name, client_cfg),
  )
  .await
  .ok_or_else(|| format!("connect to {addr} timed out after {connect_timeout:?}"))?
  .map_err(|e| format!("connect to {addr} failed: {e}"))?;
  if let Some(tls) = conn.info().tls() {
    eprintln!(
      "client: connected to {addr} suite=0x{:04x} resumed={} runtime={}",
      tls.suite(),
      tls.is_resumed(),
      R::NAME
    );
  }
  let driver_task = R::spawn(driver);

  let key_update = (case == TestCase::KeyUpdate).then(|| Arc::new(AtomicBool::new(false)));
  let started = Instant::now();
  let res = download_batch::<R>(
    conn.clone(),
    urls,
    downloads_dir,
    case.transfer_timeout(),
    key_update,
    false,
  )
  .await;
  if res.is_ok() {
    eprintln!(
      "client: completed testcase {case:?} (runtime={}) in {} ms",
      R::NAME,
      started.elapsed().as_millis()
    );
  }

  if res.is_ok()
    && let Some(grace) = post_download_grace
  {
    R::sleep(grace).await;
  }

  conn.shutdown();
  drop(conn);
  let _ = R::timeout(Duration::from_secs(5), driver_task).await;
  res
}

/// Sends every request before the handshake is over. What has no answer then is sent once more
/// behind it.
async fn run_client_early<R: InteropRuntime>(
  addr: SocketAddr,
  server_name: &str,
  client_cfg: Arc<ClientConfig>,
  urls: Vec<ParsedUrl>,
  downloads_dir: Arc<PathBuf>,
  case: TestCase,
) -> Result<(), String> {
  let mut attempt = Connecting::<R::Udp>::new(addr, server_name, client_cfg);
  // Its first poll sends the first packet.
  let first = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut attempt).poll(cx))).await;
  if let Poll::Ready(ended) = first {
    let error = ended.err().map(|e| e.to_string()).unwrap_or_default();
    return Err(format!("connect to {addr} ended at once: {error}"));
  }
  let early = attempt
    .early()
    .ok_or_else(|| format!("no ticket of {addr} allows early data"))?;
  let downloads = R::spawn(download_batch::<R>(
    early,
    urls.clone(),
    Arc::clone(&downloads_dir),
    case.transfer_timeout(),
    None,
    true,
  ));
  let connect_timeout = case.connect_timeout();
  let (conn, driver) = R::timeout(connect_timeout, attempt)
    .await
    .ok_or_else(|| format!("connect to {addr} timed out after {connect_timeout:?}"))?
    .map_err(|e| format!("connect to {addr} failed: {e}"))?;
  let driver_task = R::spawn(driver);

  let mut res = downloads
    .await
    .unwrap_or_else(|err| Err(format!("download {err}")));
  if let Err(err) = res {
    eprintln!("client: early data brought no answer: {err}");
    let timeout = case.transfer_timeout();
    res = download_batch::<R>(conn.clone(), urls, downloads_dir, timeout, None, false).await;
  } else {
    eprintln!(
      "client: completed testcase {case:?} (runtime={}) in early data",
      R::NAME
    );
  }
  conn.shutdown();
  drop(conn);
  let _ = R::timeout(Duration::from_secs(5), driver_task).await;
  res
}

async fn run_client_multiconnect<R: InteropRuntime>(
  default_addr: SocketAddr,
  default_host: &str,
  default_port: u16,
  client_cfg: Arc<ClientConfig>,
  urls: Vec<ParsedUrl>,
  downloads_dir: Arc<PathBuf>,
) -> Result<(), String> {
  let sem = Arc::new(smol::lock::Semaphore::new(MAX_CONCURRENT_MULTICONNECT));
  let mut handles = Vec::with_capacity(urls.len());
  for url in urls {
    let cfg = Arc::clone(&client_cfg);
    let dir = Arc::clone(&downloads_dir);
    let sem = Arc::clone(&sem);
    let addr_hint = (url.host == default_host && url.port == default_port).then_some(default_addr);
    handles.push(R::spawn(async move {
      let _permit = sem.acquire_arc().await;
      let addr = match addr_hint {
        Some(addr) => addr,
        None => resolve_url::<R>(&url).await?,
      };
      let (conn, driver) = R::timeout(
        MULTICONNECT_CONNECT_TIMEOUT,
        Connecting::<R::Udp>::new(addr, &url.host, cfg),
      )
      .await
      .ok_or_else(|| {
        format!(
          "connect to {addr} for {} timed out after {MULTICONNECT_CONNECT_TIMEOUT:?}",
          url.raw
        )
      })?
      .map_err(|e| format!("connect to {addr} for {} failed: {e}", url.raw))?;
      let driver_task = R::spawn(driver);
      let res = download_one::<R>(conn.clone(), url, dir, None, false).await;
      conn.shutdown();
      drop(conn);
      let _ = R::timeout(Duration::from_secs(2), driver_task).await;
      res
    }));
  }

  let drain_result = R::timeout(MULTICONNECT_TRANSFER_TIMEOUT, async move {
    let mut first_err: Option<String> = None;
    for handle in handles {
      match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
          if first_err.is_none() {
            first_err = Some(err);
          }
        }
        Err(err) => {
          if first_err.is_none() {
            first_err = Some(format!("multiconnect {err}"));
          }
        }
      }
    }
    first_err
  })
  .await;
  match drain_result {
    Some(Some(err)) => Err(err),
    Some(None) => Ok(()),
    None => Err(format!(
      "multiconnect timed out after {MULTICONNECT_TRANSFER_TIMEOUT:?}"
    )),
  }
}

async fn run_client<R: InteropRuntime>(case: TestCase) -> Result<(), String> {
  let requests_raw = env::var("REQUESTS").unwrap_or_default();
  let urls: Vec<ParsedUrl> = requests_raw
    .split_whitespace()
    .map(parse_url)
    .collect::<Result<Vec<_>, _>>()?;
  let Some(first) = urls.first().cloned() else {
    eprintln!("client: REQUESTS is empty");
    return Ok(());
  };

  let cert_dir = PathBuf::from(env::var("CERTS_DIR").unwrap_or_else(|_| String::from("/certs")));
  let downloads_dir = Arc::new(PathBuf::from(
    env::var("DOWNLOADS_DIR").unwrap_or_else(|_| String::from("/downloads")),
  ));
  let tls = load_client_tls(&cert_dir.join("ca.pem"), case)?;

  let mut limits = Limits::client();
  if case == TestCase::Transfer {
    limits = limits
      .with_qpack(0, 0)
      .with_stream_window(TRANSFER_STREAM_WINDOW)
      .with_connection_window(TRANSFER_CONN_WINDOW);
  }
  let timeouts = Timeouts::client().with_connect(Some(case.connect_timeout()));
  let mut options = ClientOptions::new(tls)
    .with_limits(limits)
    .with_timeouts(timeouts);
  if case == TestCase::ZeroRtt {
    // The runner counts every octet behind a handshake, and takes the padding of a probe for a
    // request that did not go early.
    options = options.with_early_data(true).without_mtu_probes();
  }
  let client_cfg = ClientConfig::new(options).map_err(|e| format!("build ClientConfig: {e}"))?;
  let addr = resolve_url::<R>(&first).await?;
  eprintln!(
    "client: connecting to {addr} (sni={}) for testcase {case:?} (runtime={}), {} request(s)",
    first.host,
    R::NAME,
    urls.len()
  );

  match case {
    TestCase::Multiconnect => {
      run_client_multiconnect::<R>(
        addr,
        &first.host,
        first.port,
        client_cfg,
        urls,
        downloads_dir,
      )
      .await
    }
    TestCase::Resumption | TestCase::ZeroRtt => {
      let mut iter = urls.into_iter();
      let Some(first_url) = iter.next() else {
        return Ok(());
      };
      let rest: Vec<ParsedUrl> = iter.collect();
      run_client_single_conn::<R>(
        addr,
        &first.host,
        Arc::clone(&client_cfg),
        vec![first_url],
        Arc::clone(&downloads_dir),
        case,
        Some(RESUMPTION_TICKET_GRACE),
      )
      .await?;
      if case == TestCase::ZeroRtt && !rest.is_empty() {
        run_client_early::<R>(addr, &first.host, client_cfg, rest, downloads_dir, case).await?;
      } else if !rest.is_empty() {
        run_client_single_conn::<R>(
          addr,
          &first.host,
          client_cfg,
          rest,
          downloads_dir,
          case,
          None,
        )
        .await?;
      }
      Ok(())
    }
    _ => {
      run_client_single_conn::<R>(
        addr,
        &first.host,
        client_cfg,
        urls,
        downloads_dir,
        case,
        None,
      )
      .await
    }
  }
}

const MAX_SIZE_ENDPOINT_BYTES: usize = 64 * 1024 * 1024;
const CADDY_POST_BYTES: usize = 64 * 1024;
const H3_SERVER_MAX_STREAMS: u32 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliMode {
  Runner {
    check_only: bool,
  },
  H3Server {
    bind_addr: String,
  },
  H3Client {
    ca_path: PathBuf,
    addr: String,
    sni: String,
    suite: String,
  },
}

fn parse_cli(args: &[String], env_runtime: Option<&str>) -> Result<(CliMode, RuntimeKind), String> {
  let mut filtered = Vec::with_capacity(args.len());
  let mut cli_runtime: Option<RuntimeKind> = None;
  if let Some(first) = args.first() {
    filtered.push(first.clone());
  }
  let mut i = 1usize;
  while i < args.len() {
    if args[i] == "--runtime" {
      let val = args.get(i + 1).ok_or("--runtime requires tokio or smol")?;
      cli_runtime = Some(RuntimeKind::parse(val)?);
      i += 2;
    } else if let Some(val) = args[i].strip_prefix("--runtime=") {
      cli_runtime = Some(RuntimeKind::parse(val)?);
      i += 1;
    } else {
      filtered.push(args[i].clone());
      i += 1;
    }
  }
  let runtime = match cli_runtime {
    Some(rt) => rt,
    None => match env_runtime {
      Some(raw) if !raw.is_empty() => RuntimeKind::parse(raw)?,
      _ => RuntimeKind::Tokio,
    },
  };
  let mode = parse_cli_mode(&filtered)?;
  Ok((mode, runtime))
}

fn parse_cli_mode(args: &[String]) -> Result<CliMode, String> {
  if args.iter().any(|a| a == "--h3-server") {
    let idx = args
      .iter()
      .position(|a| a == "--h3-server")
      .expect("--h3-server present");
    let bind_addr = args
      .get(idx + 1)
      .cloned()
      .unwrap_or_else(|| String::from("127.0.0.1:4433"));
    return Ok(CliMode::H3Server { bind_addr });
  }
  if args.iter().any(|a| a == "--h3-client") {
    let mut ca_path: Option<PathBuf> = None;
    let mut addr: Option<String> = None;
    let mut sni = String::from("localhost");
    let mut suite = String::from("caddy");
    let mut i = 1usize;
    while i < args.len() {
      match args[i].as_str() {
        "--h3-client" => i += 1,
        "--ca" => {
          let val = args.get(i + 1).ok_or("--ca requires a path")?;
          ca_path = Some(PathBuf::from(val));
          i += 2;
        }
        "--addr" => {
          let val = args.get(i + 1).ok_or("--addr requires host:port")?;
          addr = Some(val.clone());
          i += 2;
        }
        "--sni" => {
          let val = args.get(i + 1).ok_or("--sni requires a server name")?;
          sni = val.clone();
          i += 2;
        }
        "--suite" => {
          let val = args.get(i + 1).ok_or("--suite requires a suite name")?;
          suite = val.clone();
          i += 2;
        }
        other => return Err(format!("unknown --h3-client argument {other:?}")),
      }
    }
    return Ok(CliMode::H3Client {
      ca_path: ca_path.ok_or("--h3-client requires --ca <path>")?,
      addr: addr.ok_or("--h3-client requires --addr <host:port>")?,
      sni,
      suite,
    });
  }
  let check_only = args.iter().any(|a| a == "--check-case");
  Ok(CliMode::Runner { check_only })
}

async fn serve_h3_suite_exchange<R: InteropRuntime>(mut exchange: Exchange, www_dir: Arc<PathBuf>) {
  let method = exchange.request().head().method().clone();
  let path = exchange.request().head().path().to_owned();

  if method == Method::POST && path == "/echo" {
    exchange.set_max_body(None);
    let (req, responder) = exchange.into_parts();
    let mut body = req.into_body();
    let first = match body.data().await {
      Some(Ok(chunk)) => Some(chunk),
      Some(Err(err)) => {
        eprintln!("h3-server: /echo read first chunk failed: {err}");
        return;
      }
      None => None,
    };

    let head = match Response::new(StatusCode::OK).with_field("trailer", "x-bytes") {
      Ok(r) => r.map_body(|_| ()),
      Err(_) => return,
    };
    let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
      return;
    };

    let mut total: u64 = 0;
    if let Some(chunk) = first {
      total = total.saturating_add(chunk.len() as u64);
      if writer.send(chunk).await.is_err() {
        return;
      }
      while let Some(item) = body.data().await {
        let Ok(chunk) = item else {
          return;
        };
        total = total.saturating_add(chunk.len() as u64);
        if writer.send(chunk).await.is_err() {
          return;
        }
      }
    }

    let mut trailers = Fields::new();
    if trailers.append("x-bytes", total.to_string()).is_ok() {
      let _ = writer.finish(Some(&trailers)).await;
    } else {
      let _ = writer.finish(None).await;
    }
    return;
  }

  if path == "/trailers" {
    let (req, responder) = exchange.into_parts();
    let mut body = req.into_body();
    while let Some(item) = body.data().await {
      if item.is_err() {
        return;
      }
    }
    let payload = b"trailers-body\n";
    let head = match Response::new(StatusCode::OK)
      .with_field("content-type", "text/plain")
      .and_then(|r| r.with_field("trailer", "x-trailer, x-body-len"))
    {
      Ok(r) => r.map_body(|_| ()),
      Err(_) => return,
    };
    let Ok(mut writer) = responder
      .start(head, BodyLength::Exact(payload.len() as u64))
      .await
    else {
      return;
    };
    if writer.send(Bytes::from(payload.to_vec())).await.is_err() {
      return;
    }
    let mut trailers = Fields::new();
    let _ = trailers.append("x-trailer", "fulmar-ok");
    let _ = trailers.append("x-body-len", payload.len().to_string());
    let _ = writer.finish(Some(&trailers)).await;
    return;
  }

  if let Some(size_str) = path.strip_prefix("/size/")
    && let Ok(n) = size_str.parse::<usize>()
    && n <= MAX_SIZE_ENDPOINT_BYTES
  {
    let (req, responder) = exchange.into_parts();
    let mut body = req.into_body();
    while let Some(item) = body.data().await {
      if item.is_err() {
        return;
      }
    }
    if method == Method::HEAD {
      let resp = Response::new(StatusCode::OK)
        .with_field("content-length", n.to_string())
        .unwrap_or_else(|_| Response::new(StatusCode::OK));
      let _ = responder.respond(resp).await;
      return;
    }
    if n == 0 {
      let _ = responder.respond(Response::new(StatusCode::OK)).await;
      return;
    }
    let head = Response::new(StatusCode::OK).map_body(|_| ());
    let Ok(mut writer) = responder.start(head, BodyLength::Exact(n as u64)).await else {
      return;
    };
    let chunk = Bytes::from(vec![b'a'; FILE_CHUNK_BYTES]);
    let mut rem = n;
    while rem > 0 {
      let take = rem.min(FILE_CHUNK_BYTES);
      let piece = if take == FILE_CHUNK_BYTES {
        chunk.clone()
      } else {
        Bytes::from(vec![b'a'; take])
      };
      if writer.send(piece).await.is_err() {
        return;
      }
      rem -= take;
    }
    let _ = writer.finish(None).await;
    return;
  }

  if path == "/" || path == "/hello" || path == "/drain" {
    exchange.set_max_body(None);
    let (req, responder) = exchange.into_parts();
    let mut body = req.into_body();
    while let Some(item) = body.data().await {
      if item.is_err() {
        return;
      }
    }
    let payload = b"hello from fulmar-h3\n";
    let resp = if method == Method::HEAD {
      Response::new(StatusCode::OK)
        .with_field("content-type", "text/plain")
        .and_then(|r| r.with_field("content-length", payload.len().to_string()))
        .unwrap_or_else(|_| Response::new(StatusCode::OK))
    } else {
      Response::new(StatusCode::OK)
        .with_field("content-type", "text/plain")
        .unwrap_or_else(|_| Response::new(StatusCode::OK))
        .with_body(Bytes::from(payload.to_vec()))
    };
    let _ = responder.respond(resp).await;
    return;
  }

  serve_exchange::<R>(exchange, www_dir).await;
}

async fn run_h3_suite_server<R: InteropRuntime>(bind_addr: &str) -> Result<(), String> {
  let cert_dir = PathBuf::from(env::var("CERTS_DIR").unwrap_or_else(|_| String::from("/certs")));
  let www_dir = Arc::new(PathBuf::from(
    env::var("WWW_DIR").unwrap_or_else(|_| String::from("/www")),
  ));
  let tls = load_server_tls(
    &cert_dir.join("cert.pem"),
    &cert_dir.join("priv.key"),
    TestCase::Http3,
  )?;
  let socket =
    std::net::UdpSocket::bind(bind_addr).map_err(|e| format!("bind {bind_addr} failed: {e}"))?;
  let limits = Limits::server().with_max_request_streams(H3_SERVER_MAX_STREAMS);
  let timeouts = Timeouts::server().with_connect(Some(DEFAULT_CONNECT_TIMEOUT));
  let options = ServerOptions::new(tls)
    .with_limits(limits)
    .with_timeouts(timeouts)
    .with_early_data(EarlyData::SafeOnly);
  let (mut endpoint, drivers) = ServerEndpoint::new::<R::Udp>(vec![socket], options)
    .map_err(|e| format!("create ServerEndpoint: {e}"))?;
  let local_addr = endpoint.local_addr();
  let handle = endpoint.handle();
  eprintln!("h3-server: listening on {local_addr} (runtime={})", R::NAME);

  let mut driver_tasks = Vec::with_capacity(drivers.len());
  for driver in drivers {
    driver_tasks.push(R::spawn(driver));
  }

  let accept_loop = async move {
    while let Some(mut conn) = endpoint.accept().await {
      let www = Arc::clone(&www_dir);
      R::spawn_detached(async move {
        while let Ok(Some(exchange)) = conn.next_request().await {
          let www = Arc::clone(&www);
          R::spawn_detached(serve_h3_suite_exchange::<R>(exchange, www));
        }
      });
    }
  };

  R::run_until_stop(accept_loop, handle).await;

  for task in driver_tasks {
    let _ = R::timeout(Duration::from_secs(2), task).await;
  }
  Ok(())
}

async fn run_h3_suite_client<R: InteropRuntime>(
  ca_path: &Path,
  addr_str: &str,
  sni: &str,
  suite: &str,
) -> Result<(), String> {
  if suite != "caddy" {
    return Err(format!("unknown --h3-client suite {suite:?}"));
  }
  let tls = load_client_tls(ca_path, TestCase::Http3)?;
  let client_cfg = ClientConfig::new(
    ClientOptions::new(tls)
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client().with_connect(Some(DEFAULT_CONNECT_TIMEOUT))),
  )
  .map_err(|e| format!("build ClientConfig: {e}"))?;
  let addr = R::resolve_addr(addr_str.to_owned()).await?;
  let port = addr.port();

  let (conn, driver) = R::timeout(
    DEFAULT_CONNECT_TIMEOUT,
    Connecting::<R::Udp>::new(addr, sni, client_cfg),
  )
  .await
  .ok_or_else(|| format!("connect to {addr} timed out"))?
  .map_err(|e| format!("connect to {addr} failed: {e}"))?;
  let driver_task = R::spawn(driver);

  let sni = sni.to_owned();
  let run_conn = conn.clone();
  let run_checks = async move {
    // 1. GET
    let get_url = format!("https://{sni}:{port}/get");
    let get_req =
      Request::new(Method::GET, &get_url).map_err(|e| format!("build GET request: {e}"))?;
    let get_resp = run_conn
      .send_request(get_req)
      .await
      .map_err(|e| format!("GET {get_url} failed: {e}"))?;
    if get_resp.head().status() != StatusCode::OK {
      return Err(format!("GET {get_url} status {}", get_resp.head().status()));
    }
    let get_body = get_resp
      .into_body()
      .collect(1024 * 1024)
      .await
      .map_err(|e| format!("GET {get_url} read body failed: {e}"))?;
    if get_body != b"caddy-get-ok\n" {
      return Err(format!(
        "GET {get_url} unexpected body {:?}",
        String::from_utf8_lossy(&get_body)
      ));
    }

    // 2. POST (64 KiB deterministic payload echoed back verbatim)
    let post_url = format!("https://{sni}:{port}/echo");
    let payload: Vec<u8> = (0..CADDY_POST_BYTES as u32)
      .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
      .collect();
    let post_req = Request::new(Method::POST, &post_url)
      .map_err(|e| format!("build POST request: {e}"))?
      .with_body(Bytes::from(payload.clone()));
    let post_resp = run_conn
      .send_request(post_req)
      .await
      .map_err(|e| format!("POST {post_url} failed: {e}"))?;
    if post_resp.head().status() != StatusCode::OK {
      return Err(format!(
        "POST {post_url} status {}",
        post_resp.head().status()
      ));
    }
    let post_body = post_resp
      .into_body()
      .collect(1024 * 1024)
      .await
      .map_err(|e| format!("POST {post_url} read body failed: {e}"))?;
    if post_body != payload {
      return Err(format!(
        "POST {post_url} echo mismatch: got {} bytes, expected {}",
        post_body.len(),
        payload.len()
      ));
    }

    // 3. GET with HTTP/3 response trailers
    let tr_url = format!("https://{sni}:{port}/trailers");
    let tr_req =
      Request::new(Method::GET, &tr_url).map_err(|e| format!("build trailers request: {e}"))?;
    let tr_resp = run_conn
      .send_request(tr_req)
      .await
      .map_err(|e| format!("GET {tr_url} failed: {e}"))?;
    if tr_resp.head().status() != StatusCode::OK {
      return Err(format!("GET {tr_url} status {}", tr_resp.head().status()));
    }
    let mut tr_body = tr_resp.into_body();
    let mut received = Vec::new();
    while let Some(item) = tr_body.data().await {
      let chunk = item.map_err(|e| format!("GET {tr_url} read chunk failed: {e}"))?;
      received.extend_from_slice(&chunk);
    }
    if received != b"caddy-trailers-body\n" {
      return Err(format!(
        "GET {tr_url} unexpected body {:?}",
        String::from_utf8_lossy(&received)
      ));
    }
    let trailers = tr_body
      .trailers()
      .ok_or_else(|| String::from("GET /trailers returned no HTTP/3 response trailers"))?;
    let got_val = trailers.get("x-trailer");
    if got_val != Some(b"caddy-h3-ok".as_slice()) {
      return Err(format!(
        "GET /trailers unexpected x-trailer value: {got_val:?}"
      ));
    }
    Ok::<(), String>(())
  };

  let res = R::timeout(DEFAULT_TRANSFER_TIMEOUT, run_checks)
    .await
    .ok_or_else(|| String::from("caddy client checks timed out"))
    .and_then(|r| r);

  conn.shutdown();
  drop(conn);
  let _ = R::timeout(Duration::from_secs(5), driver_task).await;
  if res.is_ok() {
    eprintln!(
      "h3-client: caddy suite passed (GET, POST 64 KiB echo, trailers, runtime={})",
      R::NAME
    );
  }
  res
}

fn parse_role() -> Result<Role, String> {
  match env::var("ROLE").as_deref() {
    Ok("client") => Ok(Role::Client),
    Ok("server") => Ok(Role::Server),
    Ok(other) => Err(format!("unknown ROLE={other:?}")),
    Err(_) => Err(String::from("ROLE environment variable is not set")),
  }
}

fn run_with_runtime<R: InteropRuntime>(mode: CliMode) -> ExitCode {
  match mode {
    CliMode::H3Server { bind_addr } => match R::block_on(run_h3_suite_server::<R>(&bind_addr)) {
      Ok(()) => ExitCode::SUCCESS,
      Err(err) => {
        eprintln!("error: {err}");
        ExitCode::FAILURE
      }
    },
    CliMode::H3Client {
      ca_path,
      addr,
      sni,
      suite,
    } => match R::block_on(run_h3_suite_client::<R>(&ca_path, &addr, &sni, &suite)) {
      Ok(()) => ExitCode::SUCCESS,
      Err(err) => {
        eprintln!("error: {err}");
        ExitCode::FAILURE
      }
    },
    CliMode::Runner { check_only } => {
      let testcase_raw = env::var("TESTCASE").unwrap_or_default();
      let Some(case) = TestCase::parse(&testcase_raw) else {
        eprintln!("unsupported TESTCASE={testcase_raw:?}");
        return ExitCode::from(EXIT_UNSUPPORTED);
      };
      if check_only {
        return ExitCode::SUCCESS;
      }

      let role = match parse_role() {
        Ok(role) => role,
        Err(err) => {
          eprintln!("{err}");
          return ExitCode::FAILURE;
        }
      };

      let res = match role {
        Role::Client => R::block_on(run_client::<R>(case)),
        Role::Server => R::block_on(run_server::<R>(case)),
      };
      match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
          eprintln!("error: {err}");
          ExitCode::FAILURE
        }
      }
    }
  }
}

fn main() -> ExitCode {
  let args: Vec<String> = env::args().collect();
  let env_runtime = env::var("FULMAR_H3_RUNTIME").ok();
  let (mode, runtime) = match parse_cli(&args, env_runtime.as_deref()) {
    Ok(parsed) => parsed,
    Err(err) => {
      eprintln!("error: {err}");
      return ExitCode::FAILURE;
    }
  };

  match runtime {
    RuntimeKind::Tokio => run_with_runtime::<TokioRt>(mode),
    RuntimeKind::Smol => run_with_runtime::<SmolRt>(mode),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_urls_ipv4_host_and_ipv6() {
    let u = parse_url("https://server4:443/abc123").unwrap();
    assert_eq!(u.host, "server4");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/abc123");

    let u = parse_url("https://server/a/b").unwrap();
    assert_eq!(u.host, "server");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/a/b");

    let u = parse_url("https://[fd00:cafe:cafe:100::100]:443/f").unwrap();
    assert_eq!(u.host, "fd00:cafe:cafe:100::100");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/f");
  }

  #[test]
  fn sanitize_rejects_traversal_and_empty() {
    assert_eq!(
      sanitize_rel_path("/abc.bin").unwrap(),
      PathBuf::from("abc.bin")
    );
    assert_eq!(
      sanitize_rel_path("/dir/file.bin?x=1").unwrap(),
      PathBuf::from("dir/file.bin")
    );
    assert!(sanitize_rel_path("/").is_err());
    assert!(sanitize_rel_path("/../etc/passwd").is_err());
    assert!(sanitize_rel_path("/a/../b").is_err());
  }

  #[test]
  fn testcase_classification() {
    assert_eq!(TestCase::parse("handshake"), Some(TestCase::Handshake));
    assert_eq!(TestCase::parse("transfer"), Some(TestCase::Transfer));
    assert_eq!(TestCase::parse("retry"), Some(TestCase::Retry));
    assert_eq!(TestCase::parse("resumption"), Some(TestCase::Resumption));
    assert_eq!(TestCase::parse("zerortt"), Some(TestCase::ZeroRtt));
    assert_eq!(TestCase::parse("chacha20"), Some(TestCase::ChaCha20));
    assert_eq!(TestCase::parse("keyupdate"), Some(TestCase::KeyUpdate));
    assert_eq!(TestCase::parse("http3"), Some(TestCase::Http3));
    assert_eq!(
      TestCase::parse("multiconnect"),
      Some(TestCase::Multiconnect)
    );
    assert_eq!(TestCase::parse("ecn"), Some(TestCase::Ecn));
    assert_eq!(TestCase::parse("v2"), None);
    assert_eq!(TestCase::parse("connectionmigration"), None);
    assert_eq!(TestCase::parse("versionnegotiation"), None);
    assert_eq!(TestCase::parse("unknown-slug"), None);
  }

  #[test]
  fn keylog_line_formatting() {
    let line = format_keylog_line("CLIENT_TRAFFIC_SECRET_0", &[0x0a, 0xbc], &[0x01, 0xff]);
    assert_eq!(line, b"CLIENT_TRAFFIC_SECRET_0 0abc 01ff\n");
  }

  #[test]
  fn cli_mode_parsing() {
    let runner: Vec<String> = vec!["h3-interop".into()];
    assert_eq!(
      parse_cli_mode(&runner).unwrap(),
      CliMode::Runner { check_only: false }
    );

    let check: Vec<String> = vec!["h3-interop".into(), "--check-case".into()];
    assert_eq!(
      parse_cli_mode(&check).unwrap(),
      CliMode::Runner { check_only: true }
    );

    let srv: Vec<String> = vec![
      "h3-interop".into(),
      "--h3-server".into(),
      "127.0.0.1:4433".into(),
    ];
    assert_eq!(
      parse_cli_mode(&srv).unwrap(),
      CliMode::H3Server {
        bind_addr: String::from("127.0.0.1:4433")
      }
    );

    let cli: Vec<String> = vec![
      "h3-interop".into(),
      "--h3-client".into(),
      "--ca".into(),
      "/tmp/ca.pem".into(),
      "--addr".into(),
      "127.0.0.1:8443".into(),
      "--sni".into(),
      "localhost".into(),
      "--suite".into(),
      "caddy".into(),
    ];
    assert_eq!(
      parse_cli_mode(&cli).unwrap(),
      CliMode::H3Client {
        ca_path: PathBuf::from("/tmp/ca.pem"),
        addr: String::from("127.0.0.1:8443"),
        sni: String::from("localhost"),
        suite: String::from("caddy"),
      }
    );
  }

  #[test]
  fn cli_runtime_parsing() {
    let base: Vec<String> = vec!["h3-interop".into()];
    assert_eq!(
      parse_cli(&base, None).unwrap(),
      (CliMode::Runner { check_only: false }, RuntimeKind::Tokio)
    );
    assert_eq!(
      parse_cli(&base, Some("smol")).unwrap(),
      (CliMode::Runner { check_only: false }, RuntimeKind::Smol)
    );
    let flag: Vec<String> = vec!["h3-interop".into(), "--runtime".into(), "smol".into()];
    assert_eq!(
      parse_cli(&flag, Some("tokio")).unwrap(),
      (CliMode::Runner { check_only: false }, RuntimeKind::Smol)
    );
    let eq_flag: Vec<String> = vec![
      "h3-interop".into(),
      "--runtime=tokio".into(),
      "--check-case".into(),
    ];
    assert_eq!(
      parse_cli(&eq_flag, Some("smol")).unwrap(),
      (CliMode::Runner { check_only: true }, RuntimeKind::Tokio)
    );
    let bad: Vec<String> = vec!["h3-interop".into(), "--runtime".into(), "invalid".into()];
    assert!(parse_cli(&bad, None).is_err());
    assert!(parse_cli(&base, Some("invalid")).is_err());
  }
}
