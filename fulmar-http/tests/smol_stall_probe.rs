//! Reproduction matrix and live 2-second stall probe for smol HTTP/1.1 uploads.

#![cfg(all(
  feature = "tokio",
  feature = "smol",
  feature = "tls-ring",
  feature = "tls-aws-lc-rs"
))]

use fulmar_http::{
  Bytes, ClientHandle, ClientOptions, ConnectInfo, DialOptions, PoolLimits, Request, StatusCode,
  TcpOptions, Timeouts, TlsClient, TlsVersion, Version,
};
use fulmar_net::{__probe, NetStream, TlsServer};
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, Identity},
    pki_types::{CertificateDer, PrivateKeyDer},
  },
};
use http_body_util::{BodyExt, Full};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{
  collections::BTreeMap,
  fmt::Write as _,
  io,
  net::SocketAddr,
  pin::Pin,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context, Poll},
  thread,
  time::{Duration, Instant},
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const STALL_DUMP_MS: u64 = 2_000;
const STALL_REQ_MS: u64 = 3_500;
const MAX_DUMPS_PER_VARIANT: usize = 6;

fn runs_per_variant() -> usize {
  std::env::var("PROBE_RUNS")
    .ok()
    .and_then(|s| s.parse().ok())
    .unwrap_or(50)
}

/// Server-side connection telemetry keyed by the client's ephemeral TCP port.
struct ServerConnProbe {
  peer_port: u16,
  req_started: AtomicU64,
  req_done: AtomicU64,
  in_collect: AtomicBool,
  total_read: AtomicU64,
  total_write: AtomicU64,
  last_read_ms: AtomicU64,
  last_read_res: AtomicU8,
  last_read_val: AtomicUsize,
  last_write_ms: AtomicU64,
  last_write_res: AtomicU8,
  last_write_val: AtomicUsize,
}

fn server_probes() -> &'static Mutex<BTreeMap<u16, Arc<ServerConnProbe>>> {
  static MAP: OnceLock<Mutex<BTreeMap<u16, Arc<ServerConnProbe>>>> = OnceLock::new();
  MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn register_server_probe(peer_port: u16) -> Arc<ServerConnProbe> {
  let now = __probe::epoch_ms();
  let p = Arc::new(ServerConnProbe {
    peer_port,
    req_started: AtomicU64::new(0),
    req_done: AtomicU64::new(0),
    in_collect: AtomicBool::new(false),
    total_read: AtomicU64::new(0),
    total_write: AtomicU64::new(0),
    last_read_ms: AtomicU64::new(now),
    last_read_res: AtomicU8::new(0),
    last_read_val: AtomicUsize::new(0),
    last_write_ms: AtomicU64::new(now),
    last_write_res: AtomicU8::new(0),
    last_write_val: AtomicUsize::new(0),
  });
  if let Ok(mut map) = server_probes().lock() {
    map.insert(peer_port, Arc::clone(&p));
  }
  p
}

struct ServerProbeGuard(u16);
impl Drop for ServerProbeGuard {
  fn drop(&mut self) {
    if let Ok(mut map) = server_probes().lock() {
      map.remove(&self.0);
    }
  }
}

fn res_str(code: u8) -> &'static str {
  match code {
    1 => "Pending",
    2 => "Ok",
    3 => "Err",
    _ => "None",
  }
}

fn dump_linux_proc_tcp(ports: &[(u16, u16)]) -> String {
  let Ok(text) = std::fs::read_to_string("/proc/net/tcp") else {
    return String::new();
  };
  let mut out = String::new();
  for line in text.lines().skip(1) {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
      continue;
    }
    let parse_port = |hex_addr: &str| -> Option<u16> {
      let (_, p) = hex_addr.split_once(':')?;
      u16::from_str_radix(p, 16).ok()
    };
    let lp = parse_port(cols[1]).unwrap_or(0);
    let rp = parse_port(cols[2]).unwrap_or(0);
    let matches = ports
      .iter()
      .any(|&(a, b)| (a != 0 && (lp == a || rp == a)) || (b != 0 && (lp == b || rp == b)));
    if matches {
      let _ = writeln!(
        out,
        "  /proc/net/tcp: local={lp} remote={rp} st={} tx_rx_queue={}",
        cols[3], cols[4]
      );
    }
  }
  out
}

fn spawn_watchdog(variant: &'static str, stop: Arc<AtomicBool>) -> thread::JoinHandle<usize> {
  thread::spawn(move || {
    let mut dumps = 0usize;
    while !stop.load(Ordering::Relaxed) {
      thread::sleep(Duration::from_millis(250));
      if dumps >= MAX_DUMPS_PER_VARIANT {
        continue;
      }
      let (n, report, ports) = __probe::collect_stall_dumps(STALL_DUMP_MS);
      if n == 0 {
        continue;
      }
      dumps += n;
      let now = __probe::epoch_ms();
      let mut extra = String::new();
      if let Ok(map) = server_probes().lock() {
        for &(lp, rp) in &ports {
          for candidate in [lp, rp] {
            if let Some(sp) = map.get(&candidate) {
              let _ = writeln!(
                extra,
                "  ServerConn(peer={}): req_started={} req_done={} in_collect={} total_read={} total_write={} last_read=(age={}ms {} {}) last_write=(age={}ms {} {})",
                sp.peer_port,
                sp.req_started.load(Ordering::Relaxed),
                sp.req_done.load(Ordering::Relaxed),
                sp.in_collect.load(Ordering::Relaxed),
                sp.total_read.load(Ordering::Relaxed),
                sp.total_write.load(Ordering::Relaxed),
                now.saturating_sub(sp.last_read_ms.load(Ordering::Relaxed)),
                res_str(sp.last_read_res.load(Ordering::Relaxed)),
                sp.last_read_val.load(Ordering::Relaxed),
                now.saturating_sub(sp.last_write_ms.load(Ordering::Relaxed)),
                res_str(sp.last_write_res.load(Ordering::Relaxed)),
                sp.last_write_val.load(Ordering::Relaxed),
              );
            }
          }
        }
      }
      extra.push_str(&dump_linux_proc_tcp(&ports));
      eprintln!("[{variant}] STALL DIAGNOSTIC (#{dumps}):\n{report}{extra}");
    }
    dumps
  })
}

/// Adapts `tokio::net::TcpStream` to `futures_util::io::{AsyncRead, AsyncWrite}`.
struct TokioCompat(tokio::net::TcpStream);

impl futures_util::AsyncRead for TokioCompat {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut read_buf = tokio::io::ReadBuf::new(buf);
    match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read_buf) {
      Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
      Poll::Pending => Poll::Pending,
    }
  }
}

impl futures_util::AsyncWrite for TokioCompat {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
  }
}

/// Safe adapter from `NetStream<T>` to `hyper::rt::{Read, Write}` with server-side telemetry.
struct HyperIo<T> {
  inner: NetStream<T>,
  scratch: Box<[u8; 32 * 1024]>,
  probe: Arc<ServerConnProbe>,
}

impl<T> HyperIo<T> {
  fn new(inner: NetStream<T>, probe: Arc<ServerConnProbe>) -> Self {
    Self {
      inner,
      scratch: Box::new([0u8; 32 * 1024]),
      probe,
    }
  }
}

impl<T: agnostic_net::TcpStream> hyper::rt::Read for HyperIo<T> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    mut buf: hyper::rt::ReadBufCursor<'_>,
  ) -> Poll<io::Result<()>> {
    let Self {
      inner,
      scratch,
      probe,
    } = &mut *self;
    let limit = buf.remaining().min(scratch.len());
    if limit == 0 {
      return Poll::Ready(Ok(()));
    }
    let res = futures_util::AsyncRead::poll_read(Pin::new(inner), cx, &mut scratch[..limit]);
    probe
      .last_read_ms
      .store(__probe::epoch_ms(), Ordering::Relaxed);
    match res {
      Poll::Ready(Ok(n)) => {
        probe.last_read_res.store(2, Ordering::Relaxed);
        probe.last_read_val.store(n, Ordering::Relaxed);
        probe.total_read.fetch_add(n as u64, Ordering::Relaxed);
        buf.put_slice(&scratch[..n]);
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(err)) => {
        probe.last_read_res.store(3, Ordering::Relaxed);
        probe.last_read_val.store(0, Ordering::Relaxed);
        Poll::Ready(Err(err))
      }
      Poll::Pending => {
        probe.last_read_res.store(1, Ordering::Relaxed);
        probe.last_read_val.store(0, Ordering::Relaxed);
        Poll::Pending
      }
    }
  }
}

impl<T: agnostic_net::TcpStream> hyper::rt::Write for HyperIo<T> {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let res = futures_util::AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf);
    self
      .probe
      .last_write_ms
      .store(__probe::epoch_ms(), Ordering::Relaxed);
    match &res {
      Poll::Ready(Ok(n)) => {
        self.probe.last_write_res.store(2, Ordering::Relaxed);
        self.probe.last_write_val.store(*n, Ordering::Relaxed);
        self
          .probe
          .total_write
          .fetch_add(*n as u64, Ordering::Relaxed);
      }
      Poll::Ready(Err(_)) => {
        self.probe.last_write_res.store(3, Ordering::Relaxed);
        self.probe.last_write_val.store(0, Ordering::Relaxed);
      }
      Poll::Pending => {
        self.probe.last_write_res.store(1, Ordering::Relaxed);
        self.probe.last_write_val.store(0, Ordering::Relaxed);
      }
    }
    res
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    futures_util::AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    futures_util::AsyncWrite::poll_close(Pin::new(&mut self.inner), cx)
  }
}

fn build_tls_pair(provider: CryptoProvider) -> (TlsClient, TlsServer) {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "https-probe-ca");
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

  let provider = Arc::new(provider);
  let client_cfg = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();

  (
    TlsClient::from_config(Arc::new(client_cfg)),
    TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap(),
  )
}

struct ServerHandle {
  addr: SocketAddr,
  stop: Arc<AtomicBool>,
  join: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
  fn shutdown(mut self) {
    self.stop.store(true, Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(self.addr);
    if let Some(j) = self.join.take() {
      let _ = j.join();
    }
  }
}

fn spawn_tokio_server(tls_server: Option<TlsServer>) -> ServerHandle {
  let stop = Arc::new(AtomicBool::new(false));
  let stop_srv = Arc::clone(&stop);
  let (addr_tx, addr_rx) = std::sync::mpsc::channel();
  let join = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
      let local = listener.local_addr().unwrap();
      addr_tx.send(local).unwrap();
      loop {
        let Ok((tcp, peer)) = listener.accept().await else {
          break;
        };
        if stop_srv.load(Ordering::SeqCst) {
          break;
        }
        let tls = tls_server.clone();
        tokio::spawn(async move {
          let probe = register_server_probe(peer.port());
          let _guard = ServerProbeGuard(peer.port());
          let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
            TokioCompat(tcp),
            ConnectInfo::new(Some(peer)).with_local(Some(local)),
          );
          let stream = match tls {
            Some(tls) => match tls.accept(plain).await {
              Ok(s) => s,
              Err(_) => return,
            },
            None => plain,
          };
          let io = HyperIo::new(stream, Arc::clone(&probe));
          let service =
            hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
              let p = Arc::clone(&probe);
              async move {
                p.req_started.fetch_add(1, Ordering::Relaxed);
                p.in_collect.store(true, Ordering::Relaxed);
                let res = req.into_body().collect().await;
                p.in_collect.store(false, Ordering::Relaxed);
                let bytes = res?.to_bytes();
                p.req_done.fetch_add(1, Ordering::Relaxed);
                Ok::<_, hyper::Error>(hyper::Response::new(Full::new(bytes)))
              }
            });
          let _ = hyper::server::conn::http1::Builder::new()
            .keep_alive(true)
            .serve_connection(io, service)
            .await;
        });
      }
    });
  });
  ServerHandle {
    addr: addr_rx.recv().unwrap(),
    stop,
    join: Some(join),
  }
}

fn spawn_smol_server(tls_server: Option<TlsServer>) -> ServerHandle {
  let stop = Arc::new(AtomicBool::new(false));
  let stop_srv = Arc::clone(&stop);
  let (addr_tx, addr_rx) = std::sync::mpsc::channel();
  let join = thread::spawn(move || {
    smol::block_on(async move {
      let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
      let local = listener.local_addr().unwrap();
      addr_tx.send(local).unwrap();
      loop {
        let Ok((tcp, peer)) = listener.accept().await else {
          break;
        };
        if stop_srv.load(Ordering::SeqCst) {
          break;
        }
        let tls = tls_server.clone();
        smol::spawn(async move {
          let probe = register_server_probe(peer.port());
          let _guard = ServerProbeGuard(peer.port());
          let plain = NetStream::<agnostic_net::smol::TcpStream>::plain(
            agnostic_net::smol::TcpStream::from(tcp),
            ConnectInfo::new(Some(peer)).with_local(Some(local)),
          );
          let stream = match tls {
            Some(tls) => match tls.accept(plain).await {
              Ok(s) => s,
              Err(_) => return,
            },
            None => plain,
          };
          let io = HyperIo::new(stream, Arc::clone(&probe));
          let service =
            hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
              let p = Arc::clone(&probe);
              async move {
                p.req_started.fetch_add(1, Ordering::Relaxed);
                p.in_collect.store(true, Ordering::Relaxed);
                let res = req.into_body().collect().await;
                p.in_collect.store(false, Ordering::Relaxed);
                let bytes = res?.to_bytes();
                p.req_done.fetch_add(1, Ordering::Relaxed);
                Ok::<_, hyper::Error>(hyper::Response::new(Full::new(bytes)))
              }
            });
          let _ = hyper::server::conn::http1::Builder::new()
            .keep_alive(true)
            .serve_connection(io, service)
            .await;
        })
        .detach();
      }
    });
  });
  ServerHandle {
    addr: addr_rx.recv().unwrap(),
    stop,
    join: Some(join),
  }
}

fn make_payload(len: usize) -> Vec<u8> {
  (0..len)
    .map(|i| ((i.wrapping_mul(31)) & 0xff) as u8)
    .collect()
}

#[derive(Clone, Copy)]
enum RuntimeKind {
  Smol,
  Tokio,
}

struct VariantSpec {
  name: &'static str,
  server_rt: RuntimeKind,
  client_rt: RuntimeKind,
  tls: Option<CryptoProvider>,
  expected_tls: Option<TlsVersion>,
  max_conns: usize,
  body_len: usize,
  so_sndbuf: Option<usize>,
  override_plain_tcp: bool,
}

fn run_variant(spec: VariantSpec) {
  let runs = runs_per_variant();
  __probe::set_so_sndbuf(spec.so_sndbuf);

  let (tls_client, tls_server) = match spec.tls {
    Some(provider) => {
      let (c, s) = build_tls_pair(provider);
      (Some(c), Some(s))
    }
    None => (None, None),
  };

  let server = match spec.server_rt {
    RuntimeKind::Tokio => spawn_tokio_server(tls_server),
    RuntimeKind::Smol => spawn_smol_server(tls_server),
  };

  let scheme = if tls_client.is_some() {
    "https"
  } else {
    "http"
  };
  let url = format!("{scheme}://127.0.0.1:{}/echo", server.addr.port());
  let payload = make_payload(spec.body_len);
  let shared_bytes = Bytes::from(payload.clone());

  let stop_wd = Arc::new(AtomicBool::new(false));
  let wd = spawn_watchdog(spec.name, Arc::clone(&stop_wd));

  let (tr_before, wt_before) = __probe::global_timer_stats();
  let mut run_ms: Vec<u64> = Vec::with_capacity(runs);
  let mut stalled_runs = 0usize;
  let mut total_stalled_reqs = 0usize;
  let mut total_errors = 0usize;
  let mut max_req_ms = 0u64;
  let mut observed_tls: Option<TlsVersion> = None;

  let tokio_rt = matches!(spec.client_rt, RuntimeKind::Tokio).then(|| {
    tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap()
  });

  for run_idx in 0..runs {
    let mut dial = DialOptions::new();
    if spec.override_plain_tcp {
      dial = dial.with_tcp(TcpOptions::new());
    }
    if let Some(tc) = &tls_client {
      dial = dial.with_tls(tc.clone());
    }
    let opts = ClientOptions::new()
      .with_pool(PoolLimits::default().with_max_connections_per_origin(spec.max_conns))
      .with_timeouts(
        Timeouts::client()
          .with_write(Some(WRITE_TIMEOUT))
          .with_response_head(Some(Duration::from_secs(10)))
          .with_body(Some(Duration::from_secs(10))),
      )
      .with_dial(dial);

    let run_stalled_reqs = Arc::new(AtomicUsize::new(0));
    let run_errors = Arc::new(AtomicUsize::new(0));
    let run_max_req = Arc::new(AtomicU64::new(0));
    let seen_tls = Arc::new(Mutex::new(None));

    let t0 = Instant::now();
    match spec.client_rt {
      RuntimeKind::Smol => {
        smol::block_on(async {
          let client = ClientHandle::<agnostic_net::smol::Net>::new(opts).unwrap();
          let mut tasks = Vec::with_capacity(4);
          for _ in 0..4 {
            let c = client.clone();
            let u = url.clone();
            let data = shared_bytes.clone();
            let expected_len = payload.len();
            let sr = Arc::clone(&run_stalled_reqs);
            let er = Arc::clone(&run_errors);
            let mr = Arc::clone(&run_max_req);
            let st = Arc::clone(&seen_tls);
            tasks.push(smol::spawn(async move {
              for _ in 0..25 {
                let rt0 = Instant::now();
                let req = Request::post(&u).unwrap().with_body(data.clone());
                match c.send_request(req).await {
                  Ok(resp) => {
                    assert_eq!(resp.status(), StatusCode::OK);
                    if let Some(tv) = resp.info().and_then(|i| i.tls()).map(|t| t.version()) {
                      if let Ok(mut g) = st.lock() {
                        *g = Some(tv);
                      }
                    }
                    match resp.into_body().collect(2 * 1024 * 1024).await {
                      Ok(got) => assert_eq!(got.len(), expected_len),
                      Err(e) => {
                        eprintln!("[{}] run={run_idx} body err: {e:?}", spec.name);
                        er.fetch_add(1, Ordering::Relaxed);
                      }
                    }
                  }
                  Err(e) => {
                    eprintln!("[{}] run={run_idx} send err: {:?}", spec.name, e.error());
                    er.fetch_add(1, Ordering::Relaxed);
                  }
                }
                let ms = rt0.elapsed().as_millis() as u64;
                mr.fetch_max(ms, Ordering::Relaxed);
                if ms >= STALL_REQ_MS {
                  sr.fetch_add(1, Ordering::Relaxed);
                }
              }
            }));
          }
          for task in tasks {
            task.await;
          }
        });
      }
      RuntimeKind::Tokio => {
        tokio_rt.as_ref().unwrap().block_on(async {
          let client = ClientHandle::<agnostic_net::tokio::Net>::new(opts).unwrap();
          let mut tasks = Vec::with_capacity(4);
          for _ in 0..4 {
            let c = client.clone();
            let u = url.clone();
            let data = shared_bytes.clone();
            let expected_len = payload.len();
            let sr = Arc::clone(&run_stalled_reqs);
            let er = Arc::clone(&run_errors);
            let mr = Arc::clone(&run_max_req);
            let st = Arc::clone(&seen_tls);
            tasks.push(tokio::spawn(async move {
              for _ in 0..25 {
                let rt0 = Instant::now();
                let req = Request::post(&u).unwrap().with_body(data.clone());
                match c.send_request(req).await {
                  Ok(resp) => {
                    assert_eq!(resp.status(), StatusCode::OK);
                    if let Some(tv) = resp.info().and_then(|i| i.tls()).map(|t| t.version()) {
                      if let Ok(mut g) = st.lock() {
                        *g = Some(tv);
                      }
                    }
                    match resp.into_body().collect(2 * 1024 * 1024).await {
                      Ok(got) => assert_eq!(got.len(), expected_len),
                      Err(e) => {
                        eprintln!("[{}] run={run_idx} body err: {e:?}", spec.name);
                        er.fetch_add(1, Ordering::Relaxed);
                      }
                    }
                  }
                  Err(e) => {
                    eprintln!("[{}] run={run_idx} send err: {:?}", spec.name, e.error());
                    er.fetch_add(1, Ordering::Relaxed);
                  }
                }
                let ms = rt0.elapsed().as_millis() as u64;
                mr.fetch_max(ms, Ordering::Relaxed);
                if ms >= STALL_REQ_MS {
                  sr.fetch_add(1, Ordering::Relaxed);
                }
              }
            }));
          }
          for task in tasks {
            task.await.unwrap();
          }
        });
      }
    }

    let elapsed = t0.elapsed().as_millis() as u64;
    let sr = run_stalled_reqs.load(Ordering::Relaxed);
    let er = run_errors.load(Ordering::Relaxed);
    let mr = run_max_req.load(Ordering::Relaxed);
    run_ms.push(elapsed);
    if sr > 0 {
      stalled_runs += 1;
      total_stalled_reqs += sr;
    }
    total_errors += er;
    max_req_ms = max_req_ms.max(mr);
    if observed_tls.is_none() {
      observed_tls = *seen_tls.lock().unwrap();
    }
  }

  stop_wd.store(true, Ordering::SeqCst);
  let dump_cnt = wd.join().unwrap_or(0);
  server.shutdown();
  let actual_sndbuf = __probe::last_actual_so_sndbuf();
  __probe::set_so_sndbuf(None);

  if let Some(exp) = spec.expected_tls {
    assert_eq!(
      observed_tls,
      Some(exp),
      "expected TLS version {exp:?}, got {observed_tls:?}"
    );
  }

  let (tr_after, wt_after) = __probe::global_timer_stats();
  run_ms.sort_unstable();
  let min = run_ms.first().copied().unwrap_or(0);
  let med = run_ms.get(run_ms.len() / 2).copied().unwrap_or(0);
  let p95 = run_ms.get((run_ms.len() * 95) / 100).copied().unwrap_or(0);
  let max = run_ms.last().copied().unwrap_or(0);
  let pct = if runs > 0 {
    (stalled_runs * 100) as f64 / runs as f64
  } else {
    0.0
  };

  eprintln!(
    "SUMMARY | {:34} | runs={:2} | stalled_runs={:2}/{:2} ({:5.1}%) | stalled_reqs={:3} | errs={:2} | timer_ready={:3} | write_to={:2} | dumps={} | run_ms(min={:4},med={:4},p95={:5},max={:5}) | max_req_ms={:5} | tls={:?} | sndbuf={}",
    spec.name,
    runs,
    stalled_runs,
    runs,
    pct,
    total_stalled_reqs,
    total_errors,
    tr_after.saturating_sub(tr_before),
    wt_after.saturating_sub(wt_before),
    dump_cnt,
    min,
    med,
    p95,
    max,
    max_req_ms,
    observed_tls,
    actual_sndbuf,
  );
}

#[test]
fn v01_baseline_smol_ring() {
  run_variant(VariantSpec {
    name: "v01_baseline_smol_ring",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v02_no_tls_plain_http() {
  run_variant(VariantSpec {
    name: "v02_no_tls_plain_http",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: None,
    expected_tls: None,
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v03_tls12_ring() {
  run_variant(VariantSpec {
    name: "v03_tls12_ring",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_TLS12_PROVIDER),
    expected_tls: Some(TlsVersion::Tls12),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v04_one_conn() {
  run_variant(VariantSpec {
    name: "v04_one_conn",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 1,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v05_body_64k() {
  run_variant(VariantSpec {
    name: "v05_body_64k",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 65_536,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v06_aws_lc_rs() {
  run_variant(VariantSpec {
    name: "v06_aws_lc_rs",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v07_so_sndbuf_32k() {
  run_variant(VariantSpec {
    name: "v07_so_sndbuf_32k",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: Some(32 * 1024),
    override_plain_tcp: false,
  });
}

#[test]
fn v08_so_sndbuf_1m() {
  run_variant(VariantSpec {
    name: "v08_so_sndbuf_1m",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: Some(1024 * 1024),
    override_plain_tcp: false,
  });
}

#[test]
fn v09_no_notsent_lowat() {
  run_variant(VariantSpec {
    name: "v09_no_notsent_lowat",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: true,
  });
}

#[test]
fn v10_reverse_smol_server_tokio_client() {
  run_variant(VariantSpec {
    name: "v10_reverse_smol_server_tokio_client",
    server_rt: RuntimeKind::Smol,
    client_rt: RuntimeKind::Tokio,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v11_both_smol() {
  run_variant(VariantSpec {
    name: "v11_both_smol",
    server_rt: RuntimeKind::Smol,
    client_rt: RuntimeKind::Smol,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}

#[test]
fn v12_both_tokio_control() {
  run_variant(VariantSpec {
    name: "v12_both_tokio_control",
    server_rt: RuntimeKind::Tokio,
    client_rt: RuntimeKind::Tokio,
    tls: Some(fulmar_tls::rustls_ring::DEFAULT_PROVIDER),
    expected_tls: Some(TlsVersion::Tls13),
    max_conns: 4,
    body_len: 1_048_576,
    so_sndbuf: None,
    override_plain_tcp: false,
  });
}
