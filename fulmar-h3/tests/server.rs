//! Real-socket loopback tests for the HTTP/3 server (`ServerEndpoint`, `Driver<U>`) on both
//! `tokio` and `smol`.
#![cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

use core::{
  future::Future,
  pin::Pin,
  task::{Context, Poll},
  time::Duration,
};
use fulmar_h3::{
  ClientOptions, Connecting, Exchange, Limits, ServerEndpoint, ServerOptions, Udp,
  engine::ClientConfig,
};
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, Error, Fields, Method, Request, Response, StatusCode,
  Timeouts,
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::VecDeque,
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
};

trait TestRuntime: Send + Sync + 'static {
  type Udp: Udp;
  type Join<T: Send + 'static>: Future<Output = T> + Send + 'static;

  fn block_on<F: Future>(fut: F) -> F::Output;
  fn block_on_single_thread<F: Future>(fut: F) -> F::Output;
  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static;
  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
}

#[cfg(feature = "tokio")]
struct TokioJoin<T>(tokio::task::JoinHandle<T>);

#[cfg(feature = "tokio")]
impl<T> Future for TokioJoin<T> {
  type Output = T;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
  }
}

#[cfg(feature = "tokio")]
enum TokioRt {}

#[cfg(feature = "tokio")]
impl TestRuntime for TokioRt {
  type Udp = fulmar_h3::tokio::TokioUdp;
  type Join<T: Send + 'static> = TokioJoin<T>;

  fn block_on<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
      .worker_threads(4)
      .enable_all()
      .build()
      .unwrap()
      .block_on(fut)
  }

  fn block_on_single_thread<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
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
    let _ = tokio::spawn(fut);
  }

  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(tokio::time::sleep(dur))
  }

  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    Box::pin(async move { tokio::time::timeout(dur, fut).await.ok() })
  }
}

#[cfg(feature = "smol")]
enum SmolRt {}

#[cfg(feature = "smol")]
impl TestRuntime for SmolRt {
  type Udp = fulmar_h3::smol::SmolUdp;
  type Join<T: Send + 'static> = smol::Task<T>;

  fn block_on<F: Future>(fut: F) -> F::Output {
    smol::block_on(fut)
  }

  fn block_on_single_thread<F: Future>(fut: F) -> F::Output {
    smol::block_on(fut)
  }

  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
  {
    smol::spawn(fut)
  }

  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static,
  {
    smol::spawn(fut).detach();
  }

  fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
      let _ = smol::Timer::after(dur).await;
    })
  }

  fn timeout<F>(dur: Duration, fut: F) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send>>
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
}

struct VecSource {
  chunks: VecDeque<Bytes>,
  trailers: Option<Fields>,
  length: BodyLength,
}

impl VecSource {
  fn new(chunks: Vec<Bytes>, trailers: Option<Fields>, exact: bool) -> Self {
    let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    Self {
      chunks: chunks.into_iter().collect(),
      trailers,
      length: if exact {
        BodyLength::Exact(total)
      } else {
        BodyLength::Unknown
      },
    }
  }
}

impl BodySource for VecSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    match self.chunks.pop_front() {
      Some(chunk) => {
        if let BodyLength::Exact(rem) = self.length {
          self.length = BodyLength::Exact(rem.saturating_sub(chunk.len() as u64));
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      None => Poll::Ready(None),
    }
  }

  fn length(&self) -> BodyLength {
    self.length
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }
}

fn make_tls(provider: Arc<CryptoProvider>) -> (Arc<RustlsClientConfig>, Arc<RustlsServerConfig>) {
  let mut p = (*provider).clone();
  p.kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let provider = Arc::new(p);

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let mut client = RustlsClientConfig::builder(provider.clone())
    .with_root_certificates(Arc::new(roots))
    .with_no_client_auth()
    .unwrap();
  client.alpn_protocols = vec![ApplicationProtocol::Http3];

  let mut server = RustlsServerConfig::builder(provider)
    .with_no_client_auth()
    .with_single_cert(
      identity,
      PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
  server.alpn_protocols = vec![ApplicationProtocol::Http3];
  (Arc::new(client), Arc::new(server))
}

async fn handle_shape<R: TestRuntime>(exchange: Exchange) {
  let (req, responder) = exchange.into_parts();
  let method = req.head().method().clone();
  let path = req.head().path().to_owned();

  if method == Method::HEAD {
    let resp = Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'h'; 400]));
    let _ = responder.respond(resp).await;
    return;
  }
  if path == "/204" {
    let _ = responder
      .respond(Response::new(StatusCode::NO_CONTENT))
      .await;
    return;
  }
  if path == "/304" {
    let _ = responder
      .respond(Response::new(StatusCode::NOT_MODIFIED))
      .await;
    return;
  }

  let mut body = req.into_body();
  let mut got = Vec::new();
  while let Some(item) = body.data().await {
    let Ok(chunk) = item else { return };
    got.extend_from_slice(&chunk);
  }
  let req_tr = body.trailers();

  if let Some(size_str) = path.strip_prefix("/known/") {
    let n: usize = size_str.parse().unwrap_or(0);
    let payload: Vec<u8> = (0..n).map(|i| ((i * 19 + 3) % 251) as u8).collect();
    let _ = responder
      .respond(Response::new(StatusCode::OK).with_body(Bytes::from(payload)))
      .await;
  } else if path == "/channel" {
    let (mut tx, body) = Body::channel(16 * 1024);
    let payload = got;
    R::spawn_detached(async move {
      for piece in payload.chunks(4096) {
        if tx.send(Bytes::copy_from_slice(piece)).await.is_err() {
          return;
        }
      }
      let mut tr = Fields::new();
      let _ = tr.append("x-ch", "ok");
      tx.finish(Some(tr));
    });
    let _ = responder
      .respond(Response::new(StatusCode::OK).with_body(body))
      .await;
  } else if path == "/source" {
    let chunks: Vec<Bytes> = got.chunks(4096).map(Bytes::copy_from_slice).collect();
    let mut tr = Fields::new();
    let _ = tr.append("x-src", "ok");
    let src = VecSource::new(chunks, Some(tr), false);
    let _ = responder
      .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
      .await;
  } else {
    let mut head = Response::new(StatusCode::OK).map_body(|_| ());
    if let Some(tr) = req_tr
      && let Some(val) = tr.get("x-req-tr")
    {
      let _ = head.head_mut().fields_mut().append("x-saw-req-tr", val);
    }
    let Ok(mut w) = responder.start(head, BodyLength::Unknown).await else {
      return;
    };
    for piece in got.chunks(8192) {
      if w.send(Bytes::copy_from_slice(piece)).await.is_err() {
        return;
      }
    }
    let mut tr = Fields::new();
    let _ = tr.append("x-wr", "done");
    let _ = w.finish(Some(&tr)).await;
  }
}

async fn run_provider_thousand<R: TestRuntime>(
  provider: Arc<CryptoProvider>,
  spawn_handlers: bool,
) {
  let (client_tls, server_tls) = make_tls(provider);
  let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut endpoint, drivers) = ServerEndpoint::new::<R::Udp>(
    vec![sock],
    ServerOptions::new(server_tls).with_limits(Limits::server().with_max_request_streams(100)),
  )
  .unwrap();
  let addr = endpoint.local_addr();
  let handle = endpoint.handle();
  let driver_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

  let accept_task = R::spawn(async move {
    while let Some(mut conn) = endpoint.accept().await {
      R::spawn_detached(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          if spawn_handlers {
            R::spawn_detached(handle_shape::<R>(ex));
          } else {
            handle_shape::<R>(ex).await;
          }
        }
      });
    }
  });

  let c_cfg = ClientConfig::new(
    ClientOptions::new(client_tls)
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client()),
  )
  .unwrap();
  let (conn, cli_drv) = R::timeout(
    Duration::from_secs(10),
    Connecting::<R::Udp>::new(addr, "localhost", c_cfg),
  )
  .await
  .unwrap()
  .unwrap();
  let cli_drv_task = R::spawn(cli_drv);

  let mut tasks = Vec::new();
  for i in 0..500usize {
    let conn = conn.clone();
    let fut = async move {
      match i % 8 {
        0 => {
          let r = conn
            .send_request(Request::new(Method::HEAD, "https://localhost/head").unwrap())
            .await
            .unwrap();
          assert_eq!(r.status(), StatusCode::OK);
          assert!(r.into_body().collect(64).await.unwrap().is_empty());
        }
        1 => {
          let r = conn
            .send_request(Request::get("https://localhost/204").unwrap())
            .await
            .unwrap();
          assert_eq!(r.status(), StatusCode::NO_CONTENT);
          assert!(r.into_body().collect(64).await.unwrap().is_empty());
        }
        2 => {
          let r = conn
            .send_request(Request::get("https://localhost/304").unwrap())
            .await
            .unwrap();
          assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
          assert!(r.into_body().collect(64).await.unwrap().is_empty());
        }
        3 => {
          let n = [0, 400, 16 * 1024, 20_000][(i / 8) % 4];
          let r = conn
            .send_request(Request::get(&format!("https://localhost/known/{n}")).unwrap())
            .await
            .unwrap();
          assert_eq!(r.status(), StatusCode::OK);
          let got = r.into_body().collect(64 * 1024).await.unwrap();
          assert_eq!(got.len(), n);
        }
        4 => {
          let payload = vec![(i % 251) as u8; 5000];
          let r = conn
            .send_request(
              Request::post("https://localhost/channel")
                .unwrap()
                .with_body(payload.clone()),
            )
            .await
            .unwrap();
          let mut b = r.into_body();
          let mut got = Vec::new();
          while let Some(c) = b.data().await {
            got.extend_from_slice(&c.unwrap());
          }
          assert_eq!(got, payload);
          assert_eq!(b.trailers().unwrap().get("x-ch"), Some(b"ok".as_slice()));
        }
        5 => {
          let payload = vec![((i * 7) % 251) as u8; 6000];
          let r = conn
            .send_request(
              Request::post("https://localhost/source")
                .unwrap()
                .with_body(payload.clone()),
            )
            .await
            .unwrap();
          let mut b = r.into_body();
          let mut got = Vec::new();
          while let Some(c) = b.data().await {
            got.extend_from_slice(&c.unwrap());
          }
          assert_eq!(got, payload);
          assert_eq!(b.trailers().unwrap().get("x-src"), Some(b"ok".as_slice()));
        }
        _ => {
          let payload = vec![((i * 11) % 251) as u8; 9000];
          let mut tr = Fields::new();
          tr.append("x-req-tr", format!("t-{i}")).unwrap();
          let r = conn
            .send_request(
              Request::post("https://localhost/writer")
                .unwrap()
                .with_body(Body::full_with_trailers(payload.clone(), tr)),
            )
            .await
            .unwrap();
          assert_eq!(
            r.fields().get("x-saw-req-tr"),
            Some(format!("t-{i}").as_bytes())
          );
          let mut b = r.into_body();
          let mut got = Vec::new();
          while let Some(c) = b.data().await {
            got.extend_from_slice(&c.unwrap());
          }
          assert_eq!(got, payload);
          assert_eq!(b.trailers().unwrap().get("x-wr"), Some(b"done".as_slice()));
        }
      }
    };
    if spawn_handlers {
      tasks.push(R::spawn(fut));
    } else {
      fut.await;
    }
  }
  for t in tasks {
    t.await;
  }

  drop(conn);
  let _ = R::timeout(Duration::from_secs(10), cli_drv_task)
    .await
    .unwrap();
  let left = R::timeout(Duration::from_secs(10), async move {
    handle.shutdown(None).await
  })
  .await
  .unwrap();
  assert_eq!(left, 0);
  accept_task.await;
  for t in driver_tasks {
    t.await;
  }
}

async fn run_endless_head_writer<R: TestRuntime>() {
  #[cfg(feature = "tls-aws-lc-rs")]
  let provider = Arc::new(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone());
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let provider = Arc::new(fulmar_tls::rustls_ring::DEFAULT_PROVIDER.clone());

  let (cli_tls, srv_tls) = make_tls(provider);
  let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut ep, drivers) =
    ServerEndpoint::new::<R::Udp>(vec![sock], ServerOptions::new(srv_tls)).unwrap();
  let addr = ep.local_addr();
  let handle = ep.handle();
  let driver_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

  let stop_writer = Arc::new(AtomicBool::new(false));
  let sent_chunks = Arc::new(AtomicUsize::new(0));
  let writer_thread = Arc::new(Mutex::new(None));

  let stop_for_srv = stop_writer.clone();
  let sent_for_srv = sent_chunks.clone();
  let wt_for_srv = writer_thread.clone();
  let accept_task = R::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      let stop = stop_for_srv.clone();
      let sent = sent_for_srv.clone();
      let wt = wt_for_srv.clone();
      R::spawn_detached(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          let (req, responder) = ex.into_parts();
          if req.head().method() == &Method::HEAD {
            let stop = stop.clone();
            let sent = sent.clone();
            let join = std::thread::spawn(move || {
              R::block_on_single_thread(async move {
                let head = Response::new(StatusCode::OK).map_body(|_| ());
                let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
                  return;
                };
                let piece = Bytes::copy_from_slice(&[b'x'; 16]);
                while !stop.load(Ordering::Acquire) {
                  if writer.send(piece.clone()).await.is_err() {
                    break;
                  }
                  sent.fetch_add(1, Ordering::Relaxed);
                }
              });
            });
            *wt.lock().unwrap() = Some(join);
          } else {
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body(Bytes::copy_from_slice(b"pong")))
              .await;
          }
        }
      });
    }
  });

  let c_cfg = ClientConfig::new(
    ClientOptions::new(cli_tls)
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client()),
  )
  .unwrap();

  let (cli1, drv1) = Connecting::<R::Udp>::new(addr, "localhost", c_cfg.clone())
    .await
    .unwrap();
  let drv1_task = R::spawn(drv1);
  let (cli2, drv2) = Connecting::<R::Udp>::new(addr, "localhost", c_cfg)
    .await
    .unwrap();
  let drv2_task = R::spawn(drv2);

  // Measure baseline latency of 10 requests on connection 2 without the endless HEAD writer.
  let baseline_start = std::time::Instant::now();
  for _ in 0..10 {
    let r = cli2
      .send_request(Request::get("https://localhost/ping").unwrap())
      .await
      .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.into_body().collect(1024).await.unwrap(), b"pong");
  }
  let baseline = baseline_start.elapsed();

  // Start the endless 16-octet HEAD writer on another OS thread.
  let head_resp = cli1
    .send_request(Request::new(Method::HEAD, "https://localhost/endless").unwrap())
    .await
    .unwrap();
  assert_eq!(head_resp.status(), StatusCode::OK);
  assert!(
    head_resp
      .into_body()
      .collect(1024)
      .await
      .unwrap()
      .is_empty()
  );

  // Wait until the background OS thread is actively pumping 16-octet chunks into `feed`.
  let spin_deadline = std::time::Instant::now() + Duration::from_secs(5);
  while sent_chunks.load(Ordering::Relaxed) < 512 {
    assert!(
      std::time::Instant::now() < spin_deadline,
      "HEAD writer thread never made progress"
    );
    R::sleep(Duration::from_millis(5)).await;
  }

  // Connection 2 must still be answered promptly while the HEAD writer runs continuously.
  let under_load_start = std::time::Instant::now();
  for _ in 0..20 {
    let c2 = cli2.clone();
    let r = R::timeout(Duration::from_secs(2), async move {
      c2.send_request(Request::get("https://localhost/ping").unwrap())
        .await
    })
    .await
    .expect("second connection starved by endless HEAD writer")
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.into_body().collect(1024).await.unwrap(), b"pong");
  }
  let under_load = under_load_start.elapsed();
  let budget = (baseline * 20).max(Duration::from_secs(2));
  assert!(
    under_load <= budget,
    "second connection slowed excessively under HEAD load: {under_load:?} vs baseline {baseline:?}"
  );

  stop_writer.store(true, Ordering::Release);
  if let Some(join) = writer_thread.lock().unwrap().take() {
    join.join().unwrap();
  }
  drop(cli1);
  drop(cli2);
  let _ = R::timeout(Duration::from_secs(5), drv1_task).await.unwrap();
  let _ = R::timeout(Duration::from_secs(5), drv2_task).await.unwrap();
  let left = R::timeout(Duration::from_secs(5), async move {
    handle.shutdown(Some(Duration::from_secs(5))).await
  })
  .await
  .unwrap();
  assert_eq!(left, 0);
  accept_task.await;
  for t in driver_tasks {
    t.await;
  }
}

macro_rules! server_runtime_tests {
  ($mod_name:ident, $cfg_feat:literal, $rt:ty) => {
    #[cfg(feature = $cfg_feat)]
    mod $mod_name {
      use super::*;

      #[test]
      fn a_thousand_exchanges() {
        <$rt>::block_on(async {
          #[cfg(feature = "tls-aws-lc-rs")]
          {
            let p = Arc::new(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone());
            run_provider_thousand::<$rt>(p.clone(), true).await;
            run_provider_thousand::<$rt>(p, false).await;
          }
          #[cfg(feature = "tls-ring")]
          {
            let p = Arc::new(fulmar_tls::rustls_ring::DEFAULT_PROVIDER.clone());
            run_provider_thousand::<$rt>(p.clone(), true).await;
            run_provider_thousand::<$rt>(p, false).await;
          }
        });
      }

      #[test]
      fn endless_head_writer_on_other_thread_does_not_starve_other_connection() {
        <$rt>::block_on(run_endless_head_writer::<$rt>());
      }
    }
  };
}

server_runtime_tests!(tokio_rt, "tokio", TokioRt);
server_runtime_tests!(smol_rt, "smol", SmolRt);
