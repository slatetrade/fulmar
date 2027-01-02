//! Socket-based and public-API integration tests for `fulmar-http`.

#[cfg(feature = "tokio")]
#[allow(dead_code)]
#[path = "../examples/signed_api.rs"]
mod signed_api;

#[cfg(any(feature = "tokio", feature = "smol"))]
use fulmar_http::{ClientOptions, Request, StatusCode};
#[cfg(any(feature = "tokio", feature = "smol"))]
use std::{
  net::SocketAddr,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

#[cfg(feature = "tokio")]
struct PanicResolver;

#[cfg(feature = "tokio")]
impl fulmar_http::Resolve for PanicResolver {
  fn resolve(
    &self,
    _host: &str,
    _port: u16,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
  {
    panic!("resolver must not be called");
  }
}

/// Checks that `an_upgrade_is_refused` rejects upgrade requests before resolving anything.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_upgrade_is_refused() {
  use fulmar_http::{DialOptions, ErrorKind, RetryClass};

  let client = fulmar_http::tokio::ClientHandle::new(
    ClientOptions::new().with_dial(DialOptions::new().with_resolver(Arc::new(PanicResolver))),
  )
  .unwrap();

  let req = Request::get("http://must-not-resolve.invalid/")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap();
  let err = client.send_request(req).await.unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  assert!(err.into_parts().1.is_some());
}

/// Checks that `https_only` refuses plain `http://` origins before resolving anything.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn https_only() {
  use fulmar_http::{DialOptions, ErrorKind, RetryClass};

  let client = fulmar_http::tokio::ClientHandle::new(
    ClientOptions::new()
      .with_https_only(true)
      .with_dial(DialOptions::new().with_resolver(Arc::new(PanicResolver))),
  )
  .unwrap();

  let req = Request::get("http://must-not-resolve.invalid/").unwrap();
  let err = client.send_request(req).await.unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  assert!(err.into_parts().1.is_some());
}

/// Verifies `send_request`'s future stays below 2,048 bytes and that public handles/futures are
/// `Send` (+ `Sync` + `Clone` for `ClientHandle`).
#[cfg(feature = "tokio")]
#[test]
fn the_future_is_small() {
  fn assert_send_sync_clone<T: Send + Sync + Clone>() {}
  fn assert_send<T: Send>(_: &T) {}

  assert_send_sync_clone::<fulmar_http::tokio::ClientHandle>();

  let client = fulmar_http::tokio::ClientHandle::new(ClientOptions::new()).unwrap();
  let fut = client.send_request(Request::get("http://127.0.0.1/").unwrap());
  assert_send(&fut);
  let size = std::mem::size_of_val(&fut);
  assert!(
    size < 2048,
    "send_request future is {size} bytes (must be < 2048)"
  );
}

/// Runs `examples/signed_api.rs` end-to-end against a loopback HTTP/1.1 server.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_example() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();

  let server = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    for _ in 0..3 {
      // Read until end of headers.
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before request head");
        buf.extend_from_slice(&tmp[..n]);
      };
      let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
      let content_len: usize = head_str
        .lines()
        .find_map(|line| {
          let (k, v) = line.split_once(':')?;
          k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse().ok())
            .flatten()
        })
        .unwrap_or(0);
      while buf.len() < head_end + content_len {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before request body");
        buf.extend_from_slice(&tmp[..n]);
      }
      let first_line = head_str.lines().next().unwrap_or_default().to_owned();
      assert!(
        head_str
          .to_ascii_lowercase()
          .contains("x-api-key: demo-secret-key"),
        "missing default sensitive api key header: {head_str}"
      );
      buf.drain(..head_end + content_len);

      let response: &[u8] = if first_line.starts_with("GET /v1/status ") {
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}"
      } else if first_line.starts_with("POST /v1/submit ") {
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 13\r\n\r\n{\"id\":\"ord1\"}"
      } else {
        b"HTTP/1.1 400 Bad Request\r\nx-reason: invalid\r\ncontent-length: 3\r\n\r\nbad"
      };
      sock.write_all(response).await.unwrap();
      sock.flush().await.unwrap();
    }
  });

  let origin = format!("http://{addr}");
  let answers = signed_api::run(&origin).await.unwrap();
  assert_eq!(answers, 3);
  server.await.unwrap();
}

/// Spawns a plain HTTP/1.1 keep-alive server on a background tokio thread that counts opened and
/// closed connections.
#[cfg(any(feature = "tokio", feature = "smol"))]
fn spawn_counting_server() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let opened = Arc::new(AtomicUsize::new(0));
  let closed = Arc::new(AtomicUsize::new(0));
  let opened_srv = Arc::clone(&opened);
  let closed_srv = Arc::clone(&closed);

  let (addr_tx, addr_rx) = std::sync::mpsc::channel();
  std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
      addr_tx.send(listener.local_addr().unwrap()).unwrap();
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let o = Arc::clone(&opened_srv);
        let c = Arc::clone(&closed_srv);
        o.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let mut tmp = [0u8; 1024];
          loop {
            let head_end = loop {
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
              }
              match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            };
            let Some(head_end) = head_end else {
              break;
            };
            buf.drain(..head_end);
            if sock
              .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
              .await
              .is_err()
            {
              break;
            }
          }
          c.fetch_add(1, Ordering::SeqCst);
        });
      }
    });
  });

  let addr = addr_rx.recv().unwrap();
  (addr, opened, closed)
}

#[cfg(any(feature = "tokio", feature = "smol"))]
fn wait_for_all_closed(opened: &AtomicUsize, closed: &AtomicUsize) {
  let deadline = std::time::Instant::now() + Duration::from_secs(10);
  loop {
    let o = opened.load(Ordering::SeqCst);
    let c = closed.load(Ordering::SeqCst);
    if o > 0 && o == c {
      return;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "connections did not close after dropping last handle (opened={o}, closed={c})"
    );
    std::thread::sleep(Duration::from_millis(10));
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_handle_is_shared_tokio() {
  let (addr, opened, closed) = spawn_counting_server();
  let url = format!("http://{addr}/ping");
  let handle = fulmar_http::tokio::ClientHandle::new(ClientOptions::new()).unwrap();

  let mut tasks = Vec::with_capacity(64);
  for _ in 0..64 {
    let h = handle.clone();
    let u = url.clone();
    tasks.push(tokio::spawn(async move {
      for _ in 0..4 {
        let resp = h.send_request(Request::get(&u).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      }
    }));
  }
  for task in tasks {
    task.await.unwrap();
  }
  drop(handle);

  wait_for_all_closed(&opened, &closed);
}

#[cfg(feature = "smol")]
#[test]
fn the_handle_is_shared_smol() {
  let (addr, opened, closed) = spawn_counting_server();
  let url = format!("http://{addr}/ping");

  smol::block_on(async move {
    let handle = fulmar_http::smol::ClientHandle::new(ClientOptions::new()).unwrap();
    let mut tasks = Vec::with_capacity(64);
    for _ in 0..64 {
      let h = handle.clone();
      let u = url.clone();
      tasks.push(smol::spawn(async move {
        for _ in 0..4 {
          let resp = h.send_request(Request::get(&u).unwrap()).await.unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
        }
      }));
    }
    for task in tasks {
      task.await;
    }
    drop(handle);
  });

  wait_for_all_closed(&opened, &closed);
}

#[cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
mod https_suite {
  use super::*;
  use fulmar_http::{
    Bytes, ClientHandle, ConnectInfo, DialOptions, PoolLimits, TlsClient, Version,
  };
  use fulmar_net::{NetStream, TlsServer};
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
    io,
    pin::Pin,
    task::{Context, Poll},
  };

  /// Adapts `tokio::net::TcpStream` to `futures_util::io::{AsyncRead, AsyncWrite}` for
  /// `NetStream::boxed` so the hyper TLS server thread runs regardless of which runtime feature is
  /// enabled on `fulmar-http`.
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

  /// Safe adapter from `NetStream<T>` to `hyper::rt::{Read, Write}`.
  struct HyperIo<T> {
    inner: NetStream<T>,
    scratch: Box<[u8; 32 * 1024]>,
  }

  impl<T> HyperIo<T> {
    fn new(inner: NetStream<T>) -> Self {
      Self {
        inner,
        scratch: Box::new([0u8; 32 * 1024]),
      }
    }
  }

  impl<T: agnostic_net::TcpStream> hyper::rt::Read for HyperIo<T> {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
      let Self { inner, scratch } = &mut *self;
      let limit = buf.remaining().min(scratch.len());
      if limit == 0 {
        return Poll::Ready(Ok(()));
      }
      match futures_util::AsyncRead::poll_read(Pin::new(inner), cx, &mut scratch[..limit]) {
        Poll::Ready(Ok(n)) => {
          buf.put_slice(&scratch[..n]);
          Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Pending => Poll::Pending,
      }
    }
  }

  impl<T: agnostic_net::TcpStream> hyper::rt::Write for HyperIo<T> {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      futures_util::AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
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
      .push(DnType::CommonName, "https-test-ca");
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
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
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

  /// Spawns a hyper HTTP/1.1 echo server over `TlsServer::accept` on a background tokio thread.
  fn spawn_hyper_tls_server<T: agnostic_net::TcpStream>(
    tls_server: TlsServer,
  ) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let accepts = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let served_srv = Arc::clone(&served);

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
      rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addr_tx.send(listener.local_addr().unwrap()).unwrap();
        loop {
          let Ok((tcp, peer)) = listener.accept().await else {
            break;
          };
          accepts_srv.fetch_add(1, Ordering::SeqCst);
          let tls = tls_server.clone();
          let served_conn = Arc::clone(&served_srv);
          tokio::spawn(async move {
            let plain = NetStream::<T>::boxed(TokioCompat(tcp), ConnectInfo::new(Some(peer)));
            let Ok(tls_stream) = tls.accept(plain).await else {
              return;
            };
            let io = HyperIo::new(tls_stream);
            let service =
              hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let served_req = Arc::clone(&served_conn);
                async move {
                  let bytes = req.into_body().collect().await?.to_bytes();
                  served_req.fetch_add(1, Ordering::SeqCst);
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

    (addr_rx.recv().unwrap(), accepts, served)
  }

  fn one_mb_payload() -> Vec<u8> {
    (0..1_048_576usize)
      .map(|i| ((i.wrapping_mul(31)) & 0xff) as u8)
      .collect()
  }

  #[cfg(feature = "tokio")]
  async fn run_https_tokio(provider: CryptoProvider) {
    let (tls_client, tls_server) = build_tls_pair(provider);
    let (addr, accepts, served) =
      spawn_hyper_tls_server::<agnostic_net::tokio::TcpStream>(tls_server);
    let url = format!("https://127.0.0.1:{}/echo", addr.port());

    let client = ClientHandle::<agnostic_net::tokio::Net>::new(
      ClientOptions::new()
        .with_pool(PoolLimits::default().with_max_connections_per_origin(4))
        .with_dial(DialOptions::new().with_tls(tls_client)),
    )
    .unwrap();

    let payload = one_mb_payload();
    let shared_bytes = Bytes::from(payload.clone());

    let mut tasks = Vec::with_capacity(4);
    for _ in 0..4 {
      let c = client.clone();
      let u = url.clone();
      let data = shared_bytes.clone();
      let expected = payload.clone();
      tasks.push(tokio::spawn(async move {
        for _ in 0..25 {
          let req = Request::post(&u).unwrap().with_body(data.clone());
          let resp = c.send_request(req).await.unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          assert!(resp.info().and_then(|i| i.tls()).is_some());
          let got = resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
          assert_eq!(got, expected);
        }
      }));
    }
    for task in tasks {
      task.await.unwrap();
    }

    assert_eq!(served.load(Ordering::SeqCst), 100);
    assert!(
      accepts.load(Ordering::SeqCst) <= 4,
      "expected at most 4 TLS connections, got {}",
      accepts.load(Ordering::SeqCst)
    );
  }

  #[cfg(feature = "smol")]
  fn run_https_smol(provider: CryptoProvider) {
    let (tls_client, tls_server) = build_tls_pair(provider);
    let (addr, accepts, served) =
      spawn_hyper_tls_server::<agnostic_net::smol::TcpStream>(tls_server);
    let url = format!("https://127.0.0.1:{}/echo", addr.port());

    let payload = one_mb_payload();
    let shared_bytes = Bytes::from(payload.clone());

    smol::block_on(async move {
      let client = ClientHandle::<agnostic_net::smol::Net>::new(
        ClientOptions::new()
          .with_pool(PoolLimits::default().with_max_connections_per_origin(4))
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();

      let mut tasks = Vec::with_capacity(4);
      for _ in 0..4 {
        let c = client.clone();
        let u = url.clone();
        let data = shared_bytes.clone();
        let expected = payload.clone();
        tasks.push(smol::spawn(async move {
          for _ in 0..25 {
            let req = Request::post(&u).unwrap().with_body(data.clone());
            let resp = c.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(resp.info().and_then(|i| i.tls()).is_some());
            let got = resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
            assert_eq!(got, expected);
          }
        }));
      }
      for task in tasks {
        task.await;
      }
    });

    assert_eq!(served.load(Ordering::SeqCst), 100);
    assert!(
      accepts.load(Ordering::SeqCst) <= 4,
      "expected at most 4 TLS connections, got {}",
      accepts.load(Ordering::SeqCst)
    );
  }

  #[cfg(all(feature = "tokio", feature = "tls-ring"))]
  #[tokio::test]
  async fn https_tokio_ring() {
    run_https_tokio(fulmar_tls::rustls_ring::DEFAULT_PROVIDER).await;
  }

  #[cfg(all(feature = "tokio", feature = "tls-aws-lc-rs"))]
  #[tokio::test]
  async fn https_tokio_aws_lc_rs() {
    run_https_tokio(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER).await;
  }

  #[cfg(all(feature = "smol", feature = "tls-ring"))]
  #[test]
  fn https_smol_ring() {
    run_https_smol(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
  }

  #[cfg(all(feature = "smol", feature = "tls-aws-lc-rs"))]
  #[test]
  fn https_smol_aws_lc_rs() {
    run_https_smol(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
  }
}

/// RFC 9112 §9.6: a request carrying `Connection: close` closes its connection
/// after reading the final response instead of parking it, so the next request
/// dials a fresh connection.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn client_connection_close_closes_and_redials() {
  let (addr, opened, closed) = spawn_counting_server();
  let url = format!("http://{addr}/close");
  let handle = fulmar_http::tokio::ClientHandle::new(ClientOptions::new()).unwrap();

  let req1 = Request::get(&url)
    .unwrap()
    .with_field("connection", "close")
    .unwrap();
  let resp1 = handle.send_request(req1).await.unwrap();
  assert_eq!(resp1.status(), StatusCode::OK);
  assert_eq!(resp1.into_body().collect(64).await.unwrap(), b"ok");

  // First connection must close rather than park in the pool.
  let deadline = std::time::Instant::now() + Duration::from_secs(5);
  while closed.load(Ordering::SeqCst) < 1 {
    assert!(
      std::time::Instant::now() < deadline,
      "connection did not close after Connection: close (opened={}, closed={})",
      opened.load(Ordering::SeqCst),
      closed.load(Ordering::SeqCst),
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert_eq!(opened.load(Ordering::SeqCst), 1);

  // Second request must dial a fresh connection.
  let resp2 = handle
    .send_request(Request::get(&url).unwrap())
    .await
    .unwrap();
  assert_eq!(resp2.status(), StatusCode::OK);
  assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"ok");
  assert_eq!(opened.load(Ordering::SeqCst), 2);

  drop(handle);
  wait_for_all_closed(&opened, &closed);
}
