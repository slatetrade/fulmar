//! Public-API and live-socket integration tests for `fulmar-http`'s server types and `serve`.

#[cfg(any(feature = "tokio", feature = "smol"))]
mod shared {
  use agnostic_lite::RuntimeLite as _;
  use agnostic_net::{Net, TcpListener as _, TcpStream as _};
  use fulmar_h1::{ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions};
  use fulmar_http::{
    AcceptorOptions, Bytes, ClientHandle, ClientOptions, ConnectInfo, Exchange, Limits, Request,
    Response, ServeOptions, ServerConnection, ServerOptions, StatusCode, serve,
  };
  use fulmar_net::NetStream;
  use std::{
    collections::HashSet,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Poll, Waker},
    time::{Duration, Instant},
  };

  /// Deterministic SplitMix64 PRNG so randomized concurrency tests reproduce from a fixed seed.
  pub struct Rng(u64);

  impl Rng {
    pub fn new(seed: u64) -> Self {
      Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
      z ^ (z >> 31)
    }

    pub fn range(&mut self, low: u64, high_inclusive: u64) -> u64 {
      let span = high_inclusive - low + 1;
      low + (self.next_u64() % span)
    }
  }

  /// Simple runtime-agnostic one-shot stop signal for `serve` tests across `tokio` and `smol`.
  #[derive(Clone)]
  pub struct StopSignal {
    inner: Arc<Mutex<(bool, Option<Waker>)>>,
  }

  impl StopSignal {
    pub fn new() -> Self {
      Self {
        inner: Arc::new(Mutex::new((false, None))),
      }
    }

    pub fn trigger(&self) {
      let waker = {
        let mut guard = self.inner.lock().unwrap();
        guard.0 = true;
        guard.1.take()
      };
      if let Some(waker) = waker {
        waker.wake();
      }
    }

    pub async fn wait(&self) {
      std::future::poll_fn(|cx| {
        let mut guard = self.inner.lock().unwrap();
        if guard.0 {
          return Poll::Ready(());
        }
        guard.1 = Some(cx.waker().clone());
        Poll::Pending
      })
      .await;
    }
  }

  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub fn build_tls_pair(
    provider: fulmar_tls::rustls::crypto::CryptoProvider,
  ) -> (fulmar_http::TlsClient, fulmar_http::TlsServer) {
    use fulmar_http::{TlsClient, TlsServer, Version};
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::Identity,
        pki_types::{CertificateDer, PrivateKeyDer},
      },
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar-http-server-test-ca");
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

  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  #[allow(clippy::vec_init_then_push)]
  pub fn enabled_providers() -> Vec<fulmar_tls::rustls::crypto::CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    providers
  }

  async fn route(request: Request) -> Response {
    let body = request.into_body().collect(64 * 1024).await.unwrap();
    Response::new(StatusCode::OK).with_body(body)
  }

  /// Runs 1,000 requests from 16 concurrent clients against the pull-and-spawn loop from the docs.
  async fn run_example_round<N, Spawn>(
    server_options: ServerOptions<N>,
    client_options: ClientOptions,
    scheme: &str,
    spawn_detached: Spawn,
  ) where
    N: Net,
    Spawn: Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let done_accept = Arc::clone(&done);
    let spawn_conn = spawn_detached.clone();

    spawn_detached(Box::pin(async move {
      while !done_accept.load(Ordering::Relaxed) {
        let Ok((tcp, _peer)) = listener.accept().await else {
          break;
        };
        let opts = server_options.clone();
        let spawn_handler = spawn_conn.clone();
        spawn_conn(Box::pin(async move {
          let Ok(mut connection) = ServerConnection::<N>::accept(tcp, &opts).await else {
            return;
          };
          while let Ok(Some(exchange)) = connection.next_request().await {
            spawn_handler(Box::pin(async move {
              let (request, responder) = exchange.into_parts();
              let _ = responder.respond(route(request).await).await;
            }));
          }
        }));
      }
    }));

    let client = ClientHandle::<N>::new(client_options).unwrap();
    let origin = format!("{scheme}://127.0.0.1:{}", addr.port());
    let completed = Arc::new(AtomicUsize::new(0));
    let finished_clients = Arc::new(AtomicUsize::new(0));
    let all_done = StopSignal::new();

    for worker in 0..16usize {
      // 8 workers × 63 + 8 workers × 62 = 1,000 requests total.
      let count = if worker < 8 { 63usize } else { 62usize };
      let client = client.clone();
      let origin = origin.clone();
      let completed = Arc::clone(&completed);
      let finished_clients = Arc::clone(&finished_clients);
      let all_done = all_done.clone();

      spawn_detached(Box::pin(async move {
        for idx in 0..count {
          let payload = format!("w{worker}-r{idx}");
          let url = format!("{origin}/echo/{worker}/{idx}");
          let req = Request::post(&url)
            .unwrap()
            .with_body(payload.as_bytes().to_vec());
          let resp = client.send_request(req).await.unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          let body = resp.into_body().collect(1024).await.unwrap();
          assert_eq!(body, payload.as_bytes());
          completed.fetch_add(1, Ordering::Relaxed);
        }
        if finished_clients.fetch_add(1, Ordering::SeqCst) + 1 == 16 {
          all_done.trigger();
        }
      }));
    }

    all_done.wait().await;
    assert_eq!(completed.load(Ordering::SeqCst), 1_000);
    drop(client);
    done.store(true, Ordering::Relaxed);
    let _ = N::TcpStream::connect(addr).await;
  }

  /// Exercises `the_example_serves` for plaintext and for every enabled TLS provider.
  pub async fn run_example_serves<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Clone + Send + 'static,
  {
    // Plaintext.
    let server_opts = ServerOptions::<N>::new(AcceptorOptions::new()).unwrap();
    run_example_round::<N, _>(
      server_opts,
      ClientOptions::new(),
      "http",
      spawn_detached.clone(),
    )
    .await;

    // TLS, every compiled crypto provider.
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    {
      use fulmar_http::DialOptions;
      for provider in enabled_providers() {
        let (tls_client, tls_server) = build_tls_pair(provider);
        let server_opts =
          ServerOptions::<N>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
        let client_opts = ClientOptions::new().with_dial(DialOptions::new().with_tls(tls_client));
        run_example_round::<N, _>(server_opts, client_opts, "https", spawn_detached.clone()).await;
      }
    }
  }

  fn make_payload(id: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = id ^ 0x517C_C1B7_2722_0A95;
    for _ in 0..len {
      state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
      out.push((state >> 56) as u8);
    }
    out
  }

  /// Runs 64 concurrent keep-alive clients with random pauses and occasional long bodies, triggers
  /// `stop` mid-flight, and verifies that every request whose head was read receives its complete
  /// verified answer, `serve` returns 0, and subsequent connections are refused.
  pub async fn run_stopping_loses_no_answer<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Clone + Send + 'static,
  {
    const CLIENTS: usize = 64;
    const ROUNDS_PER_CLIENT: u64 = 32;

    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    let started_ids = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let answered_ids = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let started_count = Arc::new(AtomicUsize::new(0));
    let stop_signal = StopSignal::new();
    let trigger_signal = StopSignal::new();

    let started_ids_h = Arc::clone(&started_ids);
    let started_count_h = Arc::clone(&started_count);
    let trigger_h = trigger_signal.clone();

    let server_opts = ServerOptions::<N>::new(AcceptorOptions::new())
      .unwrap()
      .with_limits(Limits::server().with_max_body_bytes(Some(512 * 1024)));
    let serve_opts = ServeOptions::new(server_opts);

    let handler = move |exchange: Exchange<N>| {
      let started_ids = Arc::clone(&started_ids_h);
      let started_count = Arc::clone(&started_count_h);
      let trigger = trigger_h.clone();
      async move {
        let (req, resp) = exchange.into_parts();
        let req_id: u64 = req
          .head()
          .fields()
          .get("x-req-id")
          .and_then(|v| std::str::from_utf8(v).ok())
          .and_then(|s| s.parse().ok())
          .unwrap();
        started_ids.lock().unwrap().insert(req_id);
        let seen = started_count.fetch_add(1, Ordering::SeqCst) + 1;
        if seen == 32 {
          trigger.trigger();
        }

        // Small deterministic work delay so many handlers are inside `drive_with` when `stop`
        // fires (ensuring `shutdown()` marks them `Connection: close` without dropping them).
        let delay_ms = 2 + (req_id % 9);
        let _ = N::Runtime::sleep(Duration::from_millis(delay_ms)).await;

        let body = req.into_body().collect(512 * 1024).await.unwrap();
        let answer = Response::new(StatusCode::OK)
          .with_field("x-req-id", req_id.to_string())
          .unwrap()
          .with_body(body);
        resp.respond(answer).await.unwrap();
      }
    };

    let serve_done = StopSignal::new();
    let serve_result = Arc::new(Mutex::new(None::<(usize, Duration)>));
    let stop_at = Arc::new(Mutex::new(None::<Instant>));

    let stop_for_serve = stop_signal.clone();
    let serve_done_task = serve_done.clone();
    let serve_result_task = Arc::clone(&serve_result);
    let stop_at_task = Arc::clone(&stop_at);

    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(listener, serve_opts, handler, async move {
        stop_for_serve.wait().await;
      })
      .await;
      let elapsed = stop_at_task
        .lock()
        .unwrap()
        .map_or(Duration::ZERO, |t| t.elapsed());
      *serve_result_task.lock().unwrap() = Some((open, elapsed));
      serve_done_task.trigger();
    }));

    // Trigger `stop` at a seeded random delay after at least 32 requests have entered handlers.
    let stop_trigger_task = stop_signal.clone();
    let stop_at_trigger = Arc::clone(&stop_at);
    spawn_detached(Box::pin(async move {
      trigger_signal.wait().await;
      let mut rng = Rng::new(0x570D_1234);
      let pause_ms = rng.range(5, 25);
      let _ = N::Runtime::sleep(Duration::from_millis(pause_ms)).await;
      *stop_at_trigger.lock().unwrap() = Some(Instant::now());
      stop_trigger_task.trigger();
    }));

    // 64 concurrent keep-alive clients sending with random pauses and occasional long bodies.
    let clients_done_count = Arc::new(AtomicUsize::new(0));
    let clients_done = StopSignal::new();

    for client_idx in 0..CLIENTS {
      let answered_ids = Arc::clone(&answered_ids);
      let clients_done_count = Arc::clone(&clients_done_count);
      let clients_done = clients_done.clone();

      spawn_detached(Box::pin(async move {
        let mut rng = Rng::new(1000 + client_idx as u64);
        let Ok(tcp) = N::TcpStream::connect(addr).await else {
          if clients_done_count.fetch_add(1, Ordering::SeqCst) + 1 == CLIENTS {
            clients_done.trigger();
          }
          return;
        };
        let _ = tcp.set_nodelay(true);
        let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
        let mut conn = H1ClientConnection::<N>::new(stream, &H1ClientOptions::new());
        let url = format!("http://127.0.0.1:{}/echo", addr.port());

        for round in 0..ROUNDS_PER_CLIENT {
          let pause_ms = rng.range(0, 12);
          if pause_ms > 0 {
            let _ = N::Runtime::sleep(Duration::from_millis(pause_ms)).await;
          }

          let req_id = (client_idx as u64) * 10_000 + round;
          // Roughly 1 in 4 requests carries a large body (64 KiB – 128 KiB).
          let body_len = if (rng.next_u64() & 3) == 0 {
            rng.range(64 * 1024, 128 * 1024) as usize
          } else {
            rng.range(16, 256) as usize
          };
          let payload = make_payload(req_id, body_len);

          let req = Request::post(&url)
            .unwrap()
            .with_field("x-req-id", req_id.to_string())
            .unwrap()
            .with_body(Bytes::from(payload.clone()));

          match conn.send_request(req).await {
            Ok(resp) => {
              assert_eq!(
                resp.status(),
                StatusCode::OK,
                "request {req_id} received unexpected status {}",
                resp.status()
              );
              let echoed_id: u64 = resp
                .head()
                .fields()
                .get("x-req-id")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.parse().ok())
                .unwrap();
              assert_eq!(echoed_id, req_id);
              let server_closing = resp
                .head()
                .fields()
                .get("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"close"));

              let got = resp.into_body().collect(512 * 1024).await.unwrap();
              assert_eq!(got, payload, "request {req_id} body mismatch");
              answered_ids.lock().unwrap().insert(req_id);

              if server_closing {
                break;
              }
            }
            Err(_) => break,
          }
        }

        if clients_done_count.fetch_add(1, Ordering::SeqCst) + 1 == CLIENTS {
          clients_done.trigger();
        }
      }));
    }

    clients_done.wait().await;
    // In case fewer than 32 requests ran before clients finished (should not happen), ensure stop
    // fires so `serve` completes.
    if stop_at.lock().unwrap().is_none() {
      *stop_at.lock().unwrap() = Some(Instant::now());
      stop_signal.trigger();
    }
    serve_done.wait().await;

    let (still_open, drain_elapsed) = serve_result.lock().unwrap().unwrap();
    assert_eq!(still_open, 0, "serve must report 0 open connections");
    assert!(
      drain_elapsed < Duration::from_secs(10),
      "serve took {drain_elapsed:?} to drain (must finish promptly, not at 30s drain)"
    );

    {
      let started = started_ids.lock().unwrap();
      let answered = answered_ids.lock().unwrap();
      assert!(
        started.len() >= 32,
        "expected at least 32 requests read before stop, got {}",
        started.len()
      );
      for id in started.iter() {
        assert!(
          answered.contains(id),
          "request {id} had its head read by the server but did not receive its whole answer"
        );
      }
    }

    // Listener was dropped on `stop`: a later connection must be refused.
    assert!(
      N::TcpStream::connect(addr).await.is_err(),
      "a connection after stop must be refused"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_example_serves_tokio() {
  shared::run_example_serves::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn the_example_serves_smol() {
  smol::block_on(shared::run_example_serves::<agnostic_net::smol::Net, _>(
    |fut| {
      smol::spawn(fut).detach();
    },
  ));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn stopping_loses_no_answer_tokio() {
  shared::run_stopping_loses_no_answer::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn stopping_loses_no_answer_smol() {
  smol::block_on(shared::run_stopping_loses_no_answer::<
    agnostic_net::smol::Net,
    _,
  >(|fut| {
    smol::spawn(fut).detach();
  }));
}

#[cfg(feature = "tokio")]
#[test]
fn a_handler_that_is_not_send() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Response, StatusCode,
    tokio::{ServerConnection, ServerOptions},
  };
  use std::{cell::RefCell, net::SocketAddr, rc::Rc};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  let local = tokio::task::LocalSet::new();

  rt.block_on(local.run_until(async {
    let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
      SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::task::spawn_local(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let options = ServerOptions::new(AcceptorOptions::new()).unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();

      // `!Send` state held across an `.await` inside `drive_with`.
      let total = Rc::new(RefCell::new(0usize));
      while let Some(exchange) = conn.next_request().await.unwrap() {
        let local_count = Rc::clone(&total);
        conn
          .drive_with(async move {
            let (req, resp) = exchange.into_parts();
            let body = req.into_body().collect(4096).await.unwrap();
            *local_count.borrow_mut() += body.len();
            let sum = *local_count.borrow();
            resp
              .respond(Response::new(StatusCode::OK).with_body(sum.to_string()))
              .await
              .unwrap();
          })
          .await;
      }
      *total.borrow()
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
      .write_all(b"POST /one HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello")
      .await
      .unwrap();
    let mut r1_bytes = Vec::new();
    let mut buf = [0u8; 512];
    loop {
      if let Some(pos) = r1_bytes.windows(4).position(|w| w == b"\r\n\r\n")
        && r1_bytes.len() >= pos + 5
      {
        break;
      }
      let n = client.read(&mut buf).await.unwrap();
      assert!(n > 0, "unexpected EOF on first response");
      r1_bytes.extend_from_slice(&buf[..n]);
    }
    let r1 = String::from_utf8_lossy(&r1_bytes);
    assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "{r1}");
    assert!(r1.ends_with("\r\n\r\n5"), "{r1}");

    client
      .write_all(
        b"POST /two HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\nConnection: close\r\n\r\nworld!",
      )
      .await
      .unwrap();
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.unwrap();
    let r2 = String::from_utf8_lossy(&raw);
    assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "{r2}");
    assert!(r2.ends_with("\r\n\r\n11"), "{r2}");

    assert_eq!(server.await.unwrap(), 11);
  }));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_http2_preface_gets_505() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, ErrorKind,
    tokio::{ServerConnection, ServerOptions},
  };
  use std::net::SocketAddr;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
    SocketAddr::from(([127, 0, 0, 1], 0)),
  )
  .await
  .unwrap();
  let addr = listener.local_addr().unwrap();

  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let options = ServerOptions::new(AcceptorOptions::new()).unwrap();
    #[cfg(feature = "h2")]
    let options = options.with_h2_prior_knowledge(false);
    let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert!(conn.next_request().await.unwrap().is_none());
  });

  let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
  client
    .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    .await
    .unwrap();
  let mut raw = Vec::new();
  client.read_to_end(&mut raw).await.unwrap();
  let response = String::from_utf8_lossy(&raw);
  assert!(
    response.starts_with("HTTP/1.1 505 "),
    "expected 505 response, got: {response:?}"
  );
  assert!(
    response.to_ascii_lowercase().contains("connection: close"),
    "expected connection: close, got: {response:?}"
  );

  server.await.unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_panic_ends_one_connection() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Response, StatusCode, serve,
    tokio::{Exchange, ServeOptions, ServerOptions},
  };
  use std::net::SocketAddr;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
    SocketAddr::from(([127, 0, 0, 1], 0)),
  )
  .await
  .unwrap();
  let addr = listener.local_addr().unwrap();

  let options =
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()).with_max_connections(2);
  let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

  let handler = |exchange: Exchange| async move {
    let (req, resp) = exchange.into_parts();
    if req.head().path() == "/panic" {
      panic!("intentional handler panic");
    }
    let _ = resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await;
  };

  let srv = tokio::spawn(serve::<agnostic_net::tokio::Net, _, _, _>(
    listener,
    options,
    handler,
    async move {
      let _ = stop_rx.await;
    },
  ));

  async fn read_ok_response(sock: &mut tokio::net::TcpStream) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    loop {
      if let Some(pos) = out.windows(4).position(|w| w == b"\r\n\r\n")
        && out.len() >= pos + 6
      {
        break;
      }
      let n = sock.read(&mut buf).await.unwrap();
      assert!(n > 0, "unexpected EOF while reading 200 OK response");
      out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
  }

  // Connection 1 stays open and healthy.
  let mut healthy = tokio::net::TcpStream::connect(addr).await.unwrap();
  healthy
    .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let r1 = read_ok_response(&mut healthy).await;
  assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "{r1}");
  assert!(r1.ends_with("\r\n\r\nok"), "{r1}");

  // Connection 2 triggers a handler panic and closes.
  let mut panicking = tokio::net::TcpStream::connect(addr).await.unwrap();
  panicking
    .write_all(b"GET /panic HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let mut discard = Vec::new();
  let _ = panicking.read_to_end(&mut discard).await;
  drop(panicking);

  // Connection 1 continues serving requests undisturbed.
  healthy
    .write_all(b"GET /still-ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let r2 = read_ok_response(&mut healthy).await;
  assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "{r2}");
  assert!(r2.ends_with("\r\n\r\nok"), "{r2}");

  // Connection 2's slot was returned (max_connections == 2): connection 3 is served while
  // connection 1 is still open.
  let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
  third
    .write_all(b"GET /third HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  let mut raw = Vec::new();
  third.read_to_end(&mut raw).await.unwrap();
  assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200 OK\r\n"));

  drop(healthy);
  drop(third);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
mod tls_tests {
  use super::shared;
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_h1::{
    ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions, Switch,
  };
  use fulmar_http::{
    AcceptorOptions, ConnectInfo, ErrorKind, Request, Response, StatusCode, TlsClient, TlsServer,
    TlsVersion, Version, serve,
    tokio::{Exchange, ServeOptions, ServerConnection, ServerOptions, Upgraded},
  };
  use fulmar_net::NetStream;
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
      server::WebPkiClientVerifier,
    },
  };
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::{
    future::pending,
    net::SocketAddr,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;

  fn default_test_provider() -> CryptoProvider {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
      fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER
    }
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    {
      fulmar_tls::rustls_ring::DEFAULT_PROVIDER
    }
  }

  fn build_configs(
    provider: CryptoProvider,
    server_versions: &[Version],
  ) -> (TlsClient, TlsServer) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "alpn-test-ca");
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
      TlsServer::from_config(server_cfg, server_versions).unwrap(),
    )
  }

  #[tokio::test]
  async fn alpn_chooses() {
    // 1. Server offers `http/1.1`; client offers `http/1.1` -> succeeds with `Version::Http11`.
    // 2. Server offers `http/1.1`; client offers no ALPN -> succeeds with `Version::Http11`.
    // 3. Server offers `http/1.1`; client offers `h2` alone -> refused by TLS (`ErrorKind::OtherVersion`).
    {
      let (tls_client, tls_server) = build_configs(default_test_provider(), &[Version::Http11]);
      let options = ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();

      for (offer, expect_info_version) in [
        (&[Version::Http11][..], Some(Version::Http11)),
        (&[][..], None),
      ] {
        let listener =
          <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let opts = options.clone();
        let srv = tokio::spawn(async move {
          let (tcp, _) = listener.accept().await.unwrap();
          let mut conn = ServerConnection::accept(tcp, &opts).await.unwrap();
          assert_eq!(conn.version(), Version::Http11);
          assert_eq!(conn.info().version(), expect_info_version);
          let ex = conn.next_request().await.unwrap().unwrap();
          let (_req, resp) = ex.into_parts();
          resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await
            .unwrap();
          assert!(conn.next_request().await.unwrap().is_none());
        });

        let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
          .await
          .unwrap();
        let mut tls = tls_client
          .connect(
            NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
            "localhost",
            offer,
          )
          .await
          .unwrap();
        tls
          .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          .await
          .unwrap();
        tls.flush().await.unwrap();
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200 OK\r\n"));
        srv.await.unwrap();
      }

      // Client offers `h2` alone -> refused during TLS handshake.
      let listener =
        <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();
      let opts = options.clone();
      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let err = ServerConnection::accept(tcp, &opts).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OtherVersion);
      });

      let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
        .await
        .unwrap();
      let res = tls_client
        .connect(
          NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
          "localhost",
          &[Version::H2],
        )
        .await;
      assert!(res.is_err());
      srv.await.unwrap();
    }

    // 4. Caller's `TlsServer` offers `h2` and the client takes it: without `h2`, `accept` fails
    //    with `ErrorKind::Protocol`; with `h2`, `accept` succeeds as `Version::H2`.
    {
      let (tls_client, tls_server) =
        build_configs(default_test_provider(), &[Version::H2, Version::Http11]);
      let options = ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
      let listener =
        <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
          .await
          .unwrap();
      let addr = listener.local_addr().unwrap();

      let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        #[cfg(not(feature = "h2"))]
        {
          use std::error::Error as _;
          let err = ServerConnection::accept(tcp, &options).await.unwrap_err();
          assert_eq!(err.kind(), ErrorKind::Protocol);
          let source = err.source().expect("must carry a source error").to_string();
          assert!(
            source.contains("HTTP/1.1") && source.contains("alone"),
            "unexpected source message: {source}"
          );
        }
        #[cfg(feature = "h2")]
        {
          let conn = ServerConnection::accept(tcp, &options).await.unwrap();
          assert_eq!(conn.version(), Version::H2);
          assert_eq!(conn.info().version(), Some(Version::H2));
        }
      });

      let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
        .await
        .unwrap();
      let _ = tls_client
        .connect(
          NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
          "localhost",
          &[Version::H2],
        )
        .await;
      srv.await.unwrap();
    }
  }

  #[tokio::test]
  async fn a_dropped_serve_leaves_nothing() {
    struct DropGuard(Arc<AtomicUsize>);
    impl Drop for DropGuard {
      fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
      }
    }

    let (tls_client, tls_server) = shared::build_tls_pair(default_test_provider());
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let entered = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let entered_h = Arc::clone(&entered);
    let dropped_h = Arc::clone(&dropped);

    let options =
      ServeOptions::new(ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap());

    let handler = move |exchange: Exchange| {
      let entered = Arc::clone(&entered_h);
      let dropped = Arc::clone(&dropped_h);
      async move {
        let _guard = DropGuard(dropped);
        let _exchange = exchange;
        entered.fetch_add(1, Ordering::SeqCst);
        pending::<()>().await;
      }
    };

    // Drive `serve` inside a boxable future we can drop explicitly on this task.
    let serve_fut = serve::<TokioNet, _, _, _>(listener, options, handler, pending::<()>());
    let mut serve_task = Some(tokio::spawn(serve_fut));

    // Open 3 TLS connections that enter the handler and stay at work.
    let mut tls_clients = Vec::with_capacity(3);
    for _ in 0..3 {
      let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
        .await
        .unwrap();
      let mut tls = tls_client
        .connect(
          NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
          "localhost",
          &[Version::Http11],
        )
        .await
        .unwrap();
      tls
        .write_all(b"GET /work HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
      tls.flush().await.unwrap();
      tls_clients.push(tls);
    }

    // Wait until all 3 handlers are actively running.
    tokio::time::timeout(Duration::from_secs(5), async {
      while entered.load(Ordering::SeqCst) < 3 {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .expect("three handlers should enter");

    // Open a 4th connection that stays inside its TLS handshake (half a ClientHello).
    let mut handshake_client = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    handshake_client
      .write_all(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c])
      .await
      .unwrap();
    handshake_client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Abort/drop the `serve` future!
    if let Some(handle) = serve_task.take() {
      handle.abort();
      let _ = handle.await;
    }

    // All 3 handlers must be dropped promptly.
    tokio::time::timeout(Duration::from_secs(5), async {
      while dropped.load(Ordering::SeqCst) < 3 {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .expect("all three handlers must be dropped when serve is dropped");

    // All 3 TLS sockets and the 1 handshaking socket must close promptly.
    for mut tls in tls_clients {
      let mut buf = [0u8; 64];
      let res = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
        .await
        .expect("TLS client socket must close when serve is dropped");
      assert!(
        matches!(res, Ok(0) | Err(_)),
        "expected closed socket, got {res:?}"
      );
    }
    let mut buf = [0u8; 64];
    let hs_res = tokio::time::timeout(Duration::from_secs(5), handshake_client.read(&mut buf))
      .await
      .expect("handshaking socket must close when serve is dropped");
    assert!(
      matches!(hs_res, Ok(0) | Err(_)),
      "expected closed handshaking socket, got {hs_res:?}"
    );

    // And a later connection must be refused because the listener was closed.
    assert!(
      tokio::net::TcpStream::connect(addr).await.is_err(),
      "a later connection must be refused after serve is dropped"
    );
  }

  #[tokio::test]
  async fn an_upgrade_is_a_stream() {
    fn assert_duplex<T: fulmar_net::Duplex>(_: &T) {}

    let (tls_client, tls_server) = shared::build_tls_pair(default_test_provider());
    let options = ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let exchange = conn.next_request().await.unwrap().unwrap();
      assert_eq!(exchange.request().head().protocol(), Some("echo"));
      let (_req, responder) = exchange.into_parts();

      let switch_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
        .with_field("upgrade", "echo")
        .unwrap()
        .map_body(|_| ());
      let mut upgraded: Upgraded = responder.upgrade(switch_resp).await.unwrap();
      assert_duplex(&upgraded);
      assert!(upgraded.info().tls().is_some());

      let mut buf = [0u8; 1024];
      loop {
        let n = upgraded.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        upgraded.write_all(&buf[..n]).await.unwrap();
        upgraded.flush().await.unwrap();
      }
      upgraded.close().await.unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    let tls = tls_client
      .connect(
        NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
        "localhost",
        &[Version::Http11],
      )
      .await
      .unwrap();
    let client_conn = H1ClientConnection::<TokioNet>::new(tls, &H1ClientOptions::new());
    let req = Request::get("https://localhost/echo")
      .unwrap()
      .with_upgrade("echo")
      .unwrap();
    let Switch::Switched(head, mut client_up) = client_conn.upgrade(req).await.unwrap() else {
      panic!("expected 101 Switching Protocols");
    };
    assert_eq!(head.status(), StatusCode::SWITCHING_PROTOCOLS);

    for msg in [b"hello-over-101".as_slice(), b"second-frame-over-tls"] {
      client_up.write_all(msg).await.unwrap();
      client_up.flush().await.unwrap();
      let mut echoed = vec![0u8; msg.len()];
      client_up.read_exact(&mut echoed).await.unwrap();
      assert_eq!(echoed, msg);
    }
    client_up.close().await.unwrap();
    let mut tail = [0u8; 16];
    assert_eq!(client_up.read(&mut tail).await.unwrap(), 0);

    srv.await.unwrap();
  }

  #[tokio::test]
  async fn what_info_says() {
    let provider = Arc::new(default_test_provider());

    // Build a server CA + leaf for `localhost`, and a client CA + client leaf for mTLS.
    let mut server_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    server_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    server_ca_params
      .distinguished_name
      .push(DnType::CommonName, "info-server-ca");
    let server_ca =
      CertifiedIssuer::self_signed(server_ca_params, KeyPair::generate().unwrap()).unwrap();

    let server_leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
    let server_leaf_key = KeyPair::generate().unwrap();
    let server_leaf_cert: CertificateDer<'static> = server_leaf_params
      .signed_by(&server_leaf_key, &server_ca)
      .unwrap()
      .into();
    let server_identity = Arc::new(Identity::from_cert_chain(vec![server_leaf_cert]).unwrap());

    let mut client_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    client_ca_params
      .distinguished_name
      .push(DnType::CommonName, "info-client-ca");
    let client_ca =
      CertifiedIssuer::self_signed(client_ca_params, KeyPair::generate().unwrap()).unwrap();

    let client_leaf_params = CertificateParams::new(["client.example".to_owned()]).unwrap();
    let client_leaf_key = KeyPair::generate().unwrap();
    let client_leaf_cert: CertificateDer<'static> = client_leaf_params
      .signed_by(&client_leaf_key, &client_ca)
      .unwrap()
      .into();
    let expected_client_der = client_leaf_cert.as_ref().to_vec();
    let client_identity = Arc::new(Identity::from_cert_chain(vec![client_leaf_cert]).unwrap());

    let mut server_roots = RootCertStore::empty();
    server_roots.add(server_ca.der().clone()).unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_ca.der().clone()).unwrap();

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots), &provider)
      .build()
      .unwrap();
    let server_cfg =
      ServerConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_client_cert_verifier(Arc::new(client_verifier))
        .with_single_cert(server_identity, PrivateKeyDer::from(server_leaf_key))
        .unwrap();
    let client_cfg = ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_root_certificates(server_roots)
      .with_client_auth_cert(client_identity, PrivateKeyDer::from(client_leaf_key))
      .unwrap();

    let tls_server = TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap();
    let tls_client = TlsClient::from_config(Arc::new(client_cfg));

    let options = ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (peer_tx, peer_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let expected_peer = peer_rx.await.unwrap();

      assert_eq!(conn.version(), Version::Http11);
      assert_eq!(conn.info().peer(), Some(expected_peer));
      assert_eq!(conn.info().local(), Some(server_addr));
      assert_eq!(conn.info().version(), Some(Version::Http11));

      let tls = conn.info().tls().expect("TLS info must be present");
      assert_eq!(tls.version(), TlsVersion::Tls13);
      assert_eq!(tls.server_name(), Some("localhost"));
      assert_eq!(tls.peer_certificates().len(), 1);
      assert_eq!(
        &tls.peer_certificates()[0][..],
        expected_client_der.as_slice()
      );

      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.info().peer(), Some(expected_peer));
      assert_eq!(ex.info().tls().unwrap().server_name(), Some("localhost"));
      assert_eq!(
        &ex.info().tls().unwrap().peer_certificates()[0][..],
        expected_client_der.as_slice()
      );
      let (_req, resp) = ex.into_parts();
      resp
        .respond(Response::new(StatusCode::OK).with_body("verified"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(server_addr)
      .await
      .unwrap();
    let client_local = tcp.local_addr().unwrap();
    let _ = peer_tx.send(client_local);

    let mut tls = tls_client
      .connect(
        NetStream::plain(tcp, ConnectInfo::new(Some(server_addr))),
        "localhost",
        &[Version::Http11],
      )
      .await
      .unwrap();
    tls
      .write_all(b"GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    tls.flush().await.unwrap();
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200 OK\r\n"));

    srv.await.unwrap();
  }

  #[tokio::test]
  async fn tls_reset_mid_response_ends_next_request_promptly() {
    let (tls_client, tls_server) = shared::build_tls_pair(default_test_provider());
    let options = ServerOptions::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let exchange = conn.next_request().await.unwrap().unwrap();
      let (_req, responder) = exchange.into_parts();
      let res = responder
        .respond(Response::new(StatusCode::OK).with_body(vec![b'x'; 8 * 1024 * 1024]))
        .await;
      assert!(
        res.is_err(),
        "8 MB response over reset TLS socket must fail"
      );
      let next = tokio::time::timeout(Duration::from_secs(1), conn.next_request())
        .await
        .expect("next_request must not hang after TLS write failure");
      assert!(next.is_err(), "next_request must report the write failure");
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    let mut tls = tls_client
      .connect(
        NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
        "localhost",
        &[Version::Http11],
      )
      .await
      .unwrap();
    tls
      .write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
      .await
      .unwrap();
    tls.flush().await.unwrap();

    let mut head_buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head_buf.windows(4).any(|w| w == b"\r\n\r\n") {
      let n = tls.read(&mut chunk).await.unwrap();
      assert!(n > 0, "expected response head before EOF");
      head_buf.extend_from_slice(&chunk[..n]);
    }
    assert!(String::from_utf8_lossy(&head_buf).starts_with("HTTP/1.1 200 OK\r\n"));
    tls.abort();
    drop(tls);

    srv.await.unwrap();
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h1_exchange_limits_inform_peer_closed_request_mut_and_unanswered_drop() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, ErrorKind, Fields, Limit, Limits, Phase, Response, ServerConnection,
    ServerOptions, StatusCode, Timeouts, Wait,
  };
  use std::{net::SocketAddr, time::Duration};
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::timeout,
  };

  type TokioNet = agnostic_net::tokio::Net;

  // 1. Exchange::set_max_body, Exchange::set_limit_for (including Wait::ResponseHead no-op),
  //    and Exchange::request_mut().
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_limits(Limits::server().with_max_body_bytes(Some(8)))
      .with_timeouts(Timeouts::server().with_body(Some(Duration::from_secs(30))));

    let srv = tokio::spawn(async move {
      // (a) Tighten below default (4 vs 5 bytes) + Wait::ResponseHead no-op.
      {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
        let mut ex = conn.next_request().await.unwrap().unwrap();
        ex.set_max_body(Some(4));
        ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
        let err = loop {
          match ex.request_mut().body_mut().data().await {
            Some(Ok(_)) => {}
            Some(Err(err)) => break err,
            None => panic!("5-byte body must exceed set_max_body(Some(4))"),
          }
        };
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
        let (_req, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
          .await;
      }

      // (b) Raise/disable above default (None vs 32 bytes) and read via request_mut().
      {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
        let mut ex = conn.next_request().await.unwrap().unwrap();
        ex.set_max_body(None);
        ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
        let mut body = Vec::new();
        while let Some(chunk) = ex.request_mut().body_mut().data().await {
          body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body.len(), 32);
        let (_req, resp) = ex.into_parts();
        resp
          .respond(Response::new(StatusCode::OK).with_body(format!("raised:{}", body.len())))
          .await
          .unwrap();
      }

      // (c) Per-exchange Wait::Body timeout shorter than connection default (60 ms vs 30 s).
      {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
        let mut ex = conn.next_request().await.unwrap().unwrap();
        ex.set_limit_for(Wait::Body, Some(Duration::from_millis(60)));
        let mut saw_first = false;
        let err = loop {
          match ex.request_mut().body_mut().data().await {
            Some(Ok(chunk)) => {
              if !chunk.is_empty() {
                saw_first = true;
              }
            }
            Some(Err(err)) => break err,
            None => panic!("stalled body must time out"),
          }
        };
        assert!(saw_first);
        assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
      }
    });

    // Client (a): 5 bytes rejected under set_max_body(Some(4)).
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(
      b"POST /tighten HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await
    .unwrap();
    let mut out1 = Vec::new();
    c1.read_to_end(&mut out1).await.unwrap();
    assert!(
      String::from_utf8_lossy(&out1).starts_with("HTTP/1.1 413 "),
      "unexpected response: {:?}",
      String::from_utf8_lossy(&out1)
    );

    // Client (b): 32 bytes accepted under set_max_body(None).
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let payload = vec![b'b'; 32];
    c2.write_all(
      b"POST /raise HTTP/1.1\r\nHost: localhost\r\nContent-Length: 32\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    c2.write_all(&payload).await.unwrap();
    let mut out2 = Vec::new();
    c2.read_to_end(&mut out2).await.unwrap();
    let text2 = String::from_utf8_lossy(&out2);
    assert!(text2.starts_with("HTTP/1.1 200 OK\r\n"), "{text2:?}");
    assert!(text2.ends_with("\r\n\r\nraised:32"), "{text2:?}");

    // Client (c): sends 2 of 6 bytes (within connection max_body 8) then holds open so Wait::Body fires at 60 ms.
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    c3.write_all(b"POST /stall HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nhi")
      .await
      .unwrap();
    timeout(Duration::from_secs(3), srv)
      .await
      .expect("server must finish promptly after 60 ms body timeout")
      .unwrap();
    drop(c3);
  }

  // 2. Responder::inform (103 on HTTP/1.1, rejects 100/101/200, enforces max_interim, no-op on HTTP/1.0).
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_limits(Limits::server().with_max_interim(1));

    let srv = tokio::spawn(async move {
      let mut hints = Fields::new();
      hints.append("link", "</a.css>; rel=preload").unwrap();

      // (a) HTTP/1.1
      {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_req, mut resp) = ex.into_parts();

        for bad in [
          StatusCode::CONTINUE,
          StatusCode::SWITCHING_PROTOCOLS,
          StatusCode::OK,
        ] {
          let err = resp.inform(bad, &hints).await.unwrap_err();
          assert_eq!(err.kind(), ErrorKind::InvalidMessage, "status {bad}");
        }
        resp
          .inform(StatusCode::EARLY_HINTS, &hints)
          .await
          .expect("first 103 must succeed");
        let err = resp
          .inform(StatusCode::EARLY_HINTS, &hints)
          .await
          .expect_err("second 103 exceeds max_interim(1)");
        assert_eq!(err.kind(), ErrorKind::InvalidMessage);
        resp
          .respond(Response::new(StatusCode::OK).with_body("after-inform"))
          .await
          .unwrap();
      }

      // (b) HTTP/1.0: inform is a silent no-op returning Ok(()).
      {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_req, mut resp) = ex.into_parts();
        resp
          .inform(StatusCode::EARLY_HINTS, &hints)
          .await
          .expect("HTTP/1.0 inform must return Ok(())");
        resp
          .respond(Response::new(StatusCode::OK).with_body("v10"))
          .await
          .unwrap();
      }
    });

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(b"GET /inform HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    let mut out1 = Vec::new();
    c1.read_to_end(&mut out1).await.unwrap();
    let text1 = String::from_utf8_lossy(&out1);
    assert!(
      text1.starts_with("HTTP/1.1 103 "),
      "expected 103 interim head, got: {text1:?}"
    );
    assert!(
      text1
        .to_ascii_lowercase()
        .contains("link: </a.css>; rel=preload")
    );
    assert!(text1.contains("\r\n\r\nHTTP/1.1 200 OK\r\n"));
    assert!(text1.ends_with("\r\n\r\nafter-inform"));

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(b"GET /v10 HTTP/1.0\r\n\r\n").await.unwrap();
    let mut out2 = Vec::new();
    c2.read_to_end(&mut out2).await.unwrap();
    let text2 = String::from_utf8_lossy(&out2);
    assert!(
      !text2.contains("103"),
      "HTTP/1.0 client must receive no 103 bytes: {text2:?}"
    );
    assert!(text2.starts_with("HTTP/1."), "{text2:?}");
    assert!(text2.contains("200 OK\r\n"), "{text2:?}");
    assert!(text2.ends_with("\r\n\r\nv10"), "{text2:?}");

    srv.await.unwrap();
  }

  // 3. Responder::peer_closed resolves on client write-close.
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let srv = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, mut resp) = ex.into_parts();

      assert!(
        timeout(Duration::from_millis(30), resp.peer_closed())
          .await
          .is_err(),
        "peer_closed must remain pending while client is open"
      );
      let _ = ready_tx.send(());
      timeout(Duration::from_secs(3), resp.peer_closed())
        .await
        .expect("peer_closed must resolve when client closes its write side");
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
      .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
      .await
      .unwrap();
    ready_rx.await.unwrap();
    client.shutdown().await.unwrap();
    srv.await.unwrap();
  }

  // 4. Unanswered Exchange drop and unanswered Responder drop send 500 and close HTTP/1.1.
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

    for drop_exchange in [true, false] {
      let opts = options.clone();
      let connect_fut = TcpStream::connect(addr);
      let accept_fut = listener.accept();
      let (client_res, accept_res) = tokio::join!(connect_fut, accept_fut);
      let mut client = client_res.unwrap();
      let (server_tcp, _) = accept_res.unwrap();

      let srv = tokio::spawn(async move {
        let mut conn = ServerConnection::accept(server_tcp, &opts).await.unwrap();
        let ex = conn.next_request().await.unwrap().unwrap();
        if drop_exchange {
          drop(ex);
        } else {
          let (_req, resp) = ex.into_parts();
          drop(resp);
        }
        assert!(
          conn.next_request().await.unwrap().is_none(),
          "HTTP/1.1 connection must close after unanswered 500"
        );
      });

      client
        .write_all(b"GET /unanswered HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
      let mut raw = Vec::new();
      timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .expect("client must observe 500 + EOF")
        .unwrap();
      let text = String::from_utf8_lossy(&raw);
      assert!(
        text.starts_with("HTTP/1.1 500 "),
        "drop_exchange={drop_exchange}: expected 500, got {text:?}"
      );
      srv.await.unwrap();
    }
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_upgraded_connection_frees_slot_and_escapes_drain_and_drop() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Exchange, Response, ServeOptions, ServerOptions, StatusCode, serve,
  };
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use std::{net::SocketAddr, time::Duration};
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
  };

  type TokioNet = agnostic_net::tokio::Net;

  async fn read_http_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
      let n = stream.read(&mut byte).await.unwrap();
      assert!(n > 0, "EOF before end of response head");
      buf.push(byte[0]);
      assert!(buf.len() <= 16 * 1024);
    }
    String::from_utf8(buf).unwrap()
  }

  // Part 1: Upgraded connection frees max_connections(1) slot and escapes drain on stop.
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let srv = tokio::spawn(serve::<TokioNet, _, _, _>(
      listener,
      serve_opts,
      |exchange: Exchange<TokioNet>| async move {
        let (req, resp) = exchange.into_parts();
        if req.head().path() == "/up" {
          let mut upgraded = resp
            .upgrade(Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ()))
            .await
            .unwrap();
          tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
              match upgraded.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                  if upgraded.write_all(&buf[..n]).await.is_err() || upgraded.flush().await.is_err()
                  {
                    break;
                  }
                }
              }
            }
          });
        } else {
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("regular"))
            .await;
        }
      },
      async move {
        let _ = stop_rx.await;
      },
    ));

    // Client 1 upgrades and stays connected.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(
      b"GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .unwrap();
    let head1 = timeout(Duration::from_secs(3), read_http_head(&mut c1))
      .await
      .expect("101 head");
    assert!(head1.starts_with("HTTP/1.1 101 "), "{head1:?}");
    c1.write_all(b"ping1").await.unwrap();
    let mut echo = [0u8; 5];
    timeout(Duration::from_secs(3), c1.read_exact(&mut echo))
      .await
      .expect("echo ping1")
      .unwrap();
    assert_eq!(&echo, b"ping1");

    // While Client 1's upgraded stream is still open, Client 2 must be admitted under max_connections(1).
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(b"GET /regular HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    let mut out2 = Vec::new();
    timeout(Duration::from_secs(3), c2.read_to_end(&mut out2))
      .await
      .expect("second connection must not be blocked by upgraded connection's slot")
      .unwrap();
    let text2 = String::from_utf8_lossy(&out2);
    assert!(text2.starts_with("HTTP/1.1 200 OK\r\n"), "{text2:?}");
    assert!(text2.ends_with("\r\n\r\nregular"), "{text2:?}");

    // Trigger stop: serve must return 0 immediately while Client 1's upgraded stream keeps echoing.
    let _ = stop_tx.send(());
    let remaining = timeout(Duration::from_secs(3), srv)
      .await
      .expect("serve must finish immediately without waiting on upgraded stream")
      .unwrap();
    assert_eq!(remaining, 0);

    c1.write_all(b"ping2").await.unwrap();
    timeout(Duration::from_secs(3), c1.read_exact(&mut echo))
      .await
      .expect("upgraded stream must survive serve drain/exit")
      .unwrap();
    assert_eq!(&echo, b"ping2");
    drop(c1);
  }

  // Part 2: Dropping the serve future leaves detached upgraded streams alive.
  {
    let listener =
      <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let (upgraded_tx, upgraded_rx) = oneshot::channel::<()>();
    let upgraded_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(upgraded_tx)));

    let serve_fut = serve::<TokioNet, _, _, _>(
      listener,
      ServeOptions::new(server_opts),
      move |exchange: Exchange<TokioNet>| {
        let upgraded_tx = std::sync::Arc::clone(&upgraded_tx);
        async move {
          let (_req, resp) = exchange.into_parts();
          let mut upgraded = resp
            .upgrade(Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ()))
            .await
            .unwrap();
          tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
              match upgraded.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                  if upgraded.write_all(&buf[..n]).await.is_err() || upgraded.flush().await.is_err()
                  {
                    break;
                  }
                }
              }
            }
          });
          if let Some(tx) = upgraded_tx.lock().unwrap().take() {
            let _ = tx.send(());
          }
        }
      },
      std::future::pending::<()>(),
    );

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
      .write_all(
        b"GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
      )
      .await
      .unwrap();

    // Drive `serve_fut` until the handler has spawned the detached upgraded task and returned,
    // then drop `serve_fut` directly.
    let mut serve_fut = Box::pin(serve_fut);
    tokio::select! {
      _ = &mut serve_fut => panic!("serve must not end while stop is pending"),
      res = upgraded_rx => res.unwrap(),
    }
    drop(serve_fut);

    let head = timeout(Duration::from_secs(3), read_http_head(&mut client))
      .await
      .expect("101 head");
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    client.write_all(b"after-drop").await.unwrap();
    let mut echo = [0u8; 10];
    timeout(Duration::from_secs(3), client.read_exact(&mut echo))
      .await
      .expect("detached upgraded stream must keep running after serve is dropped")
      .unwrap();
    assert_eq!(&echo, b"after-drop");
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_forced_end_closes_h1_socket_when_writer_escaped_to_channel() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, BodyLength, Bytes, ErrorKind, Exchange, Response, ServeOptions, ServerOptions,
    StatusCode, Timeouts, serve,
  };
  use std::{net::SocketAddr, time::Duration};
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
  };

  type TokioNet = agnostic_net::tokio::Net;

  async fn read_http_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
      let n = stream.read(&mut byte).await.unwrap();
      assert!(n > 0, "EOF before end of response head");
      buf.push(byte[0]);
      assert!(buf.len() <= 16 * 1024);
    }
    String::from_utf8(buf).unwrap()
  }

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let server_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
  let serve_opts = ServeOptions::new(server_opts);

  let (writer_tx, writer_rx) = oneshot::channel();
  let writer_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(writer_tx)));
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let srv = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    serve_opts,
    move |exchange: Exchange<TokioNet>| {
      let writer_tx = std::sync::Arc::clone(&writer_tx);
      async move {
        let (req, resp) = exchange.into_parts();
        drop(req);
        let writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        if let Some(tx) = writer_tx.lock().unwrap().take() {
          let _ = tx.send(writer);
        }
        std::future::pending::<()>().await;
      }
    },
    async move {
      let _ = stop_rx.await;
    },
  ));

  let mut client = TcpStream::connect(addr).await.unwrap();
  client
    .write_all(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let head = timeout(Duration::from_secs(3), read_http_head(&mut client))
    .await
    .expect("200 head");
  assert!(head.starts_with("HTTP/1.1 200 "), "{head:?}");

  // Keep the escaped BodyWriter alive outside the handler across forced shutdown.
  let mut escaped_writer = timeout(Duration::from_secs(3), writer_rx)
    .await
    .expect("escaped writer")
    .unwrap();

  let _ = stop_tx.send(());
  let cut = timeout(Duration::from_secs(3), srv)
    .await
    .expect("serve must return promptly with zero drain")
    .unwrap();
  assert_eq!(cut, 1);

  // While escaped_writer is still held, the peer must see stream end immediately.
  let mut buf = [0u8; 64];
  let peer_read = timeout(Duration::from_secs(3), client.read(&mut buf))
    .await
    .expect("peer must see end of stream after serve returns");
  match peer_read {
    Ok(0) | Err(_) => {}
    Ok(n) => panic!("unexpected bytes after forced end: {:?}", &buf[..n]),
  }

  let send_err = escaped_writer
    .send(Bytes::copy_from_slice(b"after-over"))
    .await
    .expect_err("escaped writer must fail with Closed");
  assert_eq!(send_err.kind(), ErrorKind::Closed);
  drop(escaped_writer);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_panicking_handler_with_escaped_writer_closes_socket_before_freeing_place() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, BodyLength, Bytes, ErrorKind, Exchange, Response, ServeOptions, ServerOptions,
    StatusCode, serve,
  };
  use std::{net::SocketAddr, time::Duration};
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
  };

  type TokioNet = agnostic_net::tokio::Net;

  async fn read_http_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
      let n = stream.read(&mut byte).await.unwrap();
      assert!(n > 0, "EOF before end of response head");
      buf.push(byte[0]);
      assert!(buf.len() <= 16 * 1024);
    }
    String::from_utf8(buf).unwrap()
  }

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let server_opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);

  let (writer_tx, writer_rx) = oneshot::channel();
  let writer_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(writer_tx)));
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let srv = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    serve_opts,
    move |exchange: Exchange<TokioNet>| {
      let writer_tx = std::sync::Arc::clone(&writer_tx);
      async move {
        let (req, resp) = exchange.into_parts();
        if req.head().path() == "/panic" {
          drop(req);
          let writer = resp
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          if let Some(tx) = writer_tx.lock().unwrap().take() {
            let _ = tx.send(writer);
          }
          panic!("injected handler panic with escaped writer");
        }
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("second-ok"))
          .await;
      }
    },
    async move {
      let _ = stop_rx.await;
    },
  ));

  let mut c1 = TcpStream::connect(addr).await.unwrap();
  c1.write_all(b"GET /panic HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let head1 = timeout(Duration::from_secs(3), read_http_head(&mut c1))
    .await
    .expect("first 200 head");
  assert!(head1.starts_with("HTTP/1.1 200 "), "{head1:?}");

  // Keep the escaped BodyWriter alive while the server stays in Phase::Running.
  let mut escaped_writer = timeout(Duration::from_secs(3), writer_rx)
    .await
    .expect("escaped writer")
    .unwrap();

  // Client 2 can only be served once the single max_connections(1) place has been freed,
  // which must happen strictly behind closing c1's socket.
  let mut c2 = TcpStream::connect(addr).await.unwrap();
  c2.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  let mut c2_resp = Vec::new();
  timeout(Duration::from_secs(3), c2.read_to_end(&mut c2_resp))
    .await
    .expect("second client must be served once place frees")
    .unwrap();
  let c2_text = String::from_utf8(c2_resp).unwrap();
  assert!(c2_text.contains("second-ok"), "got: {c2_text:?}");

  // While escaped_writer is still held, c1 must already see stream end and writes must fail Closed.
  let mut buf = [0u8; 64];
  let peer_read = timeout(Duration::from_secs(3), c1.read(&mut buf))
    .await
    .expect("panicked handler's peer must see end of stream");
  match peer_read {
    Ok(0) | Err(_) => {}
    Ok(n) => panic!("unexpected bytes on panicked connection: {:?}", &buf[..n]),
  }

  let send_err = escaped_writer
    .send(Bytes::copy_from_slice(b"after-panic"))
    .await
    .expect_err("escaped writer must fail with Closed after handler panic");
  assert_eq!(send_err.kind(), ErrorKind::Closed);
  drop(escaped_writer);

  let _ = stop_tx.send(());
  assert_eq!(
    timeout(Duration::from_secs(3), srv)
      .await
      .expect("clean stop")
      .unwrap(),
    0
  );
}
