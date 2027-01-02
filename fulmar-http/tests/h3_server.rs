#![cfg(all(feature = "h3", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]

//! End-to-end three-version (`HTTP/1.1`, `HTTP/2`, `HTTP/3`) server integration tests for
//! `fulmar-http` over live loopback sockets on both `tokio` and `smol`.

#[cfg(any(feature = "tokio", feature = "smol"))]
mod shared {
  use agnostic_lite::RuntimeLite as _;
  use agnostic_net::{Net, TcpListener as _, TcpStream as _};
  use fulmar_h1::{
    ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions, Switch as H1Switch,
  };
  use fulmar_h2::{
    ClientConnection as H2ClientConnection, Options as H2Options, Switch as H2Switch,
  };
  use fulmar_h3::{
    ClientConnection as H3ClientConnection, ClientOptions as H3ClientOptions, Connecting, H3,
    Limits as H3Limits, ServerEndpoint, ServerOptions as H3ServerOptions, Switch as H3Switch, Udp,
    engine::ClientConfig as H3ClientConfig,
  };
  use fulmar_http::{
    AcceptorOptions, BodyLength, Bytes, ClientHandle, ClientOptions, ConnectInfo, DialOptions,
    Error, Exchange, Limits, Method, Origin, Request, Response, ServeOptions, ServerConnection,
    ServerOptions, StatusCode, Timeouts, TlsClient, TlsServer, Upgraded, Version, serve_with_http3,
  };
  use fulmar_net::{ClientPool, Lease, NetStream};
  use fulmar_proto::pool::{PoolLimits, Want};
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::{
    collections::HashSet,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Poll, Waker},
    time::{Duration, Instant},
  };

  pub type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
  pub type H3CheckoutFut<'a> =
    Pin<Box<dyn Future<Output = Result<H3ClientConnection, Error>> + Send + 'a>>;

  pub trait TestRt: Send + Sync + 'static {
    type Net: Net;
    type Udp: Udp;

    fn spawn_detached(fut: BoxFuture);

    fn make_h3_pool(
      dial: DialOptions,
      options: H3ClientOptions,
    ) -> ClientPool<<Self::Net as Net>::Runtime, H3<Self::Udp>>;

    fn checkout_h3<'a>(
      pool: &'a ClientPool<<Self::Net as Net>::Runtime, H3<Self::Udp>>,
      origin: &Origin,
    ) -> H3CheckoutFut<'a>;
  }

  #[cfg(feature = "tokio")]
  pub enum TokioRt {}

  #[cfg(feature = "tokio")]
  impl TestRt for TokioRt {
    type Net = agnostic_net::tokio::Net;
    type Udp = fulmar_h3::tokio::TokioUdp;

    fn spawn_detached(fut: BoxFuture) {
      tokio::spawn(fut);
    }

    fn make_h3_pool(
      dial: DialOptions,
      options: H3ClientOptions,
    ) -> ClientPool<agnostic_lite::tokio::TokioRuntime, H3<Self::Udp>> {
      let proto = H3::<Self::Udp>::new(dial, options).unwrap();
      ClientPool::new(proto, PoolLimits::default(), &Timeouts::client())
    }

    fn checkout_h3<'a>(
      pool: &'a ClientPool<agnostic_lite::tokio::TokioRuntime, H3<Self::Udp>>,
      origin: &Origin,
    ) -> H3CheckoutFut<'a> {
      let origin = origin.clone();
      Box::pin(async move {
        match pool.checkout(&origin, Want::new()).await? {
          Lease::Shared { connection, .. } => Ok(connection),
          Lease::Exclusive { connection, .. } => match connection {},
        }
      })
    }
  }

  #[cfg(feature = "smol")]
  pub enum SmolRt {}

  #[cfg(feature = "smol")]
  impl TestRt for SmolRt {
    type Net = agnostic_net::smol::Net;
    type Udp = fulmar_h3::smol::SmolUdp;

    fn spawn_detached(fut: BoxFuture) {
      smol::spawn(fut).detach();
    }

    fn make_h3_pool(
      dial: DialOptions,
      options: H3ClientOptions,
    ) -> ClientPool<agnostic_lite::smol::SmolRuntime, H3<Self::Udp>> {
      let proto = H3::<Self::Udp>::new(dial, options).unwrap();
      ClientPool::new(proto, PoolLimits::default(), &Timeouts::client())
    }

    fn checkout_h3<'a>(
      pool: &'a ClientPool<agnostic_lite::smol::SmolRuntime, H3<Self::Udp>>,
      origin: &Origin,
    ) -> H3CheckoutFut<'a> {
      let origin = origin.clone();
      Box::pin(async move {
        match pool.checkout(&origin, Want::new()).await? {
          Lease::Shared { connection, .. } => Ok(connection),
          Lease::Exclusive { connection, .. } => match connection {},
        }
      })
    }
  }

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

    pub fn is_triggered(&self) -> bool {
      self.inner.lock().unwrap().0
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

  struct TriggerOnDrop(StopSignal);

  impl Drop for TriggerOnDrop {
    fn drop(&mut self) {
      self.0.trigger();
    }
  }

  struct DropCounter(Arc<AtomicUsize>);

  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  struct TlsBundle {
    client: TlsClient,
    server: TlsServer,
    quic_client: Arc<ClientConfig>,
    quic_server: Arc<ServerConfig>,
  }

  fn build_tls_bundle(server_versions: &[Version]) -> TlsBundle {
    #[cfg(feature = "tls-aws-lc-rs")]
    let provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    let provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar-http-h3-server-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let leaf_params = CertificateParams::new([
      "localhost".to_owned(),
      "127.0.0.1".to_owned(),
      "127.0.0.2".to_owned(),
    ])
    .unwrap();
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

    let quic_server = Arc::new(fulmar_tls::quic_server_config(&server_cfg));
    let client = TlsClient::from_config(Arc::new(client_cfg));
    let quic_client = Arc::clone(client.quic_config());
    let server = TlsServer::from_config(server_cfg, server_versions).unwrap();

    TlsBundle {
      client,
      server,
      quic_client,
      quic_server,
    }
  }

  fn spawn_h3_endpoint<R: TestRt>(
    options: H3ServerOptions,
  ) -> (ServerEndpoint, SocketAddr, StopSignal) {
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = udp.local_addr().unwrap();
    let (endpoint, drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], options).unwrap();
    let done = StopSignal::new();
    let remaining = Arc::new(AtomicUsize::new(drivers.len()));
    for driver in drivers {
      let done = done.clone();
      let remaining = Arc::clone(&remaining);
      R::spawn_detached(Box::pin(async move {
        driver.await;
        if remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
          done.trigger();
        }
      }));
    }
    (endpoint, addr, done)
  }

  async fn connect_h3_raw<R: TestRt>(
    addr: SocketAddr,
    config: Arc<H3ClientConfig>,
  ) -> Result<H3ClientConnection, Error> {
    let (conn, driver) = Connecting::<R::Udp>::new(addr, "localhost", config).await?;
    R::spawn_detached(Box::pin(async move {
      let _ = driver.await;
    }));
    Ok(conn)
  }

  async fn wait_until<R: TestRt>(
    timeout: Duration,
    mut pred: impl FnMut() -> bool,
    desc: &'static str,
  ) {
    let deadline = Instant::now() + timeout;
    while !pred() {
      assert!(Instant::now() < deadline, "timed out waiting for {desc}");
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
    }
  }

  /// `one_program_three_versions`: runs ONE handler under Spawned, `drive_with`, and
  /// `serve_with_http3` across HTTP/1.1, HTTP/2, and HTTP/3 doors (body in both directions,
  /// `Expect: 100-continue`, body too long -> 413, dropped handler -> 500, and panicking handler).
  pub async fn run_one_program_three_versions<R: TestRt>() {
    async fn app_handler<N: Net>(exchange: Exchange<N>) {
      let (req, resp) = exchange.into_parts();
      match req.head().path() {
        "/drop" => drop(resp),
        "/panic" => panic!("deliberate handler panic"),
        _ => match req.into_body().collect(4096).await {
          Ok(body) => {
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body(body))
              .await;
          }
          Err(_) => drop(resp),
        },
      }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LoopKind {
      Spawned,
      DriveWith,
      Serve,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Door {
      Http11Tls,
      H2Tls,
      H3,
    }

    let max_body = Some(256u64);
    let common_limits = Limits::server().with_max_body_bytes(max_body);

    for loop_kind in [LoopKind::Spawned, LoopKind::DriveWith, LoopKind::Serve] {
      for door in [Door::Http11Tls, Door::H2Tls, Door::H3] {
        let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
        let listener =
          <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let tcp_addr = listener.local_addr().unwrap();

        let h3_limits = H3Limits::server().with_common(common_limits);
        let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server)).with_limits(h3_limits);
        let (mut endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
        let h3_handle = endpoint.handle();

        let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
          .unwrap()
          .with_limits(common_limits);

        let stop = StopSignal::new();
        let stop_srv = stop.clone();
        let done = StopSignal::new();
        let done_task = done.clone();

        match loop_kind {
          LoopKind::Serve => {
            R::spawn_detached(Box::pin(async move {
              let open = serve_with_http3::<R::Net, _, _, _>(
                listener,
                endpoint,
                ServeOptions::new(server_opts),
                app_handler::<R::Net>,
                stop_srv.wait(),
              )
              .await;
              assert_eq!(open, 0);
              done_task.trigger();
            }));
          }
          LoopKind::Spawned | LoopKind::DriveWith => {
            if door == Door::H3 {
              R::spawn_detached(Box::pin(async move {
                while let Some(raw) = endpoint.accept().await {
                  let mut conn = ServerConnection::<R::Net>::from(raw);
                  assert_eq!(conn.version(), Version::H3);
                  R::spawn_detached(Box::pin(async move {
                    while let Ok(Some(ex)) = conn.next_request().await {
                      match loop_kind {
                        LoopKind::Spawned => R::spawn_detached(Box::pin(app_handler::<R::Net>(ex))),
                        LoopKind::DriveWith => conn.drive_with(app_handler::<R::Net>(ex)).await,
                        LoopKind::Serve => unreachable!(),
                      }
                    }
                  }));
                }
                done_task.trigger();
              }));
            } else {
              R::spawn_detached(Box::pin(async move {
                drop(endpoint);
                let expected = if door == Door::H2Tls {
                  Version::H2
                } else {
                  Version::Http11
                };
                loop {
                  let accept_fut = std::pin::pin!(listener.accept());
                  let stop_fut = std::pin::pin!(stop_srv.wait());
                  let tcp = match futures_util::future::select(stop_fut, accept_fut).await {
                    futures_util::future::Either::Left(_) => break,
                    futures_util::future::Either::Right((Ok((tcp, _)), _)) => tcp,
                    futures_util::future::Either::Right((Err(_), _)) => break,
                  };
                  let opts = server_opts.clone();
                  R::spawn_detached(Box::pin(async move {
                    let Ok(mut conn) = ServerConnection::<R::Net>::accept(tcp, &opts).await else {
                      return;
                    };
                    assert_eq!(conn.version(), expected);
                    while let Ok(Some(ex)) = conn.next_request().await {
                      match loop_kind {
                        LoopKind::Spawned => R::spawn_detached(Box::pin(app_handler::<R::Net>(ex))),
                        LoopKind::DriveWith => conn.drive_with(app_handler::<R::Net>(ex)).await,
                        LoopKind::Serve => unreachable!(),
                      }
                    }
                  }));
                }
                done_task.trigger();
              }));
            }
          }
        }

        // Unified request sender across HTTP/1.1, HTTP/2, and pooled HTTP/3.
        let dial = DialOptions::new().with_tls(tls.client.clone());
        let tcp_client = if door != Door::H3 {
          let ver = if door == Door::H2Tls {
            Version::H2
          } else {
            Version::Http11
          };
          Some(
            ClientHandle::<R::Net>::new(
              ClientOptions::new()
                .with_versions(&[ver])
                .with_dial(dial.clone()),
            )
            .unwrap(),
          )
        } else {
          None
        };
        let h3_pool = if door == Door::H3 {
          Some(R::make_h3_pool(dial, H3ClientOptions::default()))
        } else {
          None
        };
        let base = if door == Door::H3 {
          format!("https://127.0.0.1:{}", udp_addr.port())
        } else {
          format!("https://127.0.0.1:{}", tcp_addr.port())
        };
        let h3_origin = Origin::parse(&base).unwrap();

        let send = |req: Request| {
          let tcp_client = tcp_client.clone();
          let h3_pool = h3_pool.as_ref();
          let h3_origin = h3_origin.clone();
          async move {
            if let Some(client) = tcp_client {
              client.send_request(req).await.map_err(Error::from)
            } else {
              let conn = R::checkout_h3(h3_pool.unwrap(), &h3_origin).await?;
              conn.send_request(req).await.map_err(Error::from)
            }
          }
        };

        // (a) Body in both directions.
        let msg = format!("echo-{loop_kind:?}-{door:?}");
        let resp = send(
          Request::post(&format!("{base}/echo"))
            .unwrap()
            .with_body(msg.clone()),
        )
        .await
        .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} echo failed: {err:?}"));
        assert_eq!(resp.status(), StatusCode::OK, "{loop_kind:?} {door:?} echo");
        assert_eq!(
          resp.into_body().collect(1024).await.unwrap(),
          msg.as_bytes()
        );

        // (b) `Expect: 100-continue`.
        let resp = send(
          Request::post(&format!("{base}/expect"))
            .unwrap()
            .with_expect_continue(true)
            .with_body("after-100"),
        )
        .await
        .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} 100 failed: {err:?}"));
        assert_eq!(resp.status(), StatusCode::OK, "{loop_kind:?} {door:?} 100");
        assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"after-100");

        // (c) Body that is too long -> 413 Content Too Large.
        let resp = send(
          Request::post(&format!("{base}/too-long"))
            .unwrap()
            .with_body(vec![b'x'; 1024]),
        )
        .await
        .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} too-long failed: {err:?}"));
        assert_eq!(
          resp.status(),
          StatusCode::CONTENT_TOO_LARGE,
          "{loop_kind:?} {door:?} too-long"
        );
        let _ = resp.into_body().collect(1024).await;

        // (d) Handler that drops responder without answering -> 500 Internal Server Error.
        let resp = send(
          Request::get(&format!("{base}/drop"))
            .unwrap()
            .with_retry(false),
        )
        .await
        .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} drop failed: {err:?}"));
        assert_eq!(
          resp.status(),
          StatusCode::INTERNAL_SERVER_ERROR,
          "{loop_kind:?} {door:?} drop"
        );
        let _ = resp.into_body().collect(1024).await;

        // (e) Handler that panics:
        //     - Under `LoopKind::Spawned` (all three doors), the spawned handler task unwinds and
        //       drops its `Responder` while `ServerConnection` stays alive -> 500.
        //     - Under `LoopKind::Serve`, HTTP/2 and HTTP/3 isolate panics per stream in
        //       `run_shared_connection` -> 500 on the same connection; HTTP/1.1 runs inline on the
        //       connection task (`run_h1_connection`), closing the connection while the server
        //       continues answering follow-up requests.
        if loop_kind == LoopKind::Spawned || loop_kind == LoopKind::Serve {
          let panic_res = send(
            Request::get(&format!("{base}/panic"))
              .unwrap()
              .with_retry(false),
          )
          .await;
          if loop_kind == LoopKind::Serve && door == Door::Http11Tls {
            match panic_res {
              Err(_) => {}
              Ok(resp) => {
                assert_eq!(
                  resp.status(),
                  StatusCode::INTERNAL_SERVER_ERROR,
                  "{loop_kind:?} {door:?} panic"
                );
                let _ = resp.into_body().collect(1024).await;
              }
            }
          } else {
            let resp = panic_res
              .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} panic failed: {err:?}"));
            assert_eq!(
              resp.status(),
              StatusCode::INTERNAL_SERVER_ERROR,
              "{loop_kind:?} {door:?} panic"
            );
            let _ = resp.into_body().collect(1024).await;
          }

          let resp = send(
            Request::post(&format!("{base}/after-panic"))
              .unwrap()
              .with_body("still-up"),
          )
          .await
          .unwrap_or_else(|err| panic!("{loop_kind:?} {door:?} after-panic failed: {err:?}"));
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"still-up");
        }

        drop(tcp_client);
        drop(h3_pool);
        stop.trigger();
        if loop_kind != LoopKind::Serve && door == Door::H3 {
          let _ = h3_handle.shutdown(Some(Duration::from_secs(2))).await;
        }
        done.wait().await;
        h3_drv_done.wait().await;
      }
    }
  }

  /// `stopping_loses_no_answer_over_three`: 16 HTTP/1.1 + 16 HTTP/2 + 16 HTTP/3 workers
  /// concurrently against `serve_with_http3`; every request that entered the handler is answered,
  /// and `serve_with_http3` returns 0.
  pub async fn run_stopping_loses_no_answer_over_three<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let started = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let answered = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let seen_h1 = Arc::new(AtomicUsize::new(0));
    let seen_h2 = Arc::new(AtomicUsize::new(0));
    let seen_h3 = Arc::new(AtomicUsize::new(0));
    let stop = StopSignal::new();
    let trigger = StopSignal::new();
    let triggered = Arc::new(AtomicBool::new(false));

    let started_h = Arc::clone(&started);
    let h1_c = Arc::clone(&seen_h1);
    let h2_c = Arc::clone(&seen_h2);
    let h3_c = Arc::clone(&seen_h3);
    let trigger_h = trigger.clone();
    let triggered_h = Arc::clone(&triggered);

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let serve_done = StopSignal::new();
    let serve_done_task = serve_done.clone();
    let stop_srv = stop.clone();

    let handler = move |exchange: Exchange<R::Net>| {
      let started = Arc::clone(&started_h);
      let h1_c = Arc::clone(&h1_c);
      let h2_c = Arc::clone(&h2_c);
      let h3_c = Arc::clone(&h3_c);
      let trigger = trigger_h.clone();
      let triggered = Arc::clone(&triggered_h);
      async move {
        match exchange.info().version() {
          Some(Version::H3) => {
            h3_c.fetch_add(1, Ordering::SeqCst);
          }
          Some(Version::H2) => {
            h2_c.fetch_add(1, Ordering::SeqCst);
          }
          _ => {
            h1_c.fetch_add(1, Ordering::SeqCst);
          }
        }
        let (req, resp) = exchange.into_parts();
        let id: u64 = req
          .head()
          .fields()
          .get("x-id")
          .and_then(|v| std::str::from_utf8(v).ok())
          .and_then(|s| s.parse().ok())
          .unwrap();
        started.lock().unwrap().insert(id);
        if h1_c.load(Ordering::SeqCst) >= 4
          && h2_c.load(Ordering::SeqCst) >= 4
          && h3_c.load(Ordering::SeqCst) >= 4
          && !triggered.swap(true, Ordering::SeqCst)
        {
          trigger.trigger();
        }
        let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
        let body = req.into_body().collect(64 * 1024).await.unwrap();
        let _ = resp
          .respond(
            Response::new(StatusCode::OK)
              .with_field("x-id", id.to_string())
              .unwrap()
              .with_body(body),
          )
          .await;
      }
    };

    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);
    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      *open_out.lock().unwrap() = Some(open);
      serve_done_task.trigger();
    }));

    let stop_trigger = stop.clone();
    R::spawn_detached(Box::pin(async move {
      trigger.wait().await;
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
      stop_trigger.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client.clone());
    let c_h1 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::Http11])
        .with_dial(dial.clone())
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();
    let c_h2 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_dial(dial.clone())
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();
    let h3_pool = Arc::new(R::make_h3_pool(
      dial,
      H3ClientOptions::default()
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    ));

    let workers_done = Arc::new(AtomicUsize::new(0));
    let all_workers = StopSignal::new();
    let tcp_url = format!("https://127.0.0.1:{}/item", tcp_addr.port());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_url = format!("{h3_origin}/item");

    // 16 HTTP/1.1 + 16 HTTP/2 + 16 HTTP/3 workers = 48 workers total.
    for w in 0..48u64 {
      let c_h1 = c_h1.clone();
      let c_h2 = c_h2.clone();
      let h3_pool = Arc::clone(&h3_pool);
      let tcp_url = tcp_url.clone();
      let h3_url = h3_url.clone();
      let h3_origin = h3_origin.clone();
      let answered = Arc::clone(&answered);
      let workers_done = Arc::clone(&workers_done);
      let all_workers = all_workers.clone();
      R::spawn_detached(Box::pin(async move {
        for r in 0..16u64 {
          let id = w * 100 + r;
          let payload = format!("msg-{id}");
          let url = if w < 32 { &tcp_url } else { &h3_url };
          let req = Request::post(url)
            .unwrap()
            .with_field("x-id", id.to_string())
            .unwrap()
            .with_retry(false)
            .with_body(payload.clone());
          let res = if w < 16 {
            c_h1.send_request(req).await.map_err(Error::from)
          } else if w < 32 {
            c_h2.send_request(req).await.map_err(Error::from)
          } else {
            match R::checkout_h3(&h3_pool, &h3_origin).await {
              Ok(conn) => conn.send_request(req).await.map_err(Error::from),
              Err(err) => Err(err),
            }
          };
          match res {
            Ok(resp) => {
              assert_eq!(resp.status(), StatusCode::OK);
              let got = resp.into_body().collect(1024).await.unwrap();
              assert_eq!(got, payload.as_bytes());
              answered.lock().unwrap().insert(id);
            }
            Err(_) => break,
          }
        }
        if workers_done.fetch_add(1, Ordering::SeqCst) + 1 == 48 {
          all_workers.trigger();
        }
      }));
    }

    all_workers.wait().await;
    drop(c_h1);
    drop(c_h2);
    drop(h3_pool);
    serve_done.wait().await;
    h3_drv_done.wait().await;

    assert_eq!(*open_result.lock().unwrap(), Some(0));
    assert!(seen_h1.load(Ordering::SeqCst) > 0, "expected H1 requests");
    assert!(seen_h2.load(Ordering::SeqCst) > 0, "expected H2 requests");
    assert!(seen_h3.load(Ordering::SeqCst) > 0, "expected H3 requests");

    let started = started.lock().unwrap();
    let answered = answered.lock().unwrap();
    for id in started.iter() {
      assert!(
        answered.contains(id),
        "request {id} entered handler before stop but lost its answer"
      );
    }
  }

  /// `one_count_for_all`: with `max_connections = 2` and `max_per_address = 1`, HTTP/3 and TCP
  /// share the same global and per-address counts in both directions, and when a global place frees
  /// up TCP accepts even after HTTP/3 was refused in between.
  pub async fn run_one_count_for_all<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let entered = Arc::new(AtomicUsize::new(0));
    let gate_1 = StopSignal::new();
    let gate_2 = StopSignal::new();
    let gate_3 = StopSignal::new();
    let gate_4 = StopSignal::new();

    let entered_h = Arc::clone(&entered);
    let g1 = gate_1.clone();
    let g2 = gate_2.clone();
    let g3 = gate_3.clone();
    let g4 = gate_4.clone();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new()).unwrap();
    let serve_opts = ServeOptions::new(server_opts)
      .with_max_connections(2)
      .with_max_per_address(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        serve_opts,
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let g1 = g1.clone();
          let g2 = g2.clone();
          let g3 = g3.clone();
          let g4 = g4.clone();
          async move {
            let (req, resp) = ex.into_parts();
            match req.head().path() {
              "/hold1" => {
                entered.fetch_add(1, Ordering::SeqCst);
                g1.wait().await;
              }
              "/hold2" => {
                entered.fetch_add(1, Ordering::SeqCst);
                g2.wait().await;
              }
              "/hold3" => {
                entered.fetch_add(1, Ordering::SeqCst);
                g3.wait().await;
              }
              "/hold4" => {
                entered.fetch_add(1, Ordering::SeqCst);
                g4.wait().await;
              }
              _ => {}
            }
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let make_h3_cfg = |local: Option<IpAddr>| {
      let mut opts = H3ClientOptions::new(Arc::clone(&tls.quic_client)).with_timeouts(
        Timeouts::client()
          .with_connect(Some(Duration::from_secs(2)))
          .with_response_head(Some(Duration::from_secs(5))),
      );
      if let Some(ip) = local {
        opts = opts.with_local_address(ip);
      }
      H3ClientConfig::new(opts).unwrap()
    };
    let cfg_default = make_h3_cfg(None);

    // Direction 1: H3 on 127.0.0.1 takes the per-address slot; TCP on 127.0.0.1 is refused.
    let h3_1 = connect_h3_raw::<R>(udp_addr, Arc::clone(&cfg_default))
      .await
      .unwrap();
    let h3_url = format!("https://127.0.0.1:{}", udp_addr.port());
    let tcp_url = format!("http://127.0.0.1:{}", tcp_addr.port());
    let h3_1_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let h3_1_res_t = Arc::clone(&h3_1_res);
    let h3_1_req_url = format!("{h3_url}/hold1");
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = h3_1
          .send_request(Request::get(&h3_1_req_url).unwrap())
          .await
          .map_err(|e| format!("h3 hold1 send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("h3 hold1 status: {:?}", resp.status()));
        }
        let _ = resp
          .into_body()
          .collect(64)
          .await
          .map_err(|e| format!("h3 hold1 body: {e:?}"))?;
        drop(h3_1);
        Ok(())
      }
      .await;
      *h3_1_res_t.lock().unwrap() = Some(outcome);
    }));
    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) >= 1,
      "h3 hold1 entered",
    )
    .await;

    // TCP from same IP (127.0.0.1) is closed immediately by `max_per_address = 1`.
    let mut blocked_tcp = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
    let _ = blocked_tcp
      .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      .await;
    let mut tmp = [0u8; 64];
    let n = blocked_tcp.read(&mut tmp).await.unwrap_or(0);
    assert_eq!(n, 0, "TCP from same IP must be refused while H3 holds it");
    drop(blocked_tcp);

    // Release H3 #1 -> wait until its connection drops and frees the per-address slot.
    gate_1.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_1_res.lock().unwrap().is_some(),
      "h3 hold1 finished",
    )
    .await;
    h3_1_res.lock().unwrap().take().unwrap().unwrap();

    // Direction 2: TCP on 127.0.0.1 now takes the per-address slot; H3 on 127.0.0.1 is refused.
    let tcp_1_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let tcp_1_res_t = Arc::clone(&tcp_1_res);
    let tcp_1_req_url = format!("{tcp_url}/hold2");
    let tcp_client =
      ClientHandle::<R::Net>::new(ClientOptions::new().with_versions(&[Version::Http11])).unwrap();
    // Retry briefly until the closed H3 connection's task releases its guard.
    let tcp_c_hold = tcp_client.clone();
    R::spawn_detached(Box::pin(async move {
      let deadline = Instant::now() + Duration::from_secs(5);
      let outcome = loop {
        match tcp_c_hold
          .send_request(
            Request::get(&tcp_1_req_url)
              .unwrap()
              .with_field("connection", "close")
              .unwrap()
              .with_retry(false),
          )
          .await
        {
          Ok(resp) => {
            if resp.status() != StatusCode::OK {
              break Err(format!("tcp hold2 status: {:?}", resp.status()));
            }
            let _ = resp.into_body().collect(64).await;
            break Ok(());
          }
          Err(_) if Instant::now() < deadline => {
            let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
          }
          Err(err) => break Err(format!("TCP failed after H3 released slot: {err:?}")),
        }
      };
      *tcp_1_res_t.lock().unwrap() = Some(outcome);
    }));
    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) >= 2 || tcp_1_res.lock().unwrap().is_some(),
      "tcp hold2 entered",
    )
    .await;
    if let Some(Err(msg)) = tcp_1_res.lock().unwrap().as_ref() {
      panic!("{msg}");
    }

    // H3 from same IP (127.0.0.1) is refused cleanly (GOAWAY / rejected).
    if let Ok(refused_h3) = connect_h3_raw::<R>(udp_addr, Arc::clone(&cfg_default)).await {
      let err = refused_h3
        .send_request(Request::get(&format!("{h3_url}/ok")).unwrap())
        .await;
      assert!(
        err.is_err(),
        "H3 from same IP must be refused while TCP holds it"
      );
    }

    // Release TCP hold2 -> wait until it finishes.
    gate_2.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || tcp_1_res.lock().unwrap().is_some(),
      "tcp hold2 finished",
    )
    .await;
    tcp_1_res.lock().unwrap().take().unwrap().unwrap();
    drop(tcp_client);

    // Global `max_connections = 2` test: fill BOTH global slots (from 127.0.0.1 and 127.0.0.2
    // when available on loopback, e.g. Linux), force the TCP accept loop onto `wait_for_slot`,
    // refuse an H3 connection from 127.0.0.3 in between, then free slot 1 and verify TCP wakes
    // and accepts!
    let multi_loopback = UdpSocket::bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)))
      .is_ok()
      && UdpSocket::bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 3), 0))).is_ok();
    if multi_loopback {
      let cfg_ip1 = make_h3_cfg(Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
      let cfg_ip2 = make_h3_cfg(Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
      let cfg_ip3 = make_h3_cfg(Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))));

      // Acquire slot 1 (H3 from 127.0.0.1) and slot 2 (H3 from 127.0.0.2).
      let h3_s1_res = Arc::new(Mutex::new(None::<Result<(), String>>));
      let h3_s1_res_t = Arc::clone(&h3_s1_res);
      let h3_s1_url = format!("{h3_url}/hold3");
      R::spawn_detached(Box::pin(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        let outcome = loop {
          let Ok(conn) = connect_h3_raw::<R>(udp_addr, Arc::clone(&cfg_ip1)).await else {
            if Instant::now() >= deadline {
              break Err("h3 hold3 connect timed out".to_owned());
            }
            let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
            continue;
          };
          match conn.send_request(Request::get(&h3_s1_url).unwrap()).await {
            Ok(resp) => {
              if resp.status() != StatusCode::OK {
                break Err(format!("h3 hold3 status: {:?}", resp.status()));
              }
              let _ = resp.into_body().collect(64).await;
              drop(conn);
              break Ok(());
            }
            Err(_) if Instant::now() < deadline => {
              let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => break Err(format!("h3 hold3 failed: {err:?}")),
          }
        };
        *h3_s1_res_t.lock().unwrap() = Some(outcome);
      }));
      wait_until::<R>(
        Duration::from_secs(5),
        || entered.load(Ordering::SeqCst) >= 3 || h3_s1_res.lock().unwrap().is_some(),
        "h3 hold3 entered",
      )
      .await;
      if let Some(Err(msg)) = h3_s1_res.lock().unwrap().as_ref() {
        panic!("{msg}");
      }

      let h3_s2_res = Arc::new(Mutex::new(None::<Result<(), String>>));
      let h3_s2_res_t = Arc::clone(&h3_s2_res);
      let h3_s2_url = format!("{h3_url}/hold4");
      R::spawn_detached(Box::pin(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        let outcome = loop {
          let Ok(conn) = connect_h3_raw::<R>(udp_addr, Arc::clone(&cfg_ip2)).await else {
            if Instant::now() >= deadline {
              break Err("h3 hold4 connect timed out".to_owned());
            }
            let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
            continue;
          };
          match conn.send_request(Request::get(&h3_s2_url).unwrap()).await {
            Ok(resp) => {
              if resp.status() != StatusCode::OK {
                break Err(format!("h3 hold4 status: {:?}", resp.status()));
              }
              let _ = resp
                .into_body()
                .collect(64)
                .await
                .map_err(|e| format!("h3 hold4 body: {e:?}"));
              drop(conn);
              break Ok(());
            }
            Err(_) if Instant::now() < deadline => {
              let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => break Err(format!("h3 hold4 send: {err:?}")),
          }
        };
        *h3_s2_res_t.lock().unwrap() = Some(outcome);
      }));
      wait_until::<R>(
        Duration::from_secs(5),
        || entered.load(Ordering::SeqCst) >= 4 || h3_s2_res.lock().unwrap().is_some(),
        "h3 hold4 entered",
      )
      .await;
      if let Some(Err(msg)) = h3_s2_res.lock().unwrap().as_ref() {
        panic!("{msg}");
      }

      // Now BOTH global slots are occupied (`active == 2 == max_connections`).
      // Send one probe TCP connection so `run_tcp_accept_loop` consumes its in-flight
      // `accept_next()`, sees `try_acquire == None`, drops the probe, and parks on
      // `wait_for_slot()`.
      let mut probe_tcp = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
      let _ = probe_tcp
        .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
      let mut probe_buf = [0u8; 64];
      assert_eq!(
        probe_tcp.read(&mut probe_buf).await.unwrap_or(0),
        0,
        "probe TCP connection must be dropped at capacity"
      );
      drop(probe_tcp);
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(25)).await;

      // Refuse an HTTP/3 connection from a 3rd IP (127.0.0.3) while TCP is parked on
      // `wait_for_slot()`: HTTP/3 only uses `try_acquire` and must NOT steal TCP's waker.
      if let Ok(refused_h3) = connect_h3_raw::<R>(udp_addr, cfg_ip3).await {
        let res = refused_h3
          .send_request(Request::get(&format!("{h3_url}/ok")).unwrap())
          .await;
        assert!(
          res.is_err(),
          "3rd H3 connection must be refused at capacity"
        );
      }

      // Queue a TCP client on the listener backlog while `run_tcp_accept_loop` is still parked on
      // `wait_for_slot()`.
      let tcp_waiter_res = Arc::new(Mutex::new(None::<Result<(), String>>));
      let tcp_waiter_res_t = Arc::clone(&tcp_waiter_res);
      let tcp_ok_url = format!("{tcp_url}/ok");
      R::spawn_detached(Box::pin(async move {
        let outcome = async {
          let client = ClientHandle::<R::Net>::new(
            ClientOptions::new()
              .with_versions(&[Version::Http11])
              .with_timeouts(Timeouts::client().with_response_head(Some(Duration::from_secs(5)))),
          )
          .map_err(|e| format!("tcp waiter client: {e:?}"))?;
          let resp = client
            .send_request(
              Request::get(&tcp_ok_url)
                .unwrap()
                .with_field("connection", "close")
                .unwrap()
                .with_retry(false),
            )
            .await
            .map_err(|e| format!("tcp waiter send: {e:?}"))?;
          if resp.status() != StatusCode::OK {
            return Err(format!("tcp waiter status: {:?}", resp.status()));
          }
          let body = resp
            .into_body()
            .collect(64)
            .await
            .map_err(|e| format!("tcp waiter body: {e:?}"))?;
          if body != b"ok" {
            return Err(format!("tcp waiter body mismatch: {body:?}"));
          }
          Ok(())
        }
        .await;
        *tcp_waiter_res_t.lock().unwrap() = Some(outcome);
      }));

      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(50)).await;
      assert!(
        tcp_waiter_res.lock().unwrap().is_none(),
        "TCP must remain queued while max_connections is full: {:?}",
        tcp_waiter_res.lock().unwrap()
      );

      // Free slot 1 (127.0.0.1) -> TCP wakes from `wait_for_slot`, accepts, and answers!
      gate_3.trigger();
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_s1_res.lock().unwrap().is_some(),
        "h3 hold3 finished",
      )
      .await;
      h3_s1_res.lock().unwrap().take().unwrap().unwrap();

      wait_until::<R>(
        Duration::from_secs(5),
        || tcp_waiter_res.lock().unwrap().is_some(),
        "tcp waiter accepted after slot freed",
      )
      .await;
      tcp_waiter_res.lock().unwrap().take().unwrap().unwrap();

      gate_4.trigger();
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_s2_res.lock().unwrap().is_some(),
        "h3 hold4 finished",
      )
      .await;
      h3_s2_res.lock().unwrap().take().unwrap().unwrap();
    }

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `the_drain_ends_both`: a handler that never answers in each of HTTP/1.1, HTTP/2, and HTTP/3;
  /// `serve_with_http3` returns 3 after `drain`, and all three handlers are dropped.
  pub async fn run_the_drain_ends_both<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let drain = Duration::from_millis(200);
    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(drain)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let entered = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let entered_h = Arc::clone(&entered);
    let dropped_h = Arc::clone(&dropped);

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(drain)));

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |exchange: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let dropped = Arc::clone(&dropped_h);
          async move {
            let _guard = DropCounter(dropped);
            let _keep = exchange;
            entered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
          }
        },
        stop_srv.wait(),
      )
      .await;
      *open_out.lock().unwrap() = Some(open);
      done_task.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client.clone());
    let c_h1 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::Http11])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let c_h2 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());

    let tcp_url = format!("https://127.0.0.1:{}/hang", tcp_addr.port());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_url = format!("{h3_origin}/hang");

    let u1 = tcp_url.clone();
    R::spawn_detached(Box::pin(async move {
      let _ = c_h1.send_request(Request::get(&u1).unwrap()).await;
    }));
    let u2 = tcp_url;
    R::spawn_detached(Box::pin(async move {
      let _ = c_h2.send_request(Request::get(&u2).unwrap()).await;
    }));
    let h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
    R::spawn_detached(Box::pin(async move {
      let _ = h3_conn.send_request(Request::get(&h3_url).unwrap()).await;
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 3,
      "all three hanging handlers entered",
    )
    .await;

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;

    assert_eq!(*open_result.lock().unwrap(), Some(3));
    assert_eq!(dropped.load(Ordering::SeqCst), 3);
  }

  /// `the_endpoint_ends_alone`: dropping the HTTP/3 drivers while `serve_with_http3` runs leaves
  /// TCP working and `stop` returns 0; keeping unpolled drivers alive with a 200 ms `drain` still
  /// lets `serve_with_http3` return cleanly after `drain`.
  pub async fn run_the_endpoint_ends_alone<R: TestRt>() {
    // Part (a): drivers dropped while `serve_with_http3` runs -> TCP continues and `stop` returns.
    {
      let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let tcp_addr = listener.local_addr().unwrap();

      let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      let udp_addr = udp.local_addr().unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
      let (endpoint, drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], h3_opts).unwrap();
      let h3_handle = endpoint.handle();

      let kill_driver = StopSignal::new();
      let driver_gone = StopSignal::new();
      for driver in drivers {
        let kill = kill_driver.clone();
        let gone = driver_gone.clone();
        R::spawn_detached(Box::pin(async move {
          let drv = std::pin::pin!(driver);
          let sig = std::pin::pin!(kill.wait());
          let _ = futures_util::future::select(sig, drv).await;
          gone.trigger();
        }));
      }

      let server_opts =
        ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
      let stop = StopSignal::new();
      let stop_srv = stop.clone();
      let done = StopSignal::new();
      let done_task = done.clone();
      let open_result = Arc::new(Mutex::new(None::<usize>));
      let open_out = Arc::clone(&open_result);

      R::spawn_detached(Box::pin(async move {
        let open = serve_with_http3::<R::Net, _, _, _>(
          listener,
          endpoint,
          ServeOptions::new(server_opts),
          |ex: Exchange<R::Net>| async move {
            let (_req, resp) = ex.into_parts();
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          },
          stop_srv.wait(),
        )
        .await;
        *open_out.lock().unwrap() = Some(open);
        done_task.trigger();
      }));

      let dial = DialOptions::new().with_tls(tls.client.clone());
      let h3_pool = R::make_h3_pool(dial.clone(), H3ClientOptions::default());
      let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
      let conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
      let resp = conn
        .send_request(Request::get(&format!("{h3_origin}/hi")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let _ = resp.into_body().collect(64).await.unwrap();
      conn.shutdown();
      drop(conn);
      drop(h3_pool);
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_handle.stats().connections() == 0,
        "closed H3 connection retired before dropping driver",
      )
      .await;

      // Drop the H3 driver while `serve_with_http3` is still running.
      kill_driver.trigger();
      driver_gone.wait().await;

      // TCP continues serving requests over both HTTP/2 and HTTP/1.1.
      for ver in [Version::H2, Version::Http11] {
        let client = ClientHandle::<R::Net>::new(
          ClientOptions::new()
            .with_versions(&[ver])
            .with_dial(dial.clone()),
        )
        .unwrap();
        let resp = client
          .send_request(
            Request::get(&format!("https://127.0.0.1:{}/tcp", tcp_addr.port())).unwrap(),
          )
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      }

      stop.trigger();
      done.wait().await;
      assert_eq!(*open_result.lock().unwrap(), Some(0));
    }

    // Part (b): drivers that nobody polls + 200 ms `drain` -> `serve_with_http3` still ends!
    {
      let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let tcp_addr = listener.local_addr().unwrap();

      let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
      let (endpoint, _unpolled_drivers) =
        ServerEndpoint::new::<R::Udp>(vec![udp], h3_opts).unwrap();

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(200))));
      let stop = StopSignal::new();
      let stop_srv = stop.clone();
      let done = StopSignal::new();
      let done_task = done.clone();
      let open_result = Arc::new(Mutex::new(None::<usize>));
      let open_out = Arc::clone(&open_result);

      R::spawn_detached(Box::pin(async move {
        let open = serve_with_http3::<R::Net, _, _, _>(
          listener,
          endpoint,
          ServeOptions::new(server_opts),
          |ex: Exchange<R::Net>| async move {
            let (_req, resp) = ex.into_parts();
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          },
          stop_srv.wait(),
        )
        .await;
        *open_out.lock().unwrap() = Some(open);
        done_task.trigger();
      }));

      let client = ClientHandle::<R::Net>::new(
        ClientOptions::new()
          .with_versions(&[Version::Http11])
          .with_dial(DialOptions::new().with_tls(tls.client)),
      )
      .unwrap();
      let resp = client
        .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", tcp_addr.port())).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let _ = resp.into_body().collect(64).await.unwrap();
      drop(client);

      let started_stop = Instant::now();
      stop.trigger();
      done.wait().await;
      assert!(
        started_stop.elapsed() < Duration::from_secs(5),
        "serve_with_http3 hung with unpolled drivers"
      );
      assert_eq!(*open_result.lock().unwrap(), Some(0));
    }
  }

  /// `serve_is_dropped`: dropping `serve_with_http3` before completion drops connections and
  /// handlers and closes both TCP and UDP sockets.
  pub async fn run_serve_is_dropped<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(50))));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let entered = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let entered_h = Arc::clone(&entered);
    let dropped_h = Arc::clone(&dropped);

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();

    let drop_serve = StopSignal::new();
    let drop_serve_t = drop_serve.clone();
    let serve_dropped = StopSignal::new();
    let serve_dropped_t = serve_dropped.clone();

    R::spawn_detached(Box::pin(async move {
      let srv_fut = std::pin::pin!(serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let dropped = Arc::clone(&dropped_h);
          async move {
            let _guard = DropCounter(dropped);
            let _keep = ex;
            entered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
          }
        },
        std::future::pending::<()>(),
      ));
      let cancel = std::pin::pin!(drop_serve_t.wait());
      let _ = futures_util::future::select(cancel, srv_fut).await;
      serve_dropped_t.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client.clone());
    let tcp_client = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());

    let tcp_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let tcp_res_t = Arc::clone(&tcp_res);
    let tcp_url = format!("https://127.0.0.1:{}/hold", tcp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let outcome = match tcp_client
        .send_request(Request::get(&tcp_url).unwrap().with_retry(false))
        .await
      {
        Err(_) => Ok(()),
        Ok(resp) => Err(format!(
          "expected TCP failure on drop, got {:?}",
          resp.status()
        )),
      };
      *tcp_res_t.lock().unwrap() = Some(outcome);
    }));

    let h3_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let h3_res_t = Arc::clone(&h3_res);
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
    let h3_url = format!("{h3_origin}/hold");
    let h3_after_url = format!("{h3_origin}/after-drop");
    R::spawn_detached(Box::pin(async move {
      // Dropping `serve_with_http3` drops the H3 handler (which may flush 500 before the endpoint's
      // short drain expires) and drops both `ServerConnection` and `ServerEndpoint`. Any follow-up
      // request on the connection must fail.
      let first = h3_conn.send_request(Request::get(&h3_url).unwrap()).await;
      let outcome = match first {
        Err(_) => Ok(()),
        Ok(resp) if resp.status() == StatusCode::INTERNAL_SERVER_ERROR => {
          let _ = resp.into_body().collect(64).await;
          match h3_conn
            .send_request(Request::get(&h3_after_url).unwrap())
            .await
          {
            Err(_) => Ok(()),
            Ok(next) => Err(format!(
              "expected closed H3 connection after serve drop, got {:?}",
              next.status()
            )),
          }
        }
        Ok(resp) => Err(format!(
          "unexpected H3 response on serve drop: {:?}",
          resp.status()
        )),
      };
      drop(h3_conn);
      *h3_res_t.lock().unwrap() = Some(outcome);
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 2,
      "tcp and h3 handlers entered before drop",
    )
    .await;

    // Drop `serve_with_http3`!
    drop_serve.trigger();
    serve_dropped.wait().await;
    drop(h3_pool);

    wait_until::<R>(
      Duration::from_secs(5),
      || dropped.load(Ordering::SeqCst) == 2,
      "both handlers dropped",
    )
    .await;
    wait_until::<R>(
      Duration::from_secs(5),
      || tcp_res.lock().unwrap().is_some() && h3_res.lock().unwrap().is_some(),
      "both client connections closed",
    )
    .await;
    tcp_res.lock().unwrap().take().unwrap().unwrap();
    h3_res.lock().unwrap().take().unwrap().unwrap();
    h3_drv_done.wait().await;

    // Both the TCP listener socket and the UDP socket are closed and re-bindable.
    let rebind_tcp = std::net::TcpListener::bind(tcp_addr);
    assert!(
      rebind_tcp.is_ok(),
      "TCP socket still bound after serve drop"
    );
    let rebind_udp = UdpSocket::bind(udp_addr);
    assert!(
      rebind_udp.is_ok(),
      "UDP socket still bound after serve drop"
    );
  }

  /// `an_upgrade_in_every_version`: exercises `Responder::upgrade` (`Upgraded`, `info().version()`)
  /// and `Responder::into_websocket` across HTTP/1.1, HTTP/2, and HTTP/3.
  pub async fn run_an_upgrade_in_every_version<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server)).with_extended_connect(true);
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_h2(H2Options::server().with_extended_connect(true))
      .unwrap();

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let seen_versions = Arc::new(Mutex::new(Vec::<Option<Version>>::new()));
    let seen_h = Arc::clone(&seen_versions);

    let handler = move |exchange: Exchange<R::Net>| {
      let seen_h = Arc::clone(&seen_h);
      async move {
        let (req, resp) = exchange.into_parts();
        match req.head().protocol() {
          Some("echo") => {
            let mut upgraded: Upgraded<R::Net> = resp
              .upgrade(
                Response::new(StatusCode::OK)
                  .with_field("x-proto", "echo")
                  .unwrap()
                  .map_body(|_| ()),
              )
              .await
              .unwrap();
            seen_h.lock().unwrap().push(upgraded.info().version());
            let mut buf = [0u8; 256];
            loop {
              let n = upgraded.read(&mut buf).await.unwrap();
              if n == 0 {
                break;
              }
              upgraded.write_all(&buf[..n]).await.unwrap();
              upgraded.flush().await.unwrap();
            }
            let _ = upgraded.close().await;
          }
          #[cfg(feature = "websocket")]
          Some("websocket") => {
            use fulmar_reactor::{CloseCode, Message};
            let mut ws = resp
              .into_websocket(fulmar_http::AcceptOptions::new())
              .await
              .unwrap();
            while let Some(Ok(msg)) = ws.next().await {
              if let Message::Text(text) = msg {
                ws.send_text(&format!("ws:{text}")).await.unwrap();
              }
            }
            let _ = ws.close(CloseCode::Normal, "bye").await;
          }
          _ => {
            let _ = resp.respond(Response::new(StatusCode::BAD_REQUEST)).await;
          }
        }
      }
    };

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let connect_tcp = |version: Version| {
      let tc = tls.client.clone();
      async move {
        let tcp = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
        let stream =
          NetStream::<<R::Net as Net>::TcpStream>::plain(tcp, ConnectInfo::new(Some(tcp_addr)));
        tc.connect(stream, "localhost", &[version]).await.unwrap()
      }
    };

    // 1. Custom `echo` upgrade over HTTP/1.1.
    {
      let stream = connect_tcp(Version::Http11).await;
      let conn = H1ClientConnection::<R::Net>::new(stream, &H1ClientOptions::new());
      let req = Request::get("https://localhost/echo")
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H1Switch::Switched(head, mut up) = conn.upgrade(req).await.unwrap() else {
        panic!("expected H1 101 switch");
      };
      assert_eq!(head.status(), StatusCode::SWITCHING_PROTOCOLS);
      assert_eq!(head.fields().get("upgrade"), Some(b"echo".as_slice()));
      assert_eq!(head.fields().get("x-proto"), Some(b"echo".as_slice()));
      up.write_all(b"ping-h1").await.unwrap();
      up.flush().await.unwrap();
      let mut reply = [0u8; 7];
      up.read_exact(&mut reply).await.unwrap();
      assert_eq!(&reply, b"ping-h1");
      up.close().await.unwrap();
    }

    // 2. Custom `echo` upgrade over HTTP/2.
    {
      let stream = connect_tcp(Version::H2).await;
      let (conn, driver) = H2ClientConnection::new::<R::Net>(stream, &H2Options::client()).unwrap();
      R::spawn_detached(Box::pin(async move {
        let _ = driver.await;
      }));
      let req = Request::get("https://localhost/echo")
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H2Switch::Switched(head, mut tunnel) = conn.open_tunnel(req).await.unwrap() else {
        panic!("expected H2 200 switch");
      };
      assert_eq!(head.status(), StatusCode::OK);
      assert!(head.fields().get("upgrade").is_none());
      assert_eq!(head.fields().get("x-proto"), Some(b"echo".as_slice()));
      tunnel.write_all(b"ping-h2").await.unwrap();
      tunnel.flush().await.unwrap();
      let mut reply = [0u8; 7];
      tunnel.read_exact(&mut reply).await.unwrap();
      assert_eq!(&reply, b"ping-h2");
      tunnel.close().await.unwrap();
    }

    // 3. Custom `echo` upgrade over HTTP/3.
    let h3_pool = R::make_h3_pool(
      DialOptions::new().with_tls(tls.client.clone()),
      H3ClientOptions::default(),
    );
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    {
      let conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
      let req = Request::get("https://localhost/echo")
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H3Switch::Switched(head, mut tunnel) = conn.open_tunnel(req).await.unwrap() else {
        panic!("expected H3 200 switch");
      };
      assert_eq!(head.status(), StatusCode::OK);
      assert!(head.fields().get("upgrade").is_none());
      assert_eq!(head.fields().get("x-proto"), Some(b"echo".as_slice()));
      tunnel.write_all(b"ping-h3").await.unwrap();
      tunnel.flush().await.unwrap();
      let mut reply = [0u8; 7];
      tunnel.read_exact(&mut reply).await.unwrap();
      assert_eq!(&reply, b"ping-h3");
      tunnel.close().await.unwrap();
    }

    // 4. WebSocket across HTTP/1.1, HTTP/2, and HTTP/3.
    #[cfg(feature = "websocket")]
    {
      use fulmar_reactor::{ClientOptions as WsClientOptions, CloseCode, Message, client as ws_h1};

      // HTTP/1.1 WebSocket
      let stream = connect_tcp(Version::Http11).await;
      let (mut ws, _) =
        ws_h1::<<R::Net as Net>::Runtime, _>(stream, "localhost", "/ws", WsClientOptions::new())
          .await
          .unwrap();
      ws.send_text("h1").await.unwrap();
      match ws.next().await {
        Some(Ok(Message::Text(t))) => assert_eq!(AsRef::<str>::as_ref(&t), "ws:h1"),
        other => panic!("unexpected H1 ws reply: {other:?}"),
      }
      ws.close(CloseCode::Normal, "done").await.unwrap();

      // HTTP/2 WebSocket
      let stream = connect_tcp(Version::H2).await;
      let (conn, driver) = H2ClientConnection::new::<R::Net>(stream, &H2Options::client()).unwrap();
      R::spawn_detached(Box::pin(async move {
        let _ = driver.await;
      }));
      let (mut ws, _) = conn
        .connect_websocket::<<R::Net as Net>::Runtime>("wss://localhost/ws", WsClientOptions::new())
        .await
        .unwrap();
      ws.send_text("h2").await.unwrap();
      match ws.next().await {
        Some(Ok(Message::Text(t))) => assert_eq!(AsRef::<str>::as_ref(&t), "ws:h2"),
        other => panic!("unexpected H2 ws reply: {other:?}"),
      }
      ws.close(CloseCode::Normal, "done").await.unwrap();

      // HTTP/3 WebSocket
      let conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
      let (mut ws, _) = conn
        .connect_websocket::<<R::Net as Net>::Runtime>("wss://localhost/ws", WsClientOptions::new())
        .await
        .unwrap();
      ws.send_text("h3").await.unwrap();
      match ws.next().await {
        Some(Ok(Message::Text(t))) => assert_eq!(AsRef::<str>::as_ref(&t), "ws:h3"),
        other => panic!("unexpected H3 ws reply: {other:?}"),
      }
      ws.close(CloseCode::Normal, "done").await.unwrap();
    }

    drop(h3_pool);
    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;

    let vers = seen_versions.lock().unwrap();
    assert_eq!(
      vers.as_slice(),
      &[Some(Version::Http11), Some(Version::H2), Some(Version::H3)],
      "Upgraded::info().version() must report Http11, H2, and H3"
    );
  }

  /// `alt_svc_on_every_answer`: verifies `alt-svc: h3=":443"; ma=3600` on `respond`, `start`, 404,
  /// HEAD, 304, and 421 over HTTP/1.1 and HTTP/2, never over HTTP/3, never in 101 upgrade, never
  /// duplicated when handler already sets `alt-svc`, never on driver-generated 500, and disabled
  /// when port is 0.
  pub async fn run_alt_svc_on_every_answer<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_alt_svc(443, Duration::from_secs(3600));
    assert_eq!(server_opts.alt_svc(), Some("h3=\":443\"; ma=3600"));

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        |ex: Exchange<R::Net>| async move {
          let (req, resp) = ex.into_parts();
          match req.head().path() {
            "/respond" => {
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
            "/start" => {
              let mut w = resp
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Exact(2),
                )
                .await
                .unwrap();
              w.send(Bytes::from(b"ok".to_vec())).await.unwrap();
              w.finish(None).await.unwrap();
            }
            "/404" => {
              let _ = resp.respond(Response::new(StatusCode::NOT_FOUND)).await;
            }
            "/head" => {
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ignored"))
                .await;
            }
            "/304" => {
              let _ = resp.respond(Response::new(StatusCode::NOT_MODIFIED)).await;
            }
            "/421" => {
              let _ = resp
                .respond(Response::new(StatusCode::MISDIRECTED_REQUEST))
                .await;
            }
            "/custom" => {
              let _ = resp
                .respond(
                  Response::new(StatusCode::OK)
                    .with_field("alt-svc", "h3=\":8443\"; ma=60")
                    .unwrap()
                    .with_body("custom"),
                )
                .await;
            }
            "/upgrade" => {
              if let Ok(mut up) = resp
                .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                .await
              {
                let _ = up.close().await;
              }
            }
            "/unanswered" => drop(resp),
            _ => {
              let _ = resp.respond(Response::new(StatusCode::BAD_REQUEST)).await;
            }
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client.clone());
    let c_h1 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::Http11])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let c_h2 = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());

    let tcp_base = format!("https://127.0.0.1:{}", tcp_addr.port());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_base = h3_origin.to_string();

    let cases: &[(Method, &str, StatusCode)] = &[
      (Method::GET, "/respond", StatusCode::OK),
      (Method::GET, "/start", StatusCode::OK),
      (Method::GET, "/404", StatusCode::NOT_FOUND),
      (Method::HEAD, "/head", StatusCode::OK),
      (Method::GET, "/304", StatusCode::NOT_MODIFIED),
      (Method::GET, "/421", StatusCode::MISDIRECTED_REQUEST),
    ];

    for (label, client) in [("h1", &c_h1), ("h2", &c_h2)] {
      for (method, path, want_status) in cases {
        let resp = client
          .send_request(Request::new(method.clone(), &format!("{tcp_base}{path}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), *want_status, "{label} {path}");
        let values: Vec<&str> = resp
          .fields()
          .get_all("alt-svc")
          .map(|v| std::str::from_utf8(v).unwrap())
          .collect();
        assert_eq!(
          values,
          vec!["h3=\":443\"; ma=3600"],
          "{label} {path} alt-svc mismatch"
        );
        let _ = resp.into_body().collect(1024).await.unwrap();
      }

      // Already has `alt-svc` -> NOT a second one.
      let resp = client
        .send_request(Request::get(&format!("{tcp_base}/custom")).unwrap())
        .await
        .unwrap();
      let values: Vec<&str> = resp
        .fields()
        .get_all("alt-svc")
        .map(|v| std::str::from_utf8(v).unwrap())
        .collect();
      assert_eq!(values, vec!["h3=\":8443\"; ma=60"], "{label} custom");
      let _ = resp.into_body().collect(1024).await.unwrap();

      // Driver-generated 500 does NOT carry `alt-svc`.
      let resp = client
        .send_request(Request::get(&format!("{tcp_base}/unanswered")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
      assert!(
        resp.fields().get("alt-svc").is_none(),
        "{label} unanswered 500 must not carry alt-svc"
      );
      let _ = resp.into_body().collect(1024).await.unwrap();
    }

    // 101 Switching Protocols over HTTP/1.1 does NOT carry `alt-svc`.
    {
      let tcp = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
      let stream =
        NetStream::<<R::Net as Net>::TcpStream>::plain(tcp, ConnectInfo::new(Some(tcp_addr)));
      let stream = tls
        .client
        .connect(stream, "localhost", &[Version::Http11])
        .await
        .unwrap();
      let conn = H1ClientConnection::<R::Net>::new(stream, &H1ClientOptions::new());
      let req = Request::get("https://localhost/upgrade")
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H1Switch::Switched(head, mut up) = conn.upgrade(req).await.unwrap() else {
        panic!("expected 101");
      };
      assert_eq!(head.status(), StatusCode::SWITCHING_PROTOCOLS);
      assert!(
        head.fields().get("alt-svc").is_none(),
        "101 must not carry alt-svc"
      );
      let _ = up.close().await;
    }

    // Over HTTP/3: NONE of the answers carry `alt-svc`.
    let h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
    for (method, path, want_status) in cases {
      let resp = h3_conn
        .send_request(Request::new(method.clone(), &format!("{h3_base}{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), *want_status, "h3 {path}");
      assert!(
        resp.fields().get("alt-svc").is_none(),
        "h3 {path} must not carry alt-svc"
      );
      let _ = resp.into_body().collect(1024).await.unwrap();
    }

    drop(h3_conn);
    drop(h3_pool);
    drop(c_h1);
    drop(c_h2);
    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;

    // Port 0 turns `alt-svc` off.
    let tls0 = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener0 = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr0 = listener0.local_addr().unwrap();
    let opts0 = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls0.server))
      .unwrap()
      .with_alt_svc(443, Duration::from_secs(3600))
      .with_alt_svc(0, Duration::from_secs(3600));
    assert_eq!(opts0.alt_svc(), None);

    let stop0 = StopSignal::new();
    let stop0_srv = stop0.clone();
    let done0 = StopSignal::new();
    let done0_t = done0.clone();
    R::spawn_detached(Box::pin(async move {
      let open = fulmar_http::serve::<R::Net, _, _, _>(
        listener0,
        ServeOptions::new(opts0),
        |ex: Exchange<R::Net>| async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("no-alt"))
            .await;
        },
        stop0_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done0_t.trigger();
    }));

    for ver in [Version::Http11, Version::H2] {
      let c = ClientHandle::<R::Net>::new(
        ClientOptions::new()
          .with_versions(&[ver])
          .with_dial(DialOptions::new().with_tls(tls0.client.clone())),
      )
      .unwrap();
      let resp = c
        .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", addr0.port())).unwrap())
        .await
        .unwrap();
      assert!(
        resp.fields().get("alt-svc").is_none(),
        "port 0 must disable alt-svc on {ver:?}"
      );
      let _ = resp.into_body().collect(64).await.unwrap();
    }
    stop0.trigger();
    done0.wait().await;
  }

  /// `a_flood_of_connections`: 200 HTTP/3 connections are already waiting in `endpoint.accept()`
  /// when `serve_with_http3` begins, plus one over TCP, all on one thread: the TCP request is
  /// answered before the last of the HTTP/3 connections finishes.
  pub async fn run_a_flood_of_connections<R: TestRt>() {
    const H3_FLOOD: usize = 200;
    const CONNECT_WAVE: usize = 20;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    // Trim per-connection windows so 200 concurrent loopback QUIC connections stay light and fast.
    let small_h3_limits = H3Limits::server()
      .with_stream_window(64 * 1024)
      .with_connection_window(128 * 1024)
      .with_send_window(128 * 1024);
    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server)).with_limits(small_h3_limits);
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let client_h3_limits = H3Limits::client()
      .with_stream_window(64 * 1024)
      .with_connection_window(128 * 1024)
      .with_send_window(128 * 1024);
    let h3_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_limits(client_h3_limits)
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(30)))),
    )
    .unwrap();

    // Establish all 200 HTTP/3 connections BEFORE `serve_with_http3` begins so all 200 wait in
    // `endpoint`'s accept inbox. Connect in bounded waves so a single loopback UDP receive buffer
    // does not drop Initial bursts on Windows.
    let connected = Arc::new(AtomicUsize::new(0));
    let h3_answered = Arc::new(AtomicUsize::new(0));
    let h3_url = format!("https://127.0.0.1:{}/h3", udp_addr.port());
    for wave_start in (0..H3_FLOOD).step_by(CONNECT_WAVE) {
      let wave_end = (wave_start + CONNECT_WAVE).min(H3_FLOOD);
      for _ in wave_start..wave_end {
        let cfg = Arc::clone(&h3_cfg);
        let connected = Arc::clone(&connected);
        let h3_answered = Arc::clone(&h3_answered);
        let url = h3_url.clone();
        R::spawn_detached(Box::pin(async move {
          let conn = connect_h3_raw::<R>(udp_addr, cfg).await.unwrap();
          connected.fetch_add(1, Ordering::SeqCst);
          let resp = conn
            .send_request(Request::get(&url).unwrap())
            .await
            .unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          let _ = resp.into_body().collect(64).await.unwrap();
          h3_answered.fetch_add(1, Ordering::SeqCst);
        }));
      }
      wait_until::<R>(
        Duration::from_secs(30),
        || connected.load(Ordering::SeqCst) >= wave_end,
        "HTTP/3 connection wave established",
      )
      .await;
    }
    wait_until::<R>(
      Duration::from_secs(30),
      || {
        connected.load(Ordering::SeqCst) == H3_FLOOD
          && h3_handle.stats().connections() >= H3_FLOOD as u64
      },
      "200 HTTP/3 connections waiting for accept",
    )
    .await;

    // Also queue one TCP connection and its HTTP/1.1 request before `serve_with_http3` begins.
    let mut tcp_client = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
    tcp_client
      .write_all(b"GET /tcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    tcp_client.flush().await.unwrap();

    let order_seq = Arc::new(AtomicUsize::new(0));
    let tcp_order = Arc::new(AtomicUsize::new(usize::MAX));
    let h3_done_at_tcp = Arc::new(AtomicUsize::new(usize::MAX));
    let order_h = Arc::clone(&order_seq);
    let tcp_order_h = Arc::clone(&tcp_order);
    let h3_ans_h = Arc::clone(&h3_answered);
    let h3_at_tcp_h = Arc::clone(&h3_done_at_tcp);

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);
    let done = StopSignal::new();
    let done_task = done.clone();
    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new()).unwrap();

    R::spawn_detached(Box::pin(async move {
      let _signal = TriggerOnDrop(done_task);
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |ex: Exchange<R::Net>| {
          let order_h = Arc::clone(&order_h);
          let tcp_order_h = Arc::clone(&tcp_order_h);
          let h3_ans_h = Arc::clone(&h3_ans_h);
          let h3_at_tcp_h = Arc::clone(&h3_at_tcp_h);
          async move {
            let pos = order_h.fetch_add(1, Ordering::SeqCst);
            let (req, resp) = ex.into_parts();
            if req.head().path() == "/tcp" {
              tcp_order_h.store(pos, Ordering::SeqCst);
              h3_at_tcp_h.store(h3_ans_h.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        },
        stop_srv.wait(),
      )
      .await;
      *open_out.lock().unwrap() = Some(open);
    }));

    let mut reply = Vec::new();
    tcp_client.read_to_end(&mut reply).await.unwrap();
    let reply_text = String::from_utf8(reply).unwrap();
    assert!(
      reply_text.starts_with("HTTP/1.1 200 OK\r\n"),
      "{reply_text}"
    );
    assert!(reply_text.ends_with("\r\n\r\nok"), "{reply_text}");

    let observed_tcp_order = tcp_order.load(Ordering::SeqCst);
    let observed_h3_at_tcp = h3_done_at_tcp.load(Ordering::SeqCst);
    assert!(
      observed_tcp_order < H3_FLOOD,
      "TCP connection was starved behind all {H3_FLOOD} H3 connections (order={observed_tcp_order})"
    );
    assert!(
      observed_h3_at_tcp < H3_FLOOD,
      "all {H3_FLOOD} H3 connections finished before TCP was answered (h3_done={observed_h3_at_tcp})"
    );

    wait_until::<R>(
      Duration::from_secs(30),
      || h3_answered.load(Ordering::SeqCst) == H3_FLOOD,
      "all 200 H3 connections answered",
    )
    .await;

    stop.trigger();
    done.wait().await;
    assert_eq!(*open_result.lock().unwrap(), Some(0));
    h3_drv_done.wait().await;
  }

  /// `h3_caps_concurrent_handlers`: a handler that answers and then waits on a gate receives
  /// `10 * limit` requests over one HTTP/3 connection; at most `limit` handlers run at once, and
  /// all requests are answered once the gate opens.
  pub async fn run_h3_caps_concurrent_handlers<R: TestRt>() {
    struct MultiGate(Mutex<(bool, Vec<Waker>)>);
    impl MultiGate {
      fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new((false, Vec::new()))))
      }
      fn trigger(&self) {
        let wakers = {
          let mut g = self.0.lock().unwrap();
          g.0 = true;
          std::mem::take(&mut g.1)
        };
        for w in wakers {
          w.wake();
        }
      }
      async fn wait(&self) {
        std::future::poll_fn(|cx| {
          let mut g = self.0.lock().unwrap();
          if g.0 {
            Poll::Ready(())
          } else {
            g.1.push(cx.waker().clone());
            Poll::Pending
          }
        })
        .await;
      }
    }

    const LIMIT: u32 = 4;
    const TOTAL: usize = (LIMIT as usize) * 10;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_limits(H3Limits::server().with_max_request_streams(LIMIT));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let gate = MultiGate::new();

    let running_h = Arc::clone(&running);
    let peak_h = Arc::clone(&peak);
    let gate_h = gate.clone();

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |exchange: Exchange<R::Net>| {
          let running = Arc::clone(&running_h);
          let peak = Arc::clone(&peak_h);
          let gate = gate_h.clone();
          async move {
            let cur = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(cur, Ordering::SeqCst);
            let (_req, responder) = exchange.into_parts();
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
            gate.wait().await;
            running.fetch_sub(1, Ordering::SeqCst);
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client);
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();

    let finished = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    for i in 0..TOTAL {
      let conn = conn.clone();
      let url = format!("{h3_origin}/req-{i}");
      let finished = Arc::clone(&finished);
      let failed = Arc::clone(&failed);
      R::spawn_detached(Box::pin(async move {
        match conn.send_request(Request::get(&url).unwrap()).await {
          Ok(resp) if resp.status() == StatusCode::OK => match resp.into_body().collect(64).await {
            Ok(body) if body == b"ok" => {
              finished.fetch_add(1, Ordering::SeqCst);
            }
            other => failed.lock().unwrap().push(format!("body {i}: {other:?}")),
          },
          other => failed.lock().unwrap().push(format!("req {i}: {other:?}")),
        }
      }));
    }

    wait_until::<R>(
      Duration::from_secs(5),
      || running.load(Ordering::SeqCst) >= LIMIT as usize,
      "initial H3 handlers entered",
    )
    .await;
    let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(150)).await;
    let peak_while_gated = peak.load(Ordering::SeqCst);
    assert!(
      peak_while_gated <= LIMIT as usize,
      "peak concurrent H3 handlers ({peak_while_gated}) exceeded stream limit ({LIMIT})"
    );

    gate.trigger();
    wait_until::<R>(
      Duration::from_secs(10),
      || finished.load(Ordering::SeqCst) == TOTAL || !failed.lock().unwrap().is_empty(),
      "all 40 H3 requests answered",
    )
    .await;
    assert!(
      failed.lock().unwrap().is_empty(),
      "request failures: {:?}",
      failed.lock().unwrap()
    );
    assert_eq!(finished.load(Ordering::SeqCst), TOTAL);
    assert!(
      peak.load(Ordering::SeqCst) <= LIMIT as usize,
      "peak concurrent H3 handlers ({}) exceeded stream limit ({LIMIT})",
      peak.load(Ordering::SeqCst)
    );

    drop(conn);
    drop(h3_pool);
    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `drain_zero_counts_queued_h3_connection`: an HTTP/3 connection sitting in `endpoint`'s
  /// accept queue when `stop` fires with `drain = 0` must be counted in the returned remainder.
  pub async fn run_drain_zero_counts_queued_h3_connection<R: TestRt>() {
    use std::task::Context;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      |exchange: Exchange<R::Net>| async move {
        let (_req, resp) = exchange.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    // Poll once so `serve_with_http3` installs its pre-handshake admission gate, then stop
    // polling it so the client connection remains queued in `endpoint`'s accept queue.
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    let dial = DialOptions::new().with_tls(tls.client);
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let _h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();

    // Wait until the connection has finished its handshake and sits in `endpoint`'s queue.
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().connections() == 1,
      "queued H3 connection established in endpoint accept queue",
    )
    .await;

    stop.trigger();
    let open = serve_fut.await;
    h3_drv_done.wait().await;

    assert_eq!(
      open, 1,
      "serve_with_http3 with drain = 0 must report the queued H3 connection"
    );
    drop(_h3_conn);
    drop(h3_pool);
  }

  async fn bind_tcp_and_udp_same_port<R: TestRt>()
  -> (<R::Net as Net>::TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..32 {
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      if let Ok(udp) = UdpSocket::bind(addr) {
        return (listener, udp, addr);
      }
    }
    panic!("could not bind TCP and UDP on the same loopback port");
  }

  fn spawn_h3_with_socket<R: TestRt>(
    udp: UdpSocket,
    options: H3ServerOptions,
  ) -> (ServerEndpoint, StopSignal) {
    let (endpoint, drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], options).unwrap();
    let done = StopSignal::new();
    let remaining = Arc::new(AtomicUsize::new(drivers.len()));
    for driver in drivers {
      let done = done.clone();
      let remaining = Arc::clone(&remaining);
      R::spawn_detached(Box::pin(async move {
        driver.await;
        if remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
          done.trigger();
        }
      }));
    }
    (endpoint, done)
  }

  /// `h3_refused_before_handshake_when_tcp_holds_limit`: when `max_connections = 1` is held by
  /// TCP, an HTTP/3 client is refused before a QUIC handshake (`stats().accepted() == 0`,
  /// `stats().refused() >= 1`) and gets its answer over TCP once the slot opens.
  pub async fn run_h3_refused_before_handshake_when_tcp_holds_limit<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let (listener, udp, addr) = bind_tcp_and_udp_same_port::<R>().await;

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, h3_drv_done) = spawn_h3_with_socket::<R>(udp, h3_opts);
    let h3_handle = endpoint.handle();

    let entered = Arc::new(AtomicUsize::new(0));
    let gate = StopSignal::new();
    let entered_h = Arc::clone(&entered);
    let gate_h = gate.clone();

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        serve_opts,
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let gate = gate_h.clone();
          async move {
            let (req, resp) = ex.into_parts();
            if req.head().path() == "/hold" {
              entered.fetch_add(1, Ordering::SeqCst);
              gate.wait().await;
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("held"))
                .await;
            } else {
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client);
    let origin_str = format!("https://127.0.0.1:{}", addr.port());
    let origin = Origin::parse(&origin_str).unwrap();

    // Hold the single connection slot with a TCP HTTP/1.1 connection.
    let tcp_holder = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::Http11])
        .with_dial(dial.clone()),
    )
    .unwrap();
    let hold_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let hold_res_t = Arc::clone(&hold_res);
    let hold_url = format!("{origin_str}/hold");
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = tcp_holder
          .send_request(
            Request::get(&hold_url)
              .unwrap()
              .with_field("connection", "close")
              .unwrap()
              .with_retry(false),
          )
          .await
          .map_err(|e| format!("tcp hold send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("tcp hold status: {:?}", resp.status()));
        }
        let body = resp
          .into_body()
          .collect(64)
          .await
          .map_err(|e| format!("tcp hold body: {e:?}"))?;
        if body != b"held" {
          return Err(format!("tcp hold body mismatch: {body:?}"));
        }
        Ok(())
      }
      .await;
      *hold_res_t.lock().unwrap() = Some(outcome);
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 1 || hold_res.lock().unwrap().is_some(),
      "TCP holder entered /hold",
    )
    .await;
    if let Some(Err(msg)) = hold_res.lock().unwrap().as_ref() {
      panic!("{msg}");
    }

    // Now send an HTTP/3-enabled client request to the same origin while TCP holds the 1 slot.
    let fallback_client = ClientHandle::<R::Net>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2, Version::Http11])
        .with_http3_at([origin])
        .with_dial(dial),
    )
    .unwrap();
    let fb_res = Arc::new(Mutex::new(None::<Result<Option<Version>, String>>));
    let fb_res_t = Arc::clone(&fb_res);
    let ok_url = format!("{origin_str}/ok");
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = fallback_client
          .send_request(Request::get(&ok_url).unwrap())
          .await
          .map_err(|e| format!("fallback send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("fallback status: {:?}", resp.status()));
        }
        let ver = resp.info().and_then(|i| i.version());
        let body = resp
          .into_body()
          .collect(64)
          .await
          .map_err(|e| format!("fallback body: {e:?}"))?;
        if body != b"ok" {
          return Err(format!("fallback body mismatch: {body:?}"));
        }
        Ok(ver)
      }
      .await;
      *fb_res_t.lock().unwrap() = Some(outcome);
    }));

    // Wait until the H3 endpoint has observed the attempt (refused or wrongly accepted).
    wait_until::<R>(
      Duration::from_secs(5),
      || {
        let stats = h3_handle.stats();
        stats.refused() >= 1 || stats.accepted() > 0
      },
      "H3 endpoint saw incoming attempt while TCP held max_connections=1",
    )
    .await;

    let stats_while_held = h3_handle.stats();
    assert_eq!(
      stats_while_held.accepted(),
      0,
      "HTTP/3 client must be refused before a handshake when max_connections=1 is held by TCP (stats={stats_while_held:?})"
    );
    assert!(
      stats_while_held.refused() >= 1,
      "expected at least one pre-handshake refusal (stats={stats_while_held:?})"
    );

    // Release the TCP holder so the client's TCP fallback gets answered.
    gate.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || hold_res.lock().unwrap().is_some() && fb_res.lock().unwrap().is_some(),
      "TCP holder and fallback client finished",
    )
    .await;
    hold_res.lock().unwrap().take().unwrap().unwrap();
    let served_over = fb_res.lock().unwrap().take().unwrap().unwrap();
    assert!(
      matches!(served_over, Some(Version::H2 | Version::Http11)),
      "expected fallback answer over TCP, got {served_over:?}"
    );
    assert_eq!(
      h3_handle.stats().accepted(),
      0,
      "no HTTP/3 handshake should have been started"
    );

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `h3_per_address_limit_normalizes_dual_stack_ipv4`: with `max_per_address = 1`, an IPv4 TCP
  /// connection from `127.0.0.1` and an IPv4 HTTP/3 client hitting a dual-stack `[::]` UDP socket
  /// (seen as `::ffff:127.0.0.1`) share the same per-address bucket.
  pub async fn run_h3_per_address_limit_normalizes_dual_stack_ipv4<R: TestRt>() {
    let dual = socket2::Socket::new(
      socket2::Domain::IPV6,
      socket2::Type::DGRAM,
      Some(socket2::Protocol::UDP),
    )
    .unwrap();
    if dual.set_only_v6(false).is_err() {
      return;
    }
    let bind_v6 = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
    if dual.bind(&socket2::SockAddr::from(bind_v6)).is_err() {
      return;
    }
    let udp: UdpSocket = dual.into();
    let udp_port = udp.local_addr().unwrap().port();
    let udp_v4_target = SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port));

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, h3_drv_done) = spawn_h3_with_socket::<R>(udp, h3_opts);
    let h3_handle = endpoint.handle();

    let entered = Arc::new(AtomicUsize::new(0));
    let gate = StopSignal::new();
    let entered_h = Arc::clone(&entered);
    let gate_h = gate.clone();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new()).unwrap();
    let serve_opts = ServeOptions::new(server_opts)
      .with_max_connections(4)
      .with_max_per_address(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        serve_opts,
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let gate = gate_h.clone();
          async move {
            let (req, resp) = ex.into_parts();
            if req.head().path() == "/hold" {
              entered.fetch_add(1, Ordering::SeqCst);
              gate.wait().await;
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("held"))
                .await;
            } else {
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    // Hold the per-address slot for `127.0.0.1` over IPv4 TCP.
    let tcp_client =
      ClientHandle::<R::Net>::new(ClientOptions::new().with_versions(&[Version::Http11])).unwrap();
    let tcp_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let tcp_res_t = Arc::clone(&tcp_res);
    let hold_url = format!("http://127.0.0.1:{}/hold", tcp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = tcp_client
          .send_request(
            Request::get(&hold_url)
              .unwrap()
              .with_field("connection", "close")
              .unwrap()
              .with_retry(false),
          )
          .await
          .map_err(|e| format!("tcp hold send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("tcp hold status: {:?}", resp.status()));
        }
        let _ = resp.into_body().collect(64).await;
        Ok(())
      }
      .await;
      *tcp_res_t.lock().unwrap() = Some(outcome);
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 1 || tcp_res.lock().unwrap().is_some(),
      "IPv4 TCP holder entered /hold",
    )
    .await;
    if let Some(Err(msg)) = tcp_res.lock().unwrap().as_ref() {
      panic!("{msg}");
    }

    // Dial the dual-stack UDP socket over IPv4 (`127.0.0.1`, arriving as `::ffff:127.0.0.1`).
    // Because per-address accounting happens once the peer proves its address (`QuicEvent::Connected`),
    // the connection is closed with `H3_EXCESSIVE_LOAD` once proven and never accepted by `serve`.
    let h3_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();
    if let Ok(conn) = connect_h3_raw::<R>(udp_v4_target, Arc::clone(&h3_cfg)).await {
      let err = conn
        .send_request(Request::get(&format!("https://127.0.0.1:{udp_port}/ok")).unwrap())
        .await;
      assert!(
        err.is_err(),
        "IPv4 H3 client on dual-stack UDP socket must be closed while 127.0.0.1 holds max_per_address=1"
      );
    }
    let stats_held = h3_handle.stats();
    assert_eq!(
      stats_held.opened(),
      0,
      "dual-stack IPv4 H3 client must never become Event::Connected while TCP holds 127.0.0.1 (stats={stats_held:?})"
    );
    assert!(
      stats_held.handshakes_failed() >= 1,
      "expected failed handshake on dual-stack per-address refusal (stats={stats_held:?})"
    );

    // Release TCP holder -> the same IPv4 H3 client now connects and gets answered cleanly.
    gate.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || tcp_res.lock().unwrap().is_some(),
      "IPv4 TCP holder finished",
    )
    .await;
    tcp_res.lock().unwrap().take().unwrap().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let h3_conn = loop {
      match connect_h3_raw::<R>(udp_v4_target, Arc::clone(&h3_cfg)).await {
        Ok(conn) => break conn,
        Err(_) if Instant::now() < deadline => {
          let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
        }
        Err(err) => panic!("IPv4 H3 on dual-stack socket failed after TCP released slot: {err:?}"),
      }
    };
    let resp = h3_conn
      .send_request(Request::get(&format!("https://127.0.0.1:{udp_port}/ok")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    drop(h3_conn);

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `h3_aborted_handshakes_and_queued_shutdown`: 1,000 failed HTTP/3 handshakes against
  /// `serve_with_http3` with `max_connections = 1` leave the slot completely free, and a gated
  /// HTTP/3 connection open at `drain = 0` releases its permit cleanly at shutdown.
  pub async fn run_h3_aborted_handshakes_and_queued_shutdown<R: TestRt>() {
    use fulmar_h3::engine::{Client as H3ClientRole, Engine as H3Engine};
    use fulmar_tls::rustls::{crypto::kx::NamedGroup, enums::ApplicationProtocol};

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(2);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        serve_opts,
        |ex: Exchange<R::Net>| async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await;
        },
        stop_srv.wait(),
      )
      .await;
      *open_out.lock().unwrap() = Some(open);
      done_task.trigger();
    }));

    // Ensure the spawned `serve_with_http3` task has polled and installed its admission gate.
    let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(20)).await;

    // Build an X25519-only client TLS config with a mismatched ALPN so the whole ClientHello fits
    // in a single Initial datagram, enters `Engine::accept` (acquiring a `ServeState` permit), and
    // fails TLS synchronously inside `endpoint.accept`.
    #[cfg(feature = "tls-aws-lc-rs")]
    let mut bad_provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    let mut bad_provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;
    bad_provider
      .kx_groups
      .to_mut()
      .retain(|g| g.name() == NamedGroup::X25519);
    let mut bad_tls =
      ClientConfig::builder_with_details(Arc::new(bad_provider), Arc::new(SystemClock))
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .unwrap();
    bad_tls.alpn_protocols = vec![ApplicationProtocol::from(b"not-h3".as_slice())];
    let bad_cfg = H3ClientConfig::new(H3ClientOptions::new(Arc::new(bad_tls))).unwrap();

    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

    const TOTAL: u64 = 1_000;
    const BATCH: u64 = 25;
    let mut sent = 0u64;
    while sent < TOTAL {
      let batch_end = (sent + BATCH).min(TOTAL);
      for _ in sent..batch_end {
        let now = Instant::now();
        let mut eng = H3Engine::<H3ClientRole>::new(Arc::clone(&bad_cfg), false, now).unwrap();
        let _ = eng.connect(now, udp_addr, "localhost").unwrap();
        let mut packet = Vec::new();
        while eng.poll_transmit(now, 1, &mut packet).is_some() {
          sender.send_to(&packet, udp_addr).unwrap();
          packet.clear();
        }
      }
      sent = batch_end;
      wait_until::<R>(
        Duration::from_secs(10),
        || h3_handle.stats().handshakes_failed() >= sent,
        "failed H3 handshakes accounted by server",
      )
      .await;
    }

    assert!(
      h3_handle.stats().handshakes_failed() >= TOTAL,
      "expected at least {TOTAL} failed handshakes, got {:?}",
      h3_handle.stats()
    );
    assert_eq!(h3_handle.stats().accepted(), 0);

    // The places must still be completely free for a real H3 connection.
    let good_cfg = H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let h3_conn = connect_h3_raw::<R>(udp_addr, good_cfg).await.unwrap();
    let resp = h3_conn
      .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", udp_addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

    // Keep the gated connection open across `stop` with `drain = 0`: `serve_with_http3` must drop
    // its permit cleanly and return `1` without hanging.
    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
    assert_eq!(*open_result.lock().unwrap(), Some(1));
    drop(h3_conn);
  }

  /// `h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace`: a driver that stops being
  /// polled after admitting a handshake must not hang `serve_with_http3` with a 100 ms drain, and
  /// the admitted handshake must be counted in the returned remainder.
  pub async fn run_h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace<R: TestRt>() {
    use fulmar_h3::engine::{Client as H3ClientRole, Engine as H3Engine};
    use futures_util::future::{Either, select};
    use std::{pin::pin, task::Context};

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let udp_addr = udp.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, mut drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], h3_opts).unwrap();
    assert_eq!(drivers.len(), 1);
    let h3_handle = endpoint.handle();
    let mut h3_drv = Box::pin(drivers.pop().unwrap());

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(100))));
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      |ex: Exchange<R::Net>| async move {
        let (_req, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    // Poll once so `serve_with_http3` installs the shared admission gate before the handshake.
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    R::spawn_detached(Box::pin(async move {
      let open = serve_fut.await;
      *open_out.lock().unwrap() = Some(open);
      done_task.trigger();
    }));

    // Send a valid QUIC Initial without ever answering Server Initial so the handshake never
    // completes, then poll `h3_drv` only until it admits that handshake and retain it unpolled.
    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let now = Instant::now();
    let mut eng = H3Engine::<H3ClientRole>::new(client_cfg, false, now).unwrap();
    let _ = eng.connect(now, udp_addr, "localhost").unwrap();
    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let mut packet = Vec::new();
    while eng.poll_transmit(now, 1, &mut packet).is_some() {
      sender.send_to(&packet, udp_addr).unwrap();
      packet.clear();
    }

    let admit_wait = pin!(std::future::poll_fn(|cx| {
      let _ = h3_drv.as_mut().poll(cx);
      if h3_handle.stats().accepted() >= 1 {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    }));
    let admit_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        select(admit_wait, admit_timeout).await,
        Either::Left(((), _))
      ),
      "H3 driver did not admit handshake within 5 s"
    );
    assert_eq!(h3_handle.stats().accepted(), 1);

    // Stop polling `h3_drv` while keeping it alive and trigger shutdown with a 100 ms drain.
    stop.trigger();
    let shutdown_wait = pin!(done.wait());
    let shutdown_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(3)));
    assert!(
      matches!(
        select(shutdown_wait, shutdown_timeout).await,
        Either::Left(((), _))
      ),
      "serve_with_http3 hung on unpolled H3 driver holding a handshake permit"
    );
    assert_eq!(
      *open_result.lock().unwrap(),
      Some(1),
      "admitted handshake held by unpolled H3 driver must be counted"
    );
    drop(h3_drv);
  }

  /// `h3_panicking_handler_clone_holds_slot_until_conn_ends`: with `max_connections = 1`, a
  /// panicking per-connection `handler.clone()` must keep the slot occupied until the first QUIC
  /// connection ends; a second client is refused before then and succeeds afterwards.
  pub async fn run_h3_panicking_handler_clone_holds_slot_until_conn_ends<R: TestRt>() {
    use futures_util::future::{Either, select};
    use std::{pin::pin, task::Context};

    struct PanicOnClone {
      armed: Arc<AtomicBool>,
      panicked: StopSignal,
    }

    impl PanicOnClone {
      fn touch(&self) {}
    }

    impl Clone for PanicOnClone {
      fn clone(&self) -> Self {
        if self.armed.swap(false, Ordering::SeqCst) {
          self.panicked.trigger();
          panic!("simulated handler clone panic");
        }
        Self {
          armed: Arc::clone(&self.armed),
          panicked: self.panicked.clone(),
        }
      }
    }

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);
    let arm_panic = Arc::new(AtomicBool::new(false));
    let panicked = StopSignal::new();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    let panic_guard = PanicOnClone {
      armed: Arc::clone(&arm_panic),
      panicked: panicked.clone(),
    };
    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      serve_opts,
      move |ex: Exchange<R::Net>| {
        panic_guard.touch();
        async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    // Poll once so the gate is installed and `serve_with_endpoint` performs its initial handler
    // clone for the TCP accept loop while `arm_panic` is still false.
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    R::spawn_detached(Box::pin(async move {
      let open = serve_fut.await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    arm_panic.store(true, Ordering::SeqCst);

    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();

    // Connect client 1 and hold its driver unpolled so it does not prematurely close on GOAWAY
    // while we probe the single connection slot with client 2.
    let (conn1, drv1) = Connecting::<R::Udp>::new(udp_addr, "localhost", Arc::clone(&client_cfg))
      .await
      .unwrap();

    let panic_wait = pin!(panicked.wait());
    let panic_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        select(panic_wait, panic_timeout).await,
        Either::Left(((), _))
      ),
      "handler clone panic did not fire on first H3 connection"
    );

    let second_while_live = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg)).await;
    // The refusal leaves before the driver makes its counts visible.
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().refused() >= 1,
      "the second client to be refused before its handshake",
    )
    .await;
    let stats_while_live = h3_handle.stats();
    assert!(
      second_while_live.is_err(),
      "second client must be refused while first connection is still live after handler clone panic (stats={stats_while_live:?})"
    );
    assert_eq!(
      stats_while_live.accepted(),
      1,
      "second client must not be admitted while first connection still holds the slot (stats={stats_while_live:?})"
    );
    assert!(
      stats_while_live.refused() >= 1,
      "second client must be refused before handshake (stats={stats_while_live:?})"
    );

    // Let client 1 read GOAWAY and close cleanly, then wait until the server retires it.
    R::spawn_detached(Box::pin(async move {
      let _ = drv1.await;
    }));
    drop(conn1);
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().connections() == 0,
      "first H3 connection ended after handler clone panic",
    )
    .await;

    // Now the single slot must be available again and serve client 2 normally.
    let conn2 = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
      .await
      .expect("second client must succeed once first connection has ended");
    let resp = conn2
      .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", udp_addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(h3_handle.stats().accepted(), 2);

    drop(conn2);
    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `h3_drain_zero_counts_handler_and_queued_connection`: with `drain = 0`, connection A still
  /// running in its handler (after its QUIC transport has retired) plus connection B sitting in
  /// `endpoint`'s accept queue must be counted together as 2.
  pub async fn run_h3_drain_zero_counts_handler_and_queued_connection<R: TestRt>() {
    use std::task::Context;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));

    let entered_a = StopSignal::new();
    let hold_a = StopSignal::new();
    let entered_a_h = entered_a.clone();
    let hold_a_h = hold_a.clone();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      move |ex: Exchange<R::Net>| {
        let entered = entered_a_h.clone();
        let hold = hold_a_h.clone();
        async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await;
          entered.trigger();
          hold.wait().await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();

    // Connection A: receives its answer, closes its QUIC transport, while handler A stays parked.
    let client_a_done = StopSignal::new();
    let client_a_done_t = client_a_done.clone();
    let cfg_a = Arc::clone(&client_cfg);
    let url_a = format!("https://127.0.0.1:{}/a", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let conn_a = connect_h3_raw::<R>(udp_addr, cfg_a).await.unwrap();
      let resp = conn_a
        .send_request(Request::get(&url_a).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      conn_a.shutdown();
      drop(conn_a);
      client_a_done_t.trigger();
    }));

    let deadline = Instant::now() + Duration::from_secs(5);
    while !(entered_a.is_triggered()
      && client_a_done.is_triggered()
      && h3_handle.stats().connections() == 0)
    {
      assert!(
        Instant::now() < deadline,
        "timed out waiting for A's transport to retire while handler A stayed parked"
      );
      assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
    }

    // Stop polling `serve_fut` so connection B remains queued inside `endpoint`'s accept queue.
    let conn_b = connect_h3_raw::<R>(udp_addr, client_cfg).await.unwrap();
    let conn_b_req = conn_b.clone();
    let url_b = format!("https://127.0.0.1:{}/b", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let _ = conn_b_req.send_request(Request::get(&url_b).unwrap()).await;
    }));
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().connections() == 1 && h3_handle.stats().opened() >= 2,
      "queued H3 connection B established in endpoint accept queue",
    )
    .await;

    stop.trigger();
    let open = serve_fut.await;
    h3_drv_done.wait().await;

    assert_eq!(
      open, 2,
      "serve_with_http3 with drain = 0 must count both A (in handler) and B (in accept queue)"
    );
    drop(conn_b);
  }

  /// `h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain`: the endpoint
  /// is shut down by its handle while a handshake hangs and its driver stops being polled, so
  /// `accept()` returns `None` before `stop`; firing `stop` with a 100 ms drain must still return
  /// and count the hanging handshake.
  pub async fn run_h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain<
    R: TestRt,
  >() {
    use fulmar_h3::engine::{Client as H3ClientRole, Engine as H3Engine};
    use futures_util::future::{Either, select};
    use std::{pin::pin, task::Context};

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let udp_addr = udp.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, mut drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], h3_opts).unwrap();
    assert_eq!(drivers.len(), 1);
    let h3_handle = endpoint.handle();
    let mut h3_drv = Box::pin(drivers.pop().unwrap());

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(100))));
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      |ex: Exchange<R::Net>| async move {
        let (_req, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    R::spawn_detached(Box::pin(async move {
      let open = serve_fut.await;
      *open_out.lock().unwrap() = Some(open);
      done_task.trigger();
    }));

    // Admit one incomplete handshake through the gate.
    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let now = Instant::now();
    let mut eng = H3Engine::<H3ClientRole>::new(client_cfg, false, now).unwrap();
    let _ = eng.connect(now, udp_addr, "localhost").unwrap();
    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let mut packet = Vec::new();
    while eng.poll_transmit(now, 1, &mut packet).is_some() {
      sender.send_to(&packet, udp_addr).unwrap();
      packet.clear();
    }

    let admit_wait = pin!(std::future::poll_fn(|cx| {
      let _ = h3_drv.as_mut().poll(cx);
      if h3_handle.stats().accepted() >= 1 {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    }));
    let admit_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        select(admit_wait, admit_timeout).await,
        Either::Left(((), _))
      ),
      "H3 driver did not admit handshake within 5 s"
    );

    // Begin `handle.shutdown(None)` before `stop`, and poll the driver just long enough to process
    // `Stop` (ending `endpoint.accept()` while the handshake sits in `Closing` awaiting Quinn's
    // close timer), then retain `h3_drv` unpolled.
    {
      let mut shut_fut = pin!(h3_handle.shutdown(None));
      assert!(shut_fut.as_mut().poll(&mut noop_cx).is_pending());
      for _ in 0..8 {
        let _ = h3_drv.as_mut().poll(&mut noop_cx);
        let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
      }

      // Let `serve_with_http3` observe `accept() == None`, then fire `stop` with 100 ms drain.
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(30)).await;
      stop.trigger();

      let shutdown_wait = pin!(done.wait());
      let shutdown_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(3)));
      assert!(
        matches!(
          select(shutdown_wait, shutdown_timeout).await,
          Either::Left(((), _))
        ),
        "serve_with_http3 hung after handle.shutdown(None) + unpolled driver + 100 ms drain"
      );
      assert_eq!(
        *open_result.lock().unwrap(),
        Some(1),
        "hanging handshake held by unpolled driver must be counted"
      );
    }
    drop(h3_drv);
  }

  /// `h3_zero_drain_waits_for_blocking_second_poll_handler`: a handler whose second poll computes
  /// synchronously for 1 second runs on a multi-worker runtime while `stop` fires with `drain = 0`
  /// on another worker; `serve_with_http3` must not return until after that poll completes.
  pub async fn run_h3_zero_drain_waits_for_blocking_second_poll_handler<R: TestRt>() {
    struct BlockOnSecondPoll<R: TestRt> {
      polled: bool,
      entered_second: StopSignal,
      finished_second: Arc<AtomicBool>,
      exchange: Option<Exchange<R::Net>>,
    }

    impl<R: TestRt> Future for BlockOnSecondPoll<R> {
      type Output = ();

      fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if !self.polled {
          self.polled = true;
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
        self.entered_second.trigger();
        std::thread::sleep(Duration::from_secs(1));
        self.finished_second.store(true, Ordering::SeqCst);
        drop(self.exchange.take());
        Poll::Ready(())
      }
    }

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));

    let entered_second = StopSignal::new();
    let finished_second = Arc::new(AtomicBool::new(false));
    let entered_h = entered_second.clone();
    let finished_h = Arc::clone(&finished_second);

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let finished_when_returned = Arc::new(AtomicBool::new(false));
    let finished_check = Arc::clone(&finished_second);
    let finished_out = Arc::clone(&finished_when_returned);

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |ex: Exchange<R::Net>| BlockOnSecondPoll::<R> {
          polled: false,
          entered_second: entered_h.clone(),
          finished_second: Arc::clone(&finished_h),
          exchange: Some(ex),
        },
        stop_srv.wait(),
      )
      .await;
      finished_out.store(finished_check.load(Ordering::SeqCst), Ordering::SeqCst);
      assert_eq!(open, 1);
      done_task.trigger();
    }));

    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let conn = connect_h3_raw::<R>(udp_addr, client_cfg).await.unwrap();
    let req_url = format!("https://127.0.0.1:{}/compute", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let _ = conn.send_request(Request::get(&req_url).unwrap()).await;
    }));

    entered_second.wait().await;
    stop.trigger();
    done.wait().await;
    assert!(
      finished_when_returned.load(Ordering::SeqCst),
      "serve_with_http3 returned while its own HTTP/3 handler poll was still executing"
    );
    h3_drv_done.wait().await;
  }

  /// `h3_foreign_gate_still_answers_and_enforces_limit`: when another caller already installed a
  /// gate on `endpoint` via `__count_with`, `serve_with_http3` logs a warning, answers requests
  /// cleanly (never dropping them for an unknown permit type), and still enforces `max_connections`
  /// via `__hold`.
  pub async fn run_h3_foreign_gate_still_answers_and_enforces_limit<R: TestRt>() {
    struct ForeignPlace;
    impl fulmar_h3::Place for ForeignPlace {
      fn proven(&self, _addr: SocketAddr) -> bool {
        true
      }
    }

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    assert!(endpoint.__count_with(Arc::new(|_proven| {
      fulmar_h3::Entry::Place(Arc::new(ForeignPlace))
    })));

    let entered = Arc::new(AtomicUsize::new(0));
    let release = StopSignal::new();
    let entered_h = Arc::clone(&entered);
    let release_h = release.clone();

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        serve_opts,
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let release = release_h.clone();
          async move {
            let (req, resp) = ex.into_parts();
            if req.head().path() == "/hold" {
              entered.fetch_add(1, Ordering::SeqCst);
              release.wait().await;
            }
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("foreign-ok"))
              .await;
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let client_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();

    // Connection 1 holds the single `max_connections = 1` place under the foreign gate.
    let conn1 = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
      .await
      .unwrap();
    let hold_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let hold_res_t = Arc::clone(&hold_res);
    let hold_url = format!("https://127.0.0.1:{}/hold", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = conn1
          .send_request(Request::get(&hold_url).unwrap())
          .await
          .map_err(|e| format!("conn1 send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("conn1 status: {:?}", resp.status()));
        }
        let body = resp
          .into_body()
          .collect(64)
          .await
          .map_err(|e| format!("conn1 body: {e:?}"))?;
        if body != b"foreign-ok" {
          return Err(format!("conn1 body mismatch: {body:?}"));
        }
        drop(conn1);
        Ok(())
      }
      .await;
      *hold_res_t.lock().unwrap() = Some(outcome);
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 1 || hold_res.lock().unwrap().is_some(),
      "first foreign-gated H3 connection entered /hold",
    )
    .await;
    if let Some(Err(msg)) = hold_res.lock().unwrap().as_ref() {
      panic!("{msg}");
    }

    // Connection 2 arrives while the 1 place is held: `serve` enforces its limit on accept and
    // drops connection 2 without answering.
    if let Ok(conn2) = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg)).await {
      let res = conn2
        .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", udp_addr.port())).unwrap())
        .await;
      assert!(
        res.is_err(),
        "second H3 connection must fail while max_connections=1 is held under foreign gate"
      );
    }

    // Release connection 1 and wait for its transport to retire -> connection 3 succeeds.
    release.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || hold_res.lock().unwrap().is_some(),
      "first foreign-gated H3 connection finished",
    )
    .await;
    hold_res.lock().unwrap().take().unwrap().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let body = loop {
      if let Ok(conn3) = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg)).await
        && let Ok(resp) = conn3
          .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", udp_addr.port())).unwrap())
          .await
      {
        assert_eq!(resp.status(), StatusCode::OK);
        break resp.into_body().collect(64).await.unwrap();
      }
      assert!(
        Instant::now() < deadline,
        "third H3 connection under foreign gate never succeeded after slot freed"
      );
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(body, b"foreign-ok");

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `h3_cancelled_unpolled_task_keeps_place_until_transport_retires`: with `max_connections = 1`
  /// and endpoint `max_connections = 2`, accepting A on a current-thread Tokio runtime that is
  /// dropped before running A's detached task cancels A before its first poll; while A's QUIC
  /// transport is still open/closing, B must be refused, and B succeeds only after A retires.
  #[cfg(feature = "tokio")]
  pub fn run_h3_cancelled_unpolled_task_keeps_place_until_transport_retires() {
    use std::task::Context;

    let rt_io = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    let rt_spawn = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let (listener, endpoint, udp_addr, h3_handle, h3_drv_done, client_cfg) =
      rt_io.block_on(async {
        let listener = <<TokioRt as TestRt>::Net as Net>::TcpListener::bind(SocketAddr::from((
          Ipv4Addr::LOCALHOST,
          0,
        )))
        .await
        .unwrap();
        let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
          .with_limits(H3Limits::server().with_max_connections(2));
        let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<TokioRt>(h3_opts);
        let h3_handle = endpoint.handle();
        let client_cfg = H3ClientConfig::new(
          H3ClientOptions::new(Arc::clone(&tls.quic_client))
            .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
        )
        .unwrap();
        (
          listener,
          endpoint,
          udp_addr,
          h3_handle,
          h3_drv_done,
          client_cfg,
        )
      });

    let server_opts =
      ServerOptions::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tls(tls.server))
        .unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();

    // Keep track of handler clones so we know the exact moment `serve_with_http3` accepted A and
    // queued its `ConnectionTask` onto `rt_spawn` (before `rt_spawn` ever polls it).
    struct CountClones(Arc<AtomicUsize>);
    impl Clone for CountClones {
      fn clone(&self) -> Self {
        self.0.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(&self.0))
      }
    }
    let clone_count = Arc::new(AtomicUsize::new(0));
    let clone_marker = CountClones(Arc::clone(&clone_count));

    let mut serve_fut = Box::pin(serve_with_http3::<agnostic_net::tokio::Net, _, _, _>(
      listener,
      endpoint,
      serve_opts,
      move |ex: Exchange<agnostic_net::tokio::Net>| {
        let _ = &clone_marker;
        async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("after-retire"))
            .await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    let mut noop_cx = Context::from_waker(Waker::noop());
    {
      let _enter = rt_spawn.enter();
      assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
    }
    // Initial poll cloned the handler once for the TCP accept loop.
    let clones_after_init = clone_count.load(Ordering::SeqCst);

    // Connect client A on `rt_io`, holding A's client driver unpolled so A's transport does not
    // immediately close on GOAWAY until we let it run.
    let (conn_a, drv_a) = rt_io.block_on(async {
      Connecting::<fulmar_h3::tokio::TokioUdp>::new(udp_addr, "localhost", Arc::clone(&client_cfg))
        .await
        .unwrap()
    });

    // Wait for the server engine to queue A in `endpoint.accept()`, then poll `serve_fut` inside
    // `rt_spawn.enter()` until `serve` accepts A (cloning the handler once more) and spawns its
    // `ConnectionTask` onto `rt_spawn` without running `rt_spawn` (A's task is queued, unpolled).
    let accept_deadline = Instant::now() + Duration::from_secs(5);
    while clone_count.load(Ordering::SeqCst) == clones_after_init {
      assert!(
        Instant::now() < accept_deadline,
        "serve_with_http3 did not accept A within 5 s"
      );
      {
        let _enter = rt_spawn.enter();
        assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
      }
      rt_io.block_on(async {
        let _ = <agnostic_net::tokio::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
      });
    }

    // Drop `rt_spawn` before it ever polls the queued task: Tokio cancels the unpolled task and
    // drops `ConnectionTask`, which drops A's `ServerConnection` (queuing `ShutdownConn`) and the
    // task's `Arc` share. Because the engine still holds its own `Arc` share of the place, A's
    // place must stay occupied until A's transport retires.
    drop(rt_spawn);

    // Client B tries to connect while A is still open/closing (awaiting GOAWAY drain) -> B MUST
    // be refused before starting a handshake.
    rt_io.block_on(async {
      let b_while_a_live = connect_h3_raw::<TokioRt>(udp_addr, Arc::clone(&client_cfg)).await;
      let stats = h3_handle.stats();
      assert!(
        b_while_a_live.is_err(),
        "client B must be refused while cancelled A's transport is still live (stats={stats:?})"
      );
      assert_eq!(
        stats.accepted(),
        1,
        "client B must not be admitted while A still holds the place (stats={stats:?})"
      );
      assert!(
        stats.refused() >= 1,
        "client B must be refused at the gate (stats={stats:?})"
      );

      // Now run A's client driver and drop `conn_a` so A's QUIC transport closes and retires.
      tokio::spawn(async move {
        let _ = drv_a.await;
      });
      drop(conn_a);
      wait_until::<TokioRt>(
        Duration::from_secs(5),
        || h3_handle.stats().connections() == 0,
        "client A retired from server",
      )
      .await;

      // Drive `serve_fut` on `rt_io` now: once A is gone, client B connects and is answered!
      let done = StopSignal::new();
      let done_t = done.clone();
      tokio::spawn(async move {
        let open = serve_fut.await;
        assert_eq!(open, 0);
        done_t.trigger();
      });

      let conn_b = connect_h3_raw::<TokioRt>(udp_addr, Arc::clone(&client_cfg))
        .await
        .expect("client B must succeed once A's transport has retired");
      let resp = conn_b
        .send_request(Request::get(&format!("https://127.0.0.1:{}/b", udp_addr.port())).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"after-retire");
      drop(conn_b);

      stop.trigger();
      done.wait().await;
      h3_drv_done.wait().await;
    });
  }

  /// `unproven_initials_do_not_lock_out_address_and_second_real_h3_closed`: with
  /// `max_per_address = 1`, 100 unproven Initial packets claiming `127.0.0.1` whose handshakes never
  /// advance do not lock out a TCP client at `127.0.0.1`; two real HTTP/3 clients from `127.0.0.1`
  /// see the second closed with `H3_EXCESSIVE_LOAD`.
  pub async fn run_unproven_initials_do_not_lock_out_address_and_second_real_h3_closed<
    R: TestRt,
  >() {
    use fulmar_h3::engine::{Client as H3ClientRole, Code as H3Code, Engine as H3Engine};
    use std::task::Context;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_connect(Some(Duration::from_secs(10))));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let entered = Arc::new(AtomicUsize::new(0));
    let release = StopSignal::new();
    let entered_h = Arc::clone(&entered);
    let release_h = release.clone();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new()).unwrap();
    let serve_opts = ServeOptions::new(server_opts)
      .with_max_connections(16)
      .with_max_per_address(1);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      serve_opts,
      move |ex: Exchange<R::Net>| {
        let entered = Arc::clone(&entered_h);
        let release = release_h.clone();
        async move {
          let (req, resp) = ex.into_parts();
          if req.head().path() == "/hold" {
            entered.fetch_add(1, Ordering::SeqCst);
            release.wait().await;
          }
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
    R::spawn_detached(Box::pin(async move {
      let open = serve_fut.await;
      let _ = open;
      done_task.trigger();
    }));

    let client_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();

    // Send 100 unproven Initial packets from `127.0.0.1` without ever answering Server Initial.
    let mut senders = Vec::with_capacity(100);
    for _ in 0..100 {
      let now = Instant::now();
      let mut eng = H3Engine::<H3ClientRole>::new(Arc::clone(&client_cfg), false, now).unwrap();
      let _ = eng.connect(now, udp_addr, "localhost").unwrap();
      let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      let mut packet = Vec::new();
      while eng.poll_transmit(now, 1, &mut packet).is_some() {
        let _ = sender.send_to(&packet, udp_addr);
        packet.clear();
      }
      senders.push(sender);
    }

    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().accepted() >= 8 && h3_handle.stats().retried() >= 1,
      "unproven Initials hit half-cap and triggered Retry",
    )
    .await;

    // A TCP client from `127.0.0.1` MUST still be served cleanly!
    let tcp_client =
      ClientHandle::<R::Net>::new(ClientOptions::new().with_versions(&[Version::Http11])).unwrap();
    let tcp_resp = tcp_client
      .send_request(
        Request::get(&format!("http://127.0.0.1:{}/tcp", tcp_addr.port()))
          .unwrap()
          .with_field("connection", "close")
          .unwrap()
          .with_retry(false),
      )
      .await
      .expect("TCP client from 127.0.0.1 must not be locked out by unproven Initials");
    assert_eq!(tcp_resp.status(), StatusCode::OK);
    assert_eq!(tcp_resp.into_body().collect(64).await.unwrap(), b"ok");
    drop(tcp_client);
    drop(senders);

    // Now establish real HTTP/3 client 1 from `127.0.0.1` (proven via Retry) and hold its slot.
    let conn1 = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
      .await
      .expect("first real H3 client must connect after answering Retry");
    let hold_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let hold_res_t = Arc::clone(&hold_res);
    let hold_url = format!("https://127.0.0.1:{}/hold", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let outcome = async {
        let resp = conn1
          .send_request(Request::get(&hold_url).unwrap())
          .await
          .map_err(|e| format!("h3 #1 send: {e:?}"))?;
        if resp.status() != StatusCode::OK {
          return Err(format!("h3 #1 status: {:?}", resp.status()));
        }
        let _ = resp
          .into_body()
          .collect(64)
          .await
          .map_err(|e| format!("h3 #1 body: {e:?}"))?;
        drop(conn1);
        Ok(())
      }
      .await;
      *hold_res_t.lock().unwrap() = Some(outcome);
    }));
    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) >= 1 || hold_res.lock().unwrap().is_some(),
      "first real H3 client entered /hold",
    )
    .await;
    if let Some(Err(msg)) = hold_res.lock().unwrap().as_ref() {
      panic!("{msg}");
    }

    // Real HTTP/3 client 2 from the same address `127.0.0.1` answers Retry (because the unproven
    // half is full) and is refused at `Engine::accept` once its address is proven (`Connect`),
    // or closed with `H3_EXCESSIVE_LOAD` if it reached `Connected`.
    let refused_before = h3_handle.stats().refused();
    match connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg)).await {
      Err(err) => {
        assert!(
          err.kind() == fulmar_http::ErrorKind::Connect
            || err.code() == Some(H3Code::EXCESSIVE_LOAD.get()),
          "second real H3 client at same address expected Connect refusal or H3_EXCESSIVE_LOAD, got {err:?}"
        );
        if err.kind() == fulmar_http::ErrorKind::Connect {
          assert!(
            h3_handle.stats().refused() > refused_before,
            "refused validated Retry client must increment refused stat"
          );
        }
      }
      Ok(conn2) => {
        let err = conn2
          .send_request(
            Request::get(&format!("https://127.0.0.1:{}/second", udp_addr.port())).unwrap(),
          )
          .await
          .expect_err("second real H3 client at same address must fail");
        assert_eq!(
          err.error().code(),
          Some(H3Code::EXCESSIVE_LOAD.get()),
          "second real H3 client expected H3_EXCESSIVE_LOAD, got {err:?}"
        );
      }
    }

    release.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || hold_res.lock().unwrap().is_some(),
      "first real H3 client finished",
    )
    .await;
    hold_res.lock().unwrap().take().unwrap().unwrap();

    stop.trigger();
    // Use `handle.shutdown(Some(Duration::ZERO))` after `stop` so the 8 still-hanging unproven
    // handshakes do not delay teardown by 10 seconds.
    let _ = h3_handle.shutdown(Some(Duration::ZERO)).await;
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in`: with 8 places,
  /// 4 unproven Initial packets take half the places, the 5th unproven Initial receives a Retry,
  /// and a real client that answers the Retry connects and is answered cleanly.
  pub async fn run_eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in<
    R: TestRt,
  >() {
    use fulmar_h3::engine::{Client as H3ClientRole, Engine as H3Engine};
    use std::task::Context;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_connect(Some(Duration::from_secs(10))));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new()).unwrap();
    let serve_opts = ServeOptions::new(server_opts).with_max_connections(8);
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      serve_opts,
      |ex: Exchange<R::Net>| async move {
        let (_req, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("proven-in"))
          .await;
      },
      async move {
        stop_srv.wait().await;
      },
    ));
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
    R::spawn_detached(Box::pin(async move {
      let _ = serve_fut.await;
      done_task.trigger();
    }));

    let client_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();

    // Send 5 unproven Initial packets without answering Server Initial / Retry.
    let mut senders = Vec::with_capacity(5);
    for idx in 0..5usize {
      let now = Instant::now();
      let mut eng = H3Engine::<H3ClientRole>::new(Arc::clone(&client_cfg), false, now).unwrap();
      let _ = eng.connect(now, udp_addr, "localhost").unwrap();
      let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      let mut packet = Vec::new();
      while eng.poll_transmit(now, 1, &mut packet).is_some() {
        sender.send_to(&packet, udp_addr).unwrap();
        packet.clear();
      }
      senders.push(sender);
      if idx < 4 {
        let want = (idx + 1) as u64;
        wait_until::<R>(
          Duration::from_secs(5),
          || h3_handle.stats().accepted() >= want,
          "first four unproven Initials accepted",
        )
        .await;
      }
    }

    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().retried() >= 1,
      "fifth unproven Initial received Retry at half-cap",
    )
    .await;
    assert_eq!(
      h3_handle.stats().accepted(),
      4,
      "at most half (4 of 8) places may be held by unproven handshakes (stats={:?})",
      h3_handle.stats()
    );

    // A real client answering the Retry gets in and receives its 200 OK answer.
    let conn = connect_h3_raw::<R>(udp_addr, client_cfg)
      .await
      .expect("client answering Retry must get in");
    let resp = conn
      .send_request(Request::get(&format!("https://127.0.0.1:{}/ok", udp_addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"proven-in");
    assert!(h3_handle.stats().retried() >= 2);
    assert_eq!(h3_handle.stats().accepted(), 5);

    drop(conn);
    drop(senders);
    stop.trigger();
    let _ = h3_handle.shutdown(Some(Duration::ZERO)).await;
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// `empty_post_with_expect_continue_does_not_retry_417`: across HTTP/1.1, HTTP/2, and HTTP/3,
  /// an empty POST with `with_expect_continue(true)` sends no `expect` line, reaches the server
  /// exactly once when answered with `417 Expectation Failed`, and returns that 417.
  pub async fn run_empty_post_with_expect_continue_does_not_retry_417<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let (listener, udp, addr) = bind_tcp_and_udp_same_port::<R>().await;
    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server));
    let (endpoint, h3_drv_done) = spawn_h3_with_socket::<R>(udp, h3_opts);

    let hits_h1 = Arc::new(AtomicUsize::new(0));
    let hits_h2 = Arc::new(AtomicUsize::new(0));
    let hits_h3 = Arc::new(AtomicUsize::new(0));
    let h1_c = Arc::clone(&hits_h1);
    let h2_c = Arc::clone(&hits_h2);
    let h3_c = Arc::clone(&hits_h3);

    let server_opts =
      ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server)).unwrap();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    R::spawn_detached(Box::pin(async move {
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |ex: Exchange<R::Net>| {
          let h1_c = Arc::clone(&h1_c);
          let h2_c = Arc::clone(&h2_c);
          let h3_c = Arc::clone(&h3_c);
          async move {
            let ver = ex.info().version();
            let (req, resp) = ex.into_parts();
            assert!(
              req.head().fields().get("expect").is_none(),
              "empty POST over {ver:?} must not send expect header"
            );
            match ver {
              Some(Version::H3) => {
                h3_c.fetch_add(1, Ordering::SeqCst);
              }
              Some(Version::H2) => {
                h2_c.fetch_add(1, Ordering::SeqCst);
              }
              _ => {
                h1_c.fetch_add(1, Ordering::SeqCst);
              }
            }
            let _ = resp
              .respond(Response::new(StatusCode::EXPECTATION_FAILED).with_body("417-once"))
              .await;
          }
        },
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client);
    let origin_str = format!("https://127.0.0.1:{}", addr.port());
    let origin = Origin::parse(&origin_str).unwrap();
    let url = format!("{origin_str}/empty-417");

    for (label, opts, hits) in [
      (
        "h1",
        ClientOptions::new()
          .with_versions(&[Version::Http11])
          .with_dial(dial.clone()),
        &hits_h1,
      ),
      (
        "h2",
        ClientOptions::new()
          .with_versions(&[Version::H2])
          .with_dial(dial.clone()),
        &hits_h2,
      ),
      (
        "h3",
        ClientOptions::new()
          .with_versions(&[Version::H2, Version::Http11])
          .with_http3_at([origin])
          .with_dial(dial),
        &hits_h3,
      ),
    ] {
      for redirects in [0u32, 3u32] {
        let before = hits.load(Ordering::SeqCst);
        let client = ClientHandle::<R::Net>::new(opts.clone().with_redirects(redirects)).unwrap();
        let req = Request::post(&url).unwrap().with_expect_continue(true);
        let resp = client
          .send_request(req)
          .await
          .unwrap_or_else(|e| panic!("{label} redirects={redirects} failed: {e:?}"));
        assert_eq!(
          resp.status(),
          StatusCode::EXPECTATION_FAILED,
          "{label} redirects={redirects}"
        );
        assert_eq!(
          resp.info().and_then(|i| i.version()),
          Some(match label {
            "h1" => Version::Http11,
            "h2" => Version::H2,
            _ => Version::H3,
          }),
          "{label} redirects={redirects} version mismatch"
        );
        assert_eq!(
          resp.into_body().collect(64).await.unwrap(),
          b"417-once",
          "{label} redirects={redirects}"
        );
        assert_eq!(
          hits.load(Ordering::SeqCst) - before,
          1,
          "{label} redirects={redirects}: empty POST receiving 417 must arrive once at server"
        );
      }
    }

    stop.trigger();
    done.wait().await;
    h3_drv_done.wait().await;
  }

  /// Dropping `serve_with_http3` in the middle of `drain` while a client still holds an HTTP/3
  /// stream open cuts the endpoint immediately and frees the UDP socket.
  pub async fn run_serve_dropped_during_drain_cuts_h3_and_frees_socket<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);

    let entered = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let entered_h = Arc::clone(&entered);
    let dropped_h = Arc::clone(&dropped);

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let drop_serve = StopSignal::new();
    let drop_serve_t = drop_serve.clone();
    let serve_dropped = StopSignal::new();
    let serve_dropped_t = serve_dropped.clone();

    R::spawn_detached(Box::pin(async move {
      let srv_fut = std::pin::pin!(serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        move |ex: Exchange<R::Net>| {
          let entered = Arc::clone(&entered_h);
          let dropped = Arc::clone(&dropped_h);
          async move {
            let _guard = DropCounter(dropped);
            let _keep = ex;
            entered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
          }
        },
        stop_srv.wait(),
      ));
      let cancel = std::pin::pin!(drop_serve_t.wait());
      let _ = futures_util::future::select(cancel, srv_fut).await;
      serve_dropped_t.trigger();
    }));

    let dial = DialOptions::new().with_tls(tls.client.clone());
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
    let h3_url = format!("{h3_origin}/hold-in-drain");
    let h3_res = Arc::new(Mutex::new(None::<Result<(), String>>));
    let h3_res_t = Arc::clone(&h3_res);
    let release_client = StopSignal::new();
    let release_client_t = release_client.clone();
    R::spawn_detached(Box::pin(async move {
      let (_body_tx, body) = fulmar_http::Body::channel(16 * 1024);
      // Keep both the streaming request body and `h3_conn` open until the test verifies the
      // server driver exited and freed its UDP socket.
      let first = h3_conn
        .send_request(Request::post(&h3_url).unwrap().with_body(body))
        .await;
      let outcome = match first {
        Err(_) => Ok(()),
        Ok(resp) if resp.status() == StatusCode::INTERNAL_SERVER_ERROR => {
          let _ = resp.into_body().collect(64).await;
          Ok(())
        }
        Ok(resp) => Err(format!(
          "unexpected H3 response after drain drop: {:?}",
          resp.status()
        )),
      };
      *h3_res_t.lock().unwrap() = Some(outcome);
      release_client_t.wait().await;
      drop(_body_tx);
      drop(h3_conn);
    }));

    wait_until::<R>(
      Duration::from_secs(5),
      || entered.load(Ordering::SeqCst) == 1,
      "H3 handler entered before stop",
    )
    .await;

    // Begin graceful drain (`gently` sends `shutdown(None)` to the HTTP/3 endpoint).
    stop.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || std::net::TcpListener::bind(tcp_addr).is_ok(),
      "TCP listener closed as drain starts",
    )
    .await;
    <R::Net as Net>::Runtime::sleep(Duration::from_millis(50)).await;
    assert!(
      UdpSocket::bind(udp_addr).is_err(),
      "UDP socket must still be bound while draining an open H3 stream"
    );

    // Drop `serve_with_http3` in the middle of its drain while the client holds its stream open.
    drop_serve.trigger();
    serve_dropped.wait().await;

    wait_until::<R>(
      Duration::from_secs(5),
      || dropped.load(Ordering::SeqCst) == 1,
      "handler dropped when serve dropped during drain",
    )
    .await;
    let drv_done = std::pin::pin!(h3_drv_done.wait());
    let limit = std::pin::pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        futures_util::future::select(drv_done, limit).await,
        futures_util::future::Either::Left(_)
      ),
      "H3 driver must exit promptly when serve is dropped during drain"
    );

    let rebind_udp = UdpSocket::bind(udp_addr);
    assert!(
      rebind_udp.is_ok(),
      "UDP socket must be free again after dropping serve during drain"
    );

    release_client.trigger();
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_res.lock().unwrap().is_some(),
      "client stream closed after serve dropped during drain",
    )
    .await;
    h3_res.lock().unwrap().take().unwrap().unwrap();
    drop(h3_pool);
  }

  /// Dropping `serve_with_http3` before its first poll while an idle HTTP/3 connection is already
  /// open closes the connection and stops the endpoint at once, without waiting for the two
  /// graceful GOAWAY waits (`>= 100 ms`).
  pub async fn run_serve_dropped_before_first_poll_closes_idle_h3_at_once<R: TestRt>() {
    fn is_send<T: Send>(_: &T) {}

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    // Open an idle HTTP/3 connection before `serve_with_http3` is even called.
    let dial = DialOptions::new().with_tls(tls.client.clone());
    let h3_pool = R::make_h3_pool(dial, H3ClientOptions::default());
    let h3_origin = Origin::parse(&format!("https://127.0.0.1:{}", udp_addr.port())).unwrap();
    let h3_conn = R::checkout_h3(&h3_pool, &h3_origin).await.unwrap();
    wait_until::<R>(
      Duration::from_secs(5),
      || h3_handle.stats().connections() >= 1,
      "idle H3 connection established before serve_with_http3",
    )
    .await;

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new().with_tls(tls.server))
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));
    let stop = StopSignal::new();

    let fut = serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      |_ex: Exchange<R::Net>| async {},
      stop.wait(),
    );
    is_send(&fut);

    // Drop the unpolled future without ever polling it.
    let dropped_at = std::time::Instant::now();
    drop(fut);

    let drv_done = std::pin::pin!(h3_drv_done.wait());
    let limit = std::pin::pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        futures_util::future::select(drv_done, limit).await,
        futures_util::future::Either::Left(_)
      ),
      "H3 driver must exit after dropping unpolled serve_with_http3"
    );
    let elapsed = dropped_at.elapsed();
    assert!(
      elapsed < Duration::from_millis(90),
      "dropping unpolled serve_with_http3 must close idle H3 at once without the two GOAWAY waits (>=100ms), took {elapsed:?}"
    );
    assert!(
      UdpSocket::bind(udp_addr).is_ok(),
      "UDP socket must be free once H3 driver exits"
    );

    let h3_url = format!("{h3_origin}/after-unpolled-drop");
    assert!(
      h3_conn
        .send_request(Request::get(&h3_url).unwrap())
        .await
        .is_err(),
      "idle H3 connection must be closed after dropping unpolled serve_with_http3"
    );
    drop(h3_conn);
    drop(h3_pool);
  }

  /// Connections already present on an HTTP/3 endpoint before `serve_with_http3` is called — both
  /// mid-handshake and already waiting in the accept queue — are counted on a forced zero-drain
  /// stop rather than returning `0`, drain cleanly (`0`) under a non-zero drain window, and count
  /// all cut-off connections (including excess queued connections above `max_connections`).
  pub async fn run_h3_prequeued_connection_counted_on_immediate_stop<R: TestRt>() {
    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let client_cfg = H3ClientConfig::new(
      H3ClientOptions::new(Arc::clone(&tls.quic_client))
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(5)))),
    )
    .unwrap();

    // Part A: 1 live H3 connection established right after `Connecting::new` (server may still be
    // finishing the handshake when `serve_with_http3` runs), `stop = ready(())`, `drain = 0` -> `1`.
    {
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
      let h3_handle = endpoint.handle();

      let conn = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
        .await
        .unwrap();
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_handle.stats().connections() >= 1,
        "live H3 connection present before serve_with_http3 (drain=0)",
      )
      .await;

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        |_ex: Exchange<R::Net>| async {},
        std::future::ready(()),
      )
      .await;
      assert_eq!(
        open, 1,
        "forced zero-drain stop must count pre-existing HTTP/3 connection as cut off"
      );

      h3_drv_done.wait().await;
      let res = conn
        .send_request(Request::get(&format!("https://127.0.0.1:{}/gone", udp_addr.port())).unwrap())
        .await;
      assert!(
        res.is_err(),
        "cut-off H3 client connection must fail subsequent requests"
      );
      drop(conn);
    }

    // Part B: 1 H3 connection proven to be queued in `endpoint` (`stats.opened() >= 1`),
    // `stop = ready(())`, `drain = 0` -> returns `1` via `__count_with`.
    {
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
      let h3_handle = endpoint.handle();

      let conn = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
        .await
        .unwrap();
      let req_done = StopSignal::new();
      let req_done_t = req_done.clone();
      let req_url = format!("https://127.0.0.1:{}/queued", udp_addr.port());
      R::spawn_detached(Box::pin(async move {
        let res = conn.send_request(Request::get(&req_url).unwrap()).await;
        assert!(res.is_err(), "cut-off queued H3 request must fail");
        drop(conn);
        req_done_t.trigger();
      }));
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_handle.stats().opened() >= 1,
        "pre-queued H3 connection reached accept queue before serve_with_http3 (drain=0)",
      )
      .await;

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        |_ex: Exchange<R::Net>| async {},
        std::future::ready(()),
      )
      .await;
      assert_eq!(
        open, 1,
        "forced zero-drain stop must count queued HTTP/3 connection exactly once"
      );

      h3_drv_done.wait().await;
      req_done.wait().await;
    }

    // Part C: 1 H3 connection queued in `endpoint`, `stop = ready(())`, non-zero drain -> `0`.
    {
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(5))));
      let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
      let h3_handle = endpoint.handle();

      let conn = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
        .await
        .unwrap();
      let req_done = StopSignal::new();
      let req_done_t = req_done.clone();
      let req_url = format!("https://127.0.0.1:{}/drain", udp_addr.port());
      R::spawn_detached(Box::pin(async move {
        let _ = conn.send_request(Request::get(&req_url).unwrap()).await;
        drop(conn);
        req_done_t.trigger();
      }));
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_handle.stats().opened() >= 1,
        "pre-queued H3 connection reached accept queue before serve_with_http3 (drain=5s)",
      )
      .await;

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(5))));
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts),
        |_ex: Exchange<R::Net>| async {},
        std::future::ready(()),
      )
      .await;
      assert_eq!(
        open, 0,
        "pre-queued HTTP/3 connection must drain cleanly within non-zero drain window"
      );

      h3_drv_done.wait().await;
      req_done.wait().await;
    }

    // Part D: 2 H3 connections queued in `endpoint` with `max_connections(1)`, `drain = 0` -> `2`
    // (both live connections are cut off by forced shutdown).
    {
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
      let h3_handle = endpoint.handle();

      let conn1 = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
        .await
        .unwrap();
      let conn2 = connect_h3_raw::<R>(udp_addr, Arc::clone(&client_cfg))
        .await
        .unwrap();
      let done1 = StopSignal::new();
      let done2 = StopSignal::new();
      let done1_t = done1.clone();
      let done2_t = done2.clone();
      let url1 = format!("https://127.0.0.1:{}/one", udp_addr.port());
      let url2 = format!("https://127.0.0.1:{}/two", udp_addr.port());
      R::spawn_detached(Box::pin(async move {
        let _ = conn1.send_request(Request::get(&url1).unwrap()).await;
        drop(conn1);
        done1_t.trigger();
      }));
      R::spawn_detached(Box::pin(async move {
        let _ = conn2.send_request(Request::get(&url2).unwrap()).await;
        drop(conn2);
        done2_t.trigger();
      }));
      wait_until::<R>(
        Duration::from_secs(5),
        || h3_handle.stats().opened() >= 2,
        "two pre-queued H3 connections reached accept queue before serve_with_http3",
      )
      .await;

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
      let open = serve_with_http3::<R::Net, _, _, _>(
        listener,
        endpoint,
        ServeOptions::new(server_opts).with_max_connections(1),
        |_ex: Exchange<R::Net>| async {},
        std::future::ready(()),
      )
      .await;
      assert_eq!(
        open, 2,
        "forced zero-drain stop with two pre-queued H3 connections must count both cut-off connections"
      );

      h3_drv_done.wait().await;
      done1.wait().await;
      done2.wait().await;
    }
  }

  /// When nobody polls the HTTP/3 drivers any more on a forced zero-drain stop, `serve_with_http3`
  /// falls back to the HTTP/3 places count after `UNPOLLED_GRACE` and combines it with TCP places.
  pub async fn run_h3_unpolled_driver_drain_zero_counts_from_places<R: TestRt>() {
    use fulmar_h3::engine::{Client as H3ClientRole, Engine as H3Engine};
    use futures_util::future::{Either, select};
    use std::{pin::pin, task::Context};

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let udp_addr = udp.local_addr().unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, mut drivers) = ServerEndpoint::new::<R::Udp>(vec![udp], h3_opts).unwrap();
    assert_eq!(drivers.len(), 1);
    let h3_handle = endpoint.handle();
    let mut h3_drv = Box::pin(drivers.pop().unwrap());

    let tcp_entered = StopSignal::new();
    let tcp_hold = StopSignal::new();
    let tcp_entered_h = tcp_entered.clone();
    let tcp_hold_h = tcp_hold.clone();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();
    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      move |_ex: Exchange<R::Net>| {
        let entered = tcp_entered_h.clone();
        let hold = tcp_hold_h.clone();
        async move {
          entered.trigger();
          hold.wait().await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    R::spawn_detached(Box::pin(async move {
      let open = serve_fut.await;
      *open_out.lock().unwrap() = Some(open);
      done_task.trigger();
    }));

    // 1. Open one TCP HTTP/1.1 connection that parks inside the handler (holding 1 TCP place).
    let mut tcp = <R::Net as Net>::TcpStream::connect(tcp_addr).await.unwrap();
    tcp
      .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
      .await
      .unwrap();
    tcp.flush().await.unwrap();
    wait_until::<R>(
      Duration::from_secs(5),
      || tcp_entered.is_triggered(),
      "TCP handler entered before stop",
    )
    .await;

    // 2. Admit one HTTP/3 handshake through the gate (holding 1 H3 place), then stop polling its
    //    driver so `EndpointHandle::shutdown(Some(Duration::ZERO))` cannot reply.
    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let now = Instant::now();
    let mut eng = H3Engine::<H3ClientRole>::new(client_cfg, false, now).unwrap();
    let _ = eng.connect(now, udp_addr, "localhost").unwrap();
    let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let mut packet = Vec::new();
    while eng.poll_transmit(now, 1, &mut packet).is_some() {
      sender.send_to(&packet, udp_addr).unwrap();
      packet.clear();
    }

    let admit_wait = pin!(std::future::poll_fn(|cx| {
      let _ = h3_drv.as_mut().poll(cx);
      if h3_handle.stats().accepted() >= 1 {
        Poll::Ready(())
      } else {
        Poll::Pending
      }
    }));
    let admit_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
    assert!(
      matches!(
        select(admit_wait, admit_timeout).await,
        Either::Left(((), _))
      ),
      "H3 driver did not admit handshake within 5 s"
    );

    stop.trigger();
    let shutdown_wait = pin!(done.wait());
    let shutdown_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(3)));
    assert!(
      matches!(
        select(shutdown_wait, shutdown_timeout).await,
        Either::Left(((), _))
      ),
      "serve_with_http3 hung with unpolled H3 driver on zero drain"
    );
    assert_eq!(
      *open_result.lock().unwrap(),
      Some(2),
      "unpolled H3 driver on zero drain must count 1 TCP place + 1 H3 place from places fallback"
    );
    drop(tcp);
    drop(h3_drv);
  }

  /// An HTTP/3 handler alone whose client has already closed and retired its QUIC transport must
  /// still be counted as `1` (never `0`) on a forced zero-drain stop.
  pub async fn run_h3_handler_alone_after_transport_retires_counts_one_on_zero_drain<R: TestRt>() {
    use std::task::Context;

    let tls = build_tls_bundle(&[Version::H2, Version::Http11]);
    let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();

    let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));
    let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
    let h3_handle = endpoint.handle();

    let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
      .unwrap()
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::ZERO)));

    let entered = StopSignal::new();
    let hold = StopSignal::new();
    let entered_h = entered.clone();
    let hold_h = hold.clone();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();

    let mut serve_fut = Box::pin(serve_with_http3::<R::Net, _, _, _>(
      listener,
      endpoint,
      ServeOptions::new(server_opts),
      move |ex: Exchange<R::Net>| {
        let entered = entered_h.clone();
        let hold = hold_h.clone();
        async move {
          let (_req, resp) = ex.into_parts();
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("done"))
            .await;
          entered.trigger();
          hold.wait().await;
        }
      },
      async move {
        stop_srv.wait().await;
      },
    ));

    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());

    let client_cfg =
      H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
    let client_done = StopSignal::new();
    let client_done_t = client_done.clone();
    let url = format!("https://127.0.0.1:{}/alone", udp_addr.port());
    R::spawn_detached(Box::pin(async move {
      let conn = connect_h3_raw::<R>(udp_addr, client_cfg).await.unwrap();
      let resp = conn
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"done");
      conn.shutdown();
      drop(conn);
      client_done_t.trigger();
    }));

    let deadline = Instant::now() + Duration::from_secs(5);
    while !(entered.is_triggered()
      && client_done.is_triggered()
      && h3_handle.stats().connections() == 0)
    {
      assert!(
        Instant::now() < deadline,
        "timed out waiting for client transport to retire while handler stayed parked"
      );
      assert!(serve_fut.as_mut().poll(&mut noop_cx).is_pending());
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(5)).await;
    }

    stop.trigger();
    let open = serve_fut.await;
    h3_drv_done.wait().await;

    assert_eq!(
      open, 1,
      "handler alone after its H3 transport retired must count as 1 (never 0) on zero drain"
    );
  }

  /// An HTTP/3 endpoint shut down with `Duration::ZERO` through a retained handle while
  /// `serve_with_http3` is draining (with no drain limit or a long drain limit) cuts off live
  /// HTTP/3 connections, so `serve_with_http3` must return `1` rather than discarding the gentle
  /// shutdown's count; without that external cutoff, a clean drain still returns `0`.
  pub async fn run_h3_external_zero_shutdown_during_gentle_drain_is_counted<R: TestRt>() {
    use futures_util::future::{Either, select};
    use std::pin::pin;

    async fn run_case<R: TestRt>(
      drain_limit: Option<Duration>,
      force_external_shutdown: bool,
    ) -> usize {
      let tls = build_tls_bundle(&[Version::Http11]);
      let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();

      let h3_opts = H3ServerOptions::new(Arc::clone(&tls.quic_server))
        .with_timeouts(Timeouts::server().with_drain(drain_limit));
      let (endpoint, udp_addr, h3_drv_done) = spawn_h3_endpoint::<R>(h3_opts);
      let h3_handle = endpoint.handle();

      let server_opts = ServerOptions::<R::Net>::new(AcceptorOptions::new())
        .unwrap()
        .with_timeouts(Timeouts::server().with_drain(drain_limit));

      let entered = StopSignal::new();
      let release = StopSignal::new();
      let entered_h = entered.clone();
      let release_h = release.clone();
      let stop = StopSignal::new();
      let stop_srv = stop.clone();
      let done = StopSignal::new();
      let done_task = done.clone();
      let open_result = Arc::new(Mutex::new(None::<usize>));
      let open_out = Arc::clone(&open_result);

      R::spawn_detached(Box::pin(async move {
        let open = serve_with_http3::<R::Net, _, _, _>(
          listener,
          endpoint,
          ServeOptions::new(server_opts),
          move |ex: Exchange<R::Net>| {
            let entered = entered_h.clone();
            let release = release_h.clone();
            async move {
              let (_req, resp) = ex.into_parts();
              entered.trigger();
              release.wait().await;
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
          },
          async move {
            stop_srv.wait().await;
          },
        )
        .await;
        *open_out.lock().unwrap() = Some(open);
        done_task.trigger();
      }));

      let client_cfg =
        H3ClientConfig::new(H3ClientOptions::new(Arc::clone(&tls.quic_client))).unwrap();
      let client_done = StopSignal::new();
      let client_done_t = client_done.clone();
      let url = format!("https://127.0.0.1:{}/hold", udp_addr.port());
      R::spawn_detached(Box::pin(async move {
        let conn = connect_h3_raw::<R>(udp_addr, client_cfg).await.unwrap();
        let res = conn.send_request(Request::get(&url).unwrap()).await;
        if force_external_shutdown {
          assert!(res.is_err(), "cut-off HTTP/3 request must fail");
        } else {
          let resp = res.expect("graceful HTTP/3 request must succeed");
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
          conn.shutdown();
        }
        drop(conn);
        client_done_t.trigger();
      }));

      wait_until::<R>(
        Duration::from_secs(5),
        || entered.is_triggered(),
        "HTTP/3 request entered handler",
      )
      .await;

      stop.trigger();
      let _ = <R::Net as Net>::Runtime::sleep(Duration::from_millis(25)).await;
      assert!(
        !done.is_triggered(),
        "serve_with_http3 must stay draining while handler holds request"
      );

      if force_external_shutdown {
        let cut = h3_handle.shutdown(Some(Duration::ZERO)).await;
        assert_eq!(
          cut, 1,
          "external zero shutdown must cut the active H3 connection"
        );
      }
      release.trigger();

      let wait_done = pin!(done.wait());
      let wait_timeout = pin!(<R::Net as Net>::Runtime::sleep(Duration::from_secs(5)));
      assert!(
        matches!(select(wait_done, wait_timeout).await, Either::Left(((), _))),
        "serve_with_http3 did not finish within 5 s (drain={drain_limit:?}, force={force_external_shutdown})"
      );
      h3_drv_done.wait().await;
      client_done.wait().await;
      open_result.lock().unwrap().unwrap()
    }

    let open_unlimited_cut = run_case::<R>(None, true).await;
    let open_long_cut = run_case::<R>(Some(Duration::from_secs(30)), true).await;
    let open_unlimited_clean = run_case::<R>(None, false).await;

    assert_eq!(
      (open_unlimited_cut, open_long_cut, open_unlimited_clean),
      (1, 1, 0),
      "serve_with_http3 must return external H3 zero-drain cutoffs on unlimited and bounded drains while returning 0 on a clean drain"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn one_program_three_versions_tokio() {
  shared::run_one_program_three_versions::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn one_program_three_versions_smol() {
  smol::block_on(shared::run_one_program_three_versions::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn stopping_loses_no_answer_over_three_tokio() {
  shared::run_stopping_loses_no_answer_over_three::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn stopping_loses_no_answer_over_three_smol() {
  smol::block_on(shared::run_stopping_loses_no_answer_over_three::<
    shared::SmolRt,
  >());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn one_count_for_all_tokio() {
  shared::run_one_count_for_all::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn one_count_for_all_smol() {
  smol::block_on(shared::run_one_count_for_all::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_drain_ends_both_tokio() {
  shared::run_the_drain_ends_both::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn the_drain_ends_both_smol() {
  smol::block_on(shared::run_the_drain_ends_both::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_endpoint_ends_alone_tokio() {
  shared::run_the_endpoint_ends_alone::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn the_endpoint_ends_alone_smol() {
  smol::block_on(shared::run_the_endpoint_ends_alone::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_is_dropped_tokio() {
  shared::run_serve_is_dropped::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn serve_is_dropped_smol() {
  smol::block_on(shared::run_serve_is_dropped::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_upgrade_in_every_version_tokio() {
  shared::run_an_upgrade_in_every_version::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn an_upgrade_in_every_version_smol() {
  smol::block_on(shared::run_an_upgrade_in_every_version::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn alt_svc_on_every_answer_tokio() {
  shared::run_alt_svc_on_every_answer::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn alt_svc_on_every_answer_smol() {
  smol::block_on(shared::run_alt_svc_on_every_answer::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[test]
fn a_flood_of_connections_tokio() {
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  rt.block_on(shared::run_a_flood_of_connections::<shared::TokioRt>());
}

#[cfg(feature = "smol")]
#[test]
fn a_flood_of_connections_smol() {
  smol::block_on(shared::run_a_flood_of_connections::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_caps_concurrent_handlers_tokio() {
  shared::run_h3_caps_concurrent_handlers::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_caps_concurrent_handlers_smol() {
  smol::block_on(shared::run_h3_caps_concurrent_handlers::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn drain_zero_counts_queued_h3_connection_tokio() {
  shared::run_drain_zero_counts_queued_h3_connection::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn drain_zero_counts_queued_h3_connection_smol() {
  smol::block_on(shared::run_drain_zero_counts_queued_h3_connection::<
    shared::SmolRt,
  >());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_refused_before_handshake_when_tcp_holds_limit_tokio() {
  shared::run_h3_refused_before_handshake_when_tcp_holds_limit::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_refused_before_handshake_when_tcp_holds_limit_smol() {
  smol::block_on(shared::run_h3_refused_before_handshake_when_tcp_holds_limit::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_per_address_limit_normalizes_dual_stack_ipv4_tokio() {
  shared::run_h3_per_address_limit_normalizes_dual_stack_ipv4::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_per_address_limit_normalizes_dual_stack_ipv4_smol() {
  smol::block_on(shared::run_h3_per_address_limit_normalizes_dual_stack_ipv4::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_aborted_handshakes_and_queued_shutdown_tokio() {
  shared::run_h3_aborted_handshakes_and_queued_shutdown::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_aborted_handshakes_and_queued_shutdown_smol() {
  smol::block_on(shared::run_h3_aborted_handshakes_and_queued_shutdown::<
    shared::SmolRt,
  >());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace_tokio() {
  shared::run_h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace::<shared::TokioRt>()
    .await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace_smol() {
  smol::block_on(
    shared::run_h3_unpolled_driver_after_handshake_bounded_by_drain_and_grace::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_panicking_handler_clone_holds_slot_until_conn_ends_tokio() {
  shared::run_h3_panicking_handler_clone_holds_slot_until_conn_ends::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_panicking_handler_clone_holds_slot_until_conn_ends_smol() {
  smol::block_on(
    shared::run_h3_panicking_handler_clone_holds_slot_until_conn_ends::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_drain_zero_counts_handler_and_queued_connection_tokio() {
  shared::run_h3_drain_zero_counts_handler_and_queued_connection::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_drain_zero_counts_handler_and_queued_connection_smol() {
  smol::block_on(
    shared::run_h3_drain_zero_counts_handler_and_queued_connection::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain_tokio() {
  shared::run_h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain::<
    shared::TokioRt,
  >()
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain_smol() {
  smol::block_on(
    shared::run_h3_endpoint_shutdown_before_stop_with_unpolled_driver_still_bounded_by_drain::<
      shared::SmolRt,
    >(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_zero_drain_waits_for_blocking_second_poll_handler_tokio() {
  shared::run_h3_zero_drain_waits_for_blocking_second_poll_handler::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_zero_drain_waits_for_blocking_second_poll_handler_smol() {
  smol::block_on(
    shared::run_h3_zero_drain_waits_for_blocking_second_poll_handler::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_foreign_gate_still_answers_and_enforces_limit_tokio() {
  shared::run_h3_foreign_gate_still_answers_and_enforces_limit::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_foreign_gate_still_answers_and_enforces_limit_smol() {
  smol::block_on(shared::run_h3_foreign_gate_still_answers_and_enforces_limit::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[test]
fn h3_cancelled_unpolled_task_keeps_place_until_transport_retires_tokio() {
  shared::run_h3_cancelled_unpolled_task_keeps_place_until_transport_retires();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn unproven_initials_do_not_lock_out_address_and_second_real_h3_closed_tokio() {
  shared::run_unproven_initials_do_not_lock_out_address_and_second_real_h3_closed::<shared::TokioRt>(
  )
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn unproven_initials_do_not_lock_out_address_and_second_real_h3_closed_smol() {
  smol::block_on(
    shared::run_unproven_initials_do_not_lock_out_address_and_second_real_h3_closed::<shared::SmolRt>(
    ),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in_tokio() {
  shared::run_eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in::<
    shared::TokioRt,
  >()
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in_smol() {
  smol::block_on(
    shared::run_eight_places_fifth_unproven_gets_retry_and_client_answering_retry_gets_in::<
      shared::SmolRt,
    >(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn empty_post_with_expect_continue_does_not_retry_417_tokio() {
  shared::run_empty_post_with_expect_continue_does_not_retry_417::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn empty_post_with_expect_continue_does_not_retry_417_smol() {
  smol::block_on(
    shared::run_empty_post_with_expect_continue_does_not_retry_417::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_dropped_during_drain_cuts_h3_and_frees_socket_tokio() {
  shared::run_serve_dropped_during_drain_cuts_h3_and_frees_socket::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn serve_dropped_during_drain_cuts_h3_and_frees_socket_smol() {
  smol::block_on(
    shared::run_serve_dropped_during_drain_cuts_h3_and_frees_socket::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn serve_dropped_before_first_poll_closes_idle_h3_at_once_tokio() {
  shared::run_serve_dropped_before_first_poll_closes_idle_h3_at_once::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn serve_dropped_before_first_poll_closes_idle_h3_at_once_smol() {
  smol::block_on(
    shared::run_serve_dropped_before_first_poll_closes_idle_h3_at_once::<shared::SmolRt>(),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_prequeued_connection_counted_on_immediate_stop_tokio() {
  shared::run_h3_prequeued_connection_counted_on_immediate_stop::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_prequeued_connection_counted_on_immediate_stop_smol() {
  smol::block_on(shared::run_h3_prequeued_connection_counted_on_immediate_stop::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_unpolled_driver_drain_zero_counts_from_places_tokio() {
  shared::run_h3_unpolled_driver_drain_zero_counts_from_places::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_unpolled_driver_drain_zero_counts_from_places_smol() {
  smol::block_on(shared::run_h3_unpolled_driver_drain_zero_counts_from_places::<shared::SmolRt>());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_handler_alone_after_transport_retires_counts_one_on_zero_drain_tokio() {
  shared::run_h3_handler_alone_after_transport_retires_counts_one_on_zero_drain::<shared::TokioRt>(
  )
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_handler_alone_after_transport_retires_counts_one_on_zero_drain_smol() {
  smol::block_on(
    shared::run_h3_handler_alone_after_transport_retires_counts_one_on_zero_drain::<shared::SmolRt>(
    ),
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h3_external_zero_shutdown_during_gentle_drain_is_counted_tokio() {
  shared::run_h3_external_zero_shutdown_during_gentle_drain_is_counted::<shared::TokioRt>().await;
}

#[cfg(feature = "smol")]
#[test]
fn h3_external_zero_shutdown_during_gentle_drain_is_counted_smol() {
  smol::block_on(
    shared::run_h3_external_zero_shutdown_during_gentle_drain_is_counted::<shared::SmolRt>(),
  );
}
