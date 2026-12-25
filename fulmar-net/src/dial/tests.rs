#[cfg(feature = "tokio")]
mod tokio_dial {
  use super::super::*;
  use crate::{DialOptions, Family, Resolve};
  use agnostic_net::TcpListener as _;
  use fulmar_proto::{Scheme, Timeouts};
  use futures_util::future::pending;
  use std::{
    future::ready,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    sync::{
      Mutex,
      atomic::{AtomicUsize, Ordering},
    },
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = <TokioNet as Net>::TcpStream;
  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  struct FixedResolver(Vec<SocketAddr>);

  impl Resolve for FixedResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(ready(Ok(self.0.clone())))
    }
  }

  struct HangingResolver;

  impl Resolve for HangingResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      Box::pin(pending())
    }
  }

  struct PanicResolver;

  impl Resolve for PanicResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      panic!("resolver must not be called");
    }
  }

  struct HangingOpener;

  impl Open<TokioTcp> for HangingOpener {
    fn open(&self, _to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
      Box::pin(pending())
    }
  }

  struct PanicOpener;

  impl Open<TokioTcp> for PanicOpener {
    fn open(&self, _to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
      panic!("opener must not be called");
    }
  }

  struct DropGuard(Arc<AtomicUsize>);

  impl Drop for DropGuard {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  #[::tokio::test(start_paused = true)]
  async fn the_first_connection_wins_and_the_rest_is_dropped() {
    // Establish a real loopback TCP stream before entering the race so the winning attempt
    // resolves synchronously on the paused clock without waiting on OS I/O readiness.
    let bind_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let listener = <TokioNet as Net>::TcpListener::bind(bind_v4).await.unwrap();
    let real_addr = listener.local_addr().unwrap();
    let (preconnected_tcp, (_server_tcp, _)) = futures_util::future::try_join(
      <TokioTcp as agnostic_net::TcpStream>::connect(real_addr),
      listener.accept(),
    )
    .await
    .unwrap();

    let a6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 10001, 0, 0));
    let a4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10002));
    let b6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 10003, 0, 0));

    let dropped_a6 = Arc::new(AtomicUsize::new(0));
    let started_b6 = Arc::new(AtomicUsize::new(0));

    struct RaceOpener {
      a6: SocketAddr,
      a4: SocketAddr,
      b6: SocketAddr,
      ready_tcp: Arc<Mutex<Option<TokioTcp>>>,
      dropped_a6: Arc<AtomicUsize>,
      started_b6: Arc<AtomicUsize>,
    }

    impl Open<TokioTcp> for RaceOpener {
      fn open(&self, to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
        if to == self.a6 {
          let guard = DropGuard(Arc::clone(&self.dropped_a6));
          Box::pin(async move {
            let _guard = guard;
            pending::<io::Result<TokioTcp>>().await
          })
        } else if to == self.a4 {
          let tcp = Arc::clone(&self.ready_tcp);
          Box::pin(async move {
            ::tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(tcp.lock().unwrap().take().expect("preconnected tcp"))
          })
        } else {
          assert_eq!(to, self.b6);
          self.started_b6.fetch_add(1, Ordering::SeqCst);
          Box::pin(pending())
        }
      }
    }

    let opener = Arc::new(RaceOpener {
      a6,
      a4,
      b6,
      ready_tcp: Arc::new(Mutex::new(Some(preconnected_tcp))),
      dropped_a6: Arc::clone(&dropped_a6),
      started_b6: Arc::clone(&started_b6),
    });
    let options = DialOptions::new().with_resolver(Arc::new(FixedResolver(vec![a6, b6, a4])));
    let dialer = Dialer::<TokioNet>::with_opener(options, opener).unwrap();
    let origin = Origin::parse("http://race.example").unwrap();

    let stream = dialer.dial(&origin, &[]).await.unwrap();
    assert_eq!(stream.info().peer(), Some(real_addr));
    assert_eq!(dropped_a6.load(Ordering::SeqCst), 1);
    assert_eq!(started_b6.load(Ordering::SeqCst), 0);

    // Dropping a `dial` future in flight drops every started attempt.
    let dropped_all = Arc::new(AtomicUsize::new(0));
    struct HangCountOpener(Arc<AtomicUsize>);
    impl Open<TokioTcp> for HangCountOpener {
      fn open(
        &self,
        _to: SocketAddr,
      ) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
        let guard = DropGuard(Arc::clone(&self.0));
        Box::pin(async move {
          let _guard = guard;
          pending::<io::Result<TokioTcp>>().await
        })
      }
    }

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(FixedResolver(vec![a6, a4]))),
      Arc::new(HangCountOpener(Arc::clone(&dropped_all))),
    )
    .unwrap();
    {
      let dial_fut = dialer.dial(&origin, &[]);
      ::tokio::pin!(dial_fut);
      let _ = ::tokio::time::timeout(Duration::from_millis(300), &mut dial_fut).await;
    }
    assert_eq!(dropped_all.load(Ordering::SeqCst), 2);
  }

  #[::tokio::test(start_paused = true)]
  async fn each_step_that_hangs_ends_in_its_phase() {
    let origin = Origin::parse("http://hang.example").unwrap();

    // Hanging resolver ends in `Timeout(Resolve)` after 5 s on the paused clock.
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(HangingResolver)),
      Arc::new(PanicOpener),
    )
    .unwrap();
    let t0 = LazyTimer::<TokioRt>::now();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    let elapsed = LazyTimer::<TokioRt>::now().saturating_duration_since(t0);
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Resolve));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(6),
      "expected ~5s resolve timeout, got {elapsed:?}"
    );

    // Hanging connector ends in `Timeout(Connect)` after 10 s on the paused clock.
    let addrs = vec![
      SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 10010, 0, 0)),
      SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10011)),
    ];
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(FixedResolver(addrs))),
      Arc::new(HangingOpener),
    )
    .unwrap();
    let t0 = LazyTimer::<TokioRt>::now();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    let elapsed = LazyTimer::<TokioRt>::now().saturating_duration_since(t0);
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Connect));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(11),
      "expected ~10s connect timeout, got {elapsed:?}"
    );
  }

  #[::tokio::test(start_paused = true)]
  async fn the_first_error_is_reported() {
    let a1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80));
    let a2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 80));
    let a3 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 80));

    struct FailingOpener {
      a1: SocketAddr,
      a2: SocketAddr,
    }

    impl Open<TokioTcp> for FailingOpener {
      fn open(&self, to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
        let kind = if to == self.a1 {
          io::ErrorKind::ConnectionRefused
        } else if to == self.a2 {
          io::ErrorKind::PermissionDenied
        } else {
          io::ErrorKind::TimedOut
        };
        Box::pin(ready(Err(io::Error::from(kind))))
      }
    }

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(FixedResolver(vec![a1, a2, a3]))),
      Arc::new(FailingOpener { a1, a2 }),
    )
    .unwrap();
    let origin = Origin::parse("http://fail.example").unwrap();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    let source = std::error::Error::source(&err).expect("connect source error");
    assert!(
      source.to_string().contains('3'),
      "expected attempt count in source display: {source}"
    );
    let first_io = source
      .source()
      .expect("first io error")
      .downcast_ref::<io::Error>()
      .expect("io::Error source");
    assert_eq!(first_io.kind(), io::ErrorKind::ConnectionRefused);
  }

  #[::tokio::test]
  async fn an_address_needs_no_resolver() {
    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_resolver(Arc::new(PanicResolver))
        .with_timeouts(Timeouts::client()),
    )
    .unwrap();

    for (bind_addr, host) in [
      (
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        "127.0.0.1",
      ),
      (
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
        "::1",
      ),
    ] {
      let listener = <TokioNet as Net>::TcpListener::bind(bind_addr)
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      let origin = Origin::new(Scheme::Http, host, addr.port()).unwrap();
      let (stream_res, accept_res) =
        futures_util::future::join(dialer.dial(&origin, &[]), listener.accept()).await;
      let stream = stream_res.unwrap();
      let _ = accept_res.unwrap();
      assert_eq!(stream.info().peer(), Some(addr));
      assert_eq!(stream.info().version(), None);
    }
  }

  #[::tokio::test]
  async fn https_is_refused_before_anything_happens() {
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(PanicResolver)),
      Arc::new(PanicOpener),
    )
    .unwrap();

    // With TLS it is a host that no certificate can be for, and a version that has no name in ALPN.
    let has_tls = cfg!(any(feature = "tls-aws-lc-rs", feature = "tls-ring"));
    let refused = if has_tls {
      [
        ("https://ex~ample.com", Version::Http11),
        ("https://example.com", Version::H3),
      ]
    } else {
      [
        ("https://example.com", Version::Http11),
        ("https://127.0.0.1:443", Version::H2),
      ]
    };
    for (uri, version) in refused {
      let origin = Origin::parse(uri).unwrap();
      let err = dialer
        .dial(&origin, &[Version::Http11, version])
        .await
        .unwrap_err();
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    }
  }

  #[::tokio::test]
  async fn families() {
    let v6_only = vec![SocketAddr::V6(SocketAddrV6::new(
      Ipv6Addr::LOCALHOST,
      80,
      0,
      0,
    ))];
    let v4_only = vec![SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80))];
    let origin = Origin::parse("http://family.example").unwrap();

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(v6_only)))
        .with_family(Family::Ipv4),
      Arc::new(PanicOpener),
    )
    .unwrap();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Resolve);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new()
        .with_resolver(Arc::new(FixedResolver(v4_only)))
        .with_family(Family::Ipv6),
      Arc::new(PanicOpener),
    )
    .unwrap();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Resolve);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    // Empty resolver result is also `Resolve`.
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_resolver(Arc::new(FixedResolver(Vec::new()))),
      Arc::new(PanicOpener),
    )
    .unwrap();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Resolve);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    // Literal address of the excluded family is `Resolve` without calling the resolver.
    let literal_v4 = Origin::parse("http://127.0.0.1:80").unwrap();
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new()
        .with_resolver(Arc::new(PanicResolver))
        .with_family(Family::Ipv6),
      Arc::new(PanicOpener),
    )
    .unwrap();
    let err = dialer.dial(&literal_v4, &[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Resolve);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  #[::tokio::test]
  async fn bytes_behind_the_200() {
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    // Plain http origin: bytes sent behind the 200 head belong to the tunnel and are read first.
    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let proxy = async {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY-TUNNEL-DATA")
        .await
        .unwrap();
      sock.flush().await.unwrap();
      sock.close().await.unwrap();
    };

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new()
        .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
        .with_resolver(Arc::new(PanicResolver)),
    )
    .unwrap();
    let http_origin = Origin::parse("http://origin.example:8080").unwrap();
    assert!(dialer.is_proxied(&http_origin));

    let ((), stream_res) = futures_util::future::join(proxy, dialer.dial(&http_origin, &[])).await;
    let mut stream = stream_res.unwrap();
    assert_eq!(stream.info().peer(), Some(proxy_addr));
    let mut got = Vec::new();
    let mut tmp = [0u8; 64];
    loop {
      let n = poll_fn(|cx| stream.poll_read(cx, &mut tmp)).await.unwrap();
      if n == 0 {
        break;
      }
      got.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(got, b"EARLY-TUNNEL-DATA");

    // HTTPS origin: bytes behind the 200 head fail with Protocol and no ClientHello goes out.
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    {
      let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
      let proxy_addr = listener.local_addr().unwrap();

      let proxy = async {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        let head_end = loop {
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
          }
          let n = sock.read(&mut tmp).await.unwrap();
          assert!(n > 0);
          buf.extend_from_slice(&tmp[..n]);
        };
        assert_eq!(buf.len(), head_end);
        sock
          .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nINJECTED-PLAINTEXT")
          .await
          .unwrap();
        sock.flush().await.unwrap();

        // Client must abort/close without sending a ClientHello or any other byte.
        let mut after = Vec::new();
        let mut extra = [0u8; 256];
        loop {
          match sock.read(&mut extra).await {
            Ok(0) | Err(_) => break,
            Ok(n) => after.extend_from_slice(&extra[..n]),
          }
        }
        after
      };

      let dialer = Dialer::<TokioNet>::new(
        DialOptions::new()
          .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
          .with_resolver(Arc::new(PanicResolver)),
      )
      .unwrap();
      let https_origin = Origin::parse("https://origin.example").unwrap();
      let (after_connect, dial_res) =
        futures_util::future::join(proxy, dialer.dial(&https_origin, &[Version::Http11])).await;
      let err = dial_res.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Protocol);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert!(
        after_connect.is_empty(),
        "no ClientHello may be sent when bytes sit behind 200, got {} bytes",
        after_connect.len()
      );
    }
  }

  #[::tokio::test]
  async fn the_proxy_resolves() {
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    struct ProxyOnlyResolver {
      proxy_host: &'static str,
      proxy_addr: SocketAddr,
      calls: Arc<AtomicUsize>,
    }

    impl Resolve for ProxyOnlyResolver {
      fn resolve(
        &self,
        host: &str,
        port: u16,
      ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        assert_eq!(
          host, self.proxy_host,
          "resolver must only be asked for the proxy host, never the origin {host:?}"
        );
        assert_eq!(port, self.proxy_addr.port());
        self.calls.fetch_add(1, Ordering::SeqCst);
        let addr = self.proxy_addr;
        Box::pin(ready(Ok(vec![addr])))
      }
    }

    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));

    // Include an IP/CIDR no_proxy entry: matching a hostname origin against it must never resolve
    // the origin either.
    let proxy_opts = ProxyOptions::new(&format!("http://proxy.internal:{}", proxy_addr.port()))
      .unwrap()
      .with_no_proxy("10.0.0.0/8, 127.0.0.1")
      .unwrap();
    let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_proxy(proxy_opts).with_resolver(
      Arc::new(ProxyOnlyResolver {
        proxy_host: "proxy.internal",
        proxy_addr,
        calls: Arc::clone(&calls),
      }),
    ))
    .unwrap();

    let origin = Origin::parse("http://never-resolve.origin.invalid:8080").unwrap();
    assert!(dialer.is_proxied(&origin));

    // 1. CONNECT tunnel resolves only the proxy host.
    let accept_connect = async {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      assert!(
        buf.starts_with(b"CONNECT never-resolve.origin.invalid:8080 HTTP/1.1\r\n"),
        "unexpected connect head"
      );
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      sock.flush().await.unwrap();
    };
    let ((), stream_res) =
      futures_util::future::join(accept_connect, dialer.dial(&origin, &[])).await;
    let stream = stream_res.unwrap();
    assert_eq!(stream.info().peer(), Some(proxy_addr));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Forward proxy dial also resolves only the proxy host.
    let accept_forward = async {
      let (_sock, _) = listener.accept().await.unwrap();
    };
    let ((), forward_res) =
      futures_util::future::join(accept_forward, dialer.dial_forward(&origin)).await;
    let forward = forward_res
      .unwrap()
      .expect("http origin uses forward proxy");
    let (fwd_stream, auth) = forward.into_parts();
    assert_eq!(fwd_stream.info().peer(), Some(proxy_addr));
    assert!(auth.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
  }

  #[::tokio::test(start_paused = true)]
  async fn a_silent_proxy() {
    use futures_util::AsyncWriteExt;

    struct OneShotOpener(Arc<Mutex<Option<TokioTcp>>>);

    impl Open<TokioTcp> for OneShotOpener {
      fn open(
        &self,
        _to: SocketAddr,
      ) -> Pin<Box<dyn Future<Output = io::Result<TokioTcp>> + Send>> {
        let tcp = self.0.lock().unwrap().take().expect("preconnected tcp");
        Box::pin(ready(Ok(tcp)))
      }
    }

    let origin = Origin::parse("http://silent-origin.example:8080").unwrap();

    // 1. Proxy hangs at TCP connect -> Timeout(Connect) at 10,000 ms.
    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_proxy(ProxyOptions::new("http://127.0.0.1:8888").unwrap()),
      Arc::new(HangingOpener),
    )
    .unwrap();
    let t0 = LazyTimer::<TokioRt>::now();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    let elapsed = LazyTimer::<TokioRt>::now().saturating_duration_since(t0);
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Connect));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(11),
      "expected 10,000 ms connect timeout, got {elapsed:?}"
    );

    // 2. Proxy accepts TCP and stays silent before sending any answer -> Timeout(Proxy) at 10,000 ms.
    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();
    let (client_tcp, (_server_tcp, _)) = futures_util::future::try_join(
      <TokioTcp as agnostic_net::TcpStream>::connect(addr),
      listener.accept(),
    )
    .await
    .unwrap();

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_proxy(ProxyOptions::new(&format!("http://{addr}")).unwrap()),
      Arc::new(OneShotOpener(Arc::new(Mutex::new(Some(client_tcp))))),
    )
    .unwrap();
    let t0 = LazyTimer::<TokioRt>::now();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    let elapsed = LazyTimer::<TokioRt>::now().saturating_duration_since(t0);
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(11),
      "expected 10,000 ms proxy timeout before answer, got {elapsed:?}"
    );

    // 3. Proxy sends only part of the answer and stalls -> Timeout(Proxy) at 10,000 ms.
    let (client_tcp, (mut server_tcp, _)) = futures_util::future::try_join(
      <TokioTcp as agnostic_net::TcpStream>::connect(addr),
      listener.accept(),
    )
    .await
    .unwrap();
    let partial = b"HTTP/1.1 200 Connection ";
    server_tcp.write_all(partial).await.unwrap();
    server_tcp.flush().await.unwrap();
    let mut peek_buf = [0u8; 32];
    while agnostic_net::TcpStream::peek(&client_tcp, &mut peek_buf)
      .await
      .unwrap()
      < partial.len()
    {}

    let dialer = Dialer::<TokioNet>::with_opener(
      DialOptions::new().with_proxy(ProxyOptions::new(&format!("http://{addr}")).unwrap()),
      Arc::new(OneShotOpener(Arc::new(Mutex::new(Some(client_tcp))))),
    )
    .unwrap();
    let t0 = LazyTimer::<TokioRt>::now();
    let err = dialer.dial(&origin, &[]).await.unwrap_err();
    let elapsed = LazyTimer::<TokioRt>::now().saturating_duration_since(t0);
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(11),
      "expected 10,000 ms proxy timeout mid-answer, got {elapsed:?}"
    );
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn exchange_one_megabyte<T: agnostic_net::TcpStream>(
  stream: &mut super::NetStream<T>,
  send: &[u8],
) -> Vec<u8> {
  use std::{future::poll_fn, io::IoSlice, task::Poll};

  let mut sent = 0usize;
  let mut shutdown_done = false;
  let mut recv = Vec::with_capacity(send.len());
  let mut eof = false;
  let mut buf = [0u8; 16 * 1024];

  poll_fn(|cx| {
    loop {
      let mut moved = false;

      if sent < send.len() {
        let rest = &send[sent..];
        let mid = rest.len().min(4096);
        let parts = [
          IoSlice::new(&rest[..mid]),
          IoSlice::new(&rest[mid..rest.len().min(mid + 4096)]),
        ];
        match stream.poll_write(cx, &parts) {
          Poll::Ready(Ok(n)) => {
            assert!(n > 0);
            sent += n;
            moved = true;
          }
          Poll::Ready(Err(err)) => panic!("write failed: {err:?}"),
          Poll::Pending => {}
        }
      } else if !shutdown_done {
        match stream.poll_shutdown(cx) {
          Poll::Ready(Ok(())) => {
            shutdown_done = true;
            moved = true;
          }
          Poll::Ready(Err(err)) => panic!("shutdown failed: {err:?}"),
          Poll::Pending => {}
        }
      }

      if !eof {
        match stream.poll_read(cx, &mut buf) {
          Poll::Ready(Ok(0)) => {
            eof = true;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            recv.extend_from_slice(&buf[..n]);
            moved = true;
          }
          Poll::Ready(Err(err)) => panic!("read failed: {err:?}"),
          Poll::Pending => {}
        }
      }

      if shutdown_done && eof {
        return Poll::Ready(());
      }
      if !moved {
        return Poll::Pending;
      }
    }
  })
  .await;

  stream.settle();
  recv
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn run_loopback<N: agnostic_net::Net>() {
  use super::{Acceptor, AcceptorOptions, DialOptions, Dialer, NetStream};
  use crate::testing::MockDuplex;
  use agnostic_net::TcpListener as _;
  use fulmar_proto::{ConnectInfo, InputEnd, Origin, Scheme};
  use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

  const ONE_MB: usize = 1024 * 1024;
  let client_data: Vec<u8> = (0..ONE_MB).map(|i| (i % 251) as u8).collect();
  let server_data: Vec<u8> = (0..ONE_MB).map(|i| ((i * 7 + 13) % 251) as u8).collect();

  // Verify a boxed stream reports `is_write_vectored() == false`.
  let (duplex, _) = MockDuplex::new();
  let boxed: NetStream<N::TcpStream> = NetStream::boxed(duplex, ConnectInfo::new(None));
  assert!(!boxed.is_write_vectored());

  let dialer = Dialer::<N>::new(DialOptions::new()).unwrap();
  let acceptor = Acceptor::<N>::new(AcceptorOptions::new()).unwrap();

  for (bind_addr, host) in [
    (
      SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
      "127.0.0.1",
    ),
    (
      SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
      "::1",
    ),
  ] {
    let listener = N::TcpListener::bind(bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = Origin::new(Scheme::Http, host, addr.port()).unwrap();

    let (client_res, accept_res) = futures_util::future::join(
      dialer.dial(&origin, &[fulmar_proto::Version::Http11]),
      async {
        let (tcp, _) = listener.accept().await.unwrap();
        acceptor.accept(tcp).await
      },
    )
    .await;

    let mut client = client_res.unwrap();
    let mut server = accept_res.unwrap();

    assert!(client.is_write_vectored());
    assert!(server.is_write_vectored());
    assert_eq!(client.info().peer(), Some(addr));
    assert!(client.info().local().is_some());
    assert_eq!(client.info().version(), None);
    assert!(server.info().peer().is_some());
    assert_eq!(server.info().local(), Some(addr));
    assert_eq!(server.info().version(), None);

    let (client_got, server_got) = futures_util::future::join(
      exchange_one_megabyte(&mut client, &client_data),
      exchange_one_megabyte(&mut server, &server_data),
    )
    .await;

    assert_eq!(client_got, server_data);
    assert_eq!(server_got, client_data);
    assert_eq!(client.input_end(), Some(InputEnd::Clean));
    assert_eq!(server.input_end(), Some(InputEnd::Clean));
    assert_eq!(client.progress().taken(), ONE_MB as u64);
    assert_eq!(client.progress().exposed(), ONE_MB as u64);
    assert_eq!(client.progress().wire(), ONE_MB as u64);
  }
}

#[cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
async fn relay_bidirectional<S>(mut a: S, mut b: S)
where
  S: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin,
{
  use futures_util::{AsyncRead, AsyncWrite};
  use std::{future::poll_fn, pin::Pin, task::Poll};

  let mut a_to_b = vec![0u8; 16 * 1024];
  let (mut ab_pos, mut ab_len, mut a_eof, mut b_closed) = (0usize, 0usize, false, false);
  let mut b_to_a = vec![0u8; 16 * 1024];
  let (mut ba_pos, mut ba_len, mut b_eof, mut a_closed) = (0usize, 0usize, false, false);

  poll_fn(|cx| {
    loop {
      let mut moved = false;

      if ab_pos == ab_len && !a_eof {
        ab_pos = 0;
        ab_len = 0;
        match Pin::new(&mut a).poll_read(cx, &mut a_to_b) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            a_eof = true;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ab_len = n;
            moved = true;
          }
          Poll::Pending => {}
        }
      }
      if ab_pos < ab_len && !b_closed {
        match Pin::new(&mut b).poll_write(cx, &a_to_b[ab_pos..ab_len]) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            b_closed = true;
            a_eof = true;
            ab_pos = ab_len;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ab_pos += n;
            moved = true;
          }
          Poll::Pending => {}
        }
      } else if a_eof && ab_pos == ab_len && !b_closed {
        match Pin::new(&mut b).poll_close(cx) {
          Poll::Ready(_) => {
            b_closed = true;
            moved = true;
          }
          Poll::Pending => {}
        }
      }

      if ba_pos == ba_len && !b_eof {
        ba_pos = 0;
        ba_len = 0;
        match Pin::new(&mut b).poll_read(cx, &mut b_to_a) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            b_eof = true;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ba_len = n;
            moved = true;
          }
          Poll::Pending => {}
        }
      }
      if ba_pos < ba_len && !a_closed {
        match Pin::new(&mut a).poll_write(cx, &b_to_a[ba_pos..ba_len]) {
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            a_closed = true;
            b_eof = true;
            ba_pos = ba_len;
            moved = true;
          }
          Poll::Ready(Ok(n)) => {
            ba_pos += n;
            moved = true;
          }
          Poll::Pending => {}
        }
      } else if b_eof && ba_pos == ba_len && !a_closed {
        match Pin::new(&mut a).poll_close(cx) {
          Poll::Ready(_) => {
            a_closed = true;
            moved = true;
          }
          Poll::Pending => {}
        }
      }

      if a_closed && b_closed {
        return Poll::Ready(());
      }
      if !moved {
        return Poll::Pending;
      }
    }
  })
  .await;
}

#[cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
async fn run_tls_through_the_tunnel<N: agnostic_net::Net>() {
  use super::{Acceptor, AcceptorOptions, DialOptions, Dialer, ProxyOptions, TlsClient, TlsServer};
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_proto::{ErrorKind, InputEnd, Origin, RetryClass, Scheme, Version};
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::PrivateKeyDer,
    },
  };
  use futures_util::{AsyncReadExt, AsyncWriteExt};
  use std::sync::Arc;

  #[allow(clippy::vec_init_then_push)]
  let providers: Vec<CryptoProvider> = {
    let mut list = Vec::new();
    #[cfg(feature = "tls-aws-lc-rs")]
    list.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-ring")]
    list.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    list
  };
  assert!(!providers.is_empty());

  const ONE_MB: usize = 1024 * 1024;
  let client_data: Vec<u8> = (0..ONE_MB).map(|i| (i % 251) as u8).collect();
  let server_data: Vec<u8> = (0..ONE_MB).map(|i| ((i * 7 + 13) % 251) as u8).collect();

  let build_pair = |provider: &CryptoProvider, cert_host: &str, alpn: &[Version]| {
    let certified = rcgen::generate_simple_self_signed(vec![cert_host.to_owned()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let client_cfg =
      ClientConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let tls_client = TlsClient::from_config(Arc::new(client_cfg));

    let identity = Identity::from_cert_chain(vec![cert_der]).unwrap();
    let server_cfg =
      ServerConfig::builder_with_details(Arc::new(provider.clone()), Arc::new(SystemClock))
        .with_no_client_auth()
        .with_single_cert(Arc::new(identity), key_der)
        .unwrap();
    let tls_server = TlsServer::from_config(server_cfg, alpn).unwrap();
    let acceptor = Acceptor::<N>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
    (tls_client, acceptor)
  };

  for provider in &providers {
    // 1. Valid certificate for origin.example, ALPN H2, 1 MB bidirectional traffic.
    let (tls_client, acceptor) =
      build_pair(provider, "origin.example", &[Version::H2, Version::Http11]);
    let origin_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let proxy_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let expected_connect = format!("CONNECT origin.example:{} HTTP/1.1\r\n", origin_addr.port());
    let proxy_task = async {
      let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client_sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      assert!(
        buf.starts_with(expected_connect.as_bytes()),
        "proxy saw unexpected CONNECT head"
      );
      let origin_sock = N::TcpStream::connect(origin_addr).await.unwrap();
      client_sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      client_sock.flush().await.unwrap();
      relay_bidirectional(client_sock, origin_sock).await;
    };

    let origin_task = async {
      let (tcp, _) = origin_listener.accept().await.unwrap();
      let mut server = acceptor.accept(tcp).await.unwrap();
      assert_eq!(server.info().version(), Some(Version::H2));
      let got = exchange_one_megabyte(&mut server, &server_data).await;
      assert_eq!(got, client_data);
      assert_eq!(server.input_end(), Some(InputEnd::Clean));
    };

    let dialer = Dialer::<N>::new(
      DialOptions::new()
        .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
        .with_tls(tls_client),
    )
    .unwrap();
    let origin = Origin::new(Scheme::Https, "origin.example", origin_addr.port()).unwrap();
    let client_task = async {
      let mut stream = dialer
        .dial(&origin, &[Version::H2, Version::Http11])
        .await
        .unwrap();
      assert_eq!(stream.info().peer(), Some(proxy_addr));
      assert_eq!(stream.info().version(), Some(Version::H2));
      assert_eq!(
        stream.info().tls().unwrap().server_name(),
        Some("origin.example")
      );
      let got = exchange_one_megabyte(&mut stream, &client_data).await;
      assert_eq!(got, server_data);
      assert_eq!(stream.input_end(), Some(InputEnd::Clean));
    };

    futures_util::future::join3(proxy_task, origin_task, client_task).await;

    // 2. Certificate issued for the proxy address (`127.0.0.1`) must fail against `origin.example`.
    let (tls_client, acceptor) = build_pair(provider, "127.0.0.1", &[Version::Http11]);
    let origin_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let proxy_listener = N::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let proxy_task = async {
      let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client_sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      let origin_sock = N::TcpStream::connect(origin_addr).await.unwrap();
      client_sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      client_sock.flush().await.unwrap();
      relay_bidirectional(client_sock, origin_sock).await;
    };
    let origin_task = async {
      let (tcp, _) = origin_listener.accept().await.unwrap();
      let _ = acceptor.accept(tcp).await;
    };
    let dialer = Dialer::<N>::new(
      DialOptions::new()
        .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
        .with_tls(tls_client),
    )
    .unwrap();
    let origin = Origin::new(Scheme::Https, "origin.example", origin_addr.port()).unwrap();
    let client_task = async {
      let err = dialer.dial(&origin, &[Version::Http11]).await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Tls);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    };

    futures_util::future::join3(proxy_task, origin_task, client_task).await;
  }
}

#[cfg(feature = "tokio")]
mod tokio {
  use super::run_loopback;

  #[::tokio::test]
  async fn loopback() {
    run_loopback::<agnostic_net::tokio::Net>().await;
  }

  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[::tokio::test]
  async fn tls_through_the_tunnel() {
    super::run_tls_through_the_tunnel::<agnostic_net::tokio::Net>().await;
  }
}

#[cfg(feature = "smol")]
mod smol {
  use super::run_loopback;

  #[test]
  fn loopback() {
    ::smol::block_on(run_loopback::<agnostic_net::smol::Net>());
  }

  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  #[test]
  fn tls_through_the_tunnel() {
    ::smol::block_on(super::run_tls_through_the_tunnel::<agnostic_net::smol::Net>());
  }
}
