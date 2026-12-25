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

#[cfg(feature = "tokio")]
mod tokio {
  use super::run_loopback;

  #[::tokio::test]
  async fn loopback() {
    run_loopback::<agnostic_net::tokio::Net>().await;
  }
}

#[cfg(feature = "smol")]
mod smol {
  use super::run_loopback;

  #[test]
  fn loopback() {
    ::smol::block_on(run_loopback::<agnostic_net::smol::Net>());
  }
}
