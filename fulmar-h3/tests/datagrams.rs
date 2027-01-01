//! Real-socket loopback tests for HTTP/3 datagrams and `examples/udp_proxy.rs` on both `tokio`
//! and `smol`.
#![cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

// The example binary also defines `main` and `build_tls_server`, while this test invokes
// `handle_exchange`.
#[allow(dead_code)]
#[path = "../examples/udp_proxy.rs"]
mod udp_proxy;

use core::{future::Future, pin::Pin, time::Duration};
use fulmar_h3::{
  ClientOptions, Connecting, Limits, ServerEndpoint, ServerOptions, Udp, engine::ClientConfig,
};
use fulmar_proto::{ErrorKind, Fields, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  io::Write as _,
  net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket},
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  thread,
  time::Instant,
};

trait TestRuntime: Send + Sync + 'static {
  type Udp: Udp;
  type ProxySock: udp_proxy::ProxyUdp + Send + Sync + 'static;
  type Join<T: Send + 'static>: Future<Output = T> + Send + 'static;
  const NAME: &'static str;

  fn block_on<F: Future>(fut: F) -> F::Output;
  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static;
  fn timeout<'a, F>(
    dur: Duration,
    fut: F,
  ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
  where
    F: Future + Send + 'a,
    F::Output: Send + 'a;
}

#[cfg(feature = "tokio")]
struct TokioJoin<T>(tokio::task::JoinHandle<T>);

#[cfg(feature = "tokio")]
impl<T> Future for TokioJoin<T> {
  type Output = T;

  fn poll(
    mut self: Pin<&mut Self>,
    cx: &mut core::task::Context<'_>,
  ) -> core::task::Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
  }
}

#[cfg(feature = "tokio")]
enum TokioRt {}

#[cfg(feature = "tokio")]
impl TestRuntime for TokioRt {
  type Udp = fulmar_h3::tokio::TokioUdp;
  type ProxySock = tokio::net::UdpSocket;
  type Join<T: Send + 'static> = TokioJoin<T>;
  const NAME: &'static str = "tokio";

  fn block_on<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
      .worker_threads(4)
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
    drop(tokio::spawn(fut));
  }

  fn timeout<'a, F>(
    dur: Duration,
    fut: F,
  ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
  where
    F: Future + Send + 'a,
    F::Output: Send + 'a,
  {
    Box::pin(async move { tokio::time::timeout(dur, fut).await.ok() })
  }
}

#[cfg(feature = "smol")]
enum SmolRt {}

#[cfg(feature = "smol")]
impl TestRuntime for SmolRt {
  type Udp = fulmar_h3::smol::SmolUdp;
  type ProxySock = async_io::Async<std::net::UdpSocket>;
  type Join<T: Send + 'static> = smol::Task<T>;
  const NAME: &'static str = "smol";

  fn block_on<F: Future>(fut: F) -> F::Output {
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

  fn timeout<'a, F>(
    dur: Duration,
    fut: F,
  ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
  where
    F: Future + Send + 'a,
    F::Output: Send + 'a,
  {
    Box::pin(async move {
      match futures_util::future::select(
        Box::pin(fut),
        Box::pin(async move {
          let _ = smol::Timer::after(dur).await;
        }),
      )
      .await
      {
        futures_util::future::Either::Left((out, _)) => Some(out),
        futures_util::future::Either::Right(_) => None,
      }
    })
  }
}

fn fast_provider() -> Arc<CryptoProvider> {
  #[cfg(feature = "tls-aws-lc-rs")]
  let base = &fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let base = &fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

  let mut p = base.clone();
  p.kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  Arc::new(p)
}

fn make_tls() -> (Arc<RustlsClientConfig>, Arc<RustlsServerConfig>) {
  let provider = fast_provider();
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

fn run_through_our_proxy<R: TestRuntime>() {
  R::block_on(async {
    // 1. Real loopback UDP echo server on an ephemeral port.
    let echo_sock = StdUdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let echo_port = echo_sock.local_addr().unwrap().port();
    echo_sock
      .set_read_timeout(Some(Duration::from_millis(50)))
      .unwrap();
    let echo_stop = Arc::new(AtomicBool::new(false));
    let echo_count = Arc::new(AtomicU64::new(0));
    let echo_thread = {
      let stop = echo_stop.clone();
      let count = echo_count.clone();
      thread::spawn(move || {
        let mut buf = [0u8; 65_535];
        while !stop.load(Ordering::Acquire) {
          if let Ok((n, src)) = echo_sock.recv_from(&mut buf) {
            count.fetch_add(1, Ordering::Relaxed);
            let _ = echo_sock.send_to(&buf[..n], src);
          }
        }
      })
    };

    // 2. Start `fulmar-h3` proxy server running `examples/udp_proxy.rs::handle_exchange`.
    let (c_tls, s_tls) = make_tls();
    let srv_sock = StdUdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let (mut ep, drivers) = ServerEndpoint::new::<R::Udp>(
      vec![srv_sock],
      ServerOptions::new(s_tls)
        .with_extended_connect(true)
        .with_limits(Limits::server().with_datagram_buffer(256 * 1024))
        .with_timeouts(Timeouts::server()),
    )
    .unwrap();
    let server_addr = ep.local_addr();
    let srv_handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();
    let accept_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        R::spawn_detached(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            R::spawn_detached(udp_proxy::handle_exchange::<R::ProxySock>(ex));
          }
        });
      }
    });

    // 3. Connect client with datagrams enabled.
    let c_cfg = ClientConfig::new(
      ClientOptions::new(c_tls)
        .with_limits(Limits::client().with_datagram_buffer(256 * 1024))
        .with_timeouts(Timeouts::client()),
    )
    .unwrap();
    let (cli, cli_drv) = R::timeout(
      Duration::from_secs(10),
      Connecting::<R::Udp>::new(server_addr, "localhost", c_cfg),
    )
    .await
    .expect("connect timeout")
    .unwrap();
    let cli_drv_task = R::spawn(cli_drv);

    // 4. Non-loopback target is refused with `ProxyRefused` (403 Forbidden).
    let refused = R::timeout(
      Duration::from_secs(10),
      cli.connect_udp("localhost", "192.0.2.1", 5353, Fields::new()),
    )
    .await
    .expect("refusal timeout")
    .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::ProxyRefused);
    assert_eq!(refused.head().unwrap().status(), StatusCode::FORBIDDEN);

    // 5. Question and answer over real UDP through the example proxy.
    let mut tunnel = R::timeout(
      Duration::from_secs(10),
      cli.connect_udp("localhost", "127.0.0.1", echo_port, Fields::new()),
    )
    .await
    .expect("connect_udp timeout")
    .unwrap();
    tunnel.send(b"hello-udp-proxy").unwrap();
    let first_reply = R::timeout(Duration::from_secs(5), tunnel.recv())
      .await
      .expect("first reply timeout")
      .unwrap();
    assert_eq!(first_reply.as_ref(), b"hello-udp-proxy");

    // 6. 10,000 packets each way through real loopback UDP, checking accounting and reporting
    // time and losses.
    const TOTAL: u32 = 10_000;
    let started = Instant::now();
    let mut sent = 0u32;
    let mut received = 0u32;
    let mut idle_since: Option<Instant> = None;
    let loop_deadline = Instant::now() + Duration::from_secs(20);
    while received < TOTAL && Instant::now() < loop_deadline {
      if sent < TOTAL {
        let burst = (TOTAL - sent).min(32);
        for _ in 0..burst {
          let mut pkt = [0u8; 64];
          pkt[..4].copy_from_slice(&sent.to_be_bytes());
          tunnel.send(&pkt).unwrap();
          sent += 1;
        }
      }
      // Drain arrived replies without blocking too long while sending remains.
      let wait = if sent < TOTAL {
        Duration::from_micros(500)
      } else {
        Duration::from_millis(200)
      };
      match R::timeout(wait, tunnel.recv()).await {
        Some(Ok(pkt)) => {
          assert_eq!(pkt.len(), 64);
          let seq = u32::from_be_bytes(pkt[..4].try_into().unwrap());
          assert!(seq < TOTAL);
          received += 1;
          idle_since = None;
        }
        Some(Err(err)) => panic!("unexpected tunnel recv error: {err}"),
        None => {
          if sent >= TOTAL {
            let since = *idle_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_millis(400) {
              break;
            }
          }
        }
      }
    }
    let elapsed = started.elapsed();
    let echoed = echo_count.load(Ordering::Relaxed);
    let cs = cli.stats();
    let ss = srv_handle.stats();
    let losses = u64::from(TOTAL).saturating_sub(u64::from(received));

    let _ = writeln!(
      std::io::stderr(),
      "through_our_proxy ({}): elapsed={:.3}s sent={TOTAL} echoed={echoed} recv={received} losses={losses} cli_out={} cli_in={} cli_drop_out={} cli_drop_in={} srv_in={} srv_out={} srv_drop_in={} srv_drop_out={}",
      R::NAME,
      elapsed.as_secs_f64(),
      cs.http_datagrams_out(),
      cs.http_datagrams_in(),
      cs.http_datagrams_dropped_out(),
      cs.http_datagrams_dropped_in(),
      ss.http_datagrams_in(),
      ss.http_datagrams_out(),
      ss.http_datagrams_dropped_in(),
      ss.http_datagrams_dropped_out(),
    );

    assert!(received > 0, "must receive echoed UDP packets");
    // Every client-handed-over packet (1 hello + TOTAL) either went out on QUIC or was dropped
    // on client outbound (plus at most QUIC's tiny in-flight queue).
    let handed_out = 1 + u64::from(TOTAL);
    assert!(
      cs.http_datagrams_out() + cs.http_datagrams_dropped_out() <= handed_out,
      "client outbound count cannot exceed handed over"
    );
    assert!(
      u64::from(received) < cs.http_datagrams_in(),
      "client received cannot exceed QUIC datagrams arrived"
    );
    assert!(
      echoed <= ss.http_datagrams_in(),
      "echoed count cannot exceed server datagrams arrived"
    );
    assert!(
      u64::from(received) < echoed,
      "client replies cannot exceed packets echoed"
    );

    tunnel.close();
    cli.shutdown();
    drop(cli);
    let _ = R::timeout(Duration::from_secs(5), cli_drv_task).await;
    let left = R::timeout(
      Duration::from_secs(5),
      srv_handle.shutdown(Some(Duration::from_secs(2))),
    )
    .await
    .expect("server shutdown timeout");
    assert_eq!(left, 0);
    let _ = R::timeout(Duration::from_secs(5), accept_task).await;
    for t in drv_tasks {
      let _ = R::timeout(Duration::from_secs(5), t).await;
    }

    echo_stop.store(true, Ordering::Release);
    let _ = echo_thread.join();
  });
}

#[cfg(feature = "tokio")]
mod tokio_rt {
  use super::*;

  #[test]
  fn through_our_proxy() {
    run_through_our_proxy::<TokioRt>();
  }
}

#[cfg(feature = "smol")]
mod smol_rt {
  use super::*;

  #[test]
  fn through_our_proxy() {
    run_through_our_proxy::<SmolRt>();
  }
}
