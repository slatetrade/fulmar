//! Real-socket loopback tests for HTTP/3 tunnels and WebSocket over HTTP/3 on both `tokio` and
//! `smol`.
#![cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

use core::{
  future::{Future, poll_fn},
  pin::Pin,
  task::Poll,
  time::Duration,
};
use fulmar_h3::{
  ClientOptions, Connecting, Limits, ServerEndpoint, ServerOptions, Switch, Tunnel, Udp,
  engine::ClientConfig,
};
use fulmar_proto::{Method, Request, Response, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::{Arc, Mutex},
};

trait TestRuntime: Send + Sync + 'static {
  type Udp: Udp;
  #[cfg(feature = "websocket")]
  type Runtime: agnostic_lite::RuntimeLite;
  type Join<T: Send + 'static>: Future<Output = T> + Send + 'static;

  fn block_on<F: Future>(fut: F) -> F::Output;
  fn spawn<F>(fut: F) -> Self::Join<F::Output>
  where
    F: Future + Send + 'static,
    F::Output: Send + 'static;
  fn spawn_detached<F>(fut: F)
  where
    F: Future<Output = ()> + Send + 'static;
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

  fn poll(mut self: Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
  }
}

#[cfg(feature = "tokio")]
enum TokioRt {}

#[cfg(feature = "tokio")]
impl TestRuntime for TokioRt {
  type Udp = fulmar_h3::tokio::TokioUdp;
  #[cfg(feature = "websocket")]
  type Runtime = agnostic_lite::tokio::TokioRuntime;
  type Join<T: Send + 'static> = TokioJoin<T>;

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
  #[cfg(feature = "websocket")]
  type Runtime = agnostic_lite::smol::SmolRuntime;
  type Join<T: Send + 'static> = smol::Task<T>;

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

fn default_provider() -> Arc<CryptoProvider> {
  #[cfg(feature = "tls-aws-lc-rs")]
  {
    Arc::new(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone())
  }
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  {
    Arc::new(fulmar_tls::rustls_ring::DEFAULT_PROVIDER.clone())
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

struct XorShift64(u64);

impl XorShift64 {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range(&mut self, lo: usize, hi: usize) -> usize {
    lo + ((self.next() as usize) % (hi - lo + 1))
  }
}

fn byte_at(seed: u8, idx: usize) -> u8 {
  seed.wrapping_add((idx.wrapping_mul(37) ^ (idx >> 6)) as u8)
}

/// Full-duplex random chunk transfer over a [`Tunnel`], closing write half either before waiting
/// for peer EOF (`close_first = true`) or only after observing peer EOF (`close_first = false`).
async fn duplex_random(
  mut tunnel: Tunnel,
  tx_seed: u8,
  rx_seed: u8,
  total: usize,
  rng_seed: u64,
  close_first: bool,
) {
  let mut rng = XorShift64(rng_seed);
  let mut tx_off = 0usize;
  let mut rx_off = 0usize;
  let mut tx_flushed = false;
  let mut tx_closed = false;
  let mut rx_eof = false;
  let mut tx_buf = vec![0u8; 32 * 1024];
  let mut rx_buf = vec![0u8; 32 * 1024];

  poll_fn(|cx| {
    loop {
      let mut progressed = false;

      if !rx_eof {
        let want = rng.range(1, rx_buf.len());
        match Pin::new(&mut tunnel).poll_read(cx, &mut rx_buf[..want]) {
          Poll::Ready(Ok(0)) => {
            assert_eq!(rx_off, total, "peer EOF after {rx_off} of {total} bytes");
            rx_eof = true;
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            for (i, &b) in rx_buf[..n].iter().enumerate() {
              let expected = byte_at(rx_seed, rx_off + i);
              assert_eq!(b, expected, "mismatch at offset {}", rx_off + i);
            }
            rx_off += n;
            progressed = true;
          }
          Poll::Ready(Err(err)) => panic!("tunnel read error at {rx_off}: {err}"),
          Poll::Pending => {}
        }
      }

      if !tx_closed {
        if tx_off < total {
          let want = rng.range(1, tx_buf.len()).min(total - tx_off);
          for (i, slot) in tx_buf[..want].iter_mut().enumerate() {
            *slot = byte_at(tx_seed, tx_off + i);
          }
          match Pin::new(&mut tunnel).poll_write(cx, &tx_buf[..want]) {
            Poll::Ready(Ok(0)) => panic!("tunnel write returned 0"),
            Poll::Ready(Ok(n)) => {
              tx_off += n;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("tunnel write error at {tx_off}: {err}"),
            Poll::Pending => {}
          }
        } else if !tx_flushed {
          match Pin::new(&mut tunnel).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
              tx_flushed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("tunnel flush error: {err}"),
            Poll::Pending => {}
          }
        } else if close_first || rx_eof {
          match Pin::new(&mut tunnel).poll_close(cx) {
            Poll::Ready(Ok(())) => {
              tx_closed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("tunnel close error: {err}"),
            Poll::Pending => {}
          }
        }
      }

      if rx_eof && tx_closed {
        return Poll::Ready(());
      }
      if !progressed {
        return Poll::Pending;
      }
    }
  })
  .await;

  let mut tail = [0u8; 8];
  assert_eq!(tunnel.read(&mut tail).await.unwrap(), 0);
}

async fn run_an_echo<R: TestRuntime>() {
  const TOTAL: usize = 10 * 1024 * 1024;
  let (cli_tls, srv_tls) = make_tls(default_provider());
  let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut ep, drivers) = ServerEndpoint::new::<R::Udp>(
    vec![sock],
    ServerOptions::new(srv_tls)
      .with_extended_connect(true)
      .with_limits(Limits::server()),
  )
  .unwrap();
  let addr = ep.local_addr();
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

  let accept_task = R::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      R::spawn_detached(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          R::spawn_detached(async move {
            let (req, responder) = ex.into_parts();
            assert_eq!(req.head().method(), &Method::CONNECT);
            let close_first = req.head().path() == "/server-first";
            let tunnel = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .unwrap();
            duplex_random(tunnel, 0xA5, 0x5A, TOTAL, 0xDEAD_BEEF, close_first).await;
          });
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
  let (cli, drv) = R::timeout(
    Duration::from_secs(10),
    Connecting::<R::Udp>::new(addr, "localhost", c_cfg),
  )
  .await
  .unwrap()
  .unwrap();
  let drv_task = R::spawn(drv);

  // Half-close in both orders: client closes first, then server closes first.
  for (path, client_first, seed) in [
    ("/client-first", true, 0x1010_2020u64),
    ("/server-first", false, 0x3030_4040u64),
  ] {
    let req = Request::get(&format!("https://localhost{path}"))
      .unwrap()
      .with_upgrade("echo")
      .unwrap();
    let c = cli.clone();
    let Switch::Switched(head, tunnel) =
      R::timeout(
        Duration::from_secs(10),
        async move { c.open_tunnel(req).await },
      )
      .await
      .unwrap()
      .unwrap()
    else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);
    R::timeout(
      Duration::from_secs(60),
      duplex_random(tunnel, 0x5A, 0xA5, TOTAL, seed, client_first),
    )
    .await
    .unwrap();
  }

  cli.shutdown();
  drop(cli);
  R::timeout(Duration::from_secs(10), drv_task)
    .await
    .unwrap()
    .unwrap();
  let left = R::timeout(Duration::from_secs(10), async move {
    handle.shutdown(Some(Duration::from_secs(5))).await
  })
  .await
  .unwrap();
  assert_eq!(left, 0);
  accept_task.await;
  for t in drv_tasks {
    t.await;
  }
}

async fn run_a_host_of_its_own<R: TestRuntime>() {
  let (cli_tls, srv_tls) = make_tls(default_provider());
  let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut ep, drivers) = ServerEndpoint::new::<R::Udp>(
    vec![sock],
    ServerOptions::new(srv_tls).with_extended_connect(true),
  )
  .unwrap();
  let addr = ep.local_addr();
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

  let seen_auths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let srv_auths = Arc::clone(&seen_auths);
  let accept_task = R::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      let srv_auths = Arc::clone(&srv_auths);
      R::spawn_detached(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          let srv_auths = Arc::clone(&srv_auths);
          R::spawn_detached(async move {
            let (req, responder) = ex.into_parts();
            srv_auths
              .lock()
              .unwrap()
              .push(req.head().authority().to_owned());
            #[cfg(feature = "websocket")]
            if req.head().protocol() == Some("websocket") {
              let mut ws = responder
                .into_websocket::<R::Runtime>(fulmar_reactor::AcceptOptions::new())
                .await
                .unwrap();
              if let Some(Ok(fulmar_reactor::Message::Text(msg))) = ws.next().await {
                ws.send_text(&format!("ws:{msg}")).await.unwrap();
              }
              let _ = ws.next().await;
              return;
            }
            let mut tun = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .unwrap();
            let mut buf = [0u8; 64];
            let n = tun.read(&mut buf).await.unwrap();
            tun.write_all(&buf[..n]).await.unwrap();
            tun.close().await.unwrap();
          });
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
  // Dialled to "localhost", asking for other authorities (without and with port).
  let (cli, drv) = R::timeout(
    Duration::from_secs(10),
    Connecting::<R::Udp>::new(addr, "localhost", c_cfg),
  )
  .await
  .unwrap()
  .unwrap();
  let drv_task = R::spawn(drv);

  for authority in ["other.example", "other.example:8443"] {
    let req = Request::get("https://localhost/tun")
      .unwrap()
      .with_upgrade("custom-proto")
      .unwrap()
      .with_field("host", authority)
      .unwrap();
    let c = cli.clone();
    let Switch::Switched(head, mut tun) =
      R::timeout(
        Duration::from_secs(10),
        async move { c.open_tunnel(req).await },
      )
      .await
      .unwrap()
      .unwrap()
    else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);
    tun.write_all(b"ping").await.unwrap();
    tun.close().await.unwrap();
    let mut got = Vec::new();
    tun.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"ping");
    drop(tun);

    #[cfg(feature = "websocket")]
    {
      let uri = format!("wss://{authority}/ws");
      let (mut ws, _head) = cli
        .connect_websocket::<R::Runtime>(&uri, fulmar_reactor::ClientOptions::new())
        .await
        .unwrap();
      ws.send_text("hi").await.unwrap();
      let Some(Ok(fulmar_reactor::Message::Text(reply))) = ws.next().await else {
        panic!("expected ws text reply");
      };
      assert_eq!(reply, "ws:hi");
      let _ = ws.close(fulmar_reactor::CloseCode::Normal, "").await;
      drop(ws);

      let err = cli
        .connect_websocket::<R::Runtime>(
          &uri,
          fulmar_reactor::ClientOptions::new().with_extra_header("Host", authority),
        )
        .await
        .expect_err("Host in extra_headers must be refused");
      assert_eq!(err.error().kind(), fulmar_proto::ErrorKind::InvalidMessage);
    }
  }

  cli.shutdown();
  drop(cli);
  R::timeout(Duration::from_secs(10), drv_task)
    .await
    .unwrap()
    .unwrap();
  let left = R::timeout(Duration::from_secs(10), async move {
    handle.shutdown(Some(Duration::from_secs(5))).await
  })
  .await
  .unwrap();
  assert_eq!(left, 0);
  accept_task.await;
  for t in drv_tasks {
    t.await;
  }

  let auths = seen_auths.lock().unwrap();
  #[cfg(feature = "websocket")]
  assert_eq!(
    auths.as_slice(),
    &[
      "other.example",
      "other.example",
      "other.example:8443",
      "other.example:8443"
    ]
  );
  #[cfg(not(feature = "websocket"))]
  assert_eq!(auths.as_slice(), &["other.example", "other.example:8443"]);
}

#[cfg(feature = "websocket")]
async fn run_websocket_both_roles<R: TestRuntime>() {
  use fulmar_reactor::{AcceptOptions, ClientOptions as WsClientOptions, CloseCode, Message};

  let (cli_tls, srv_tls) = make_tls(default_provider());
  let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut ep, drivers) = ServerEndpoint::new::<R::Udp>(
    vec![sock],
    ServerOptions::new(srv_tls).with_extended_connect(true),
  )
  .unwrap();
  let addr = ep.local_addr();
  let handle = ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

  let accept_task = R::spawn(async move {
    while let Some(mut conn) = ep.accept().await {
      R::spawn_detached(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          R::spawn_detached(async move {
            let (req, responder) = ex.into_parts();
            let path = req.head().path_and_query().to_owned();
            if path == "/good-client-close" || path == "/good-server-close" {
              assert_eq!(
                req.head().fields().get("authorization"),
                Some(b"Bearer tok-42".as_slice())
              );
              assert_eq!(
                req.head().fields().get("x-client-extra"),
                Some(b"yes".as_slice())
              );
            }

            let accept_opts = AcceptOptions::new()
              .with_supported_subprotocols(["echo", "chat"])
              .with_extra_header("X-Server-Tag", "srv-7")
              .with_max_message_size(4 * 1024 * 1024);
            #[cfg(feature = "deflate")]
            let accept_opts =
              accept_opts.with_deflate(websocket_proto::negotiation::ServerDeflateConfig::new());

            match responder.into_websocket::<R::Runtime>(accept_opts).await {
              Ok(mut ws) => {
                if path == "/good-client-close" {
                  while let Some(Ok(msg)) = ws.next().await {
                    ws.send(msg).await.unwrap();
                  }
                } else {
                  if let Some(Ok(msg)) = ws.next().await {
                    ws.send(msg).await.unwrap();
                  }
                  let closed = ws.close(CloseCode::Normal, "server-bye").await.unwrap();
                  assert_eq!(closed.code(), CloseCode::Normal);
                  assert!(closed.clean());
                }
              }
              Err(upgrade_err) => {
                let suggested = upgrade_err.suggested_response();
                let responder = upgrade_err.into_responder().unwrap();
                responder.respond(suggested).await.unwrap();
              }
            }
          });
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
  let (cli, drv) = R::timeout(
    Duration::from_secs(10),
    Connecting::<R::Udp>::new(addr, "localhost", c_cfg),
  )
  .await
  .unwrap()
  .unwrap();
  let drv_task = R::spawn(drv);

  let make_ws_opts = || {
    let opts = WsClientOptions::new()
      .with_subprotocols(["other", "echo"])
      .with_extra_header("Authorization", "Bearer tok-42")
      .with_extra_header("X-Client-Extra", "yes")
      .with_max_message_size(4 * 1024 * 1024);
    #[cfg(feature = "deflate")]
    let opts = opts.with_deflate(websocket_proto::negotiation::DeflateOffer::new());
    opts
  };

  // `ws:` is refused over HTTP/3.
  let ws_err = cli
    .connect_websocket::<R::Runtime>("ws://localhost/good-client-close", make_ws_opts())
    .await
    .expect_err("ws: must be refused over HTTP/3");
  assert_eq!(
    ws_err.error().kind(),
    fulmar_proto::ErrorKind::InvalidMessage
  );

  // 1. Subprotocol, deflate, uppercase extra fields, 1 MB message in pieces, client close.
  {
    let (mut ws, resp_head) = cli
      .connect_websocket::<R::Runtime>("wss://localhost/good-client-close", make_ws_opts())
      .await
      .unwrap();
    assert_eq!(resp_head.status(), StatusCode::OK);
    assert_eq!(
      resp_head.fields().get("sec-websocket-protocol"),
      Some(b"echo".as_slice())
    );
    assert_eq!(
      resp_head.fields().get("x-server-tag"),
      Some(b"srv-7".as_slice())
    );
    #[cfg(feature = "deflate")]
    {
      let ext = resp_head
        .fields()
        .get("sec-websocket-extensions")
        .and_then(|v| std::str::from_utf8(v).ok())
        .unwrap_or("");
      assert!(ext.contains("permessage-deflate"), "got {ext:?}");
    }

    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| byte_at(77, i)).collect();
    ws.send_binary(&payload).await.unwrap();
    let Some(Ok(Message::Binary(echoed))) = ws.next().await else {
      panic!("expected 1 MB binary echo");
    };
    assert_eq!(echoed.as_ref(), payload.as_slice());

    for piece_idx in 0..8usize {
      let piece: Vec<u8> = (0..(128 * 1024))
        .map(|i| byte_at(100 + piece_idx as u8, i))
        .collect();
      ws.send_binary(&piece).await.unwrap();
      let Some(Ok(Message::Binary(got))) = ws.next().await else {
        panic!("expected 128 KB echo");
      };
      assert_eq!(got.as_ref(), piece.as_slice());
    }

    let closed = ws.close(CloseCode::Normal, "client-bye").await.unwrap();
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 2. Server-initiated close.
  {
    let (mut ws, _head) = cli
      .connect_websocket::<R::Runtime>("wss://localhost/good-server-close", make_ws_opts())
      .await
      .unwrap();
    ws.send_text("bye-trigger").await.unwrap();
    let Some(Ok(Message::Text(got))) = ws.next().await else {
      panic!("expected text echo");
    };
    assert_eq!(got, "bye-trigger");
    assert!(ws.next().await.is_none());
    let closed = ws.closed().unwrap();
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 3. `suggested_response`: wrong version (400 + sec-websocket-version: 13), two origins (400),
  //    malformed list (400), and `:protocol = chat` (501).
  {
    let req = Request::get("https://localhost/bad-version")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "8")
      .unwrap();
    let Switch::Refused(resp) = cli.open_tunnel(req).await.unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert_eq!(
      resp.head().fields().get("sec-websocket-version"),
      Some(b"13".as_slice())
    );
  }
  {
    let req = Request::get("https://localhost/two-origins")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "13")
      .unwrap()
      .with_field("origin", "https://a.example")
      .unwrap()
      .with_field("origin", "https://b.example")
      .unwrap();
    let Switch::Refused(resp) = cli.open_tunnel(req).await.unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert!(resp.head().fields().get("sec-websocket-version").is_none());
  }
  {
    let req = Request::get("https://localhost/bad-list")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "13")
      .unwrap()
      .with_field("sec-websocket-protocol", "bad proto, ,")
      .unwrap();
    let Switch::Refused(resp) = cli.open_tunnel(req).await.unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert!(resp.head().fields().get("sec-websocket-version").is_none());
  }
  {
    let req = Request::get("https://localhost/chat")
      .unwrap()
      .with_upgrade("chat")
      .unwrap()
      .with_field("sec-websocket-version", "13")
      .unwrap();
    let Switch::Refused(resp) = cli.open_tunnel(req).await.unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(resp.head().status(), StatusCode::NOT_IMPLEMENTED);
    assert!(resp.head().fields().get("sec-websocket-version").is_none());
  }

  cli.shutdown();
  drop(cli);
  R::timeout(Duration::from_secs(10), drv_task)
    .await
    .unwrap()
    .unwrap();
  let left = R::timeout(Duration::from_secs(10), async move {
    handle.shutdown(Some(Duration::from_secs(5))).await
  })
  .await
  .unwrap();
  assert_eq!(left, 0);
  accept_task.await;
  for t in drv_tasks {
    t.await;
  }
}

macro_rules! tunnel_runtime_tests {
  ($mod_name:ident, $cfg_feat:literal, $rt:ty) => {
    #[cfg(feature = $cfg_feat)]
    mod $mod_name {
      use super::*;

      #[test]
      fn an_echo() {
        <$rt>::block_on(run_an_echo::<$rt>());
      }

      #[test]
      fn a_host_of_its_own() {
        <$rt>::block_on(run_a_host_of_its_own::<$rt>());
      }

      #[cfg(feature = "websocket")]
      #[test]
      fn websocket_both_roles() {
        <$rt>::block_on(run_websocket_both_roles::<$rt>());
      }
    }
  };
}

tunnel_runtime_tests!(tokio_rt, "tokio", TokioRt);
tunnel_runtime_tests!(smol_rt, "smol", SmolRt);
