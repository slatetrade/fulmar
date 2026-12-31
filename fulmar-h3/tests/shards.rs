//! Real-socket integration tests and Linux scaling measurement for sharded `ServerEndpoint`.
#![cfg(all(
  any(feature = "tokio", feature = "smol"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

use fulmar_h3::{ServerEndpoint, ServerError, ServerOptions, bind_shards};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  io,
  net::{Ipv4Addr, SocketAddr, UdpSocket},
  sync::Arc,
};

#[cfg(feature = "tokio")]
type DefaultUdp = fulmar_h3::tokio::TokioUdp;
#[cfg(all(not(feature = "tokio"), feature = "smol"))]
type DefaultUdp = fulmar_h3::smol::SmolUdp;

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

#[test]
fn ports_and_addresses() {
  let localhost_zero = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));

  // Invalid shard counts: 0 and 257 -> InvalidInput everywhere.
  assert_eq!(
    bind_shards(localhost_zero, 0).unwrap_err().kind(),
    io::ErrorKind::InvalidInput
  );
  assert_eq!(
    bind_shards(localhost_zero, 257).unwrap_err().kind(),
    io::ErrorKind::InvalidInput
  );

  // n = 1 works on every operating system.
  let one = bind_shards(localhost_zero, 1).expect("bind_shards(1) must succeed everywhere");
  assert_eq!(one.len(), 1);
  let one_addr = one[0].local_addr().unwrap();
  assert_ne!(one_addr.port(), 0);
  // Plain socket address in use -> AddrInUse.
  assert_eq!(
    bind_shards(one_addr, 1).unwrap_err().kind(),
    io::ErrorKind::AddrInUse
  );

  #[cfg(not(target_os = "linux"))]
  {
    assert_eq!(
      bind_shards(localhost_zero, 2).unwrap_err().kind(),
      io::ErrorKind::Unsupported
    );
  }

  #[cfg(target_os = "linux")]
  {
    // Port 0 gives one shared port to every socket in the group.
    let group = bind_shards(localhost_zero, 4).expect("bind_shards(4) on Linux");
    assert_eq!(group.len(), 4);
    let group_addr = group[0].local_addr().unwrap();
    assert_ne!(group_addr.port(), 0);
    for sock in &group[1..] {
      assert_eq!(sock.local_addr().unwrap(), group_addr);
    }

    // Address already held by a plain socket -> AddrInUse.
    assert_eq!(
      bind_shards(one_addr, 2).unwrap_err().kind(),
      io::ErrorKind::AddrInUse
    );
    // Address already held by another SO_REUSEPORT group -> AddrInUse.
    assert_eq!(
      bind_shards(group_addr, 2).unwrap_err().kind(),
      io::ErrorKind::AddrInUse
    );
    drop(group);
  }
  drop(one);

  // ServerEndpoint::new refusals: 0 sockets, 257 sockets, and two sockets with differing addresses.
  let (_cli_tls, srv_tls) = make_tls(default_provider());

  match ServerEndpoint::new::<DefaultUdp>(Vec::new(), ServerOptions::new(Arc::clone(&srv_tls))) {
    Err(ServerError::Options(oe)) => assert_eq!(oe.option(), "sockets"),
    other => panic!("expected Options(\"sockets\") for 0 sockets, got {other:?}"),
  }

  {
    let base = UdpSocket::bind(localhost_zero).unwrap();
    let mut too_many = Vec::with_capacity(257);
    for _ in 0..256 {
      too_many.push(base.try_clone().unwrap());
    }
    too_many.push(base);
    match ServerEndpoint::new::<DefaultUdp>(too_many, ServerOptions::new(Arc::clone(&srv_tls))) {
      Err(ServerError::Options(oe)) => assert_eq!(oe.option(), "sockets"),
      other => panic!("expected Options(\"sockets\") for 257 sockets, got {other:?}"),
    }
  }

  {
    let s1 = UdpSocket::bind(localhost_zero).unwrap();
    let s2 = UdpSocket::bind(localhost_zero).unwrap();
    assert_ne!(s1.local_addr().unwrap(), s2.local_addr().unwrap());
    match ServerEndpoint::new::<DefaultUdp>(vec![s1, s2], ServerOptions::new(srv_tls)) {
      Err(ServerError::Options(oe)) => assert_eq!(oe.option(), "sockets"),
      other => panic!("expected Options(\"sockets\") for differing addresses, got {other:?}"),
    }
  }
}

#[cfg(target_os = "linux")]
mod linux_runtime {
  use super::*;
  use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
  };
  use fulmar_h3::{ClientOptions, Connecting, Limits, Udp, engine::ClientConfig};
  use fulmar_proto::{Bytes, Request, Response, StatusCode, Timeouts};
  use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Instant,
  };

  pub(super) trait TestRuntime: Send + Sync + 'static {
    type Udp: Udp;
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
  pub(super) struct TokioJoin<T>(tokio::task::JoinHandle<T>);

  #[cfg(feature = "tokio")]
  impl<T> Future for TokioJoin<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
      Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
    }
  }

  #[cfg(feature = "tokio")]
  pub(super) enum TokioRt {}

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
  pub(super) enum SmolRt {}

  #[cfg(feature = "smol")]
  impl TestRuntime for SmolRt {
    type Udp = fulmar_h3::smol::SmolUdp;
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

  fn pattern(tag: u8, len: usize) -> Bytes {
    Bytes::from(
      (0..len)
        .map(|i| tag.wrapping_add((i.wrapping_mul(31) ^ (i >> 5)) as u8))
        .collect::<Vec<u8>>(),
    )
  }

  /// Small UDP relay that rebinds its server-facing socket to a fresh ephemeral port up to
  /// `total_moves` times so Linux `SO_REUSEPORT` routes the client to other shards.
  ///
  /// When `armed_immediately` is `false`, moves begin only once the caller calls [`start_moves`]
  /// (after the handshake finishes), and each move waits for `interval` AND at least one server
  /// datagram received over the current port so a slow machine never burns through all moves
  /// before the connection is established.
  struct PortRebindingRelay {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
    moves_done: Arc<AtomicBool>,
    moves_count: Arc<AtomicUsize>,
    join: Option<std::thread::JoinHandle<()>>,
  }

  impl PortRebindingRelay {
    fn start(server_addr: SocketAddr, total_moves: usize, interval: Duration) -> Self {
      Self::start_with(server_addr, total_moves, interval, false, Duration::ZERO)
    }

    fn start_with(
      server_addr: SocketAddr,
      total_moves: usize,
      interval: Duration,
      armed_immediately: bool,
      initial_server_delay: Duration,
    ) -> Self {
      let client_side = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
      client_side.set_nonblocking(true).unwrap();
      let listen_addr = client_side.local_addr().unwrap();

      let stop = Arc::new(AtomicBool::new(false));
      let armed = Arc::new(AtomicBool::new(armed_immediately));
      let moves_done = Arc::new(AtomicBool::new(false));
      let moves_count = Arc::new(AtomicUsize::new(0));
      let stop_bg = Arc::clone(&stop);
      let armed_bg = Arc::clone(&armed);
      let done_bg = Arc::clone(&moves_done);
      let count_bg = Arc::clone(&moves_count);

      let join = std::thread::spawn(move || {
        let mut server_side = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        server_side.set_nonblocking(true).unwrap();
        let mut old_server_sides: std::collections::VecDeque<UdpSocket> =
          std::collections::VecDeque::new();
        let mut client_peer: Option<SocketAddr> = None;
        let mut moves = 0usize;
        let mut next_move: Option<Instant> = None;
        let mut heard_on_port = false;
        let mut delayed: std::collections::VecDeque<(Instant, Vec<u8>)> =
          std::collections::VecDeque::new();
        let mut buf = [0u8; 65_535];

        while !stop_bg.load(Ordering::Acquire) {
          let now = Instant::now();
          let is_armed = armed_bg.load(Ordering::Acquire);
          if is_armed && next_move.is_none() && client_peer.is_some() {
            next_move = Some(now + interval);
          }

          let may_move = is_armed
            && moves < total_moves
            && next_move.is_some_and(|at| now >= at)
            && (armed_immediately || heard_on_port);
          if may_move {
            let fresh = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            fresh.set_nonblocking(true).unwrap();
            if !armed_immediately {
              // Keep the previous port open briefly so replies the server already addressed to it
              // before learning our new address are not dropped as ICMP unreachable.
              let prev = std::mem::replace(&mut server_side, fresh);
              old_server_sides.push_back(prev);
              if old_server_sides.len() > 2 {
                let _ = old_server_sides.pop_front();
              }
            } else {
              server_side = fresh;
            }
            heard_on_port = false;
            delayed.clear();
            moves += 1;
            count_bg.store(moves, Ordering::Release);
            if moves >= total_moves {
              done_bg.store(true, Ordering::Release);
            } else {
              next_move = Some(now + interval);
            }
          }

          let mut did = false;
          loop {
            match client_side.recv_from(&mut buf) {
              Ok((n, src)) => {
                did = true;
                if client_peer.is_none() {
                  client_peer = Some(src);
                  if is_armed {
                    next_move = Some(Instant::now() + interval);
                  }
                }
                let _ = server_side.send_to(&buf[..n], server_addr);
              }
              Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
              Err(_) => break,
            }
          }
          for sock in old_server_sides.iter() {
            loop {
              match sock.recv_from(&mut buf) {
                Ok((n, _src)) => {
                  did = true;
                  if let Some(peer) = client_peer {
                    let _ = client_side.send_to(&buf[..n], peer);
                  }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
              }
            }
          }
          loop {
            match server_side.recv_from(&mut buf) {
              Ok((n, _src)) => {
                did = true;
                heard_on_port = true;
                if let Some(peer) = client_peer {
                  if !initial_server_delay.is_zero() && moves < total_moves {
                    delayed.push_back((Instant::now() + initial_server_delay, buf[..n].to_vec()));
                  } else {
                    let _ = client_side.send_to(&buf[..n], peer);
                  }
                }
              }
              Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
              Err(_) => break,
            }
          }
          while let Some((due, _)) = delayed.front() {
            if Instant::now() < *due {
              break;
            }
            if let Some((_, pkt)) = delayed.pop_front()
              && let Some(peer) = client_peer
            {
              did = true;
              let _ = client_side.send_to(&pkt, peer);
            }
          }
          if !did {
            std::thread::sleep(Duration::from_micros(200));
          }
        }
      });

      Self {
        listen_addr,
        stop,
        armed,
        moves_done,
        moves_count,
        join: Some(join),
      }
    }

    fn start_moves(&self) {
      self.armed.store(true, Ordering::Release);
    }

    fn shutdown(mut self) {
      self.stop.store(true, Ordering::Release);
      if let Some(join) = self.join.take() {
        let _ = join.join();
      }
    }
  }

  pub(super) async fn run_client_moves<R: TestRuntime>() {
    const BODY_LEN: usize = 100 * 1024;
    const CONCURRENT: usize = 10;
    const MOVES: usize = 20;

    let (cli_tls, srv_tls) = make_tls(default_provider());
    let sockets = bind_shards(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 4).unwrap();
    let (mut ep, drivers) = ServerEndpoint::new::<R::Udp>(
      sockets,
      ServerOptions::new(srv_tls)
        .with_limits(
          Limits::server()
            .with_max_request_streams(64)
            .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024 * 1024))),
        )
        .with_timeouts(
          Timeouts::server()
            .with_body(Some(Duration::from_secs(30)))
            .with_write(Some(Duration::from_secs(30))),
        ),
    )
    .unwrap();
    let srv_addr = ep.local_addr();
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

    let server_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let server_err_bg = Arc::clone(&server_err);
    let accept_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        let err_slot = Arc::clone(&server_err_bg);
        R::spawn_detached(async move {
          loop {
            match conn.next_request().await {
              Ok(Some(ex)) => {
                let err_slot = Arc::clone(&err_slot);
                R::spawn_detached(async move {
                  let (req, responder) = ex.into_parts();
                  let got = match req.into_body().collect(256 * 1024).await {
                    Ok(got) => got,
                    Err(e) => {
                      let mut guard = err_slot.lock().unwrap();
                      if guard.is_none() {
                        *guard = Some(format!("server collect error: {e:?}"));
                      }
                      return;
                    }
                  };
                  if let Err(e) = responder
                    .respond(Response::new(StatusCode::OK).with_body(Bytes::from(got)))
                    .await
                  {
                    let mut guard = err_slot.lock().unwrap();
                    if guard.is_none() {
                      *guard = Some(format!("server respond error: {e:?}"));
                    }
                  }
                });
              }
              Ok(None) => break,
              Err(e) => {
                let mut guard = err_slot.lock().unwrap();
                if guard.is_none() {
                  *guard = Some(format!("server next_request error: {e:?}"));
                }
                break;
              }
            }
          }
        });
      }
    });

    let relay = PortRebindingRelay::start(srv_addr, MOVES, Duration::from_millis(200));
    let c_cfg = ClientConfig::new(
      ClientOptions::new(cli_tls)
        .with_limits(Limits::client().with_max_queued(64))
        .with_timeouts(
          Timeouts::client()
            .with_body(Some(Duration::from_secs(30)))
            .with_response_head(Some(Duration::from_secs(30)))
            .with_write(Some(Duration::from_secs(30))),
        ),
    )
    .unwrap();
    let (cli, cli_drv) = R::timeout(
      Duration::from_secs(10),
      Connecting::<R::Udp>::new(relay.listen_addr, "localhost", c_cfg),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let cli_drv_task = R::spawn(cli_drv);
    relay.start_moves();

    let moves_done = Arc::clone(&relay.moves_done);
    let mut workers = Vec::with_capacity(CONCURRENT);
    for worker in 0..CONCURRENT {
      let cli = cli.clone();
      let done = Arc::clone(&moves_done);
      workers.push(R::spawn(async move {
        let mut seq = 0usize;
        while !done.load(Ordering::Acquire) || seq == 0 {
          let tag = ((worker * 19 + seq * 7) & 0xff) as u8;
          let payload = pattern(tag, BODY_LEN);
          let req = Request::post(&format!("https://localhost/r/{worker}/{seq}"))
            .map_err(|e| format!("worker {worker} seq {seq} request build: {e:?}"))?
            .with_body(payload.clone());
          let resp = cli
            .send_request(req)
            .await
            .map_err(|e| format!("worker {worker} seq {seq} send_request: {e:?}"))?;
          if resp.status() != StatusCode::OK {
            return Err(format!(
              "worker {worker} seq {seq} status: {:?}",
              resp.status()
            ));
          }
          let echoed = resp
            .into_body()
            .collect(256 * 1024)
            .await
            .map_err(|e| format!("worker {worker} seq {seq} collect: {e:?}"))?;
          if echoed.as_slice() != payload.as_ref() {
            return Err(format!(
              "worker {worker} seq {seq} body mismatch: got {} bytes",
              echoed.len()
            ));
          }
          seq += 1;
        }
        Ok::<(), String>(())
      }));
    }
    let mut first_err: Option<String> = None;
    for w in workers {
      match R::timeout(Duration::from_secs(30), w).await {
        Some(Ok(())) => {}
        Some(Err(msg)) => {
          if first_err.is_none() {
            first_err = Some(msg);
          }
        }
        None => {
          if first_err.is_none() {
            first_err = Some("worker timed out".to_owned());
          }
        }
      }
    }
    if let Some(err) = first_err {
      let moves_so_far = relay.moves_count.load(Ordering::Acquire);
      let cli_stats = cli.stats();
      let srv_stats = handle.stats();
      let srv_err = server_err.lock().unwrap().clone();
      cli.shutdown();
      drop(cli);
      let cli_drv_res = R::timeout(Duration::from_secs(2), cli_drv_task).await;
      relay.shutdown();
      panic!(
        "real-socket echo failed across port rebind: {err}; moves={moves_so_far}; \
         srv_err={srv_err:?}; cli_drv={cli_drv_res:?}; cli_stats={cli_stats:?}; srv_stats={srv_stats:?}"
      );
    }

    cli.shutdown();
    drop(cli);
    let _ = R::timeout(Duration::from_secs(10), cli_drv_task)
      .await
      .unwrap();
    relay.shutdown();

    let shut_handle = handle.clone();
    let left = R::timeout(Duration::from_secs(10), async move {
      shut_handle.shutdown(Some(Duration::from_secs(5))).await
    })
    .await
    .unwrap();
    assert_eq!(left, 0);
    accept_task.await;
    for t in drv_tasks {
      t.await;
    }

    let stats = handle.stats();
    assert!(
      stats.foreign() > 0,
      "20 port rebinds across 4 shards must forward foreign datagrams"
    );
    assert_eq!(stats.foreign_dropped(), 0);
  }

  /// Proves why a wall-clock relay that starts moving on the first datagram produces `foreign == 0`
  /// when a busy runner slows the handshake: all moves finish during the handshake (dropping
  /// server Initial replies to closed ports), so the final post-move handshake stays on one shard
  /// with zero subsequent moves.
  pub(super) async fn run_clock_moves_during_slow_handshake<R: TestRuntime>() {
    const MOVES: usize = 6;

    let (cli_tls, srv_tls) = make_tls(default_provider());
    let sockets = bind_shards(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 4).unwrap();
    let (mut ep, drivers) =
      ServerEndpoint::new::<R::Udp>(sockets, ServerOptions::new(srv_tls)).unwrap();
    let srv_addr = ep.local_addr();
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();
    let accept_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        R::spawn_detached(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
          }
        });
      }
    });

    // Move by the clock every 150 ms starting on the first datagram while delaying server replies
    // by 220 ms (> 150 ms), so the relay rotates through all moves before the handshake completes.
    // Once moves finish, replies stop being delayed and the client's retransmitted Initial
    // completes the handshake on the final port with zero post-handshake moves.
    let relay = PortRebindingRelay::start_with(
      srv_addr,
      MOVES,
      Duration::from_millis(150),
      true,
      Duration::from_millis(220),
    );
    let c_cfg = ClientConfig::new(
      ClientOptions::new(cli_tls)
        .with_limits(Limits::client())
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(20)))),
    )
    .unwrap();
    let (cli, cli_drv) = R::timeout(
      Duration::from_secs(25),
      Connecting::<R::Udp>::new(relay.listen_addr, "localhost", c_cfg),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");
    let cli_drv_task = R::spawn(cli_drv);

    assert!(
      relay.moves_done.load(Ordering::Acquire),
      "all clock-driven moves finished before handshake completed (moves={})",
      relay.moves_count.load(Ordering::Acquire)
    );
    let resp = cli
      .send_request(Request::get("https://localhost/after-moves").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

    cli.shutdown();
    drop(cli);
    let _ = R::timeout(Duration::from_secs(10), cli_drv_task)
      .await
      .unwrap();
    relay.shutdown();

    let shut_handle = handle.clone();
    let left = R::timeout(Duration::from_secs(10), async move {
      shut_handle.shutdown(Some(Duration::from_secs(5))).await
    })
    .await
    .unwrap();
    assert_eq!(left, 0);
    accept_task.await;
    for t in drv_tasks {
      t.await;
    }

    assert_eq!(
      handle.stats().foreign(),
      0,
      "clock-driven moves that finish during a slow handshake yield zero foreign forwards"
    );
  }

  pub(super) async fn run_kernel_spreads<R: TestRuntime>() {
    const SHARDS: usize = 8;
    const CLIENTS: usize = 400;
    const BATCH: usize = 20;

    let (cli_tls, srv_tls) = make_tls(default_provider());
    let sockets = bind_shards(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SHARDS).unwrap();
    let (mut ep, drivers) =
      ServerEndpoint::new::<R::Udp>(sockets, ServerOptions::new(srv_tls)).unwrap();
    let srv_addr = ep.local_addr();
    let handle = ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(R::spawn).collect();

    let per_shard: Arc<[AtomicUsize; SHARDS]> =
      Arc::new(core::array::from_fn(|_| AtomicUsize::new(0)));
    let counts_srv = Arc::clone(&per_shard);
    let accept_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        counts_srv[usize::from(conn.shard().get())].fetch_add(1, Ordering::Relaxed);
        R::spawn_detached(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            let _ = ex
              .into_parts()
              .1
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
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

    for batch_start in (0..CLIENTS).step_by(BATCH) {
      let mut tasks = Vec::with_capacity(BATCH);
      for _ in batch_start..(batch_start + BATCH).min(CLIENTS) {
        let cfg = Arc::clone(&c_cfg);
        tasks.push(R::spawn(async move {
          let (cli, drv) = Connecting::<R::Udp>::new(srv_addr, "localhost", cfg)
            .await
            .unwrap();
          let drv_task = R::spawn(drv);
          let resp = cli
            .send_request(Request::get("https://localhost/spread").unwrap())
            .await
            .unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
          cli.shutdown();
          drop(cli);
          let _ = drv_task.await;
        }));
      }
      for t in tasks {
        R::timeout(Duration::from_secs(15), t)
          .await
          .expect("client batch timed out");
      }
    }

    let shut_handle = handle.clone();
    let left = R::timeout(Duration::from_secs(10), async move {
      shut_handle.shutdown(Some(Duration::from_secs(5))).await
    })
    .await
    .unwrap();
    assert_eq!(left, 0);
    accept_task.await;
    for t in drv_tasks {
      t.await;
    }

    let counts: Vec<usize> = per_shard
      .iter()
      .map(|c| c.load(Ordering::Relaxed))
      .collect();
    assert_eq!(counts.iter().sum::<usize>(), CLIENTS);
    for (shard, &n) in counts.iter().enumerate() {
      assert!(
        n > 0,
        "kernel SO_REUSEPORT must route clients to shard {shard}, distribution: {counts:?}"
      );
    }
    assert_eq!(
      handle.stats().foreign(),
      0,
      "clients that do not change address must cause zero foreign forwards"
    );
  }
}

#[cfg(target_os = "linux")]
macro_rules! shard_runtime_tests {
  ($mod_name:ident, $cfg_feat:literal, $rt:ty) => {
    #[cfg(feature = $cfg_feat)]
    mod $mod_name {
      use super::linux_runtime::{self, TestRuntime};

      #[test]
      fn a_client_moves_to_another_shard() {
        <$rt>::block_on(linux_runtime::run_client_moves::<$rt>());
      }

      #[test]
      fn clock_moves_during_slow_handshake_cause_no_foreign() {
        <$rt>::block_on(linux_runtime::run_clock_moves_during_slow_handshake::<$rt>());
      }

      #[test]
      fn the_kernel_spreads_clients() {
        <$rt>::block_on(linux_runtime::run_kernel_spreads::<$rt>());
      }
    }
  };
}

#[cfg(target_os = "linux")]
shard_runtime_tests!(tokio_rt, "tokio", linux_runtime::TokioRt);
#[cfg(target_os = "linux")]
shard_runtime_tests!(smol_rt, "smol", linux_runtime::SmolRt);

#[cfg(all(target_os = "linux", feature = "tokio"))]
#[test]
fn two_shards_cost_what_one_does() {
  use core::time::Duration;
  use fulmar_h3::{
    ClientOptions, Connecting, Limits, ServerConnection, engine::ClientConfig, tokio::TokioUdp,
  };
  use fulmar_proto::{Bytes, Request, Response, StatusCode, Timeouts};
  use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
  };

  if std::env::var_os("H3_SCALE").is_none() {
    return;
  }

  fn thread_cpu_ns() -> u64 {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat")
      .expect("read /proc/thread-self/schedstat");
    text
      .split_whitespace()
      .next()
      .expect("first field of schedstat")
      .parse::<u64>()
      .expect("parse schedstat cpu ns")
  }

  const CLIENTS: usize = 20;
  const IN_FLIGHT_PER_CLIENT: usize = 32;
  const ROUND_SECS: u64 = 5;
  const ROUNDS_EACH: usize = 3;

  let (cli_tls, srv_tls) = make_tls(default_provider());
  let body_400 = Bytes::from(vec![b's'; 400]);

  let run_round = |n_shards: usize, round_idx: usize| -> (u64, Vec<u64>, f64, f64) {
    let sockets = bind_shards(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), n_shards).unwrap();
    let (mut ep, drivers) = ServerEndpoint::new::<TokioUdp>(
      sockets,
      ServerOptions::new(Arc::clone(&srv_tls))
        .with_limits(Limits::server().with_max_request_streams(64)),
    )
    .unwrap();
    let addr = ep.local_addr();
    let handle = ep.handle();

    let mut conn_txs = Vec::with_capacity(n_shards);
    let mut start_txs = Vec::with_capacity(n_shards);
    let mut started_rxs = Vec::with_capacity(n_shards);
    let mut end_txs = Vec::with_capacity(n_shards);
    let mut result_rxs = Vec::with_capacity(n_shards);
    let mut shard_threads = Vec::with_capacity(n_shards);

    for (shard_idx, driver) in drivers.into_iter().enumerate() {
      let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel::<ServerConnection>();
      let (start_tx, start_rx) = tokio::sync::oneshot::channel::<()>();
      let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
      let (end_tx, end_rx) = tokio::sync::oneshot::channel::<()>();
      let (result_tx, result_rx) = std::sync::mpsc::channel::<(u64, u64)>();
      let body = body_400.clone();

      let join = std::thread::Builder::new()
        .name(format!("h3-shard-{shard_idx}"))
        .spawn(move || {
          let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
          rt.block_on(async move {
            let ex_count = Arc::new(AtomicU64::new(0));
            let drv_task = tokio::spawn(driver);
            let ex_accept = Arc::clone(&ex_count);
            let conn_task = tokio::spawn(async move {
              while let Some(mut conn) = conn_rx.recv().await {
                let ex_conn = Arc::clone(&ex_accept);
                let body = body.clone();
                tokio::spawn(async move {
                  while let Ok(Some(ex)) = conn.next_request().await {
                    let _ = ex
                      .into_parts()
                      .1
                      .respond(Response::new(StatusCode::OK).with_body(body.clone()))
                      .await;
                    ex_conn.fetch_add(1, Ordering::Relaxed);
                  }
                });
              }
            });

            let _ = start_rx.await;
            let ex_start = ex_count.load(Ordering::Relaxed);
            let cpu_start = thread_cpu_ns();
            let _ = started_tx.send(());

            let _ = end_rx.await;
            let cpu_end = thread_cpu_ns();
            let ex_end = ex_count.load(Ordering::Relaxed);
            let _ = result_tx.send((
              ex_end.saturating_sub(ex_start),
              cpu_end.saturating_sub(cpu_start),
            ));

            let _ = drv_task.await;
            let _ = conn_task.await;
          });
        })
        .unwrap();

      conn_txs.push(conn_tx);
      start_txs.push(start_tx);
      started_rxs.push(started_rx);
      end_txs.push(end_tx);
      result_rxs.push(result_rx);
      shard_threads.push(join);
    }

    let accept_thread = std::thread::Builder::new()
      .name("h3-accept".to_owned())
      .spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()
          .unwrap();
        rt.block_on(async move {
          while let Some(conn) = ep.accept().await {
            let shard = usize::from(conn.shard().get());
            let _ = conn_txs[shard].send(conn);
          }
          drop(conn_txs);
        });
      })
      .unwrap();

    let client_rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap();

    let (total_ex, per_shard_ex, elapsed_s, cpu_us_per_ex) = client_rt.block_on(async {
      let c_cfg = ClientConfig::new(
        ClientOptions::new(Arc::clone(&cli_tls))
          .with_limits(Limits::client().with_max_queued(64))
          .with_timeouts(Timeouts::client()),
      )
      .unwrap();

      let mut clients = Vec::with_capacity(CLIENTS);
      let mut cli_drvs = Vec::with_capacity(CLIENTS);
      for _ in 0..CLIENTS {
        let (cli, drv) = Connecting::<TokioUdp>::new(addr, "localhost", Arc::clone(&c_cfg))
          .await
          .unwrap();
        cli_drvs.push(tokio::spawn(drv));
        let warm = cli
          .send_request(Request::get("https://localhost/warm").unwrap())
          .await
          .unwrap();
        let _ = warm.into_body().collect(1024).await.unwrap();
        clients.push(cli);
      }

      let stop = Arc::new(AtomicBool::new(false));
      let mut load_tasks = Vec::with_capacity(CLIENTS * IN_FLIGHT_PER_CLIENT);
      for cli in &clients {
        for _ in 0..IN_FLIGHT_PER_CLIENT {
          let c = cli.clone();
          let stop = Arc::clone(&stop);
          load_tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
              let Ok(resp) = c
                .send_request(Request::get("https://localhost/bench").unwrap())
                .await
              else {
                break;
              };
              let _ = resp.into_body().collect(1024).await;
            }
          }));
        }
      }

      // Brief warmup under full concurrency before sampling `/proc/thread-self/schedstat`.
      tokio::time::sleep(Duration::from_millis(200)).await;
      for tx in start_txs {
        let _ = tx.send(());
      }
      for rx in started_rxs {
        let _ = rx.recv();
      }
      let t0 = Instant::now();
      tokio::time::sleep(Duration::from_secs(ROUND_SECS)).await;
      let elapsed_s = t0.elapsed().as_secs_f64();
      for tx in end_txs {
        let _ = tx.send(());
      }

      let mut per_shard_ex = Vec::with_capacity(n_shards);
      let mut total_ex = 0u64;
      let mut total_cpu_ns = 0u64;
      for rx in result_rxs {
        let (ex, cpu_ns) = rx.recv().unwrap();
        per_shard_ex.push(ex);
        total_ex = total_ex.saturating_add(ex);
        total_cpu_ns = total_cpu_ns.saturating_add(cpu_ns);
      }

      stop.store(true, Ordering::Release);
      for t in load_tasks {
        let _ = t.await;
      }
      for cli in clients {
        cli.shutdown();
        drop(cli);
      }
      for d in cli_drvs {
        let _ = d.await;
      }
      let _ = handle.shutdown(Some(Duration::from_secs(5))).await;

      let cpu_us_per_ex = if total_ex > 0 {
        (total_cpu_ns as f64) / (total_ex as f64) / 1_000.0
      } else {
        0.0
      };
      (total_ex, per_shard_ex, elapsed_s, cpu_us_per_ex)
    });

    accept_thread.join().unwrap();
    for t in shard_threads {
      t.join().unwrap();
    }

    let rate = (total_ex as f64) / elapsed_s;
    println!(
      "two_shards_cost_what_one_does round={round_idx} shards={n_shards} exchanges={total_ex} per_shard={per_shard_ex:?} rate={rate:.1}/s driver_cpu_us_per_ex={cpu_us_per_ex:.2}"
    );
    (total_ex, per_shard_ex, rate, cpu_us_per_ex)
  };

  let mut one_costs = Vec::with_capacity(ROUNDS_EACH);
  let mut two_costs = Vec::with_capacity(ROUNDS_EACH);
  for round in 1..=ROUNDS_EACH {
    let (_, _, _, c1) = run_round(1, round);
    let (_, _, _, c2) = run_round(2, round);
    one_costs.push(c1);
    two_costs.push(c2);
  }
  let mean1 = one_costs.iter().sum::<f64>() / (one_costs.len() as f64);
  let mean2 = two_costs.iter().sum::<f64>() / (two_costs.len() as f64);
  let ratio = if mean1 > 0.0 { mean2 / mean1 } else { 0.0 };
  println!(
    "two_shards_cost_what_one_does summary: 1-shard mean={mean1:.2} us/ex, 2-shard mean={mean2:.2} us/ex, ratio={ratio:.3}x"
  );
}
