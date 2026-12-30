//! Measures heap memory retained by 1,000 idle HTTP/3 client connections against their bare
//! engines, verifying receive and send buffers belong to worker threads rather than connections.
#![cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

use core::time::Duration;
use fulmar_h3::{
  ClientConnection, ClientDriver, ClientOptions, Limits, ServerOptions,
  engine::{Client, ClientConfig, Ecn, Engine, Event, RecvMeta, Server, ServerConfig, ShardId},
  tokio::{Connecting, TokioUdp},
};
use fulmar_proto::Timeouts;
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use quic_sim::SimNet;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  alloc::{GlobalAlloc, Layout, System},
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicIsize, Ordering},
  },
  time::Instant,
};

struct Counting;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

// SAFETY: delegates directly to `System` with identical arguments and invariants; atomic byte
// accounting does not allocate or unwind.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    let ptr = unsafe { System.alloc(layout) };
    if !ptr.is_null() {
      LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
    }
    ptr
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    let ptr = unsafe { System.alloc_zeroed(layout) };
    if !ptr.is_null() {
      LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
    }
    ptr
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
    if !new_ptr.is_null() {
      let delta = (new_size as isize) - (layout.size() as isize);
      LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
    }
    new_ptr
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
    unsafe { System.dealloc(ptr, layout) };
  }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live_bytes() -> usize {
  LIVE_BYTES.load(Ordering::Relaxed).max(0) as usize
}

fn provider() -> Arc<CryptoProvider> {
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

fn make_tls(provider: Arc<CryptoProvider>) -> (Arc<RustlsClientConfig>, Arc<RustlsServerConfig>) {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();
  let roots = Arc::new(roots);

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let mut client = RustlsClientConfig::builder(provider.clone())
    .with_root_certificates(roots)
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

fn ecn_to_bits(ecn: Option<Ecn>) -> u8 {
  match ecn {
    Some(Ecn::Ect1) => 0b01,
    Some(Ecn::Ect0) => 0b10,
    Some(Ecn::Ce) => 0b11,
    None => 0,
  }
}

fn bits_to_ecn(bits: u8) -> Option<Ecn> {
  match bits & 0b11 {
    0b01 => Some(Ecn::Ect1),
    0b10 => Some(Ecn::Ect0),
    0b11 => Some(Ecn::Ce),
    _ => None,
  }
}

fn measure_bare_engines(n: usize, c_cfg: &Arc<ClientConfig>, s_cfg: &Arc<ServerConfig>) -> usize {
  let start = Instant::now();
  let server_addr: SocketAddr = "192.0.2.1:443".parse().unwrap();
  let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(77, start);
  let mut buf = Vec::with_capacity(4096);

  // Warm up one handshake so global allocator caches and server tables stabilize.
  let mut engines = Vec::with_capacity(n);
  let before = live_bytes();
  for i in 0..n {
    let ca: SocketAddr = SocketAddr::from(([192, 0, 2, 10], 10_000 + (i as u16)));
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
    let _cid = client.connect(net.now(), server_addr, "localhost").unwrap();
    let mut connected = false;
    while !connected {
      while let Some(tx) = client.poll_transmit(net.now(), 1, &mut buf) {
        net.send(
          ca,
          tx.destination(),
          ecn_to_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(tx) = server.poll_transmit(net.now(), 1, &mut buf) {
        net.send(
          server_addr,
          tx.destination(),
          ecn_to_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(ev) = client.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          connected = true;
        }
      }
      while server.poll_event().is_some() {}
      if connected {
        break;
      }
      let at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      for a in net.advance(at) {
        let mut meta = RecvMeta::new(a.from());
        if let Some(ecn) = bits_to_ecn(a.ecn()) {
          meta = meta.with_ecn(ecn);
        }
        if a.to() == ca {
          client.handle_datagrams(at, &meta, a.data());
        } else {
          server.handle_datagrams(at, &meta, a.data());
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= at) {
        client.handle_timeout(at);
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
    }
    engines.push(client);
  }
  let after = live_bytes();
  // Measure only the client engines by subtracting the server retained size after dropping clients.
  drop(engines);
  let after_drop = live_bytes();
  let _ = (before, server);
  after.saturating_sub(after_drop)
}

#[test]
fn buffers_belong_to_the_thread() {
  const N: usize = 1_000;

  let (client_tls, server_tls) = make_tls(provider());
  let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(120)));
  let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(120)));
  let c_cfg = ClientConfig::new(
    ClientOptions::new(client_tls)
      .with_limits(Limits::client())
      .with_timeouts(c_timeouts)
      .with_keep_alive(None),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(server_tls)
      .with_limits(
        Limits::server()
          .with_max_connections(4_096)
          .with_max_handshakes(4_096),
      )
      .with_timeouts(s_timeouts),
  )
  .unwrap();

  let bare_bytes = measure_bare_engines(N, &c_cfg, &s_cfg);

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  let driver_bytes = rt.block_on(async move {
    let srv_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let server_addr = srv_sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let s_cfg_bg = s_cfg.clone();

    let srv_task = tokio::spawn(async move {
      let mut server =
        Engine::<Server>::new(s_cfg_bg, ShardId::new(0), true, Instant::now()).unwrap();
      let mut rx = vec![0u8; 65_535];
      let mut tx_buf = Vec::with_capacity(4096);
      while !stop_srv.load(Ordering::Acquire) {
        while let Some(tx) = server.poll_transmit(Instant::now(), 1, &mut tx_buf) {
          let _ = srv_sock.send_to(&tx_buf, tx.destination()).await;
        }
        while server.poll_event().is_some() {}
        let wait = server
          .poll_timeout()
          .map(|t| t.saturating_duration_since(Instant::now()))
          .unwrap_or(Duration::from_millis(50))
          .min(Duration::from_millis(50));
        match tokio::time::timeout(wait, srv_sock.recv_from(&mut rx)).await {
          Ok(Ok((n, from))) => {
            let meta = RecvMeta::new(from);
            server.handle_datagrams(Instant::now(), &meta, &rx[..n]);
          }
          Ok(Err(_)) | Err(_) => {
            server.handle_timeout(Instant::now());
          }
        }
      }
    });

    // Warm up the thread-local scratch buffers on this thread before measuring the 1,000 idle connections.
    {
      let (w_conn, w_drv) = Connecting::new(server_addr, "localhost", c_cfg.clone())
        .await
        .unwrap();
      drop(w_conn);
      drop(w_drv);
    }

    let mut conns: Vec<(ClientConnection, ClientDriver<TokioUdp>)> = Vec::with_capacity(N);
    for _ in 0..N {
      let (conn, mut driver) = Connecting::new(server_addr, "localhost", c_cfg.clone())
        .await
        .unwrap();
      let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
      let _ = std::future::Future::poll(std::pin::Pin::new(&mut driver), &mut cx);
      conns.push((conn, driver));
    }

    let after = live_bytes();
    drop(conns);
    let after_drop = live_bytes();

    stop.store(true, Ordering::Release);
    srv_task.abort();
    after.saturating_sub(after_drop)
  });

  let bare_per_conn = bare_bytes / N;
  let driver_per_conn = driver_bytes / N;
  let extra_per_conn = driver_per_conn.saturating_sub(bare_per_conn);
  eprintln!(
    "buffers_belong_to_the_thread ({N} conns): bare={bare_per_conn} B/conn, driver={driver_per_conn} B/conn, extra={extra_per_conn} B/conn"
  );
  // Tokio's Windows UDP socket registration (IOCP) retains slightly more per-connection state.
  #[cfg(windows)]
  const MAX_EXTRA_PER_CONN: usize = 1_280;
  // On macOS, std::sync::Mutex boxes a 64-byte pthread_mutex_t on first lock (hub.inbox and
  // Tokio's ScheduledIo::waiters, 128 B) plus 16 B of Apple-only quinn-udp socket state.
  #[cfg(target_os = "macos")]
  const MAX_EXTRA_PER_CONN: usize = 1_280;
  #[cfg(not(any(windows, target_os = "macos")))]
  const MAX_EXTRA_PER_CONN: usize = 1_024;
  assert!(
    driver_bytes <= bare_bytes + N * MAX_EXTRA_PER_CONN,
    "1,000 idle connections retained {extra_per_conn} B/conn beyond their engines (limit {MAX_EXTRA_PER_CONN} B/conn)"
  );
}
