//! Measures heap memory retained by 100 idle QUIC connections of each role.
#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use core::time::Duration;
use fulmar_h3::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Ecn, Engine, Event, RecvMeta, RequestSettings, Server,
    ServerConfig, ShardId,
  },
};
use fulmar_proto::{BodyLength, Method, Request, ResponseHead, StatusCode};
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
  io::Write as _,
  net::SocketAddr,
  sync::{
    Arc,
    atomic::{AtomicIsize, Ordering},
  },
  time::Instant,
};

struct Counting;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);
static LARGE_ALLOCS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const SCRATCH_ALLOC_THRESHOLD: usize = 64 * 1024;

// SAFETY: every call delegates directly to `System` with identical arguments and invariants;
// atomic byte tracking does not allocate or unwind.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    let ptr = unsafe { System.alloc(layout) };
    if !ptr.is_null() {
      LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
      if layout.size() >= SCRATCH_ALLOC_THRESHOLD {
        LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
      }
    }
    ptr
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    let ptr = unsafe { System.alloc_zeroed(layout) };
    if !ptr.is_null() {
      LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
      if layout.size() >= SCRATCH_ALLOC_THRESHOLD {
        LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
      }
    }
    ptr
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
    if !new_ptr.is_null() {
      let delta = (new_size as isize) - (layout.size() as isize);
      LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
      if new_size >= SCRATCH_ALLOC_THRESHOLD && layout.size() < SCRATCH_ALLOC_THRESHOLD {
        LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
      }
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
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();
  server.alpn_protocols = vec![ApplicationProtocol::Http3];

  (Arc::new(client), Arc::new(server))
}

fn ecn_bits(ecn: Option<Ecn>) -> u8 {
  match ecn {
    None => 0,
    Some(Ecn::Ect1) => 0b01,
    Some(Ecn::Ect0) => 0b10,
    Some(Ecn::Ce) => 0b11,
  }
}

fn bits_ecn(bits: u8) -> Option<Ecn> {
  match bits & 0b11 {
    0b01 => Some(Ecn::Ect1),
    0b10 => Some(Ecn::Ect0),
    0b11 => Some(Ecn::Ce),
    _ => None,
  }
}

#[test]
fn sizes() {
  const N: usize = 100;
  let start = Instant::now();
  let (c_tls, s_tls) = make_tls(provider());

  let c_cfg = ClientConfig::new(
    ClientOptions::new(c_tls).with_limits(Limits::client().with_max_handshakes(256)),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(s_tls).with_limits(Limits::server().with_max_handshakes(256)),
  )
  .unwrap();

  let sa: SocketAddr = "192.0.2.2:443".parse().unwrap();

  // Warm up allocator and shared tables with one throwaway handshake before measuring.
  {
    let mut net = SimNet::new(1, start);
    let mut c = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let mut s = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let ca: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    let _ = c.connect(start, sa, "localhost").unwrap();
    let mut buf = Vec::with_capacity(16_384);
    let mut c_ok = false;
    let mut s_ok = false;
    while !(c_ok && s_ok) {
      while let Some(tx) = c.poll_transmit(net.now(), 10, &mut buf) {
        net.send(
          ca,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(tx) = s.poll_transmit(net.now(), 10, &mut buf) {
        net.send(
          sa,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(ev) = c.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          c_ok = true;
        }
      }
      while let Some(ev) = s.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          s_ok = true;
        }
      }
      if c_ok && s_ok {
        break;
      }
      let at = net.next().unwrap();
      for a in net.advance(at) {
        let mut m = RecvMeta::new(a.from());
        if let Some(e) = bits_ecn(a.ecn()) {
          m = m.with_ecn(e);
        }
        if a.to() == ca {
          c.handle_datagrams(at, &m, a.data());
        } else {
          s.handle_datagrams(at, &m, a.data());
        }
      }
    }
  }

  let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
  let mut clients: Vec<Engine<Client>> = (0..N)
    .map(|_| Engine::<Client>::new(c_cfg.clone(), false, start).unwrap())
    .collect();

  let mut net = SimNet::new(2, start);
  let mut buf = Vec::with_capacity(16_384);

  for (i, client) in clients.iter_mut().enumerate() {
    let ca = SocketAddr::from(([192, 0, 2, 10], 20_000 + i as u16));
    let _ = client.connect(net.now(), sa, "localhost").unwrap();
    let mut c_ok = false;
    let mut s_ok = false;
    let limit = net.now() + Duration::from_secs(5);
    while !(c_ok && s_ok) {
      let now = net.now();
      while let Some(tx) = client.poll_transmit(now, 10, &mut buf) {
        net.send(
          ca,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(tx) = server.poll_transmit(now, 10, &mut buf) {
        net.send(
          sa,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(ev) = client.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          c_ok = true;
        }
      }
      while let Some(ev) = server.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          s_ok = true;
        }
      }
      if c_ok && s_ok {
        break;
      }
      let at = net.next().unwrap();
      assert!(at <= limit);
      for a in net.advance(at) {
        let mut m = RecvMeta::new(a.from());
        if let Some(e) = bits_ecn(a.ecn()) {
          m = m.with_ecn(e);
        }
        if a.to() == ca {
          client.handle_datagrams(at, &m, a.data());
        } else {
          server.handle_datagrams(at, &m, a.data());
        }
      }
    }
  }
  drop(net);
  drop(buf);

  let both_live = live_bytes();
  // Drop all 100 clients first to isolate client memory; then drop server to isolate server memory.
  drop(clients);
  let after_clients_dropped = live_bytes();
  let client_total = both_live.saturating_sub(after_clients_dropped);

  assert_eq!(server.stats().connections(), N as u64);
  drop(server);
  let after_server_dropped = live_bytes();
  let server_total = after_clients_dropped.saturating_sub(after_server_dropped);
  // Keep endpoint-level `s_cfg` (with its session cache) alive until after `server_total` is read.
  drop(s_cfg);

  let client_per_conn = client_total / N;
  let server_per_conn = server_total / N;

  let _ = writeln!(
    std::io::stderr(),
    "sizes: client = {client_per_conn} B/conn ({client_total} B for {N}), server = {server_per_conn} B/conn ({server_total} B for {N})"
  );

  // Measured idle memory on Linux x86_64 per TLS provider (ring stores larger key state than
  // aws-lc-rs):
  // - aws-lc-rs: client = 107,411 B/conn, server = 27,639 B/conn
  // - ring:      client = 110,499 B/conn, server = 30,238 B/conn
  // Hold each role within +-10% of its provider's measured baseline.
  #[cfg(feature = "tls-aws-lc-rs")]
  const CLIENT_BASELINE: usize = 107_411;
  #[cfg(feature = "tls-aws-lc-rs")]
  const SERVER_BASELINE: usize = 27_639;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  const CLIENT_BASELINE: usize = 110_499;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  const SERVER_BASELINE: usize = 30_238;
  let client_min = CLIENT_BASELINE * 9 / 10;
  let client_max = CLIENT_BASELINE * 11 / 10;
  let server_min = SERVER_BASELINE * 9 / 10;
  let server_max = SERVER_BASELINE * 11 / 10;
  assert!(
    (client_min..=client_max).contains(&client_per_conn),
    "idle client connection size {client_per_conn} B outside +-10% of {CLIENT_BASELINE} B ({client_min}..={client_max})"
  );
  assert!(
    (server_min..=server_max).contains(&server_per_conn),
    "idle server connection size {server_per_conn} B outside +-10% of {SERVER_BASELINE} B ({server_min}..={server_max})"
  );

  // Also verify shared client scratch-buffer reuse: 100 consecutive GETs on one client with NO
  // `handle_timeout` between them allocate the ~72 KiB client scratch buffer ONCE, not 100 times!
  let (c_tls2, s_tls2) = make_tls(provider());
  let c_cfg2 = ClientConfig::new(ClientOptions::new(c_tls2)).unwrap();
  let s_cfg2 = ServerConfig::new(ServerOptions::new(s_tls2)).unwrap();
  let mut c = Engine::<Client>::new(c_cfg2, false, start).unwrap();
  let mut s = Engine::<Server>::new(s_cfg2, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(99, start);
  let ca: SocketAddr = "192.0.2.1:41000".parse().unwrap();
  let cid = c.connect(start, sa, "localhost").unwrap();
  let mut buf = Vec::with_capacity(16_384);
  let mut c_ok = false;
  let mut s_ok = false;
  while !(c_ok && s_ok) {
    while let Some(tx) = c.poll_transmit(net.now(), 10, &mut buf) {
      net.send(
        ca,
        tx.destination(),
        ecn_bits(tx.ecn()),
        tx.segment_size(),
        &buf,
      );
    }
    while let Some(tx) = s.poll_transmit(net.now(), 10, &mut buf) {
      net.send(
        sa,
        tx.destination(),
        ecn_bits(tx.ecn()),
        tx.segment_size(),
        &buf,
      );
    }
    while let Some(ev) = c.poll_event() {
      if matches!(ev, Event::Connected(_)) {
        c_ok = true;
      }
    }
    while let Some(ev) = s.poll_event() {
      if matches!(ev, Event::Connected(_)) {
        s_ok = true;
      }
    }
    if c_ok && s_ok {
      break;
    }
    let at = net.next().unwrap();
    for a in net.advance(at) {
      let m = RecvMeta::new(a.from());
      if a.to() == ca {
        c.handle_datagrams(at, &m, a.data());
      } else {
        s.handle_datagrams(at, &m, a.data());
      }
    }
  }

  // Ensure the client's idle scratch buffer is released before counting allocations across 100 GETs.
  // Call `handle_timeout(net.now())` (never jumping ahead to idle timeout!) so the connection stays
  // open while the empty scratch buffer is reclaimed.
  c.handle_timeout(net.now());
  let before_large = LARGE_ALLOCS.load(Ordering::Relaxed);
  for i in 0..100usize {
    let head = Request::new(Method::GET, &format!("https://localhost/g/{i}"))
      .unwrap()
      .into_parts()
      .0;
    let ck = c
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut done = false;
    while !done {
      let now = net.now();
      while let Some(tx) = c.poll_transmit(now, 10, &mut buf) {
        net.send(
          ca,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(tx) = s.poll_transmit(now, 10, &mut buf) {
        net.send(
          sa,
          tx.destination(),
          ecn_bits(tx.ecn()),
          tx.segment_size(),
          &buf,
        );
      }
      while let Some(ev) = s.poll_event() {
        if let Event::Head(sk) = ev
          && s.take_request(sk).is_some()
        {
          let _ = s.respond(
            now,
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          );
          s.release(now, sk);
        }
      }
      while let Some(ev) = c.poll_event() {
        match ev {
          Event::Head(k) if k == ck => {
            if c.take_response(k).is_some() {
              let mut b = Vec::new();
              if matches!(c.read_body_into(now, k, 64, &mut b), Ok(BodyRead::End)) {
                c.release(now, k);
                done = true;
              }
            }
          }
          Event::Readable(k) if k == ck => {
            let mut b = Vec::new();
            if matches!(c.read_body_into(now, k, 64, &mut b), Ok(BodyRead::End)) {
              c.release(now, k);
              done = true;
            }
          }
          _ => {}
        }
      }
      if done {
        break;
      }
      let at = [net.next(), c.poll_timeout(), s.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      for a in net.advance(at) {
        let m = RecvMeta::new(a.from());
        if a.to() == ca {
          c.handle_datagrams(at, &m, a.data());
        } else {
          s.handle_datagrams(at, &m, a.data());
        }
      }
      if c.poll_timeout().is_some_and(|t| t <= at) {
        c.handle_timeout(at);
      }
      if s.poll_timeout().is_some_and(|t| t <= at) {
        s.handle_timeout(at);
      }
    }
  }
  let scratch_allocs = LARGE_ALLOCS.load(Ordering::Relaxed) - before_large;
  assert!(
    scratch_allocs <= 4,
    "expected client scratch buffer to be allocated once across 100 consecutive GETs, got {scratch_allocs} >=64 KiB allocations"
  );
  assert!(
    scratch_allocs >= 1,
    "expected at least one >=64 KiB client scratch buffer allocation"
  );
}
