//! Measures heap allocations for a small GET exchange with a 400-byte response over an already
//! open HTTP/3 client connection.
#![cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod alloc_count;

use fulmar_h3::{
  ClientOptions, Limits, ServerOptions,
  engine::{Engine, Event, RecvMeta, Server, ServerConfig, ShardId},
  tokio::Connecting,
};
use fulmar_proto::{BodyLength, BodyParts, Bytes, Request, ResponseHead, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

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

#[test]
fn small_exchange_allocations() {
  let (client_tls, server_tls) = make_tls(provider());
  let c_cfg = fulmar_h3::engine::ClientConfig::new(
    ClientOptions::new(client_tls)
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client()),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(server_tls)
      .with_limits(Limits::server())
      .with_timeouts(Timeouts::server()),
  )
  .unwrap();

  let std_srv = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  std_srv.set_nonblocking(true).unwrap();
  let server_addr = std_srv.local_addr().unwrap();
  let stop = Arc::new(AtomicBool::new(false));
  let stop_srv = stop.clone();

  // Server runs on its own OS thread so the thread-local counting allocator observes client work alone.
  let srv_thread = std::thread::spawn(move || {
    let srv_rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap();
    srv_rt.block_on(async move {
      let srv_sock = tokio::net::UdpSocket::from_std(std_srv).unwrap();
      let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), true, Instant::now()).unwrap();
      let mut rx = vec![0u8; 65_535];
      let mut tx_buf = Vec::with_capacity(4096);
      let body_400 = Bytes::from(vec![b'r'; 400]);
      while !stop_srv.load(Ordering::Acquire) {
        while let Some(tx) = server.poll_transmit(Instant::now(), 1, &mut tx_buf) {
          let _ = srv_sock.send_to(&tx_buf, tx.destination()).await;
        }
        while let Some(ev) = server.poll_event() {
          if let Event::Head(key) = ev
            && let Some(_req) = server.take_request(key)
          {
            let head = ResponseHead::new(StatusCode::OK);
            let _ = server.respond(Instant::now(), key, &head, BodyLength::Exact(400), false);
            let _ = server.send(Instant::now(), key, body_400.clone());
            let _ = server.finish(Instant::now(), key, None);
            server.release(Instant::now(), key);
          }
        }
        while let Some(tx) = server.poll_transmit(Instant::now(), 1, &mut tx_buf) {
          let _ = srv_sock.send_to(&tx_buf, tx.destination()).await;
        }
        match tokio::time::timeout(Duration::from_millis(20), srv_sock.recv_from(&mut rx)).await {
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
  });

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  let (conn, driver_task) = rt.block_on(async move {
    let (conn, driver) = Connecting::new(server_addr, "localhost", c_cfg)
      .await
      .unwrap();
    let driver_task = tokio::spawn(driver);
    // Warm up scratch buffers, owner tables, and QPACK decode scratch.
    let warm = conn
      .send_request(Request::get("https://localhost/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    (conn, driver_task)
  });

  let req = Request::get("https://localhost/small").unwrap();
  let (allocs, resp) =
    alloc_count::allocations(|| rt.block_on(async { conn.send_request(req).await.unwrap() }));
  assert_eq!(resp.status(), StatusCode::OK);
  let BodyParts::Known { data, trailers } = resp.into_body().into_parts() else {
    panic!("small 400 B response must travel inline");
  };
  assert_eq!(data.len(), 400);
  assert!(trailers.is_none());
  {
    use std::io::Write as _;
    let _ = writeln!(
      std::io::stderr(),
      "small_exchange_allocations (GET + 400 B): {allocs} heap allocations on client thread"
    );
  }
  // Bound catches accidental per-exchange scratch/cell/buffer allocation regressions.
  assert!(
    allocs <= 64,
    "small GET + 400 B exchange used unexpectedly many allocations: {allocs}"
  );

  rt.block_on(async move {
    drop(conn);
    let _ = driver_task.await;
  });
  stop.store(true, Ordering::Release);
  srv_thread.join().unwrap();
}
