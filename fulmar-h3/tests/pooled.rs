//! Real-socket loopback tests for `fulmar_h3::H3` with `fulmar_net::ClientPool` across TLS
//! providers and `examples/pooled.rs`.
#![cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

// The example binary also defines `main` and `run`, while this integration test invokes `run_with`.
#[allow(dead_code)]
#[path = "../examples/pooled.rs"]
mod pooled_example;

use core::time::Duration;
use fulmar_h3::{
  ClientOptions, Limits, ServerOptions,
  engine::{BodyRead, Engine, Event, RecvMeta, Server, ServerConfig, ShardId, StreamKey},
  tokio::H3,
};
use fulmar_net::{ClientPool, DialOptions, Lease, Resolve, TlsClient};
use fulmar_proto::{
  Body, BodyLength, Bytes, Origin, Request, ResponseHead, StatusCode, Timeouts, TlsVersion,
  Version,
  pool::{PoolLimits, Want},
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::{BTreeMap, VecDeque},
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Instant,
};

struct StaticResolver(SocketAddr);

impl Resolve for StaticResolver {
  fn resolve(
    &self,
    _host: &str,
    _port: u16,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
  {
    let addr = self.0;
    Box::pin(std::future::ready(Ok(vec![addr])))
  }
}

struct EchoStream {
  pending: VecDeque<Bytes>,
  rx_done: bool,
  tx_done: bool,
  writable: bool,
}

fn spawn_echo_server(
  server_tls: Arc<RustlsServerConfig>,
) -> (SocketAddr, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
  let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  std_sock.set_nonblocking(true).unwrap();
  let addr = std_sock.local_addr().unwrap();
  let sock = tokio::net::UdpSocket::from_std(std_sock).unwrap();

  let s_cfg = ServerConfig::new(
    ServerOptions::new(server_tls)
      .with_limits(
        Limits::server()
          .with_max_request_streams(128)
          .with_stream_window(4 * 1024 * 1024)
          .with_connection_window(16 * 1024 * 1024)
          .with_send_window(8 * 1024 * 1024),
      )
      .with_timeouts(Timeouts::server()),
  )
  .unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_bg = Arc::clone(&stop);

  let task = tokio::spawn(async move {
    let mut engine = Engine::<Server>::new(s_cfg, ShardId::new(0), true, Instant::now()).unwrap();
    let mut streams: BTreeMap<StreamKey, EchoStream> = BTreeMap::new();
    let mut rx_buf = vec![0u8; 65_535];
    let mut tx_buf = Vec::with_capacity(4096);

    let pump = |eng: &mut Engine<Server>,
                map: &mut BTreeMap<StreamKey, EchoStream>,
                key: StreamKey,
                now: Instant| {
      let Some(st) = map.get_mut(&key) else {
        return;
      };
      while st.writable {
        let Some(chunk) = st.pending.pop_front() else {
          break;
        };
        match eng.send(now, key, chunk) {
          Ok(true) => {}
          Ok(false) => {
            st.writable = false;
            break;
          }
          Err(_) => {
            st.tx_done = true;
            break;
          }
        }
      }
      while !st.rx_done && st.writable && !st.tx_done {
        let mut chunks = VecDeque::new();
        match eng.read_body(now, key, 64 * 1024, &mut chunks) {
          Ok(read) => {
            for c in chunks {
              if !c.is_empty() {
                if st.writable {
                  match eng.send(now, key, c) {
                    Ok(true) => {}
                    Ok(false) => st.writable = false,
                    Err(_) => {
                      st.tx_done = true;
                      break;
                    }
                  }
                } else {
                  st.pending.push_back(c);
                }
              }
            }
            match read {
              BodyRead::Wait => break,
              BodyRead::More => {}
              BodyRead::End => st.rx_done = true,
            }
          }
          Err(_) => {
            st.rx_done = true;
            st.tx_done = true;
            break;
          }
        }
      }
      if st.rx_done && st.pending.is_empty() && !st.tx_done {
        let _ = eng.finish(now, key, None);
        st.tx_done = true;
      }
      if st.rx_done && st.tx_done {
        eng.release(now, key);
        map.remove(&key);
      }
    };

    while !stop_bg.load(Ordering::Acquire) {
      let now = Instant::now();
      while let Some(ev) = engine.poll_event() {
        match ev {
          Event::Head(key) => {
            if let Some(req) = engine.take_request(key) {
              let head = ResponseHead::new(StatusCode::OK);
              if req.is_end() {
                let _ = engine.respond(now, key, &head, BodyLength::Exact(0), true);
                engine.release(now, key);
              } else if engine
                .respond(now, key, &head, BodyLength::Unknown, false)
                .is_ok()
              {
                streams.insert(
                  key,
                  EchoStream {
                    pending: VecDeque::new(),
                    rx_done: false,
                    tx_done: false,
                    writable: true,
                  },
                );
                pump(&mut engine, &mut streams, key, now);
              } else {
                engine.release(now, key);
              }
            }
          }
          Event::Readable(key) => pump(&mut engine, &mut streams, key, now),
          Event::Writable(key) => {
            if let Some(st) = streams.get_mut(&key) {
              st.writable = true;
            }
            pump(&mut engine, &mut streams, key, now);
          }
          Event::Failed(key) => {
            let _ = engine.failure(key);
            engine.release(now, key);
            streams.remove(&key);
          }
          _ => {}
        }
      }
      while let Some(tx) = engine.poll_transmit(Instant::now(), 1, &mut tx_buf) {
        let _ = sock.send_to(&tx_buf, tx.destination()).await;
      }
      let wait = engine
        .poll_timeout()
        .map(|t| t.saturating_duration_since(Instant::now()))
        .unwrap_or(Duration::from_millis(25))
        .min(Duration::from_millis(25));
      match tokio::time::timeout(wait, sock.recv_from(&mut rx_buf)).await {
        Ok(Ok((n, from))) => {
          let meta = RecvMeta::new(from);
          engine.handle_datagrams(Instant::now(), &meta, &rx_buf[..n]);
          while let Ok((n2, from2)) = sock.try_recv_from(&mut rx_buf) {
            let meta2 = RecvMeta::new(from2);
            engine.handle_datagrams(Instant::now(), &meta2, &rx_buf[..n2]);
          }
        }
        Ok(Err(_)) | Err(_) => {
          engine.handle_timeout(Instant::now());
        }
      }
    }
  });

  (addr, stop, task)
}

fn make_tls(base: &CryptoProvider) -> (Arc<RustlsClientConfig>, Arc<RustlsServerConfig>, Vec<u8>) {
  let mut provider = base.clone();
  provider
    .kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let provider = Arc::new(provider);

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
  let leaf_der = leaf_cert.as_ref().to_vec();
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

  (Arc::new(client), Arc::new(server), leaf_der)
}

async fn run_https_with_provider(base: &CryptoProvider) {
  let (client_tls, server_tls, leaf_der) = make_tls(base);
  let (addr, stop, srv_task) = spawn_echo_server(server_tls);

  let dial = DialOptions::new()
    .with_tls(TlsClient::from_config(client_tls))
    .with_peer_certificates(true)
    .with_resolver(Arc::new(StaticResolver(addr)));
  let h3 = H3::new(dial, ClientOptions::default()).unwrap();
  let pool = ClientPool::<agnostic_lite::tokio::TokioRuntime, H3>::new(
    h3,
    PoolLimits::default(),
    &Timeouts::client(),
  );
  let origin = Origin::parse(&format!("https://localhost:{}", addr.port())).unwrap();

  // 100 concurrent requests.
  let mut tasks = Vec::with_capacity(100);
  for idx in 0..100usize {
    let pool = pool.clone();
    let origin = origin.clone();
    let leaf_der = leaf_der.clone();
    tasks.push(tokio::spawn(async move {
      let Lease::Shared { connection, .. } =
        pool.checkout(&origin, Want::new()).await.expect("checkout")
      else {
        unreachable!();
      };
      let info = connection.info();
      assert_eq!(info.version(), Some(Version::H3));
      let tls = info.tls().expect("TLS info present");
      assert_eq!(tls.version(), TlsVersion::Tls13);
      assert_ne!(tls.suite(), 0);
      assert_eq!(tls.peer_certificates().len(), 1);
      assert_eq!(tls.peer_certificates()[0].as_ref(), leaf_der.as_slice());

      let payload = format!("req-{idx}").into_bytes();
      let req = Request::post(&format!("https://localhost:{}/r/{idx}", origin.port()))
        .unwrap()
        .with_body(Body::from(payload.clone()));
      let resp = connection.send_request(req).await.expect("request");
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(4096).await.unwrap();
      assert_eq!(body, payload);
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(pool.stats().shared(), 1);

  // 1 MB up and down.
  {
    let Lease::Shared { connection, .. } =
      pool.checkout(&origin, Want::new()).await.expect("checkout")
    else {
      unreachable!();
    };
    let big: Vec<u8> = (0..(1024 * 1024))
      .map(|i| ((i * 31 + 7) % 251) as u8)
      .collect();
    let req = Request::post(&format!("https://localhost:{}/big", origin.port()))
      .unwrap()
      .with_body(Body::from(big.clone()));
    let resp = tokio::time::timeout(Duration::from_secs(30), connection.send_request(req))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let got = tokio::time::timeout(
      Duration::from_secs(30),
      resp.into_body().collect(2 * 1024 * 1024),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(got, big);
  }

  drop(pool);
  stop.store(true, Ordering::Release);
  let _ = srv_task.await;
}

#[cfg(feature = "tls-aws-lc-rs")]
#[tokio::test]
async fn https_aws_lc_rs() {
  run_https_with_provider(&fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER).await;
}

#[cfg(feature = "tls-ring")]
#[tokio::test]
async fn https_ring() {
  run_https_with_provider(&fulmar_tls::rustls_ring::DEFAULT_PROVIDER).await;
}

#[tokio::test]
async fn https() {
  #[cfg(feature = "tls-aws-lc-rs")]
  run_https_with_provider(&fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER).await;
  #[cfg(feature = "tls-ring")]
  run_https_with_provider(&fulmar_tls::rustls_ring::DEFAULT_PROVIDER).await;
}

#[tokio::test]
async fn the_example() {
  #[cfg(feature = "tls-aws-lc-rs")]
  let base = &fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let base = &fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

  let (client_tls, server_tls, _) = make_tls(base);
  let (addr, stop, srv_task) = spawn_echo_server(server_tls);

  let dial = DialOptions::new()
    .with_tls(TlsClient::from_config(client_tls))
    .with_resolver(Arc::new(StaticResolver(addr)));
  let origin = format!("https://localhost:{}", addr.port());
  let answers = pooled_example::run_with(&origin, dial)
    .await
    .expect("examples/pooled.rs run");
  assert_eq!(answers, 51);

  stop.store(true, Ordering::Release);
  let _ = srv_task.await;
}
