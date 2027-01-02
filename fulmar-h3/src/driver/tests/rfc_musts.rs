//! Driver-level HTTP/3 conformance tests covering RFC 9114 TLS origin
//! verification / SNI / pool isolation, RFC 9220 WebSocket over HTTP/3, and
//! RFC 9298 `CONNECT-UDP` (`UdpTunnel` and `ClientConnection::connect_udp`).

use super::{
  SERVER_NAME, ServerTask, fast_provider, make_certs, make_client_config,
  sim::{SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  ClientOptions, Connecting, H3, Limits, ServerOptions, Tunnel, UdpTunnel,
  driver::{
    datagrams::TunnelDatagrams,
    owner::{Command, Hub, Owner},
    tunnel::{OutboundCell, TunnelInner},
    udp::sealed::UdpIo,
  },
  engine::{
    Client, ConnId, DatagramError, Engine, Event, Server, ServerConfig, ShardId, Stats, StreamKey,
    tests::peer::{
      BarePeer, encode_control_stream, encode_headers_frame, encode_qpack_literal_section,
    },
  },
  quic::EcnCodepoint,
};
use core::{
  future::Future,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::{ClientPool, DialOptions, LazyTimer, Lease, Resolve, TlsClient};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Origin, Request, ResponseHead, RetryClass, StatusCode,
  Timeouts,
  mux::{InboundCell, Sharing, Threads},
  pool::{PoolLimits, Want},
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::Identity,
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use h3_proto::H3Error;
use quic_sim::Plan;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::VecDeque,
  io,
  net::{Ipv4Addr, SocketAddr},
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
  },
  time::Instant,
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

const PAUSED_LIMIT: Duration = Duration::from_secs(10_800);

fn sim_addr(last: u8, port: u16) -> SocketAddr {
  SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), port))
}

#[track_caller]
fn bounded<F: Future>(fut: F) -> impl Future<Output = F::Output> {
  let loc = core::panic::Location::caller();
  async move {
    ::tokio::time::timeout(PAUSED_LIMIT, fut)
      .await
      .unwrap_or_else(|_| panic!("test future hung past paused timeout at {loc}"))
  }
}

fn pump_bare_peer(peer: &mut BarePeer, sock: &SimSocket) {
  let now = LazyTimer::<TokioRuntime>::now();
  let mut rx_buf = [0u8; 65_535];
  let mut metas = [quinn_udp::RecvMeta::default()];
  let mut slices = [io::IoSliceMut::new(&mut rx_buf)];
  let mut ncx = Context::from_waker(Waker::noop());
  while let Poll::Ready(Ok(n)) = sock.poll_recv(&mut ncx, &mut slices, &mut metas) {
    if n == 0 {
      break;
    }
    let m = metas[0];
    let mut off = 0usize;
    let stride = if m.stride == 0 { m.len } else { m.stride };
    while off < m.len {
      let end = (off + stride).min(m.len);
      peer.handle_datagram(now, m.addr, &slices[0][off..end]);
      off = end;
    }
  }
  if peer.poll_timeout().is_some_and(|t| t <= now) {
    peer.handle_timeout(now);
  }
  peer.poll_all();
  let mut out = Vec::with_capacity(16_384);
  while let Some(conn) = peer.conn.as_mut() {
    out.clear();
    let Some(tx) = conn.poll_transmit(now, 10, &mut out) else {
      break;
    };
    let utx = quinn_udp::Transmit {
      destination: tx.destination,
      ecn: tx.ecn.map(|e| match e {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
      }),
      contents: &out,
      segment_size: tx.segment_size,
      src_ip: None,
    };
    let _ = sock.try_send(&utx);
    peer.poll_all();
  }
}

struct MultiCertCa {
  ca: CertifiedIssuer<'static, KeyPair>,
  client: Arc<RustlsClientConfig>,
}

impl MultiCertCa {
  fn new() -> Self {
    let provider = fast_provider();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let mut client = RustlsClientConfig::builder(provider)
      .with_root_certificates(Arc::new(roots))
      .with_no_client_auth()
      .unwrap();
    client.alpn_protocols = vec![ApplicationProtocol::Http3];
    Self {
      ca,
      client: Arc::new(client),
    }
  }

  fn server_for(&self, sans: &[&str]) -> Arc<RustlsServerConfig> {
    let provider = fast_provider();
    let names: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
    let mut leaf_params = CertificateParams::new(names).unwrap();
    leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let leaf_cert: CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &self.ca).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut server = RustlsServerConfig::builder(provider)
      .with_no_client_auth()
      .with_single_cert(
        identity,
        PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
      )
      .unwrap();
    server.alpn_protocols = vec![ApplicationProtocol::Http3];
    Arc::new(server)
  }
}

struct FixedResolver(Vec<SocketAddr>);

impl Resolve for FixedResolver {
  fn resolve(
    &self,
    _host: &str,
    _port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    Box::pin(std::future::ready(Ok(self.0.clone())))
  }
}

fn spawn_sim_server_custom(
  world: Arc<Mutex<SimWorld>>,
  addr: SocketAddr,
  cfg: Arc<ServerConfig>,
  on_event: impl FnMut(&mut Engine<Server>, &Event, Instant) + Send + 'static,
) -> (Arc<AtomicBool>, ::tokio::task::JoinHandle<()>) {
  let io = SimSocket::bind(world, addr);
  let now = LazyTimer::<TokioRuntime>::now();
  let engine = Engine::<Server>::new(cfg, ShardId::new(0), io.may_fragment(), now).unwrap();
  let owner =
    Owner::<Server, SimUdp, fulmar_proto::mux::Threads>::new_test_server(engine, io, on_event);
  let stop = Arc::new(AtomicBool::new(false));
  let task = ::tokio::spawn(ServerTask::new(owner, Arc::clone(&stop)));
  (stop, task)
}

#[test]
fn udp_tunnel_rejects_oversized_context_zero_send_and_http_datagram_recv() {
  let certs = make_certs();
  let cfg = make_client_config(
    &certs,
    Limits::client().with_datagram_buffer(128 * 1024),
    Timeouts::client(),
    None,
  );
  let hub = <Threads as Sharing>::Ref::from(Hub::<Client, Threads>::new(
    Stats::default(),
    Instant::now,
    cfg,
  ));
  let key = StreamKey {
    conn: ConnId {
      index: 0,
      generation: 1,
    },
    index: 0,
    generation: 1,
  };
  let inbound = InboundCell::<Threads>::new(128 * 1024, Instant::now);
  let outbound = OutboundCell::<Threads>::new();
  let dg = TunnelDatagrams::<Threads>::new(128 * 1024);
  let tunnel = Tunnel::from_inner(TunnelInner::new_client(
    hub.clone(),
    key,
    inbound,
    outbound,
    Some(dg.clone()),
  ));
  let mut udp = UdpTunnel::new(tunnel);

  // 1. Outbound Context ID 0 UDP payload of 65,528 octets (> 65,527) is refused with TooLarge.
  let too_big_payload = vec![0x42u8; 65_528];
  assert_eq!(udp.send(&too_big_payload), Err(DatagramError::TooLarge));

  // 2. Inbound HTTP Datagram with Context ID 0 and 65,528-octet payload (> 65,527) aborts recv
  //    with ErrorKind::Protocol and queues Command::Reset(key, H3_DATAGRAM_ERROR).
  let mut raw_dg = Vec::with_capacity(65_529);
  raw_dg.push(0x00); // Context ID 0
  raw_dg.resize(65_529, 0xaa);
  let mut arriving = VecDeque::from([Bytes::from(raw_dg)]);
  let (dropped, _) = dg.inbound.push_in(&mut arriving);
  assert_eq!(dropped, 0);

  let mut cx = Context::from_waker(Waker::noop());
  match udp.poll_recv(&mut cx) {
    Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::Protocol),
    other => panic!("expected Protocol error on 65528-byte Context 0 HTTP Datagram, got {other:?}"),
  }

  let mut cmds = Vec::new();
  hub.inbox.take(&mut cmds);
  let saw_dgram_reset = cmds.iter().any(|cmd| {
    matches!(
      cmd,
      Command::Reset(k, code) if *k == key && code.get() == H3Error::DatagramError.code()
    )
  });
  assert!(
    saw_dgram_reset,
    "oversized Context ID 0 HTTP Datagram must queue Reset(H3_DATAGRAM_ERROR)"
  );
}

type HeaderCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);

#[::tokio::test(start_paused = true)]
async fn connect_udp_rejects_forbidden_2xx_statuses_and_headers() {
  let msg_err_code = H3Error::MessageError.code();
  let cases: &[HeaderCase<'_>] = &[
    (
      "status-204",
      &[(b":status", b"204"), (b"capsule-protocol", b"?1")],
    ),
    (
      "status-205",
      &[(b":status", b"205"), (b"capsule-protocol", b"?1")],
    ),
    (
      "status-206",
      &[(b":status", b"206"), (b"capsule-protocol", b"?1")],
    ),
    (
      "status-200-content-length",
      &[
        (b":status", b"200"),
        (b"capsule-protocol", b"?1"),
        (b"content-length", b"0"),
      ],
    ),
    (
      "status-200-content-type",
      &[
        (b":status", b"200"),
        (b"capsule-protocol", b"?1"),
        (b"content-type", b"application/octet-stream"),
      ],
    ),
  ];

  for (idx, &(label, resp_fields)) in cases.iter().enumerate() {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(7100 + idx as u64, start);
    world.lock().unwrap().set_plan(Plan::new());
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let certs = make_certs();
    let c_addr = sim_addr(10, 42_000 + idx as u16);
    let s_addr = sim_addr(20, 443);

    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::server_with_tls(certs.server.clone(), s_addr, tcfg);
    let peer_sock = SimSocket::bind(Arc::clone(&world), s_addr);

    let c_sock = SimSocket::bind(Arc::clone(&world), c_addr);
    let c_cfg = make_client_config(
      &certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ));
    let mut cli_pair = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if connect_task.is_finished() {
        cli_pair = Some(connect_task.await.unwrap().unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (cli, cli_drv) = cli_pair.expect("client must connect to bare server");
    let cli_drv_task = ::tokio::spawn(cli_drv);

    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x08, 1), (0x33, 1)]));
    pump_bare_peer(&mut peer, &peer_sock);
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    pump_bare_peer(&mut peer, &peer_sock);

    let open_task = ::tokio::spawn({
      let cli = cli.clone();
      async move {
        cli
          .connect_udp("localhost", "127.0.0.1", 443, Fields::new())
          .await
      }
    });
    let mut req_sid = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if let Some(sid) = peer.opened_bi.pop_front() {
        let resp = encode_headers_frame(&encode_qpack_literal_section(resp_fields));
        let _ = peer.write(sid, &resp);
        req_sid = Some(sid);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let req_sid = req_sid.expect("bare server must receive connect-udp request");

    let mut res = None;
    for _ in 0..60 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        res = Some(open_task.await.unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let err = res
      .expect("connect_udp task must finish")
      .expect_err("forbidden connect-udp response must fail");
    assert_eq!(
      err.kind(),
      ErrorKind::Protocol,
      "{label}: expected Protocol"
    );
    assert!(peer.lost.is_none(), "{label}: connection must remain open");
    let st = peer.streams.get(&req_sid).unwrap();
    assert_eq!(
      st.reset_code.or(st.stopped_code),
      Some(msg_err_code),
      "{label}: expected H3_MESSAGE_ERROR reset/stop on stream"
    );

    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    pump_stop.store(true, Ordering::Release);
    if let Some(w) = world.lock().unwrap().wake_pump() {
      w.wake();
    }
    let _ = bounded(pump_task).await;
  }
}

#[::tokio::test(start_paused = true)]
async fn tls_wrong_san_sni_delivery_and_cross_origin_pool_isolation() {
  bounded(async {
    let ca = MultiCertCa::new();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(7200, start);
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));

    let make_h3 = |world: Arc<Mutex<SimWorld>>,
                   addrs: Vec<SocketAddr>,
                   base_port: u16,
                   dials: Arc<AtomicUsize>| {
      let port = Arc::new(AtomicU16::new(base_port));
      let dial = DialOptions::new()
        .with_tls(TlsClient::from_config(ca.client.clone()))
        .with_resolver(Arc::new(FixedResolver(addrs)));
      H3::<SimUdp>::new(dial, ClientOptions::default())
        .unwrap()
        .with_socket_factory(move |_target| {
          dials.fetch_add(1, Ordering::SeqCst);
          let p = port.fetch_add(1, Ordering::SeqCst);
          Ok(SimSocket::bind(Arc::clone(&world), sim_addr(11, p)))
        })
    };

    // 1. Trusted CA issuing a certificate with mismatched SAN (`other.example` dialed as
    //    `localhost`) must fail with ErrorKind::Tls and RetryClass::Unprocessed.
    {
      let s_addr = sim_addr(30, 443);
      let s_cfg = ServerConfig::new(
        ServerOptions::new(ca.server_for(&["other.example"]))
          .with_limits(Limits::server())
          .isolate_panics(false),
      )
      .unwrap();
      let (stop, task) = spawn_sim_server_custom(Arc::clone(&world), s_addr, s_cfg, |_, _, _| {});
      let dials = Arc::new(AtomicUsize::new(0));
      let h3 = make_h3(Arc::clone(&world), vec![s_addr], 43_000, Arc::clone(&dials));
      let err = h3
        .dial(&Origin::parse("https://localhost:443").unwrap())
        .await
        .expect_err("trusted CA wrong SAN must fail TLS verification");
      assert_eq!(err.kind(), ErrorKind::Tls);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      stop.store(true, Ordering::Release);
      task.abort();
    }

    // 2. `H3::dial` to a domain name delivers the matching SNI to the server TLS session.
    {
      let s_addr = sim_addr(31, 443);
      let s_cfg = ServerConfig::new(
        ServerOptions::new(ca.server_for(&["sni.example"]))
          .with_limits(Limits::server())
          .isolate_panics(false),
      )
      .unwrap();
      let seen_sni: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
      let seen_bg = Arc::clone(&seen_sni);
      let (stop, task) =
        spawn_sim_server_custom(Arc::clone(&world), s_addr, s_cfg, move |eng, ev, _| {
          if let Event::Connected(cid) = *ev {
            let name = eng
              .info(cid)
              .and_then(|v| v.tls(false))
              .and_then(|t| t.server_name().map(str::to_owned));
            seen_bg.lock().unwrap().push(name);
          }
        });
      let dials = Arc::new(AtomicUsize::new(0));
      let h3 = make_h3(Arc::clone(&world), vec![s_addr], 43_100, Arc::clone(&dials));
      let conn = h3
        .dial(&Origin::parse("https://sni.example:443").unwrap())
        .await
        .expect("domain dial with matching SAN must connect");
      ::tokio::time::sleep(Duration::from_millis(20)).await;
      assert_eq!(
        seen_sni.lock().unwrap().as_slice(),
        &[Some("sni.example".to_owned())]
      );
      drop(conn);
      stop.store(true, Ordering::Release);
      task.abort();
    }

    // 3. Two origins resolving to the same IP:port must not reuse the first origin's pooled
    //    connection: when the server cert only covers `a.example`, `b.example` dials fresh and
    //    fails with ErrorKind::Tls.
    {
      let s_addr = sim_addr(32, 443);
      let s_cfg = ServerConfig::new(
        ServerOptions::new(ca.server_for(&["a.example"]))
          .with_limits(Limits::server())
          .isolate_panics(false),
      )
      .unwrap();
      let (stop, task) =
        spawn_sim_server_custom(Arc::clone(&world), s_addr, s_cfg, |eng, ev, now| {
          if let Event::Head(k) = *ev
            && eng.take_request(k).is_some()
          {
            let _ = eng.respond(
              now,
              k,
              &ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(0),
              true,
            );
            eng.release(now, k);
          }
        });

      let dials = Arc::new(AtomicUsize::new(0));
      let h3 = make_h3(Arc::clone(&world), vec![s_addr], 43_200, Arc::clone(&dials));
      let pool =
        ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());

      let origin_a = Origin::parse("https://a.example:443").unwrap();
      let origin_b = Origin::parse("https://b.example:443").unwrap();

      let lease_a = pool.checkout(&origin_a, Want::new()).await.unwrap();
      let (conn_a, reused_a) = match lease_a {
        Lease::Shared { connection, reused } => (connection, reused),
        Lease::Exclusive { connection, .. } => match connection {},
      };
      assert!(!reused_a);
      assert_eq!(dials.load(Ordering::SeqCst), 1);
      let resp = conn_a
        .send_request(Request::get("https://a.example/ping").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);

      let err_b = pool
        .checkout(&origin_b, Want::new())
        .await
        .expect_err("second origin on same IP with non-matching cert must not reuse pool entry");
      assert_eq!(err_b.kind(), ErrorKind::Tls);
      assert_eq!(
        dials.load(Ordering::SeqCst),
        2,
        "distinct origin must attempt a fresh dial"
      );

      drop(conn_a);
      drop(pool);
      stop.store(true, Ordering::Release);
      task.abort();
    }

    // 4. Even with a multi-SAN cert covering both `a.example` and `b.example` at the same IP:port,
    //    the pool keeps distinct origins isolated on separate connections.
    {
      let s_addr = sim_addr(33, 443);
      let s_cfg = ServerConfig::new(
        ServerOptions::new(ca.server_for(&["a.example", "b.example"]))
          .with_limits(Limits::server())
          .isolate_panics(false),
      )
      .unwrap();
      let (stop, task) = spawn_sim_server_custom(Arc::clone(&world), s_addr, s_cfg, |_, _, _| {});
      let dials = Arc::new(AtomicUsize::new(0));
      let h3 = make_h3(Arc::clone(&world), vec![s_addr], 43_300, Arc::clone(&dials));
      let pool =
        ClientPool::<TokioRuntime, H3<SimUdp>>::new(h3, PoolLimits::default(), &Timeouts::client());

      let origin_a = Origin::parse("https://a.example:443").unwrap();
      let origin_b = Origin::parse("https://b.example:443").unwrap();

      let lease_a = pool.checkout(&origin_a, Want::new()).await.unwrap();
      let (conn_a, reused_a) = match lease_a {
        Lease::Shared { connection, reused } => (connection, reused),
        Lease::Exclusive { connection, .. } => match connection {},
      };
      assert!(!reused_a);

      let lease_b = pool.checkout(&origin_b, Want::new()).await.unwrap();
      let (conn_b, reused_b) = match lease_b {
        Lease::Shared { connection, reused } => (connection, reused),
        Lease::Exclusive { connection, .. } => match connection {},
      };
      assert!(!reused_b, "b.example must not reuse a.example connection");
      assert_eq!(dials.load(Ordering::SeqCst), 2);

      drop((conn_a, conn_b, pool));
      stop.store(true, Ordering::Release);
      task.abort();
    }

    pump_stop.store(true, Ordering::Release);
    if let Some(w) = world.lock().unwrap().wake_pump() {
      w.wake();
    }
    let _ = bounded(pump_task).await;
  })
  .await;
}

#[cfg(feature = "websocket")]
#[::tokio::test(start_paused = true)]
async fn websocket_rejects_forbidden_h1_headers_and_sends_request_cancelled_on_bad_200() {
  use crate::engine::Code;
  use fulmar_reactor::ClientOptions as WsClientOptions;

  let start = LazyTimer::<TokioRuntime>::now();
  let world = SimWorld::new(7300, start);
  world.lock().unwrap().set_plan(Plan::new());
  let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
  let certs = make_certs();
  let c_addr = sim_addr(12, 44_000);
  let s_addr = sim_addr(22, 443);

  let tcfg = BarePeer::transport_from_limits(Limits::server());
  let mut peer = BarePeer::server_with_tls(certs.server.clone(), s_addr, tcfg);
  let peer_sock = SimSocket::bind(Arc::clone(&world), s_addr);

  let c_sock = SimSocket::bind(Arc::clone(&world), c_addr);
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    c_sock,
  ));
  let mut cli_pair = None;
  for _ in 0..40 {
    pump_bare_peer(&mut peer, &peer_sock);
    if connect_task.is_finished() {
      cli_pair = Some(connect_task.await.unwrap().unwrap());
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let (cli, cli_drv) = cli_pair.expect("client must connect to bare server");
  let cli_drv_task = ::tokio::spawn(cli_drv);

  let ctrl = peer.open_uni().unwrap();
  let _ = peer.write(ctrl, &encode_control_stream(&[(0x08, 1)]));
  pump_bare_peer(&mut peer, &peer_sock);
  ::tokio::time::sleep(Duration::from_millis(20)).await;
  pump_bare_peer(&mut peer, &peer_sock);

  // 1. Forbidden HTTP/1.1 WebSocket headers in extra headers are rejected with InvalidMessage
  //    before sending any request stream.
  for (name, value) in [
    ("Connection", "Upgrade"),
    ("Upgrade", "websocket"),
    ("Host", "localhost"),
    ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
  ] {
    let opts = WsClientOptions::new().with_extra_header(name, value);
    let err = cli
      .connect_websocket::<TokioRuntime>("wss://localhost/ws", opts)
      .await
      .expect_err("forbidden HTTP/1.1 WebSocket header must fail");
    assert_eq!(
      err.error().kind(),
      ErrorKind::InvalidMessage,
      "header {name} must fail with InvalidMessage"
    );
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  }
  pump_bare_peer(&mut peer, &peer_sock);
  assert!(
    peer.opened_bi.is_empty(),
    "rejected WebSocket extra headers must not open a stream on the wire"
  );

  // 2. Invalid WebSocket 200 response (unoffered subprotocol) fails with Protocol and emits
  //    RESET_STREAM(H3_REQUEST_CANCELLED) on the wire.
  let ws_task = ::tokio::spawn({
    let cli = cli.clone();
    async move {
      let opts = WsClientOptions::new().with_subprotocols(["echo"]);
      cli
        .connect_websocket::<TokioRuntime>("wss://localhost/ws", opts)
        .await
    }
  });
  let mut req_sid = None;
  for _ in 0..40 {
    pump_bare_peer(&mut peer, &peer_sock);
    if let Some(sid) = peer.opened_bi.pop_front() {
      let bad_200 = encode_headers_frame(&encode_qpack_literal_section(&[
        (b":status", b"200"),
        (b"sec-websocket-protocol", b"unoffered"),
      ]));
      let _ = peer.write(sid, &bad_200);
      req_sid = Some(sid);
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let req_sid = req_sid.expect("bare server must observe WebSocket CONNECT");

  let mut ws_res = None;
  for _ in 0..60 {
    pump_bare_peer(&mut peer, &peer_sock);
    if ws_task.is_finished() {
      ws_res = Some(ws_task.await.unwrap());
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  for _ in 0..15 {
    pump_bare_peer(&mut peer, &peer_sock);
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  let err = ws_res
    .expect("connect_websocket task must finish")
    .expect_err("unoffered subprotocol must fail");
  assert_eq!(err.error().kind(), ErrorKind::Protocol);
  assert_eq!(err.error().head().unwrap().status(), StatusCode::OK);
  assert_eq!(
    peer.streams.get(&req_sid).unwrap().reset_code,
    Some(Code::REQUEST_CANCELLED.get()),
    "invalid WebSocket 200 response must emit RESET_STREAM(H3_REQUEST_CANCELLED)"
  );

  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv_task).await;
  pump_stop.store(true, Ordering::Release);
  if let Some(w) = world.lock().unwrap().wake_pump() {
    w.wake();
  }
  let _ = bounded(pump_task).await;
}

#[cfg(feature = "websocket")]
#[::tokio::test(start_paused = true)]
async fn rfc9220_server_rejects_non_utf8_origin_in_extended_connect() {
  use crate::ServerEndpoint;
  use fulmar_reactor::AcceptOptions;
  use std::collections::BTreeMap;

  let start = LazyTimer::<TokioRuntime>::now();
  let world = SimWorld::new(7301, start);
  world.lock().unwrap().set_plan(Plan::new());
  let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
  let certs = make_certs();
  let s_addr = sim_addr(31, 443);
  let c_addr = sim_addr(32, 44_100);

  let srv_io = SimSocket::bind(Arc::clone(&world), s_addr);
  let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(
    srv_io,
    ServerOptions::new(certs.server.clone()).with_extended_connect(true),
  )
  .unwrap();
  let handle = ep.handle();
  let srv_drv_task = ::tokio::spawn(srv_drv);

  let outcomes = Arc::new(Mutex::new(BTreeMap::<String, Result<(), StatusCode>>::new()));
  let outcomes_srv = Arc::clone(&outcomes);
  let srv_task = ::tokio::spawn(async move {
    let Some(mut sconn) = ep.accept().await else {
      return;
    };
    while let Ok(Some(ex)) = sconn.next_request().await {
      let outcomes_h = Arc::clone(&outcomes_srv);
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let path = req.head().path_and_query().to_owned();
        match responder
          .into_websocket::<TokioRuntime>(AcceptOptions::new())
          .await
        {
          Ok(ws) => {
            outcomes_h.lock().unwrap().insert(path, Ok(()));
            drop(ws);
          }
          Err(upgrade_err) => {
            let suggested = upgrade_err.suggested_response();
            let status = suggested.head().status();
            assert!(
              suggested
                .head()
                .fields()
                .get("sec-websocket-version")
                .is_none(),
              "non-UTF-8 origin refusal must not carry sec-websocket-version"
            );
            let responder = upgrade_err
              .into_responder()
              .expect("responder must be returned on rejected offer");
            outcomes_h.lock().unwrap().insert(path, Err(status));
            let _ = responder.respond(suggested).await;
          }
        }
      });
    }
  });

  let peer_sock = SimSocket::bind(Arc::clone(&world), c_addr);
  let now = LazyTimer::<TokioRuntime>::now();
  let mut tcfg = BarePeer::transport_from_limits(Limits::client());
  tcfg.max_idle_timeout(None);
  let mut peer = BarePeer::client_with_tls(now, certs.client.clone(), c_addr, tcfg, s_addr);

  for _ in 0..40 {
    pump_bare_peer(&mut peer, &peer_sock);
    if peer.connected {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(peer.connected, "bare client must complete QUIC handshake");

  peer.open_h3_critical(&[(0x08, 1)]);
  for _ in 0..10 {
    pump_bare_peer(&mut peer, &peer_sock);
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }

  let cases: &[&[(&[u8], &[u8])]] = &[
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/non-utf8-origin"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://caf\xe9.example"),
    ],
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/dup-non-utf8-origin"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://good.example"),
      (b"origin", b"https://bad\xff.example"),
    ],
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/non-utf8-unrelated"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://good.example"),
      (b"x-custom", b"val\xe9"),
    ],
  ];

  for headers in cases {
    let sid = peer.open_bi().expect("open bidi stream");
    let frame = encode_headers_frame(&encode_qpack_literal_section(headers));
    peer.write(sid, &frame).expect("write HEADERS frame");
  }

  for _ in 0..100 {
    pump_bare_peer(&mut peer, &peer_sock);
    if outcomes.lock().unwrap().len() == cases.len() {
      break;
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }

  let got = outcomes.lock().unwrap().clone();
  assert_eq!(got.len(), 3, "all three streams must be handled");
  assert_eq!(
    got.get("/non-utf8-origin"),
    Some(&Err(StatusCode::BAD_REQUEST)),
    "single non-UTF-8 origin must be rejected with 400"
  );
  assert_eq!(
    got.get("/dup-non-utf8-origin"),
    Some(&Err(StatusCode::BAD_REQUEST)),
    "duplicate origin with non-UTF-8 second line must be rejected with 400"
  );
  assert_eq!(
    got.get("/non-utf8-unrelated"),
    Some(&Ok(())),
    "unrelated non-UTF-8 header must still be accepted"
  );

  drop(peer);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(0)))).await;
  srv_task.abort();
  let _ = bounded(srv_drv_task).await;
  pump_stop.store(true, Ordering::Release);
  if let Some(w) = world.lock().unwrap().wake_pump() {
    w.wake();
  }
  let _ = bounded(pump_task).await;
}

#[cfg(feature = "websocket")]
#[::tokio::test(start_paused = true)]
async fn rfc9220_extended_connect_websocket_header_rejections_and_fragment_guard() {
  use crate::{ServerEndpoint, engine::Code};
  use fulmar_reactor::{AcceptOptions, ClientOptions as WsClientOptions};
  use std::collections::BTreeMap;

  type HeaderSlice<'a> = &'a [(&'a [u8], &'a [u8])];

  // Part 1: Server `Responder::into_websocket` rejects invalid RFC 9220 request headers.
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(7302, start);
    world.lock().unwrap().set_plan(Plan::new());
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let certs = make_certs();
    let s_addr = sim_addr(33, 443);
    let c_addr = sim_addr(34, 44_200);

    let srv_io = SimSocket::bind(Arc::clone(&world), s_addr);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(
      srv_io,
      ServerOptions::new(certs.server.clone()).with_extended_connect(true),
    )
    .unwrap();
    let handle = ep.handle();
    let srv_drv_task = ::tokio::spawn(srv_drv);

    let outcomes = Arc::new(Mutex::new(BTreeMap::<String, (StatusCode, bool)>::new()));
    let outcomes_srv = Arc::clone(&outcomes);
    let srv_task = ::tokio::spawn(async move {
      let Some(mut sconn) = ep.accept().await else {
        return;
      };
      while let Ok(Some(ex)) = sconn.next_request().await {
        let outcomes_h = Arc::clone(&outcomes_srv);
        ::tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let path = req.head().path_and_query().to_owned();
          let err = responder
            .into_websocket::<TokioRuntime>(AcceptOptions::new())
            .await
            .expect_err("invalid extended CONNECT offer must fail");
          let suggested = err.suggested_response();
          let status = suggested.head().status();
          let has_ver_13 =
            suggested.head().fields().get("sec-websocket-version") == Some(b"13".as_slice());
          let responder = err.into_responder().expect("responder returned");
          outcomes_h
            .lock()
            .unwrap()
            .insert(path, (status, has_ver_13));
          let _ = responder.respond(suggested).await;
        });
      }
    });

    let peer_sock = SimSocket::bind(Arc::clone(&world), c_addr);
    let now = LazyTimer::<TokioRuntime>::now();
    let mut tcfg = BarePeer::transport_from_limits(Limits::client());
    tcfg.max_idle_timeout(None);
    let mut peer = BarePeer::client_with_tls(now, certs.client.clone(), c_addr, tcfg, s_addr);

    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if peer.connected {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(peer.connected);

    peer.open_h3_critical(&[(0x08, 1)]);
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let cases: &[HeaderSlice<'_>] = &[
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/has-key"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/has-accept"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/dup-version"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-version", b"13"),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/missing-version"),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/malformed-ext"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-extensions", b"permessage-deflate;;x"),
      ],
    ];

    for &headers in cases {
      let sid = peer.open_bi().expect("open bidi stream");
      let frame = encode_headers_frame(&encode_qpack_literal_section(headers));
      peer.write(sid, &frame).expect("write HEADERS");
    }

    for _ in 0..100 {
      pump_bare_peer(&mut peer, &peer_sock);
      if outcomes.lock().unwrap().len() == cases.len() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let got = outcomes.lock().unwrap().clone();
    assert_eq!(got.len(), 5);
    assert_eq!(got.get("/has-key"), Some(&(StatusCode::BAD_REQUEST, false)));
    assert_eq!(
      got.get("/has-accept"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );
    assert_eq!(
      got.get("/dup-version"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );
    assert_eq!(
      got.get("/missing-version"),
      Some(&(StatusCode::BAD_REQUEST, true))
    );
    assert_eq!(
      got.get("/malformed-ext"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );

    drop(peer);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(0)))).await;
    srv_task.abort();
    let _ = bounded(srv_drv_task).await;
    pump_stop.store(true, Ordering::Release);
    if let Some(w) = world.lock().unwrap().wake_pump() {
      w.wake();
    }
    let _ = bounded(pump_task).await;
  }

  // Part 2: Client rejects `#fragment` URIs before opening a stream, and
  // rejects invalid `200` WebSocket responses with RESET_STREAM(H3_REQUEST_CANCELLED).
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(7303, start);
    world.lock().unwrap().set_plan(Plan::new());
    let (pump_stop, pump_task) = spawn_sim_pump(Arc::clone(&world));
    let certs = make_certs();
    let c_addr = sim_addr(35, 44_300);
    let s_addr = sim_addr(36, 443);

    let tcfg = BarePeer::transport_from_limits(Limits::server());
    let mut peer = BarePeer::server_with_tls(certs.server.clone(), s_addr, tcfg);
    let peer_sock = SimSocket::bind(Arc::clone(&world), s_addr);

    let c_sock = SimSocket::bind(Arc::clone(&world), c_addr);
    let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ));
    let mut cli_pair = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if connect_task.is_finished() {
        cli_pair = Some(connect_task.await.unwrap().unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (cli, cli_drv) = cli_pair.expect("client must connect to bare server");
    let cli_drv_task = ::tokio::spawn(cli_drv);

    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x08, 1)]));
    pump_bare_peer(&mut peer, &peer_sock);
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    pump_bare_peer(&mut peer, &peer_sock);

    // `#fragment` rejected before opening any stream.
    let frag_err = cli
      .connect_websocket::<TokioRuntime>("wss://localhost/ws#frag", WsClientOptions::new())
      .await
      .expect_err("URI with #fragment must fail");
    assert_eq!(frag_err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(frag_err.error().retry_class(), RetryClass::Unprocessed);
    pump_bare_peer(&mut peer, &peer_sock);
    assert!(
      peer.opened_bi.is_empty(),
      "rejected #fragment URI must not open a stream"
    );

    let bad_responses: &[(&str, HeaderSlice<'_>)] = &[
      (
        "sec-websocket-accept in 200",
        &[
          (b":status", b"200"),
          (b"sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ],
      ),
      (
        "sec-websocket-key in 200",
        &[
          (b":status", b"200"),
          (b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ],
      ),
      (
        "unoffered sec-websocket-extensions in 200",
        &[
          (b":status", b"200"),
          (b"sec-websocket-extensions", b"permessage-deflate"),
        ],
      ),
      (
        "malformed sec-websocket-extensions in 200",
        &[
          (b":status", b"200"),
          (b"sec-websocket-extensions", b"permessage-deflate;;x"),
        ],
      ),
    ];

    for &(label, resp_headers) in bad_responses {
      let ws_task = ::tokio::spawn({
        let cli = cli.clone();
        async move {
          cli
            .connect_websocket::<TokioRuntime>("wss://localhost/ws", WsClientOptions::new())
            .await
        }
      });
      let mut req_sid = None;
      for _ in 0..40 {
        pump_bare_peer(&mut peer, &peer_sock);
        if let Some(sid) = peer.opened_bi.pop_front() {
          let bad_200 = encode_headers_frame(&encode_qpack_literal_section(resp_headers));
          let _ = peer.write(sid, &bad_200);
          req_sid = Some(sid);
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(10)).await;
      }
      let req_sid = req_sid.expect("bare server must observe WebSocket CONNECT");

      let mut ws_res = None;
      for _ in 0..60 {
        pump_bare_peer(&mut peer, &peer_sock);
        if ws_task.is_finished() {
          ws_res = Some(ws_task.await.unwrap());
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(10)).await;
      }
      for _ in 0..15 {
        pump_bare_peer(&mut peer, &peer_sock);
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }

      let err = ws_res
        .expect("connect_websocket must finish")
        .expect_err(label);
      assert_eq!(err.error().kind(), ErrorKind::Protocol, "{label}");
      assert_eq!(
        err.error().head().expect("response head").status(),
        StatusCode::OK,
        "{label}"
      );
      assert_eq!(
        peer.streams.get(&req_sid).unwrap().reset_code,
        Some(Code::REQUEST_CANCELLED.get()),
        "{label} must emit RESET_STREAM(H3_REQUEST_CANCELLED)"
      );
    }

    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    pump_stop.store(true, Ordering::Release);
    if let Some(w) = world.lock().unwrap().wake_pump() {
      w.wake();
    }
    let _ = bounded(pump_task).await;
  }
}
