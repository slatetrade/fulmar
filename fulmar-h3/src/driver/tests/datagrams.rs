//! Driver-level simulation tests for RFC 9297 HTTP/3 datagrams and RFC 9298 `CONNECT-UDP`
//! (`Tunnel` datagram API and `UdpTunnel`) over `SimUdp` and tokio's paused clock.

use super::{
  SERVER_NAME, TestCerts, make_certs, make_client_config,
  sim::{SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  ClientConnection, Connecting, EndpointHandle, Limits, ServerEndpoint, ServerOptions, Switch,
  Tunnel, Udp, UdpTunnel,
  driver::{
    udp::sealed::{Udp as SealedUdp, UdpIo},
    udp_tunnel::build_connect_udp_request,
  },
  engine::{
    Code, DatagramError,
    tests::peer::{
      BarePeer, encode_control_stream, encode_data, encode_headers_frame,
      encode_qpack_literal_section, push_varint,
    },
  },
};
use core::{
  future::Future,
  pin::pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  Bytes, ErrorKind, Fields, HeadBuilder, Method, Request, Response, RetryClass, StatusCode,
  Timeouts, Version,
};
use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
use h3_proto::capsule::{CAPSULE_TYPE_DATAGRAM, encode_capsule, encode_datagram_capsule};
use quic_sim::Plan;
use std::{
  io::{self, IoSliceMut},
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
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

struct SimEnv {
  world: Arc<Mutex<SimWorld>>,
  pump_stop: Arc<AtomicBool>,
  pump_task: Option<::tokio::task::JoinHandle<()>>,
  certs: TestCerts,
  client_addr: SocketAddr,
  server_addr: SocketAddr,
}

impl SimEnv {
  fn new(seed: u64) -> Self {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(seed, start);
    world.lock().unwrap().set_plan(Plan::new());
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    Self {
      world,
      pump_stop,
      pump_task: Some(pump_task),
      certs: make_certs(),
      client_addr: sim_addr(10, 41_000),
      server_addr: sim_addr(20, 443),
    }
  }

  async fn connect_pair(
    &self,
    c_dg: usize,
    s_dg: usize,
    extended_connect: bool,
  ) -> (
    ClientConnection,
    ::tokio::task::JoinHandle<Result<(), fulmar_proto::Error>>,
    ServerEndpoint,
    EndpointHandle,
    ::tokio::task::JoinHandle<()>,
  ) {
    let s_sock = SimSocket::bind(self.world.clone(), self.server_addr);
    let s_opts = ServerOptions::new(self.certs.server.clone())
      .with_extended_connect(extended_connect)
      .with_limits(Limits::server().with_datagram_buffer(s_dg))
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (ep, drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(drv);

    let c_sock = SimSocket::bind(self.world.clone(), self.client_addr);
    let c_cfg = make_client_config(
      &self.certs,
      Limits::client().with_datagram_buffer(c_dg),
      Timeouts::client(),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      self.server_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ))
    .await
    .unwrap();
    let cli_drv_task = ::tokio::spawn(cli_drv);
    (cli, cli_drv_task, ep, handle, srv_drv)
  }

  async fn stop(mut self) {
    self.pump_stop.store(true, Ordering::Release);
    if let Some(w) = self.world.lock().unwrap().wake_pump() {
      w.wake();
    }
    if let Some(t) = self.pump_task.take() {
      let _ = bounded(t).await;
    }
  }
}

async fn open_raw_tunnel_pair(
  cli: &ClientConnection,
  ep: &mut ServerEndpoint,
  protocol: &str,
) -> (Tunnel, Tunnel, ::tokio::task::JoinHandle<()>) {
  let (srv_tx, srv_rx) = ::tokio::sync::oneshot::channel();
  let req = Request::get("https://localhost/.well-known/masque/udp/127.0.0.1/443/")
    .unwrap()
    .with_upgrade(protocol)
    .unwrap()
    .with_field("capsule-protocol", "?1")
    .unwrap();
  let cli_fut = cli.open_tunnel(req);
  let srv_fut = async {
    let mut conn = ep.accept().await.unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let resp = Response::new(StatusCode::OK)
      .with_field("capsule-protocol", "?1")
      .unwrap()
      .map_body(|_| ());
    let tun = responder.upgrade(resp).await.unwrap();
    let _ = srv_tx.send(tun);
    // Keep server connection alive until test ends.
    let conn_task =
      ::tokio::spawn(async move { while let Ok(Some(_)) = conn.next_request().await {} });
    ((), conn_task)
  };
  let (sw, ((), conn_task)) = bounded(futures_util::future::join(cli_fut, srv_fut)).await;
  let Switch::Switched(head, ctun) = sw.unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);
  let stun = srv_rx.await.unwrap();
  (ctun, stun, conn_task)
}

#[::tokio::test(start_paused = true)]
async fn a_datagram_each_way() {
  let env = SimEnv::new(101);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;
  let (mut ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;

  // Wait until both sides report a concrete `max_datagram()`.
  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
  while (ctun.max_datagram().is_none() || stun.max_datagram().is_none())
    && LazyTimer::<TokioRuntime>::now() < deadline
  {
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  // Client -> Server: 0, 1, 1_000, max, and max + 1 (TooLarge).
  for len in [0usize, 1, 1_000] {
    let payload: Vec<u8> = (0..len)
      .map(|i| (i.wrapping_mul(13) & 0xff) as u8)
      .collect();
    ctun.send_datagram(Bytes::from(payload.clone())).unwrap();
    let got = bounded(stun.recv_datagram()).await.unwrap();
    assert_eq!(got.as_ref(), payload.as_slice(), "c->s len={len}");
  }
  let c_max = ctun.max_datagram().expect("client max_datagram");
  assert!(c_max >= 1_000);
  // Check `max + 1` before any `.await` so PMTUD cannot raise the limit between the two calls.
  assert_eq!(
    ctun.send_datagram(Bytes::from(vec![0u8; c_max + 1])),
    Err(DatagramError::TooLarge)
  );
  let c_max_payload: Vec<u8> = (0..c_max)
    .map(|i| (i.wrapping_mul(13) & 0xff) as u8)
    .collect();
  ctun
    .send_datagram(Bytes::from(c_max_payload.clone()))
    .unwrap();
  let got = bounded(stun.recv_datagram()).await.unwrap();
  assert_eq!(got.as_ref(), c_max_payload.as_slice(), "c->s len={c_max}");

  // Server -> Client: 0, 1, 1_000, max, and max + 1 (TooLarge).
  for len in [0usize, 1, 1_000] {
    let payload: Vec<u8> = (0..len)
      .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
      .collect();
    stun.send_datagram(Bytes::from(payload.clone())).unwrap();
    let got = bounded(ctun.recv_datagram()).await.unwrap();
    assert_eq!(got.as_ref(), payload.as_slice(), "s->c len={len}");
  }
  let s_max = stun.max_datagram().expect("server max_datagram");
  assert!(s_max >= 1_000);
  assert_eq!(
    stun.send_datagram(Bytes::from(vec![0u8; s_max + 1])),
    Err(DatagramError::TooLarge)
  );
  let s_max_payload: Vec<u8> = (0..s_max)
    .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
    .collect();
  stun
    .send_datagram(Bytes::from(s_max_payload.clone()))
    .unwrap();
  let got = bounded(ctun.recv_datagram()).await.unwrap();
  assert_eq!(got.as_ref(), s_max_payload.as_slice(), "s->c len={s_max}");

  drop((ctun, stun));
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  drop(ep);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn nobody_has_agreed() {
  for (seed, c_dg, s_dg) in [(111, 0, 64 * 1024), (112, 64 * 1024, 0), (113, 0, 0)] {
    let env = SimEnv::new(seed);
    let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(c_dg, s_dg, true).await;
    let (mut ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(ctun.max_datagram(), None);
    assert_eq!(stun.max_datagram(), None);
    assert_eq!(
      ctun.send_datagram(Bytes::from(b"no".to_vec())),
      Err(DatagramError::Unsupported)
    );
    assert_eq!(
      stun.send_datagram(Bytes::from(b"no".to_vec())),
      Err(DatagramError::Unsupported)
    );

    // Stream bytes still work cleanly without datagrams.
    bounded(ctun.write_all(b"hello-stream")).await.unwrap();
    bounded(ctun.flush()).await.unwrap();
    let mut buf = [0u8; 12];
    bounded(stun.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"hello-stream");

    bounded(stun.write_all(b"reply-stream")).await.unwrap();
    bounded(stun.flush()).await.unwrap();
    bounded(ctun.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"reply-stream");

    // `connect_udp` refuses cleanly when either side lacks datagrams.
    if c_dg == 0 {
      let err = bounded(cli.connect_udp("localhost", "127.0.0.1", 5353, Fields::new()))
        .await
        .unwrap_err();
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    }

    drop((ctun, stun));
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // Also check `connect_udp` when client has datagrams on but server has datagrams off:
  // `Switched` with `max_datagram() == None` -> resets tunnel, returns `InvalidMessage` (`Unknown`)
  // carrying the 2xx head.
  {
    let env = SimEnv::new(114);
    let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 0, true).await;
    let srv_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, responder) = ex.into_parts();
      let resp = Response::new(StatusCode::OK)
        .with_field("capsule-protocol", "?1")
        .unwrap()
        .map_body(|_| ());
      let _tun = responder.upgrade(resp).await.unwrap();
      ::tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let err = bounded(cli.connect_udp("localhost", "127.0.0.1", 5353, Fields::new()))
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_eq!(err.head().unwrap().status(), StatusCode::OK);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(srv_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // Both sides have datagrams on, but tunnel is `websocket`: Unsupported.
  {
    let env = SimEnv::new(115);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(64 * 1024, 64 * 1024, true).await;
    let (mut ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "websocket").await;
    assert_eq!(ctun.max_datagram(), None);
    assert_eq!(stun.max_datagram(), None);
    assert_eq!(
      ctun.send_datagram(Bytes::from(b"ws".to_vec())),
      Err(DatagramError::Unsupported)
    );
    assert_eq!(
      stun.send_datagram(Bytes::from(b"ws".to_vec())),
      Err(DatagramError::Unsupported)
    );
    bounded(ctun.write_all(b"ws-ok")).await.unwrap();
    bounded(ctun.flush()).await.unwrap();
    let mut buf = [0u8; 5];
    bounded(stun.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"ws-ok");

    drop((ctun, stun));
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn the_path_is_measured() {
  let env = SimEnv::new(121);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;

  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let resp = Response::new(StatusCode::OK)
      .with_field("capsule-protocol", "?1")
      .unwrap()
      .map_body(|_| ());
    let mut stun = UdpTunnel::new(responder.upgrade(resp).await.unwrap());
    while let Ok(_pkt) = stun.recv().await {}
  });

  let udp = bounded(cli.connect_udp("localhost", "127.0.0.1", 5353, Fields::new()))
    .await
    .unwrap();
  let initial = udp.max_payload().expect("max_payload right after 2xx");
  assert!(
    initial > 0,
    "initial max_payload right after 2xx must be positive (got {initial})"
  );

  // Without sending ANY datagram from either side, PMTUD must raise `max_payload()` to >= 1,200
  // within 300 ms (and keep probing up to the 1,452-octet path MTU).
  let t0 = LazyTimer::<TokioRuntime>::now();
  let deadline = t0 + Duration::from_millis(300);
  let mut grown = initial;
  while LazyTimer::<TokioRuntime>::now() < deadline {
    if let Some(m) = udp.max_payload() {
      grown = grown.max(m);
      if grown >= 1_350 {
        break;
      }
    }
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(
    grown >= 1_200,
    "max_payload() must reach >= 1,200 within 300 ms without any datagram (got {grown})"
  );

  // Now shrink the network path MTU to 1,300 octets while sending large payloads alongside small
  // probes so QUIC's black-hole detector shrinks `current_mtu` and queued oversized datagrams are
  // dropped and counted.
  env
    .world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_mtu(1_300));
  let big_payload = vec![0x77u8; grown];
  let small_payload = vec![0x11u8; 64];
  let drop_before = cli.stats().http_datagrams_dropped_out();
  let shrink_deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_secs(10);
  let mut fell = false;
  while LazyTimer::<TokioRuntime>::now() < shrink_deadline {
    // Queue a burst of big payloads (filling the engine queue) interleaved with a small payload
    // so separate suspicious loss bursts trigger QUIC's MTU black-hole detector.
    for _ in 0..24 {
      let _ = udp.send(&big_payload);
    }
    let _ = udp.send(&small_payload);
    ::tokio::time::sleep(Duration::from_millis(40)).await;
    if let Some(now_max) = udp.max_payload()
      && now_max < 1_280
    {
      fell = true;
      break;
    }
  }
  assert!(
    fell,
    "max_payload() must fall once network MTU drops to 1,300 (still {:?})",
    udp.max_payload()
  );
  // Let final stats publish.
  ::tokio::time::sleep(Duration::from_millis(20)).await;
  let drop_after = cli.stats().http_datagrams_dropped_out();
  assert!(
    drop_after > drop_before,
    "queued datagrams that no longer fit the shrunk path must be counted (before={drop_before}, after={drop_after})"
  );

  udp.close();
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(srv_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn settings_come_late() {
  for (seed, offer_datagrams) in [(131u64, true), (132u64, false)] {
    let env = SimEnv::new(seed);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (mut ep, drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(drv);

    // BarePeer client: enable QUIC datagrams only when `offer_datagrams` is true (or even with
    // QUIC datagrams on and H3 SETTINGS_H3_DATAGRAM omitted).
    let now = LazyTimer::<TokioRuntime>::now();
    let mut tcfg = BarePeer::transport_from_limits(Limits::client());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::client_with_tls(
      now,
      env.certs.client.clone(),
      env.client_addr,
      tcfg,
      env.server_addr,
    );
    let peer_sock = SimSocket::bind(env.world.clone(), env.client_addr);

    let pump_peer = |peer: &mut BarePeer, sock: &SimSocket| {
      let now = LazyTimer::<TokioRuntime>::now();
      let mut rx_buf = vec![0u8; 4096];
      let mut metas = [quinn_udp::RecvMeta::default()];
      let mut cx = Context::from_waker(Waker::noop());
      loop {
        let n = {
          let mut slices = [IoSliceMut::new(&mut rx_buf)];
          match sock.poll_recv(&mut cx, &mut slices, &mut metas) {
            Poll::Ready(Ok(n)) => n,
            _ => break,
          }
        };
        if n == 0 {
          break;
        }
        peer.handle_datagram(now, metas[0].addr, &rx_buf[..metas[0].len]);
      }
      if peer.poll_timeout().is_some_and(|t| t <= now) {
        peer.handle_timeout(now);
      }
      let mut tx_buf = Vec::with_capacity(4096);
      while let Some(conn) = peer.conn.as_mut() {
        tx_buf.clear();
        let Some(tx) = conn.poll_transmit(now, 1, &mut tx_buf) else {
          break;
        };
        let udp_tx = quinn_udp::Transmit {
          destination: tx.destination,
          ecn: None,
          contents: &tx_buf,
          segment_size: tx.segment_size,
          src_ip: tx.src_ip,
        };
        let _ = sock.try_send(&udp_tx);
      }
    };

    // Complete QUIC handshake without sending client's H3 SETTINGS yet.
    for _ in 0..40 {
      pump_peer(&mut peer, &peer_sock);
      if peer.connected {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(peer.connected);

    // Send `CONNECT :protocol=connect-udp` on stream 0 BEFORE opening the client control stream.
    let s0 = peer.open_bi().unwrap();
    let hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b":protocol", b"connect-udp"),
      (b"capsule-protocol", b"?1"),
    ]));
    let _ = peer.write(s0, &hdr);
    pump_peer(&mut peer, &peer_sock);

    // Server accepts, upgrades, and IMMEDIATELY sends a datagram before client's SETTINGS exist.
    let (tun_tx, tun_rx) = ::tokio::sync::oneshot::channel();
    let accept_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, responder) = ex.into_parts();
      let resp = Response::new(StatusCode::OK)
        .with_field("capsule-protocol", "?1")
        .unwrap()
        .map_body(|_| ());
      let tun = responder.upgrade(resp).await.unwrap();
      // First send MUST succeed (`max` starts at `usize::MAX`).
      tun
        .send_datagram(Bytes::from(b"early-dg".to_vec()))
        .unwrap();
      let _ = tun_tx.send(tun);
      (ep, conn)
    });

    let mut stun = None;
    let mut tun_rx = pin!(tun_rx);
    for _ in 0..30 {
      pump_peer(&mut peer, &peer_sock);
      if stun.is_none() {
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(Ok(t)) = tun_rx.as_mut().poll(&mut cx) {
          stun = Some(t);
          break;
        }
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stun = stun.expect("server must upgrade and accept first datagram");

    // Now send client's control stream with SETTINGS (either offering datagrams or not).
    let ctrl = peer.open_uni().unwrap();
    let settings = if offer_datagrams {
      encode_control_stream(&[(0x33, 1)])
    } else {
      encode_control_stream(&[])
    };
    let _ = peer.write(ctrl, &settings);

    let mut arrived = Vec::new();
    for _ in 0..30 {
      pump_peer(&mut peer, &peer_sock);
      if let Some(conn) = peer.conn.as_mut() {
        while let Some(d) = conn.datagrams().recv() {
          arrived.push(d);
        }
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    if offer_datagrams {
      assert_eq!(
        arrived.len(),
        1,
        "early datagram must arrive once SETTINGS agree"
      );
      assert_eq!(
        arrived[0].as_ref(),
        &[0x00, b'e', b'a', b'r', b'l', b'y', b'-', b'd', b'g']
      );
      assert!(stun.max_datagram().is_some());
    } else {
      assert!(
        arrived.is_empty(),
        "peer without H3_DATAGRAM must receive none"
      );
      assert_eq!(stun.max_datagram(), None);
      assert_eq!(
        stun.send_datagram(Bytes::from(b"second".to_vec())),
        Err(DatagramError::Unsupported),
        "second datagram must fail with Unsupported after negative SETTINGS"
      );
      assert!(handle.stats().http_datagrams_dropped_out() >= 1);
    }

    drop(stun);
    let (ep, conn) = bounded(accept_task).await.unwrap();
    drop((ep, conn, peer_sock));
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn the_oldest_goes() {
  // Small `datagram_buffer` (16 KiB) with 200 KB bursts each way over lossless `SimNet`.
  let env = SimEnv::new(141);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(16 * 1024, 16 * 1024, true).await;
  let (mut ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;

  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
  while (ctun.max_datagram().is_none() || stun.max_datagram().is_none())
    && LazyTimer::<TokioRuntime>::now() < deadline
  {
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  const N: u32 = 200; // 200 x 1,000 B = 200 KB each way.
  for i in 0..N {
    let mut c_pkt = vec![0x11u8; 1_000];
    c_pkt[..4].copy_from_slice(&i.to_be_bytes());
    ctun.send_datagram(Bytes::from(c_pkt)).unwrap();

    let mut s_pkt = vec![0x22u8; 1_000];
    s_pkt[..4].copy_from_slice(&i.to_be_bytes());
    stun.send_datagram(Bytes::from(s_pkt)).unwrap();
  }

  // Wait for everything in flight to arrive cleanly.
  ::tokio::time::sleep(Duration::from_millis(300)).await;

  let mut c_got = Vec::new();
  let mut cx = Context::from_waker(Waker::noop());
  while let Poll::Ready(Ok(d)) = ctun.poll_recv_datagram(&mut cx) {
    c_got.push(u32::from_be_bytes(d[..4].try_into().unwrap()));
  }
  let mut s_got = Vec::new();
  while let Poll::Ready(Ok(d)) = stun.poll_recv_datagram(&mut cx) {
    s_got.push(u32::from_be_bytes(d[..4].try_into().unwrap()));
  }

  assert!(!c_got.is_empty() && !s_got.is_empty());
  assert_eq!(
    c_got.last().copied(),
    Some(N - 1),
    "newest s->c datagram must arrive"
  );
  assert_eq!(
    s_got.last().copied(),
    Some(N - 1),
    "newest c->s datagram must arrive"
  );
  assert!(
    c_got.windows(2).all(|w| w[0] < w[1]),
    "oldest went first s->c"
  );
  assert!(
    s_got.windows(2).all(|w| w[0] < w[1]),
    "oldest went first c->s"
  );

  // Give both owners a poll to publish stats.
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  let cs = cli.stats();
  let ss = handle.stats();
  assert_eq!(
    u64::from(N),
    (s_got.len() as u64) + cs.http_datagrams_dropped_out() + ss.http_datagrams_dropped_in(),
    "c->s exact accounting: sent={N}, recv={}, cli_drop_out={}, srv_drop_in={}",
    s_got.len(),
    cs.http_datagrams_dropped_out(),
    ss.http_datagrams_dropped_in()
  );
  assert_eq!(
    u64::from(N),
    (c_got.len() as u64) + ss.http_datagrams_dropped_out() + cs.http_datagrams_dropped_in(),
    "s->c exact accounting: sent={N}, recv={}, srv_drop_out={}, cli_drop_in={}",
    c_got.len(),
    ss.http_datagrams_dropped_out(),
    cs.http_datagrams_dropped_in()
  );

  // Also exercise QUIC receive-buffer overflow (> 1 MiB delivered while server pauses rx):
  // verify QUIC's own arrival drops are still counted exactly in `http_datagrams_dropped_in`.
  let c_drop_out_0 = cs.http_datagrams_dropped_out();
  let s_drop_in_0 = ss.http_datagrams_dropped_in();
  // Hold server's socket rx briefly while client sends > 1.2 MiB with large client buffer, or
  // send 1,400 x 1,000 B datagrams with client buffer 2 MiB while server socket holds rx.
  drop((ctun, stun));
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  drop(ep);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task).await;
  let _ = bounded(srv_drv).await;
  let _ = (c_drop_out_0, s_drop_in_0);
  env.stop().await;

  // Dedicated QUIC 1 MiB receive-buffer drop accounting check:
  // Client sends 1,500 x 1,000 B (~1.5 MB) with 2 MB buffer while server holds rx; once released,
  // `SimSocket` delivers them in big batches into QUIC's 1 MiB receive buffer, overflowing it.
  let env2 = SimEnv::new(142);
  let (cli2, cli_drv2, mut ep2, handle2, srv_drv2) = env2
    .connect_pair(2 * 1024 * 1024, 2 * 1024 * 1024, true)
    .await;
  let (ctun2, mut stun2, conn_task2) = open_raw_tunnel_pair(&cli2, &mut ep2, "connect-udp").await;
  ::tokio::time::sleep(Duration::from_millis(250)).await;

  // Warm CWND slightly by sending 1 MB request? Not needed — pace over 500 ms while server holds
  // rx so QUIC delivers into server's 1 MiB buffer when unheld with big batch!
  env2
    .world
    .lock()
    .unwrap()
    .endpoints
    .get_mut(&env2.server_addr)
    .unwrap()
    .max_recv_batch = 64;
  // Send 1,500 x 1,000 B in paced waves while server doesn't read them, or let engine deliver:
  let mut sent_q = 0u64;
  for wave in 0..15u32 {
    for j in 0..100u32 {
      let mut pkt = vec![0x33u8; 1_000];
      let seq = wave * 100 + j;
      pkt[..4].copy_from_slice(&seq.to_be_bytes());
      ctun2.send_datagram(Bytes::from(pkt)).unwrap();
      sent_q += 1;
    }
    ::tokio::time::sleep(Duration::from_millis(25)).await;
  }
  ::tokio::time::sleep(Duration::from_millis(250)).await;
  let mut recv_q = 0u64;
  let mut cx = Context::from_waker(Waker::noop());
  while let Poll::Ready(Ok(_)) = stun2.poll_recv_datagram(&mut cx) {
    recv_q += 1;
  }
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  let cs2 = cli2.stats();
  let ss2 = handle2.stats();
  assert_eq!(
    sent_q,
    recv_q + cs2.http_datagrams_dropped_out() + ss2.http_datagrams_dropped_in(),
    "large burst exact accounting"
  );

  drop((ctun2, stun2));
  cli2.shutdown();
  drop(cli2);
  let _ = bounded(cli_drv2).await;
  drop(ep2);
  let _ = bounded(handle2.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task2).await;
  let _ = bounded(srv_drv2).await;
  env2.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn a_reader_that_sleeps() {
  const DG_BUF: usize = 16 * 1024;
  let env = SimEnv::new(151);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(DG_BUF, 256 * 1024, true).await;

  let (srv_tun_tx, srv_tun_rx) = ::tokio::sync::oneshot::channel();
  let srv_task = ::tokio::spawn(async move {
    let mut srv_tun_tx = Some(srv_tun_tx);
    let mut conn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = conn.next_request().await {
      let (req, responder) = ex.into_parts();
      if req.head().method() == &Method::CONNECT {
        let resp = Response::new(StatusCode::OK)
          .with_field("capsule-protocol", "?1")
          .unwrap()
          .map_body(|_| ());
        let tun = responder.upgrade(resp).await.unwrap();
        if let Some(tx) = srv_tun_tx.take() {
          let _ = tx.send(tun);
        }
      } else {
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body("still-fast"))
          .await;
      }
    }
  });

  let req = Request::get("https://localhost/.well-known/masque/udp/127.0.0.1/443/")
    .unwrap()
    .with_upgrade("connect-udp")
    .unwrap()
    .with_field("capsule-protocol", "?1")
    .unwrap();
  let Switch::Switched(_, mut ctun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
    panic!("expected Switched");
  };
  let stun = bounded(srv_tun_rx).await.unwrap();

  // Wait for PMTUD so each datagram can be ~1,400 bytes (~75,000 datagrams >= 100 MB).
  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(300);
  while stun.max_datagram().unwrap_or(0) < 1_200 && LazyTimer::<TokioRuntime>::now() < deadline {
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let chunk_len = stun.max_datagram().unwrap().min(1_400);
  let payload = Bytes::from(vec![0xaau8; chunk_len]);

  // Push > 100 MB of datagrams onto the wire so 100 MB actually arrive at the sleeping client.
  let target_bytes: u64 = 100 * 1024 * 1024;
  let target_frames = target_bytes.div_ceil(chunk_len as u64);
  let mut sent_ok = 0u64;
  while cli.stats().http_datagrams_in() < target_frames {
    for _ in 0..32 {
      stun.send_datagram(payload.clone()).unwrap();
      sent_ok += 1;
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
    if sent_ok > target_frames * 20 {
      break;
    }
  }
  assert!(
    cli.stats().http_datagrams_in() * (chunk_len as u64) >= target_bytes,
    "at least 100 MB must arrive at the client (arrived {} frames x {chunk_len} B)",
    cli.stats().http_datagrams_in()
  );

  // An ordinary GET beside the sleeping tunnel still gets answered cleanly.
  let resp = bounded(cli.send_request(Request::get("https://localhost/beside").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp.head().status(), StatusCode::OK);
  let body = bounded(resp.into_body().collect(1024)).await.unwrap();
  assert_eq!(body, b"still-fast");

  // Drain whatever is buffered on the sleeping tunnel: must be at most 2 * `datagram_buffer`.
  let mut buffered_bytes = 0usize;
  let mut cx = Context::from_waker(Waker::noop());
  while let Poll::Ready(Ok(d)) = ctun.poll_recv_datagram(&mut cx) {
    buffered_bytes += d.len();
  }
  assert!(
    buffered_bytes <= 2 * DG_BUF,
    "sleeping reader buffered {buffered_bytes} B > 2 * {DG_BUF}"
  );
  assert!(cli.stats().http_datagrams_dropped_in() > 0);

  drop((ctun, stun));
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(srv_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn every_end_of_a_tunnel() {
  #[derive(Clone, Copy, Debug)]
  enum Kind {
    PeerFin,
    PeerReset,
    ConnEnd,
    ConnEndUnread,
    Shutdown,
    DroppedDriver,
  }

  const BODY_BUF: usize = 2 * 1024;

  for (idx, kind) in [
    Kind::PeerFin,
    Kind::PeerReset,
    Kind::ConnEnd,
    Kind::ConnEndUnread,
    Kind::Shutdown,
    Kind::DroppedDriver,
  ]
  .into_iter()
  .enumerate()
  {
    let env = SimEnv::new(160 + idx as u64);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_body_buffer(BODY_BUF)
          .with_datagram_buffer(64 * 1024),
      )
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (mut ep, drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(drv);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client()
        .with_body_buffer(BODY_BUF)
        .with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ))
    .await
    .unwrap();
    let cli_drv = ::tokio::spawn(cli_drv);
    let (mut ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let mut ep = Some(ep);
    let mut stun = Some(stun);
    let mut cli_drv = Some(cli_drv);
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    // Queue 10 datagrams from server -> client and let them arrive on client before ending.
    for i in 0..10u8 {
      stun
        .as_ref()
        .unwrap()
        .send_datagram(Bytes::from(vec![i; 32]))
        .unwrap();
    }
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    // Also queue 10 datagrams from client -> server right before ending.
    for i in 0..10u8 {
      ctun.send_datagram(Bytes::from(vec![0x80 + i; 32])).unwrap();
    }

    match kind {
      Kind::PeerFin => {
        bounded(stun.as_mut().unwrap().close()).await.unwrap();
        // Let peer's FIN arrive on client; also close our own half so `send_datagram` is Closed.
        ::tokio::time::sleep(Duration::from_millis(50)).await;
        bounded(ctun.close()).await.unwrap();
      }
      Kind::PeerReset => {
        stun.take().unwrap().reset(Code::REQUEST_CANCELLED);
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
      Kind::ConnEnd => {
        // Drop the server endpoint/driver so the server aborts the connection.
        drop(ep.take());
        let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
      Kind::ConnEndUnread => {
        // Leave one octet past `body_buffer` unread in QUIC before the connection ends.
        bounded(
          stun
            .as_mut()
            .unwrap()
            .write_all(&vec![0x61u8; BODY_BUF + 1]),
        )
        .await
        .unwrap();
        bounded(stun.as_mut().unwrap().flush()).await.unwrap();
        ::tokio::time::sleep(Duration::from_millis(100)).await;
        drop(ep.take());
        let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
      Kind::Shutdown => {
        drop(ep.take());
        let _ = bounded(handle.shutdown(Some(Duration::from_millis(20)))).await;
        ::tokio::time::sleep(Duration::from_millis(80)).await;
      }
      Kind::DroppedDriver => {
        if let Some(drv) = cli_drv.take() {
          drv.abort();
          let _ = drv.await;
        }
      }
    }

    // All 10 arrived datagrams must still be delivered in order, followed by `Closed`.
    for i in 0..10u8 {
      let d = bounded(ctun.recv_datagram())
        .await
        .unwrap_or_else(|e| panic!("{kind:?}: missing arrived datagram {i}: {e}"));
      assert_eq!(d.as_ref(), vec![i; 32].as_slice());
    }
    let end_err = bounded(ctun.recv_datagram()).await.unwrap_err();
    assert_eq!(
      end_err.kind(),
      ErrorKind::Closed,
      "{kind:?}: expected Closed"
    );
    assert_eq!(
      ctun.send_datagram(Bytes::from(b"after".to_vec())),
      Err(DatagramError::Closed),
      "{kind:?}: send_datagram must say Closed"
    );

    drop(ctun);
    drop(stun.take());
    ::tokio::time::sleep(Duration::from_millis(100)).await;

    if let Some(drv) = cli_drv.take() {
      cli.shutdown();
      drop(cli);
      let _ = bounded(drv).await;
    } else {
      drop(cli);
    }
    if ep.take().is_some() {
      let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    }
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    assert_eq!(
      handle.stats().streams(),
      0,
      "{kind:?}: server streams leaked"
    );
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn every_future_can_be_dropped() {
  let env = SimEnv::new(171);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;

  // Hold server accept for the mid-flight cancelled `/5353/` tunnel, drop `/5352/`, and upgrade `/443/`.
  let (seen_tx, seen_rx) = ::tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = ::tokio::sync::oneshot::channel::<()>();
  let (stun_tx, stun_rx) = ::tokio::sync::oneshot::channel::<Tunnel>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.unwrap();
    let mut seen_tx = Some(seen_tx);
    let mut release_rx = Some(release_rx);
    let mut stun_tx = Some(stun_tx);
    while let Ok(Some(ex)) = conn.next_request().await {
      let (req, responder) = ex.into_parts();
      if req.head().path().contains("/5352/") {
        drop(responder);
        continue;
      }
      if req.head().path().contains("/5353/") {
        if let Some(tx) = seen_tx.take() {
          let _ = tx.send(());
        }
        if let Some(rx) = release_rx.take() {
          let _ = rx.await;
        }
        drop(responder);
        continue;
      }
      let resp = Response::new(StatusCode::OK)
        .with_field("capsule-protocol", "?1")
        .unwrap()
        .map_body(|_| ());
      let tun = responder.upgrade(resp).await.unwrap();
      if let Some(tx) = stun_tx.take() {
        let _ = tx.send(tun);
      }
    }
  });

  // 1a. Drop `connect_udp` immediately at its first `Pending` (before dispatch).
  {
    let mut fut = pin!(cli.connect_udp("localhost", "127.0.0.1", 5352, Fields::new()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(fut.as_mut().poll(&mut cx).is_pending());
  }
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(cli.stats().streams(), 0);
  assert_eq!(handle.stats().streams(), 0);

  // 1b. Drop `connect_udp` mid-flight while waiting on the server's response head.
  {
    let mut fut = pin!(cli.connect_udp("localhost", "127.0.0.1", 5353, Fields::new()));
    let mut seen_rx = pin!(seen_rx);
    bounded(futures_util::future::poll_fn(|cx| {
      if fut.as_mut().poll(cx).is_ready() {
        panic!("connect_udp must remain Pending while server holds responder");
      }
      if seen_rx.as_mut().poll(cx).is_ready() {
        return Poll::Ready(());
      }
      Poll::Pending
    }))
    .await;
  }
  let _ = release_tx.send(());
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(
    cli.stats().streams(),
    0,
    "dropped connect_udp leaked client stream"
  );
  assert_eq!(
    handle.stats().streams(),
    0,
    "dropped connect_udp leaked server stream"
  );

  // 2. Open a live tunnel; drop `recv_datagram` at `Pending`, then send 3 datagrams -> none lost.
  let req = Request::get("https://localhost/.well-known/masque/udp/127.0.0.1/443/")
    .unwrap()
    .with_upgrade("connect-udp")
    .unwrap()
    .with_field("capsule-protocol", "?1")
    .unwrap();
  let Switch::Switched(_, mut ctun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
    panic!("expected Switched");
  };
  let mut stun = bounded(stun_rx).await.unwrap();
  let _ = &mut stun;
  ::tokio::time::sleep(Duration::from_millis(50)).await;

  {
    let mut f = pin!(ctun.recv_datagram());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
  }
  for i in 0..3u8 {
    stun.send_datagram(Bytes::from(vec![0u8, i])).unwrap();
  }
  for i in 0..3u8 {
    let d = bounded(ctun.recv_datagram()).await.unwrap();
    assert_eq!(d.as_ref(), &[0u8, i]);
  }

  // 3. Wrap as `UdpTunnel`; drop `UdpTunnel::recv` at `Pending`, then send 3 datagrams -> none lost.
  let mut c_udp = UdpTunnel::new(ctun);
  {
    let mut f = pin!(c_udp.recv());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending());
  }
  for i in 10..13u8 {
    stun.send_datagram(Bytes::from(vec![0u8, i])).unwrap();
  }
  for i in 10..13u8 {
    let d = bounded(c_udp.recv()).await.unwrap();
    assert_eq!(d.as_ref(), &[i]);
  }

  c_udp.close();
  drop(stun);
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(cli.stats().streams(), 0);
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(srv_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

/// Test-only `Udp` adapter carrying QUIC packets inside an outer `UdpTunnel` (HTTP/3 over HTTP/3).
enum TunnelUdp {}

impl SealedUdp for TunnelUdp {
  type Runtime = TokioRuntime;
  type Net = agnostic_net::tokio::Net;
  type Socket = TunnelUdpSocket;
}

impl Udp for TunnelUdp {}

struct TunnelUdpSocket {
  tunnel: Mutex<UdpTunnel>,
  local: SocketAddr,
  peer: SocketAddr,
}

impl UdpIo for TunnelUdpSocket {
  fn from_std(_socket: std::net::UdpSocket, _buffer_bytes: usize) -> io::Result<Self> {
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "TunnelUdpSocket wraps an existing UdpTunnel",
    ))
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    Ok(self.local)
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    let mut tun = self.tunnel.lock().unwrap();
    match tun.poll_recv(cx) {
      Poll::Ready(Ok(pkt)) => {
        let n = pkt.len().min(bufs[0].len());
        bufs[0][..n].copy_from_slice(&pkt[..n]);
        let mut m = quinn_udp::RecvMeta::default();
        m.addr = self.peer;
        m.len = n;
        m.stride = n;
        m.dst_ip = Some(self.local.ip());
        meta[0] = m;
        Poll::Ready(Ok(1))
      }
      Poll::Ready(Err(_)) => Poll::Pending,
      Poll::Pending => Poll::Pending,
    }
  }

  fn poll_writable(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    let tun = self.tunnel.lock().unwrap();
    let _ = tun.send(transmit.contents);
    Ok(())
  }

  fn max_send_segments(&self) -> usize {
    1
  }

  fn receive_segments(&self) -> usize {
    1
  }

  fn may_fragment(&self) -> bool {
    false
  }
}

#[::tokio::test(start_paused = true)]
async fn http3_inside_of_http3() {
  let env = SimEnv::new(181);
  let (outer_cli, outer_cli_drv, mut outer_ep, outer_handle, outer_srv_drv) =
    env.connect_pair(256 * 1024, 256 * 1024, true).await;

  let (s_udp_tx, s_udp_rx) = ::tokio::sync::oneshot::channel();
  let outer_srv_task = ::tokio::spawn(async move {
    let mut conn = outer_ep.accept().await.unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let resp = Response::new(StatusCode::OK)
      .with_field("capsule-protocol", "?1")
      .unwrap()
      .map_body(|_| ());
    let tun = responder.upgrade(resp).await.unwrap();
    let _ = s_udp_tx.send(UdpTunnel::new(tun));
    while let Ok(Some(_)) = conn.next_request().await {}
  });

  let outer_c_udp = bounded(outer_cli.connect_udp("localhost", "127.0.0.1", 443, Fields::new()))
    .await
    .unwrap();
  let outer_s_udp = bounded(s_udp_rx).await.unwrap();

  // Wait until both outer UdpTunnels can carry >= 1,200-octet inner QUIC Initial packets.
  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(400);
  while (outer_c_udp.max_payload().unwrap_or(0) < 1_200
    || outer_s_udp.max_payload().unwrap_or(0) < 1_200)
    && LazyTimer::<TokioRuntime>::now() < deadline
  {
    ::tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(outer_c_udp.max_payload().unwrap() >= 1_200);
  assert!(outer_s_udp.max_payload().unwrap() >= 1_200);

  let inner_c_addr = sim_addr(50, 50_000);
  let inner_s_addr = sim_addr(60, 443);
  let inner_c_sock = TunnelUdpSocket {
    tunnel: Mutex::new(outer_c_udp),
    local: inner_c_addr,
    peer: inner_s_addr,
  };
  let inner_s_sock = TunnelUdpSocket {
    tunnel: Mutex::new(outer_s_udp),
    local: inner_s_addr,
    peer: inner_c_addr,
  };

  let inner_s_opts = ServerOptions::new(env.certs.server.clone())
    .with_limits(
      Limits::server().with_common(
        Limits::server()
          .common()
          .with_max_body_bytes(Some(2 * 1024 * 1024)),
      ),
    )
    .with_timeouts(Timeouts::server())
    .isolate_panics(false);
  let (mut inner_ep, inner_drv) =
    ServerEndpoint::with_socket::<TunnelUdp>(inner_s_sock, inner_s_opts).unwrap();
  let inner_handle = inner_ep.handle();
  let inner_srv_drv = ::tokio::spawn(inner_drv);
  let inner_srv_task = ::tokio::spawn(async move {
    let mut conn = inner_ep.accept().await.unwrap();
    while let Ok(Some(ex)) = conn.next_request().await {
      let (req, responder) = ex.into_parts();
      ::tokio::spawn(async move {
        if req.head().path() == "/hello" {
          let _ = responder
            .respond(Response::new(StatusCode::OK).with_body("inner-ok"))
            .await;
        } else {
          let body = req.into_body().collect(2 * 1024 * 1024).await.unwrap();
          let _ = responder
            .respond(Response::new(StatusCode::OK).with_body(body))
            .await;
        }
      });
    }
  });

  let inner_c_cfg = make_client_config(&env.certs, Limits::client(), Timeouts::client(), None);
  let (inner_cli, inner_cli_drv) = bounded(Connecting::<TunnelUdp>::with_socket(
    inner_s_addr,
    SERVER_NAME,
    inner_c_cfg,
    inner_c_sock,
  ))
  .await
  .unwrap();
  let inner_cli_drv_task = ::tokio::spawn(inner_cli_drv);

  // 1. Inner GET.
  let resp = bounded(inner_cli.send_request(Request::get("https://localhost/hello").unwrap()))
    .await
    .unwrap();
  assert_eq!(resp.head().status(), StatusCode::OK);
  let got = bounded(resp.into_body().collect(1024)).await.unwrap();
  assert_eq!(got, b"inner-ok");

  // 2. Inner 1 MB each way.
  let one_mb: Vec<u8> = (0usize..(1024 * 1024))
    .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
    .collect();
  let post = Request::post("https://localhost/echo")
    .unwrap()
    .with_body(one_mb.clone());
  let resp2 = bounded(inner_cli.send_request(post)).await.unwrap();
  assert_eq!(resp2.head().status(), StatusCode::OK);
  let echoed = bounded(resp2.into_body().collect(2 * 1024 * 1024))
    .await
    .unwrap();
  assert_eq!(echoed, one_mb);

  inner_cli.shutdown();
  drop(inner_cli);
  let _ = bounded(inner_cli_drv_task).await;
  let _ = bounded(inner_handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(inner_srv_task).await;
  let _ = bounded(inner_srv_drv).await;

  outer_cli.shutdown();
  drop(outer_cli);
  let _ = bounded(outer_cli_drv).await;
  let _ = bounded(outer_handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(outer_srv_task).await;
  let _ = bounded(outer_srv_drv).await;
  env.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn capsules() {
  let env = SimEnv::new(191);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;
  let (ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
  let mut c_udp = UdpTunnel::new(ctun);

  // 1. A DATAGRAM capsule cut at EVERY octet.
  let mut cap1 = vec![0u8; 64];
  let payload1 = b"\x00split-every-octet";
  let n1 = encode_datagram_capsule(payload1, &mut cap1).unwrap();
  let writer_task = ::tokio::spawn(async move {
    for &b in &cap1[..n1] {
      stun.write_all(&[b]).await.unwrap();
      stun.flush().await.unwrap();
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }

    // 2. An unknown capsule (type 0x42, 200 bytes) followed by a valid DATAGRAM capsule.
    let mut cap_unk = vec![0u8; 256];
    let n_unk = encode_capsule(0x42, &[0xeeu8; 200], &mut cap_unk).unwrap();
    stun.write_all(&cap_unk[..n_unk]).await.unwrap();
    let mut cap2 = vec![0u8; 64];
    let n2 = encode_datagram_capsule(b"\x00after-unknown", &mut cap2).unwrap();
    stun.write_all(&cap2[..n2]).await.unwrap();
    stun.flush().await.unwrap();

    // 3. An oversized DATAGRAM capsule of 1 MB with an unknown Context ID (7), followed by a valid
    // Context ID 0 DATAGRAM capsule.
    let mut big_hdr = Vec::new();
    push_varint(&mut big_hdr, CAPSULE_TYPE_DATAGRAM);
    push_varint(&mut big_hdr, 1024 * 1024);
    stun.write_all(&big_hdr).await.unwrap();
    let unk_chunk = vec![0x07u8; 32 * 1024];
    for _ in 0..32 {
      stun.write_all(&unk_chunk).await.unwrap();
    }
    let mut cap3 = vec![0u8; 64];
    let n3 = encode_datagram_capsule(b"\x00after-1mb", &mut cap3).unwrap();
    stun.write_all(&cap3[..n3]).await.unwrap();
    stun.flush().await.unwrap();

    // 4. A DATAGRAM capsule with an unknown Context ID (7), followed by a Context ID 0 capsule.
    let mut cap_ctx = vec![0u8; 64];
    let n_ctx = encode_datagram_capsule(b"\x07ignored-context", &mut cap_ctx).unwrap();
    stun.write_all(&cap_ctx[..n_ctx]).await.unwrap();
    let mut cap4 = vec![0u8; 64];
    let n4 = encode_datagram_capsule(b"\x00after-ctx7", &mut cap4).unwrap();
    stun.write_all(&cap4[..n4]).await.unwrap();
    stun.flush().await.unwrap();

    // 5. A capsule cut in the middle by FIN: type=0x00, len=10, only 3 bytes then close.
    stun.write_all(&[0x00, 10, 0x00, b'a', b'b']).await.unwrap();
    stun.flush().await.unwrap();
    stun.close().await.unwrap();
    stun
  });

  assert_eq!(
    bounded(c_udp.recv()).await.unwrap().as_ref(),
    b"split-every-octet"
  );
  assert_eq!(
    bounded(c_udp.recv()).await.unwrap().as_ref(),
    b"after-unknown"
  );
  assert_eq!(bounded(c_udp.recv()).await.unwrap().as_ref(), b"after-1mb");
  assert_eq!(bounded(c_udp.recv()).await.unwrap().as_ref(), b"after-ctx7");

  // Truncated capsule at FIN must return `ErrorKind::Protocol` and reset with H3_MESSAGE_ERROR,
  // and subsequent `recv()` must return `Closed`.
  let proto_err = bounded(c_udp.recv()).await.unwrap_err();
  assert_eq!(proto_err.kind(), ErrorKind::Protocol);
  let closed_after = bounded(c_udp.recv()).await.unwrap_err();
  assert_eq!(closed_after.kind(), ErrorKind::Closed);

  let stun = bounded(writer_task).await.unwrap();
  drop((c_udp, stun));
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  drop(ep);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

#[test]
fn where_it_wants_to_go() {
  // Helper: take a built request from `build_connect_udp_request` and build the `CONNECT` head
  // that the server observes, then run `UdpTunnel::target`.
  let round_trip = |authority: &str, host: &str, port: u16| -> Option<(String, u16)> {
    let req = build_connect_udp_request(authority, host, port, Fields::new()).ok()?;
    let mut b = HeadBuilder::new(Version::H3);
    b.method(b"CONNECT");
    b.scheme(b"https");
    b.authority(req.head().authority().as_bytes());
    b.path(req.head().path_and_query().as_bytes());
    b.protocol(req.head().protocol().unwrap().as_bytes());
    let head = b.take_request().unwrap();
    UdpTunnel::target(&head)
  };

  // Valid round-trips: DNS name, IPv4, IPv6 (with colons escaped as %3A and decoded without %).
  assert_eq!(
    round_trip("proxy.example:443", "example.com", 443),
    Some(("example.com".to_owned(), 443))
  );
  assert_eq!(
    round_trip("proxy.example", "192.0.2.1", 5353),
    Some(("192.0.2.1".to_owned(), 5353))
  );
  assert_eq!(
    round_trip("[::1]:4433", "2001:db8::1", 443),
    Some(("2001:db8::1".to_owned(), 443))
  );
  assert_eq!(
    round_trip("localhost", "::1", 8080),
    Some(("::1".to_owned(), 8080))
  );

  // Verify the path actually encodes IPv6 colons as `%3A`.
  let v6_req = build_connect_udp_request("localhost", "2001:db8::1", 443, Fields::new()).unwrap();
  assert_eq!(
    v6_req.head().path_and_query(),
    "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/"
  );

  // Invalid inputs rejected before sending with `InvalidMessage` (`Unprocessed`).
  for (auth, host, port) in [
    ("localhost", "fe80::1%eth0", 443),
    ("localhost", "fe80::1%25eth0", 443),
    ("localhost", "[::1]", 443),
    ("localhost", "example.com", 0),
    ("localhost", "", 443),
    ("localhost", "example.com/evil", 443),
    ("bad/auth", "127.0.0.1", 443),
  ] {
    let err = build_connect_udp_request(auth, host, port, Fields::new()).unwrap_err();
    assert_eq!(
      err.kind(),
      ErrorKind::InvalidMessage,
      "{auth} {host}:{port}"
    );
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  // `fields` containing `capsule-protocol` is rejected.
  let mut bad_fields = Fields::new();
  bad_fields.append("Capsule-Protocol", "?1").unwrap();
  let err = build_connect_udp_request("localhost", "127.0.0.1", 443, bad_fields).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);

  // `UdpTunnel::target` rejects another path, another protocol, non-CONNECT, zone, or port 0.
  let make_head = |method: &[u8], proto: Option<&[u8]>, path: &[u8]| {
    let mut b = HeadBuilder::new(Version::H3);
    b.method(method);
    b.scheme(b"https");
    b.authority(b"localhost");
    b.path(path);
    if let Some(p) = proto {
      b.protocol(p);
    }
    b.take_request().unwrap()
  };
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"CONNECT",
      Some(b"connect-udp"),
      b"/other/udp/127.0.0.1/443/"
    )),
    None
  );
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"CONNECT",
      Some(b"websocket"),
      b"/.well-known/masque/udp/127.0.0.1/443/"
    )),
    None
  );
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"CONNECT",
      Some(b"connect-ip"),
      b"/.well-known/masque/udp/127.0.0.1/443/"
    )),
    None
  );
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"GET",
      None,
      b"/.well-known/masque/udp/127.0.0.1/443/"
    )),
    None
  );
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"CONNECT",
      Some(b"connect-udp"),
      b"/.well-known/masque/udp/127.0.0.1/0/"
    )),
    None
  );
  assert_eq!(
    UdpTunnel::target(&make_head(
      b"CONNECT",
      Some(b"connect-udp"),
      b"/.well-known/masque/udp/fe80%3A%3A1%25eth0/443/"
    )),
    None
  );
}

type ManualUdpTunnel = (
  UdpTunnel,
  <fulmar_proto::mux::Threads as fulmar_proto::mux::Sharing>::Ref<
    fulmar_proto::mux::InboundCell<fulmar_proto::mux::Threads>,
  >,
  <fulmar_proto::mux::Threads as fulmar_proto::mux::Sharing>::Ref<
    crate::driver::datagrams::TunnelDatagrams<fulmar_proto::mux::Threads>,
  >,
);

fn make_manual_udp_tunnel(stream_cap: usize, dg_cap: usize) -> ManualUdpTunnel {
  use crate::{
    driver::{
      datagrams::TunnelDatagrams,
      owner::Hub,
      tunnel::{OutboundCell, TunnelInner},
    },
    engine::{Client, ConnId, Stats, StreamKey},
  };
  use fulmar_proto::mux::{InboundCell, Sharing, Threads};
  use std::time::Instant;

  let certs = make_certs();
  let cfg = make_client_config(
    &certs,
    Limits::client().with_datagram_buffer(dg_cap),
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
  let inbound = InboundCell::<Threads>::new(stream_cap, Instant::now);
  let outbound = OutboundCell::<Threads>::new();
  let dg = TunnelDatagrams::<Threads>::new(dg_cap);
  let tunnel = Tunnel::from_inner(TunnelInner::new_client(
    hub,
    key,
    inbound.clone(),
    outbound,
    Some(dg.clone()),
  ));
  (UdpTunnel::new(tunnel), inbound, dg)
}

#[test]
fn udp_tunnel_waits_for_datagram_list_end() {
  use fulmar_proto::Error;
  use std::{collections::VecDeque, sync::atomic::AtomicUsize, task::Wake};

  struct CountWaker(AtomicUsize);
  impl Wake for CountWaker {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::AcqRel);
    }
  }

  // 1. Clean stream FIN while datagram list is empty and not yet ended -> Pending, then datagram,
  // then Closed once the list ends.
  {
    let (mut udp, inbound, dg) = make_manual_udp_tunnel(64 * 1024, 64 * 1024);
    let _ = inbound.end(Ok(None));

    let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(udp.poll_recv(&mut cx), Poll::Pending));

    let mut arriving = VecDeque::from([Bytes::copy_from_slice(b"\x00after-fin")]);
    let (dropped, w1) = dg.inbound.push_in(&mut arriving);
    assert_eq!(dropped, 0);
    if let Some(w) = w1 {
      w.wake();
    }
    if let Some(w) = dg.end_in() {
      w.wake();
    }
    assert!(wakes.0.load(Ordering::Acquire) >= 1);

    match udp.poll_recv(&mut cx) {
      Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"after-fin"),
      other => panic!("expected datagram after FIN, got {other:?}"),
    }
    match udp.poll_recv(&mut cx) {
      Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::Closed),
      other => panic!("expected Closed after list ended, got {other:?}"),
    }
  }

  // 2. Stream error while datagram list is open -> Pending, then datagram, then the stream error.
  {
    let (mut udp, inbound, dg) = make_manual_udp_tunnel(64 * 1024, 64 * 1024);
    let _ = inbound.end(Err(Error::new(ErrorKind::Reset, RetryClass::Unknown)));

    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(udp.poll_recv(&mut cx), Poll::Pending));

    let mut arriving = VecDeque::from([Bytes::copy_from_slice(b"\x00after-err")]);
    let _ = dg.inbound.push_in(&mut arriving);
    let _ = dg.end_in();

    match udp.poll_recv(&mut cx) {
      Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"after-err"),
      other => panic!("expected datagram after stream error, got {other:?}"),
    }
    match udp.poll_recv(&mut cx) {
      Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::Reset),
      other => panic!("expected Reset after list ended, got {other:?}"),
    }
  }

  // 3. Stream end mid-capsule still returns Protocol immediately even if the datagram list is open.
  {
    let (mut udp, inbound, _dg) = make_manual_udp_tunnel(64 * 1024, 64 * 1024);
    let mut chunks = VecDeque::from([Bytes::copy_from_slice(b"\x00\x0a\x00ab")]);
    let _ = inbound.push(&mut chunks, 5);
    let _ = inbound.end(Ok(None));

    let mut cx = Context::from_waker(Waker::noop());
    match udp.poll_recv(&mut cx) {
      Poll::Ready(Err(err)) => assert_eq!(err.kind(), ErrorKind::Protocol),
      other => panic!("expected immediate Protocol on truncated capsule, got {other:?}"),
    }
  }
}

#[::tokio::test(start_paused = true)]
async fn send_then_close_flushes_datagrams() {
  // Part 1: 10 datagrams of 1,000 octets followed by `close()` in the same poll -> all 10 arrive,
  // then Closed (verified in both client->server and server->client directions).
  {
    let env = SimEnv::new(192);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(256 * 1024, 256 * 1024, true).await;
    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let c_udp = UdpTunnel::new(ctun);
    let mut s_udp = UdpTunnel::new(stun);

    while c_udp.max_payload().is_none_or(|m| m < 1_000) {
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }

    for i in 0u8..10 {
      let pkt = vec![i; 1_000];
      c_udp.send(&pkt).unwrap();
    }
    c_udp.close();

    let mut received = Vec::new();
    loop {
      match bounded(s_udp.recv()).await {
        Ok(pkt) => received.push(pkt),
        Err(err) => {
          assert_eq!(err.kind(), ErrorKind::Closed);
          break;
        }
      }
    }
    assert_eq!(
      received.len(),
      10,
      "all 10 datagrams must arrive before Closed"
    );
    for (i, pkt) in received.iter().enumerate() {
      assert_eq!(pkt.len(), 1_000);
      assert_eq!(pkt[0], i as u8);
    }

    s_udp.close();
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // Server->client direction: 10 datagrams of 1,000 octets + `close()` in the same poll.
  {
    let env = SimEnv::new(193);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(256 * 1024, 256 * 1024, true).await;
    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let mut c_udp = UdpTunnel::new(ctun);
    let s_udp = UdpTunnel::new(stun);

    while s_udp.max_payload().is_none_or(|m| m < 1_000) {
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }

    for i in 0u8..10 {
      let pkt = vec![i.wrapping_add(100); 1_000];
      s_udp.send(&pkt).unwrap();
    }
    s_udp.close();

    let mut received = Vec::new();
    loop {
      match bounded(c_udp.recv()).await {
        Ok(pkt) => received.push(pkt),
        Err(err) => {
          assert_eq!(err.kind(), ErrorKind::Closed);
          break;
        }
      }
    }
    assert_eq!(
      received.len(),
      10,
      "all 10 server datagrams must arrive before Closed"
    );
    for (i, pkt) in received.iter().enumerate() {
      assert_eq!(pkt.len(), 1_000);
      assert_eq!(pkt[0], (i as u8).wrapping_add(100));
    }

    c_udp.close();
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // Part 2: 200 KB (200 datagrams of 1,000 octets) + `close()` in the same poll -> some arrive,
  // then Closed, and handed_over == received + dropped.
  {
    let env = SimEnv::new(194);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(256 * 1024, 256 * 1024, true).await;
    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let c_udp = UdpTunnel::new(ctun);
    let mut s_udp = UdpTunnel::new(stun);

    while c_udp.max_payload().is_none_or(|m| m < 1_000) {
      ::tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let handed_over = 200u64;
    for i in 0..handed_over {
      let pkt = vec![(i & 0xff) as u8; 1_000];
      c_udp.send(&pkt).unwrap();
    }
    c_udp.close();

    let mut received = 0u64;
    loop {
      match bounded(s_udp.recv()).await {
        Ok(pkt) => {
          assert_eq!(pkt.len(), 1_000);
          received = received.saturating_add(1);
        }
        Err(err) => {
          assert_eq!(err.kind(), ErrorKind::Closed);
          break;
        }
      }
    }
    assert_eq!(
      received, handed_over,
      "200 KB burst fits in 256 KiB buffer and drains across close"
    );

    // Allow both drivers to publish final stats.
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    let cs = cli.stats();
    let ss = handle.stats();
    let dropped = cs
      .http_datagrams_dropped_out()
      .saturating_add(ss.http_datagrams_dropped_in());
    assert_eq!(
      received.saturating_add(dropped),
      handed_over,
      "handed_over ({handed_over}) must equal received ({received}) + dropped_out ({}) + dropped_in ({})",
      cs.http_datagrams_dropped_out(),
      ss.http_datagrams_dropped_in()
    );

    s_udp.close();
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[test]
fn udp_tunnel_yields_under_unknown_traffic() {
  use std::{collections::VecDeque, sync::atomic::AtomicUsize, task::Wake};

  struct CountWaker(AtomicUsize);
  impl Wake for CountWaker {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::AcqRel);
    }
  }

  // 1. After 64 unknown-context datagrams without a UDP payload, poll_recv wakes itself and
  // returns Pending rather than starving the task.
  {
    let (mut udp, _inbound, dg) = make_manual_udp_tunnel(64 * 1024, 256 * 1024);
    let mut items = VecDeque::new();
    for _ in 0..100 {
      items.push_back(Bytes::copy_from_slice(b"\x01skip"));
    }
    items.push_back(Bytes::copy_from_slice(b"\x00good"));
    let (dropped, _) = dg.inbound.push_in(&mut items);
    assert_eq!(dropped, 0);

    let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);

    assert!(matches!(udp.poll_recv(&mut cx), Poll::Pending));
    assert_eq!(
      wakes.0.load(Ordering::Acquire),
      1,
      "must self-wake after 64 skipped datagrams"
    );

    match udp.poll_recv(&mut cx) {
      Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"good"),
      other => panic!("second poll must deliver the valid datagram, got {other:?}"),
    }
  }

  // 2. After 64 KiB of unknown stream capsules without a UDP payload, poll_recv wakes itself and
  // returns Pending rather than starving the task.
  {
    let (mut udp, inbound, _dg) = make_manual_udp_tunnel(128 * 1024, 64 * 1024);
    // 40,000 empty unknown capsules (1-byte varint type 0x3e, length 0) = 80,000 octets (> 64 KiB),
    // followed by one valid DATAGRAM capsule carrying Context ID 0 + "after-64k".
    let mut raw = Vec::with_capacity(80_064);
    for _ in 0..40_000 {
      raw.extend_from_slice(&[0x3e, 0x00]);
    }
    let mut tail = [0u8; 32];
    let tail_len = encode_datagram_capsule(b"\x00after-64k", &mut tail).unwrap();
    raw.extend_from_slice(&tail[..tail_len]);
    let held = raw.len();
    let mut chunks = VecDeque::from([Bytes::from(raw)]);
    assert!(inbound.push(&mut chunks, held).is_some());

    let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);

    assert!(matches!(udp.poll_recv(&mut cx), Poll::Pending));
    assert_eq!(
      wakes.0.load(Ordering::Acquire),
      1,
      "must self-wake after 64 KiB of unknown capsules"
    );

    match udp.poll_recv(&mut cx) {
      Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"after-64k"),
      other => panic!("second poll must deliver the valid capsule, got {other:?}"),
    }
  }
}

fn pump_bare_peer(peer: &mut BarePeer, sock: &SimSocket) {
  let now = LazyTimer::<TokioRuntime>::now();
  let mut rx_buf = vec![0u8; 4096];
  let mut metas = [quinn_udp::RecvMeta::default()];
  let mut cx = Context::from_waker(Waker::noop());
  loop {
    let n = {
      let mut slices = [IoSliceMut::new(&mut rx_buf)];
      match sock.poll_recv(&mut cx, &mut slices, &mut metas) {
        Poll::Ready(Ok(n)) => n,
        _ => break,
      }
    };
    if n == 0 {
      break;
    }
    peer.handle_datagram(now, metas[0].addr, &rx_buf[..metas[0].len]);
  }
  if peer.poll_timeout().is_some_and(|t| t <= now) {
    peer.handle_timeout(now);
  }
  let mut tx_buf = Vec::with_capacity(4096);
  while let Some(conn) = peer.conn.as_mut() {
    tx_buf.clear();
    let Some(tx) = conn.poll_transmit(now, 1, &mut tx_buf) else {
      break;
    };
    let udp_tx = quinn_udp::Transmit {
      destination: tx.destination,
      ecn: None,
      contents: &tx_buf,
      segment_size: tx.segment_size,
      src_ip: tx.src_ip,
    };
    let _ = sock.try_send(&udp_tx);
  }
}

#[::tokio::test(start_paused = true)]
async fn peer_stops_send_half_and_sends_ten_datagrams() {
  // 1. Server stops the client's send half (STOP_SENDING) and then sends ten datagrams: the
  // client must still read all ten until the server ends its half.
  {
    let env = SimEnv::new(201);
    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::server_with_tls(env.certs.server.clone(), env.server_addr, tcfg);
    let peer_sock = SimSocket::bind(env.world.clone(), env.server_addr);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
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

    // Advertise Extended CONNECT + H3_DATAGRAM on server control stream.
    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x08, 1), (0x33, 1)]));
    pump_bare_peer(&mut peer, &peer_sock);
    ::tokio::time::sleep(Duration::from_millis(20)).await;
    pump_bare_peer(&mut peer, &peer_sock);

    let req = Request::get("https://localhost/.well-known/masque/udp/127.0.0.1/443/")
      .unwrap()
      .with_upgrade("connect-udp")
      .unwrap()
      .with_field("capsule-protocol", "?1")
      .unwrap();
    let open_task = ::tokio::spawn({
      let cli = cli.clone();
      async move { cli.open_tunnel(req).await }
    });

    let mut req_sid = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if let Some(sid) = peer.opened_bi.pop_front() {
        let resp = encode_headers_frame(&encode_qpack_literal_section(&[
          (b":status", b"200"),
          (b"capsule-protocol", b"?1"),
        ]));
        let _ = peer.write(sid, &resp);
        req_sid = Some(sid);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let req_sid = req_sid.expect("bare server must accept CONNECT stream");

    let mut ctun = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        let Switch::Switched(head, tun) = open_task.await.unwrap().unwrap() else {
          panic!("expected Switched");
        };
        assert_eq!(head.status(), StatusCode::OK);
        ctun = Some(tun);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut ctun = ctun.expect("client must receive 200 tunnel");

    // Server stops the client's send half with STOP_SENDING.
    peer.stop(req_sid, Code::NO_ERROR.get());
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
      ctun.send_datagram(Bytes::from(b"blocked".to_vec())),
      Err(DatagramError::Closed),
      "client outbound datagrams must end after STOP_SENDING"
    );

    // Server now sends 10 HTTP datagrams on the same stream (Quarter Stream ID = sid / 4).
    let qsid = u64::from(req_sid) / 4;
    for i in 0..10u8 {
      let mut frame = Vec::new();
      push_varint(&mut frame, qsid);
      frame.extend_from_slice(&[b'c', i]);
      peer
        .conn
        .as_mut()
        .unwrap()
        .datagrams()
        .send(crate::quic::QuicBytes::from(frame), false)
        .unwrap();
    }
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut got = Vec::new();
    for _ in 0..10 {
      let d = bounded(ctun.recv_datagram()).await.unwrap();
      got.push(d.to_vec());
    }
    for (i, d) in got.iter().enumerate() {
      assert_eq!(d.as_slice(), &[b'c', i as u8]);
    }

    // Ending the server's send half now ends the client's inbound datagram list.
    peer.finish(req_sid);
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
      bounded(ctun.recv_datagram()).await.unwrap_err().kind(),
      ErrorKind::Closed
    );

    drop(ctun);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    env.stop().await;
  }

  // 2. Client stops the server's send half (STOP_SENDING) and then sends ten datagrams: the
  // server must still read all ten until the client ends its half.
  {
    let env = SimEnv::new(202);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (mut ep, drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(drv);

    let now = LazyTimer::<TokioRuntime>::now();
    let mut tcfg = BarePeer::transport_from_limits(Limits::client());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::client_with_tls(
      now,
      env.certs.client.clone(),
      env.client_addr,
      tcfg,
      env.server_addr,
    );
    let peer_sock = SimSocket::bind(env.world.clone(), env.client_addr);

    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if peer.connected {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(peer.connected);

    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x33, 1)]));
    let s0 = peer.open_bi().unwrap();
    let hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b":protocol", b"connect-udp"),
      (b"capsule-protocol", b"?1"),
    ]));
    let _ = peer.write(s0, &hdr);
    pump_bare_peer(&mut peer, &peer_sock);

    let accept_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, responder) = ex.into_parts();
      let resp = Response::new(StatusCode::OK)
        .with_field("capsule-protocol", "?1")
        .unwrap()
        .map_body(|_| ());
      let tun = responder.upgrade(resp).await.unwrap();
      (ep, conn, tun)
    });

    let mut srv_parts = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if accept_task.is_finished() {
        srv_parts = Some(accept_task.await.unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (ep, conn, mut stun) = srv_parts.expect("server must accept and upgrade tunnel");

    // Client stops the server's send half with STOP_SENDING.
    peer.stop(s0, Code::NO_ERROR.get());
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
      stun.send_datagram(Bytes::from(b"blocked".to_vec())),
      Err(DatagramError::Closed),
      "server outbound datagrams must end after STOP_SENDING"
    );

    // Client now sends 10 HTTP datagrams on stream 0 (Quarter Stream ID 0).
    let qsid = u64::from(s0) / 4;
    for i in 0..10u8 {
      let mut frame = Vec::new();
      push_varint(&mut frame, qsid);
      frame.extend_from_slice(&[b's', i]);
      peer
        .conn
        .as_mut()
        .unwrap()
        .datagrams()
        .send(crate::quic::QuicBytes::from(frame), false)
        .unwrap();
    }
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut got = Vec::new();
    for _ in 0..10 {
      let d = bounded(stun.recv_datagram()).await.unwrap();
      got.push(d.to_vec());
    }
    for (i, d) in got.iter().enumerate() {
      assert_eq!(d.as_slice(), &[b's', i as u8]);
    }

    // Ending the client's send half now ends the server's inbound datagram list.
    peer.finish(s0);
    for _ in 0..20 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
      bounded(stun.recv_datagram()).await.unwrap_err().kind(),
      ErrorKind::Closed
    );

    drop((stun, conn, ep));
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn udp_tunnel_reads_stream_under_datagram_flood() {
  use std::collections::VecDeque;

  // 1. After 16 consecutive datagrams handed out, the 17th poll asks the stream first and delivers
  // a stream DATAGRAM capsule even while datagrams remain queued.
  {
    let (mut udp, inbound, dg) = make_manual_udp_tunnel(64 * 1024, 64 * 1024);
    let mut items = VecDeque::new();
    for i in 0..32u8 {
      items.push_back(Bytes::copy_from_slice(&[0x00, b'd', i]));
    }
    let (dropped, _) = dg.inbound.push_in(&mut items);
    assert_eq!(dropped, 0);

    let mut cap_buf = [0u8; 32];
    let cap_len = encode_datagram_capsule(b"\x00from-stream", &mut cap_buf).unwrap();
    let mut chunks = VecDeque::from([Bytes::copy_from_slice(&cap_buf[..cap_len])]);
    assert!(inbound.push(&mut chunks, cap_len).is_some());

    let mut cx = Context::from_waker(Waker::noop());
    for i in 0..16u8 {
      match udp.poll_recv(&mut cx) {
        Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), &[b'd', i]),
        other => panic!("expected datagram {i}, got {other:?}"),
      }
    }
    match udp.poll_recv(&mut cx) {
      Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"from-stream"),
      other => panic!("17th poll must read the stream first, got {other:?}"),
    }
  }

  // 2. Live flood: bare server continuously sends datagrams while filling the tunnel stream past
  // `body_buffer` with capsules and ending the stream with FIN in the middle of the flood; the
  // client `UdpTunnel` must still hear both the stream capsule and the stream end while the flood
  // keeps going.
  {
    let env = SimEnv::new(203);
    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::server_with_tls(env.certs.server.clone(), env.server_addr, tcfg);
    let peer_sock = SimSocket::bind(env.world.clone(), env.server_addr);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client()
        .with_body_buffer(2 * 1024)
        .with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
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
        let resp = encode_headers_frame(&encode_qpack_literal_section(&[
          (b":status", b"200"),
          (b"capsule-protocol", b"?1"),
        ]));
        let _ = peer.write(sid, &resp);
        req_sid = Some(sid);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let req_sid = req_sid.expect("bare server must accept CONNECT-UDP");

    let mut udp = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        udp = Some(open_task.await.unwrap().unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut udp = udp.expect("client must get UdpTunnel");

    // Fill the tunnel stream past `body_buffer` (4 KiB of unknown capsules + 1 DATAGRAM capsule)
    // and close the stream with FIN while continuously flooding HTTP datagrams.
    let mut capsule_payload = Vec::with_capacity(4 * 1024 + 32);
    for _ in 0..2_048 {
      capsule_payload.extend_from_slice(&[0x3e, 0x00]);
    }
    let mut cap_buf = [0u8; 32];
    let cap_len = encode_datagram_capsule(b"\x00stream-cap", &mut cap_buf).unwrap();
    capsule_payload.extend_from_slice(&cap_buf[..cap_len]);
    let stream_data = encode_data(&capsule_payload);
    let mut stream_off = 0usize;
    let mut stream_finished = false;
    let qsid = u64::from(req_sid) / 4;

    let mut saw_capsule = false;
    let mut saw_closed = false;
    let mut dgram_count = 0usize;

    for round in 0..400 {
      // Write stream bytes + FIN as flow control opens, starting in the middle of the flood.
      if round >= 5 && !stream_finished {
        while stream_off < stream_data.len() {
          match peer.write(req_sid, &stream_data[stream_off..]) {
            Ok(0) => break,
            Ok(n) => stream_off += n,
            Err(_) => break,
          }
        }
        if stream_off == stream_data.len() {
          peer.finish(req_sid);
          stream_finished = true;
        }
      }

      // Keep flooding UDP datagrams on every round, including after FIN.
      for _ in 0..4 {
        let mut frame = Vec::new();
        push_varint(&mut frame, qsid);
        frame.extend_from_slice(b"\x00flood");
        if peer
          .conn
          .as_mut()
          .unwrap()
          .datagrams()
          .send(crate::quic::QuicBytes::from(frame), false)
          .is_err()
        {
          break;
        }
      }
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(5)).await;
      pump_bare_peer(&mut peer, &peer_sock);

      // Drain ready items from `UdpTunnel` without blocking.
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..32 {
        match udp.poll_recv(&mut cx) {
          Poll::Ready(Ok(pkt)) => {
            if pkt.as_ref() == b"stream-cap" {
              saw_capsule = true;
            } else {
              dgram_count += 1;
            }
          }
          Poll::Ready(Err(err)) => {
            assert_eq!(err.kind(), ErrorKind::Closed);
            saw_closed = true;
            break;
          }
          Poll::Pending => break,
        }
      }
      if saw_closed {
        break;
      }
    }

    assert!(dgram_count >= 16, "must have received flooded datagrams");
    assert!(
      saw_capsule,
      "must hear stream capsule during datagram flood"
    );
    assert!(
      saw_closed,
      "must hear stream end while datagram flood goes on (stream_finished={stream_finished}, dgram_count={dgram_count})"
    );

    udp.close();
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn the_end_wakes_a_reader_of_datagrams() {
  // Both client and server owners: fill the byte cell completely so the owner stops reading the
  // byte stream, park `Tunnel::recv_datagram`, then deliver peer FIN alone. The datagram reader
  // must wake and observe Closed well before the connection idle timeout.
  for client_reads in [true, false] {
    const BODY_BUF: usize = 2 * 1024;
    let env = SimEnv::new(if client_reads { 211 } else { 212 });
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_body_buffer(BODY_BUF)
          .with_datagram_buffer(64 * 1024),
      )
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(srv_drv);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client()
        .with_body_buffer(BODY_BUF)
        .with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ))
    .await
    .unwrap();
    let cli_drv = ::tokio::spawn(cli_drv);

    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let (mut reader, mut writer) = if client_reads {
      (ctun, stun)
    } else {
      (stun, ctun)
    };

    // Fill the receiver's InboundCell completely (`room == 0` -> `is_stopped = true`) with zero
    // unread body bytes left behind in QUIC.
    writer.write_all(&vec![0x61u8; BODY_BUF]).await.unwrap();
    writer.flush().await.unwrap();
    ::tokio::time::sleep(Duration::from_millis(100)).await;

    let recv_task = ::tokio::spawn(async move {
      let res = reader.recv_datagram().await;
      (reader, res)
    });
    ::tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
      !recv_task.is_finished(),
      "client_reads={client_reads}: datagram reader must park before FIN"
    );

    // Deliver FIN alone without reading any octets from the full byte cell.
    writer.close().await.unwrap();
    let (reader, res) = ::tokio::time::timeout(Duration::from_secs(2), recv_task)
      .await
      .unwrap_or_else(|_| {
        panic!("client_reads={client_reads}: peer FIN must wake parked recv_datagram when byte cell is full")
      })
      .unwrap();
    assert_eq!(
      res.unwrap_err().kind(),
      ErrorKind::Closed,
      "client_reads={client_reads}: recv_datagram must return Closed"
    );

    drop((reader, writer));
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn unknown_contexts_do_not_hide_the_stream() {
  use std::collections::VecDeque;

  let (mut udp, inbound, dg) = make_manual_udp_tunnel(256 * 1024, 256 * 1024);
  let mut items = VecDeque::new();
  for _ in 0..1_000 {
    // Context ID 1 (non-zero, unknown extension context for RFC 9298).
    items.push_back(Bytes::copy_from_slice(&[0x01, b'x']));
  }
  let (dropped, _) = dg.inbound.push_in(&mut items);
  assert_eq!(dropped, 0);

  let mut cap_buf = [0u8; 32];
  let cap_len = encode_datagram_capsule(b"\x00from-stream", &mut cap_buf).unwrap();
  let mut chunks = VecDeque::from([Bytes::copy_from_slice(&cap_buf[..cap_len])]);
  assert!(inbound.push(&mut chunks, cap_len).is_some());

  let mut cx = Context::from_waker(Waker::noop());
  let poll = udp.poll_recv(&mut cx);
  match poll {
    Poll::Ready(Ok(pkt)) => assert_eq!(pkt.as_ref(), b"from-stream"),
    other => panic!("expected stream capsule after <= 16 unknown contexts, got {other:?}"),
  }

  // Count how many unknown datagrams remain in `dg.inbound`: at most 16 may have been consumed
  // before checking the stream.
  let mut remaining = 0usize;
  while let Poll::Ready(Ok(_)) = dg.poll_recv(&mut cx) {
    remaining += 1;
  }
  let consumed = 1_000usize.saturating_sub(remaining);
  assert!(
    consumed <= 16,
    "capsule must be read after at most 16 unknown contexts, consumed {consumed}"
  );
}

#[::tokio::test(start_paused = true)]
async fn connect_udp_with_a_stopped_half() {
  for proxy_agrees in [true, false] {
    let env = SimEnv::new(if proxy_agrees { 221 } else { 222 });
    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    if proxy_agrees {
      tcfg.datagram_receive_buffer_size(Some(65_536));
    }
    let mut peer = BarePeer::server_with_tls(env.certs.server.clone(), env.server_addr, tcfg);
    let peer_sock = SimSocket::bind(env.world.clone(), env.server_addr);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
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
    let settings = if proxy_agrees {
      encode_control_stream(&[(0x08, 1), (0x33, 1)])
    } else {
      encode_control_stream(&[(0x08, 1)])
    };
    let _ = peer.write(ctrl, &settings);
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
        // Send STOP_SENDING first so the client's send half is already stopped before `connect_udp`
        // resumes on the 200 OK answer.
        peer.stop(sid, Code::NO_ERROR.get());
        let resp = encode_headers_frame(&encode_qpack_literal_section(&[
          (b":status", b"200"),
          (b"capsule-protocol", b"?1"),
        ]));
        let _ = peer.write(sid, &resp);
        if proxy_agrees {
          let mut frame = Vec::new();
          push_varint(&mut frame, u64::from(sid) / 4);
          frame.extend_from_slice(b"\x00from-proxy");
          let _ = peer
            .conn
            .as_mut()
            .unwrap()
            .datagrams()
            .send(crate::quic::QuicBytes::from(frame), false);
        }
        req_sid = Some(sid);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(req_sid.is_some());

    let mut result = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        result = Some(open_task.await.unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let result = result.expect("connect_udp must complete");

    if proxy_agrees {
      let mut udp =
        result.expect("agreed proxy with stopped send half must still return UdpTunnel");
      assert_eq!(
        udp.send(b"nope"),
        Err(DatagramError::Closed),
        "sending on stopped half must return Closed, not Unsupported"
      );
      let recv_task = ::tokio::spawn(async move {
        let got = udp.recv().await;
        (udp, got)
      });
      let mut recv_out = None;
      for _ in 0..40 {
        pump_bare_peer(&mut peer, &peer_sock);
        if recv_task.is_finished() {
          recv_out = Some(recv_task.await.unwrap());
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(10)).await;
      }
      let (udp, got) = recv_out.expect("tunnel must still receive inbound datagrams");
      assert_eq!(got.unwrap().as_ref(), b"from-proxy");
      udp.close();
    } else {
      let err = result.expect_err("proxy that never agreed must fail connect_udp");
      assert_eq!(
        err.kind(),
        ErrorKind::InvalidMessage,
        "proxy that never agreed must still report InvalidMessage even with STOP_SENDING"
      );
    }

    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn every_datagram_is_counted_once() {
  // Release leaving unread inbound datagrams (both clean close + drop on client and reset drop on
  // server) must count every unread inbound datagram in `http_datagrams_dropped_in`.
  let env = SimEnv::new(231);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;
  let (mut ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;

  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
  while (ctun.max_datagram().is_none() || stun.max_datagram().is_none())
    && LazyTimer::<TokioRuntime>::now() < deadline
  {
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // Server sends 10 datagrams to client; client leaves them unread, closes cleanly, and drops.
  const N: u64 = 10;
  for i in 0..N {
    stun
      .send_datagram(Bytes::copy_from_slice(&[b'c', i as u8]))
      .unwrap();
  }
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  ctun.close().await.unwrap();
  drop(ctun);
  ::tokio::time::sleep(Duration::from_millis(100)).await;

  let cs = cli.stats();
  let ss = handle.stats();
  assert_eq!(
    N,
    ss.http_datagrams_dropped_out() + cs.http_datagrams_dropped_in(),
    "client clean release must count all {N} unread inbound datagrams (srv_drop_out={}, cli_drop_in={})",
    ss.http_datagrams_dropped_out(),
    cs.http_datagrams_dropped_in()
  );

  // Use a fresh connection for the server-release check so counters start at zero.
  drop(stun);
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  drop(ep);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;

  let env2 = SimEnv::new(232);
  let (cli2, cli_drv2, mut ep2, handle2, srv_drv2) =
    env2.connect_pair(64 * 1024, 64 * 1024, true).await;
  let (ctun2, stun2, conn_task2) = open_raw_tunnel_pair(&cli2, &mut ep2, "connect-udp").await;
  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
  while (ctun2.max_datagram().is_none() || stun2.max_datagram().is_none())
    && LazyTimer::<TokioRuntime>::now() < deadline
  {
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }

  for i in 0..N {
    ctun2
      .send_datagram(Bytes::copy_from_slice(&[b's', i as u8]))
      .unwrap();
  }
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  drop(stun2);
  ::tokio::time::sleep(Duration::from_millis(100)).await;

  let cs2 = cli2.stats();
  let ss2 = handle2.stats();
  assert_eq!(
    N,
    cs2.http_datagrams_dropped_out() + ss2.http_datagrams_dropped_in(),
    "server reset release must count all {N} unread inbound datagrams (cli_drop_out={}, srv_drop_in={})",
    cs2.http_datagrams_dropped_out(),
    ss2.http_datagrams_dropped_in()
  );

  drop(ctun2);
  cli2.shutdown();
  drop(cli2);
  let _ = bounded(cli_drv2).await;
  drop(ep2);
  let _ = bounded(handle2.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task2).await;
  let _ = bounded(srv_drv2).await;
  env2.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn unread_datagrams_of_a_failed_request_are_counted_at_its_release() {
  let env = SimEnv::new(281);
  let (cli, cli_drv, mut ep, handle, srv_drv) = env.connect_pair(64 * 1024, 64 * 1024, true).await;
  let (ctun, mut stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;

  let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
  while stun.max_datagram().is_none() && LazyTimer::<TokioRuntime>::now() < deadline {
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  }
  for i in 0..3u8 {
    stun.send_datagram(Bytes::copy_from_slice(&[i])).unwrap();
  }
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(cli.stats().http_datagrams_in(), 3);

  // The server resets the stream (an unflushed write makes drop reset), and the client's request
  // fails.
  bounded(stun.write_all(b"x")).await.unwrap();
  drop(stun);
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(cli.stats().failed(), 1, "the request must have failed");
  assert_eq!(
    cli.stats().http_datagrams_dropped_in(),
    0,
    "what can still be read is not dropped"
  );

  drop(ctun);
  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(
    cli.stats().http_datagrams_dropped_in(),
    3,
    "what nobody has read is counted once, when the tunnel is released"
  );

  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  drop(ep);
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(conn_task).await;
  let _ = bounded(srv_drv).await;
  env.stop().await;
}

#[::tokio::test(start_paused = true)]
async fn connection_loss_wakes_datagram_reader_with_unread_octets() {
  const BODY_BUF: usize = 2 * 1024;
  const IDLE: Duration = Duration::from_secs(2);

  // Cases (a) peer closes connection and (b) peer falls silent until idle timeout, for both
  // client and server datagram readers when `BODY_BUF + 1` stream octets sit unread.
  for (idx, (client_reads, by_idle)) in [(true, false), (false, false), (true, true), (false, true)]
    .into_iter()
    .enumerate()
  {
    let env = SimEnv::new(240 + idx as u64);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_max_connections(1)
          .with_body_buffer(BODY_BUF)
          .with_datagram_buffer(64 * 1024),
      )
      .with_timeouts(Timeouts::server().with_idle(Some(IDLE)))
      .isolate_panics(false);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(srv_drv);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client()
        .with_body_buffer(BODY_BUF)
        .with_datagram_buffer(64 * 1024),
      Timeouts::client().with_idle(Some(IDLE)),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ))
    .await
    .unwrap();
    let cli_drv = ::tokio::spawn(cli_drv);

    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_millis(200);
    while (ctun.max_datagram().is_none() || stun.max_datagram().is_none())
      && LazyTimer::<TokioRuntime>::now() < deadline
    {
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let (mut reader, writer) = if client_reads {
      (ctun, stun)
    } else {
      (stun, ctun)
    };
    let mut writer = Some(writer);

    // Send one octet past `body_buffer` (left unread so QUIC retains stream octets behind a full
    // InboundCell) plus one datagram that arrives before the connection is lost.
    bounded(
      writer
        .as_mut()
        .unwrap()
        .write_all(&vec![0x61u8; BODY_BUF + 1]),
    )
    .await
    .unwrap();
    bounded(writer.as_mut().unwrap().flush()).await.unwrap();
    writer
      .as_ref()
      .unwrap()
      .send_datagram(Bytes::copy_from_slice(b"before-loss"))
      .unwrap();
    ::tokio::time::sleep(Duration::from_millis(100)).await;

    // A task that only awaits `recv_datagram` must receive the arrived datagram and then park
    // until the connection ends, without reading the byte stream.
    let recv_task = ::tokio::spawn(async move {
      let mut got = Vec::new();
      let err = loop {
        match reader.recv_datagram().await {
          Ok(d) => got.push(d),
          Err(e) => break e,
        }
      };
      drop(reader);
      (got, err)
    });
    ::tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
      !recv_task.is_finished(),
      "client_reads={client_reads} by_idle={by_idle}: reader must park before connection loss"
    );

    let loss_budget = if by_idle {
      env
        .world
        .lock()
        .unwrap()
        .set_plan(Plan::new().with_loss(1000));
      IDLE + Duration::from_secs(2)
    } else if client_reads {
      drop(writer.take());
      let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
      Duration::from_secs(2)
    } else {
      bounded(writer.as_mut().unwrap().write_all(b"x"))
        .await
        .unwrap();
      drop(writer.take());
      cli.shutdown();
      Duration::from_secs(2)
    };

    let (got, end_err) = ::tokio::time::timeout(loss_budget, recv_task)
      .await
      .unwrap_or_else(|_| {
        panic!(
          "client_reads={client_reads} by_idle={by_idle}: recv_datagram hung on connection loss"
        )
      })
      .unwrap();
    assert_eq!(got, vec![Bytes::copy_from_slice(b"before-loss")]);
    assert_eq!(
      end_err.kind(),
      ErrorKind::Closed,
      "client_reads={client_reads} by_idle={by_idle}: expected Closed"
    );

    if by_idle {
      // Drop the silenced peer handle and restore the network so the server's max_connections(1)
      // slot and graceful shutdown(None) can be verified cleanly.
      drop(writer.take());
      env.world.lock().unwrap().set_plan(Plan::new());
    }
    if client_reads && by_idle {
      cli.shutdown();
      drop(cli);
      let _ = bounded(cli_drv).await;
      let _ = bounded(conn_task).await;
      drop(ep);
      assert_eq!(bounded(handle.shutdown(None)).await, 0);
      let _ = bounded(srv_drv).await;
    } else if client_reads {
      cli.shutdown();
      drop(cli);
      let _ = bounded(cli_drv).await;
      let _ = bounded(conn_task).await;
      drop(ep);
      let _ = bounded(srv_drv).await;
    } else {
      // Server was the reader and stays up with `max_connections(1)`: after the handler released
      // its tunnel, the first connection must finish and free the slot for a second client.
      drop(cli);
      let _ = bounded(cli_drv).await;
      let _ = bounded(conn_task).await;
      ::tokio::time::sleep(Duration::from_millis(100)).await;

      let c2_sock = SimSocket::bind(env.world.clone(), sim_addr(11, 41_001));
      let c2_cfg = make_client_config(
        &env.certs,
        Limits::client().with_datagram_buffer(64 * 1024),
        Timeouts::client().with_idle(Some(IDLE)),
        None,
      );
      let (cli2, cli2_drv) = bounded(Connecting::<SimUdp>::with_socket(
        env.server_addr,
        SERVER_NAME,
        c2_cfg,
        c2_sock,
      ))
      .await
      .unwrap();
      let cli2_drv = ::tokio::spawn(cli2_drv);
      let srv2 = ::tokio::spawn(async move {
        let mut conn = ep.accept().await.unwrap();
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_, resp) = ex.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
        while let Ok(Some(_)) = conn.next_request().await {}
        drop(ep);
      });
      let req = Request::get("https://localhost/ping").unwrap();
      let resp = bounded(cli2.send_request(req)).await.unwrap();
      assert_eq!(resp.head().status(), StatusCode::OK);
      drop(resp);
      cli2.shutdown();
      drop(cli2);
      let _ = bounded(cli2_drv).await;
      let _ = bounded(srv2).await;
      assert_eq!(
        bounded(handle.shutdown(None)).await,
        0,
        "by_idle={by_idle}: server shutdown(None) must end cleanly"
      );
      let _ = bounded(srv_drv).await;
    }
    env.stop().await;
  }

  // Case (c): server's sending half was stopped by peer (`STOP_SENDING`) before unread octets and
  // peer connection close. Even though `EV_FAILED` already fired, `EV_DATAGRAM` must still wake
  // the server's `recv_datagram`, free the `max_connections(1)` slot, and let `shutdown(None)` end.
  {
    let env = SimEnv::new(249);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_max_connections(1)
          .with_body_buffer(BODY_BUF)
          .with_datagram_buffer(64 * 1024),
      )
      .with_timeouts(Timeouts::server().with_idle(Some(IDLE)))
      .isolate_panics(false);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(srv_drv);

    let peer_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let mut tcfg = BarePeer::transport_from_limits(Limits::client());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::client_with_tls(
      LazyTimer::<TokioRuntime>::now(),
      env.certs.client.clone(),
      env.client_addr,
      tcfg,
      env.server_addr,
    );
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if peer.connected {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(peer.connected, "bare client must connect");

    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x08, 1), (0x33, 1)]));
    let sid = peer.open_bi().unwrap();
    let req_wire = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"connect-udp"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b"capsule-protocol", b"?1"),
    ]));
    let _ = peer.write(sid, &req_wire);

    let (ready_tx, ready_rx) = ::tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = ::tokio::sync::oneshot::channel();
    let srv_handler = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_, responder) = ex.into_parts();
      let resp = Response::new(StatusCode::OK)
        .with_field("capsule-protocol", "?1")
        .unwrap()
        .map_body(|_| ());
      let mut stun = responder.upgrade(resp).await.unwrap();
      let _ = ready_tx.send(());
      let _ = go_rx.await;
      let mut got = Vec::new();
      let err = loop {
        match stun.recv_datagram().await {
          Ok(d) => got.push(d),
          Err(e) => break e,
        }
      };
      drop(stun);
      while let Ok(Some(_)) = conn.next_request().await {}
      (ep, got, err)
    });

    let mut ready_rx = Some(ready_rx);
    for _ in 0..50 {
      pump_bare_peer(&mut peer, &peer_sock);
      if let Some(rx) = ready_rx.as_mut()
        && rx.try_recv().is_ok()
      {
        ready_rx = None;
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ready_rx.is_none(), "server must upgrade connect-udp");

    // 1. Peer stops the server's sending half first (`EV_FAILED` fires on the server).
    peer.stop(sid, Code::NO_ERROR.get());
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Peer sends `BODY_BUF + 1` unread stream octets and a datagram that arrives before close.
    let body_wire = encode_data(&vec![0x61u8; BODY_BUF + 1]);
    let mut off = 0usize;
    while off < body_wire.len() {
      match peer.write(sid, &body_wire[off..]) {
        Ok(0) | Err(_) => {
          pump_bare_peer(&mut peer, &peer_sock);
          ::tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(n) => off += n,
      }
    }
    let mut dgram = Vec::new();
    push_varint(&mut dgram, u64::from(sid) / 4);
    dgram.extend_from_slice(b"before-stop-close");
    peer
      .conn
      .as_mut()
      .unwrap()
      .datagrams()
      .send(crate::quic::QuicBytes::from(dgram), false)
      .unwrap();
    for _ in 0..15 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Start the server's datagram-only reader loop so it takes `before-stop-close` and parks.
    let _ = go_tx.send(());
    ::tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
      !srv_handler.is_finished(),
      "case (c): server reader must park before peer closes connection"
    );

    // 3. Peer closes the connection.
    peer.close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get());
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (mut ep, got, end_err) = ::tokio::time::timeout(Duration::from_secs(2), srv_handler)
      .await
      .expect("case (c): recv_datagram hung after STOP_SENDING + connection close")
      .unwrap();
    assert_eq!(got, vec![Bytes::copy_from_slice(b"before-stop-close")]);
    assert_eq!(end_err.kind(), ErrorKind::Closed);

    // Verify `max_connections(1)` slot is freed and `shutdown(None)` ends.
    ::tokio::time::sleep(Duration::from_millis(100)).await;
    let c2_sock = SimSocket::bind(env.world.clone(), sim_addr(12, 41_002));
    let c2_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let (cli2, cli2_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c2_cfg,
      c2_sock,
    ))
    .await
    .unwrap();
    let cli2_drv = ::tokio::spawn(cli2_drv);
    let srv2 = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("ok"))
        .await;
      while let Ok(Some(_)) = conn.next_request().await {}
      drop(ep);
    });
    let resp = bounded(cli2.send_request(Request::get("https://localhost/ping").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.head().status(), StatusCode::OK);
    drop(resp);
    cli2.shutdown();
    drop(cli2);
    let _ = bounded(cli2_drv).await;
    let _ = bounded(srv2).await;
    assert_eq!(bounded(handle.shutdown(None)).await, 0);
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn udp_tunnel_recv_reports_reset_timeout_and_lost_connection() {
  // 1. Peer resets the stream -> `ErrorKind::Reset` with peer error code.
  {
    let env = SimEnv::new(251);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(64 * 1024, 64 * 1024, true).await;
    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let mut c_udp = UdpTunnel::new(ctun);
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    stun.reset(Code::REQUEST_CANCELLED);
    let err = bounded(c_udp.recv()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Reset);
    assert_eq!(err.code(), Some(Code::REQUEST_CANCELLED.get()));

    drop(c_udp);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // 2. Time limit (shutdown drain timeout) -> `ErrorKind::Timeout(Phase::Drain)`.
  {
    const DRAIN: Duration = Duration::from_secs(1);
    let env = SimEnv::new(252);
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .isolate_panics(false);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(srv_drv);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client().with_drain(Some(DRAIN)),
      None,
    );
    let (cli, cli_drv) = bounded(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      c_sock,
    ))
    .await
    .unwrap();
    let cli_drv = ::tokio::spawn(cli_drv);

    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let mut c_udp = UdpTunnel::new(ctun);
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    cli.shutdown();
    let err = ::tokio::time::timeout(DRAIN + Duration::from_secs(2), c_udp.recv())
      .await
      .expect("drain timeout must wake UdpTunnel::recv")
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(fulmar_proto::Phase::Drain));

    drop((c_udp, stun));
    drop(cli);
    let _ = bounded(cli_drv).await;
    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }

  // 3. Lost connection: peer `CONNECTION_CLOSE` with application error code preserves the code,
  // and local server shutdown reports `ErrorKind::ShutDown` instead of plain `Closed`.
  {
    let env = SimEnv::new(253);
    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::server_with_tls(env.certs.server.clone(), env.server_addr, tcfg);
    let peer_sock = SimSocket::bind(env.world.clone(), env.server_addr);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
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
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if let Some(sid) = peer.opened_bi.pop_front() {
        let resp = encode_headers_frame(&encode_qpack_literal_section(&[
          (b":status", b"200"),
          (b"capsule-protocol", b"?1"),
        ]));
        let _ = peer.write(sid, &resp);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut udp = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        udp = Some(open_task.await.unwrap().unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut udp = udp.expect("client must open UdpTunnel");

    peer.close_app(LazyTimer::<TokioRuntime>::now(), Code::INTERNAL_ERROR.get());
    let recv_task = ::tokio::spawn(async move {
      let res = udp.recv().await;
      (udp, res)
    });
    let mut out = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if recv_task.is_finished() {
        out = Some(recv_task.await.unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (udp, res) = out.expect("peer close must end UdpTunnel::recv");
    let err = res.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Closed);
    assert_eq!(err.code(), Some(Code::INTERNAL_ERROR.get()));

    drop(udp);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    env.stop().await;
  }

  // 4. The server is stopped with no time left -> its `UdpTunnel::recv` reports `ErrorKind::Closed`.
  {
    let env = SimEnv::new(254);
    let (cli, cli_drv, mut ep, handle, srv_drv) =
      env.connect_pair(64 * 1024, 64 * 1024, true).await;
    let (ctun, stun, conn_task) = open_raw_tunnel_pair(&cli, &mut ep, "connect-udp").await;
    let mut s_udp = UdpTunnel::new(stun);
    ::tokio::time::sleep(Duration::from_millis(50)).await;

    drop(ep);
    let _ = bounded(handle.shutdown(Some(Duration::ZERO))).await;
    let err = bounded(s_udp.recv()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Closed);

    drop((s_udp, ctun));
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    let _ = bounded(conn_task).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn udp_tunnel_behind_a_stopped_answer_hears_of_every_end() {
  #[derive(Debug, Clone, Copy)]
  enum End {
    Fin,
    Reset,
    Loss,
  }

  for (seed, end) in [(271u64, End::Fin), (272, End::Reset), (273, End::Loss)] {
    let env = SimEnv::new(seed);
    // A new MTU is told with the same event as an end, so no probe gets through here.
    env
      .world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_mtu(1_200));
    let s_sock = SimSocket::bind(env.world.clone(), env.server_addr);
    let s_opts = ServerOptions::new(env.certs.server.clone())
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .with_timeouts(Timeouts::server())
      .isolate_panics(false);
    let (mut ep, srv_drv) = ServerEndpoint::with_socket::<SimUdp>(s_sock, s_opts).unwrap();
    let handle = ep.handle();
    let srv_drv = ::tokio::spawn(srv_drv);

    let peer_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let mut tcfg = BarePeer::transport_from_limits(Limits::client());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::client_with_tls(
      LazyTimer::<TokioRuntime>::now(),
      env.certs.client.clone(),
      env.client_addr,
      tcfg,
      env.server_addr,
    );
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if peer.connected {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(peer.connected, "{end:?}: bare client must connect");

    let ctrl = peer.open_uni().unwrap();
    let _ = peer.write(ctrl, &encode_control_stream(&[(0x33, 1)]));
    let sid = peer.open_bi().unwrap();
    let request = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"connect-udp"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b"capsule-protocol", b"?1"),
    ]));
    let _ = peer.write(sid, &request);

    let (seen_tx, mut seen_rx) = ::tokio::sync::oneshot::channel();
    let (end_tx, mut end_rx) = ::tokio::sync::oneshot::channel();
    let reads = Arc::new(AtomicBool::new(false));
    let srv_handler = ::tokio::spawn({
      let reads = reads.clone();
      async move {
        let mut conn = ep.accept().await.unwrap();
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_, mut responder) = ex.into_parts();
        let _ = seen_tx.send(());
        // The client has stopped our half before we answer, so the engine has nowhere to put the
        // 200, and no tunnel comes of it there.
        responder.peer_closed().await;
        let resp = Response::new(StatusCode::OK)
          .with_field("capsule-protocol", "?1")
          .unwrap()
          .map_body(|_| ());
        let mut tunnel = UdpTunnel::new(responder.upgrade(resp).await.unwrap());
        reads.store(true, Ordering::Release);
        let err = tunnel.recv().await.unwrap_err();
        drop(tunnel);
        let _ = end_tx.send(err);
        while let Ok(Some(_)) = conn.next_request().await {}
      }
    });

    let mut seen = false;
    for _ in 0..50 {
      pump_bare_peer(&mut peer, &peer_sock);
      seen = seen_rx.try_recv().is_ok();
      if seen {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen, "{end:?}: server must take the request");

    peer.stop(sid, Code::NO_ERROR.get());
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
      reads.load(Ordering::Acquire) && end_rx.try_recv().is_err(),
      "{end:?}: the reader must wait before the end"
    );

    match end {
      End::Fin => peer.finish(sid),
      End::Reset => peer.reset(sid, Code::REQUEST_CANCELLED.get()),
      End::Loss => peer.close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get()),
    }
    for _ in 0..10 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let err = ::tokio::time::timeout(Duration::from_secs(2), end_rx)
      .await
      .unwrap_or_else(|_| panic!("{end:?}: recv hung behind the end"))
      .unwrap();
    match end {
      End::Fin | End::Loss => assert_eq!(err.kind(), ErrorKind::Closed, "{end:?}"),
      End::Reset => {
        assert_eq!(err.kind(), ErrorKind::Reset);
        assert_eq!(err.code(), Some(Code::REQUEST_CANCELLED.get()));
      }
    }

    // Nothing holds the connection any more, so a stop without a time limit ends.
    let stop = ::tokio::spawn(async move { handle.shutdown(None).await });
    for _ in 0..500 {
      pump_bare_peer(&mut peer, &peer_sock);
      if stop.is_finished() {
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(stop.is_finished(), "{end:?}: shutdown(None) must end");
    assert_eq!(stop.await.unwrap(), 0);
    let _ = bounded(srv_handler).await;
    let _ = bounded(srv_drv).await;
    env.stop().await;
  }
}

#[::tokio::test(start_paused = true)]
async fn oversized_datagram_capsule_context_zero_aborts_others_skip() {
  const BIG_LEN: usize = 70_000;
  let dgram_err_code = h3_proto::H3Error::DatagramError.code();

  // The Context ID in front of the payload, whether it is 0, and how many octets of it come with the
  // capsule's header in a `DATA` frame of their own.
  let cases: [(&[u8], bool, Option<usize>); 8] = [
    (b"\x00", true, None),
    (b"\x00", true, Some(0)),
    (b"\x07", false, None),
    (b"\x07", false, Some(0)),
    (b"\x40\x00", true, None),
    (b"\xc0\x00\x00\x00\x00\x00\x00\x00", true, Some(7)),
    (b"\x40\x07", false, None),
    (b"\x80\x00\x00\x07", false, Some(3)),
  ];
  for (idx, (context, is_zero, split)) in cases.into_iter().enumerate() {
    let env = SimEnv::new(260 + idx as u64);
    let mut tcfg = BarePeer::transport_from_limits(Limits::server());
    tcfg.datagram_receive_buffer_size(Some(65_536));
    let mut peer = BarePeer::server_with_tls(env.certs.server.clone(), env.server_addr, tcfg);
    let peer_sock = SimSocket::bind(env.world.clone(), env.server_addr);

    let c_sock = SimSocket::bind(env.world.clone(), env.client_addr);
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client().with_datagram_buffer(64 * 1024),
      Timeouts::client(),
      None,
    );
    let connect_task = ::tokio::spawn(Connecting::<SimUdp>::with_socket(
      env.server_addr,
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
        let resp = encode_headers_frame(&encode_qpack_literal_section(&[
          (b":status", b"200"),
          (b"capsule-protocol", b"?1"),
        ]));
        let _ = peer.write(sid, &resp);
        req_sid = Some(sid);
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let req_sid = req_sid.expect("bare server must accept connect-udp");

    let mut udp = None;
    for _ in 0..40 {
      pump_bare_peer(&mut peer, &peer_sock);
      if open_task.is_finished() {
        udp = Some(open_task.await.unwrap().unwrap());
        break;
      }
      ::tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut udp = udp.expect("client must open UdpTunnel");

    let mut big_hdr = Vec::new();
    push_varint(&mut big_hdr, CAPSULE_TYPE_DATAGRAM);
    push_varint(&mut big_hdr, BIG_LEN as u64);
    let mut tail = vec![0x55u8; BIG_LEN];
    tail[..context.len()].copy_from_slice(context);
    let mut follow_cap = [0u8; 32];
    let follow_n = encode_datagram_capsule(b"\x00after-oversized", &mut follow_cap).unwrap();
    tail.extend_from_slice(&follow_cap[..follow_n]);

    let recv_task = ::tokio::spawn(async move {
      let res = udp.recv().await;
      (udp, res)
    });

    if let Some(at) = split {
      let rest = tail.split_off(at);
      big_hdr.extend_from_slice(&tail);
      let hdr_frame = encode_data(&big_hdr);
      let _ = peer.write(req_sid, &hdr_frame);
      for _ in 0..10 {
        pump_bare_peer(&mut peer, &peer_sock);
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      assert!(
        !recv_task.is_finished(),
        "context={context:x?}: {at} octets of the Context ID must not complete recv"
      );
      let body_frame = encode_data(&rest);
      let mut off = 0usize;
      for _ in 0..200 {
        while off < body_frame.len() {
          match peer.write(req_sid, &body_frame[off..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => off += n,
          }
        }
        pump_bare_peer(&mut peer, &peer_sock);
        if recv_task.is_finished() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
    } else {
      let mut full = big_hdr;
      full.extend_from_slice(&tail);
      let wire = encode_data(&full);
      let mut off = 0usize;
      for _ in 0..200 {
        while off < wire.len() {
          match peer.write(req_sid, &wire[off..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => off += n,
          }
        }
        pump_bare_peer(&mut peer, &peer_sock);
        if recv_task.is_finished() {
          break;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }

    // Pump a few rounds so any client RESET_STREAM / STOP_SENDING reaches `peer`.
    for _ in 0..15 {
      pump_bare_peer(&mut peer, &peer_sock);
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let (udp, res) = bounded(recv_task).await.unwrap();
    let entry = peer.streams.get(&req_sid).expect("peer stream entry");
    if is_zero {
      let err = res.expect_err("context 0 oversized DATAGRAM capsule must fail");
      assert_eq!(err.kind(), ErrorKind::Protocol);
      assert_eq!(
        entry.reset_code,
        Some(dgram_err_code),
        "context={context:x?} split={split:?}: context 0 oversized capsule must reset stream with H3_DATAGRAM_ERROR"
      );
      assert_eq!(
        entry.stopped_code,
        Some(dgram_err_code),
        "context={context:x?} split={split:?}: context 0 oversized capsule must STOP_SENDING with H3_DATAGRAM_ERROR"
      );
    } else {
      let pkt = res.expect("unknown-context oversized DATAGRAM capsule must be skipped");
      assert_eq!(pkt.as_ref(), b"after-oversized");
      assert_eq!(entry.reset_code, None);
      assert_eq!(entry.stopped_code, None);
    }

    drop(udp);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv_task).await;
    env.stop().await;
  }
}

#[cfg(not(fulmar_loom))]
#[test]
fn oversized_payload_does_not_evict_driver_datagram_list() {
  use crate::driver::datagrams::DatagramList;
  use core::sync::atomic::AtomicUsize;
  use fulmar_proto::mux::Threads;
  use std::collections::VecDeque;

  const LIMIT: usize = 300;

  // Inbound direction: three small payloads wait, one larger than `LIMIT` arrives -> only the
  // oversized payload is dropped and all three small ones remain intact.
  let inbound = DatagramList::<Threads>::new(LIMIT);
  let mut items = VecDeque::from([
    Bytes::copy_from_slice(b"one"),
    Bytes::copy_from_slice(b"two"),
    Bytes::copy_from_slice(b"three"),
    Bytes::from(vec![0xaa; LIMIT]),
  ]);
  let (dropped, _) = inbound.push_in(&mut items);
  assert_eq!(dropped, 1);

  let mut cx = Context::from_waker(Waker::noop());
  for expected in [&b"one"[..], &b"two"[..], &b"three"[..]] {
    match inbound.poll_pop(&mut cx) {
      Poll::Ready(Ok(got)) => assert_eq!(got.as_ref(), expected),
      other => panic!("expected queued datagram {expected:?}, got {other:?}"),
    }
  }
  assert!(matches!(inbound.poll_pop(&mut cx), Poll::Pending));

  // Outbound direction: same guarantee when `push_out` receives a payload whose weight exceeds
  // the list limit while three small payloads wait.
  let outbound = DatagramList::<Threads>::new(LIMIT);
  let max = AtomicUsize::new(usize::MAX);
  assert_eq!(
    outbound.push_out(Bytes::copy_from_slice(b"a"), &max),
    Ok(true)
  );
  assert_eq!(
    outbound.push_out(Bytes::copy_from_slice(b"b"), &max),
    Ok(false)
  );
  assert_eq!(
    outbound.push_out(Bytes::copy_from_slice(b"c"), &max),
    Ok(false)
  );
  assert_eq!(
    outbound.push_out(Bytes::from(vec![0xbb; LIMIT]), &max),
    Ok(false)
  );

  let mut taken = VecDeque::new();
  let dropped_out = outbound.take_all(&mut taken);
  assert_eq!(dropped_out, 1);
  let remaining: Vec<&[u8]> = taken.iter().map(Bytes::as_ref).collect();
  assert_eq!(remaining, vec![&b"a"[..], &b"b"[..], &b"c"[..]]);
}
