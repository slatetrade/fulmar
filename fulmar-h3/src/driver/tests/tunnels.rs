//! Simulation and property tests for HTTP/3 tunnels (plain `CONNECT`, RFC 9220 Extended `CONNECT`)
//! and WebSocket over HTTP/3 on `SimUdp` and tokio's paused clock.

use super::{
  SERVER_NAME, TestCerts, make_certs, make_client_config,
  sim::{SendFault, SimSocket, SimUdp, SimWorld, spawn_sim_pump},
};
use crate::{
  ClientConnection, Connecting, Driver, Limits, ServerEndpoint, ServerOptions, Switch, Tunnel,
  driver::{
    tunnel::{OUTBOUND_CAP, OutboundCell},
    udp::sealed::UdpIo,
  },
  engine::{
    Code, InvalidHead,
    tests::peer::{
      BarePeer, encode_data, encode_headers_frame, encode_qpack_literal_section,
      encode_response_headers,
    },
  },
  quic::{EcnCodepoint, StreamId},
};
use core::{
  future::{Future, poll_fn},
  pin::{Pin, pin},
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{
  BodyLength, Error, ErrorKind, Fields, Limit, Method, Phase, Request, Response, RetryClass,
  StatusCode, Timeouts, Wait, mux::Threads,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use quic_sim::Plan;
use std::{
  error::Error as StdError,
  io,
  net::{Ipv4Addr, SocketAddr},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

const ONE_WAY: Duration = Duration::from_millis(10);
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

async fn yield_rounds(n: usize) {
  for _ in 0..n {
    ::tokio::task::yield_now().await;
  }
}

fn byte_at(seed: u8, idx: usize) -> u8 {
  seed.wrapping_add((idx.wrapping_mul(37) ^ (idx >> 6)) as u8)
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
  (0..len).map(|i| byte_at(seed, i)).collect()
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

/// Decodes one QUIC variable-length integer (RFC 9000 §16).
fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
  let first = *buf.first()?;
  let len = 1usize << (first >> 6);
  if buf.len() < len {
    return None;
  }
  let mut val = u64::from(first & 0x3f);
  for &b in &buf[1..len] {
    val = (val << 8) | u64::from(b);
  }
  Some((val, len))
}

/// Extracts all HTTP/3 `DATA` frame payloads from raw request/response stream bytes, returning
/// `(saw_headers, data_bytes)`.
fn decode_h3_stream(mut raw: &[u8]) -> (bool, Vec<u8>) {
  let mut saw_headers = false;
  let mut data = Vec::new();
  while !raw.is_empty() {
    let Some((ty, n1)) = decode_varint(raw) else {
      break;
    };
    raw = &raw[n1..];
    let Some((len, n2)) = decode_varint(raw) else {
      break;
    };
    raw = &raw[n2..];
    let len = len as usize;
    if raw.len() < len {
      break;
    }
    let payload = &raw[..len];
    raw = &raw[len..];
    if ty == 0x01 {
      saw_headers = true;
    } else if ty == 0x00 {
      data.extend_from_slice(payload);
    }
  }
  (saw_headers, data)
}

fn encode_extended_connect_headers(path: &[u8], protocol: &[u8]) -> Vec<u8> {
  encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"CONNECT"),
    (b":protocol", protocol),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", path),
  ]))
}

struct SimTunnelHarness {
  certs: TestCerts,
  world: Arc<Mutex<SimWorld>>,
  server_addr: SocketAddr,
  pump_stop: Arc<AtomicBool>,
  pump_task: ::tokio::task::JoinHandle<()>,
  next_client_port: u16,
}

impl SimTunnelHarness {
  fn start(
    seed: u64,
    plan: Plan,
    server_opts: impl FnOnce(&TestCerts) -> ServerOptions,
  ) -> (Self, ServerEndpoint, Driver<SimUdp>) {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(seed, start);
    world.lock().unwrap().set_plan(plan);
    let server_addr = sim_addr(1, 443);
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let srv_io = SimSocket::bind(world.clone(), server_addr);
    let opts = server_opts(&certs);
    let (ep, drv) = ServerEndpoint::with_socket::<SimUdp>(srv_io, opts).unwrap();
    (
      Self {
        certs,
        world,
        server_addr,
        pump_stop,
        pump_task,
        next_client_port: 10_000,
      },
      ep,
      drv,
    )
  }

  fn next_client_addr(&mut self) -> SocketAddr {
    let port = self.next_client_port;
    self.next_client_port = self.next_client_port.wrapping_add(1).max(10_000);
    let octet = 10u8.saturating_add(((port / 1000) % 200) as u8);
    sim_addr(octet, port)
  }

  async fn connect_client_with_addr(
    &mut self,
    limits: Limits,
    timeouts: Timeouts,
    keep_alive: Option<Duration>,
  ) -> (
    SocketAddr,
    ClientConnection,
    ::tokio::task::JoinHandle<Result<(), Error>>,
  ) {
    let c_cfg = make_client_config(&self.certs, limits, timeouts, keep_alive);
    let c_addr = self.next_client_addr();
    let cli_io = SimSocket::bind(self.world.clone(), c_addr);
    let (conn, drv) = bounded(Connecting::<SimUdp>::with_socket(
      self.server_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ))
    .await
    .unwrap();
    (c_addr, conn, ::tokio::spawn(drv))
  }

  async fn connect_client(
    &mut self,
    limits: Limits,
    timeouts: Timeouts,
  ) -> (
    ClientConnection,
    ::tokio::task::JoinHandle<Result<(), Error>>,
  ) {
    let (_, conn, drv) = self
      .connect_client_with_addr(limits, timeouts, Some(Duration::from_secs(15)))
      .await;
    (conn, drv)
  }

  fn stop_pump(&self) {
    self.pump_stop.store(true, Ordering::Release);
    self.pump_task.abort();
  }
}

/// Drives a raw `BarePeer` over a `SimSocket` so tests can inspect exact QUIC `RESET_STREAM` and
/// `STOP_SENDING` codes, control flow-control windows, delay `SETTINGS`, and pack frames together.
struct SimBarePeer {
  peer: BarePeer,
  io: SimSocket,
}

impl SimBarePeer {
  fn server(
    world: Arc<Mutex<SimWorld>>,
    addr: SocketAddr,
    certs: &TestCerts,
    limits: Limits,
  ) -> Self {
    let io = SimSocket::bind(world, addr);
    let mut transport = BarePeer::transport_from_limits(limits);
    transport.max_idle_timeout(None);
    let peer = BarePeer::server_with_tls(certs.server.clone(), addr, transport);
    Self { peer, io }
  }

  fn client(
    world: Arc<Mutex<SimWorld>>,
    addr: SocketAddr,
    remote: SocketAddr,
    certs: &TestCerts,
    limits: Limits,
  ) -> Self {
    let io = SimSocket::bind(world, addr);
    let now = LazyTimer::<TokioRuntime>::now();
    let mut transport = BarePeer::transport_from_limits(limits);
    transport.max_idle_timeout(None);
    let peer = BarePeer::client_with_tls(now, certs.client.clone(), addr, transport, remote);
    Self { peer, io }
  }

  fn step(&mut self) {
    let now = LazyTimer::<TokioRuntime>::now();
    let mut rx_buf = [0u8; 65_535];
    let mut metas = [quinn_udp::RecvMeta::default()];
    let mut slices = [io::IoSliceMut::new(&mut rx_buf)];
    let mut ncx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Ok(n)) = self.io.poll_recv(&mut ncx, &mut slices, &mut metas) {
      if n == 0 {
        break;
      }
      let m = metas[0];
      let mut off = 0usize;
      let stride = if m.stride == 0 { m.len } else { m.stride };
      while off < m.len {
        let end = (off + stride).min(m.len);
        self.peer.handle_datagram(now, m.addr, &slices[0][off..end]);
        off = end;
      }
    }
    if self.peer.poll_timeout().is_some_and(|t| t <= now) {
      self.peer.handle_timeout(now);
    }
    self.peer.poll_all();
    let mut out = Vec::with_capacity(16_384);
    while let Some(conn) = self.peer.conn.as_mut() {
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
      let _ = self.io.try_send(&utx);
      self.peer.poll_all();
    }
  }

  async fn pump_until(&mut self, max_wait: Duration, mut pred: impl FnMut(&mut BarePeer) -> bool) {
    let deadline = LazyTimer::<TokioRuntime>::now() + max_wait;
    loop {
      self.step();
      if pred(&mut self.peer) {
        return;
      }
      assert!(
        LazyTimer::<TokioRuntime>::now() < deadline,
        "SimBarePeer timed out waiting for condition"
      );
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
  }

  async fn pump_for(&mut self, dur: Duration) {
    let until = LazyTimer::<TokioRuntime>::now() + dur;
    while LazyTimer::<TokioRuntime>::now() < until {
      self.step();
      let step = until
        .saturating_duration_since(LazyTimer::<TokioRuntime>::now())
        .min(Duration::from_millis(50));
      if step.is_zero() {
        break;
      }
      ::tokio::time::sleep(step).await;
    }
    self.step();
  }

  /// Writes all of `data` to `sid`, pumping QUIC flow control until every byte is queued.
  async fn write_all_stream(&mut self, sid: StreamId, mut data: &[u8]) {
    let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_secs(30);
    while !data.is_empty() {
      self.step();
      match self.peer.write(sid, data) {
        Ok(0) => {
          assert!(
            LazyTimer::<TokioRuntime>::now() < deadline,
            "SimBarePeer write_all_stream stalled with {} bytes left",
            data.len()
          );
          ::tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(n) => {
          data = &data[n..];
          self.step();
        }
        Err(err) => panic!("SimBarePeer write failed: {err:?}"),
      }
    }
    self.step();
  }

  /// Pumps `self` until `task` finishes, then joins it.
  async fn pump_join<T>(&mut self, task: ::tokio::task::JoinHandle<T>, max_wait: Duration) -> T {
    let deadline = LazyTimer::<TokioRuntime>::now() + max_wait;
    while !task.is_finished() {
      self.step();
      assert!(
        LazyTimer::<TokioRuntime>::now() < deadline,
        "SimBarePeer timed out waiting for task"
      );
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    }
    self.step();
    bounded(task).await.unwrap()
  }
}

async fn duplex_random(
  mut tunnel: Tunnel,
  seeds: (u8, u8),
  total: usize,
  rng_seed: u64,
  max_write: usize,
  max_read: usize,
  close_first: bool,
) {
  let (tx_seed, rx_seed) = seeds;
  let mut rng = XorShift64(rng_seed);
  let mut tx_off = 0usize;
  let mut rx_off = 0usize;
  let mut tx_flushed = false;
  let mut tx_closed = false;
  let mut rx_eof = false;
  let mut tx_buf = vec![0u8; max_write.max(1)];
  let mut rx_buf = vec![0u8; max_read.max(1)];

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
              assert_eq!(
                b,
                byte_at(rx_seed, rx_off + i),
                "mismatch at offset {}",
                rx_off + i
              );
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

// ============================================================================
// 1. an_echo (property)
// ============================================================================

#[test]
fn an_echo() {
  const TOTAL: usize = 10 * 1024 * 1024;
  let rt = ::tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .unwrap();
  let case_idx = AtomicU64::new(0);
  let mut runner =
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(2));
  runner
    .run(
      &(1u64..10_000, 64usize..=32_768, 64usize..=32_768),
      |(seed, max_w, max_r)| {
        let idx = case_idx.fetch_add(1, Ordering::Relaxed);
        let client_first = idx.is_multiple_of(2);
        rt.block_on(async move {
          let plan = Plan::new().with_delay(ONE_WAY..ONE_WAY).with_loss(20);
          let (mut env, mut ep, drv) = SimTunnelHarness::start(9000 + seed, plan, |c| {
            ServerOptions::new(c.server.clone())
              .with_extended_connect(true)
              .with_limits(Limits::server())
              .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(300))))
          });
          let handle = ep.handle();
          let drv_task = ::tokio::spawn(drv);
          let srv_task = ::tokio::spawn(async move {
            let mut sconn = ep.accept().await.unwrap();
            let ex = sconn.next_request().await.unwrap().unwrap();
            let (_req, responder) = ex.into_parts();
            let tun = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .unwrap();
            duplex_random(
              tun,
              (0xA5, 0x5A),
              TOTAL,
              seed ^ 0x55AA_1234,
              max_w,
              max_r,
              !client_first,
            )
            .await;
            while sconn.next_request().await.unwrap().is_some() {}
          });

          let (cli, cli_drv) = env
            .connect_client(
              Limits::client(),
              Timeouts::client().with_idle(Some(Duration::from_secs(300))),
            )
            .await;
          let req = Request::get("https://localhost/echo")
            .unwrap()
            .with_upgrade("echo")
            .unwrap();
          let Switch::Switched(head, tun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
            panic!("expected Switched");
          };
          assert_eq!(head.status(), StatusCode::OK);
          bounded(duplex_random(
            tun,
            (0x5A, 0xA5),
            TOTAL,
            seed ^ 0xBEEF_9999,
            max_w,
            max_r,
            client_first,
          ))
          .await;

          cli.shutdown();
          drop(cli);
          bounded(cli_drv).await.unwrap().unwrap();
          assert_eq!(
            bounded(handle.shutdown(Some(Duration::from_secs(10)))).await,
            0
          );
          bounded(srv_task).await.unwrap();
          bounded(drv_task).await.unwrap();
          env.stop_pump();
        });
        Ok(())
      },
    )
    .unwrap();
}

// ============================================================================
// 2. a_clean_end_stays_clean
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_clean_end_stays_clean() {
  let certs = make_certs();

  // ---- Role A: client closes and drops against a controlled bare server ----
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9101, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 11001);

    let srv_limits = Limits::server()
      .with_stream_window(16 * 1024)
      .with_connection_window(8 * 1024 * 1024);
    let mut bare = SimBarePeer::server(world.clone(), s_addr, &certs, srv_limits);
    bare.peer.auto_read = false;

    let c_cfg = make_client_config(
      &certs,
      Limits::client()
        .with_stream_window(128 * 1024)
        .with_connection_window(8 * 1024 * 1024),
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_idle(Some(Duration::from_secs(600))),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut conn_fut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(res) = conn_fut.as_mut().poll(&mut cx) {
        break res.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[(0x08, 1)]);
    bare.pump_for(Duration::from_millis(100)).await;

    // Helper: open one client tunnel and answer 200 OK from `bare`.
    async fn open_client_tun(
      cli: &ClientConnection,
      bare: &mut SimBarePeer,
      path: &str,
    ) -> (Tunnel, StreamId) {
      let mut fut = pin!(
        cli.open_tunnel(
          Request::get(&format!("https://localhost{path}"))
            .unwrap()
            .with_upgrade("clean")
            .unwrap()
        )
      );
      let mut sid_opt = None;
      let mut sent_200 = false;
      loop {
        bare.step();
        if sid_opt.is_none()
          && let Some(id) = bare.peer.opened_bi.pop_front()
        {
          sid_opt = Some(id);
        }
        if let Some(id) = sid_opt {
          bare.peer.drain_stream(id);
          if !sent_200 && decode_h3_stream(&bare.peer.streams[&id].recv).0 {
            bare
              .peer
              .write(id, &encode_response_headers(b"200", None))
              .unwrap();
            sent_200 = true;
            bare.step();
          }
        }
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(head, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          assert_eq!(head.status(), StatusCode::OK);
          return (tun, sid_opt.unwrap());
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }

    // Peer 1: ends its half within 5 s -> neither RESET_STREAM nor STOP_SENDING.
    {
      let (mut tun, sid) = open_client_tun(&cli, &mut bare, "/p1").await;
      let msg = pattern(1, 48 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      // Read slowly: 4 KiB every 50 ms until FIN.
      let deadline = LazyTimer::<TokioRuntime>::now() + Duration::from_secs(10);
      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 4096);
        bare.step();
        assert!(LazyTimer::<TokioRuntime>::now() < deadline);
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);

      // Peer finishes within 5 s.
      bare.pump_for(Duration::from_secs(1)).await;
      bare.peer.finish(sid);
      bare.pump_for(Duration::from_millis(200)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);
      assert_eq!(cli.stats().streams(), 0);
    }

    // Peer 2: sends 4 MB first within 5 s -> never held up, nothing kept, no reset/stop.
    {
      let (mut tun, sid) = open_client_tun(&cli, &mut bare, "/p2").await;
      let msg = pattern(2, 24 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 4096);
        bare.step();
        ::tokio::time::sleep(Duration::from_millis(30)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);

      let big = pattern(0x22, 4 * 1024 * 1024);
      for chunk in big.chunks(32 * 1024) {
        let frame = encode_data(chunk);
        bare.write_all_stream(sid, &frame).await;
      }
      bare.peer.finish(sid);
      bare.pump_for(Duration::from_millis(300)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);
      assert_eq!(cli.stats().streams(), 0);
    }

    // Peer 3: never ends -> STOP_SENDING(H3_REQUEST_CANCELLED) after 5 s, no RESET_STREAM.
    {
      let (mut tun, sid) = open_client_tun(&cli, &mut bare, "/p3").await;
      let msg = pattern(3, 8 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 2048);
        bare.step();
        ::tokio::time::sleep(Duration::from_millis(20)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);

      bare.pump_for(Duration::from_millis(4500)).await;
      assert_eq!(
        bare.peer.streams[&sid].stopped_code, None,
        "STOP_SENDING must not fire before 5 s"
      );

      bare
        .pump_until(Duration::from_secs(2), |p| {
          p.streams[&sid].stopped_code.is_some()
        })
        .await;
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      bare.pump_for(Duration::from_millis(100)).await;
      assert_eq!(cli.stats().streams(), 0);
    }

    // Peer 4: window stays shut for 2 minutes before drop -> reset 30 s after drop (neither
    // immediately nor never).
    {
      let (mut tun, sid) = open_client_tun(&cli, &mut bare, "/p4").await;
      // Do NOT drain `sid`: peer's 16 KiB stream window stays shut while client writes 128 KiB,
      // stalling `s.queue` and starting `clk_write` (with `limit_write = None`).
      let payload = pattern(4, 128 * 1024);
      let mut off = 0usize;
      while off < payload.len() {
        let mut wfut = pin!(tun.write(&payload[off..]));
        let mut cx = Context::from_waker(Waker::noop());
        match wfut.as_mut().poll(&mut cx) {
          Poll::Ready(Ok(n)) => off += n,
          Poll::Ready(Err(e)) => panic!("unexpected write error: {e}"),
          Poll::Pending => {
            bare.step();
            ::tokio::time::sleep(Duration::from_millis(5)).await;
          }
        }
        if off >= 96 * 1024 {
          break;
        }
      }
      tun.flush().await.unwrap();
      // Let window stay shut for 2 full minutes before drop: tunnel must stay alive!
      bare.pump_for(Duration::from_secs(120)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);

      // Now poll_close and drop. Write timeout (30 s) must start fresh from drop!
      let drop_at = LazyTimer::<TokioRuntime>::now();
      tun.close().await.unwrap();
      drop(tun);

      bare.pump_for(Duration::from_secs(25)).await;
      assert_eq!(
        bare.peer.streams[&sid].reset_code, None,
        "write clock must not use stale pre-drop start"
      );

      bare
        .pump_until(Duration::from_secs(10), |p| {
          p.streams[&sid].reset_code.is_some() && p.streams[&sid].stopped_code.is_some()
        })
        .await;
      let elapsed = LazyTimer::<TokioRuntime>::now().duration_since(drop_at);
      assert!(
        elapsed >= Duration::from_secs(29) && elapsed <= Duration::from_secs(33),
        "expected reset ~30 s after drop, got {elapsed:?}"
      );
      assert_eq!(
        bare.peer.streams[&sid].reset_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      bare.pump_for(Duration::from_millis(100)).await;
      assert_eq!(cli.stats().streams(), 0);
    }

    cli.shutdown();
    drop(cli);
    bare.pump_for(Duration::from_millis(300)).await;
    bounded(cli_drv_task).await.unwrap().unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }

  // ---- Role B: server closes and drops against a controlled bare client ----
  {
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(9102, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone())
          .with_extended_connect(true)
          .with_limits(
            Limits::server()
              .with_stream_window(128 * 1024)
              .with_connection_window(8 * 1024 * 1024),
          )
          .with_timeouts(
            Timeouts::server()
              .with_write(Some(Duration::from_secs(30)))
              .with_idle(Some(Duration::from_secs(600))),
          )
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);

    let (tun_tx, mut tun_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
    let srv_task = ::tokio::spawn(async move {
      let mut tasks = Vec::new();
      while let Some(mut sconn) = ep.accept().await {
        let tx = tun_tx.clone();
        tasks.push(::tokio::spawn(async move {
          while let Ok(Some(ex)) = sconn.next_request().await {
            let (_req, responder) = ex.into_parts();
            let tun = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .unwrap();
            let _ = tx.send(tun);
          }
        }));
      }
      for task in tasks {
        task.await.unwrap();
      }
    });

    let c_addr = env.next_client_addr();
    let cli_limits = Limits::client()
      .with_stream_window(16 * 1024)
      .with_connection_window(8 * 1024 * 1024);
    let mut bare = SimBarePeer::client(
      env.world.clone(),
      c_addr,
      env.server_addr,
      &env.certs,
      cli_limits,
    );
    bare.peer.auto_read = false;
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[]);
    bare.pump_for(Duration::from_millis(100)).await;

    async fn open_server_tun(
      bare: &mut SimBarePeer,
      tun_rx: &mut ::tokio::sync::mpsc::UnboundedReceiver<Tunnel>,
      path: &[u8],
    ) -> (Tunnel, StreamId) {
      let sid = bare.peer.open_bi().unwrap();
      bare
        .peer
        .write(sid, &encode_extended_connect_headers(path, b"clean"))
        .unwrap();
      bare.step();
      let tun = loop {
        bare.step();
        if let Ok(t) = tun_rx.try_recv() {
          break t;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };
      (tun, sid)
    }

    // Peer 1 (server closes + drops, client finishes within 5 s).
    {
      let (mut tun, sid) = open_server_tun(&mut bare, &mut tun_rx, b"/sp1").await;
      let msg = pattern(11, 48 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 4096);
        bare.step();
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);
      bare.pump_for(Duration::from_secs(1)).await;
      bare.peer.finish(sid);
      bare.pump_for(Duration::from_millis(200)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);
      assert_eq!(handle.stats().streams(), 0);
    }

    // Peer 2 (server closes + drops, client sends 4 MB within 5 s).
    {
      let (mut tun, sid) = open_server_tun(&mut bare, &mut tun_rx, b"/sp2").await;
      let msg = pattern(12, 24 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 4096);
        bare.step();
        ::tokio::time::sleep(Duration::from_millis(30)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);

      let big = pattern(0x44, 4 * 1024 * 1024);
      for chunk in big.chunks(32 * 1024) {
        let frame = encode_data(chunk);
        bare.write_all_stream(sid, &frame).await;
      }
      bare.peer.finish(sid);
      bare.pump_for(Duration::from_millis(300)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);
      assert_eq!(handle.stats().streams(), 0);
    }

    // Peer 3 (server closes + drops, client never ends -> STOP_SENDING after 5 s).
    {
      let (mut tun, sid) = open_server_tun(&mut bare, &mut tun_rx, b"/sp3").await;
      let msg = pattern(13, 8 * 1024);
      tun.write_all(&msg).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);

      while !bare.peer.streams[&sid].fin {
        bare.peer.drain_stream_at_most(sid, 2048);
        bare.step();
        ::tokio::time::sleep(Duration::from_millis(20)).await;
      }
      assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, msg);
      bare.pump_for(Duration::from_millis(4500)).await;
      assert_eq!(bare.peer.streams[&sid].stopped_code, None);
      bare
        .pump_until(Duration::from_secs(2), |p| {
          p.streams[&sid].stopped_code.is_some()
        })
        .await;
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      assert_eq!(bare.peer.streams[&sid].reset_code, None);
      bare.pump_for(Duration::from_millis(100)).await;
      assert_eq!(handle.stats().streams(), 0);
    }

    // Peer 4 (server closes + drops after client's window was shut for 2 minutes).
    {
      let (mut tun, sid) = open_server_tun(&mut bare, &mut tun_rx, b"/sp4").await;
      let payload = pattern(14, 128 * 1024);
      let mut off = 0usize;
      while off < 96 * 1024 {
        let mut wfut = pin!(tun.write(&payload[off..]));
        let mut cx = Context::from_waker(Waker::noop());
        match wfut.as_mut().poll(&mut cx) {
          Poll::Ready(Ok(n)) => off += n,
          Poll::Ready(Err(e)) => panic!("unexpected server write err: {e}"),
          Poll::Pending => {
            bare.step();
            ::tokio::time::sleep(Duration::from_millis(5)).await;
          }
        }
      }
      tun.flush().await.unwrap();
      bare.pump_for(Duration::from_secs(120)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);

      let drop_at = LazyTimer::<TokioRuntime>::now();
      tun.close().await.unwrap();
      drop(tun);

      bare.pump_for(Duration::from_secs(25)).await;
      assert_eq!(bare.peer.streams[&sid].reset_code, None);

      bare
        .pump_until(Duration::from_secs(10), |p| {
          p.streams[&sid].reset_code.is_some() && p.streams[&sid].stopped_code.is_some()
        })
        .await;
      let elapsed = LazyTimer::<TokioRuntime>::now().duration_since(drop_at);
      assert!(
        elapsed >= Duration::from_secs(29) && elapsed <= Duration::from_secs(33),
        "expected server reset ~30 s after drop, got {elapsed:?}"
      );
      assert_eq!(
        bare.peer.streams[&sid].reset_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(Code::REQUEST_CANCELLED.get())
      );
      bare.pump_for(Duration::from_millis(100)).await;
      assert_eq!(handle.stats().streams(), 0);
    }

    bare
      .peer
      .close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get());
    bare.pump_for(Duration::from_millis(200)).await;
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 3. a_drop_is_a_reset
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_drop_is_a_reset() {
  let certs = make_certs();
  let custom_code = Code::EXCESSIVE_LOAD;

  // Role A: client drops / calls reset(code) against bare server.
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9201, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 12001);

    let mut bare = SimBarePeer::server(
      world.clone(),
      s_addr,
      &certs,
      Limits::server().with_stream_window(16 * 1024),
    );
    bare.peer.auto_read = false;

    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client(),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(r) = cfut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[(0x08, 1)]);
    bare.pump_for(Duration::from_millis(100)).await;

    for (use_reset, expected_code) in [(false, Code::REQUEST_CANCELLED), (true, custom_code)] {
      let mut fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/drop")
            .unwrap()
            .with_upgrade("drop")
            .unwrap()
        )
      );
      let mut sid_opt = None;
      let mut sent_200 = false;
      let (mut tun, sid) = loop {
        bare.step();
        if sid_opt.is_none()
          && let Some(id) = bare.peer.opened_bi.pop_front()
        {
          sid_opt = Some(id);
        }
        if let Some(id) = sid_opt {
          bare.peer.drain_stream(id);
          if !sent_200 && decode_h3_stream(&bare.peer.streams[&id].recv).0 {
            bare
              .peer
              .write(id, &encode_response_headers(b"200", None))
              .unwrap();
            sent_200 = true;
            bare.step();
          }
        }
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(_, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          break (tun, sid_opt.unwrap());
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };

      // Queue 64 KiB waiting (without flush or close) while peer does not read.
      let waiting = vec![0x77u8; OUTBOUND_CAP];
      tun.write_all(&waiting).await.unwrap();
      if use_reset {
        tun.reset(custom_code);
      } else {
        drop(tun);
      }

      bare
        .pump_until(Duration::from_secs(5), |p| {
          p.streams[&sid].reset_code.is_some() && p.streams[&sid].stopped_code.is_some()
        })
        .await;
      assert_eq!(
        bare.peer.streams[&sid].reset_code,
        Some(expected_code.get())
      );
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(expected_code.get())
      );
      assert!(
        !bare.peer.streams[&sid].fin,
        "drop without poll_close must not send FIN"
      );
    }

    cli.shutdown();
    drop(cli);
    bare.pump_for(Duration::from_millis(200)).await;
    bounded(cli_drv_task).await.unwrap().unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }

  // Role B: server drops / calls reset(code) against bare client (must send H3_REQUEST_CANCELLED
  // in BOTH frames, NOT H3_NO_ERROR as an ordinary body does).
  {
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(9202, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone()).with_extended_connect(true)
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (tun_tx, mut tun_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
    let srv_task = ::tokio::spawn(async move {
      let mut tasks = Vec::new();
      while let Some(mut sconn) = ep.accept().await {
        let tx = tun_tx.clone();
        tasks.push(::tokio::spawn(async move {
          while let Ok(Some(ex)) = sconn.next_request().await {
            let (_req, responder) = ex.into_parts();
            let tun = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .unwrap();
            let _ = tx.send(tun);
          }
        }));
      }
      for task in tasks {
        task.await.unwrap();
      }
    });

    let c_addr = env.next_client_addr();
    let mut bare = SimBarePeer::client(
      env.world.clone(),
      c_addr,
      env.server_addr,
      &env.certs,
      Limits::client().with_stream_window(16 * 1024),
    );
    bare.peer.auto_read = false;
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[]);
    bare.pump_for(Duration::from_millis(100)).await;

    for (use_reset, expected_code) in [(false, Code::REQUEST_CANCELLED), (true, custom_code)] {
      let sid = bare.peer.open_bi().unwrap();
      bare
        .peer
        .write(sid, &encode_extended_connect_headers(b"/sdrop", b"drop"))
        .unwrap();
      bare.step();
      let mut tun = loop {
        bare.step();
        if let Ok(t) = tun_rx.try_recv() {
          break t;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };

      let waiting = vec![0x88u8; OUTBOUND_CAP];
      tun.write_all(&waiting).await.unwrap();
      if use_reset {
        tun.reset(custom_code);
      } else {
        drop(tun);
      }

      bare
        .pump_until(Duration::from_secs(5), |p| {
          p.streams[&sid].reset_code.is_some() && p.streams[&sid].stopped_code.is_some()
        })
        .await;
      assert_eq!(
        bare.peer.streams[&sid].reset_code,
        Some(expected_code.get())
      );
      assert_eq!(
        bare.peer.streams[&sid].stopped_code,
        Some(expected_code.get())
      );
      assert!(!bare.peer.streams[&sid].fin);
    }

    // Also verify real client read fails with ConnectionReset when server drops tunnel.
    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let Switch::Switched(_, mut ctun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/real-drop")
          .unwrap()
          .with_upgrade("drop")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let mut stun = bounded(tun_rx.recv()).await.unwrap();
    stun.write_all(b"half").await.unwrap();
    drop(stun);
    let mut buf = [0u8; 32];
    let err = bounded(ctun.read(&mut buf))
      .await
      .expect_err("peer read must fail after server tunnel drop");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    drop(ctun);

    cli.shutdown();
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    bare
      .peer
      .close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get());
    bare.pump_for(Duration::from_millis(200)).await;
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 4. a_tunnel_hears_every_end
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_tunnel_hears_every_end() {
  async fn park_writer(mut tun: Tunnel) -> io::Result<()> {
    let chunk = vec![0xAAu8; 32 * 1024];
    loop {
      tun.write_all(&chunk).await?;
      tun.flush().await?;
    }
  }

  // Sub-case A: peer reset, connection close, silence (idle timeout), graceful shutdown, dropped
  // driver, panic in try_send, and server stop with a time.
  enum EndKind {
    PeerReset,
    ConnClose,
    Silence,
    Shutdown,
    DroppedDriver,
    TrySendPanic,
    StopWithTime,
  }

  for (idx, kind) in [
    EndKind::PeerReset,
    EndKind::ConnClose,
    EndKind::Silence,
    EndKind::Shutdown,
    EndKind::DroppedDriver,
    EndKind::TrySendPanic,
    EndKind::StopWithTime,
  ]
  .into_iter()
  .enumerate()
  {
    let idle = match kind {
      EndKind::Silence => Some(Duration::from_secs(2)),
      _ => Some(Duration::from_secs(60)),
    };
    let (mut env, mut ep, drv) = SimTunnelHarness::start(
      9300 + idx as u64,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |c| {
        ServerOptions::new(c.server.clone())
          .with_extended_connect(true)
          .with_limits(Limits::server().with_stream_window(16 * 1024))
          .with_timeouts(Timeouts::server().with_idle(idle))
      },
    );
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (srv_tuns_tx, mut srv_tuns_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
    let (hold_resp_tx, mut hold_resp_rx) = ::tokio::sync::mpsc::unbounded_channel();
    let srv_task = ::tokio::spawn(async move {
      let mut sconn = ep.accept().await.unwrap();
      while let Ok(Some(ex)) = sconn.next_request().await {
        let (req, responder) = ex.into_parts();
        if req.head().path() == "/hold" {
          let _ = hold_resp_tx.send(responder);
        } else {
          let tun = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let _ = srv_tuns_tx.send(tun);
        }
      }
    });

    let keep_alive = match kind {
      EndKind::Silence => None,
      _ => Some(Duration::from_secs(15)),
    };
    let (c_addr, cli, cli_drv) = env
      .connect_client_with_addr(
        Limits::client().with_stream_window(16 * 1024),
        Timeouts::client()
          .with_idle(idle)
          .with_drain(Some(Duration::from_secs(2))),
        keep_alive,
      )
      .await;

    // 1. Reading tunnel.
    let Switch::Switched(_, mut r_tun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/r")
          .unwrap()
          .with_upgrade("end")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let srv_r = bounded(srv_tuns_rx.recv()).await.unwrap();

    // 2. Write-waiting tunnel (server does not read).
    let Switch::Switched(_, w_tun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/w")
          .unwrap()
          .with_upgrade("end")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let srv_w = bounded(srv_tuns_rx.recv()).await.unwrap();

    // 3. Tunnel dropped behind `poll_close`.
    let Switch::Switched(_, mut c_tun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/c")
          .unwrap()
          .with_upgrade("end")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let srv_c = bounded(srv_tuns_rx.recv()).await.unwrap();
    c_tun.write_all(b"bye").await.unwrap();
    c_tun.close().await.unwrap();
    drop(c_tun);

    // 4. Waiting `open_tunnel`.
    let cli_open = cli.clone();
    let open_task = ::tokio::spawn(async move {
      cli_open
        .open_tunnel(
          Request::get("https://localhost/hold")
            .unwrap()
            .with_upgrade("end")
            .unwrap(),
        )
        .await
    });
    let held_resp = bounded(hold_resp_rx.recv()).await.unwrap();

    let read_task = ::tokio::spawn(async move {
      let mut buf = [0u8; 64];
      r_tun.read(&mut buf).await
    });
    let write_task = ::tokio::spawn(park_writer(w_tun));

    // Give write_task time to fill window and park on OutboundCell room.
    ::tokio::time::sleep(Duration::from_millis(100)).await;

    match kind {
      EndKind::PeerReset => {
        srv_r.reset(Code::REQUEST_CANCELLED);
        srv_w.reset(Code::REQUEST_CANCELLED);
        srv_c.reset(Code::REQUEST_CANCELLED);
        held_resp.reset(Code::REQUEST_CANCELLED);
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        cli.shutdown();
        drop(cli);
        let _ = bounded(cli_drv).await;
      }
      EndKind::ConnClose => {
        drop((srv_r, srv_w, srv_c, held_resp));
        cli.with_engine(|eng, cid, now| eng.abort(now, cid, Code::INTERNAL_ERROR));
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop(cli);
        let _ = bounded(cli_drv).await;
      }
      EndKind::Silence => {
        // Cut packets in both directions so QUIC idle timeout fires.
        env
          .world
          .lock()
          .unwrap()
          .set_plan(Plan::new().with_loss(1000));
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop((srv_r, srv_w, srv_c, held_resp, cli));
        let _ = bounded(cli_drv).await;
      }
      EndKind::Shutdown => {
        // Graceful shutdown with 2 s drain cuts open tunnels once drain expires.
        cli.shutdown();
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop((srv_r, srv_w, srv_c, held_resp, cli));
        let _ = bounded(cli_drv).await;
      }
      EndKind::DroppedDriver => {
        cli_drv.abort();
        let _ = bounded(cli_drv).await;
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop((srv_r, srv_w, srv_c, held_resp, cli));
      }
      EndKind::TrySendPanic => {
        {
          let mut w = env.world.lock().unwrap();
          w.endpoints
            .get_mut(&c_addr)
            .unwrap()
            .scripted_send_faults
            .push_back(SendFault::Panic);
        }
        cli.with_engine(|eng, cid, _| eng.test_ping(cid));
        assert!(
          bounded(cli_drv).await.is_err(),
          "driver should unwind on try_send panic"
        );
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop((srv_r, srv_w, srv_c, held_resp, cli));
      }
      EndKind::StopWithTime => {
        let left = bounded(handle.shutdown(Some(Duration::from_secs(1)))).await;
        assert!(
          left > 0,
          "live connection must be cut when stop time expires"
        );
        assert!(bounded(read_task).await.unwrap().is_err());
        assert!(bounded(write_task).await.unwrap().is_err());
        assert!(bounded(open_task).await.unwrap().is_err());
        drop((srv_r, srv_w, srv_c, held_resp, cli));
        let _ = bounded(cli_drv).await;
      }
    }

    let _ = bounded(handle.shutdown(Some(Duration::from_secs(1)))).await;
    let _ = bounded(srv_task).await;
    let _ = bounded(drv_task).await;
    env.stop_pump();
  }

  // Sub-case B: `EndpointHandle::shutdown(None)` waits while a tunnel is live and returns 0 once
  // the live tunnel ends.
  {
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(9350, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone()).with_extended_connect(true)
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (srv_tun_tx, mut srv_tun_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
    let srv_task = ::tokio::spawn(async move {
      let mut sconn = ep.accept().await.unwrap();
      if let Ok(Some(ex)) = sconn.next_request().await {
        let (_req, responder) = ex.into_parts();
        let tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .unwrap();
        let _ = srv_tun_tx.send(tun);
      }
      while sconn.next_request().await.unwrap().is_some() {}
    });

    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let Switch::Switched(_, mut ctun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/live")
          .unwrap()
          .with_upgrade("live")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let mut stun = bounded(srv_tun_rx.recv()).await.unwrap();

    let mut shut_fut = pin!(handle.shutdown(None));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(shut_fut.as_mut().poll(&mut cx).is_pending());
    ::tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
      shut_fut.as_mut().poll(&mut cx).is_pending(),
      "shutdown(None) must wait while a live tunnel remains"
    );

    // End the live tunnel cleanly; shutdown(None) must then return 0.
    ctun.close().await.unwrap();
    stun.close().await.unwrap();
    drop((ctun, stun));
    cli.shutdown();
    drop(cli);
    assert_eq!(bounded(shut_fut).await, 0);
    bounded(cli_drv).await.unwrap().unwrap();
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Sub-case C: an `Upgrade` lying in the server inbox when the driver finishes must wake its
  // parked writer and reader (never leaving a writer asleep).
  {
    let (mut env, mut ep, mut drv) =
      SimTunnelHarness::start(9360, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone()).with_extended_connect(true)
      });
    let c_cfg = make_client_config(
      &env.certs,
      Limits::client(),
      Timeouts::client(),
      Some(Duration::from_secs(15)),
    );
    let c_addr = env.next_client_addr();
    let cli_io = SimSocket::bind(env.world.clone(), c_addr);
    let mut conn_fut = pin!(Connecting::<SimUdp>::with_socket(
      env.server_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      let mut cx = Context::from_waker(Waker::noop());
      let _ = Pin::new(&mut drv).poll(&mut cx);
      if let Poll::Ready(r) = conn_fut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);

    let mut sconn = loop {
      let mut cx = Context::from_waker(Waker::noop());
      let _ = Pin::new(&mut drv).poll(&mut cx);
      let mut afut = pin!(ep.accept());
      if let Poll::Ready(Some(sc)) = afut.as_mut().poll(&mut cx) {
        break sc;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };

    let open_cli = cli.clone();
    let _open_task = ::tokio::spawn(async move {
      let _ = open_cli
        .open_tunnel(
          Request::get("https://localhost/inbox-upgrade")
            .unwrap()
            .with_upgrade("up")
            .unwrap(),
        )
        .await;
    });

    let ex = loop {
      let mut cx = Context::from_waker(Waker::noop());
      let _ = Pin::new(&mut drv).poll(&mut cx);
      let mut nfut = pin!(sconn.next_request());
      if let Poll::Ready(Ok(Some(ex))) = nfut.as_mut().poll(&mut cx) {
        break ex;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let (_req, responder) = ex.into_parts();

    // Queue `Command::Upgrade` into the server inbox WITHOUT polling `drv` again!
    let mut stun = responder
      .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
      .await
      .unwrap();
    // Fill its 64 KiB OutboundCell so the next write parks waiting for room.
    stun.write_all(&vec![0x55u8; OUTBOUND_CAP]).await.unwrap();
    let mut blocked_write = pin!(stun.write(&[0x66u8; 64]));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(blocked_write.as_mut().poll(&mut cx).is_pending());

    // Dropping `drv` runs `finish_role` -> Step 3 drains the queued `Upgrade` and fails `out`!
    drop(drv);
    let err = bounded(blocked_write)
      .await
      .expect_err("writer parked on inbox Upgrade must wake with ConnectionReset");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    let mut buf = [0u8; 16];
    let rerr = bounded(stun.read(&mut buf))
      .await
      .expect_err("reader on inbox Upgrade must fail after driver drop");
    assert_eq!(rerr.kind(), io::ErrorKind::ConnectionReset);

    drop((stun, sconn, ep, cli));
    cli_drv_task.abort();
    let _ = cli_drv_task.await;
    env.stop_pump();
  }
}

// ============================================================================
// 5. the_peer_stops_us
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn the_peer_stops_us() {
  const ONE_MB: usize = 1024 * 1024;
  let certs = make_certs();

  // Client side against bare server: STOP_SENDING before 2xx, behind 2xx, and while writer waits.
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9401, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 14001);

    let mut bare = SimBarePeer::server(
      world.clone(),
      s_addr,
      &certs,
      Limits::server().with_stream_window(16 * 1024),
    );
    bare.peer.auto_read = false;

    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client(),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(r) = cfut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[(0x08, 1)]);
    bare.pump_for(Duration::from_millis(100)).await;

    // Case 1: STOP_SENDING arrives BEFORE 2xx is read.
    {
      let mut fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/stop-before")
            .unwrap()
            .with_upgrade("stop")
            .unwrap(),
        )
      );
      let sid = loop {
        bare.step();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        if let Some(id) = bare.peer.opened_bi.pop_front() {
          bare.peer.drain_stream(id);
          if decode_h3_stream(&bare.peer.streams[&id].recv).0 {
            break id;
          }
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };
      // Send STOP_SENDING first and let the client process it before 200 OK!
      bare.peer.stop(sid, Code::REQUEST_CANCELLED.get());
      bare.pump_for(Duration::from_millis(80)).await;
      bare
        .peer
        .write(sid, &encode_response_headers(b"200", None))
        .unwrap();
      bare.step();

      let mut tun = loop {
        bare.step();
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(_, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          break tun;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };

      // First write fails with ConnectionReset immediately.
      let err = tun
        .write(b"blocked")
        .await
        .expect_err("write must fail when STOP_SENDING preceded 2xx");
      assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

      // 1 MB sent by the peer still arrives intact!
      let payload = pattern(0x51, ONE_MB);
      let read_task = ::tokio::spawn(async move {
        let mut got = Vec::with_capacity(ONE_MB);
        tun.read_to_end(&mut got).await.unwrap();
        got
      });
      for chunk in payload.chunks(32 * 1024) {
        let frame = encode_data(chunk);
        bare.write_all_stream(sid, &frame).await;
      }
      bare.peer.finish(sid);
      let got = bare.pump_join(read_task, Duration::from_secs(30)).await;
      assert_eq!(got, payload);
    }

    // Case 2: STOP_SENDING arrives BEHIND 2xx.
    {
      let mut fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/stop-after")
            .unwrap()
            .with_upgrade("stop")
            .unwrap(),
        )
      );
      let mut sid_opt = None;
      let mut sent = false;
      let (mut tun, sid) = loop {
        bare.step();
        if sid_opt.is_none()
          && let Some(id) = bare.peer.opened_bi.pop_front()
        {
          sid_opt = Some(id);
        }
        if let Some(id) = sid_opt {
          bare.peer.drain_stream(id);
          if !sent && decode_h3_stream(&bare.peer.streams[&id].recv).0 {
            bare
              .peer
              .write(id, &encode_response_headers(b"200", None))
              .unwrap();
            sent = true;
            bare.step();
          }
        }
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(_, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          break (tun, sid_opt.unwrap());
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };

      bare.peer.stop(sid, Code::REQUEST_CANCELLED.get());
      bare.pump_for(Duration::from_millis(80)).await;
      let err = tun
        .write(b"nope")
        .await
        .expect_err("write must fail after STOP_SENDING");
      assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

      let payload = pattern(0x52, ONE_MB);
      let read_task = ::tokio::spawn(async move {
        let mut got = Vec::with_capacity(ONE_MB);
        tun.read_to_end(&mut got).await.unwrap();
        got
      });
      for chunk in payload.chunks(32 * 1024) {
        let frame = encode_data(chunk);
        bare.write_all_stream(sid, &frame).await;
      }
      bare.peer.finish(sid);
      assert_eq!(
        bare.pump_join(read_task, Duration::from_secs(30)).await,
        payload
      );
    }

    // Case 3: STOP_SENDING arrives WHILE a writer waits for room.
    {
      let mut fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/stop-waiting")
            .unwrap()
            .with_upgrade("stop")
            .unwrap(),
        )
      );
      let mut sid_opt = None;
      let mut sent = false;
      let (mut tun, sid) = loop {
        bare.step();
        if sid_opt.is_none()
          && let Some(id) = bare.peer.opened_bi.pop_front()
        {
          sid_opt = Some(id);
        }
        if let Some(id) = sid_opt {
          bare.peer.drain_stream(id);
          if !sent && decode_h3_stream(&bare.peer.streams[&id].recv).0 {
            bare
              .peer
              .write(id, &encode_response_headers(b"200", None))
              .unwrap();
            sent = true;
            bare.step();
          }
        }
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(_, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          break (tun, sid_opt.unwrap());
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };

      // Fill until `poll_write` returns `Pending` because peer does not drain `sid`.
      let big_chunk = vec![0xBBu8; 32 * 1024];
      loop {
        let mut wf = pin!(tun.write(&big_chunk));
        let mut cx = Context::from_waker(Waker::noop());
        match wf.as_mut().poll(&mut cx) {
          Poll::Ready(Ok(_)) => {
            tun.flush().await.unwrap();
            bare.pump_for(Duration::from_millis(10)).await;
          }
          Poll::Ready(Err(e)) => panic!("unexpected write error while filling: {e}"),
          Poll::Pending => break,
        }
      }

      // Now park a writer task on `tun` and send STOP_SENDING from the peer.
      let (tun_back_tx, tun_back_rx) = ::tokio::sync::oneshot::channel::<Tunnel>();
      let writer_task = ::tokio::spawn(async move {
        let err = tun
          .write_all(&vec![0xCCu8; 16 * 1024])
          .await
          .expect_err("parked writer must wake with ConnectionReset");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        let _ = tun_back_tx.send(tun);
      });
      ::tokio::time::sleep(Duration::from_millis(20)).await;
      bare.peer.stop(sid, Code::REQUEST_CANCELLED.get());
      bare.pump_join(writer_task, Duration::from_secs(5)).await;
      let mut tun = bounded(tun_back_rx).await.unwrap();

      // Reading still receives 1 MB cleanly!
      let payload = pattern(0x53, ONE_MB);
      let read_task = ::tokio::spawn(async move {
        let mut got = Vec::with_capacity(ONE_MB);
        tun.read_to_end(&mut got).await.unwrap();
        got
      });
      for chunk in payload.chunks(32 * 1024) {
        let frame = encode_data(chunk);
        bare.write_all_stream(sid, &frame).await;
      }
      bare.peer.finish(sid);
      assert_eq!(
        bare.pump_join(read_task, Duration::from_secs(30)).await,
        payload
      );
    }

    cli.shutdown();
    drop(cli);
    bare
      .pump_join(cli_drv_task, Duration::from_secs(5))
      .await
      .unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }
}

// ============================================================================
// 6. flush_and_close_are_ready_at_once
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn flush_and_close_are_ready_at_once() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(9501, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone())
        .with_extended_connect(true)
        .with_limits(Limits::server().with_stream_window(16 * 1024))
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (srv_tx, mut srv_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    if let Ok(Some(ex)) = sconn.next_request().await {
      let (_req, responder) = ex.into_parts();
      let tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      // Hold `tun` without reading anything.
      let _ = srv_tx.send(tun);
    }
    while sconn.next_request().await.unwrap().is_some() {}
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let Switch::Switched(_, mut tun) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/instant")
        .unwrap()
        .with_upgrade("instant")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };
  let _srv_hold = bounded(srv_rx.recv()).await.unwrap();

  // Fill buffer while peer takes nothing.
  tun.write_all(&vec![0x11u8; 32 * 1024]).await.unwrap();

  // `poll_flush` and `poll_close` must both return `Poll::Ready(Ok(()))` on the very first poll!
  let mut cx = Context::from_waker(Waker::noop());
  assert!(matches!(
    Pin::new(&mut tun).poll_flush(&mut cx),
    Poll::Ready(Ok(()))
  ));
  assert!(matches!(
    Pin::new(&mut tun).poll_close(&mut cx),
    Poll::Ready(Ok(()))
  ));
  // Writing after `poll_close` returns `BrokenPipe`.
  match Pin::new(&mut tun).poll_write(&mut cx, b"after") {
    Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
    other => panic!("expected BrokenPipe after poll_close, got {other:?}"),
  }

  drop((tun, _srv_hold));
  cli.shutdown();
  drop(cli);
  let _ = bounded(cli_drv).await;
  let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
  let _ = bounded(srv_task).await;
  let _ = bounded(drv_task).await;
  env.stop_pump();
}

// ============================================================================
// 7. writes_are_joined
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn writes_are_joined() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(9601, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (srv_got_tx, srv_got_rx) = ::tokio::sync::oneshot::channel::<Vec<u8>>();
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    if let Ok(Some(ex)) = sconn.next_request().await {
      let (_req, responder) = ex.into_parts();
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let mut got = Vec::new();
      tun.read_to_end(&mut got).await.unwrap();
      let _ = srv_got_tx.send(got);
      let _ = tun.close().await;
    }
    while sconn.next_request().await.unwrap().is_some() {}
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  cli.with_engine(|eng, cid, _| eng.test_record_data_frames(cid));
  ::tokio::time::sleep(Duration::from_millis(20)).await;

  let Switch::Switched(_, mut tun) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/join")
        .unwrap()
        .with_upgrade("join")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };

  let mut expected = Vec::new();
  let baseline_pushes = cli.test_wrote_commands();

  // 1,000 writes of 10 octets each (10,000 octets total, < 16,384) without flush -> 0 pushes!
  for i in 0..1_000usize {
    let piece = [((i % 251) as u8); 10];
    expected.extend_from_slice(&piece);
    tun.write_all(&piece).await.unwrap();
  }
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(
    cli.test_wrote_commands() - baseline_pushes,
    0,
    "small writes below 16,384 must not push before flush"
  );

  // One flush -> exactly ONE push and ONE DATA frame of 10,000 octets!
  tun.flush().await.unwrap();
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(
    cli.test_wrote_commands() - baseline_pushes,
    1,
    "1,000 small writes + 1 flush must produce exactly one push"
  );

  // Without flush: write 16,383 octets -> still NO push; 16,384th octet triggers the push!
  for _ in 0..1_638 {
    let piece = [0x42u8; 10];
    expected.extend_from_slice(&piece);
    tun.write_all(&piece).await.unwrap();
  }
  expected.extend_from_slice(&[0x43u8; 3]);
  tun.write_all(&[0x43u8; 3]).await.unwrap();
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(
    cli.test_wrote_commands() - baseline_pushes,
    1,
    "16,383 octets without flush must not push yet"
  );

  expected.push(0x44);
  tun.write_all(&[0x44]).await.unwrap();
  ::tokio::time::sleep(Duration::from_millis(50)).await;
  assert_eq!(
    cli.test_wrote_commands() - baseline_pushes,
    2,
    "16,384th octet without flush must push"
  );

  let (frames_tx, frames_rx) = ::tokio::sync::oneshot::channel::<Vec<usize>>();
  cli.with_engine(move |eng, cid, _| {
    let _ = frames_tx.send(eng.test_take_data_frames(cid));
  });
  let frames = bounded(frames_rx).await.unwrap();
  assert_eq!(
    frames,
    vec![10_000, 16_384],
    "expected exactly one 10,000-byte DATA frame and one 16,384-byte DATA frame"
  );

  tun.close().await.unwrap();
  let mut eof = [0u8; 4];
  assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
  drop(tun);

  let srv_got = bounded(srv_got_rx).await.unwrap();
  assert_eq!(srv_got, expected);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 8. a_full_tunnel_waits
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_full_tunnel_waits() {
  // Unit check of exact 65,537th-octet boundary on OutboundCell.
  {
    let cell = OutboundCell::<Threads>::new();
    let mut cx = Context::from_waker(Waker::noop());
    let (p1, tell1) = cell.poll_write(&mut cx, &vec![0xAAu8; OUTBOUND_CAP]);
    assert!(matches!(p1, Poll::Ready(Ok(n)) if n == OUTBOUND_CAP));
    assert!(tell1);
    let (p2, tell2) = cell.poll_write(&mut cx, &[0xBBu8]);
    assert!(matches!(p2, Poll::Pending));
    assert!(!tell2);
    let taken = cell.take(true).unwrap();
    assert_eq!(taken.data.len(), OUTBOUND_CAP);
    assert!(taken.waker.is_some());
    let (p3, _) = cell.poll_write(&mut cx, &[0xBBu8]);
    assert!(matches!(p3, Poll::Ready(Ok(1))));
  }

  // Full end-to-end tunnel backpressure: writer blocks when peer stops reading and resumes when
  // peer opens room.
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(9701, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone())
        .with_extended_connect(true)
        .with_limits(Limits::server().with_stream_window(16 * 1024))
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (release_read_tx, release_read_rx) = ::tokio::sync::oneshot::channel::<()>();
  let (srv_len_tx, srv_len_rx) = ::tokio::sync::oneshot::channel::<usize>();
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    if let Ok(Some(ex)) = sconn.next_request().await {
      let (_req, responder) = ex.into_parts();
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let _ = release_read_rx.await;
      let mut got = Vec::new();
      tun.read_to_end(&mut got).await.unwrap();
      let _ = srv_len_tx.send(got.len());
      let _ = tun.close().await;
    }
    while sconn.next_request().await.unwrap().is_some() {}
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let Switch::Switched(_, mut tun) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/full")
        .unwrap()
        .with_upgrade("full")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };

  let mut sent = 0usize;
  let piece = vec![0x99u8; 16 * 1024];
  let mut pending_hit = false;
  for _ in 0..64 {
    let mut wf = pin!(tun.write(&piece));
    let mut cx = Context::from_waker(Waker::noop());
    match wf.as_mut().poll(&mut cx) {
      Poll::Ready(Ok(n)) => {
        sent += n;
        tun.flush().await.unwrap();
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
      Poll::Ready(Err(e)) => panic!("unexpected error: {e}"),
      Poll::Pending => {
        pending_hit = true;
        break;
      }
    }
  }
  assert!(
    pending_hit,
    "writer must wait once stream and outbound cell are full"
  );

  let extra = vec![0x77u8; 8192];
  let extra_len = extra.len();
  let writer = ::tokio::spawn(async move {
    tun.write_all(&extra).await.unwrap();
    tun.close().await.unwrap();
    let mut eof = [0u8; 4];
    assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
  });

  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert!(
    !writer.is_finished(),
    "writer must stay parked while peer does not read"
  );

  // Now let the server read -> writer wakes and completes cleanly.
  let _ = release_read_tx.send(());
  bounded(writer).await.unwrap();
  assert_eq!(bounded(srv_len_rx).await.unwrap(), sent + extra_len);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 9. it_does_not_count_as_a_body
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn it_does_not_count_as_a_body() {
  let certs = make_certs();

  // Part A: Client with `max_body(1 KiB)` receives 2 KiB DATA packed in the exact same QUIC
  // packet as the `200 OK` HEADERS -> must NOT be refused by the local `max_body` copy in `give`.
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9801, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 18001);

    let mut bare = SimBarePeer::server(world.clone(), s_addr, &certs, Limits::server());
    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client(),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(r) = cfut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    bare.peer.open_h3_critical(&[(0x08, 1)]);
    bare.pump_for(Duration::from_millis(100)).await;

    let first_data = pattern(0x61, 2048);
    let mut tun = {
      let req = Request::get("https://localhost/same-pkt")
        .unwrap()
        .with_upgrade("same-pkt")
        .unwrap()
        .with_max_body(Some(1024))
        .with_total_timeout(Duration::from_secs(5))
        .with_limit_for(Wait::Body, Some(Duration::from_secs(5)));
      let mut fut = pin!(cli.open_tunnel(req));
      let mut sent = false;
      let mut sid_opt = None;
      loop {
        bare.step();
        if sid_opt.is_none()
          && let Some(id) = bare.peer.opened_bi.pop_front()
        {
          sid_opt = Some(id);
        }
        if let Some(id) = sid_opt
          && !sent
          && decode_h3_stream(&bare.peer.streams[&id].recv).0
        {
          // Write 200 OK HEADERS + 2 KiB DATA in one burst so they land in one QUIC packet.
          let mut combined = encode_response_headers(b"200", None);
          combined.extend_from_slice(&encode_data(&first_data));
          bare.peer.write(id, &combined).unwrap();
          bare.peer.finish(id);
          sent = true;
          bare.step();
        }
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
          let Switch::Switched(head, tun) = res.unwrap() else {
            panic!("expected Switched");
          };
          assert_eq!(head.status(), StatusCode::OK);
          break tun;
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
    };

    let mut got = Vec::new();
    bounded(tun.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, first_data);
    tun.close().await.unwrap();
    drop(tun);

    cli.shutdown();
    drop(cli);
    bare.pump_for(Duration::from_millis(200)).await;
    bounded(cli_drv_task).await.unwrap().unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }

  // Part B: 10 MB into a server with `max_body_bytes(1 MiB)`, plus 2 hours of complete silence
  // past a 5 s `total` timeout and 5 s body timeout!
  {
    const TEN_MB: usize = 10 * 1024 * 1024;
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(9802, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone())
          .with_extended_connect(true)
          .with_limits(
            Limits::server()
              .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(1024 * 1024))),
          )
          .with_timeouts(
            Timeouts::server()
              .with_body(Some(Duration::from_secs(5)))
              .with_idle(Some(Duration::from_secs(60))),
          )
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let srv_task = ::tokio::spawn(async move {
      let mut sconn = ep.accept().await.unwrap();
      if let Ok(Some(ex)) = sconn.next_request().await {
        let (_req, responder) = ex.into_parts();
        let mut tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .unwrap();
        // Read 10 MB (10x max_body_bytes).
        let mut total = 0usize;
        let mut buf = vec![0u8; 32 * 1024];
        while total < TEN_MB {
          let n = tun.read(&mut buf).await.unwrap();
          assert!(n > 0);
          total += n;
        }
        // Wait for the post-2-hour ping and echo it.
        let mut ping = [0u8; 5];
        tun.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"awake");
        tun.write_all(b"alive").await.unwrap();
        tun.close().await.unwrap();
        let mut eof = [0u8; 4];
        assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
      }
      while sconn.next_request().await.unwrap().is_some() {}
    });

    let (cli, cli_drv) = env
      .connect_client(
        Limits::client(),
        Timeouts::client()
          .with_body(Some(Duration::from_secs(5)))
          .with_idle(Some(Duration::from_secs(60))),
      )
      .await;
    let req = Request::get("https://localhost/not-a-body")
      .unwrap()
      .with_upgrade("stream")
      .unwrap()
      .with_max_body(Some(1024))
      .with_total_timeout(Duration::from_secs(5))
      .with_limit_for(Wait::Body, Some(Duration::from_secs(5)));
    let Switch::Switched(_, mut tun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
      panic!("expected Switched");
    };

    // Send 10 MB into the server (whose max_body_bytes is 1 MiB).
    let chunk = vec![0x33u8; 64 * 1024];
    let mut rem = TEN_MB;
    while rem > 0 {
      let n = rem.min(chunk.len());
      bounded(tun.write_all(&chunk[..n])).await.unwrap();
      rem -= n;
    }
    bounded(tun.flush()).await.unwrap();

    // Two full hours of silence (well past 5 s total, 5 s body, 60 s idle).
    ::tokio::time::sleep(Duration::from_secs(7_200)).await;

    bounded(tun.write_all(b"awake")).await.unwrap();
    bounded(tun.flush()).await.unwrap();
    let mut reply = [0u8; 5];
    bounded(tun.read_exact(&mut reply)).await.unwrap();
    assert_eq!(&reply, b"alive");
    bounded(tun.close()).await.unwrap();
    let mut eof = [0u8; 4];
    assert_eq!(bounded(tun.read(&mut eof)).await.unwrap(), 0);
    drop(tun);

    cli.shutdown();
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 10. an_answer_that_never_comes
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn an_answer_that_never_comes() {
  // Part A: silent server holds CONNECT responder -> open_tunnel and connect_to both fail with
  // Timeout(ResponseHead), Unknown at 60 s.
  {
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(9901, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone())
          .with_extended_connect(true)
          .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(300))))
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let (held_tx, _held_rx) = ::tokio::sync::mpsc::unbounded_channel();
    let srv_task = ::tokio::spawn(async move {
      let mut sconn = ep.accept().await.unwrap();
      while let Ok(Some(ex)) = sconn.next_request().await {
        let _ = held_tx.send(ex);
      }
    });

    let (cli, cli_drv) = env
      .connect_client(
        Limits::client(),
        Timeouts::client()
          .with_response_head(Some(Duration::from_secs(60)))
          .with_idle(Some(Duration::from_secs(300))),
      )
      .await;

    let t0 = LazyTimer::<TokioRuntime>::now();
    let err1 = match bounded(
      cli.open_tunnel(
        Request::get("https://localhost/silent")
          .unwrap()
          .with_upgrade("silent")
          .unwrap(),
      ),
    )
    .await
    {
      Ok(_) => panic!("expected ResponseHead timeout on open_tunnel"),
      Err(err) => err,
    };
    let e1 = LazyTimer::<TokioRuntime>::now().duration_since(t0);
    assert_eq!(err1.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(err1.error().retry_class(), RetryClass::Unknown);
    assert!(
      e1 >= Duration::from_secs(59) && e1 <= Duration::from_secs(62),
      "open_tunnel timeout elapsed {e1:?}"
    );

    let t1 = LazyTimer::<TokioRuntime>::now();
    let err2 = bounded(cli.connect_to("silent.example:443", Fields::new()))
      .await
      .expect_err("expected ResponseHead timeout on connect_to");
    let e2 = LazyTimer::<TokioRuntime>::now().duration_since(t1);
    assert_eq!(err2.kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(err2.retry_class(), RetryClass::Unknown);
    assert!(
      e2 >= Duration::from_secs(59) && e2 <= Duration::from_secs(62),
      "connect_to timeout elapsed {e2:?}"
    );

    drop(_held_rx);
    cli.shutdown();
    drop(cli);
    let _ = bounded(cli_drv).await;
    let _ = bounded(handle.shutdown(Some(Duration::from_secs(2)))).await;
    let _ = bounded(srv_task).await;
    let _ = bounded(drv_task).await;
    env.stop_pump();
  }

  // Part B: server never sends SETTINGS -> open_tunnel times out with Timeout(PoolWait),
  // Unprocessed, and returns the original Request at 30 s.
  {
    let certs = make_certs();
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(9902, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 19902);

    let mut bare = SimBarePeer::server(world.clone(), s_addr, &certs, Limits::server());
    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client()
        .with_pool_wait(Some(Duration::from_secs(30)))
        .with_idle(Some(Duration::from_secs(300))),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(r) = cfut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;
    // Deliberately do NOT open the server control stream / SETTINGS!

    let t0 = LazyTimer::<TokioRuntime>::now();
    let err = {
      let mut open_fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/wait-settings")
            .unwrap()
            .with_upgrade("wait-settings")
            .unwrap(),
        )
      );
      loop {
        bare.step();
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(res) = open_fut.as_mut().poll(&mut cx) {
          break match res {
            Ok(_) => panic!("expected PoolWait timeout"),
            Err(err) => err,
          };
        }
        ::tokio::time::sleep(Duration::from_millis(50)).await;
      }
    };
    let elapsed = LazyTimer::<TokioRuntime>::now().duration_since(t0);
    assert!(
      elapsed >= Duration::from_secs(29) && elapsed <= Duration::from_secs(32),
      "expected 30 s PoolWait timeout, got {elapsed:?}"
    );
    let (error, req) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Timeout(Phase::PoolWait));
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    let req = req.expect("original Request must come back on PoolWait timeout");
    assert_eq!(req.head().protocol(), Some("wait-settings"));
    assert!(
      bare.peer.opened_bi.is_empty(),
      "nothing must be sent before SETTINGS arrive"
    );

    cli.shutdown();
    drop(cli);
    bare.pump_for(Duration::from_millis(200)).await;
    bounded(cli_drv_task).await.unwrap().unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }
}

// ============================================================================
// 11. early_octets
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn early_octets() {
  const EARLY_LEN: usize = 100 * 1024;
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_001, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);

  let (ex_tx, mut ex_rx) = ::tokio::sync::mpsc::unbounded_channel();
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      let _ = ex_tx.send(ex);
    }
  });

  let c_addr = env.next_client_addr();
  let mut bare = SimBarePeer::client(
    env.world.clone(),
    c_addr,
    env.server_addr,
    &env.certs,
    Limits::client(),
  );
  bare
    .pump_until(Duration::from_secs(5), |p| p.connected)
    .await;
  bare.peer.open_h3_critical(&[]);
  bare.pump_for(Duration::from_millis(100)).await;

  // Case 1: 100 KB pipelined behind CONNECT, then server upgrades -> all 100 KB read cleanly.
  {
    let early = pattern(0xE1, EARLY_LEN);
    let sid = bare.peer.open_bi().unwrap();
    let mut wire = encode_extended_connect_headers(b"/early-ok", b"early");
    for chunk in early.chunks(16 * 1024) {
      wire.extend_from_slice(&encode_data(chunk));
    }
    bare.write_all_stream(sid, &wire).await;
    bare.peer.finish(sid);
    bare.pump_for(Duration::from_millis(150)).await;

    let ex = bounded(ex_rx.recv()).await.unwrap();
    let (req, responder) = ex.into_parts();
    assert_eq!(req.head().path(), "/early-ok");
    let mut tun = responder
      .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
      .await
      .unwrap();

    let read_task = ::tokio::spawn(async move {
      let mut got = Vec::with_capacity(EARLY_LEN);
      tun.read_to_end(&mut got).await.unwrap();
      tun.close().await.unwrap();
      got
    });
    bare.pump_for(Duration::from_millis(300)).await;
    let got = bounded(read_task).await.unwrap();
    assert_eq!(got, early);
  }

  // Case 2: 100 KB pipelined behind CONNECT, then server refuses with 403 -> STOP_SENDING and
  // nothing kept.
  {
    let early = pattern(0xE2, EARLY_LEN);
    let sid = bare.peer.open_bi().unwrap();
    let mut wire = encode_extended_connect_headers(b"/early-403", b"early");
    for chunk in early.chunks(16 * 1024) {
      wire.extend_from_slice(&encode_data(chunk));
    }
    bare.write_all_stream(sid, &wire).await;
    bare.pump_for(Duration::from_millis(150)).await;

    let ex = bounded(ex_rx.recv()).await.unwrap();
    let (_req, responder) = ex.into_parts();
    responder
      .respond(Response::new(StatusCode::FORBIDDEN).with_body("denied"))
      .await
      .unwrap();

    bare
      .pump_until(Duration::from_secs(5), |p| {
        p.streams[&sid].stopped_code.is_some() && p.streams[&sid].fin
      })
      .await;
    assert_eq!(decode_h3_stream(&bare.peer.streams[&sid].recv).1, b"denied");
    bare.pump_for(Duration::from_millis(150)).await;
    assert_eq!(
      handle.stats().streams(),
      0,
      "refused CONNECT with early octets must keep nothing"
    );
  }

  bare
    .peer
    .close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get());
  bare.pump_for(Duration::from_millis(200)).await;
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 12. a_server_without_the_setting
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_server_without_the_setting() {
  let certs = make_certs();

  // Part A: Before server SETTINGS arrive, extended CONNECT waits while requests behind it do
  // NOT wait; once SETTINGS without ENABLE_CONNECT_PROTOCOL arrive, extended CONNECT fails with
  // InvalidMessage (InvalidHead::Core source), Unprocessed, Request back, and peer saw nothing.
  {
    let start = LazyTimer::<TokioRuntime>::now();
    let world = SimWorld::new(10_101, start);
    world
      .lock()
      .unwrap()
      .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
    let (pump_stop, pump_task) = spawn_sim_pump(world.clone());
    let s_addr = sim_addr(1, 443);
    let c_addr = sim_addr(10, 20101);

    let mut bare = SimBarePeer::server(world.clone(), s_addr, &certs, Limits::server());
    let c_cfg = make_client_config(
      &certs,
      Limits::client(),
      Timeouts::client(),
      Some(Duration::from_secs(15)),
    );
    let cli_io = SimSocket::bind(world.clone(), c_addr);
    let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
      s_addr,
      SERVER_NAME,
      c_cfg,
      cli_io,
    ));
    let (cli, cli_drv) = loop {
      bare.step();
      let mut cx = Context::from_waker(Waker::noop());
      if let Poll::Ready(r) = cfut.as_mut().poll(&mut cx) {
        break r.unwrap();
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let cli_drv_task = ::tokio::spawn(cli_drv);
    bare
      .pump_until(Duration::from_secs(5), |p| p.connected)
      .await;

    // Queue extended CONNECT first (waits for SETTINGS), then immediately send GET /fast behind it.
    let err = {
      let mut ext_fut = pin!(
        cli.open_tunnel(
          Request::get("https://localhost/ext")
            .unwrap()
            .with_upgrade("custom")
            .unwrap(),
        )
      );
      let mut cx = Context::from_waker(Waker::noop());
      assert!(ext_fut.as_mut().poll(&mut cx).is_pending());

      let mut get_fut = pin!(cli.send_request(Request::get("https://localhost/fast").unwrap()));
      let mut answered_get = false;
      let get_resp = loop {
        bare.step();
        if !answered_get && let Some(sid) = bare.peer.opened_bi.pop_front() {
          bare.peer.drain_stream(sid);
          if bare.peer.streams[&sid].fin {
            let mut ans = encode_response_headers(b"200", Some(2));
            ans.extend_from_slice(&encode_data(b"ok"));
            bare.peer.write(sid, &ans).unwrap();
            bare.peer.finish(sid);
            answered_get = true;
            bare.step();
          } else {
            bare.peer.opened_bi.push_front(sid);
          }
        }
        assert!(
          ext_fut.as_mut().poll(&mut cx).is_pending(),
          "extended CONNECT must still wait for SETTINGS"
        );
        if let Poll::Ready(res) = get_fut.as_mut().poll(&mut cx) {
          break res.unwrap();
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      };
      assert_eq!(get_resp.status(), StatusCode::OK);
      assert_eq!(get_resp.into_body().collect(64).await.unwrap(), b"ok");
      assert!(
        bare.peer.opened_bi.is_empty(),
        "extended CONNECT must NOT have opened a stream yet"
      );

      // Now send SETTINGS without ENABLE_CONNECT_PROTOCOL (`0x08`).
      bare.peer.open_h3_critical(&[]);
      bare.step();

      loop {
        bare.step();
        if let Poll::Ready(res) = ext_fut.as_mut().poll(&mut cx) {
          break match res {
            Ok(_) => panic!("expected InvalidMessage when server lacks setting"),
            Err(err) => err,
          };
        }
        ::tokio::time::sleep(Duration::from_millis(5)).await;
      }
    };
    let (error, req) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::InvalidMessage);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(
      matches!(
        error.source().and_then(|s| s.downcast_ref::<InvalidHead>()),
        Some(InvalidHead::Core(_))
      ),
      "expected InvalidHead::Core source, got {:?}",
      error.source()
    );
    let back = req.expect("original Request must come back");
    assert_eq!(back.head().protocol(), Some("custom"));
    assert!(
      bare.peer.opened_bi.is_empty(),
      "peer must see nothing of the refused extended CONNECT"
    );

    cli.shutdown();
    drop(cli);
    bare.pump_for(Duration::from_millis(200)).await;
    bounded(cli_drv_task).await.unwrap().unwrap();
    pump_stop.store(true, Ordering::Release);
    pump_task.abort();
  }

  // Part B: Against our own ServerEndpoint with default `extended_connect(false)`: extended
  // CONNECT fails with InvalidMessage, while plain CONNECT (`connect_to`) reaches the application.
  {
    let (mut env, mut ep, drv) =
      SimTunnelHarness::start(10_102, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone())
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(drv);
    let saw_plain = Arc::new(AtomicBool::new(false));
    let saw_plain_srv = Arc::clone(&saw_plain);
    let srv_task = ::tokio::spawn(async move {
      let mut sconn = ep.accept().await.unwrap();
      while let Ok(Some(ex)) = sconn.next_request().await {
        let (req, responder) = ex.into_parts();
        assert_eq!(req.head().method(), &Method::CONNECT);
        assert!(
          req.head().protocol().is_none(),
          "must only see plain CONNECT"
        );
        assert_eq!(req.head().authority(), "target.example:443");
        saw_plain_srv.store(true, Ordering::Release);
        let mut tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .unwrap();
        let mut buf = [0u8; 16];
        let n = tun.read(&mut buf).await.unwrap();
        tun.write_all(&buf[..n]).await.unwrap();
        tun.close().await.unwrap();
      }
    });

    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let err = match bounded(
      cli.open_tunnel(
        Request::get("https://localhost/no-setting")
          .unwrap()
          .with_upgrade("custom")
          .unwrap(),
      ),
    )
    .await
    {
      Ok(_) => panic!("expected InvalidMessage"),
      Err(e) => e,
    };
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert!(err.into_parts().1.is_some());

    let (head, mut tun) = bounded(cli.connect_to("target.example:443", Fields::new()))
      .await
      .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    tun.write_all(b"plain-ok").await.unwrap();
    tun.close().await.unwrap();
    let mut got = Vec::new();
    tun.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"plain-ok");
    drop(tun);
    assert!(saw_plain.load(Ordering::Acquire));

    cli.shutdown();
    drop(cli);
    bounded(cli_drv).await.unwrap().unwrap();
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

// ============================================================================
// 13. a_refusal_keeps_its_body
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_refusal_keeps_its_body() {
  const ONE_MB: usize = 1024 * 1024;
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_201, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let big_json: Vec<u8> = {
    let mut v = Vec::with_capacity(ONE_MB);
    v.extend_from_slice(br#"{"reason":""#);
    v.resize(ONE_MB - 2, b'x');
    v.extend_from_slice(br#""}"#);
    v
  };
  let big_json_srv = big_json.clone();

  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      let big = big_json_srv.clone();
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        if req.head().protocol().is_none() {
          let resp = Response::new(StatusCode::FORBIDDEN)
            .with_field("x-proxy-why", "blocked")
            .unwrap()
            .with_body(r#"{"proxy":"no"}"#);
          responder.respond(resp).await.unwrap();
          return;
        }
        match req.head().path() {
          "/small" => {
            responder
              .respond(Response::new(StatusCode::FORBIDDEN).with_body(r#"{"err":"denied"}"#))
              .await
              .unwrap();
          }
          "/large" => {
            responder
              .respond(Response::new(StatusCode::FORBIDDEN).with_body(big))
              .await
              .unwrap();
          }
          "/over-max" => {
            responder
              .respond(Response::new(StatusCode::FORBIDDEN).with_body(vec![b'j'; 4096]))
              .await
              .unwrap();
          }
          other => panic!("unexpected path {other}"),
        }
      });
    }
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  // 1. Small 403 JSON.
  let Switch::Refused(r1) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/small")
        .unwrap()
        .with_upgrade("proto")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused");
  };
  assert_eq!(r1.status(), StatusCode::FORBIDDEN);
  assert_eq!(
    r1.into_body().collect(1024).await.unwrap(),
    br#"{"err":"denied"}"#
  );

  // 2. Large 1 MB 403 JSON.
  let Switch::Refused(r2) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/large")
        .unwrap()
        .with_upgrade("proto")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused");
  };
  assert_eq!(r2.status(), StatusCode::FORBIDDEN);
  assert_eq!(
    bounded(r2.into_body().collect(2 * ONE_MB)).await.unwrap(),
    big_json
  );

  // 3. `max_body` counts for a refusal!
  let Switch::Refused(r3) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/over-max")
        .unwrap()
        .with_upgrade("proto")
        .unwrap()
        .with_max_body(Some(1024)),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused");
  };
  assert_eq!(r3.status(), StatusCode::FORBIDDEN);
  let body_err = bounded(r3.into_body().collect(8192))
    .await
    .expect_err("refusal body over max_body must fail");
  assert_eq!(body_err.kind(), ErrorKind::Refused(Limit::Body));

  // 4. Plain `connect_to` -> `ProxyRefused` carrying the 403 head.
  let proxy_err = bounded(cli.connect_to("denied.example:443", Fields::new()))
    .await
    .expect_err("expected ProxyRefused");
  assert_eq!(proxy_err.kind(), ErrorKind::ProxyRefused);
  let head = proxy_err.head().expect("ProxyRefused must carry head");
  assert_eq!(head.status(), StatusCode::FORBIDDEN);
  assert_eq!(
    head.fields().get("x-proxy-why"),
    Some(b"blocked".as_slice())
  );

  ::tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(cli.stats().streams(), 0);
  assert_eq!(handle.stats().streams(), 0);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 14. what_a_connect_must_not_have
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn what_a_connect_must_not_have() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_301, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    assert!(
      sconn.next_request().await.unwrap().is_none(),
      "no invalid CONNECT should ever reach the server"
    );
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  async fn expect_ext_refused(cli: &ClientConnection, req: Request, label: &str) {
    let err = match cli.open_tunnel(req).await {
      Ok(_) => panic!("{label}: expected InvalidMessage"),
      Err(e) => e,
    };
    let (error, back) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::InvalidMessage, "{label}");
    assert_eq!(error.retry_class(), RetryClass::Unprocessed, "{label}");
    assert!(back.is_some(), "{label}: Request must come back");
  }

  // 1. Non-empty body.
  expect_ext_refused(
    &cli,
    Request::get("https://localhost/body")
      .unwrap()
      .with_upgrade("p")
      .unwrap()
      .with_body("not-empty"),
    "non-empty body",
  )
  .await;

  // 2. Reserved lines on open_tunnel.
  for (name, value) in [
    ("content-length", "0"),
    ("transfer-encoding", "chunked"),
    ("expect", "100-continue"),
    ("upgrade", "websocket"),
  ] {
    let mut reserved_req = Request::get("https://localhost/reserved")
      .unwrap()
      .with_upgrade("p")
      .unwrap();
    reserved_req
      .head_mut()
      .fields_mut()
      .append(name, value)
      .unwrap();
    expect_ext_refused(&cli, reserved_req, &format!("reserved {name} header")).await;
  }

  // 3. No protocol().
  expect_ext_refused(
    &cli,
    Request::get("https://localhost/no-proto").unwrap(),
    "missing protocol",
  )
  .await;

  // 4. Two `host` lines.
  expect_ext_refused(
    &cli,
    Request::get("https://localhost/two-hosts")
      .unwrap()
      .with_upgrade("p")
      .unwrap()
      .with_field("host", "a.example")
      .unwrap()
      .with_field("host", "b.example")
      .unwrap(),
    "two host lines",
  )
  .await;

  // 5. Empty `host` line.
  expect_ext_refused(
    &cli,
    Request::get("https://localhost/empty-host")
      .unwrap()
      .with_upgrade("p")
      .unwrap()
      .with_field("host", "")
      .unwrap(),
    "empty host",
  )
  .await;

  // 6. Any `host` line at all in `connect_to`.
  let mut host_fields = Fields::new();
  host_fields.append("host", "target.example:443").unwrap();
  let err = cli
    .connect_to("target.example:443", host_fields)
    .await
    .expect_err("host field in connect_to must be refused");
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);

  // 7. Reserved line in `connect_to`.
  let mut te_fields = Fields::new();
  te_fields.append("transfer-encoding", "chunked").unwrap();
  let err = cli
    .connect_to("target.example:443", te_fields)
    .await
    .expect_err("reserved field in connect_to must be refused");
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);

  // 8. Port 0 (and missing port) in `connect_to`.
  for bad_auth in ["target.example:0", "target.example", ":443", "[::1]:0"] {
    let err = cli
      .connect_to(bad_auth, Fields::new())
      .await
      .expect_err(&format!("authority {bad_auth:?} must be refused"));
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  assert_eq!(cli.stats().opened(), 0, "no stream should have opened");

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 15. a_host_of_its_own
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_host_of_its_own() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_401, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let seen_auths = Arc::new(Mutex::new(Vec::<String>::new()));
  let srv_auths = Arc::clone(&seen_auths);
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      let srv_auths = Arc::clone(&srv_auths);
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        srv_auths
          .lock()
          .unwrap()
          .push(req.head().authority().to_owned());
        #[cfg(feature = "websocket")]
        if req.head().protocol() == Some("websocket") {
          let mut ws = responder
            .into_websocket::<TokioRuntime>(fulmar_reactor::AcceptOptions::new())
            .await
            .unwrap();
          if let Some(Ok(fulmar_reactor::Message::Text(m))) = ws.next().await {
            ws.send_text(&format!("echo:{m}")).await.unwrap();
          }
          let _ = ws.next().await;
          return;
        }
        let mut tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .unwrap();
        let mut buf = [0u8; 32];
        let n = tun.read(&mut buf).await.unwrap();
        tun.write_all(&buf[..n]).await.unwrap();
        tun.close().await.unwrap();
      });
    }
  });

  // Dialled to "localhost", asking for "other.example" and "other.example:8443".
  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  for authority in ["other.example", "other.example:8443"] {
    let req = Request::get("https://localhost/tun")
      .unwrap()
      .with_upgrade("custom")
      .unwrap()
      .with_field("host", authority)
      .unwrap();
    let Switch::Switched(_, mut tun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
      panic!("expected Switched");
    };
    tun.write_all(b"hi").await.unwrap();
    tun.close().await.unwrap();
    let mut got = Vec::new();
    tun.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hi");
    drop(tun);

    #[cfg(feature = "websocket")]
    {
      let uri = format!("wss://{authority}/ws");
      let (mut ws, _head) =
        bounded(cli.connect_websocket::<TokioRuntime>(&uri, fulmar_reactor::ClientOptions::new()))
          .await
          .unwrap();
      ws.send_text("hello").await.unwrap();
      let Some(Ok(fulmar_reactor::Message::Text(reply))) = ws.next().await else {
        panic!("expected text reply");
      };
      assert_eq!(reply, "echo:hello");
      let _ = ws.close(fulmar_reactor::CloseCode::Normal, "").await;
      drop(ws);

      let err = cli
        .connect_websocket::<TokioRuntime>(
          &uri,
          fulmar_reactor::ClientOptions::new().with_extra_header("Host", authority),
        )
        .await
        .expect_err("Host in extra_headers must be refused");
      assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    }
  }

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();

  let auths = seen_auths.lock().unwrap();
  #[cfg(feature = "websocket")]
  assert_eq!(
    auths.as_slice(),
    &[
      "other.example",
      "other.example",
      "other.example:8443",
      "other.example:8443",
    ]
  );
  #[cfg(not(feature = "websocket"))]
  assert_eq!(auths.as_slice(), &["other.example", "other.example:8443"]);
}

// ============================================================================
// 16. only_upgrade_accepts
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn only_upgrade_accepts() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_501, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let (bad_head_ok_tx, bad_head_ok_rx) = ::tokio::sync::oneshot::channel::<()>();
  let bad_head_tx = Arc::new(Mutex::new(Some(bad_head_ok_tx)));

  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      let bad_head_tx = Arc::clone(&bad_head_tx);
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        match req.head().path() {
          "/get-upgrade" => {
            let err = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .expect_err("upgrade on GET must fail");
            assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
            let responder = err.into_responder().expect("responder must come back");
            responder
              .respond(Response::new(StatusCode::OK).with_body("still-works"))
              .await
              .unwrap();
          }
          "/upgrade-404" => {
            let err = responder
              .upgrade(Response::new(StatusCode::NOT_FOUND).map_body(|_| ()))
              .await
              .expect_err("upgrade with 404 must fail");
            assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
            let responder = err.into_responder().expect("responder must come back");
            responder
              .respond(Response::new(StatusCode::FORBIDDEN).with_body("declined"))
              .await
              .unwrap();
          }
          "/upgrade-204" => {
            let mut tun = responder
              .upgrade(Response::new(StatusCode::NO_CONTENT).map_body(|_| ()))
              .await
              .unwrap();
            let mut buf = [0u8; 32];
            let n = tun.read(&mut buf).await.unwrap();
            tun.write_all(&buf[..n]).await.unwrap();
            tun.close().await.unwrap();
          }
          "/respond-200" => {
            let err = responder
              .respond(Response::new(StatusCode::OK))
              .await
              .expect_err("respond(200) on CONNECT must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          }
          "/start-200" => {
            let err = responder
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .expect_err("start(200) on CONNECT must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          }
          "/bad-2xx-field" => {
            let mut resp = Response::new(StatusCode::OK).map_body(|_| ());
            // RFC 9297 §3.2: `content-type` is forbidden on a 2xx response to `connect-udp`, so
            // `ResponseHeaders` forwards it and `h3-proto` refuses the 2xx head.
            resp
              .head_mut()
              .fields_mut()
              .append("content-type", "text/plain")
              .unwrap();
            let mut tun = responder.upgrade(resp).await.unwrap();
            // Both halves must fail once the owner's `engine.respond` rejects the field and answers 500!
            let mut buf = [0u8; 16];
            let rerr = tun
              .read(&mut buf)
              .await
              .expect_err("read half must fail when core refuses 2xx head");
            assert_eq!(rerr.kind(), io::ErrorKind::ConnectionReset);
            let werr = tun
              .write(b"nope")
              .await
              .expect_err("write half must fail when core refuses 2xx head");
            assert_eq!(werr.kind(), io::ErrorKind::ConnectionReset);
            if let Some(tx) = bad_head_tx.lock().unwrap().take() {
              let _ = tx.send(());
            }
          }
          other => panic!("unexpected path {other}"),
        }
      });
    }
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  // 1. upgrade on GET -> responder comes back and answers 200.
  let r1 = bounded(cli.send_request(Request::get("https://localhost/get-upgrade").unwrap()))
    .await
    .unwrap();
  assert_eq!(r1.status(), StatusCode::OK);
  assert_eq!(r1.into_body().collect(128).await.unwrap(), b"still-works");

  // 2. upgrade with 404 -> responder comes back and answers 403.
  let Switch::Refused(r2) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/upgrade-404")
        .unwrap()
        .with_upgrade("p")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused 403");
  };
  assert_eq!(r2.status(), StatusCode::FORBIDDEN);
  assert_eq!(r2.into_body().collect(128).await.unwrap(), b"declined");

  // 3. 204 to CONNECT is a tunnel.
  let Switch::Switched(h3, mut tun3) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/upgrade-204")
        .unwrap()
        .with_upgrade("p")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected 204 to switch to a tunnel");
  };
  assert_eq!(h3.status(), StatusCode::NO_CONTENT);
  tun3.write_all(b"tunnel-204").await.unwrap();
  tun3.close().await.unwrap();
  let mut got3 = Vec::new();
  tun3.read_to_end(&mut got3).await.unwrap();
  assert_eq!(got3, b"tunnel-204");
  drop(tun3);

  // 4. respond(200) and start(200) on CONNECT -> client gets 500.
  for path in ["/respond-200", "/start-200"] {
    let Switch::Refused(r) = bounded(
      cli.open_tunnel(
        Request::get(&format!("https://localhost{path}"))
          .unwrap()
          .with_upgrade("p")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Refused 500 for {path}");
    };
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
  }

  // 5. 2xx with a field the core refuses -> client gets 500 and both server tunnel halves fail.
  let Switch::Refused(r5) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/bad-2xx-field")
        .unwrap()
        .with_upgrade("connect-udp")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused 500 for bad 2xx field");
  };
  assert_eq!(r5.status(), StatusCode::INTERNAL_SERVER_ERROR);
  bounded(bad_head_ok_rx).await.unwrap();

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 17. a_hundred_that_is_never_sent
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_hundred_that_is_never_sent() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_601, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    if let Ok(Some(ex)) = sconn.next_request().await {
      let (req, responder) = ex.into_parts();
      assert!(
        req.head().fields().get("expect").is_none(),
        "open_tunnel must never send an expect: 100-continue line"
      );
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let mut buf = [0u8; 64];
      let n = tun.read(&mut buf).await.unwrap();
      assert_eq!(&buf[..n], b"from-client");
      tun.write_all(b"from-server").await.unwrap();
      tun.close().await.unwrap();
      let mut eof = [0u8; 4];
      assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
    }
    while sconn.next_request().await.unwrap().is_some() {}
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let req = Request::get("https://localhost/no-100")
    .unwrap()
    .with_upgrade("p")
    .unwrap()
    .with_expect_continue(true);
  let Switch::Switched(head, mut tun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);
  tun.write_all(b"from-client").await.unwrap();
  tun.close().await.unwrap();
  let mut got = Vec::new();
  tun.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"from-server");
  drop(tun);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 18. every_tunnel_future_can_be_dropped
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn every_tunnel_future_can_be_dropped() {
  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_701, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      ::tokio::spawn(async move {
        let (req, mut responder) = ex.into_parts();
        let path = req.head().path().to_owned();
        if path == "/drop-upgrade-unpolled" {
          let fut = responder.upgrade(Response::new(StatusCode::OK).map_body(|_| ()));
          drop(fut);
        } else if path == "/hold" || req.head().authority() == "hold.example:443" {
          responder.peer_closed().await;
        } else if path == "/answer-then-drop" || req.head().authority() == "answered.example:443" {
          if let Ok(mut tun) = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
          {
            let mut buf = [0u8; 32];
            let _ = tun.read(&mut buf).await;
          }
        } else if req.head().method() == &Method::CONNECT {
          let mut tun = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let mut buf = [0u8; 32];
          let n = tun.read(&mut buf).await.unwrap();
          tun.write_all(&buf[..n]).await.unwrap();
          tun.close().await.unwrap();
        } else {
          responder
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await
            .unwrap();
        }
      });
    }
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let mut cx = Context::from_waker(Waker::noop());

  // 1. Drop before first poll.
  drop(
    cli.open_tunnel(
      Request::get("https://localhost/unpolled")
        .unwrap()
        .with_upgrade("p")
        .unwrap(),
    ),
  );
  drop(cli.connect_to("unpolled.example:443", Fields::new()));

  // 2. Drop immediately after first poll (still in inbox).
  {
    let mut f1 = pin!(
      cli.open_tunnel(
        Request::get("https://localhost/hold")
          .unwrap()
          .with_upgrade("p")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
  }
  {
    let mut f2 = pin!(cli.connect_to("hold.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
  }
  ::tokio::time::sleep(Duration::from_millis(80)).await;

  // 3. Drop while waiting for response head (stream opened on wire).
  {
    let mut f1 = pin!(
      cli.open_tunnel(
        Request::get("https://localhost/hold")
          .unwrap()
          .with_upgrade("p")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
    ::tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(f1.as_mut().poll(&mut cx).is_pending());
  }
  {
    let mut f2 = pin!(cli.connect_to("hold.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    ::tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(f2.as_mut().poll(&mut cx).is_pending());
  }
  ::tokio::time::sleep(Duration::from_millis(80)).await;

  // 4. Drop AFTER server answered 200 OK into Reply, before second poll.
  {
    let mut f1 = pin!(
      cli.open_tunnel(
        Request::get("https://localhost/answer-then-drop")
          .unwrap()
          .with_upgrade("p")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
    ::tokio::time::sleep(Duration::from_millis(120)).await;
  }
  {
    let mut f2 = pin!(cli.connect_to("answered.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    ::tokio::time::sleep(Duration::from_millis(120)).await;
  }
  yield_rounds(10).await;
  ::tokio::time::sleep(Duration::from_millis(120)).await;

  // 5. Server drops unpolled `upgrade` future -> client gets 500 cleanly.
  let Switch::Refused(r500) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/drop-upgrade-unpolled")
        .unwrap()
        .with_upgrade("p")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Refused 500");
  };
  assert_eq!(r500.status(), StatusCode::INTERNAL_SERVER_ERROR);

  ::tokio::time::sleep(Duration::from_millis(150)).await;
  assert_eq!(cli.stats().streams(), 0, "no client slot may leak");
  assert_eq!(handle.stats().streams(), 0, "no server slot may leak");

  // Follow-up exchange and tunnel succeed cleanly.
  let ok = bounded(cli.send_request(Request::get("https://localhost/ok").unwrap()))
    .await
    .unwrap();
  assert_eq!(ok.status(), StatusCode::OK);
  let Switch::Switched(_, mut tun) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/final")
        .unwrap()
        .with_upgrade("p")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };
  tun.write_all(b"alive").await.unwrap();
  tun.close().await.unwrap();
  let mut got = Vec::new();
  tun.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"alive");
  drop(tun);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 19. websocket_both_roles
// ============================================================================

#[cfg(feature = "websocket")]
#[::tokio::test(start_paused = true)]
async fn websocket_both_roles() {
  use fulmar_reactor::{AcceptOptions, ClientOptions as WsClientOptions, CloseCode, Message};

  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(10_801, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let path = req.head().path_and_query().to_owned();
        if path == "/bad-response" {
          // Accept with an unoffered subprotocol so the client must fail with Protocol and reset.
          let resp = Response::new(StatusCode::OK)
            .with_field("sec-websocket-protocol", "unoffered")
            .unwrap()
            .map_body(|_| ());
          let mut tun = responder.upgrade(resp).await.unwrap();
          let mut buf = [0u8; 16];
          let _ = tun.read(&mut buf).await;
          return;
        }
        if path == "/good-client-close" || path == "/good-server-close" {
          assert_eq!(
            req.head().fields().get("authorization"),
            Some(b"Bearer tok-99".as_slice())
          );
          assert_eq!(
            req.head().fields().get("x-client-extra"),
            Some(b"yes".as_slice())
          );
        }

        let accept_opts = AcceptOptions::new()
          .with_supported_subprotocols(["echo", "chat"])
          .with_extra_header("X-Server-Tag", "srv-9")
          .with_max_message_size(4 * 1024 * 1024);
        #[cfg(feature = "deflate")]
        let accept_opts =
          accept_opts.with_deflate(websocket_proto::negotiation::ServerDeflateConfig::new());

        match responder.into_websocket::<TokioRuntime>(accept_opts).await {
          Ok(mut ws) => {
            if path == "/good-client-close" {
              while let Some(Ok(msg)) = ws.next().await {
                ws.send(msg).await.unwrap();
              }
            } else {
              if let Some(Ok(msg)) = ws.next().await {
                ws.send(msg).await.unwrap();
              }
              let closed = ws.close(CloseCode::Normal, "srv-bye").await.unwrap();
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

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let make_ws_opts = || {
    let opts = WsClientOptions::new()
      .with_subprotocols(["other", "echo"])
      .with_extra_header("Authorization", "Bearer tok-99")
      .with_extra_header("X-Client-Extra", "yes")
      .with_max_message_size(4 * 1024 * 1024);
    #[cfg(feature = "deflate")]
    let opts = opts.with_deflate(websocket_proto::negotiation::DeflateOffer::new());
    opts
  };

  // `ws:` refused with InvalidMessage.
  let err = cli
    .connect_websocket::<TokioRuntime>("ws://localhost/good-client-close", make_ws_opts())
    .await
    .expect_err("ws: must be refused");
  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);

  // Invalid server WebSocket response -> Protocol carrying response head.
  let bad =
    bounded(cli.connect_websocket::<TokioRuntime>("wss://localhost/bad-response", make_ws_opts()))
      .await
      .expect_err("unoffered subprotocol must fail with Protocol");
  assert_eq!(bad.error().kind(), ErrorKind::Protocol);
  assert_eq!(bad.error().retry_class(), RetryClass::Unknown);
  assert_eq!(
    bad.error().head().expect("must carry head").status(),
    StatusCode::OK
  );

  // 1. Subprotocol, deflate, uppercase extra fields, 1 MB message in pieces, client close.
  {
    let (mut ws, resp_head) = bounded(
      cli.connect_websocket::<TokioRuntime>("wss://localhost/good-client-close", make_ws_opts()),
    )
    .await
    .unwrap();
    assert_eq!(resp_head.status(), StatusCode::OK);
    assert_eq!(
      resp_head.fields().get("sec-websocket-protocol"),
      Some(b"echo".as_slice())
    );
    assert_eq!(
      resp_head.fields().get("x-server-tag"),
      Some(b"srv-9".as_slice())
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

    let one_mb = pattern(0x77, 1024 * 1024);
    bounded(ws.send_binary(&one_mb)).await.unwrap();
    let Some(Ok(Message::Binary(echoed))) = bounded(ws.next()).await else {
      panic!("expected 1 MB binary echo");
    };
    assert_eq!(echoed.as_ref(), one_mb.as_slice());

    for idx in 0..8usize {
      let piece = pattern(120 + idx as u8, 128 * 1024);
      bounded(ws.send_binary(&piece)).await.unwrap();
      let Some(Ok(Message::Binary(got))) = bounded(ws.next()).await else {
        panic!("expected piece echo");
      };
      assert_eq!(got.as_ref(), piece.as_slice());
    }

    let closed = bounded(ws.close(CloseCode::Normal, "cli-bye"))
      .await
      .unwrap();
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 2. Server-initiated close.
  {
    let (mut ws, _head) = bounded(
      cli.connect_websocket::<TokioRuntime>("wss://localhost/good-server-close", make_ws_opts()),
    )
    .await
    .unwrap();
    bounded(ws.send_text("close-me")).await.unwrap();
    let Some(Ok(Message::Text(got))) = bounded(ws.next()).await else {
      panic!("expected text echo");
    };
    assert_eq!(got, "close-me");
    assert!(bounded(ws.next()).await.is_none());
    let closed = ws.closed().unwrap();
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 3. `suggested_response`: wrong version (400 + sec-websocket-version: 13), two origins (400),
  //    malformed list (400), `:protocol = chat` (501).
  {
    let Switch::Refused(r) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/bad-ver")
          .unwrap()
          .with_upgrade("websocket")
          .unwrap()
          .with_field("sec-websocket-version", "8")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
      r.head().fields().get("sec-websocket-version"),
      Some(b"13".as_slice())
    );
  }
  {
    let Switch::Refused(r) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/two-origins")
          .unwrap()
          .with_upgrade("websocket")
          .unwrap()
          .with_field("sec-websocket-version", "13")
          .unwrap()
          .with_field("origin", "https://a.example")
          .unwrap()
          .with_field("origin", "https://b.example")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.head().fields().get("sec-websocket-version").is_none());
  }
  {
    let Switch::Refused(r) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/bad-list")
          .unwrap()
          .with_upgrade("websocket")
          .unwrap()
          .with_field("sec-websocket-version", "13")
          .unwrap()
          .with_field("sec-websocket-protocol", "bad proto, ,")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.head().fields().get("sec-websocket-version").is_none());
  }
  {
    let Switch::Refused(r) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/chat")
          .unwrap()
          .with_upgrade("chat")
          .unwrap()
          .with_field("sec-websocket-version", "13")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Refused");
    };
    assert_eq!(r.status(), StatusCode::NOT_IMPLEMENTED);
    assert!(r.head().fields().get("sec-websocket-version").is_none());
  }

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

// ============================================================================
// 20. two_doors_answer_the_same (property)
// ============================================================================

#[cfg(feature = "websocket")]
struct PipeHalf {
  buf: std::collections::VecDeque<u8>,
  closed: bool,
  read_waker: Option<Waker>,
}

#[cfg(feature = "websocket")]
struct MemoryDuplex {
  rx: Arc<Mutex<PipeHalf>>,
  tx: Arc<Mutex<PipeHalf>>,
}

#[cfg(feature = "websocket")]
impl MemoryDuplex {
  fn pair() -> (Self, Self) {
    let a = Arc::new(Mutex::new(PipeHalf {
      buf: std::collections::VecDeque::new(),
      closed: false,
      read_waker: None,
    }));
    let b = Arc::new(Mutex::new(PipeHalf {
      buf: std::collections::VecDeque::new(),
      closed: false,
      read_waker: None,
    }));
    (
      Self {
        rx: Arc::clone(&a),
        tx: Arc::clone(&b),
      },
      Self { rx: b, tx: a },
    )
  }
}

#[cfg(feature = "websocket")]
impl AsyncRead for MemoryDuplex {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut g = self.rx.lock().unwrap();
    if !g.buf.is_empty() {
      let mut n = 0usize;
      while n < buf.len() {
        let Some(b) = g.buf.pop_front() else {
          break;
        };
        buf[n] = b;
        n += 1;
      }
      return Poll::Ready(Ok(n));
    }
    if g.closed {
      return Poll::Ready(Ok(0));
    }
    g.read_waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

#[cfg(feature = "websocket")]
impl AsyncWrite for MemoryDuplex {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let waker = {
      let mut g = self.tx.lock().unwrap();
      if g.closed {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      g.buf.extend(buf);
      g.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let waker = {
      let mut g = self.tx.lock().unwrap();
      g.closed = true;
      g.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
    Poll::Ready(Ok(()))
  }
}

#[cfg(feature = "websocket")]
#[test]
fn two_doors_answer_the_same() {
  use fulmar_reactor::{AcceptOptions, ClientOptions as WsClientOptions};
  use proptest::prelude::*;
  use websocket_proto::handshake::connect::{
    ConnectRequest, Scheme as WsScheme, validate_connect_response,
  };

  const ALPHABET: [&str; 6] = ["alpha", "beta", "gamma", "delta", "ALPHA", "chat.v1"];

  let sub_subset = prop::collection::vec(0usize..ALPHABET.len(), 0..=4).prop_map(|indices| {
    let mut out = Vec::new();
    for idx in indices {
      let tok = ALPHABET[idx];
      if !out.contains(&tok) {
        out.push(tok);
      }
    }
    out
  });

  #[cfg(feature = "deflate")]
  let deflate_strategy = (
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
    prop_oneof![Just(None), (9u8..=15).prop_map(Some)],
    prop_oneof![Just(None), (9u8..=15).prop_map(Some)],
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
  );
  #[cfg(not(feature = "deflate"))]
  let deflate_strategy = Just(());

  let rt = ::tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .unwrap();
  let seed_counter = AtomicU64::new(11_000);

  let mut runner =
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(24));
  runner
    .run(
      &(sub_subset.clone(), sub_subset, deflate_strategy),
      |(client_subs, server_subs, deflate_cfg)| {
        let seed = seed_counter.fetch_add(1, Ordering::Relaxed);
        rt.block_on(async move {
          let make_opts = || {
            let c_opts = WsClientOptions::new().with_subprotocols(client_subs.iter().copied());
            let s_opts =
              AcceptOptions::new().with_supported_subprotocols(server_subs.iter().copied());
            #[cfg(feature = "deflate")]
            let (c_opts, s_opts) = {
              let (c_on, c_s_nct, c_c_nct, c_s_bits, c_c_bits, s_on, s_req_c_nct, s_s_nct) =
                deflate_cfg;
              let c_opts = if c_on {
                let offer = websocket_proto::negotiation::DeflateOffer::new()
                  .with_server_no_context_takeover(c_s_nct)
                  .with_client_no_context_takeover(c_c_nct)
                  .with_server_max_window_bits(c_s_bits)
                  .with_client_max_window_bits(c_c_bits);
                c_opts.with_deflate(offer)
              } else {
                c_opts
              };
              let s_opts = if s_on {
                let cfg = websocket_proto::negotiation::ServerDeflateConfig::new()
                  .with_require_client_no_context_takeover(s_req_c_nct)
                  .with_server_no_context_takeover(s_s_nct);
                s_opts.with_deflate(cfg)
              } else {
                s_opts
              };
              (c_opts, s_opts)
            };
            #[cfg(not(feature = "deflate"))]
            let _ = deflate_cfg;
            (c_opts, s_opts)
          };

          // Door 1: HTTP/1.1 via `fulmar_reactor::accept`.
          let (c_opts_1, s_opts_1) = make_opts();
          let (c1, s1) = MemoryDuplex::pair();
          let h1_srv = ::tokio::spawn(async move {
            fulmar_reactor::accept::<TokioRuntime, _>(s1, s_opts_1)
              .await
              .expect("h1 accept")
          });
          let (_h1_ws, h1_resp) =
            fulmar_reactor::client::<TokioRuntime, _>(c1, "doors.example", "/ws", c_opts_1)
              .await
              .expect("h1 client");
          let _ = h1_srv.await.unwrap();

          // Door 2: HTTP/3 via `Responder::into_websocket`.
          let (c_opts_2, s_opts_2) = make_opts();
          let (mut env, mut ep, drv) =
            SimTunnelHarness::start(seed, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
              ServerOptions::new(c.server.clone()).with_extended_connect(true)
            });
          let handle = ep.handle();
          let drv_task = ::tokio::spawn(drv);
          let h3_srv = ::tokio::spawn(async move {
            let mut sconn = ep.accept().await.unwrap();
            if let Ok(Some(ex)) = sconn.next_request().await {
              let (_req, responder) = ex.into_parts();
              let h = ::tokio::spawn(async move {
                let mut ws = responder
                  .into_websocket::<TokioRuntime>(s_opts_2)
                  .await
                  .expect("h3 into_websocket");
                let _ = ws.next().await;
              });
              while sconn.next_request().await.unwrap().is_some() {}
              h.await.unwrap();
            }
          });

          let (cli, cli_drv) = env
            .connect_client(Limits::client(), Timeouts::client())
            .await;
          let (mut h3_ws, h3_head) = bounded(
            cli.connect_websocket::<TokioRuntime>("wss://doors.example/ws", c_opts_2.clone()),
          )
          .await
          .expect("h3 connect_websocket");

          let creq = ConnectRequest::new(WsScheme::Https, "doors.example", "/ws")
            .with_subprotocols(&client_subs);
          #[cfg(feature = "deflate")]
          let creq = match c_opts_2.deflate() {
            Some(offer) => creq.with_deflate(offer),
            None => creq,
          };
          let pairs: Vec<(&str, &str)> = h3_head
            .fields()
            .iter()
            .filter_map(|f| Some((f.name(), std::str::from_utf8(f.value()).ok()?)))
            .collect();
          let h3_negotiated =
            validate_connect_response(&pairs, &creq).expect("validate_connect_response");

          assert_eq!(
            h1_resp.subprotocol(),
            h3_negotiated.subprotocol(),
            "subprotocol mismatch between H1 and H3 doors"
          );
          #[cfg(feature = "deflate")]
          assert_eq!(
            h1_resp.deflate(),
            h3_negotiated.deflate(),
            "deflate mismatch between H1 and H3 doors"
          );

          let _ = h3_ws.close(fulmar_reactor::CloseCode::Normal, "").await;
          drop(h3_ws);
          cli.shutdown();
          drop(cli);
          bounded(cli_drv).await.unwrap().unwrap();
          assert_eq!(
            bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
            0
          );
          bounded(h3_srv).await.unwrap();
          bounded(drv_task).await.unwrap();
          env.stop_pump();
        });
        Ok(())
      },
    )
    .unwrap();
}

// ============================================================================
// 21. a_thousand_tunnels
// ============================================================================

#[::tokio::test(start_paused = true)]
async fn a_thousand_tunnels() {
  const NUM_TUNNELS: usize = 1_000;
  const ROUNDS: usize = 2;

  let (mut env, mut ep, drv) =
    SimTunnelHarness::start(12_001, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone())
        .with_extended_connect(true)
        .with_limits(
          Limits::server()
            .with_max_request_streams(1_100)
            .with_connection_window(32 * 1024 * 1024)
            .with_send_window(16 * 1024 * 1024),
        )
        .with_timeouts(Timeouts::server().with_idle(None))
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(drv);
  let stop_download = Arc::new(AtomicBool::new(false));
  let srv_stop = Arc::clone(&stop_download);

  let srv_task = ::tokio::spawn(async move {
    let mut sconn = ep.accept().await.unwrap();
    while let Ok(Some(ex)) = sconn.next_request().await {
      let srv_stop = Arc::clone(&srv_stop);
      ::tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        if req.head().method() == &Method::CONNECT {
          let mut tun = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let mut buf = [0u8; 64];
          loop {
            match tun.read(&mut buf).await {
              Ok(0) | Err(_) => break,
              Ok(n) => {
                if tun.write_all(&buf[..n]).await.is_err() {
                  break;
                }
                if tun.flush().await.is_err() {
                  break;
                }
              }
            }
          }
          let _ = tun.close().await;
        } else if req.head().path() == "/prio" {
          responder
            .respond(Response::new(StatusCode::OK).with_body("prio-ok"))
            .await
            .unwrap();
        } else {
          // Endless download competing on the same connection in `seq`.
          let mut writer = responder
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          let chunk = fulmar_proto::Bytes::from(vec![0x55u8; 16 * 1024]);
          while !srv_stop.load(Ordering::Relaxed) {
            if writer.send(chunk.clone()).await.is_err() {
              break;
            }
          }
          let _ = writer.finish(None).await;
        }
      });
    }
  });

  let (cli, cli_drv) = env
    .connect_client(
      Limits::client()
        .with_max_queued(1_100)
        .with_connection_window(32 * 1024 * 1024)
        .with_send_window(16 * 1024 * 1024),
      Timeouts::client().with_idle(None),
    )
    .await;

  // Send a request with a `priority` line so the server enables RFC 9218 scheduling (`seq` vs
  // `ring`), ensuring non-incremental streams stand in `seq` while tunnels stay in `ring`.
  let prio_resp = bounded(
    cli.send_request(
      Request::get("https://localhost/prio")
        .unwrap()
        .with_field("priority", "u=3")
        .unwrap(),
    ),
  )
  .await
  .unwrap();
  assert_eq!(prio_resp.status(), StatusCode::OK);
  assert_eq!(prio_resp.into_body().collect(64).await.unwrap(), b"prio-ok");

  // Start the endless non-incremental download in `seq[3]`.
  let mut dl_resp = bounded(
    cli.send_request(
      Request::get("https://localhost/endless")
        .unwrap()
        .with_field("priority", "u=3")
        .unwrap(),
    ),
  )
  .await
  .unwrap();
  assert_eq!(dl_resp.status(), StatusCode::OK);
  let cli_stop = Arc::clone(&stop_download);
  let dl_task = ::tokio::spawn(async move {
    let mut got = 0usize;
    while !cli_stop.load(Ordering::Relaxed) {
      match dl_resp.body_mut().data().await {
        Some(Ok(chunk)) => got += chunk.len(),
        _ => break,
      }
    }
    got
  });

  // Open 1,000 tunnels concurrently on the same connection.
  let mut open_tasks = Vec::with_capacity(NUM_TUNNELS);
  for i in 0..NUM_TUNNELS {
    let cli = cli.clone();
    open_tasks.push(::tokio::spawn(async move {
      let req = Request::get(&format!("https://localhost/tun/{i}"))
        .unwrap()
        .with_upgrade("ping")
        .unwrap();
      let Switch::Switched(_, tun) = cli.open_tunnel(req).await.unwrap() else {
        panic!("tunnel {i} must switch");
      };
      tun
    }));
  }
  let mut tunnels = Vec::with_capacity(NUM_TUNNELS);
  for t in open_tasks {
    tunnels.push(bounded(t).await.unwrap());
  }
  assert_eq!(tunnels.len(), NUM_TUNNELS);

  // Each tunnel sends a message once a second (staggered by `i` ms), asserting every echo returns
  // within 100 ms beside the endless download.
  let mut tun_tasks = Vec::with_capacity(NUM_TUNNELS);
  for (i, mut tun) in tunnels.into_iter().enumerate() {
    tun_tasks.push(::tokio::spawn(async move {
      ::tokio::time::sleep(Duration::from_millis(i as u64)).await;
      let mut reply = [0u8; 8];
      for round in 0..ROUNDS {
        let msg = ((i as u64) << 16 | (round as u64)).to_be_bytes();
        let sent_at = LazyTimer::<TokioRuntime>::now();
        tun.write_all(&msg).await.unwrap();
        tun.flush().await.unwrap();
        tun.read_exact(&mut reply).await.unwrap();
        let elapsed = LazyTimer::<TokioRuntime>::now().duration_since(sent_at);
        assert_eq!(reply, msg, "tunnel {i} round {round} payload mismatch");
        assert!(
          elapsed <= Duration::from_millis(100),
          "tunnel {i} round {round} took {elapsed:?} (> 100 ms)"
        );
        if round + 1 < ROUNDS {
          ::tokio::time::sleep(Duration::from_secs(1)).await;
        }
      }
      tun.close().await.unwrap();
      let mut eof = [0u8; 4];
      assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
    }));
  }
  for t in tun_tasks {
    bounded(t).await.unwrap();
  }

  stop_download.store(true, Ordering::Release);
  let downloaded = bounded(dl_task).await.unwrap();
  assert!(
    downloaded > 0,
    "endless download must have made progress beside the 1,000 tunnels"
  );

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn refused_connect_with_streamed_body_releases_stream() {
  for (idx, (use_start, lose_connection)) in
    [(true, false), (false, false), (true, true), (false, true)]
      .into_iter()
      .enumerate()
  {
    let (mut env, mut ep, srv_drv) = SimTunnelHarness::start(
      13_000 + idx as u64,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |c| {
        ServerOptions::new(c.server.clone())
          .with_extended_connect(true)
          .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_millis(500))))
      },
    );
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(srv_drv);

    let (started_tx, started_rx) = ::tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = ::tokio::sync::oneshot::channel::<()>();
    let srv_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.expect("server accept");
      let ex = conn
        .next_request()
        .await
        .expect("accept request")
        .expect("CONNECT request");
      let (_req, responder) = ex.into_parts();
      if use_start {
        let mut writer = responder
          .start(
            Response::new(StatusCode::FORBIDDEN).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .expect("start streamed 403 refusal");
        writer
          .send(fulmar_proto::Bytes::from(vec![b'x'; 64]))
          .await
          .expect("send first refusal chunk");
        let _ = started_tx.send(());
        let _ = release_rx.await;
        drop(writer);
      } else {
        let (mut tx, body) = fulmar_proto::Body::channel(4096);
        responder
          .respond(Response::new(StatusCode::FORBIDDEN).with_body(body))
          .await
          .expect("respond channel 403 refusal");
        tx.send(fulmar_proto::Bytes::from(vec![b'x'; 64]))
          .await
          .expect("send first channel chunk");
        let _ = started_tx.send(());
        let _ = release_rx.await;
        drop(tx);
      }
      // After client cancellation / connection loss, `next_request()` must end cleanly.
      let _ = conn.next_request().await;
    });

    let (cli, cli_drv) = env
      .connect_client(
        Limits::client(),
        Timeouts::client().with_idle(Some(Duration::from_secs(30))),
      )
      .await;
    let req = Request::get("https://localhost/refuse")
      .unwrap()
      .with_upgrade("chat")
      .unwrap();
    let Switch::Refused(resp) = bounded(cli.open_tunnel(req)).await.unwrap() else {
      panic!("expected 403 refusal (use_start={use_start}, lose_connection={lose_connection})");
    };
    let (head, body, _) = resp.into_parts();
    assert_eq!(head.status(), StatusCode::FORBIDDEN);
    bounded(started_rx).await.unwrap();

    if lose_connection {
      env
        .world
        .lock()
        .unwrap()
        .set_plan(Plan::new().with_loss(1000));
      drop(body);
      cli_drv.abort();
      drop(cli);
      // Let the server's 500 ms idle timeout declare the connection lost.
      ::tokio::time::sleep(Duration::from_secs(2)).await;
      let _ = release_tx.send(());
    } else {
      // Client drops the refusal body without reading it to the end -> sends STOP_SENDING.
      drop(body);
      ::tokio::time::sleep(Duration::from_millis(100)).await;
      let _ = release_tx.send(());
      ::tokio::time::sleep(Duration::from_millis(100)).await;
      assert_eq!(
        handle.stats().streams(),
        0,
        "streamed refusal leaked slot (use_start={use_start})"
      );
      cli.shutdown();
      drop(cli);
      bounded(cli_drv).await.unwrap().unwrap();
    }

    bounded(srv_task).await.unwrap();
    assert_eq!(
      handle.stats().streams(),
      0,
      "stream must be released (use_start={use_start}, lose_connection={lose_connection})"
    );
    assert_eq!(
      bounded(handle.shutdown(None)).await,
      0,
      "shutdown(None) must return 0 (use_start={use_start}, lose_connection={lose_connection})"
    );
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

#[::tokio::test(start_paused = true)]
async fn server_tunnel_peer_reset_cancels_open_send_half() {
  let codes = [
    Code::NO_ERROR.get(),
    Code::CONNECT_ERROR.get(),
    Code::REQUEST_REJECTED.get(),
    0x4242,
  ];
  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_100, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone())
        .with_extended_connect(true)
        .with_limits(Limits::server().with_send_window(64 * 1024))
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (tun_tx, mut tun_rx) = ::tokio::sync::mpsc::unbounded_channel::<Tunnel>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    while let Ok(Some(ex)) = conn.next_request().await {
      let (_req, responder) = ex.into_parts();
      let tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .expect("upgrade");
      let _ = tun_tx.send(tun);
    }
  });

  let c_addr = env.next_client_addr();
  let mut bare = SimBarePeer::client(
    env.world.clone(),
    c_addr,
    env.server_addr,
    &env.certs,
    Limits::client().with_stream_window(16 * 1024),
  );
  bare.peer.auto_read = false;
  bare
    .pump_until(Duration::from_secs(5), |p| p.connected)
    .await;
  bare.peer.open_h3_critical(&[(0x08, 1)]);
  bare.pump_for(Duration::from_millis(100)).await;

  // Part A: for each of the four non-abort codes, peer RESET_STREAM alone must wake a blocked
  // server writer and cancel the server's open send half with `REQUEST_CANCELLED`.
  for (i, code) in codes.into_iter().enumerate() {
    let sid = bare.peer.open_bi().expect("open_bi");
    let path = format!("/reset-{i}");
    bare
      .peer
      .write(
        sid,
        &encode_extended_connect_headers(path.as_bytes(), b"raw"),
      )
      .unwrap();
    bare.step();

    let mut tun = loop {
      bare.step();
      if let Ok(t) = tun_rx.try_recv() {
        break t;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };

    let tun_task = ::tokio::spawn(async move {
      let chunk = vec![0xabu8; 16 * 1024];
      let write_err = loop {
        match tun.write_all(&chunk).await {
          Ok(()) => {}
          Err(err) => break err,
        }
      };
      let mut rbuf = [0u8; 16];
      let read_err = tun
        .read(&mut rbuf)
        .await
        .expect_err("read half must fail after peer reset");
      (write_err, read_err)
    });

    // Let the server fill the peer's 16 KiB stream window and park in `poll_write`.
    bare.pump_for(Duration::from_millis(150)).await;
    assert!(
      !tun_task.is_finished(),
      "server writer must be parked on flow control before peer reset (code={code:#x})"
    );

    // Send RESET_STREAM alone (no STOP_SENDING).
    bare.peer.reset(sid, code);
    let (_write_err, _read_err) = bare.pump_join(tun_task, Duration::from_secs(5)).await;
    bare
      .pump_until(Duration::from_secs(5), |p| {
        p.streams.get(&sid).and_then(|s| s.reset_code) == Some(Code::REQUEST_CANCELLED.get())
      })
      .await;
    bare.pump_for(Duration::from_millis(50)).await;
    assert_eq!(
      handle.stats().streams(),
      0,
      "stream must be released after peer reset (code={code:#x})"
    );
  }

  // Part B: with `tx == TxState::Ending` (server already closed its send half while bytes remain
  // queued behind peer flow control), peer RESET_STREAM(H3_NO_ERROR) must let our FIN finish cleanly.
  {
    let sid = bare.peer.open_bi().expect("open_bi");
    bare
      .peer
      .write(sid, &encode_extended_connect_headers(b"/ending", b"raw"))
      .unwrap();
    bare.step();

    let mut tun = loop {
      bare.step();
      if let Ok(t) = tun_rx.try_recv() {
        break t;
      }
      ::tokio::time::sleep(Duration::from_millis(5)).await;
    };

    let payload = pattern(0x5a, 32 * 1024);
    let expected = payload.clone();
    let close_task = ::tokio::spawn(async move {
      tun.write_all(&payload).await.expect("write final payload");
      tun.close().await.expect("clean close into Ending");
      tun
    });
    let tun = bare.pump_join(close_task, Duration::from_secs(5)).await;
    // Server's `tx` is now `Ending` with bytes queued behind peer's 16 KiB stream window.
    bare.peer.reset(sid, Code::NO_ERROR.get());
    bare.pump_for(Duration::from_millis(100)).await;

    // Now drain `sid` on the peer: full payload + clean FIN must arrive with no RESET_STREAM.
    bare
      .pump_until(Duration::from_secs(5), |p| {
        p.drain_stream(sid);
        p.streams.get(&sid).is_some_and(|s| s.fin)
      })
      .await;
    let st = bare.peer.streams.get(&sid).expect("peer stream state");
    assert_eq!(st.reset_code, None, "Ending send half must not be reset");
    let (saw_headers, data) = decode_h3_stream(&st.recv);
    assert!(saw_headers);
    assert_eq!(data, expected);
    drop(tun);
    bare.pump_for(Duration::from_millis(100)).await;
    assert_eq!(handle.stats().streams(), 0);
  }

  let shut = ::tokio::spawn(async move { handle.shutdown(Some(Duration::from_secs(2))).await });
  assert_eq!(bare.pump_join(shut, Duration::from_secs(5)).await, 0);
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn client_tunnel_delivers_octets_before_same_batch_connection_close() {
  let certs = make_certs();
  let start = LazyTimer::<TokioRuntime>::now();
  let world = SimWorld::new(13_200, start);
  world
    .lock()
    .unwrap()
    .set_plan(Plan::new().with_delay(ONE_WAY..ONE_WAY));
  let s_addr = sim_addr(1, 443);
  let c_addr = sim_addr(2, 40_200);
  let (pump_stop, pump_task) = spawn_sim_pump(world.clone());

  let mut bare = SimBarePeer::server(world.clone(), s_addr, &certs, Limits::server());
  let c_cfg = make_client_config(&certs, Limits::client(), Timeouts::client(), None);
  let cli_io = SimSocket::bind(world.clone(), c_addr);
  let mut cfut = pin!(Connecting::<SimUdp>::with_socket(
    s_addr,
    SERVER_NAME,
    c_cfg,
    cli_io,
  ));
  let (cli, cli_drv) = loop {
    bare.step();
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(res) = cfut.as_mut().poll(&mut cx) {
      break res.unwrap();
    }
    ::tokio::time::sleep(Duration::from_millis(5)).await;
  };
  let cli_drv_task = ::tokio::spawn(cli_drv);
  bare.peer.open_h3_critical(&[(0x08, 1)]);
  bare.pump_for(Duration::from_millis(100)).await;

  let req = Request::get("https://localhost/same-batch")
    .unwrap()
    .with_upgrade("raw")
    .unwrap();
  let open_task = ::tokio::spawn(async move {
    let sw = cli.open_tunnel(req).await;
    (cli, sw)
  });

  // Wait until the peer server receives the CONNECT request HEADERS.
  bare
    .pump_until(Duration::from_secs(5), |p| {
      p.opened_bi.front().is_some_and(|sid| {
        p.streams
          .get(sid)
          .is_some_and(|st| decode_h3_stream(&st.recv).0)
      })
    })
    .await;
  let sid = bare.peer.opened_bi.pop_front().expect("CONNECT stream");

  // Send 200 OK HEADERS + DATA frame and CONNECTION_CLOSE at the exact same simulated instant so
  // both datagrams arrive in the same client `poll_recv` batch.
  let payload = b"first-frame-before-close";
  let mut frame = encode_response_headers(b"200", None);
  frame.extend_from_slice(&encode_data(payload));
  bare.peer.write(sid, &frame).unwrap();
  bare.step();
  let now = LazyTimer::<TokioRuntime>::now();
  bare.peer.close_app(now, Code::NO_ERROR.get());
  bare.step();

  let (cli, sw) = bare.pump_join(open_task, Duration::from_secs(5)).await;
  let Switch::Switched(head, mut tun) = sw.expect("open_tunnel must switch on 200") else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);

  let mut got = vec![0u8; payload.len()];
  bounded(tun.read_exact(&mut got))
    .await
    .expect("first frame arriving with 2xx + CONNECTION_CLOSE must be delivered");
  assert_eq!(got.as_slice(), payload);

  let mut tail = [0u8; 8];
  let err = bounded(tun.read(&mut tail))
    .await
    .expect_err("connection close error must follow initial frame");
  assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

  drop(tun);
  drop(cli);
  let _ = bounded(cli_drv_task).await;
  pump_stop.store(true, Ordering::Release);
  pump_task.abort();
}

#[::tokio::test(start_paused = true)]
async fn server_half_closed_tunnel_counts_as_one_place() {
  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_300, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone())
        .with_extended_connect(true)
        .with_limits(Limits::server().with_max_request_streams(2))
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (closed_tx, closed_rx) = ::tokio::sync::oneshot::channel::<()>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    let mut closed_tx = Some(closed_tx);
    let mut tun_tasks = Vec::new();
    while let Ok(Some(ex)) = conn.next_request().await {
      let (req, responder) = ex.into_parts();
      if req.head().method() == &Method::CONNECT {
        let mut tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .expect("upgrade");
        // Close the server send half while keeping the tunnel open for reads.
        tun.close().await.expect("half-close server tunnel");
        if let Some(tx) = closed_tx.take() {
          let _ = tx.send(());
        }
        tun_tasks.push(::tokio::spawn(async move {
          let mut buf = [0u8; 64];
          let n = tun.read(&mut buf).await.expect("read client EOF");
          assert_eq!(n, 0);
        }));
      } else {
        let path = req.head().path().to_owned();
        let body = if path == "/first" {
          "first-ok"
        } else {
          "second-ok"
        };
        responder
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await
          .expect("respond GET");
      }
    }
    for t in tun_tasks {
      t.await.unwrap();
    }
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  // Stream 0: open a tunnel whose server send half immediately closes while client keeps sending open.
  let req = Request::get("https://localhost/half")
    .unwrap()
    .with_upgrade("raw")
    .unwrap();
  let Switch::Switched(head, mut ctun) = bounded(cli.open_tunnel(req)).await.unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);
  bounded(closed_rx).await.unwrap();
  let mut eof = [0u8; 8];
  assert_eq!(bounded(ctun.read(&mut eof)).await.unwrap(), 0);

  // Stream 4: consume and release the second initial bidi stream slot.
  let r1 = bounded(cli.send_request(Request::get("https://localhost/first").unwrap()))
    .await
    .unwrap();
  assert_eq!(r1.status(), StatusCode::OK);
  assert_eq!(r1.into_body().collect(64).await.unwrap(), b"first-ok");
  ::tokio::time::sleep(Duration::from_millis(100)).await;

  // Stream 8: requires `MAX_STREAMS(3)` from the server. If the half-closed tunnel counted as two
  // places (`kept == 1` plus QUIC's open recv half), `max_concurrent_streams` would shrink to 1
  // and this request would stall waiting for a stream.
  let r2 = ::tokio::time::timeout(
    Duration::from_secs(2),
    cli.send_request(Request::get("https://localhost/second").unwrap()),
  )
  .await
  .expect("second GET must not stall behind a half-closed tunnel holding one place")
  .unwrap();
  assert_eq!(r2.status(), StatusCode::OK);
  assert_eq!(r2.into_body().collect(64).await.unwrap(), b"second-ok");

  bounded(ctun.close()).await.unwrap();
  drop(ctun);
  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(bounded(handle.shutdown(None)).await, 0);
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn server_tunnel_answers_stop_sending_while_rx_open() {
  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_301, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (server_read_eof_tx, server_read_eof_rx) = ::tokio::sync::oneshot::channel::<()>();
  let (server_write_err_tx, server_write_err_rx) =
    ::tokio::sync::oneshot::channel::<io::ErrorKind>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    let ex = conn.next_request().await.unwrap().expect("connect request");
    let (_req, responder) = ex.into_parts();
    let mut tun = responder
      .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
      .await
      .expect("upgrade");

    // Wait for the client's FIN while keeping the tunnel alive.
    let mut buf = [0u8; 32];
    let n = tun.read(&mut buf).await.expect("read peer FIN");
    assert_eq!(n, 0);
    let _ = server_read_eof_tx.send(());

    // After STOP_SENDING, writing to the server side fails with ConnectionReset.
    let err = tun
      .write_all(b"late")
      .await
      .expect_err("write must fail after peer STOP_SENDING");
    let _ = server_write_err_tx.send(err.kind());
    drop(tun);
    while conn.next_request().await.unwrap().is_some() {}
  });

  let c_addr = env.next_client_addr();
  let mut bare = SimBarePeer::client(
    env.world.clone(),
    c_addr,
    env.server_addr,
    &env.certs,
    Limits::client(),
  );
  bare
    .pump_until(Duration::from_secs(5), |p| p.connected)
    .await;
  bare.peer.open_h3_critical(&[]);
  bare.pump_for(Duration::from_millis(100)).await;

  // Open an Extended CONNECT tunnel and keep the client send half OPEN (`rx == RxState::Body`).
  let sid = bare.peer.open_bi().unwrap();
  bare
    .peer
    .write(sid, &encode_extended_connect_headers(b"/stop-rx", b"echo"))
    .unwrap();
  bare
    .pump_until(Duration::from_secs(5), |p| {
      p.streams
        .get(&sid)
        .is_some_and(|st| decode_h3_stream(&st.recv).0)
    })
    .await;

  // Client stops our sending side and waits for RESET_STREAM before ending its own sending half.
  // Once `recv_stream.stop()` has been called, quinn-proto's `received_reset()` returns
  // `ClosedStream`, so observe the incoming `RESET_STREAM` frame via connection frame counters.
  let resets_before = bare
    .peer
    .conn
    .as_ref()
    .expect("peer conn")
    .stats()
    .frame_rx
    .reset_stream;
  bare.peer.stop(sid, Code::REQUEST_CANCELLED.get());
  bare
    .pump_until(Duration::from_secs(5), |p| {
      p.conn
        .as_ref()
        .is_some_and(|c| c.stats().frame_rx.reset_stream > resets_before)
    })
    .await;
  assert!(
    bare
      .peer
      .conn
      .as_ref()
      .expect("peer conn")
      .stats()
      .frame_rx
      .reset_stream
      > resets_before,
    "server must answer STOP_SENDING with RESET_STREAM while rx half is open"
  );

  // Now client ends its own half; server handler reads EOF and sees write reset.
  bare.peer.finish(sid);
  bare.pump_for(Duration::from_millis(200)).await;

  bounded(server_read_eof_rx).await.unwrap();
  assert_eq!(
    bounded(server_write_err_rx).await.unwrap(),
    io::ErrorKind::ConnectionReset
  );

  bare
    .peer
    .close_app(LazyTimer::<TokioRuntime>::now(), Code::NO_ERROR.get());
  bare.pump_for(Duration::from_millis(200)).await;
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn client_driver_ends_with_kept_finished_tunnel_and_waits_for_unread_body() {
  // Part A: tunnel ends cleanly on both sides, caller keeps one half of the split tunnel in scope,
  // calls `shutdown()`, and awaits the client driver -> driver must finish cleanly.
  {
    let (mut env, mut ep, srv_drv) =
      SimTunnelHarness::start(13_302, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
        ServerOptions::new(c.server.clone()).with_extended_connect(true)
      });
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(srv_drv);
    let srv_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.expect("accept");
      let ex = conn.next_request().await.unwrap().expect("connect");
      let (_req, responder) = ex.into_parts();
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .expect("upgrade");
      let mut buf = Vec::new();
      tun.read_to_end(&mut buf).await.unwrap();
      tun.write_all(&buf).await.unwrap();
      tun.close().await.unwrap();
      drop(tun);
      while conn.next_request().await.unwrap().is_some() {}
    });

    let (cli, cli_drv) = env
      .connect_client(Limits::client(), Timeouts::client())
      .await;
    let Switch::Switched(_, ctun) = bounded(
      cli.open_tunnel(
        Request::get("https://localhost/kept")
          .unwrap()
          .with_upgrade("echo")
          .unwrap(),
      ),
    )
    .await
    .unwrap() else {
      panic!("expected Switched");
    };
    let (mut rx, mut tx) = ctun.split();
    tx.write_all(b"ping").await.unwrap();
    tx.close().await.unwrap();
    let mut got = Vec::new();
    bounded(rx.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, b"ping");

    // Keep the split tunnel halves alive while shutting down and awaiting the client driver.
    cli.shutdown();
    drop(cli);
    let drv_res = ::tokio::time::timeout(Duration::from_secs(5), cli_drv)
      .await
      .expect("client driver hung while application kept a finished tunnel")
      .unwrap();
    assert!(
      drv_res.is_ok(),
      "expected clean client driver close: {drv_res:?}"
    );

    drop((rx, tx));
    assert_eq!(
      bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
      0
    );
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }

  // Part B: unread body bytes keep the client driver alive across connection close until either
  // read completely or dropped.
  let payload = pattern(0x55, 64 * 1024);
  for (idx, read_rest) in [true, false].into_iter().enumerate() {
    let body_for_srv = payload.clone();
    let (mut env, mut ep, srv_drv) = SimTunnelHarness::start(
      13_310 + idx as u64,
      Plan::new().with_delay(ONE_WAY..ONE_WAY),
      |c| ServerOptions::new(c.server.clone()),
    );
    let handle = ep.handle();
    let drv_task = ::tokio::spawn(srv_drv);
    let srv_task = ::tokio::spawn(async move {
      let mut conn = ep.accept().await.expect("accept");
      let ex = conn.next_request().await.unwrap().expect("GET /big");
      let (_req, responder) = ex.into_parts();
      responder
        .respond(Response::new(StatusCode::OK).with_body(body_for_srv))
        .await
        .unwrap();
      conn.shutdown();
      while conn.next_request().await.unwrap().is_some() {}
    });

    let (cli, cli_drv) = env
      .connect_client(Limits::client().with_body_buffer(1024), Timeouts::client())
      .await;
    let resp = bounded(cli.send_request(Request::get("https://localhost/big").unwrap()))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Let the server finish sending and close its connection while the client leaves the body
    // unread.
    cli.shutdown();
    drop(cli);
    ::tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
      !cli_drv.is_finished(),
      "client driver must stay alive while unread body octets remain (read_rest={read_rest})"
    );

    if read_rest {
      let got = bounded(resp.into_body().collect(128 * 1024)).await.unwrap();
      assert_eq!(got, payload);
    } else {
      drop(resp);
    }

    let _ = ::tokio::time::timeout(Duration::from_secs(5), cli_drv)
      .await
      .expect("client driver must finish once unread body is read or dropped")
      .unwrap();

    let _ = bounded(handle.shutdown(Some(Duration::from_secs(5)))).await;
    bounded(srv_task).await.unwrap();
    bounded(drv_task).await.unwrap();
    env.stop_pump();
  }
}

#[::tokio::test(start_paused = true)]
async fn client_shutdown_preserves_unread_tunnel_eof_with_full_body_buffer() {
  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_322, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (send_fin_tx, send_fin_rx) = ::tokio::sync::oneshot::channel::<()>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    let ex = conn.next_request().await.unwrap().expect("connect");
    let (_req, responder) = ex.into_parts();
    let mut tun = responder
      .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
      .await
      .expect("upgrade");
    tun.write_all(b"x").await.unwrap();
    tun.flush().await.unwrap();
    send_fin_rx.await.unwrap();
    tun.close().await.unwrap();
    drop(tun);
    while conn.next_request().await.unwrap().is_some() {}
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client().with_body_buffer(1), Timeouts::client())
    .await;
  let Switch::Switched(_, ctun) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/one-byte-fin")
        .unwrap()
        .with_upgrade("raw")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };
  let (mut rx, mut tx) = ctun.split();
  tx.close().await.unwrap();

  // Let the single byte arrive and fill the 1-octet inbound cell so the cell stops reading.
  ::tokio::time::sleep(Duration::from_millis(500)).await;
  // Send the server's FIN by itself while the client's cell is full and unread.
  send_fin_tx.send(()).unwrap();
  ::tokio::time::sleep(Duration::from_millis(500)).await;

  // Clean client shutdown while both the single byte and the standalone FIN remain unread.
  cli.shutdown();
  drop(cli);
  ::tokio::time::sleep(Duration::from_millis(500)).await;
  assert!(
    !cli_drv.is_finished(),
    "client driver must stay alive while unread byte and standalone FIN remain"
  );

  let mut got = Vec::new();
  bounded(rx.read_to_end(&mut got))
    .await
    .expect("unread byte and standalone FIN must end cleanly, not reset");
  assert_eq!(got, b"x");

  drop((rx, tx));
  let _ = bounded(cli_drv).await.unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[::tokio::test(start_paused = true)]
async fn tunnel_drop_after_flush_delivers_bytes_and_eof_and_unflushed_resets() {
  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_320, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (flushed_tx, flushed_rx) = ::tokio::sync::oneshot::channel::<io::Result<Vec<u8>>>();
  let (unflushed_tx, unflushed_rx) = ::tokio::sync::oneshot::channel::<io::Result<Vec<u8>>>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    let mut flushed_tx = Some(flushed_tx);
    let mut unflushed_tx = Some(unflushed_tx);
    let mut tasks = Vec::new();
    while let Ok(Some(ex)) = conn.next_request().await {
      let (req, responder) = ex.into_parts();
      let path = req.head().path().to_owned();
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .expect("upgrade");
      if path == "/flushed" {
        let tx = flushed_tx.take().unwrap();
        tasks.push(::tokio::spawn(async move {
          let mut buf = Vec::new();
          let res = tun.read_to_end(&mut buf).await.map(|_| buf);
          let _ = tx.send(res);
          let _ = tun.close().await;
        }));
      } else {
        let tx = unflushed_tx.take().unwrap();
        tasks.push(::tokio::spawn(async move {
          let mut buf = Vec::new();
          let res = tun.read_to_end(&mut buf).await.map(|_| buf);
          let _ = tx.send(res);
        }));
      }
    }
    for task in tasks {
      task.await.unwrap();
    }
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;

  // 1. Write, flush, and drop immediately before the driver runs: all octets and EOF arrive.
  let Switch::Switched(_, mut tun1) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/flushed")
        .unwrap()
        .with_upgrade("raw")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };
  tun1.write_all(b"flushed-over-h3").await.unwrap();
  tun1.flush().await.unwrap();
  drop(tun1);

  let got1 = bounded(flushed_rx)
    .await
    .unwrap()
    .expect("flushed tunnel drop must deliver clean EOF");
  assert_eq!(got1, b"flushed-over-h3");

  // 2. Write without flush, then drop: peer observes reset.
  let Switch::Switched(_, mut tun2) = bounded(
    cli.open_tunnel(
      Request::get("https://localhost/unflushed")
        .unwrap()
        .with_upgrade("raw")
        .unwrap(),
    ),
  )
  .await
  .unwrap() else {
    panic!("expected Switched");
  };
  tun2.write_all(b"half-message").await.unwrap();
  drop(tun2);

  let err2 = bounded(unflushed_rx)
    .await
    .unwrap()
    .expect_err("unflushed tunnel drop must reset");
  assert_eq!(err2.kind(), io::ErrorKind::ConnectionReset);

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}

#[cfg(feature = "websocket")]
#[::tokio::test(start_paused = true)]
async fn websocket_over_h3_sink_close_and_drop_delivers_1000() {
  use fulmar_reactor::{AcceptOptions, ClientOptions, CloseCode, Message};
  use futures_util::SinkExt;

  let (mut env, mut ep, srv_drv) =
    SimTunnelHarness::start(13_321, Plan::new().with_delay(ONE_WAY..ONE_WAY), |c| {
      ServerOptions::new(c.server.clone()).with_extended_connect(true)
    });
  let handle = ep.handle();
  let drv_task = ::tokio::spawn(srv_drv);

  let (close_code_tx, close_code_rx) = ::tokio::sync::oneshot::channel::<Option<CloseCode>>();
  let srv_task = ::tokio::spawn(async move {
    let mut conn = ep.accept().await.expect("accept");
    let ex = conn.next_request().await.unwrap().expect("ws connect");
    let (_req, responder) = ex.into_parts();
    let handler = ::tokio::spawn(async move {
      let mut ws = responder
        .into_websocket::<TokioRuntime>(AcceptOptions::new())
        .await
        .expect("server into_websocket");
      let Some(Ok(Message::Text(text))) = ws.next().await else {
        panic!("expected text frame");
      };
      assert_eq!(text, "hello");
      ws.send_text("world").await.unwrap();
      let mut saw_err = None;
      while let Some(item) = ws.next().await {
        if let Err(err) = item {
          saw_err = Some(err);
          break;
        }
      }
      assert!(saw_err.is_none(), "unexpected server ws error: {saw_err:?}");
      let _ = close_code_tx.send(ws.closed().map(|c| c.code()));
    });
    while conn.next_request().await.unwrap().is_some() {}
    handler.await.unwrap();
  });

  let (cli, cli_drv) = env
    .connect_client(Limits::client(), Timeouts::client())
    .await;
  let (mut client_ws, _head) = bounded(
    cli.connect_websocket::<TokioRuntime>("wss://localhost/ws-close", ClientOptions::new()),
  )
  .await
  .expect("client connect_websocket");
  client_ws.send_text("hello").await.unwrap();
  let Some(Ok(Message::Text(reply))) = bounded(client_ws.next()).await else {
    panic!("expected text reply");
  };
  assert_eq!(reply, "world");

  SinkExt::close(&mut client_ws).await.unwrap();
  drop(client_ws);

  let server_code = ::tokio::time::timeout(Duration::from_secs(5), close_code_rx)
    .await
    .expect("server timed out waiting for WebSocket close")
    .unwrap();
  assert_eq!(
    server_code,
    Some(CloseCode::Normal),
    "server must observe CloseCode::Normal (1000) when client closes and drops WebSocket"
  );

  cli.shutdown();
  drop(cli);
  bounded(cli_drv).await.unwrap().unwrap();
  assert_eq!(
    bounded(handle.shutdown(Some(Duration::from_secs(5)))).await,
    0
  );
  bounded(srv_task).await.unwrap();
  bounded(drv_task).await.unwrap();
  env.stop_pump();
}
