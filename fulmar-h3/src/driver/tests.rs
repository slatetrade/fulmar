//! Tests for the HTTP/3 UDP driver and socket owner loop.

#[cfg(feature = "tokio")]
mod client_suite;
#[cfg(feature = "tokio")]
mod datagrams;
#[cfg(fulmar_loom)]
mod loom;
#[cfg(feature = "tokio")]
mod pool;
#[cfg(any(feature = "tokio", feature = "smol"))]
mod real;
#[cfg(feature = "tokio")]
mod rfc_musts;
#[cfg(feature = "tokio")]
mod server;
#[cfg(feature = "tokio")]
mod shards;
#[cfg(feature = "tokio")]
mod sim;
#[cfg(feature = "tokio")]
mod suite;
#[cfg(feature = "tokio")]
mod tunnels;

#[cfg(feature = "tokio")]
use crate::driver::udp::{
  TokioSocket,
  sealed::{Udp as SealedUdp, UdpIo},
};
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::{
  ClientConnection, ClientOptions, Limits, ServerOptions,
  driver::{
    owner::{Owner, PollMode},
    udp::Udp,
  },
  engine::{
    BodyRead, ClientConfig, Engine, Event, RequestSettings, Server, ServerConfig, StreamKey,
  },
};
#[cfg(feature = "tokio")]
use core::task::ready;
#[cfg(any(feature = "tokio", feature = "smol"))]
use core::{
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
};
#[cfg(any(feature = "tokio", feature = "smol"))]
use fulmar_proto::{BodyLength, Bytes, Error, Method, Request, ResponseHead, StatusCode, Timeouts};
#[cfg(any(feature = "tokio", feature = "smol"))]
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
#[cfg(any(feature = "tokio", feature = "smol"))]
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
#[cfg(any(feature = "tokio", feature = "smol"))]
use std::{
  collections::{BTreeMap, VecDeque},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::Instant,
};
#[cfg(feature = "tokio")]
use std::{
  io::{self, IoSliceMut},
  net::SocketAddr,
};

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) const SERVER_NAME: &str = "localhost";

#[cfg(feature = "tokio")]
pub(super) fn no_offload_env() -> bool {
  std::env::var_os("FULMAR_H3_NO_OFFLOAD").is_some_and(|v| !v.is_empty() && v != "0")
}

/// Plain `tokio::net::UdpSocket` implementation with both GSO and GRO completely disabled.
///
/// Used by test support for `FULMAR_H3_NO_OFFLOAD=1` and `with_and_without_offload`.
#[cfg(feature = "tokio")]
pub(super) enum NoOffloadUdp {}

#[cfg(feature = "tokio")]
impl SealedUdp for NoOffloadUdp {
  type Runtime = agnostic_lite::tokio::TokioRuntime;
  type Net = agnostic_net::tokio::Net;
  type Socket = NoOffloadSocket;
}

#[cfg(feature = "tokio")]
impl Udp for NoOffloadUdp {}

#[cfg(feature = "tokio")]
pub(super) struct NoOffloadSocket {
  io: ::tokio::net::UdpSocket,
  connected: bool,
}

#[cfg(feature = "tokio")]
impl UdpIo for NoOffloadSocket {
  fn from_std(socket: std::net::UdpSocket, _buffer_bytes: usize) -> io::Result<Self> {
    let connected = socket.peer_addr().is_ok();
    socket.set_nonblocking(true)?;
    let io = ::tokio::net::UdpSocket::from_std(socket)?;
    Ok(Self { io, connected })
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    self.io.local_addr()
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    loop {
      ready!(self.io.poll_recv_ready(cx))?;
      let res = self.io.try_io(::tokio::io::Interest::READABLE, || {
        let (n, addr) = self.io.try_recv_from(&mut bufs[0])?;
        let mut m = quinn_udp::RecvMeta::default();
        m.addr = addr;
        m.len = n;
        m.stride = n;
        meta[0] = m;
        Ok(1)
      });
      match res {
        Ok(count) => return Poll::Ready(Ok(count)),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
        Err(err) => return Poll::Ready(Err(err)),
      }
    }
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.io.poll_send_ready(cx)
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    self.io.try_io(::tokio::io::Interest::WRITABLE, || {
      let sent = if self.connected {
        self.io.try_send(transmit.contents)?
      } else {
        self
          .io
          .try_send_to(transmit.contents, transmit.destination)?
      };
      let _ = sent;
      Ok(())
    })
  }

  fn max_send_segments(&self) -> usize {
    1
  }

  fn receive_segments(&self) -> usize {
    1
  }

  fn may_fragment(&self) -> bool {
    true
  }
}

/// Switches between [`TokioSocket`] and [`NoOffloadSocket`] depending on `FULMAR_H3_NO_OFFLOAD`.
#[cfg(feature = "tokio")]
pub(super) enum EnvUdp {}

#[cfg(feature = "tokio")]
impl SealedUdp for EnvUdp {
  type Runtime = agnostic_lite::tokio::TokioRuntime;
  type Net = agnostic_net::tokio::Net;
  type Socket = EnvSocket;
}

#[cfg(feature = "tokio")]
impl Udp for EnvUdp {}

#[cfg(feature = "tokio")]
pub(super) enum EnvSocket {
  Offload(TokioSocket),
  Plain(NoOffloadSocket),
}

#[cfg(feature = "tokio")]
impl UdpIo for EnvSocket {
  fn from_std(socket: std::net::UdpSocket, buffer_bytes: usize) -> io::Result<Self> {
    if no_offload_env() {
      Ok(Self::Plain(NoOffloadSocket::from_std(
        socket,
        buffer_bytes,
      )?))
    } else {
      Ok(Self::Offload(TokioSocket::from_std(socket, buffer_bytes)?))
    }
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    match self {
      Self::Offload(s) => s.local_addr(),
      Self::Plain(s) => s.local_addr(),
    }
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    match self {
      Self::Offload(s) => s.poll_recv(cx, bufs, meta),
      Self::Plain(s) => s.poll_recv(cx, bufs, meta),
    }
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match self {
      Self::Offload(s) => s.poll_writable(cx),
      Self::Plain(s) => s.poll_writable(cx),
    }
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    match self {
      Self::Offload(s) => s.try_send(transmit),
      Self::Plain(s) => s.try_send(transmit),
    }
  }

  fn max_send_segments(&self) -> usize {
    match self {
      Self::Offload(s) => s.max_send_segments(),
      Self::Plain(s) => s.max_send_segments(),
    }
  }

  fn receive_segments(&self) -> usize {
    match self {
      Self::Offload(s) => s.receive_segments(),
      Self::Plain(s) => s.receive_segments(),
    }
  }

  fn may_fragment(&self) -> bool {
    match self {
      Self::Offload(s) => s.may_fragment(),
      Self::Plain(s) => s.may_fragment(),
    }
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) struct TestCerts {
  pub(super) client: Arc<RustlsClientConfig>,
  pub(super) server: Arc<RustlsServerConfig>,
  pub(super) server_leaf_der: Vec<u8>,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) fn fast_provider() -> Arc<CryptoProvider> {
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

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) fn make_certs() -> TestCerts {
  let provider = fast_provider();
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();
  let roots = Arc::new(roots);

  let mut leaf_params = CertificateParams::new([SERVER_NAME.to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let server_leaf_der = leaf_cert.as_ref().to_vec();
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

  TestCerts {
    client: Arc::new(client),
    server: Arc::new(server),
    server_leaf_der,
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) fn make_client_config(
  certs: &TestCerts,
  limits: Limits,
  timeouts: Timeouts,
  keep_alive: Option<core::time::Duration>,
) -> Arc<ClientConfig> {
  ClientConfig::new(
    ClientOptions::new(certs.client.clone())
      .with_limits(limits)
      .with_timeouts(timeouts)
      .with_keep_alive(keep_alive)
      .isolate_panics(false),
  )
  .unwrap()
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) fn make_server_config(
  certs: &TestCerts,
  limits: Limits,
  timeouts: Timeouts,
) -> Arc<ServerConfig> {
  ServerConfig::new(
    ServerOptions::new(certs.server.clone())
      .with_limits(limits)
      .with_timeouts(timeouts)
      .isolate_panics(false),
  )
  .unwrap()
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) fn make_post(path: &str) -> fulmar_proto::RequestHead {
  Request::new(Method::POST, &format!("https://localhost{path}"))
    .unwrap()
    .into_parts()
    .0
}

/// Streams a `total_bytes` POST echo over an already-connected `ClientConnection`, verifying that
/// every echoed byte matches the deterministic pattern.
#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) async fn run_echo(conn: &ClientConnection, total_bytes: usize) {
  let chunk_size = 32 * 1024;
  struct EchoClientState {
    key: Option<StreamKey>,
    sent: usize,
    received: usize,
    total: usize,
    chunk_size: usize,
    writable: bool,
    mismatch: bool,
    failed: Option<Error>,
    done: bool,
    done_waker: Option<Waker>,
  }

  impl EchoClientState {
    fn byte_at(offset: usize) -> u8 {
      ((offset.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8
    }

    fn feed(&mut self, engine: &mut Engine<crate::engine::Client>, now: Instant) {
      let Some(key) = self.key else {
        return;
      };
      while self.writable && self.sent < self.total {
        let n = (self.total - self.sent).min(self.chunk_size);
        let mut buf = Vec::with_capacity(n);
        for i in 0..n {
          buf.push(Self::byte_at(self.sent + i));
        }
        match engine.send(now, key, Bytes::from(buf)) {
          Ok(true) => {
            self.sent += n;
          }
          Ok(false) => {
            self.sent += n;
            self.writable = false;
          }
          Err(_) => break,
        }
      }
      if self.sent == self.total {
        let _ = engine.finish(now, key, None);
      }
    }

    fn drain(&mut self, engine: &mut Engine<crate::engine::Client>, now: Instant) {
      let Some(key) = self.key else {
        return;
      };
      let mut chunks = VecDeque::new();
      loop {
        chunks.clear();
        match engine.read_body(now, key, 64 * 1024, &mut chunks) {
          Ok(read) => {
            for c in chunks.drain(..) {
              for &b in c.as_ref() {
                if b != Self::byte_at(self.received) {
                  self.mismatch = true;
                }
                self.received += 1;
              }
            }
            match read {
              BodyRead::Wait => break,
              BodyRead::More => {}
              BodyRead::End => {
                engine.release(now, key);
                self.done = true;
                if let Some(w) = self.done_waker.take() {
                  w.wake();
                }
                break;
              }
            }
          }
          Err(err) => {
            self.failed = Some(err);
            engine.release(now, key);
            self.done = true;
            if let Some(w) = self.done_waker.take() {
              w.wake();
            }
            break;
          }
        }
      }
    }
  }

  let state = Arc::new(Mutex::new(EchoClientState {
    key: None,
    sent: 0,
    received: 0,
    total: total_bytes,
    chunk_size,
    writable: true,
    mismatch: false,
    failed: None,
    done: false,
    done_waker: None,
  }));

  let obs_state = state.clone();
  assert!(conn.set_observer(move |engine, event, now| {
    let mut st = obs_state.lock().unwrap();
    let Some(key) = st.key else {
      return;
    };
    match event {
      Event::Head(k) if *k == key => {
        while let Some(resp) = engine.take_response(key) {
          if !resp.is_interim() {
            assert_eq!(resp.head().status(), StatusCode::OK);
          }
        }
        st.drain(engine, now);
      }
      Event::Readable(k) if *k == key => {
        st.drain(engine, now);
      }
      Event::Writable(k) if *k == key => {
        st.writable = true;
        st.feed(engine, now);
      }
      Event::Failed(k) if *k == key => {
        st.failed = engine.failure(key).map(|f| f.error().clone());
        engine.release(now, key);
        st.done = true;
        if let Some(w) = st.done_waker.take() {
          w.wake();
        }
      }
      _ => {}
    }
  }));

  let req_state = state.clone();
  assert!(conn.with_engine(move |engine, cid, now| {
    let mut st = req_state.lock().unwrap();
    let key = engine
      .request(
        now,
        cid,
        make_post("/echo"),
        BodyLength::Exact(total_bytes as u64),
        total_bytes == 0,
        RequestSettings::default(),
      )
      .unwrap();
    st.key = Some(key);
    st.feed(engine, now);
  }));

  core::future::poll_fn(|cx| {
    let mut st = state.lock().unwrap();
    if st.done {
      Poll::Ready(())
    } else {
      st.done_waker = Some(cx.waker().clone());
      Poll::Pending
    }
  })
  .await;

  let st = state.lock().unwrap();
  assert!(st.failed.is_none(), "echo failed: {:?}", st.failed);
  assert!(!st.mismatch, "echo payload corrupted");
  assert_eq!(st.received, total_bytes, "echo byte count mismatch");
}

/// Echo state for one server request stream driven inside `Owner<Server, U, Threads>`.
#[cfg(any(feature = "tokio", feature = "smol"))]
struct EchoStream {
  pending: VecDeque<Bytes>,
  rx_done: bool,
  tx_done: bool,
  writable: bool,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl EchoStream {
  fn new() -> Self {
    Self {
      pending: VecDeque::new(),
      rx_done: false,
      tx_done: false,
      writable: true,
    }
  }
}

/// Per-event echo handler for a test `Owner<Server, U, Threads>`.
#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) struct EchoHandler {
  streams: BTreeMap<StreamKey, EchoStream>,
  pub(super) closed_events: Arc<Mutex<Vec<Error>>>,
  pub(super) connected_count: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl EchoHandler {
  pub(super) fn new() -> (
    Self,
    Arc<Mutex<Vec<Error>>>,
    Arc<std::sync::atomic::AtomicUsize>,
  ) {
    let closed_events = Arc::new(Mutex::new(Vec::new()));
    let connected_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
      Self {
        streams: BTreeMap::new(),
        closed_events: closed_events.clone(),
        connected_count: connected_count.clone(),
      },
      closed_events,
      connected_count,
    )
  }

  fn pump_stream(&mut self, engine: &mut Engine<Server>, key: StreamKey, now: Instant) {
    let Some(st) = self.streams.get_mut(&key) else {
      return;
    };

    // Flush queued echo chunks while writable.
    while st.writable {
      let Some(chunk) = st.pending.pop_front() else {
        break;
      };
      match engine.send(now, key, chunk) {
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

    // Read inbound body while writable (simple backpressure) and send directly.
    while !st.rx_done && st.writable && !st.tx_done {
      let mut chunks = VecDeque::new();
      match engine.read_body(now, key, 64 * 1024, &mut chunks) {
        Ok(read) => {
          for c in chunks {
            if !c.is_empty() {
              if st.writable {
                match engine.send(now, key, c) {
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
            BodyRead::End => {
              st.rx_done = true;
            }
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
      let _ = engine.finish(now, key, None);
      st.tx_done = true;
    }

    if st.rx_done && st.tx_done {
      engine.release(now, key);
      self.streams.remove(&key);
    }
  }

  pub(super) fn on_event(&mut self, engine: &mut Engine<Server>, event: &Event, now: Instant) {
    match event {
      Event::Connected(_) => {
        self.connected_count.fetch_add(1, Ordering::AcqRel);
      }
      Event::Closed(_, err) => {
        self.closed_events.lock().unwrap().push(err.clone());
      }
      Event::Head(key) => {
        if let Some(req) = engine.take_request(*key) {
          let head = ResponseHead::new(StatusCode::OK);
          if req.is_end() {
            let _ = engine.respond(now, *key, &head, BodyLength::Exact(0), true);
            engine.release(now, *key);
          } else if engine
            .respond(now, *key, &head, BodyLength::Unknown, false)
            .is_ok()
          {
            self.streams.insert(*key, EchoStream::new());
            self.pump_stream(engine, *key, now);
          } else {
            engine.release(now, *key);
          }
        }
      }
      Event::Readable(key) => {
        self.pump_stream(engine, *key, now);
      }
      Event::Writable(key) => {
        if let Some(st) = self.streams.get_mut(key) {
          st.writable = true;
        }
        self.pump_stream(engine, *key, now);
      }
      Event::Failed(key) => {
        let _ = engine.failure(*key);
        engine.release(now, *key);
        self.streams.remove(key);
      }
      _ => {}
    }
  }
}

/// Future wrapper running an `Owner<Server, U, Threads>` until `stop` is raised.
#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) struct ServerTask<U: Udp> {
  owner: Owner<Server, U, fulmar_proto::mux::Threads>,
  stop: Arc<AtomicBool>,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<U: Udp> ServerTask<U> {
  pub(super) fn new(
    owner: Owner<Server, U, fulmar_proto::mux::Threads>,
    stop: Arc<AtomicBool>,
  ) -> Self {
    Self { owner, stop }
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<U: Udp> Future for ServerTask<U> {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let this = self.get_mut();
    if this.stop.load(Ordering::Acquire) {
      return Poll::Ready(());
    }
    let _ = this.owner.poll(cx, PollMode::Running);
    if this.stop.load(Ordering::Acquire) {
      Poll::Ready(())
    } else {
      Poll::Pending
    }
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
pub(super) type ClosedLog = Arc<Mutex<Vec<Error>>>;
